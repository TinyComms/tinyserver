//! `tinyserver auth`: the operator's side of moving a community from an identity provider to
//! the built-in sign-in. Everything here runs as the database owner through `DATABASE_URL_MIGRATE`, like
//! `identities` and `relink-identity`, and none of it needs the provider to be running.
//!
//! Files that hold claim links or member emails are made with mode 0600 where the system has
//! modes, are never overwritten, and are the only place a link is written: the log gets counts.

use std::fs::{File, OpenOptions};
use std::future::Future;
use std::io::Write;
use std::path::{Path, PathBuf};

use anyhow::{bail, Context};
use clap::Subcommand;

#[derive(Subcommand)]
pub enum AuthCommand {
    /// Write every member to a file: who they are, what they can sign in with, and whether
    /// they have a passkey yet. Run it before an identity provider is removed, so there is a
    /// roster to hand claim links out against afterwards.
    ExportMembers {
        /// Where to write it. An existing file is not overwritten.
        #[arg(long)]
        out: PathBuf,
    },
    /// Make a one-time link for each chosen member that lets them set up a passkey, or a username
    /// and password where the server takes them, on their existing account. They keep their id, roles, messages and device keys. The links go into
    /// a file; hand each person only their own.
    ClaimLinks {
        /// A member's id, from `auth status` or `auth export-members`. Repeat for several.
        #[arg(long = "user")]
        users: Vec<String>,
        /// Every member who has no passkey and no password yet.
        #[arg(long)]
        all_unclaimed: bool,
        /// How long a link works, 1 to 90 days.
        #[arg(long, default_value_t = 14)]
        days: i32,
        /// Where to write the links. An existing file is not overwritten, and then no link is
        /// made.
        #[arg(long)]
        out: PathBuf,
    },
    /// Say how many members have a passkey or a password, and who has neither. Changes nothing.
    Status,
    /// Remove the identity-provider identities of members who have a working passkey and a
    /// recovery code, so the provider can no longer sign them in. Says what it would do unless
    /// told to apply. Members without a passkey keep their identities.
    RetireOidcIdentities {
        /// Do it. Without this nothing is changed.
        #[arg(long)]
        apply: bool,
    },
}

pub async fn run(command: AuthCommand) -> anyhow::Result<()> {
    let url = std::env::var("DATABASE_URL_MIGRATE")
        .ok()
        .filter(|value| !value.is_empty())
        .context("DATABASE_URL_MIGRATE is not set")?;
    let pool = db::owner_pool(&url).await?;
    match command {
        AuthCommand::ExportMembers { out } => export_members(&pool, &out).await,
        AuthCommand::ClaimLinks {
            users,
            all_unclaimed,
            days,
            out,
        } => claim_links(&pool, &users, all_unclaimed, days, &out).await,
        AuthCommand::Status => status(&pool).await,
        AuthCommand::RetireOidcIdentities { apply } => retire(&pool, apply).await,
    }
}

/// One tab-separated field: no tab or line break, so a row stays one row.
fn field(text: &str) -> String {
    text.chars()
        .map(|c| if c == '\t' || c.is_control() { ' ' } else { c })
        .collect()
}

fn row(fields: &[&str]) -> String {
    let mut line = fields
        .iter()
        .map(|f| field(f))
        .collect::<Vec<_>>()
        .join("\t");
    line.push('\n');
    line
}

/// A new file only the owner can read. It fails when the path is taken, so an old file that may
/// hold links that are still live is never overwritten.
fn create_private(path: &Path) -> anyhow::Result<File> {
    let mut options = OpenOptions::new();
    options.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(0o600);
    }
    options
        .open(path)
        .with_context(|| format!("{} exists or cannot be created", path.display()))
}

/// One text into a file `create_private` made, named when it fails.
fn put(file: &mut File, path: &Path, text: &str) -> anyhow::Result<()> {
    file.write_all(text.as_bytes())
        .with_context(|| format!("write {}", path.display()))
}

/// Ends a file `create_private` made: what was written goes to disk, and a system that has no
/// file modes is told that the file is not private.
fn finish_private(path: &Path, file: File) {
    file.sync_all().ok();
    if cfg!(not(unix)) {
        println!(
            "This system has no file modes: make sure only you can read {}.",
            path.display()
        );
    }
}

/// A new private file holding `contents`.
fn write_private(path: &Path, contents: &str) -> anyhow::Result<()> {
    let mut file = create_private(path)?;
    put(&mut file, path, contents)?;
    finish_private(path, file);
    Ok(())
}

async fn export_members(pool: &db::PgPool, out: &Path) -> anyhow::Result<()> {
    let members = db::roster(pool).await?;
    let mut text = row(&[
        "user_id",
        "name",
        "email",
        "role",
        "joined",
        "last_seen",
        "passkeys",
        "banned",
        "signs_in_with",
        "identities",
        "password",
    ]);
    for member in &members {
        text.push_str(&row(&[
            &member.user_id,
            &member.display_name,
            member.email.as_deref().unwrap_or(""),
            member.role.as_deref().unwrap_or(""),
            &member.joined_at,
            member.last_seen_at.as_deref().unwrap_or(""),
            &member.passkeys.to_string(),
            if member.banned { "yes" } else { "no" },
            &member.issuers.join(","),
            &member.identities.join(";"),
            if member.password { "yes" } else { "no" },
        ]));
    }
    write_private(out, &text)?;
    tracing::info!(members = members.len(), "members exported");
    println!("Wrote {} members to {}.", members.len(), out.display());
    Ok(())
}

async fn claim_links(
    pool: &db::PgPool,
    users: &[String],
    all_unclaimed: bool,
    days: i32,
    out: &Path,
) -> anyhow::Result<()> {
    if users.is_empty() == !all_unclaimed {
        bail!("pass --all-unclaimed, or one or more --user <id>, and not both");
    }
    if !(1..=90).contains(&days) {
        bail!("--days is 1 to 90");
    }
    let public = std::env::var("TINYSERVER_PUBLIC_URL")
        .ok()
        .filter(|value| !value.is_empty())
        .context("TINYSERVER_PUBLIC_URL is not set")?;
    let public = public.trim_end_matches('/');
    let members = db::roster(pool).await?;
    let chosen: Vec<&db::RosterRow> = if all_unclaimed {
        members
            .iter()
            .filter(|member| {
                member.passkeys == 0 && !member.password && !member.banned && member.role.is_some()
            })
            .collect()
    } else {
        let mut found = Vec::new();
        for id in users {
            match members.iter().find(|member| &member.user_id == id) {
                Some(member) if member.banned => bail!("{id} is banned and gets no link"),
                Some(member) => found.push(member),
                None => bail!("no member {id}"),
            }
        }
        found
    };
    if chosen.is_empty() {
        println!("Everyone already has a passkey or a password. No links made.");
        return Ok(());
    }
    let made = write_links(out, &chosen, public, move |id: String| async move {
        db::mint_claim(pool, &id, days)
            .await
            .map_err(anyhow::Error::from)
    })
    .await?;
    // Counts only: a link is written to the file and nowhere else.
    tracing::info!(links = made, days, "claim links made");
    println!(
        "Made {made} claim links, good for {days} days, in {}.\n\
         Each works once and only for its member. Hand each person only their own, \
         by a way you trust. Delete the file when you are done.",
        out.display()
    );
    Ok(())
}

/// The links file: a header, then one row per member as `mint` makes their link. Returns how
/// many rows were written.
///
/// The file is made before the first link. Minting one replaces that member's older link at
/// once, and the new token is in this file and nowhere else, so a file made last would leave
/// every chosen member with no link that works whenever it could not be written. Each row is
/// written as its link is made, and the file is ended on every way out, so a failure partway
/// leaves in the file every link made before it. The error then says how many that is and where
/// the file is: those links work, and an operator who throws the file away as a failed run
/// would leave their members with none.
async fn write_links<F, Fut>(
    out: &Path,
    members: &[&db::RosterRow],
    public: &str,
    mut mint: F,
) -> anyhow::Result<usize>
where
    F: FnMut(String) -> Fut,
    Fut: Future<Output = anyhow::Result<String>>,
{
    let mut file = create_private(out)?;
    let header = row(&["user_id", "name", "email", "link"]);
    put(&mut file, out, &header)?;
    let mut written = header.len() as u64;
    let mut made = 0usize;
    let mut failure = None;
    for member in members {
        let step = match mint(member.user_id.clone()).await {
            Err(error) => Err(error.context(format!("no link was made for {}", member.user_id))),
            Ok(token) => {
                let line = row(&[
                    &member.user_id,
                    &member.display_name,
                    member.email.as_deref().unwrap_or(""),
                    &api::claim_url(public, &token),
                ]);
                match put(&mut file, out, &line) {
                    Ok(()) => {
                        written += line.len() as u64;
                        Ok(())
                    }
                    Err(error) => {
                        // A line that did not land whole is cut off, so the file holds whole rows only.
                        let _ = file.set_len(written);
                        Err(error.context(format!(
                            "the link made for {} is lost, as its line did not reach the file",
                            member.user_id
                        )))
                    }
                }
            }
        };
        match step {
            Ok(()) => made += 1,
            Err(error) => {
                failure = Some(error);
                break;
            }
        }
    }
    finish_private(out, file);
    match failure {
        Some(error) if made > 0 => Err(error.context(format!(
            "{made} of {} links were made before that. They are in {} and work, each for its \
             member only; the others were not made. Keep the file, and run again with a file \
             that is free.",
            members.len(),
            out.display()
        ))),
        Some(error) => Err(error),
        None => Ok(made),
    }
}

async fn status(pool: &db::PgPool) -> anyhow::Result<()> {
    let members = db::roster(pool).await?;
    let banned = members.iter().filter(|member| member.banned).count();
    let with = members
        .iter()
        .filter(|member| !member.banned && member.passkeys > 0)
        .count();
    let passwords = members
        .iter()
        .filter(|member| !member.banned && member.password)
        .count();
    let without: Vec<&db::RosterRow> = members
        .iter()
        .filter(|member| !member.banned && member.passkeys == 0 && !member.password)
        .collect();
    println!("Members: {}", members.len());
    println!("  with a passkey:  {with}");
    println!("  with a password: {passwords}");
    println!("  with neither:    {}", without.len());
    println!("  banned:          {banned}");
    for member in without {
        println!(
            "  - {}  {}  (signs in with: {})",
            member.user_id,
            member.display_name,
            if member.issuers.is_empty() {
                "nothing".to_string()
            } else {
                member.issuers.join(", ")
            }
        );
    }
    Ok(())
}

async fn retire(pool: &db::PgPool, apply: bool) -> anyhow::Result<()> {
    let retired = db::retire_identities(pool, !apply).await?;
    if retired.is_empty() {
        println!("Nothing to retire.");
        return Ok(());
    }
    for item in &retired {
        println!(
            "{} {}  {} {}",
            if apply { "removed" } else { "would remove" },
            item.user_id,
            item.issuer,
            item.subject
        );
    }
    if apply {
        tracing::info!(identities = retired.len(), "identities retired");
    } else {
        println!(
            "\n{} identities would be removed. Nothing was changed. Add --apply to do it.",
            retired.len()
        );
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use std::future::Ready;
    use std::path::PathBuf;
    use std::sync::{Arc, Mutex};

    use super::{field, row, write_links, write_private};

    const PUBLIC: &str = "https://chat.example.org";

    /// A member as the roster lists one who has no passkey yet.
    fn member(user_id: &str) -> db::RosterRow {
        db::RosterRow {
            user_id: user_id.to_string(),
            display_name: format!("Name {user_id}"),
            email: Some(format!("{user_id}@example.org")),
            role: Some("member".to_string()),
            joined_at: "2026-01-01".to_string(),
            last_seen_at: None,
            passkeys: 0,
            password: false,
            banned: false,
            issuers: Vec::new(),
            identities: Vec::new(),
        }
    }

    /// A directory of one's own under the temp dir, so tests that share a process do not take
    /// each other's files.
    fn scratch(name: &str) -> PathBuf {
        let dir = std::env::temp_dir().join(format!(
            "tinyserver-claim-links-{name}-{}",
            std::process::id()
        ));
        std::fs::remove_dir_all(&dir).ok();
        std::fs::create_dir_all(&dir).expect("temp dir");
        dir
    }

    /// Stands in for `db::mint_claim`: writes down each member it is asked for, and fails for
    /// the one `refuse` names, as a database that is down would.
    fn mint(
        mints: &Arc<Mutex<Vec<String>>>,
        refuse: Option<&str>,
    ) -> impl FnMut(String) -> Ready<anyhow::Result<String>> {
        let mints = Arc::clone(mints);
        let refuse = refuse.map(str::to_string);
        move |id: String| {
            mints.lock().expect("mints").push(id.clone());
            let link = if refuse.as_deref() == Some(id.as_str()) {
                Err(anyhow::anyhow!("the database is away"))
            } else {
                anyhow::Ok(format!("token-for-{id}"))
            };
            std::future::ready(link)
        }
    }

    /// The members a `mint` was asked for, in order.
    fn links_made(mints: &Arc<Mutex<Vec<String>>>) -> Vec<String> {
        mints.lock().expect("mints").clone()
    }

    #[test]
    fn a_field_cannot_break_its_row() {
        assert_eq!(field("a\tb\nc\rd"), "a b c d");
        assert_eq!(row(&["x", "a\tb", ""]), "x\ta b\t\n");
    }

    #[test]
    fn a_file_of_links_is_never_overwritten() {
        let dir = std::env::temp_dir().join(format!("tinyserver-auth-{}", std::process::id()));
        std::fs::create_dir_all(&dir).expect("temp dir");
        let path = dir.join("links.tsv");
        write_private(&path, "first\n").expect("first write");
        assert!(write_private(&path, "second\n").is_err());
        assert_eq!(std::fs::read_to_string(&path).expect("read"), "first\n");
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = std::fs::metadata(&path).expect("meta").permissions().mode();
            assert_eq!(mode & 0o777, 0o600);
        }
        std::fs::remove_dir_all(&dir).ok();
    }

    #[tokio::test]
    async fn no_link_is_made_while_the_output_file_already_exists() {
        let dir = scratch("taken");
        let out = dir.join("claims.tsv");
        std::fs::write(&out, "links sent last week\n").expect("the old file");
        let mints = Arc::new(Mutex::new(Vec::new()));
        let ada = member("ada");

        let made = write_links(&out, &[&ada], PUBLIC, mint(&mints, None)).await;

        assert!(made.is_err(), "an existing file is never overwritten");
        // A made link replaces the member's older one at once, and its token is written nowhere.
        let made_links = links_made(&mints);
        assert!(
            made_links.is_empty(),
            "links were made for {made_links:?} and written nowhere"
        );
        assert_eq!(
            std::fs::read_to_string(&out).expect("read"),
            "links sent last week\n"
        );
        std::fs::remove_dir_all(&dir).ok();
    }

    #[tokio::test]
    async fn no_link_is_made_while_the_output_file_cannot_be_made() {
        let dir = scratch("nowhere");
        // Its directory does not exist, as when the path cannot be written.
        let out = dir.join("no-such-directory").join("claims.tsv");
        let mints = Arc::new(Mutex::new(Vec::new()));
        let (ada, grace) = (member("ada"), member("grace"));

        let made = write_links(&out, &[&ada, &grace], PUBLIC, mint(&mints, None)).await;

        assert!(made.is_err(), "{} cannot be made", out.display());
        let made_links = links_made(&mints);
        assert!(
            made_links.is_empty(),
            "links were made for {made_links:?} and written nowhere"
        );
        std::fs::remove_dir_all(&dir).ok();
    }

    #[tokio::test]
    async fn a_link_that_fails_partway_keeps_the_links_before_it_in_the_file() {
        let dir = scratch("partway");
        let out = dir.join("claims.tsv");
        let mints = Arc::new(Mutex::new(Vec::new()));
        let (ada, grace, lin) = (member("ada"), member("grace"), member("lin"));

        let made = write_links(
            &out,
            &[&ada, &grace, &lin],
            PUBLIC,
            mint(&mints, Some("grace")),
        )
        .await;

        let error = made.expect_err("nothing more is made after a link fails");
        // The operator is told what the file holds and where it is, as `main` prints the error.
        let said = format!("{error:#}");
        assert!(
            said.contains(&format!(
                "1 of 3 links were made before that. They are in {} and work",
                out.display()
            )),
            "{said}"
        );
        assert!(said.contains("no link was made for grace"), "{said}");
        // Making Ada's link replaced her older one at once, so the file is where hers now is.
        assert_eq!(
            std::fs::read_to_string(&out).expect("the file, holding the links made until then"),
            concat!(
                "user_id\tname\temail\tlink\n",
                "ada\tName ada\tada@example.org",
                "\thttps://chat.example.org/v1/auth/passkey/claim#token-for-ada\n",
            ),
        );
        assert_eq!(links_made(&mints), ["ada", "grace"]);
        std::fs::remove_dir_all(&dir).ok();
    }

    #[tokio::test]
    async fn each_member_gets_one_row_with_their_own_link() {
        let dir = scratch("all");
        let out = dir.join("claims.tsv");
        let mints = Arc::new(Mutex::new(Vec::new()));
        let (ada, grace) = (member("ada"), member("grace"));

        let made = write_links(&out, &[&ada, &grace], PUBLIC, mint(&mints, None))
            .await
            .expect("written");

        assert_eq!(made, 2);
        assert_eq!(
            std::fs::read_to_string(&out).expect("read"),
            concat!(
                "user_id\tname\temail\tlink\n",
                "ada\tName ada\tada@example.org",
                "\thttps://chat.example.org/v1/auth/passkey/claim#token-for-ada\n",
                "grace\tName grace\tgrace@example.org",
                "\thttps://chat.example.org/v1/auth/passkey/claim#token-for-grace\n",
            ),
        );
        assert_eq!(links_made(&mints), ["ada", "grace"]);
        std::fs::remove_dir_all(&dir).ok();
    }
}

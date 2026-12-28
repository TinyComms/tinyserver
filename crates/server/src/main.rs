use std::io::{ErrorKind, Read, Write};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr, TcpStream};
use std::time::{Duration, Instant};

use anyhow::{bail, Context};
use clap::{Parser, Subcommand};
use db::PgPool;

mod auth_cmd;
mod log_policy;

#[derive(Parser)]
#[command(name = "tinyserver", about = "Self-hosted voice and video server")]
struct Cli {
    #[command(subcommand)]
    command: Command,
}

#[derive(Subcommand)]
enum Command {
    /// Apply SQL migrations as the database owner.
    Migrate,
    /// Print a single-use owner invite, good for 24 hours, when there is no owner yet. While
    /// an earlier one still works it is kept and nothing new is printed. Does nothing when an
    /// owner exists.
    Bootstrap {
        /// Make a new owner invite even though an earlier one still works or an owner exists.
        /// For a lost invite, or an owner who signed in with a password before sign-in moved to
        /// an OIDC provider.
        #[arg(long)]
        owner_invite: bool,
    },
    /// Serve HTTP and the live socket, and media when `TINYSERVER_PUBLIC_IP` is set.
    Serve,
    /// The container's health check: ask `GET /health` where `BIND` says the server listens, and
    /// exit 0 when it answers 200. For Compose's `healthcheck`; the image has no HTTP client.
    Health,
    /// List every account's sign-in identities: user id, display name, issuer, subject.
    Identities,
    /// Point an account's identity at an issuer to a new subject, for a provider whose subjects
    /// changed, such as a move from Tinyauth to Pocket ID at the same address. The person then
    /// signs in as that subject and keeps their account.
    RelinkIdentity {
        /// The tinyserver account, from `tinyserver identities`.
        #[arg(long)]
        user_id: String,
        /// The person's subject at the provider now, such as their Pocket ID user id.
        #[arg(long)]
        subject: String,
        /// The provider's issuer. `TINYSERVER_OIDC_ISSUER` when unset.
        #[arg(long)]
        issuer: Option<String>,
    },
    /// The operator's switches for the whole community: suspend it read-only or offline with a
    /// notice, resume it, and place or release a legal hold. As the owner role
    /// (`DATABASE_URL_MIGRATE`), so only whoever runs the init container can. The serving process
    /// obeys a change within `TINYSERVER_OPERATOR_REFRESH_MS` (2 seconds).
    Operator {
        #[command(subcommand)]
        action: OperatorAction,
    },
    /// Move a community to passkeys: export the roster, make claim links, check progress,
    /// retire the old provider's identities. See docs/auth-passkeys.md.
    Auth {
        #[command(subcommand)]
        command: auth_cmd::AuthCommand,
    },
}

#[derive(Subcommand)]
enum OperatorAction {
    /// Print the mode, the notice, the hold, and how many reports owners put on hold.
    Status {
        /// One line of JSON, for scripts.
        #[arg(long)]
        json: bool,
    },
    /// Read-only: members sign in, read, download, report, sign out and delete their account,
    /// and nothing else. Offline: only the notice and the health check answer.
    Suspend {
        #[arg(long, conflicts_with = "offline", required_unless_present = "offline")]
        read_only: bool,
        #[arg(long)]
        offline: bool,
        /// What members see, 1 to 500 characters.
        #[arg(
            long,
            conflicts_with = "notice_file",
            required_unless_present = "notice_file"
        )]
        notice: Option<String>,
        /// The notice from a file.
        #[arg(long)]
        notice_file: Option<String>,
    },
    /// Back to normal. The notice goes; a legal hold stays.
    Resume,
    /// Stop the community being deleted, and resolved reports expiring, until released.
    Hold {
        /// For the operator's record only; never shown to members.
        #[arg(long)]
        reason: Option<String>,
    },
    /// Release the legal hold.
    Release {
        #[arg(long)]
        reason: Option<String>,
    },
}

#[tokio::main]
async fn main() -> std::process::ExitCode {
    dotenvy::dotenv().ok();
    let logs = log_policy::install(log_policy::LogPolicy::from_env());

    match run(logs).await {
        Ok(()) => std::process::ExitCode::SUCCESS,
        Err(error) => {
            eprintln!("{}", log_policy::format_fatal(&format!("{error:#}")));
            std::process::ExitCode::FAILURE
        }
    }
}

async fn run(logs: log_policy::LogGuard) -> anyhow::Result<()> {
    match Cli::parse().command {
        Command::Migrate => migrate().await?,
        Command::Bootstrap { owner_invite } => bootstrap(owner_invite).await?,
        Command::Serve => {
            if let Err(error) = logs.sweep_bundles() {
                tracing::warn!(%error, "old debug bundles not removed");
            }
            serve().await?;
        }
        Command::Identities => identities().await?,
        Command::Health => health(std::env::var("BIND").ok().as_deref())?,
        Command::RelinkIdentity {
            user_id,
            subject,
            issuer,
        } => relink_identity(&user_id, &subject, issuer).await?,
        Command::Operator { action } => operator(action).await?,
        Command::Auth { command } => auth_cmd::run(command).await?,
    }
    Ok(())
}

async fn identities() -> anyhow::Result<()> {
    let pool = db::owner_pool(&env_var("DATABASE_URL_MIGRATE")?).await?;
    let rows = db::list_identities(&pool).await?;
    if rows.is_empty() {
        println!("No identities.");
    }
    for (user_id, name, issuer, subject) in rows {
        println!("{user_id}  {name}\n    issuer  {issuer}\n    subject {subject}");
    }
    Ok(())
}

async fn relink_identity(
    user_id: &str,
    subject: &str,
    issuer: Option<String>,
) -> anyhow::Result<()> {
    let issuer = match issuer {
        Some(issuer) => issuer,
        None => env_var("TINYSERVER_OIDC_ISSUER").context("pass --issuer")?,
    };
    if !(1..=255).contains(&subject.len()) || subject.trim() != subject {
        bail!("the subject must be 1 to 255 characters with no space around it");
    }
    let pool = db::owner_pool(&env_var("DATABASE_URL_MIGRATE")?).await?;
    match db::relink_identity(&pool, user_id, &issuer, subject).await? {
        db::Relinked::Moved { previous } => {
            tracing::info!(%user_id, %issuer, "identity relinked");
            match previous {
                Some(previous) => println!("{user_id} at {issuer}: {previous} -> {subject}"),
                None => println!("{user_id} at {issuer}: now {subject}"),
            }
        }
        db::Relinked::Unchanged => println!("{user_id} at {issuer} is already {subject}."),
        db::Relinked::Taken { user_id: other } => bail!(
            "account {other} already signs in as {subject} at {issuer}; remove that account \
             first or pick another"
        ),
        db::Relinked::NoSuchUser => bail!("no account {user_id}"),
    }
    Ok(())
}

async fn operator(action: OperatorAction) -> anyhow::Result<()> {
    let pool = db::owner_pool(&env_var("DATABASE_URL_MIGRATE")?).await?;
    let state = match action {
        OperatorAction::Status { json } => {
            let state = db::operator_state(&pool).await?;
            let held = db::held_reports(&pool).await?;
            if json {
                println!(
                    "{}",
                    serde_json::json!({
                        "mode": state.mode.as_str(),
                        "notice": state.notice,
                        "since": state.since,
                        "legal_hold": state.legal_hold,
                        "held_reports": held,
                    })
                );
            } else {
                print_state(&state);
                println!("reports on hold  {held}");
            }
            return Ok(());
        }
        OperatorAction::Suspend {
            read_only,
            offline: _,
            notice,
            notice_file,
        } => {
            let notice = match (notice, notice_file) {
                (Some(notice), _) => notice,
                (None, Some(path)) => std::fs::read_to_string(&path)
                    .with_context(|| format!("read --notice-file {path}"))?,
                (None, None) => bail!("pass --notice or --notice-file"),
            };
            let mode = if read_only {
                db::Mode::ReadOnly
            } else {
                db::Mode::Offline
            };
            let state = db::set_operator_mode(&pool, mode, Some(&notice)).await?;
            tracing::info!(mode = mode.as_str(), "community suspended");
            state
        }
        OperatorAction::Resume => {
            let state = db::set_operator_mode(&pool, db::Mode::Normal, None).await?;
            tracing::info!("community resumed");
            state
        }
        OperatorAction::Hold { reason } => {
            let state = db::set_legal_hold(&pool, true, reason.as_deref()).await?;
            tracing::info!("legal hold placed");
            state
        }
        OperatorAction::Release { reason } => {
            let state = db::set_legal_hold(&pool, false, reason.as_deref()).await?;
            tracing::info!("legal hold released");
            state
        }
    };
    print_state(&state);
    Ok(())
}

fn print_state(state: &db::OperatorState) {
    println!("mode             {}", state.mode.as_str());
    if let Some(notice) = &state.notice {
        println!("notice           {notice}");
    }
    println!("since            {}", state.since);
    println!(
        "legal hold       {}",
        if state.legal_hold { "yes" } else { "no" }
    );
}

async fn migrate() -> anyhow::Result<()> {
    let url = env_var("DATABASE_URL_MIGRATE")?;
    let pool = db::owner_pool(&url).await?;
    db::migrate(&pool).await?;
    tracing::info!("migrations applied");
    Ok(())
}

async fn bootstrap(force: bool) -> anyhow::Result<()> {
    let url = env_var("DATABASE_URL_MIGRATE")?;
    let pool = db::owner_pool(&url).await?;
    let issued = match db::bootstrap(&pool, force)
        .await
        .context("bootstrap failed")?
    {
        db::Bootstrap::Created(issued) => issued,
        db::Bootstrap::OwnerExists => {
            tracing::info!("an owner already exists");
            log_policy::remove_owner_invite(&log_policy::data_dir());
            return Ok(());
        }
        db::Bootstrap::Pending { id, expires_at } => {
            // The token was written once, to the invite file. The database keeps only its hash.
            let path = log_policy::data_dir().join("owner-invite");
            tracing::info!(
                invite_id = %id,
                %expires_at,
                path = %path.display(),
                "no owner yet; the earlier owner invite still works"
            );
            println!();
            println!(
                "No owner yet. The owner invite in {} works until {expires_at}.",
                path.display()
            );
            println!(
                "If that file is gone, run `tinyserver bootstrap --owner-invite` for a new one."
            );
            println!();
            return Ok(());
        }
    };
    let expires_at = issued.expires_at.clone().unwrap_or_default();
    tracing::info!(invite_id = %issued.id, %expires_at, "owner invite created");
    // The database keeps only the hash. The link and token go to a file the operator reads,
    // not to stdout, which Docker keeps.
    let mut body = format!("Owner invite, single use, until {expires_at}:\n");
    if let Ok(origin) = env_var("TINYSERVER_PUBLIC_URL") {
        if let Some(link) = join_url(&origin, &issued.token) {
            body.push_str(&format!("  Link: {link}\n"));
        }
    }
    match env_var("TINYSERVER_PUBLIC_URL")
        .ok()
        .and_then(|origin| join_code(&origin, &issued.token))
    {
        Some(code) => body.push_str(&format!("  Code: {code}\n")),
        None => body.push_str(&format!("  Token: {}\n", issued.token)),
    }
    body.push_str(
        "Paste it into tinyclient's \"Join a server\" and sign in. That person becomes the owner.\n",
    );
    let written = log_policy::write_owner_invite(&log_policy::data_dir(), &body);
    let status = log_policy::invite_status(&written);
    println!("{status}");
    tracing::info!("{status}");
    Ok(())
}

/// Shareable URL; use the same strict origin rules as the client link parser.
fn join_url(origin: &str, token: &str) -> Option<String> {
    let origin = origin.trim().trim_end_matches('/');
    if origin.len() > 512
        || origin
            .chars()
            .any(|c| c.is_whitespace() || c.is_control() || c == '\\')
    {
        return None;
    }
    let (_, authority) = origin.split_once("://")?;
    if authority.is_empty()
        || authority.contains(['/', '?', '#', '@'])
        || authority.ends_with(':')
        || authority.ends_with('.')
    {
        return None;
    }
    let parsed = url::Url::parse(origin).ok()?;
    if !matches!(parsed.scheme(), "http" | "https")
        || parsed.host_str().is_none_or(|host| host.ends_with('.'))
        || parsed.port() == Some(0)
        || token.is_empty()
        || token.len() > 256
        || !token
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
    {
        return None;
    }
    let code = join_code(&parsed.origin().ascii_serialization(), token)?;
    (code.len() <= 2048).then(|| format!("https://tinyclient.io/invite#{code}"))
}

/// tinyclient's invite code: `tc1.`, the server origin in hex, `.`, the invite token.
fn join_code(origin: &str, token: &str) -> Option<String> {
    let origin = origin.trim().trim_end_matches('/');
    if origin.is_empty() || origin.chars().any(char::is_whitespace) {
        return None;
    }
    let hex: String = origin.bytes().map(|byte| format!("{byte:02x}")).collect();
    Some(format!("tc1.{hex}.{token}"))
}

/// `tinyserver health`: `GET /health` on the socket `BIND` names, as the compose health check runs
/// it inside the container. A server that binds every interface is asked on the loopback.
fn health(bind: Option<&str>) -> anyhow::Result<()> {
    let address = probe_target(bind).context("BIND is not a socket address")?;
    match probe(address, Duration::from_secs(3))? {
        200 => Ok(()),
        status => bail!("GET /health on {address} answered {status}"),
    }
}

/// Where the health check asks: the socket `BIND` names, or `127.0.0.1:8080` when it is unset or
/// empty, with every interface (`0.0.0.0`, `::`) replaced by the loopback of the same family,
/// since only an address can be asked. `None` when `BIND` is not a socket address.
fn probe_target(bind: Option<&str>) -> Option<SocketAddr> {
    let bind = bind_address(bind).ok()?;
    let ip = match bind.ip() {
        IpAddr::V4(Ipv4Addr::UNSPECIFIED) => IpAddr::V4(Ipv4Addr::LOCALHOST),
        IpAddr::V6(Ipv6Addr::UNSPECIFIED) => IpAddr::V6(Ipv6Addr::LOCALHOST),
        set => set,
    };
    Some(SocketAddr::new(ip, bind.port()))
}

const DEFAULT_BIND: &str = "127.0.0.1:8080";

/// The most of the answer's first line the health check reads. A status line is under 200 bytes,
/// and the probe runs in the server's own memory limit.
const MAX_STATUS_LINE: usize = 8192;

/// The socket `BIND` names, or `DEFAULT_BIND` when it is unset or empty. What `serve` listens on
/// and `probe_target` asks.
fn bind_address(bind: Option<&str>) -> Result<SocketAddr, std::net::AddrParseError> {
    bind.filter(|value| !value.is_empty())
        .unwrap_or(DEFAULT_BIND)
        .parse()
}

/// The status code `GET /health` gets on `address`. Connecting, asking and reading the answer's
/// first line share one deadline of `within`, so the command ends within it whatever the other
/// side does, and so before the `timeout` Compose gives it. Nothing after the status line is
/// read: the end of the answer is not waited for, and it need not be UTF-8.
fn probe(address: SocketAddr, within: Duration) -> anyhow::Result<u16> {
    let deadline = Instant::now() + within;
    let no_answer = || anyhow::anyhow!("GET /health on {address}: no answer in {within:?}");
    // What is left of `within`.
    let left = || -> anyhow::Result<Duration> {
        let remaining = deadline.saturating_duration_since(Instant::now());
        if remaining.is_zero() {
            Err(no_answer())
        } else {
            Ok(remaining)
        }
    };
    let mut stream = TcpStream::connect_timeout(&address, within)
        .with_context(|| format!("connect {address}"))?;
    let timeout = Some(left()?);
    stream
        .set_read_timeout(timeout)
        .context("set a read timeout")?;
    stream
        .set_write_timeout(timeout)
        .context("set a write timeout")?;
    write!(
        stream,
        "GET /health HTTP/1.1\r\nHost: {address}\r\nConnection: close\r\n\r\n"
    )
    .with_context(|| format!("ask {address} for /health"))?;
    // The status line, a byte at a time, and nothing after it.
    let mut line = Vec::new();
    let mut byte = [0];
    loop {
        stream
            .set_read_timeout(Some(left()?))
            .context("set a read timeout")?;
        let read = stream.read(&mut byte).map_err(|error| match error.kind() {
            ErrorKind::WouldBlock | ErrorKind::TimedOut => no_answer(),
            _ => error.into(),
        })?;
        if read == 0 || byte[0] == b'\n' {
            break;
        }
        if line.len() == MAX_STATUS_LINE {
            bail!("GET /health on {address}: no line break in its first {MAX_STATUS_LINE} bytes");
        }
        line.push(byte[0]);
    }
    let line = String::from_utf8_lossy(&line);
    let line = line.trim_end_matches('\r');
    if line.is_empty() {
        bail!("an empty answer from {address}");
    }
    line.split(' ')
        .nth(1)
        .and_then(|code| code.parse().ok())
        .with_context(|| format!("no status code in {line:?}"))
}

async fn serve() -> anyhow::Result<()> {
    api::engine_from_env().context("refusing to serve without a scan engine")?;
    if api::scanning_off() {
        tracing::warn!(
            "TINYSERVER_SCAN_ENGINE is none: uploads are not scanned; only for sealed attachments"
        );
    }
    // Whose `cf-connecting-ip` is believed. Unset: any private or loopback peer, which is the
    // tunnel on the Docker network. `none`: nobody's, and every client counts as its own
    // connection. A public address is never believed, whatever this says it trusts by default.
    if let Ok(spec) = env_var("TINYSERVER_TRUSTED_PROXIES") {
        api::trust_proxies(&spec)
            .map_err(|error| anyhow::anyhow!("TINYSERVER_TRUSTED_PROXIES: {error}"))?;
    }
    // Which header the proxy puts the client's address in. Cloudflare's unless told otherwise.
    if let Ok(name) = env_var("TINYSERVER_CLIENT_IP_HEADER") {
        api::client_ip_header(&name)
            .map_err(|error| anyhow::anyhow!("TINYSERVER_CLIENT_IP_HEADER: {error}"))?;
    }
    // Days a dismissed or actioned abuse report is kept. A bad value stops the start: guessing
    // would either keep reports longer than the operator said or delete them sooner.
    if db::retention_days_from(
        std::env::var("TINYSERVER_REPORT_RETENTION_DAYS")
            .ok()
            .as_deref(),
    )
    .is_none()
    {
        anyhow::bail!(
            "TINYSERVER_REPORT_RETENTION_DAYS is not a whole number from {} to {}",
            db::RETENTION_MIN_DAYS,
            db::RETENTION_MAX_DAYS
        );
    }
    let url = env_var("DATABASE_URL")?;
    let bind = bind_address(std::env::var("BIND").ok().as_deref())
        .context("BIND is not a socket address")?;
    let pool_size = env_count("TINYSERVER_DB_POOL", db::POOL_DEFAULT as usize)?;
    let pool = db::runtime_pool_sized(&url, u32::try_from(pool_size).unwrap_or(u32::MAX)).await?;
    // The private half of the external sender moves out of Postgres before anything is served,
    // so a backup taken of an idle process does not hold it. A lost key stops the start.
    api::seal_external_sender(&pool)
        .await
        .map_err(|reason| anyhow::anyhow!(reason))?;
    let sign_in = sign_in().await?;
    sign_in_warnings(&pool, &sign_in).await;
    let media = media_config()?;
    let defaults = api::Limits::default();
    let limits = api::Limits {
        call_room_max: env_optional_count("TINYSERVER_CALL_ROOM_MAX")?,
        call_server_max: env_optional_count("TINYSERVER_CALL_SERVER_MAX")?,
        call_egress_kbps: media.as_ref().and_then(|config| config.egress_kbps),
        call_audio_slots: media.as_ref().map_or(defaults.call_audio_slots, |config| {
            config.offer_audio.saturating_sub(1)
        }),
        ..defaults
    };
    let live = match media {
        Some(config) => {
            let (media, events) = sfu::start(config).context("start media")?;
            tracing::info!(addr = %media.addr(), transports = ?media.transports(), "media advertised");
            api::Live::with_media(pool.clone(), limits, media, events)
        }
        None => {
            tracing::warn!("TINYSERVER_PUBLIC_IP is not set; calls have no media");
            api::Live::start(pool.clone(), limits)
        }
    };
    let app = api::app(pool.clone(), live.clone(), Some(sign_in));
    let listener = tokio::net::TcpListener::bind(bind)
        .await
        .with_context(|| format!("bind {bind}"))?;
    tracing::info!(%bind, "listening");
    let sweeper = tokio::spawn(sweep_every(pool, SWEEP_EVERY));
    let watcher = tokio::spawn(exit_if_media_fails(live.clone()));
    let served = axum_serve(listener, app, live.clone()).await;
    sweeper.abort();
    watcher.abort();
    live.close();
    if !live.closed(DRAIN).await {
        tracing::warn!(sockets = live.sockets(), "live sockets still open at exit");
    }
    served
}

/// The OIDC providers from the environment, discovered. A provider that cannot be reached is
/// tried once and then `DISCOVERY_TRIES` times more (12), 5 seconds apart and each within 20
/// seconds, since it may be starting next to this server: 320 seconds at the most
/// (`DISCOVERY_TRIES`, `DISCOVERY_PAUSE`, `PROVIDER_TIMEOUT`).
/// A wrong issuer or setting stops the start at once.
async fn sign_in() -> anyhow::Result<api::SignIn> {
    let session_days = match env_var("TINYSERVER_SESSION_MAX_DAYS") {
        Err(_) => 30,
        Ok(value) => value
            .parse::<u32>()
            .ok()
            .filter(|days| (1..=365).contains(days))
            .context("TINYSERVER_SESSION_MAX_DAYS is not a whole number from 1 to 365")?,
    };
    let public_url = env_var("TINYSERVER_PUBLIC_URL")?;
    // The relying party is the host of the public address: change the domain and every passkey
    // stops working. See docs/auth-passkeys.md.
    let name = env_var("TINYSERVER_PASSKEY_RP_NAME").unwrap_or_else(|_| "TinyComms".into());
    // Unset: the host of the public address. Set only to a domain above it, and before anyone
    // makes a passkey, since it cannot change afterwards.
    let rp_id = env_var("TINYSERVER_PASSKEY_RP_ID").ok();
    let passkeys = api::Passkeys::new(&public_url, &name, rp_id.as_deref())
        .map_err(|error| passkeys_refused(&public_url, &error.to_string()))?;
    // Without a provider configured, sign-in is built in and nothing is contacted.
    if !providers_configured() {
        let sign_in = api::SignIn::passkey_only(&public_url, session_days, passkeys)
            .map_err(|error| anyhow::anyhow!("sign-in: {error}"))?;
        tracing::info!("sign-in ready: built in, no provider");
        return Ok(sign_in);
    }
    let config = api::SignInConfig {
        public_url,
        session_days,
        providers: providers_from_env()?,
        passkeys,
    };
    let mut tries = 0;
    loop {
        match api::SignIn::discover(config.clone()).await {
            Ok(sign_in) => {
                tracing::info!(
                    providers = config.providers.len(),
                    default = %sign_in.provider_name(),
                    "sign-in providers ready"
                );
                return Ok(sign_in);
            }
            Err(error) if error.transient && tries < DISCOVERY_TRIES => {
                tries += 1;
                tracing::warn!(%error, tries, "sign-in provider not ready; trying again");
                tokio::time::sleep(DISCOVERY_PAUSE).await;
            }
            Err(error) => bail!("sign-in: {error}"),
        }
    }
}

/// Why passkeys cannot start, said so the operator can fix it. An IP address is the usual cause:
/// webauthn binds passkeys to a hostname and refuses an address.
fn passkeys_refused(public_url: &str, error: &str) -> anyhow::Error {
    let ip = url::Url::parse(public_url)
        .ok()
        .and_then(|url| url.host().map(|host| !matches!(host, url::Host::Domain(_))))
        .unwrap_or(false);
    let error = anyhow::anyhow!("{error}");
    if ip {
        error.context(
            "TINYSERVER_PUBLIC_URL must use a hostname, not an IP address, because passkeys are \
             bound to it: use http://localhost:8080 for a local server, or your domain",
        )
    } else {
        error.context("passkeys cannot use TINYSERVER_PUBLIC_URL")
    }
}

/// Warnings at start for an owner whose stored sign-in choice would turn people away. Nothing is
/// changed: the choice is the owner's, made in the client. A choice that cannot be read is only
/// logged, since every sign-in reads it again.
async fn sign_in_warnings(pool: &PgPool, sign_in: &api::SignIn) {
    let old_auth = env_var("TINYSERVER_AUTH").ok();
    if !providers_configured() {
        if old_auth.is_some() {
            tracing::warn!(
                "TINYSERVER_AUTH is no longer read: with no provider configured, members sign in with the built-in methods the owner chose"
            );
        }
        return;
    }
    let standing = match db::sign_in_standing(pool).await {
        Ok(standing) => standing,
        Err(error) => {
            tracing::warn!(%error, "sign-in choice not read at start");
            return;
        }
    };
    let provider_only = standing.sign_in_methods == db::SignInMethods::Provider;
    let provider = sign_in.provider_name();
    let ran_passkeys = matches!(old_auth.as_deref().map(str::trim), Some("both" | "passkey"));
    if ran_passkeys && provider_only {
        tracing::warn!(
            members_without_provider = standing.members_without_provider,
            "TINYSERVER_AUTH is no longer read, and you ran passkeys before: choose 'Passkeys, or \
             through {provider}' (or 'Passkeys only') in Server Settings › Privacy so passkey \
             members can keep signing in; open sessions and claim links keep working meanwhile"
        );
        return;
    }
    if old_auth.is_some() {
        tracing::warn!(
            "TINYSERVER_AUTH is no longer read: passkeys are always on, and the owner chooses how members sign in from the client"
        );
    }
    if provider_only && standing.members_without_provider > 0 {
        tracing::warn!(
            members_without_provider = standing.members_without_provider,
            "sign-in is through {provider} only, and some members have no {provider} sign-in, so \
             they cannot sign in: choose 'Passkeys, or through {provider}' (or 'Passkeys only') in \
             Server Settings › Privacy"
        );
    }
}

/// Whether the environment names an identity provider at all.
fn providers_configured() -> bool {
    env_var("TINYSERVER_OIDC_ISSUER").is_ok() || env_var("TINYSERVER_OIDC_PROVIDERS").is_ok()
}

const DISCOVERY_TRIES: u32 = 12;
const DISCOVERY_PAUSE: Duration = Duration::from_secs(5);

/// `TINYSERVER_OIDC_PROVIDERS=pocket-id,google` reads `TINYSERVER_OIDC_POCKET_ID_*` and
/// `TINYSERVER_OIDC_GOOGLE_*`, first one the default. Without it, the single provider in
/// `TINYSERVER_OIDC_*` has the id `default`.
fn providers_from_env() -> anyhow::Result<Vec<api::ProviderConfig>> {
    let Ok(list) = env_var("TINYSERVER_OIDC_PROVIDERS") else {
        return Ok(vec![provider_from_env(
            "default",
            "TINYSERVER_OIDC_",
            "TINYSERVER_OIDC_PROVIDER_NAME",
        )?]);
    };
    list.split(',')
        .map(str::trim)
        .filter(|id| !id.is_empty())
        .map(|id| {
            let id = id.to_ascii_lowercase();
            let prefix = format!(
                "TINYSERVER_OIDC_{}_",
                id.to_ascii_uppercase().replace('-', "_")
            );
            let name = format!("{prefix}NAME");
            provider_from_env(&id, &prefix, &name)
        })
        .collect()
}

fn provider_from_env(
    id: &str,
    prefix: &str,
    name_key: &str,
) -> anyhow::Result<api::ProviderConfig> {
    let key = |suffix: &str| format!("{prefix}{suffix}");
    let list = |suffix: &str| -> Vec<String> {
        env_var(&key(suffix))
            .map(|value| {
                value
                    .split(',')
                    .map(str::trim)
                    .filter(|item| !item.is_empty())
                    .map(str::to_string)
                    .collect()
            })
            .unwrap_or_default()
    };
    Ok(api::ProviderConfig {
        id: id.to_string(),
        issuer: env_var(&key("ISSUER"))?,
        client_id: env_var(&key("CLIENT_ID"))?,
        client_secret: secret_from_env(&key("CLIENT_SECRET"))?,
        private_key_pem: match env_var(&key("PRIVATE_KEY_FILE")) {
            Err(_) => None,
            Ok(path) => Some(
                std::fs::read_to_string(&path)
                    .with_context(|| format!("read {} {path}", key("PRIVATE_KEY_FILE")))?,
            ),
        },
        private_key_id: env_var(&key("PRIVATE_KEY_ID")).ok(),
        scopes: env_var(&key("SCOPES"))
            .unwrap_or_else(|_| "openid profile email".to_string())
            .split_whitespace()
            .map(str::to_string)
            .collect(),
        name: env_var(name_key).ok(),
        internal_url: env_var(&key("INTERNAL_URL")).ok(),
        groups_claim: env_var(&key("GROUPS_CLAIM")).ok(),
        admin_groups: list("ADMIN_GROUPS"),
        member_groups: list("MEMBER_GROUPS"),
        signup: signup_from_env(prefix)?,
    })
}

/// `<prefix>SIGNUP=pocket-id` lets someone with an invite make their account at the provider.
/// It needs `<prefix>POCKETID_API_KEY_FILE` (or `<prefix>POCKETID_API_KEY`); Pocket ID's API is
/// reached at `<prefix>POCKETID_INTERNAL_URL`, else the provider's internal URL, else its issuer.
/// `<prefix>POCKETID_GROUP_IDS` lists Pocket ID groups a new account joins.
fn signup_from_env(prefix: &str) -> anyhow::Result<Option<api::SignupConfig>> {
    let key = |suffix: &str| format!("{prefix}{suffix}");
    let Ok(kind) = env_var(&key("SIGNUP")) else {
        return Ok(None);
    };
    match kind.trim().to_ascii_lowercase().as_str() {
        "none" | "off" => return Ok(None),
        "pocket-id" | "pocketid" => {}
        other => bail!("{} is {other}; the only kind is pocket-id", key("SIGNUP")),
    }
    let api_key = secret_from_env(&key("POCKETID_API_KEY"))?.with_context(|| {
        format!(
            "{} is pocket-id but {} is not set",
            key("SIGNUP"),
            key("POCKETID_API_KEY_FILE")
        )
    })?;
    let group_ids = env_var(&key("POCKETID_GROUP_IDS"))
        .map(|value| {
            value
                .split(',')
                .map(str::trim)
                .filter(|id| !id.is_empty())
                .map(str::to_string)
                .collect()
        })
        .unwrap_or_default();
    Ok(Some(api::SignupConfig {
        api_url: env_var(&key("POCKETID_INTERNAL_URL")).ok(),
        api_key,
        group_ids,
    }))
}

/// `<name>_FILE`, preferred, or `<name>`. Not both. `None` when neither is set.
fn secret_from_env(name: &str) -> anyhow::Result<Option<String>> {
    let file_name = format!("{name}_FILE");
    match (env_var(name).ok(), env_var(&file_name).ok()) {
        (Some(_), Some(_)) => bail!("set {name} or {file_name}, not both"),
        (Some(secret), None) => Ok(Some(secret)),
        (None, Some(path)) => {
            let secret = std::fs::read_to_string(&path)
                .with_context(|| format!("read {file_name} {path}"))?;
            let secret = secret.trim_end().to_string();
            if secret.is_empty() {
                bail!("{file_name} {path} is empty");
            }
            Ok(Some(secret))
        }
        (None, None) => Ok(None),
    }
}

/// Media binds every interface on `TINYSERVER_MEDIA_PORT`, UDP and TCP, and advertises
/// `TINYSERVER_PUBLIC_IP` with the same port, and `TINYSERVER_LAN_IP` too when set. No public
/// address means no media. An offer may have one audio m-line per seat in a room.
/// `TINYSERVER_MEDIA_EGRESS_KBPS` caps what media uploads to everyone, in kb/s.
fn media_config() -> anyhow::Result<Option<sfu::Config>> {
    let Ok(public) = env_var("TINYSERVER_PUBLIC_IP") else {
        return Ok(None);
    };
    let public_ip: IpAddr = public
        .parse()
        .context("TINYSERVER_PUBLIC_IP is not an IP address")?;
    if !public_ip.is_ipv4() {
        bail!("TINYSERVER_PUBLIC_IP must be IPv4 for now");
    }
    let port = match env_var("TINYSERVER_MEDIA_PORT") {
        Err(_) => DEFAULT_MEDIA_PORT,
        Ok(value) => value
            .parse::<u16>()
            .ok()
            .filter(|port| *port > 0)
            .context("TINYSERVER_MEDIA_PORT is not a port number")?,
    };
    let lan_ip = match env_var("TINYSERVER_LAN_IP") {
        Err(_) => None,
        Ok(value) => {
            let lan_ip: IpAddr = value
                .parse()
                .context("TINYSERVER_LAN_IP is not an IP address")?;
            if !lan_ip.is_ipv4() {
                bail!("TINYSERVER_LAN_IP must be IPv4 for now");
            }
            Some(lan_ip).filter(|lan_ip| *lan_ip != public_ip)
        }
    };
    let bind = SocketAddr::from((Ipv4Addr::UNSPECIFIED, port));
    let mut config = sfu::Config::new(bind, public_ip);
    config.lan_ip = lan_ip;
    if let Some(offer_audio) = env_optional_count("TINYSERVER_OFFER_AUDIO")? {
        config.offer_audio = offer_audio;
    }
    config.egress_kbps = match env_var("TINYSERVER_MEDIA_EGRESS_KBPS") {
        Err(_) => None,
        Ok(value) => Some(
            value
                .parse::<u32>()
                .ok()
                .filter(|kbps| *kbps > 0)
                .context("TINYSERVER_MEDIA_EGRESS_KBPS is not a positive whole number")?,
        ),
    };
    Ok(Some(config))
}

const DEFAULT_MEDIA_PORT: u16 = 50000;

/// How often the process checks that the SFU's thread is alive.
const MEDIA_CHECK_EVERY: Duration = Duration::from_secs(1);
/// How long live sockets get to take their close frame on shutdown.
const DRAIN: Duration = Duration::from_secs(5);

const SWEEP_EVERY: Duration = Duration::from_secs(10 * 60);

/// Deletes expired sessions, invites, idempotency keys, sign-ins, one-time codes, and old
/// outbox rows. The first sweep
/// runs at start.
async fn sweep_every(pool: PgPool, period: Duration) {
    let mut ticks = tokio::time::interval(period);
    ticks.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
    loop {
        ticks.tick().await;
        match db::sweep(&pool).await {
            Ok(swept) if swept.total() > 0 => tracing::info!(
                sessions = swept.sessions,
                invites = swept.invites,
                idempotency_keys = swept.idempotency_keys,
                events = swept.events,
                logins = swept.logins,
                reports = swept.reports,
                link_archives = swept.link_archives,
                transfer_blobs = swept.transfer_blobs,
                "expired rows deleted"
            ),
            Ok(_) => {}
            Err(error) => tracing::warn!(%error, "sweep failed"),
        }
    }
}

/// Ends the process once the SFU has stopped by itself. `/health` would say 503 and every
/// call would stay down until someone noticed; the container's restart policy brings it back.
async fn exit_if_media_fails(live: api::Live) {
    let mut ticks = tokio::time::interval(MEDIA_CHECK_EVERY);
    loop {
        ticks.tick().await;
        if live.media_failed() {
            tracing::error!("media stopped by itself; exiting");
            std::process::exit(1);
        }
    }
}

/// On a signal, live sockets get `1012 restart` first, so graceful shutdown is not held open
/// by them.
async fn axum_serve(
    listener: tokio::net::TcpListener,
    app: axum::Router,
    live: api::Live,
) -> anyhow::Result<()> {
    // Connect info gives the sign-in limiter the peer it is really talking to.
    axum::serve(
        listener,
        app.into_make_service_with_connect_info::<SocketAddr>(),
    )
    .with_graceful_shutdown(async move {
        shutdown().await;
        live.close();
    })
    .await
    .context("server stopped")?;
    Ok(())
}

/// Resolves on SIGINT or SIGTERM. `docker stop` sends SIGTERM to PID 1.
async fn shutdown() {
    let interrupt = async {
        if tokio::signal::ctrl_c().await.is_err() {
            tracing::warn!("failed to listen for ctrl-c");
            std::future::pending::<()>().await;
        }
    };
    #[cfg(unix)]
    let terminate = async {
        use tokio::signal::unix::{signal, SignalKind};
        match signal(SignalKind::terminate()) {
            Ok(mut stream) => {
                stream.recv().await;
            }
            Err(error) => {
                tracing::warn!(%error, "failed to listen for SIGTERM");
                std::future::pending::<()>().await;
            }
        }
    };
    #[cfg(not(unix))]
    let terminate = std::future::pending::<()>();
    tokio::select! {
        () = interrupt => tracing::info!("interrupt received"),
        () = terminate => tracing::info!("terminate received"),
    }
}

/// An empty value counts as unset. Compose passes `${NAME:-}` through as empty.
/// A positive count from the environment, or `default` when unset.
fn env_count(name: &str, default: usize) -> anyhow::Result<usize> {
    match env_var(name) {
        Err(_) => Ok(default),
        Ok(value) => value
            .parse::<usize>()
            .ok()
            .filter(|count| *count > 0)
            .with_context(|| format!("{name} is not a positive whole number")),
    }
}

fn env_optional_count(name: &str) -> anyhow::Result<Option<usize>> {
    match env_var(name) {
        Err(_) => Ok(None),
        Ok(value) => value
            .parse::<usize>()
            .ok()
            .filter(|count| *count > 0)
            .map(Some)
            .with_context(|| format!("{name} is not a positive whole number")),
    }
}

fn env_var(name: &str) -> anyhow::Result<String> {
    std::env::var(name)
        .ok()
        .filter(|value| !value.is_empty())
        .with_context(|| format!("{name} is not set"))
}

#[cfg(test)]
mod tests {
    use super::{health, join_code, join_url, passkeys_refused, probe, probe_target};
    use std::net::SocketAddr;
    use std::thread::JoinHandle;

    /// A listener on the loopback whose thread answers the first request with `answers[0]`, the
    /// second with `answers[1]`, and so on. After an answer the connection stays open until the
    /// probe closes it, as a server keeps it that does not read `Connection: close`.
    fn listener_answering(answers: &'static [&'static [u8]]) -> (SocketAddr, JoinHandle<()>) {
        use std::io::{Read, Write};
        let listener =
            std::net::TcpListener::bind("127.0.0.1:0").expect("a listener on the loopback");
        let address = listener.local_addr().expect("the listener's address");
        let answered = std::thread::spawn(move || {
            for answer in answers {
                let (mut socket, _) = listener.accept().expect("the probe connects");
                socket.write_all(answer).expect("answer the probe");
                // Ends when the probe closes its side, which is the only end this connection has.
                let _ = socket.read_to_end(&mut Vec::new());
            }
        });
        (address, answered)
    }

    /// What a server answers `GET /health` with.
    const OK: &[u8] = b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n";
    const UNAVAILABLE: &[u8] = b"HTTP/1.1 503 Service Unavailable\r\nContent-Length: 0\r\n\r\n";
    /// A body that is not UTF-8, as a binary body is.
    const OK_THEN_BYTES: &[u8] =
        b"HTTP/1.1 200 OK\r\nContent-Type: application/octet-stream\r\nContent-Length: 2\r\n\r\n\xff\xfe";
    /// A first line that goes on for longer than the health check reads.
    const NO_LINE_BREAK: &[u8] = &[b'x'; 9000];

    #[test]
    fn an_ip_public_url_is_refused_with_what_to_use_instead() {
        for url in ["http://127.0.0.1:8080", "http://[::1]:8080"] {
            let message = format!("{:#}", passkeys_refused(url, "invalid rp id"));
            assert!(message.contains("must use a hostname"), "{message}");
            assert!(message.contains("http://localhost:8080"), "{message}");
            assert!(
                message.contains("invalid rp id"),
                "the original error is kept: {message}"
            );
        }
        let message = format!(
            "{:#}",
            passkeys_refused("https://chat.example.org", "other")
        );
        assert!(!message.contains("must use a hostname"), "{message}");
        assert!(message.contains("other"), "{message}");
    }

    #[test]
    fn owner_link_contains_the_compatible_invite_code() {
        assert_eq!(
            join_url("https://a.b/", "tok-en_1").as_deref(),
            Some("https://tinyclient.io/invite#tc1.68747470733a2f2f612e62.tok-en_1")
        );
        assert!(join_url("https://user@host", "token").is_none());
        assert!(join_url("https://host/path", "token").is_none());
        assert!(join_url("ftp://host", "token").is_none());
        assert!(join_url("https://host", "bad.token").is_none());
        assert!(join_url("http://[::1]:8080", "token").is_some());
    }

    #[test]
    fn an_owner_invite_prints_as_a_tinyclient_code() {
        // The same as tinyclient's `pack_join`: tc1, the origin in hex, the token.
        assert_eq!(
            join_code("https://a.b/", "tok-en_1").as_deref(),
            Some("tc1.68747470733a2f2f612e62.tok-en_1")
        );
        assert_eq!(join_code("  ", "t"), None);
    }

    #[test]
    fn the_health_check_reads_the_status_code_of_what_answers() {
        use std::io::{BufRead, Write};
        use std::time::Duration;
        for (status, expected) in [("200 OK", 200), ("503 Service Unavailable", 503)] {
            let listener =
                std::net::TcpListener::bind("127.0.0.1:0").expect("a listener on loopback");
            let address = listener.local_addr().expect("the listener's address");
            let answered = std::thread::spawn(move || {
                let (mut socket, _) = listener.accept().expect("the probe connects");
                // The request's headers, read line by line until the empty line that ends them.
                let mut asked = String::new();
                let mut reader = std::io::BufReader::new(&mut socket);
                loop {
                    let mut line = String::new();
                    if reader.read_line(&mut line).expect("read the request") == 0 || line == "\r\n"
                    {
                        break;
                    }
                    asked.push_str(&line);
                }
                write!(socket, "HTTP/1.1 {status}\r\nContent-Length: 0\r\n\r\n")
                    .expect("answer the probe");
                asked
            });
            assert_eq!(
                probe(address, Duration::from_secs(3)).expect("the probe reaches the listener"),
                expected,
                "{status}"
            );
            let asked = answered.join().expect("the listener's thread ends");
            assert!(asked.starts_with("GET /health HTTP/1.1\r\n"), "{asked}");
        }
    }

    #[test]
    fn the_health_check_asks_the_loopback_when_the_server_binds_every_interface() {
        let socket = |text: &str| Some(text.parse::<SocketAddr>().expect("a socket address"));
        // What deploy/compose.yml ships: every interface, port 8080.
        assert_eq!(probe_target(Some("0.0.0.0:8080")), socket("127.0.0.1:8080"));
        assert_eq!(probe_target(Some("[::]:8080")), socket("[::1]:8080"));
        // One address stays the one named, port and all.
        assert_eq!(
            probe_target(Some("192.0.2.10:9000")),
            socket("192.0.2.10:9000")
        );
        assert_eq!(probe_target(Some("[::1]:9000")), socket("[::1]:9000"));
        // Unset, or empty, is the default the server listens on.
        assert_eq!(probe_target(None), socket("127.0.0.1:8080"));
        assert_eq!(probe_target(Some("")), socket("127.0.0.1:8080"));
        // What is not a socket address is an error, not a guess.
        assert_eq!(probe_target(Some("localhost:8080")), None);
        assert_eq!(probe_target(Some("0.0.0.0")), None);
    }

    #[test]
    fn the_health_check_passes_a_200_and_names_the_503() {
        let (address, answered) = listener_answering(&[OK, UNAVAILABLE]);
        // The server says it binds every interface, as BIND does in deploy/compose.yml.
        let bind = format!("0.0.0.0:{}", address.port());
        let checked = health(Some(&bind));
        assert!(checked.is_ok(), "a 200 is healthy: {checked:?}");
        assert_eq!(
            health(Some(&bind))
                .map_err(|error| format!("{error:#}"))
                .err(),
            Some(format!("GET /health on {address} answered 503")),
            "a 503 is not healthy"
        );
        answered.join().expect("the listener's thread ends");
    }

    #[test]
    fn the_health_check_does_not_wait_for_the_end_of_the_answer() {
        use std::time::Duration;
        // A server that keeps the connection open after its answer, for the next request.
        let (address, answered) = listener_answering(&[OK]);
        assert_eq!(
            probe(address, Duration::from_secs(1)).map_err(|error| format!("{error:#}")),
            Ok(200),
            "the status line came, and is all the health check needs"
        );
        answered.join().expect("the listener's thread ends");
    }

    #[test]
    fn the_health_check_reads_a_status_line_even_when_what_follows_is_not_utf8() {
        use std::time::Duration;
        let (address, answered) = listener_answering(&[OK_THEN_BYTES]);
        assert_eq!(
            probe(address, Duration::from_secs(1)).map_err(|error| format!("{error:#}")),
            Ok(200),
            "the status line is read, and nothing after it"
        );
        answered.join().expect("the listener's thread ends");
    }

    #[test]
    fn the_health_check_gives_up_on_a_first_line_that_has_no_end() {
        use std::time::Duration;
        let (address, answered) = listener_answering(&[NO_LINE_BREAK]);
        assert_eq!(
            probe(address, Duration::from_secs(1)).map_err(|error| format!("{error:#}")),
            Err(format!(
                "GET /health on {address}: no line break in its first 8192 bytes"
            )),
            "a first line is read only up to a limit"
        );
        answered.join().expect("the listener's thread ends");
    }

    #[test]
    fn the_health_check_says_so_when_nothing_listens_yet() {
        use std::time::Duration;
        // The most common answer during a start: the port is not open yet. A listener is bound
        // and closed again, so the port was free a moment ago.
        let listener =
            std::net::TcpListener::bind("127.0.0.1:0").expect("a listener on the loopback");
        let address = listener.local_addr().expect("the listener's address");
        drop(listener);
        let refused = match probe(address, Duration::from_secs(3)) {
            Ok(status) => panic!("nothing listens there, yet the probe answered {status}"),
            Err(error) => format!("{error:#}"),
        };
        assert!(
            refused.starts_with(&format!("connect {address}")),
            "the failure says that the connect did not succeed: {refused}"
        );
    }

    #[test]
    fn the_health_check_gives_up_when_nothing_answers_in_the_time_allowed() {
        use std::time::Duration;
        // A port that takes the connection and never answers: nothing accepts on this listener.
        let listener =
            std::net::TcpListener::bind("127.0.0.1:0").expect("a listener on the loopback");
        let address = listener.local_addr().expect("the listener's address");
        assert_eq!(
            probe(address, Duration::from_secs(1)).map_err(|error| format!("{error:#}")),
            Err(format!("GET /health on {address}: no answer in 1s")),
            "a connection that is taken and not answered"
        );
    }
}

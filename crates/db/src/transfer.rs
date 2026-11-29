//! Device transfer: the session handoff a signed-in device gives a new one, and the blind
//! rendezvous relay the two talk through when they are not on the same network.
//!
//! Everything here is a call to a `SECURITY DEFINER` function from `migrations/0061`. A grant
//! code, a capability token and a session token are stored only as SHA-256. Relayed messages and
//! the blob are opaque: this crate stores and returns them, and never logs them, their length, a
//! token, a grant, a verifier or a challenge.

use std::path::PathBuf;

use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use base64::Engine;
use serde_json::json;
use sha2::{Digest, Sha256};
use sqlx::{PgPool, Postgres, Transaction};
use subtle::ConstantTimeEq;
use thiserror::Error;

use crate::community::from_sql;
use crate::messages::{message_sql, scoped, upload_dir, MessageError};
use crate::session::{new_token, open_session_in, token_digest, Origin};
use crate::{Caller, CommunityError, DbError, OpenedSession, SessionError};

/// A rendezvous id is 16 bytes.
pub const TRANSFER_ID_LEN: usize = 16;
/// The largest relayed message, decoded.
pub const TRANSFER_MESSAGE_MAX: usize = 16 * 1024;
/// Messages one rendezvous may carry.
pub const TRANSFER_MESSAGES_MAX: i32 = 32;
/// How long a rendezvous lives, in seconds.
pub const TRANSFER_TTL_SECS: i64 = 300;
/// How long a handoff grant lives, in seconds.
pub const HANDOFF_TTL_SECS: i64 = 60;
/// The longest device label, in characters.
pub const HANDOFF_LABEL_MAX: usize = 64;

/// Why a handoff was not redeemed. The API answers every one but `Disabled` the same way.
#[derive(Debug, Error)]
pub enum HandoffError {
    /// The owner turned handoff off. Any grant in flight is gone.
    #[error("handoff disabled")]
    Disabled,
    /// Unknown, used, expired, revoked, or presented with the wrong verifier.
    #[error("invalid grant")]
    InvalidGrant(HandoffReason),
    #[error(transparent)]
    Database(#[from] DbError),
}

impl From<sqlx::Error> for HandoffError {
    fn from(error: sqlx::Error) -> Self {
        Self::Database(DbError::from(error))
    }
}

/// Why a grant was refused, for the log line. Never sent to a client.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum HandoffReason {
    /// Not shaped like a grant code at all.
    Malformed,
    /// No such grant, it was used, it expired, its issuing session ended, or the person is no
    /// longer a member in good standing. The row is gone either way, so these look the same.
    Spent,
    /// The verifier was malformed or does not match the challenge.
    Verifier,
}

impl HandoffReason {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Malformed => "malformed",
            Self::Spent => "spent",
            Self::Verifier => "verifier",
        }
    }
}

/// A new handoff grant: the code, shown once, and when it expires.
pub struct HandoffIssued {
    pub grant_code: String,
    pub expires_at: String,
}

/// A redeemed handoff: the new session, when it ends, and the label the issuing device gave.
pub struct HandoffRedeemed {
    pub opened: OpenedSession,
    pub expires_at: String,
}

/// One relayed message. `sender` is the label the client gave it, `old` or `new`.
#[derive(Debug, Clone)]
pub struct TransferMessage {
    pub seq: i32,
    pub sender: String,
    pub body: Vec<u8>,
}

/// A stored blob: its file name under `{upload_dir}/transfer/` and its length.
#[derive(Debug, Clone)]
pub struct TransferBlob {
    pub name: String,
    pub bytes: u64,
}

/// A new rendezvous: its id and token, shown once, when it expires, and the token hashes of the
/// person's earlier rendezvous it replaced, so their waiting readers can be woken.
pub struct Rendezvous {
    pub id: [u8; TRANSFER_ID_LEN],
    pub token: String,
    pub expires_at: String,
    pub replaced: Vec<[u8; 32]>,
}

/// A device label as it is stored: control characters dropped, trimmed, at most 64 characters.
pub fn handoff_label(raw: &str) -> String {
    let cleaned: String = raw.chars().filter(|c| !c.is_control()).collect();
    let cut: String = cleaned.trim().chars().take(HANDOFF_LABEL_MAX).collect();
    cut.trim_end().to_string()
}

/// A PKCE verifier as handoff takes it: 32 to 128 characters from the RFC 7636 unreserved set.
pub fn handoff_verifier_shaped(verifier: &str) -> bool {
    (32..=128).contains(&verifier.len())
        && verifier
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'.' | b'_' | b'~'))
}

/// A 32-byte value written as base64url without padding: 43 characters. Grant codes and
/// capability tokens are this shape.
fn secret_shaped(text: &str) -> bool {
    text.len() == 43
        && text
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || byte == b'-' || byte == b'_')
        && URL_SAFE_NO_PAD
            .decode(text)
            .is_ok_and(|raw| raw.len() == 32)
}

/// The SHA-256 a capability token is stored as, or `None` for text that is not a token.
pub fn transfer_token_hash(token: &str) -> Option<[u8; 32]> {
    secret_shaped(token).then(|| token_digest(token))
}

/// Whether `SHA-256(verifier)` is `challenge`, compared in constant time.
fn verifier_matches(verifier: &str, challenge: &[u8]) -> bool {
    let computed = Sha256::digest(verifier.as_bytes());
    computed.len() == challenge.len() && bool::from(computed.as_slice().ct_eq(challenge))
}

/// Where blobs live: `{upload_dir}/transfer`. The media routes read only `{upload_dir}/{uuid}`,
/// so nothing in here is reachable through them, and the scanner never sees these bytes.
pub fn transfer_dir() -> PathBuf {
    PathBuf::from(upload_dir()).join("transfer")
}

/// The path of a blob, or `None` for a name that is not 64 lowercase hex characters.
pub fn transfer_blob_path(name: &str) -> Option<PathBuf> {
    name_ok(name).then(|| transfer_dir().join(name))
}

/// The path a blob is written to before it is complete.
pub fn transfer_blob_part(name: &str) -> Option<PathBuf> {
    name_ok(name).then(|| transfer_dir().join(format!("{name}.part")))
}

fn name_ok(name: &str) -> bool {
    name.len() == 64
        && name
            .bytes()
            .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
}

/// Deletes a blob and any partial copy of it. A missing file is not an error.
pub fn remove_transfer_blob(name: &str) {
    for path in [transfer_blob_path(name), transfer_blob_part(name)]
        .into_iter()
        .flatten()
    {
        let _ = std::fs::remove_file(path);
    }
}

pub(crate) fn remove_transfer_blobs(names: &[String]) {
    for name in names {
        remove_transfer_blob(name);
    }
}

fn hash_array(hashes: Vec<Vec<u8>>) -> Vec<[u8; 32]> {
    hashes
        .into_iter()
        .filter_map(|hash| hash.try_into().ok())
        .collect()
}

// ---- session handoff ---------------------------------------------------------------------------

/// Whether the owner allows handoff, for `GET /v1/capabilities`.
pub async fn device_handoff_enabled(pool: &PgPool) -> Result<bool, DbError> {
    let enabled: bool = sqlx::query_scalar("SELECT app_device_handoff_enabled()")
        .fetch_one(pool)
        .await?;
    Ok(enabled)
}

/// A grant for the caller, issued by their session `session_token`, bound to `pkce_challenge`
/// (the raw 32 bytes of SHA-256 of the new device's verifier). Audited with the label only.
pub async fn create_device_handoff(
    pool: &PgPool,
    caller: &Caller,
    session_token: &str,
    pkce_challenge: &[u8],
    device_label: &str,
) -> Result<HandoffIssued, MessageError> {
    if pkce_challenge.len() != 32 {
        return Err(MessageError::Invalid);
    }
    let grant_code = new_token();
    let label = handoff_label(device_label);
    let mut tx = scoped(pool, caller).await?;
    let expires_at: String = sqlx::query_scalar("SELECT app_device_handoff_create($1, $2, $3, $4)")
        .bind(token_digest(&grant_code).as_slice())
        .bind(token_digest(session_token).as_slice())
        .bind(pkce_challenge)
        .bind(&label)
        .fetch_one(&mut *tx)
        .await
        .map_err(message_sql)?;
    tx.commit().await.map_err(message_sql)?;
    Ok(HandoffIssued {
        grant_code,
        expires_at,
    })
}

type RedeemRow = (
    String,
    Option<String>,
    Option<Vec<u8>>,
    Option<String>,
    Option<String>,
);

/// Trades a grant and the new device's verifier for a fresh session that lasts `session_days`,
/// independent of the issuing one. The grant is spent by the first try, right or wrong. Audited
/// as `session.handoff_redeemed`, and the person's other devices hear `session.handoff_added`.
pub async fn redeem_device_handoff(
    pool: &PgPool,
    grant_code: &str,
    verifier: &str,
    session_days: u32,
) -> Result<HandoffRedeemed, HandoffError> {
    if !secret_shaped(grant_code) {
        return Err(HandoffError::InvalidGrant(HandoffReason::Malformed));
    }
    let mut tx = pool.begin().await?;
    let (status, user_id, challenge, label, issuer): RedeemRow = sqlx::query_as(
        "SELECT r_status, r_user_id::text, r_pkce_challenge, r_device_label, r_issuer
         FROM app_device_handoff_redeem($1)",
    )
    .bind(token_digest(grant_code).as_slice())
    .fetch_one(&mut *tx)
    .await?;
    let refused = match (status.as_str(), &user_id, &challenge) {
        ("disabled", _, _) => Some(HandoffError::Disabled),
        ("ok", Some(_), Some(challenge)) => {
            if handoff_verifier_shaped(verifier) && verifier_matches(verifier, challenge) {
                None
            } else {
                Some(HandoffError::InvalidGrant(HandoffReason::Verifier))
            }
        }
        _ => Some(HandoffError::InvalidGrant(HandoffReason::Spent)),
    };
    if let Some(refused) = refused {
        // Commit, so the grant stays spent.
        tx.commit().await?;
        return Err(refused);
    }
    let user_id = user_id.unwrap_or_default();
    let label = label.unwrap_or_default();
    let origin = Origin {
        issuer: issuer.as_deref(),
        sid: None,
        days: session_days,
    };
    let opened = match open_session_in(&mut tx, &user_id, origin).await {
        Ok(opened) => opened,
        Err(SessionError::Unauthorized) => {
            tx.commit().await?;
            return Err(HandoffError::InvalidGrant(HandoffReason::Spent));
        }
        Err(SessionError::Database(error)) => return Err(HandoffError::Database(error)),
    };
    let (expires_at, created_at): (String, String) = sqlx::query_as(
        "SELECT app_stamp(expires_at), app_stamp(created_at) FROM sessions WHERE token_hash = $1",
    )
    .bind(token_digest(&opened.token).as_slice())
    .fetch_one(&mut *tx)
    .await?;
    // The person redeeming is the actor, as with any sign-in.
    sqlx::query("SELECT set_config('app.user_id', $1, true)")
        .bind(&user_id)
        .execute(&mut *tx)
        .await?;
    sqlx::query("SELECT app_audit('session.handoff_redeemed', 'session', $1, NULL, NULL)")
        .bind(json!({ "device_label": label }))
        .execute(&mut *tx)
        .await?;
    crate::outbox::emit_to(
        &mut tx,
        "session.handoff_added",
        json!({ "device_label": label, "created_at": created_at }),
        std::slice::from_ref(&user_id),
    )
    .await
    .map_err(community_db)?;
    tx.commit().await?;
    Ok(HandoffRedeemed { opened, expires_at })
}

fn community_db(error: CommunityError) -> HandoffError {
    match error {
        CommunityError::Database(error) => HandoffError::Database(error),
        other => HandoffError::Database(DbError::Sql(sqlx::Error::Protocol(other.to_string()))),
    }
}

// ---- the rendezvous relay ----------------------------------------------------------------------

/// Opens a rendezvous for the caller. Any earlier one of theirs is deleted with its blob.
pub async fn create_rendezvous(pool: &PgPool, caller: &Caller) -> Result<Rendezvous, MessageError> {
    let mut id = [0u8; TRANSFER_ID_LEN];
    getrandom::fill(&mut id).map_err(|_| MessageError::Unavailable)?;
    let token = new_token();
    let mut tx = scoped(pool, caller).await?;
    let (expires_at, hashes, blobs): (String, Vec<Vec<u8>>, Vec<String>) = sqlx::query_as(
        "SELECT r_expires, r_gone_hashes, r_gone_blobs FROM app_transfer_rendezvous_create($1, $2)",
    )
    .bind(id.as_slice())
    .bind(token_digest(&token).as_slice())
    .fetch_one(&mut *tx)
    .await
    .map_err(message_sql)?;
    tx.commit().await.map_err(message_sql)?;
    remove_transfer_blobs(&blobs);
    Ok(Rendezvous {
        id,
        token,
        expires_at,
        replaced: hash_array(hashes),
    })
}

/// Stores one message in the rendezvous a token names. Returns its number.
pub async fn post_transfer_message(
    pool: &PgPool,
    token_hash: &[u8; 32],
    sender: &str,
    body: &[u8],
) -> Result<i32, MessageError> {
    let mut tx = pool.begin().await.map_err(message_sql)?;
    let seq: i32 = sqlx::query_scalar("SELECT app_transfer_rendezvous_post($1, $2, $3)")
        .bind(token_hash.as_slice())
        .bind(sender)
        .bind(body)
        .fetch_one(&mut *tx)
        .await
        .map_err(message_sql)?;
    tx.commit().await.map_err(message_sql)?;
    Ok(seq)
}

/// The messages after `after`, in order. `not found` once the rendezvous expired or went.
pub async fn transfer_messages(
    pool: &PgPool,
    token_hash: &[u8; 32],
    after: i32,
) -> Result<Vec<TransferMessage>, MessageError> {
    let rows: Vec<(i32, String, Vec<u8>)> = sqlx::query_as(
        "SELECT r_seq, r_sender, r_body FROM app_transfer_rendezvous_messages($1, $2)",
    )
    .bind(token_hash.as_slice())
    .bind(after)
    .fetch_all(pool)
    .await
    .map_err(message_sql)?;
    Ok(rows
        .into_iter()
        .map(|(seq, sender, body)| TransferMessage { seq, sender, body })
        .collect())
}

/// Deletes the rendezvous a token names, expired or not, with its messages and blob. Returns
/// whether there was one.
pub async fn delete_transfer_by_token(
    pool: &PgPool,
    token_hash: &[u8; 32],
) -> Result<bool, MessageError> {
    let rows: Vec<Option<String>> =
        sqlx::query_scalar("SELECT r_blob FROM app_transfer_rendezvous_delete_token($1)")
            .bind(token_hash.as_slice())
            .fetch_all(pool)
            .await
            .map_err(message_sql)?;
    for name in rows.iter().flatten() {
        remove_transfer_blob(name);
    }
    Ok(!rows.is_empty())
}

/// Deletes the caller's own rendezvous by its id. Returns its token hash, to wake its readers, or
/// `None` when there was none of theirs.
pub async fn delete_transfer_by_id(
    pool: &PgPool,
    caller: &Caller,
    id: &[u8],
) -> Result<Option<[u8; 32]>, MessageError> {
    if id.len() != TRANSFER_ID_LEN {
        return Ok(None);
    }
    let mut tx = scoped(pool, caller).await?;
    let row: Option<(Vec<u8>, Option<String>)> =
        sqlx::query_as("SELECT r_token_hash, r_blob FROM app_transfer_rendezvous_delete_id($1)")
            .bind(id)
            .fetch_optional(&mut *tx)
            .await
            .map_err(message_sql)?;
    tx.commit().await.map_err(message_sql)?;
    let Some((hash, blob)) = row else {
        return Ok(None);
    };
    if let Some(blob) = blob {
        remove_transfer_blob(&blob);
    }
    Ok(hash.try_into().ok())
}

/// Claims the rendezvous's one blob under `name`, for `bytes` bytes.
pub async fn begin_transfer_blob(
    pool: &PgPool,
    token_hash: &[u8; 32],
    name: &str,
    bytes: u64,
) -> Result<(), MessageError> {
    let bytes = i64::try_from(bytes).map_err(|_| MessageError::TooLarge)?;
    let mut tx = pool.begin().await.map_err(message_sql)?;
    sqlx::query("SELECT app_transfer_rendezvous_blob_begin($1, $2, $3)")
        .bind(token_hash.as_slice())
        .bind(name)
        .bind(bytes)
        .execute(&mut *tx)
        .await
        .map_err(message_sql)?;
    tx.commit().await.map_err(message_sql)?;
    Ok(())
}

/// Gives up an upload that did not finish, and deletes what was written of it.
pub async fn abort_transfer_blob(
    pool: &PgPool,
    token_hash: &[u8; 32],
    name: &str,
) -> Result<(), MessageError> {
    remove_transfer_blob(name);
    sqlx::query("SELECT app_transfer_rendezvous_blob_abort($1, $2)")
        .bind(token_hash.as_slice())
        .bind(name)
        .execute(pool)
        .await
        .map_err(message_sql)?;
    Ok(())
}

/// Marks a complete upload ready. `not found`, with the file deleted, when the rendezvous went
/// while it was being written.
pub async fn finish_transfer_blob(
    pool: &PgPool,
    token_hash: &[u8; 32],
    name: &str,
) -> Result<(), MessageError> {
    let done: bool = sqlx::query_scalar("SELECT app_transfer_rendezvous_blob_done($1, $2)")
        .bind(token_hash.as_slice())
        .bind(name)
        .fetch_one(pool)
        .await
        .map_err(message_sql)?;
    if done {
        Ok(())
    } else {
        remove_transfer_blob(name);
        Err(MessageError::NotFound)
    }
}

/// The rendezvous's stored blob, while the rendezvous lives.
pub async fn transfer_blob(
    pool: &PgPool,
    token_hash: &[u8; 32],
) -> Result<TransferBlob, MessageError> {
    let (name, bytes): (String, i64) =
        sqlx::query_as("SELECT r_name, r_bytes FROM app_transfer_rendezvous_blob_get($1)")
            .bind(token_hash.as_slice())
            .fetch_one(pool)
            .await
            .map_err(message_sql)?;
    let bytes = u64::try_from(bytes).map_err(|_| MessageError::NotFound)?;
    Ok(TransferBlob { name, bytes })
}

/// Ends everything in flight for `user_id` inside the caller's transaction: their handoff grants
/// and their rendezvous. Returns the blob file names, which the caller deletes after it commits.
pub(crate) async fn revoke_user_transfers(
    tx: &mut Transaction<'_, Postgres>,
    user_id: &str,
) -> Result<Vec<String>, CommunityError> {
    let names: Vec<String> = sqlx::query_scalar("SELECT app_transfer_revoke_user($1::uuid)")
        .bind(user_id)
        .fetch_all(&mut **tx)
        .await
        .map_err(from_sql)?;
    Ok(names)
}

/// What the periodic sweep does for transfers: deletes expired grants and rendezvous, and their
/// blobs, then any blob file no row names. Also run when a rendezvous is opened. Returns how many
/// blob files went.
pub async fn sweep_transfers(pool: &PgPool) -> Result<i64, DbError> {
    let expired: Vec<Option<String>> = sqlx::query_scalar("SELECT app_transfer_sweep()")
        .fetch_all(pool)
        .await?;
    let mut removed = 0i64;
    for name in expired.iter().flatten() {
        remove_transfer_blob(name);
        removed += 1;
    }
    // The directory is listed before the names are read. A file is made only after its row
    // names it, so a file seen here whose name is not in the list has no row.
    let Ok(entries) = std::fs::read_dir(transfer_dir()) else {
        return Ok(removed);
    };
    let files: Vec<(PathBuf, String)> = entries
        .flatten()
        .filter_map(|entry| {
            let name = entry.file_name().to_str()?.to_string();
            Some((entry.path(), name))
        })
        .collect();
    let live: Vec<String> = sqlx::query_scalar("SELECT app_transfer_rendezvous_blob_names()")
        .fetch_all(pool)
        .await?;
    for (path, file) in files {
        let base = file.strip_suffix(".part").unwrap_or(&file);
        if !live.iter().any(|name| name == base) && std::fs::remove_file(&path).is_ok() {
            removed += 1;
        }
    }
    Ok(removed)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_label_is_trimmed_cleaned_and_capped() {
        assert_eq!(handoff_label("  MacBook Pro  "), "MacBook Pro");
        assert_eq!(handoff_label("Pixel\u{7}\n 9"), "Pixel 9");
        assert_eq!(handoff_label(""), "");
        assert_eq!(handoff_label(&"é".repeat(100)).chars().count(), 64);
        assert_eq!(
            handoff_label(&format!("{} x", "a".repeat(63))),
            "a".repeat(63)
        );
    }

    #[test]
    fn verifiers_are_32_to_128_unreserved_characters() {
        assert!(handoff_verifier_shaped(&"a".repeat(32)));
        assert!(handoff_verifier_shaped(&"a~._-".repeat(25)));
        assert!(handoff_verifier_shaped(&"Z".repeat(128)));
        assert!(!handoff_verifier_shaped(&"a".repeat(31)));
        assert!(!handoff_verifier_shaped(&"a".repeat(129)));
        assert!(!handoff_verifier_shaped(&format!("{}+", "a".repeat(40))));
        assert!(!handoff_verifier_shaped(""));
    }

    #[test]
    fn the_verifier_is_checked_against_the_raw_challenge() {
        let verifier = "dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk";
        let challenge = Sha256::digest(verifier.as_bytes());
        assert!(verifier_matches(verifier, &challenge));
        let mut wrong = challenge.to_vec();
        wrong[31] ^= 1;
        assert!(!verifier_matches(verifier, &wrong));
        assert!(!verifier_matches(verifier, &challenge[..31]));
        assert!(!verifier_matches(verifier, &[]));
    }

    #[test]
    fn tokens_are_32_bytes_of_base64url() {
        let token = new_token();
        assert_eq!(transfer_token_hash(&token), Some(token_digest(&token)));
        assert!(transfer_token_hash(&"A".repeat(43)).is_some());
        // Padding, the standard alphabet, the wrong length, and a rendezvous id are no token.
        assert!(transfer_token_hash(&format!("{}=", "A".repeat(43))).is_none());
        assert!(transfer_token_hash(&format!("{}+", "A".repeat(42))).is_none());
        assert!(transfer_token_hash(&"A".repeat(42)).is_none());
        assert!(transfer_token_hash("AAAAAAAAAAAAAAAAAAAAAA").is_none());
        assert!(transfer_token_hash("").is_none());
    }

    #[test]
    fn blob_names_are_64_lowercase_hex() {
        let name = "0123456789abcdef".repeat(4);
        assert!(transfer_blob_path(&name).is_some_and(|path| path.ends_with(&name)));
        assert!(
            transfer_blob_part(&name).is_some_and(|path| path.to_string_lossy().ends_with(".part"))
        );
        assert!(transfer_blob_path(&name.to_uppercase()).is_none());
        assert!(transfer_blob_path("../etc/passwd").is_none());
        assert!(transfer_blob_path(&name[..63]).is_none());
        assert!(transfer_dir().ends_with("transfer"));
    }
}

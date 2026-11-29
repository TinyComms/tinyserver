//! Device transfer: moving Tiny from a device a person has to a new one. The design is
//! `docs/superpowers/specs/2026-11-29-device-transfer-design.md`.
//!
//! Session handoff: a signed-in device asks for a grant (`POST /v1/auth/device-handoff`) bound to
//! the PKCE challenge of a verifier only the new device holds; the new device trades both for its
//! own session (`POST /v1/auth/device-handoff/redeem`). The grant lives 60 seconds and is spent by
//! the first try, right or wrong. Every refusal of a grant is the same `401 invalid_grant`.
//!
//! The rendezvous relay: a member opens a mailbox (`POST /v1/transfer/rendezvous`) that lives 5
//! minutes. The new device, with no session, reaches it by the 256-bit capability token in the
//! path. Up to 32 sealed messages and one sealed blob pass through; the server cannot read them.
//! A token that is unknown, expired or deleted is `404`, the same in every case, and a client
//! that gets too many tokens wrong is told to slow down.
//!
//! Nothing here logs a token, a grant, a verifier, a challenge, a mailbox id, a message, the blob,
//! or the length of any of them. The route templates on the request span name `{token}`, never
//! its value.

use std::collections::{HashMap, VecDeque};
use std::net::SocketAddr;
use std::sync::{Arc, Mutex, MutexGuard};
use std::time::{Duration, Instant};

use axum::body::Body;
use axum::extract::rejection::JsonRejection;
use axum::extract::{ConnectInfo, DefaultBodyLimit, Path, Query, State};
use axum::http::{header, HeaderMap, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::routing::{delete, get, post};
use axum::{Extension, Json, Router};
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use base64::Engine;
use db::{
    HandoffError, PgPool, HANDOFF_TTL_SECS, TRANSFER_ID_LEN, TRANSFER_MESSAGE_MAX,
    TRANSFER_TTL_SECS,
};
use serde::Deserialize;
use serde_json::{json, Value};
use tokio::sync::Notify;

use crate::e2ee_text::mls::{self, Refused};
use crate::e2ee_text::Limiter;
use crate::messages::{lift, member, Error};
use crate::session::Current;

/// Grants one person may ask for: 5 a minute.
const HANDOFF_BURST: f64 = 5.0;
const HANDOFF_REFILL_PER_SEC: f64 = 5.0 / 60.0;
/// Rendezvous one person may open: 3 a minute. The database keeps one open per person.
const RENDEZVOUS_BURST: f64 = 3.0;
const RENDEZVOUS_REFILL_PER_SEC: f64 = 3.0 / 60.0;
/// Messages one rendezvous may take at once, and one more back each second. It holds 32 at most.
const POST_BURST: f64 = 32.0;
const POST_REFILL_PER_SEC: f64 = 1.0;
/// Tokens one client may get wrong in a minute before every capability request it makes is
/// `slow_down` for the rest of that minute.
const MISSES_PER_MINUTE: usize = 20;
const MISS_WINDOW: Duration = Duration::from_secs(60);
/// The longest a read waits for a message.
const WAIT_MAX_SECS: u64 = 25;
/// Reads that may wait on one rendezvous at once: one per device. Past it, a read answers at once.
const WAITERS_PER_RENDEZVOUS: usize = 2;
/// A waiting read looks again this often, even with no wake-up, so it sees an expiry.
const RECHECK: Duration = Duration::from_secs(2);
/// A message body: 16 KiB as base64, and the fields around it.
const MESSAGE_BODY: usize = 24 * 1024;

/// How long a session made by a redeemed grant lasts: `TINYSERVER_SESSION_MAX_DAYS`, as for any
/// sign-in.
#[derive(Clone, Copy)]
pub(crate) struct SessionDays(pub u32);

/// What the transfer routes share: their limits, the tokens each client got wrong, and a wake-up
/// per rendezvous for reads that wait.
pub(crate) struct Transfers {
    handoff: Limiter,
    create: Limiter,
    post: Limiter,
    misses: Mutex<HashMap<String, VecDeque<Instant>>>,
    wakers: Mutex<HashMap<[u8; 32], Arc<Notify>>>,
    waiting: Mutex<HashMap<[u8; 32], usize>>,
}

impl Default for Transfers {
    fn default() -> Self {
        Self {
            handoff: Limiter::new(HANDOFF_BURST, HANDOFF_REFILL_PER_SEC),
            create: Limiter::new(RENDEZVOUS_BURST, RENDEZVOUS_REFILL_PER_SEC),
            post: Limiter::new(POST_BURST, POST_REFILL_PER_SEC),
            misses: Mutex::new(HashMap::new()),
            wakers: Mutex::new(HashMap::new()),
            waiting: Mutex::new(HashMap::new()),
        }
    }
}

fn locked<T>(mutex: &Mutex<T>) -> MutexGuard<'_, T> {
    mutex.lock().unwrap_or_else(|poison| poison.into_inner())
}

impl Transfers {
    /// Whether this client has got too many tokens wrong in the last minute.
    fn blocked(&self, client: &str, now: Instant) -> bool {
        let mut misses = locked(&self.misses);
        let Some(hits) = misses.get_mut(client) else {
            return false;
        };
        while hits
            .front()
            .is_some_and(|hit| now.saturating_duration_since(*hit) >= MISS_WINDOW)
        {
            hits.pop_front();
        }
        if hits.is_empty() {
            misses.remove(client);
            return false;
        }
        hits.len() >= MISSES_PER_MINUTE
    }

    /// Counts one wrong token against this client.
    fn missed(&self, client: &str, now: Instant) {
        let mut misses = locked(&self.misses);
        if misses.len() > 4096 {
            misses.retain(|_, hits| {
                hits.back()
                    .is_some_and(|hit| now.saturating_duration_since(*hit) < MISS_WINDOW)
            });
        }
        let hits = misses.entry(client.to_string()).or_default();
        hits.push_back(now);
        while hits.len() > MISSES_PER_MINUTE {
            hits.pop_front();
        }
    }

    fn waker(&self, hash: &[u8; 32]) -> Arc<Notify> {
        locked(&self.wakers).entry(*hash).or_default().clone()
    }

    /// Drops the wake-up of a rendezvous once no read holds it.
    fn release(&self, hash: &[u8; 32], waker: Arc<Notify>) {
        let mut wakers = locked(&self.wakers);
        drop(waker);
        if wakers
            .get(hash)
            .is_some_and(|held| Arc::strong_count(held) == 1)
        {
            wakers.remove(hash);
        }
    }

    fn wake(&self, hash: &[u8; 32]) {
        if let Some(waker) = locked(&self.wakers).get(hash) {
            waker.notify_waiters();
        }
    }

    /// A place among the rendezvous's waiting reads, or `None` when both are taken.
    fn wait_slot<'a>(&'a self, hash: &[u8; 32]) -> Option<WaitSlot<'a>> {
        let mut waiting = locked(&self.waiting);
        let count = waiting.entry(*hash).or_default();
        if *count >= WAITERS_PER_RENDEZVOUS {
            return None;
        }
        *count += 1;
        Some(WaitSlot {
            transfers: self,
            hash: *hash,
        })
    }
}

struct WaitSlot<'a> {
    transfers: &'a Transfers,
    hash: [u8; 32],
}

impl Drop for WaitSlot<'_> {
    fn drop(&mut self) {
        let mut waiting = locked(&self.transfers.waiting);
        if let Some(count) = waiting.get_mut(&self.hash) {
            *count = count.saturating_sub(1);
            if *count == 0 {
                waiting.remove(&self.hash);
            }
        }
    }
}

pub fn routes(session_days: u32) -> Router<PgPool> {
    Router::new()
        .route("/v1/auth/device-handoff", post(issue_handoff))
        .route("/v1/auth/device-handoff/redeem", post(redeem_handoff))
        .route("/v1/transfer/rendezvous", post(open_rendezvous))
        .route("/v1/transfer/{token}", delete(close_rendezvous))
        .route(
            "/v1/transfer/{token}/messages",
            get(messages)
                .post(post_message)
                .layer(DefaultBodyLimit::max(MESSAGE_BODY)),
        )
        // The body is read as a stream, so the 8 KiB default never applies; the cap is the
        // server's `e2ee_link_archive_max`, checked against Content-Length and while reading.
        .route("/v1/transfer/{token}/blob", get(blob).put(put_blob))
        .layer(Extension(SessionDays(session_days)))
}

/// A rendezvous id as the client writes it: 16 bytes, base64url without padding.
fn rendezvous_id(text: &str) -> Option<[u8; TRANSFER_ID_LEN]> {
    if text.len() != 22 {
        return None;
    }
    URL_SAFE_NO_PAD.decode(text).ok()?.try_into().ok()
}

/// Logs a refusal: the route and a fixed reason. A wrong token is common and harmless, so it is a
/// `debug`; anything else is a `warn`.
fn failed(route: &'static str, error: &Error) {
    let reason = crate::messages::message_reason(error);
    if matches!(error, Error::NotFound) {
        tracing::debug!(route, reason, "transfer refused");
    } else {
        tracing::warn!(route, reason, "transfer failed");
    }
}

fn allow(limiter: &Limiter, key: &str) -> Result<(), Error> {
    if limiter.take(key, Instant::now()) {
        Ok(())
    } else {
        Err(Error::SlowDown)
    }
}

/// The client a capability request came from, as the sign-in limits count it.
fn client(headers: &HeaderMap, peer: Option<Extension<ConnectInfo<SocketAddr>>>) -> String {
    let peer = peer.map(|Extension(ConnectInfo(address))| address.ip());
    crate::limit::client_key(headers, peer)
}

/// The rendezvous a capability token names, as the hash it is stored under. A client that got
/// too many wrong is refused before the token is looked at.
fn capability(transfers: &Transfers, client: &str, token: &str) -> Result<[u8; 32], Error> {
    let now = Instant::now();
    if transfers.blocked(client, now) {
        return Err(Error::SlowDown);
    }
    db::transfer_token_hash(token).ok_or_else(|| {
        transfers.missed(client, now);
        Error::NotFound
    })
}

/// Counts a `404` against the client, so scanning for tokens runs into `slow_down`.
fn count_miss<T>(
    transfers: &Transfers,
    client: &str,
    result: Result<T, Error>,
) -> Result<T, Error> {
    if matches!(result, Err(Error::NotFound)) {
        transfers.missed(client, Instant::now());
    }
    result
}

/// A 16-byte key for a rendezvous's limiter bucket. Not the token, and not reversible to it.
fn bucket(hash: &[u8; 32]) -> String {
    URL_SAFE_NO_PAD.encode(&hash[..16])
}

// ---- session handoff ---------------------------------------------------------------------------

#[derive(Deserialize)]
struct IssueBody {
    /// base64url of the raw 32 bytes of SHA-256(verifier).
    pkce_challenge: String,
    #[serde(default)]
    device_label: Option<String>,
}

async fn issue_handoff(
    State(pool): State<PgPool>,
    Extension(transfers): Extension<Arc<Transfers>>,
    headers: HeaderMap,
    body: Result<Json<IssueBody>, JsonRejection>,
) -> Result<(StatusCode, Json<Value>), Error> {
    let caller = member(&pool, &headers).await?;
    let result = async {
        if caller.role == "bot" {
            return Err(Error::Forbidden);
        }
        let token = crate::session::bearer(&headers).ok_or(Error::Unauthorized)?;
        let Json(body) = body.map_err(|_| Error::Invalid)?;
        if !db::pkce_challenge_shaped(&body.pkce_challenge) {
            return Err(Error::Invalid);
        }
        let challenge = URL_SAFE_NO_PAD
            .decode(&body.pkce_challenge)
            .map_err(|_| Error::Invalid)?;
        // Counted only for a request that would make a grant.
        allow(&transfers.handoff, &caller.user_id)?;
        let label = body.device_label.unwrap_or_default();
        let issued = db::create_device_handoff(&pool, &caller, token, &challenge, &label)
            .await
            .map_err(lift)?;
        Ok(json!({
            "grant_code": issued.grant_code,
            "expires_in": HANDOFF_TTL_SECS,
            "expires_at": issued.expires_at,
        }))
    }
    .await;
    match result {
        Ok(value) => {
            tracing::info!(user_id = %caller.user_id, "device handoff issued");
            Ok((StatusCode::CREATED, Json(value)))
        }
        Err(error) => {
            let reason = crate::messages::message_reason(&error);
            tracing::warn!(user_id = %caller.user_id, reason, "device handoff refused");
            Err(error)
        }
    }
}

#[derive(Deserialize)]
struct RedeemBody {
    grant_code: String,
    pkce_verifier: String,
}

/// A refused redemption. Every grant problem is the same answer, so a guess learns nothing.
enum RedeemError {
    InvalidGrant,
    Disabled,
    Unavailable,
}

impl IntoResponse for RedeemError {
    fn into_response(self) -> Response {
        let (status, error) = match self {
            Self::InvalidGrant => (StatusCode::UNAUTHORIZED, "invalid_grant"),
            Self::Disabled => (StatusCode::FORBIDDEN, "handoff_disabled"),
            Self::Unavailable => (StatusCode::INTERNAL_SERVER_ERROR, "unavailable"),
        };
        (status, Json(json!({ "error": error }))).into_response()
    }
}

async fn redeem_handoff(
    State(pool): State<PgPool>,
    Extension(SessionDays(days)): Extension<SessionDays>,
    body: Result<Json<RedeemBody>, JsonRejection>,
) -> Result<Json<Value>, RedeemError> {
    let Json(body) = body.map_err(|_| {
        tracing::warn!(reason = "bad_json", "device handoff grant refused");
        RedeemError::InvalidGrant
    })?;
    let redeemed = db::redeem_device_handoff(&pool, &body.grant_code, &body.pkce_verifier, days)
        .await
        .map_err(|error| match error {
            HandoffError::Disabled => {
                tracing::warn!(reason = "handoff_disabled", "device handoff grant refused");
                RedeemError::Disabled
            }
            HandoffError::InvalidGrant(reason) => {
                tracing::warn!(reason = reason.as_str(), "device handoff grant refused");
                RedeemError::InvalidGrant
            }
            HandoffError::Database(error) => {
                tracing::warn!(%error, "device handoff not redeemed");
                RedeemError::Unavailable
            }
        })?;
    let identity = redeemed.opened.identity;
    tracing::info!(user_id = %identity.user_id, "session opened by device handoff");
    // The shape of `POST /v1/auth/token`, with when the session ends and the person as `/v1/me`
    // describes them.
    let body = json!({
        "token": redeemed.opened.token,
        "expires_at": redeemed.expires_at,
        "user_id": identity.user_id,
        "email": identity.email,
        "display_name": identity.display_name,
        "role": identity.role,
        "user": Current::from(identity),
    });
    Ok(Json(body))
}

// ---- the rendezvous relay ----------------------------------------------------------------------

async fn open_rendezvous(
    State(pool): State<PgPool>,
    Extension(transfers): Extension<Arc<Transfers>>,
    headers: HeaderMap,
) -> Result<(StatusCode, Json<Value>), Error> {
    let caller = member(&pool, &headers).await?;
    let result = async {
        allow(&transfers.create, &caller.user_id)?;
        // Opening one is when expired ones are cleared too, besides the periodic sweep.
        if let Err(error) = db::sweep_transfers(&pool).await {
            tracing::warn!(%error, "transfer sweep failed");
        }
        let made = db::create_rendezvous(&pool, &caller).await.map_err(lift)?;
        for hash in &made.replaced {
            transfers.wake(hash);
        }
        Ok(json!({
            "id": URL_SAFE_NO_PAD.encode(made.id),
            "token": made.token,
            "expires_in": TRANSFER_TTL_SECS,
            "expires_at": made.expires_at,
        }))
    }
    .await;
    match result {
        Ok(value) => Ok((StatusCode::CREATED, Json(value))),
        Err(error) => {
            let reason = crate::messages::message_reason(&error);
            tracing::warn!(user_id = %caller.user_id, reason, "transfer rendezvous refused");
            Err(error)
        }
    }
}

/// Closes a rendezvous: its messages and blob go, and waiting reads wake to `404`. Either device
/// may, by the token; the person who opened it may also, with their session, by its id.
async fn close_rendezvous(
    State(pool): State<PgPool>,
    Extension(transfers): Extension<Arc<Transfers>>,
    peer: Option<Extension<ConnectInfo<SocketAddr>>>,
    headers: HeaderMap,
    Path(token): Path<String>,
) -> Result<StatusCode, Error> {
    let result = async {
        if let Some(id) = rendezvous_id(&token) {
            if crate::session::bearer(&headers).is_some() {
                let caller = member(&pool, &headers).await?;
                let hash = db::delete_transfer_by_id(&pool, &caller, &id)
                    .await
                    .map_err(lift)?
                    .ok_or(Error::NotFound)?;
                transfers.wake(&hash);
                return Ok(StatusCode::NO_CONTENT);
            }
        }
        let client = client(&headers, peer);
        let hash = capability(&transfers, &client, &token)?;
        let deleted = db::delete_transfer_by_token(&pool, &hash)
            .await
            .map_err(lift);
        let deleted = count_miss(&transfers, &client, deleted)?;
        transfers.wake(&hash);
        if deleted {
            Ok(StatusCode::NO_CONTENT)
        } else {
            transfers.missed(&client, Instant::now());
            Err(Error::NotFound)
        }
    }
    .await;
    result.inspect_err(|error| failed("transfer.delete", error))
}

#[derive(Deserialize)]
struct MessageBody {
    sender: String,
    /// Standard base64 of the sealed frame.
    body: String,
}

async fn post_message(
    State(pool): State<PgPool>,
    Extension(transfers): Extension<Arc<Transfers>>,
    peer: Option<Extension<ConnectInfo<SocketAddr>>>,
    headers: HeaderMap,
    Path(token): Path<String>,
    body: Result<Json<MessageBody>, JsonRejection>,
) -> Result<(StatusCode, Json<Value>), Error> {
    let client = client(&headers, peer);
    let result = async {
        let hash = capability(&transfers, &client, &token)?;
        let Json(body) = body.map_err(|rejection| {
            if rejection.status() == StatusCode::PAYLOAD_TOO_LARGE {
                Error::TooLarge
            } else {
                Error::Invalid
            }
        })?;
        if !matches!(body.sender.as_str(), "old" | "new") {
            return Err(Error::Invalid);
        }
        let data =
            mls::decode(&body.body, TRANSFER_MESSAGE_MAX).map_err(|refusal| match refusal {
                Refused::TooLarge => Error::TooLarge,
                Refused::Bad => Error::Invalid,
            })?;
        if data.is_empty() {
            return Err(Error::Invalid);
        }
        // Counted only for a message that would be stored, so a client's own mistakes do not
        // spend the rendezvous's allowance.
        allow(&transfers.post, &bucket(&hash))?;
        let posted = db::post_transfer_message(&pool, &hash, &body.sender, &data)
            .await
            .map_err(lift);
        let seq = count_miss(&transfers, &client, posted)?;
        transfers.wake(&hash);
        Ok(seq)
    }
    .await;
    result
        .map(|seq| (StatusCode::CREATED, Json(json!({ "seq": seq }))))
        .inspect_err(|error| failed("transfer.post", error))
}

#[derive(Deserialize)]
struct MessagesQuery {
    after: Option<i32>,
    wait: Option<u64>,
}

/// The messages after `after`. With `wait`, and none yet, holds the request open until one is
/// posted or `wait` seconds (at most 25) pass, then answers `[]`.
async fn messages(
    State(pool): State<PgPool>,
    Extension(transfers): Extension<Arc<Transfers>>,
    peer: Option<Extension<ConnectInfo<SocketAddr>>>,
    headers: HeaderMap,
    Path(token): Path<String>,
    Query(query): Query<MessagesQuery>,
) -> Result<Json<Value>, Error> {
    let client = client(&headers, peer);
    let result = async {
        let hash = capability(&transfers, &client, &token)?;
        let after = query.after.unwrap_or(0);
        let wait = Duration::from_secs(query.wait.unwrap_or(0).min(WAIT_MAX_SECS));
        let slot = if wait.is_zero() {
            None
        } else {
            transfers.wait_slot(&hash)
        };
        let rows = match slot {
            Some(_slot) => {
                let waker = transfers.waker(&hash);
                let rows = wait_for(&pool, &hash, after, wait, &waker).await;
                transfers.release(&hash, waker);
                rows
            }
            None => db::transfer_messages(&pool, &hash, after)
                .await
                .map_err(lift),
        };
        count_miss(&transfers, &client, rows)
    }
    .await
    .inspect_err(|error| failed("transfer.messages", error))?;
    let rows: Vec<Value> = result
        .iter()
        .map(|row| json!({ "seq": row.seq, "sender": row.sender, "body": mls::encode(&row.body) }))
        .collect();
    Ok(Json(Value::Array(rows)))
}

async fn wait_for(
    pool: &PgPool,
    hash: &[u8; 32],
    after: i32,
    wait: Duration,
    waker: &Notify,
) -> Result<Vec<db::TransferMessage>, Error> {
    let deadline = Instant::now() + wait;
    loop {
        // Armed before the read, so a post between the read and the wait still wakes it.
        let notified = waker.notified();
        tokio::pin!(notified);
        notified.as_mut().enable();
        let rows = db::transfer_messages(pool, hash, after)
            .await
            .map_err(lift)?;
        let left = deadline.saturating_duration_since(Instant::now());
        if !rows.is_empty() || left.is_zero() {
            return Ok(rows);
        }
        tokio::select! {
            () = &mut notified => {}
            () = tokio::time::sleep(left.min(RECHECK)) => {}
        }
    }
}

/// 32 random bytes as lowercase hex: a blob's file name.
fn blob_name() -> Result<String, Error> {
    let mut bytes = [0u8; 32];
    getrandom::fill(&mut bytes).map_err(|_| Error::Unavailable)?;
    Ok(bytes.iter().map(|byte| format!("{byte:02x}")).collect())
}

/// Stores the rendezvous's one blob, streamed to disk. The request must say its length, be
/// `application/octet-stream`, and deliver exactly that many bytes. Never scanned: the server
/// cannot read it, and no media route can name it.
async fn put_blob(
    State(pool): State<PgPool>,
    Extension(transfers): Extension<Arc<Transfers>>,
    peer: Option<Extension<ConnectInfo<SocketAddr>>>,
    headers: HeaderMap,
    Path(token): Path<String>,
    body: Body,
) -> Result<Response, Error> {
    let client = client(&headers, peer);
    let result = async {
        let hash = capability(&transfers, &client, &token)?;
        let stored = store_blob(&pool, &hash, &headers, body).await;
        count_miss(&transfers, &client, stored)
    }
    .await;
    result.inspect_err(|error| failed("transfer.blob.put", error))
}

async fn store_blob(
    pool: &PgPool,
    hash: &[u8; 32],
    headers: &HeaderMap,
    body: Body,
) -> Result<Response, Error> {
    let octets = headers
        .get(header::CONTENT_TYPE)
        .and_then(|value| value.to_str().ok())
        .and_then(|value| value.split(';').next())
        .is_some_and(|value| {
            value
                .trim()
                .eq_ignore_ascii_case("application/octet-stream")
        });
    if !octets {
        return Err(Error::UnsupportedMedia);
    }
    let Some(length) = headers.get(header::CONTENT_LENGTH) else {
        return Ok((
            StatusCode::LENGTH_REQUIRED,
            Json(json!({ "error": "length_required" })),
        )
            .into_response());
    };
    let length: u64 = length
        .to_str()
        .ok()
        .and_then(|value| value.trim().parse().ok())
        .ok_or(Error::Invalid)?;
    if length == 0 {
        return Err(Error::Invalid);
    }
    let name = blob_name()?;
    db::begin_transfer_blob(pool, hash, &name, length)
        .await
        .map_err(lift)?;
    let (Some(part), Some(path)) = (db::transfer_blob_part(&name), db::transfer_blob_path(&name))
    else {
        let _ = db::abort_transfer_blob(pool, hash, &name).await;
        return Err(Error::Unavailable);
    };
    if let Err(error) = crate::e2ee_link::write_stream(&part, &path, length, body).await {
        let _ = db::abort_transfer_blob(pool, hash, &name).await;
        return Err(error);
    }
    db::finish_transfer_blob(pool, hash, &name)
        .await
        .map_err(lift)?;
    Ok(StatusCode::NO_CONTENT.into_response())
}

/// The rendezvous's blob, whole or one byte range of it.
async fn blob(
    State(pool): State<PgPool>,
    Extension(transfers): Extension<Arc<Transfers>>,
    peer: Option<Extension<ConnectInfo<SocketAddr>>>,
    headers: HeaderMap,
    Path(token): Path<String>,
) -> Result<Response, Error> {
    let client = client(&headers, peer);
    let result = async {
        let hash = capability(&transfers, &client, &token)?;
        let served = serve_blob(&pool, &hash, &headers).await;
        count_miss(&transfers, &client, served)
    }
    .await;
    result.inspect_err(|error| failed("transfer.blob.get", error))
}

async fn serve_blob(
    pool: &PgPool,
    hash: &[u8; 32],
    headers: &HeaderMap,
) -> Result<Response, Error> {
    let stored = db::transfer_blob(pool, hash).await.map_err(lift)?;
    let path = db::transfer_blob_path(&stored.name).ok_or(Error::NotFound)?;
    let file = tokio::fs::File::open(&path)
        .await
        .map_err(|_| Error::NotFound)?;
    let total = file.metadata().await.map_err(|_| Error::NotFound)?.len();
    if total != stored.bytes {
        return Err(Error::NotFound);
    }
    crate::e2ee_link::ranged(file, total, headers).await
}

#[cfg(test)]
mod tests {
    use super::{bucket, rendezvous_id, Transfers, MISSES_PER_MINUTE, MISS_WINDOW};
    use std::time::Instant;

    #[test]
    fn rendezvous_ids_are_sixteen_bytes_of_base64url() {
        assert_eq!(rendezvous_id("AAAAAAAAAAAAAAAAAAAAAA"), Some([0u8; 16]));
        assert_eq!(rendezvous_id("_____________________w"), Some([0xff; 16]));
        // A capability token is not an id, nor is padding or the standard alphabet.
        assert_eq!(rendezvous_id(&"A".repeat(43)), None);
        assert_eq!(rendezvous_id("AAAAAAAAAAAAAAAAAAAAAA=="), None);
        assert_eq!(rendezvous_id("+++++++++++++++++++++w"), None);
        assert_eq!(rendezvous_id(""), None);
    }

    #[test]
    fn a_client_that_gets_too_many_tokens_wrong_is_blocked_for_the_window() {
        let transfers = Transfers::default();
        let now = Instant::now();
        for _ in 0..MISSES_PER_MINUTE - 1 {
            transfers.missed("a", now);
        }
        assert!(!transfers.blocked("a", now));
        transfers.missed("a", now);
        assert!(transfers.blocked("a", now));
        // Another client is not.
        assert!(!transfers.blocked("b", now));
        // A minute later the slate is clean, and the entry is gone.
        let later = now + MISS_WINDOW;
        assert!(!transfers.blocked("a", later));
        assert!(super::locked(&transfers.misses).is_empty());
    }

    #[test]
    fn misses_kept_per_client_are_bounded() {
        let transfers = Transfers::default();
        let now = Instant::now();
        for _ in 0..MISSES_PER_MINUTE * 10 {
            transfers.missed("a", now);
        }
        assert_eq!(
            super::locked(&transfers.misses)["a"].len(),
            MISSES_PER_MINUTE
        );
    }

    #[test]
    fn two_reads_may_wait_on_one_rendezvous() {
        let transfers = Transfers::default();
        let hash = [7u8; 32];
        let first = transfers.wait_slot(&hash);
        let second = transfers.wait_slot(&hash);
        assert!(first.is_some() && second.is_some());
        assert!(transfers.wait_slot(&hash).is_none());
        assert!(transfers.wait_slot(&[8u8; 32]).is_some());
        drop(first);
        assert!(transfers.wait_slot(&hash).is_some());
    }

    #[test]
    fn a_limiter_bucket_is_not_the_token_hash() {
        let hash = [9u8; 32];
        let key = bucket(&hash);
        assert_eq!(key.len(), 22);
        assert_ne!(key, base64::Engine::encode(&super::URL_SAFE_NO_PAD, hash));
    }
}

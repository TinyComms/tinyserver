//! Obeys the operator's suspension (`db::operator_state`) on every route.
//!
//! * `offline`: only `GET /health` and `GET /v1/status` answer. Everything else, the live
//!   socket included, is `503 {"error":"suspended"}` with the notice.
//! * `read_only`: reads go through. Of the writes, only signing in and out, deleting one's own
//!   account and filing an abuse report do; the rest are `503 {"error":"read_only"}`. Signing
//!   in makes no member: sign-up with an invite is refused here, and the provider's callback and
//!   the passkey sign-in leave the invite out. A read that would sign something asks
//!   [`Operator::writes_allowed`] first, so it serves only what is stored.
//!
//! The state is read from the database at most every `TINYSERVER_OPERATOR_REFRESH_MS`
//! (2000 by default, `0` for every request), so a change reaches every request within that.
//! When it cannot be read the last state read is kept; before the first read that is `normal`.
//! The serving process cannot change it: its role may only read the row.

use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use axum::extract::Request;
use axum::http::{Method, StatusCode};
use axum::middleware::Next;
use axum::response::{IntoResponse, Response};
use axum::routing::get;
use axum::{Extension, Json, Router};
use db::{Mode, OperatorState, PgPool};
use serde::Serialize;

const DEFAULT_REFRESH: Duration = Duration::from_millis(2000);

#[derive(Clone)]
pub struct Operator {
    pool: PgPool,
    refresh: Duration,
    cached: Arc<Mutex<Cached>>,
}

struct Cached {
    read_at: Option<Instant>,
    state: Arc<OperatorState>,
}

impl Operator {
    pub fn new(pool: PgPool) -> Self {
        let refresh = std::env::var("TINYSERVER_OPERATOR_REFRESH_MS")
            .ok()
            .and_then(|value| value.trim().parse::<u64>().ok())
            .map_or(DEFAULT_REFRESH, |ms| Duration::from_millis(ms.min(60_000)));
        Self {
            pool,
            refresh,
            cached: Arc::new(Mutex::new(Cached {
                read_at: None,
                state: Arc::new(OperatorState::normal()),
            })),
        }
    }

    /// The state, read again when the last read is older than the refresh period.
    pub async fn current(&self) -> Arc<OperatorState> {
        {
            let cached = self.lock();
            if cached
                .read_at
                .is_some_and(|at| at.elapsed() < self.refresh && !self.refresh.is_zero())
            {
                return Arc::clone(&cached.state);
            }
        }
        match db::operator_state(&self.pool).await {
            Ok(state) => {
                let state = Arc::new(state);
                let mut cached = self.lock();
                cached.read_at = Some(Instant::now());
                cached.state = Arc::clone(&state);
                state
            }
            Err(error) => {
                tracing::warn!(%error, "operator state not read; keeping the last one");
                Arc::clone(&self.lock().state)
            }
        }
    }

    /// False while the community is suspended. The gate goes by method and path; a `GET` that
    /// would sign a proposal, or a sign-in that would make a member, asks this and does neither.
    pub async fn writes_allowed(&self) -> bool {
        self.current().await.mode == Mode::Normal
    }

    fn lock(&self) -> std::sync::MutexGuard<'_, Cached> {
        self.cached
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
    }
}

#[derive(Serialize)]
struct Status<'a> {
    mode: &'static str,
    notice: Option<&'a str>,
    since: Option<&'a str>,
}

#[derive(Serialize)]
struct Refused<'a> {
    error: &'static str,
    mode: &'static str,
    notice: Option<&'a str>,
}

pub fn routes() -> Router<PgPool> {
    Router::new().route("/v1/status", get(status))
}

/// What the community is doing now, for members and for a client before it signs in. No
/// session needed: the notice is meant for everyone who reaches the server. A hold is not here.
async fn status(Extension(operator): Extension<Operator>) -> Response {
    let state = operator.current().await;
    Json(Status {
        mode: state.mode.as_str(),
        notice: state.notice.as_deref(),
        since: (state.mode != Mode::Normal && !state.since.is_empty())
            .then_some(state.since.as_str()),
    })
    .into_response()
}

pub async fn gate(
    Extension(operator): Extension<Operator>,
    request: Request,
    next: Next,
) -> Response {
    let state = operator.current().await;
    let allowed = match state.mode {
        Mode::Normal => true,
        Mode::ReadOnly => read_only_allows(request.method(), request.uri().path()),
        Mode::Offline => always_open(request.method(), request.uri().path()),
    };
    if allowed {
        return next.run(request).await;
    }
    let error = if state.mode == Mode::Offline {
        "suspended"
    } else {
        "read_only"
    };
    (
        StatusCode::SERVICE_UNAVAILABLE,
        Json(Refused {
            error,
            mode: state.mode.as_str(),
            notice: state.notice.as_deref(),
        }),
    )
        .into_response()
}

fn always_open(method: &Method, path: &str) -> bool {
    matches!(*method, Method::GET | Method::HEAD) && matches!(path, "/health" | "/v1/status")
}

fn read_only_allows(method: &Method, path: &str) -> bool {
    if matches!(*method, Method::GET | Method::HEAD | Method::OPTIONS) {
        return true;
    }
    match *method {
        // Signing in and out, and the provider's back-channel logout.
        Method::POST => sign_in_stays_open(path) || path == "/v1/reports",
        // Signing out here or everywhere, and deleting one's own account.
        Method::DELETE => matches!(path, "/v1/session" | "/v1/sessions" | "/v1/me"),
        _ => false,
    }
}

/// The `POST` routes of `/v1/auth/` that stay open under `read_only`. Sign-up with an invite
/// (`passkey/signup/begin`, `passkey/signup/finish`, `password/signup`) and the sign-up link a provider makes for
/// one (`join`) are not here: they make a member, and a suspended community takes none. A route
/// added under `/v1/auth/` later is refused until it is listed here.
fn sign_in_stays_open(path: &str) -> bool {
    matches!(
        path,
        "/v1/auth/start"
            | "/v1/auth/token"
            | "/v1/auth/backchannel-logout"
            | "/v1/auth/device-handoff"
            | "/v1/auth/device-handoff/redeem"
            | "/v1/auth/passkey/login/begin"
            | "/v1/auth/passkey/login/finish"
            | "/v1/auth/passkey/recover/begin"
            | "/v1/auth/passkey/recover/finish"
            | "/v1/auth/passkey/claim/peek"
            | "/v1/auth/passkey/claim/begin"
            | "/v1/auth/passkey/claim/finish"
            | "/v1/auth/passkey/upgrade/begin"
            | "/v1/auth/passkey/upgrade/finish"
            | "/v1/auth/passkey/upgrade/continue"
            | "/v1/auth/passkey/continue"
            | "/v1/auth/password/login"
            | "/v1/auth/password/recover/peek"
            | "/v1/auth/password/recover"
            | "/v1/auth/password/claim"
    )
}

/// What the live socket refuses while read-only: anything that writes or speaks.
pub(crate) fn read_only_frame_allowed(kind: &str) -> bool {
    matches!(
        kind,
        "ping" | "call.leave" | "call.state" | "call.quality" | "call.watch" | "call.e2ee"
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn offline_leaves_only_health_and_status() {
        assert!(always_open(&Method::GET, "/health"));
        assert!(always_open(&Method::GET, "/v1/status"));
        assert!(!always_open(&Method::POST, "/v1/status"));
        assert!(!always_open(&Method::GET, "/v1/live"));
        assert!(!always_open(&Method::GET, "/v1/me"));
        assert!(!always_open(&Method::POST, "/v1/auth/start"));
    }

    #[test]
    fn read_only_lets_reads_sign_in_out_reports_and_deletion_through() {
        assert!(read_only_allows(&Method::GET, "/v1/channels"));
        assert!(read_only_allows(&Method::GET, "/v1/live"));
        assert!(read_only_allows(&Method::POST, "/v1/auth/start"));
        assert!(read_only_allows(&Method::POST, "/v1/auth/token"));
        assert!(read_only_allows(&Method::POST, "/v1/reports"));
        assert!(read_only_allows(&Method::DELETE, "/v1/session"));
        assert!(read_only_allows(&Method::DELETE, "/v1/sessions"));
        assert!(read_only_allows(&Method::DELETE, "/v1/me"));
        assert!(!read_only_allows(&Method::PATCH, "/v1/reports/x"));
        assert!(!read_only_allows(&Method::POST, "/v1/media"));
        assert!(!read_only_allows(&Method::POST, "/v1/channels"));
        assert!(!read_only_allows(&Method::PATCH, "/v1/me"));
        assert!(!read_only_allows(&Method::POST, "/v1/invites"));
        assert!(!read_only_allows(&Method::PUT, "/v1/layout"));
        assert!(!read_only_allows(&Method::DELETE, "/v1/rooms/x"));
    }

    #[test]
    fn read_only_signs_people_in_but_lets_nobody_join() {
        // Sign-up with an invite, and the sign-up link a provider makes for one, are writes.
        for path in [
            "/v1/auth/passkey/signup/begin",
            "/v1/auth/passkey/signup/finish",
            "/v1/auth/password/signup",
            "/v1/auth/join",
        ] {
            assert!(!read_only_allows(&Method::POST, path), "{path}");
        }
        // Every other sign-in route stays open, and an unknown one under `/v1/auth/` does not.
        for path in [
            "/v1/auth/start",
            "/v1/auth/token",
            "/v1/auth/backchannel-logout",
            "/v1/auth/device-handoff",
            "/v1/auth/device-handoff/redeem",
            "/v1/auth/passkey/login/begin",
            "/v1/auth/passkey/login/finish",
            "/v1/auth/passkey/recover/begin",
            "/v1/auth/passkey/recover/finish",
            "/v1/auth/passkey/claim/peek",
            "/v1/auth/passkey/claim/begin",
            "/v1/auth/passkey/claim/finish",
            "/v1/auth/passkey/upgrade/begin",
            "/v1/auth/passkey/upgrade/finish",
            "/v1/auth/passkey/upgrade/continue",
            "/v1/auth/passkey/continue",
            "/v1/auth/password/login",
            "/v1/auth/password/recover/peek",
            "/v1/auth/password/recover",
            "/v1/auth/password/claim",
        ] {
            assert!(read_only_allows(&Method::POST, path), "{path}");
        }
        assert!(!read_only_allows(&Method::POST, "/v1/auth/made-up-later"));
        // The provider's callback is a read the gate lets through: it makes no member by itself.
        assert!(read_only_allows(&Method::GET, "/v1/auth/callback"));
    }

    #[test]
    fn read_only_live_frames() {
        assert!(read_only_frame_allowed("ping"));
        assert!(read_only_frame_allowed("call.leave"));
        assert!(read_only_frame_allowed("call.watch"));
        assert!(!read_only_frame_allowed("call.join"));
        assert!(!read_only_frame_allowed("call.offer"));
        assert!(!read_only_frame_allowed("typing"));
        assert!(!read_only_frame_allowed("call.kick"));
        assert!(!read_only_frame_allowed("call.ring"));
        assert!(!read_only_frame_allowed("call.accept"));
        assert!(!read_only_frame_allowed("call.decline"));
        assert!(!read_only_frame_allowed("call.cancel"));
        assert!(!read_only_frame_allowed("call.group.start"));
        assert!(!read_only_frame_allowed("call.group.ring"));
        assert!(!read_only_frame_allowed("call.group.unring"));
        assert!(!read_only_frame_allowed("call.group.decline"));
        assert!(!read_only_frame_allowed("presence.set"));
    }
}

//! Device transfer through the real HTTP routes: the session handoff a signed-in device gives a
//! new one, and the blind rendezvous relay the two talk through. The design is
//! `docs/superpowers/specs/2026-11-29-device-transfer-design.md`.
//!
//! Alone in its own test binary, so it can hold the one global log subscriber and read every
//! line the server writes: no token, grant, verifier, challenge, message or blob byte may be in it.

mod common;

use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex, MutexGuard, OnceLock};
use std::time::{Duration, Instant};

use axum::body::Body;
use axum::http::{header, HeaderMap, Method, Request, StatusCode};
use axum::Router;
use base64::engine::general_purpose::{STANDARD, URL_SAFE_NO_PAD};
use base64::Engine;
use common::live::{connect, durable, ping, serve};
use common::{first_owner, join, run, session, Call, TestDb};
use http_body_util::BodyExt;
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use tower::ServiceExt;

/// Inside every message and blob the tests send. It must never reach a log.
const MARKER: &str = "TRANSFER-OPAQUE-MARKER-8d2f41";

// ---- what the server logs -------------------------------------------------------------------

#[derive(Clone, Default)]
struct Logs(Arc<Mutex<Vec<u8>>>);

impl Logs {
    fn lock(&self) -> MutexGuard<'_, Vec<u8>> {
        self.0.lock().unwrap_or_else(|poison| poison.into_inner())
    }

    fn text(&self) -> String {
        String::from_utf8_lossy(&self.lock()).into_owned()
    }
}

impl std::io::Write for Logs {
    fn write(&mut self, bytes: &[u8]) -> std::io::Result<usize> {
        self.lock().extend_from_slice(bytes);
        Ok(bytes.len())
    }

    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

/// Everything the server writes, at every level.
fn logs() -> &'static Logs {
    static LOGS: OnceLock<Logs> = OnceLock::new();
    LOGS.get_or_init(|| {
        let logs = Logs::default();
        let writer = logs.clone();
        tracing_subscriber::fmt()
            .with_env_filter(tracing_subscriber::EnvFilter::new("trace"))
            .with_ansi(false)
            .with_writer(move || writer.clone())
            .init();
        logs
    })
}

/// No log line holds any of `secrets`, the marker, or the marker as base64.
fn assert_logs_clean(secrets: &[&str]) {
    let text = logs().text();
    assert!(!text.contains(MARKER), "marker in the logs");
    assert!(
        !text.contains(&STANDARD.encode(MARKER)),
        "marker in the logs"
    );
    for secret in secrets {
        assert!(!secret.is_empty());
        assert!(!text.contains(secret), "a secret in the logs");
    }
}

// ---- small helpers --------------------------------------------------------------------------

fn app(db: &TestDb) -> Router {
    api::router(db.runtime.clone(), None)
}

/// A scratch upload directory for this test.
fn upload_dir() -> PathBuf {
    let mut bytes = [0u8; 8];
    getrandom::fill(&mut bytes).expect("random");
    let tag: String = bytes.iter().map(|byte| format!("{byte:02x}")).collect();
    let dir = std::env::temp_dir().join(format!("tinyserver-transfer-{tag}"));
    std::fs::create_dir_all(&dir).expect("upload dir");
    std::env::set_var("TINYSERVER_UPLOAD_DIR", &dir);
    dir
}

/// The blob files on disk, by name.
fn blob_files(dir: &Path) -> Vec<String> {
    let Ok(entries) = std::fs::read_dir(dir.join("transfer")) else {
        return Vec::new();
    };
    let mut names: Vec<String> = entries
        .flatten()
        .filter_map(|entry| entry.file_name().to_str().map(str::to_string))
        .collect();
    names.sort();
    names
}

/// Bytes that hold the marker, `len` long.
fn opaque(len: usize) -> Vec<u8> {
    let mut bytes = vec![0u8; len];
    getrandom::fill(&mut bytes).expect("random");
    let marker = MARKER.as_bytes();
    let take = marker.len().min(len);
    let at = len.saturating_sub(marker.len()) / 2;
    bytes[at..at + take].copy_from_slice(&marker[..take]);
    bytes
}

/// A PKCE pair as the new device makes it: a 43-character verifier, and base64url of the raw
/// SHA-256 of it.
fn pkce() -> (String, String) {
    let mut raw = [0u8; 32];
    getrandom::fill(&mut raw).expect("random");
    let verifier = URL_SAFE_NO_PAD.encode(raw);
    let challenge = URL_SAFE_NO_PAD.encode(Sha256::digest(verifier.as_bytes()));
    (verifier, challenge)
}

fn sha256(text: &str) -> Vec<u8> {
    Sha256::digest(text.as_bytes()).to_vec()
}

async fn issue(app: &Router, token: &str, challenge: &str, label: &str) -> (StatusCode, Value) {
    Call::new(Method::POST, "/v1/auth/device-handoff")
        .token(token)
        .json(json!({ "pkce_challenge": challenge, "device_label": label }))
        .send(app)
        .await
}

/// A grant, which must be issued.
async fn grant(app: &Router, token: &str, challenge: &str) -> String {
    let (status, body) = issue(app, token, challenge, "New laptop").await;
    assert_eq!(status, StatusCode::CREATED, "{body}");
    assert_eq!(body["expires_in"], 60);
    let code = body["grant_code"].as_str().expect("grant_code").to_string();
    assert_eq!(URL_SAFE_NO_PAD.decode(&code).expect("base64url").len(), 32);
    code
}

async fn redeem(app: &Router, code: &str, verifier: &str) -> (StatusCode, Value) {
    Call::new(Method::POST, "/v1/auth/device-handoff/redeem")
        .json(json!({ "grant_code": code, "pkce_verifier": verifier }))
        .send(app)
        .await
}

async fn me(app: &Router, token: &str) -> StatusCode {
    Call::new(Method::GET, "/v1/me")
        .token(token)
        .send(app)
        .await
        .0
}

async fn handoff_rows(db: &TestDb, user_id: &str) -> i64 {
    sqlx::query_scalar("SELECT count(*) FROM device_handoffs WHERE user_id = $1::uuid")
        .bind(user_id)
        .fetch_one(&db.owner)
        .await
        .expect("handoff rows")
}

async fn rendezvous_rows(db: &TestDb) -> (i64, i64) {
    sqlx::query_as(
        "SELECT (SELECT count(*) FROM transfer_rendezvous),
                (SELECT count(*) FROM transfer_rendezvous_messages)",
    )
    .fetch_one(&db.owner)
    .await
    .expect("counts")
}

/// A request with raw bytes, an address and headers of the test's choosing. No session unless
/// `token` is given.
async fn raw(
    app: &Router,
    method: Method,
    path: &str,
    token: Option<&str>,
    address: Option<&str>,
    headers: &[(header::HeaderName, String)],
    body: Vec<u8>,
) -> (StatusCode, HeaderMap, Vec<u8>) {
    let address = address.map_or_else(common::fresh_address, str::to_string);
    let mut request = Request::builder()
        .method(method)
        .uri(path)
        .header("cf-connecting-ip", address);
    if let Some(token) = token {
        request = request.header("authorization", format!("Bearer {token}"));
    }
    for (name, value) in headers {
        request = request.header(name, value);
    }
    let response = app
        .clone()
        .oneshot(request.body(Body::from(body)).expect("request"))
        .await
        .expect("response");
    let status = response.status();
    let headers = response.headers().clone();
    let bytes = response
        .into_body()
        .collect()
        .await
        .expect("body")
        .to_bytes();
    (status, headers, bytes.to_vec())
}

/// Opens a rendezvous. Returns its id and token.
async fn open(app: &Router, token: &str) -> (String, String) {
    let (status, body) = Call::new(Method::POST, "/v1/transfer/rendezvous")
        .token(token)
        .send(app)
        .await;
    assert_eq!(status, StatusCode::CREATED, "{body}");
    assert_eq!(body["expires_in"], 300);
    let id = body["id"].as_str().expect("id").to_string();
    let capability = body["token"].as_str().expect("token").to_string();
    assert_eq!(URL_SAFE_NO_PAD.decode(&id).expect("base64url").len(), 16);
    assert_eq!(
        URL_SAFE_NO_PAD
            .decode(&capability)
            .expect("base64url")
            .len(),
        32
    );
    (id, capability)
}

/// Posts a message by the capability alone, from a fresh address.
async fn post(app: &Router, capability: &str, sender: &str, data: &[u8]) -> (StatusCode, Value) {
    Call::new(Method::POST, &format!("/v1/transfer/{capability}/messages"))
        .json(json!({ "sender": sender, "body": STANDARD.encode(data) }))
        .send(app)
        .await
}

async fn read(app: &Router, capability: &str, query: &str) -> (StatusCode, Value) {
    Call::new(
        Method::GET,
        &format!("/v1/transfer/{capability}/messages{query}"),
    )
    .send(app)
    .await
}

async fn put_blob(app: &Router, capability: &str, bytes: &[u8]) -> (StatusCode, Vec<u8>) {
    let (status, _, body) = raw(
        app,
        Method::PUT,
        &format!("/v1/transfer/{capability}/blob"),
        None,
        None,
        &[
            (header::CONTENT_TYPE, "application/octet-stream".into()),
            (header::CONTENT_LENGTH, bytes.len().to_string()),
        ],
        bytes.to_vec(),
    )
    .await;
    (status, body)
}

async fn get_blob(
    app: &Router,
    capability: &str,
    range: Option<&str>,
) -> (StatusCode, HeaderMap, Vec<u8>) {
    let headers: Vec<(header::HeaderName, String)> = range
        .map(|range| vec![(header::RANGE, range.to_string())])
        .unwrap_or_default();
    raw(
        app,
        Method::GET,
        &format!("/v1/transfer/{capability}/blob"),
        None,
        None,
        &headers,
        Vec::new(),
    )
    .await
}

async fn close(app: &Router, path_part: &str, token: Option<&str>) -> StatusCode {
    raw(
        app,
        Method::DELETE,
        &format!("/v1/transfer/{path_part}"),
        token,
        None,
        &[],
        Vec::new(),
    )
    .await
    .0
}

async fn expire(db: &TestDb, capability: &str) {
    sqlx::query(
        "UPDATE transfer_rendezvous SET expires_at = now() - interval '1 second'
         WHERE token_hash = $1",
    )
    .bind(sha256(capability))
    .execute(&db.owner)
    .await
    .expect("expire");
}

// ---- session handoff --------------------------------------------------------------------------

#[tokio::test]
async fn device_handoff_mints_independent_session_and_notifies_other_sockets() {
    logs();
    run(|db| async move {
        let owner = first_owner(&db).await;
        let app = app(&db);
        let server = serve(&db, api::Limits::default()).await;
        let (ada, old_device) = join(&db, &owner, "ada@tinyserver.test", "member").await;
        let (_bea, bea_token) = join(&db, &owner, "bea@tinyserver.test", "member").await;
        let (mut ada_ws, _) = connect(&server, &old_device, None).await;
        let (mut bea_ws, _) = connect(&server, &bea_token, None).await;

        let (verifier, challenge) = pkce();
        let (status, body) = issue(&app, &old_device, &challenge, "  Ada's Pixel\u{7}  ").await;
        assert_eq!(status, StatusCode::CREATED, "{body}");
        let code = body["grant_code"].as_str().expect("grant").to_string();
        assert!(body["expires_at"]
            .as_str()
            .is_some_and(|at| at.ends_with('Z')));

        let (status, body) = redeem(&app, &code, &verifier).await;
        assert_eq!(status, StatusCode::OK, "{body}");
        let new_device = body["token"].as_str().expect("token").to_string();
        assert_ne!(new_device, old_device);
        assert_eq!(
            URL_SAFE_NO_PAD.decode(&new_device).expect("token").len(),
            32
        );
        assert!(body["expires_at"]
            .as_str()
            .is_some_and(|at| at.ends_with('Z')));
        // The shape of `POST /v1/auth/token`, and the person as `/v1/me` describes them.
        assert_eq!(body["user_id"], ada.user_id);
        assert_eq!(body["role"], "member");
        assert_eq!(body["user"]["user_id"], ada.user_id);
        assert_eq!(body["user"]["owner"], false);
        assert_eq!(body["user"]["display_name"], body["display_name"]);

        // Ada's other device hears about it at once, with the label and nothing else.
        let event = durable(&mut ada_ws).await;
        assert_eq!(event["type"], "session.handoff_added", "{event}");
        assert_eq!(event["device_label"], "Ada's Pixel");
        assert!(event["created_at"]
            .as_str()
            .is_some_and(|at| at.ends_with('Z')));
        assert!(event.get("token").is_none());
        // Nobody else does.
        ping(&mut bea_ws).await;

        // Two sessions, stored only as hashes. The grant is gone.
        let hashes: Vec<Vec<u8>> =
            sqlx::query_scalar("SELECT token_hash FROM sessions WHERE user_id = $1::uuid")
                .bind(&ada.user_id)
                .fetch_all(&db.owner)
                .await
                .expect("sessions");
        assert_eq!(hashes.len(), 2);
        assert!(hashes.contains(&sha256(&new_device)));
        assert_eq!(handoff_rows(&db, &ada.user_id).await, 0);

        // Independent: signing the old device out leaves the new one signed in.
        assert_eq!(me(&app, &new_device).await, StatusCode::OK);
        let (status, _) = Call::new(Method::DELETE, "/v1/session")
            .token(&old_device)
            .send(&app)
            .await;
        assert_eq!(status, StatusCode::NO_CONTENT);
        assert_eq!(me(&app, &old_device).await, StatusCode::UNAUTHORIZED);
        assert_eq!(me(&app, &new_device).await, StatusCode::OK);
        assert_logs_clean(&[&code, &verifier, &challenge, &new_device]);
    })
    .await;
}

#[tokio::test]
async fn device_handoff_grant_is_single_use_and_enforces_pkce() {
    logs();
    run(|db| async move {
        let owner = first_owner(&db).await;
        let app = app(&db);
        let (ada, token) = join(&db, &owner, "ada@tinyserver.test", "member").await;

        // The wrong verifier spends the grant: the right one afterwards is refused too.
        let (verifier, challenge) = pkce();
        let code = grant(&app, &token, &challenge).await;
        let (other_verifier, _) = pkce();
        let (status, body) = redeem(&app, &code, &other_verifier).await;
        assert_eq!(status, StatusCode::UNAUTHORIZED, "{body}");
        assert_eq!(body, json!({ "error": "invalid_grant" }));
        let (status, body) = redeem(&app, &code, &verifier).await;
        assert_eq!(status, StatusCode::UNAUTHORIZED);
        assert_eq!(body, json!({ "error": "invalid_grant" }));

        // The right verifier works once.
        let (verifier, challenge) = pkce();
        let code = grant(&app, &token, &challenge).await;
        let (status, body) = redeem(&app, &code, &verifier).await;
        assert_eq!(status, StatusCode::OK, "{body}");
        let (status, body) = redeem(&app, &code, &verifier).await;
        assert_eq!(status, StatusCode::UNAUTHORIZED);
        assert_eq!(body, json!({ "error": "invalid_grant" }));

        // An expired grant is refused, and goes.
        let (verifier, challenge) = pkce();
        let code = grant(&app, &token, &challenge).await;
        sqlx::query("UPDATE device_handoffs SET expires_at = now() - interval '1 second'")
            .execute(&db.owner)
            .await
            .expect("expire");
        let (status, body) = redeem(&app, &code, &verifier).await;
        assert_eq!(status, StatusCode::UNAUTHORIZED);
        assert_eq!(body, json!({ "error": "invalid_grant" }));
        assert_eq!(handoff_rows(&db, &ada.user_id).await, 0);

        // What is not a grant at all, a verifier that is not one, and a body that is not one are
        // all the same answer.
        let (verifier, challenge) = pkce();
        let code = grant(&app, &token, &challenge).await;
        for (bad_code, bad_verifier) in [
            ("not-a-grant".to_string(), verifier.clone()),
            ("A".repeat(43), verifier.clone()),
            (code.clone(), "short".to_string()),
        ] {
            let (status, body) = redeem(&app, &bad_code, &bad_verifier).await;
            assert_eq!(status, StatusCode::UNAUTHORIZED);
            assert_eq!(body, json!({ "error": "invalid_grant" }));
        }
        let (status, body) = Call::new(Method::POST, "/v1/auth/device-handoff/redeem")
            .json(json!({ "grant_code": code }))
            .send(&app)
            .await;
        assert_eq!(status, StatusCode::UNAUTHORIZED);
        assert_eq!(body, json!({ "error": "invalid_grant" }));

        // A challenge must be 32 bytes of base64url. No session is no grant.
        let (bea, bea_token) = join(&db, &owner, "bea@tinyserver.test", "member").await;
        for bad in ["", "short", &STANDARD.encode([0u8; 32]), &"A".repeat(44)] {
            let (status, _) = issue(&app, &bea_token, bad, "x").await;
            assert_eq!(status, StatusCode::BAD_REQUEST, "{bad}");
        }
        let (status, _) = Call::new(Method::POST, "/v1/auth/device-handoff")
            .json(json!({ "pkce_challenge": challenge }))
            .send(&app)
            .await;
        assert_eq!(status, StatusCode::UNAUTHORIZED);

        // Three open grants per person; the fourth waits.
        for _ in 0..3 {
            grant(&app, &bea_token, &pkce().1).await;
        }
        let (status, body) = issue(&app, &bea_token, &pkce().1, "x").await;
        assert_eq!(status, StatusCode::TOO_MANY_REQUESTS, "{body}");
        assert_eq!(body["error"], "slow_down");
        assert_eq!(handoff_rows(&db, &bea.user_id).await, 3);
        // And five a minute: the next is refused before the database is asked.
        let (status, _) = issue(&app, &bea_token, &pkce().1, "x").await;
        assert_eq!(status, StatusCode::TOO_MANY_REQUESTS);
    })
    .await;
}

#[tokio::test]
async fn device_handoff_respects_owner_privacy_switch_at_issue_and_redeem() {
    logs();
    run(|db| async move {
        let owner = first_owner(&db).await;
        let app = app(&db);
        let owner_token = session(&db, &owner.user_id).await;
        let (_ada, token) = join(&db, &owner, "ada@tinyserver.test", "member").await;

        // On by default, and said so.
        let (status, caps) = Call::new(Method::GET, "/v1/capabilities")
            .token(&token)
            .send(&app)
            .await;
        assert_eq!(status, StatusCode::OK);
        let features = caps["features"].as_array().expect("features");
        assert!(features.contains(&json!("device_handoff")));
        assert!(features.contains(&json!("transfer_relay")));
        assert_eq!(caps["device_handoff"], true);
        assert_eq!(caps["transfer_relay"], true);
        assert_eq!(caps["transfer_relay_max"], caps["e2ee_link_archive_max"]);
        let (status, setup) = Call::new(Method::GET, "/v1/setup")
            .token(&owner_token)
            .send(&app)
            .await;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(setup["device_handoff"], true);
        assert_eq!(setup["needed"], true);

        // A grant in flight when the owner turns handoff off.
        let (verifier, challenge) = pkce();
        let in_flight = grant(&app, &token, &challenge).await;

        // Only the owner may.
        let (status, _) = Call::new(Method::PATCH, "/v1/setup")
            .token(&token)
            .json(json!({ "device_handoff": false }))
            .send(&app)
            .await;
        assert_eq!(status, StatusCode::FORBIDDEN);
        let (status, applied) = Call::new(Method::PATCH, "/v1/setup")
            .token(&owner_token)
            .json(json!({ "device_handoff": false }))
            .send(&app)
            .await;
        assert_eq!(status, StatusCode::OK, "{applied}");
        assert_eq!(applied["settings"]["device_handoff"], false);
        // The switch alone does not complete setup.
        let (_, setup) = Call::new(Method::GET, "/v1/setup")
            .token(&owner_token)
            .send(&app)
            .await;
        assert_eq!(setup["device_handoff"], false);
        assert_eq!(setup["needed"], true);
        let (_, caps) = Call::new(Method::GET, "/v1/capabilities")
            .token(&token)
            .send(&app)
            .await;
        assert_eq!(caps["device_handoff"], false);

        // Redeeming says why, and the grant is gone for good.
        let (status, body) = redeem(&app, &in_flight, &verifier).await;
        assert_eq!(status, StatusCode::FORBIDDEN, "{body}");
        assert_eq!(body, json!({ "error": "handoff_disabled" }));
        let (status, body) = issue(&app, &token, &pkce().1, "x").await;
        assert_eq!(status, StatusCode::FORBIDDEN, "{body}");
        assert_eq!(body, json!({ "error": "handoff_disabled" }));

        let audited: i64 = sqlx::query_scalar(
            "SELECT count(*) FROM audit_log
             WHERE action = 'setup.device_handoff' AND actor_id = $1::uuid
               AND detail = '{\"device_handoff\": false}'::jsonb",
        )
        .bind(&owner.user_id)
        .fetch_one(&db.owner)
        .await
        .expect("audit");
        assert_eq!(audited, 1);

        // On again, through PUT this time. The grant from before does not come back.
        let (status, applied) = Call::new(Method::PUT, "/v1/setup")
            .token(&owner_token)
            .json(json!({ "device_handoff": true }))
            .send(&app)
            .await;
        assert_eq!(status, StatusCode::OK, "{applied}");
        assert_eq!(applied["settings"]["device_handoff"], true);
        let (status, _) = redeem(&app, &in_flight, &verifier).await;
        assert_eq!(status, StatusCode::UNAUTHORIZED);
        let (verifier, challenge) = pkce();
        let code = grant(&app, &token, &challenge).await;
        let (status, _) = redeem(&app, &code, &verifier).await;
        assert_eq!(status, StatusCode::OK);

        // Alongside the other choices, the switch still applies, and setup is then done.
        let (status, applied) = Call::new(Method::PUT, "/v1/setup")
            .token(&owner_token)
            .json(json!({ "activity_visibility": "admins", "device_handoff": false }))
            .send(&app)
            .await;
        assert_eq!(status, StatusCode::OK, "{applied}");
        assert_eq!(applied["settings"]["device_handoff"], false);
        assert_eq!(applied["settings"]["activity_visibility"], "admins");
        let (_, setup) = Call::new(Method::GET, "/v1/setup")
            .token(&owner_token)
            .send(&app)
            .await;
        assert_eq!(setup["needed"], false);
        assert_eq!(setup["device_handoff"], false);
    })
    .await;
}

#[tokio::test]
async fn device_handoff_fails_if_issuing_session_signed_out_or_user_banned() {
    logs();
    run(|db| async move {
        let owner = first_owner(&db).await;
        let app = app(&db);
        let owner_token = session(&db, &owner.user_id).await;

        // Sign out everywhere: the grant goes with the sessions.
        let (ada, token) = join(&db, &owner, "ada@tinyserver.test", "member").await;
        let (verifier, challenge) = pkce();
        let code = grant(&app, &token, &challenge).await;
        let (capability_id, capability) = open(&app, &token).await;
        let (status, _) = Call::new(Method::DELETE, "/v1/sessions")
            .token(&token)
            .send(&app)
            .await;
        assert_eq!(status, StatusCode::NO_CONTENT);
        assert_eq!(handoff_rows(&db, &ada.user_id).await, 0);
        assert_eq!(rendezvous_rows(&db).await, (0, 0));
        let (status, _) = redeem(&app, &code, &verifier).await;
        assert_eq!(status, StatusCode::UNAUTHORIZED);
        let (status, _) = read(&app, &capability, "").await;
        assert_eq!(status, StatusCode::NOT_FOUND);

        // Signing out only the issuing session is enough as well.
        let token = session(&db, &ada.user_id).await;
        let (verifier, challenge) = pkce();
        let code = grant(&app, &token, &challenge).await;
        let (status, _) = Call::new(Method::DELETE, "/v1/session")
            .token(&token)
            .send(&app)
            .await;
        assert_eq!(status, StatusCode::NO_CONTENT);
        let (status, body) = redeem(&app, &code, &verifier).await;
        assert_eq!(status, StatusCode::UNAUTHORIZED);
        assert_eq!(body, json!({ "error": "invalid_grant" }));

        // A ban.
        let (bea, bea_token) = join(&db, &owner, "bea@tinyserver.test", "member").await;
        let (verifier, challenge) = pkce();
        let code = grant(&app, &bea_token, &challenge).await;
        let (_, capability) = open(&app, &bea_token).await;
        let (status, body) = Call::new(Method::POST, "/v1/bans")
            .token(&owner_token)
            .json(json!({ "user_id": bea.user_id }))
            .send(&app)
            .await;
        assert!(status.is_success(), "{status} {body}");
        assert_eq!(handoff_rows(&db, &bea.user_id).await, 0);
        assert_eq!(rendezvous_rows(&db).await, (0, 0));
        let (status, _) = redeem(&app, &code, &verifier).await;
        assert_eq!(status, StatusCode::UNAUTHORIZED);
        let (status, _) = read(&app, &capability, "").await;
        assert_eq!(status, StatusCode::NOT_FOUND);

        // A kick.
        let (cara, cara_token) = join(&db, &owner, "cara@tinyserver.test", "member").await;
        let (verifier, challenge) = pkce();
        let code = grant(&app, &cara_token, &challenge).await;
        let (status, body) = Call::new(Method::DELETE, &format!("/v1/members/{}", cara.user_id))
            .token(&owner_token)
            .send(&app)
            .await;
        assert!(status.is_success(), "{status} {body}");
        assert_eq!(handoff_rows(&db, &cara.user_id).await, 0);
        let (status, _) = redeem(&app, &code, &verifier).await;
        assert_eq!(status, StatusCode::UNAUTHORIZED);

        // A ban that lands between issue and redeem, with the grant row still there, is caught
        // at redemption too.
        let (dan, dan_token) = join(&db, &owner, "dan@tinyserver.test", "member").await;
        let (verifier, challenge) = pkce();
        let code = grant(&app, &dan_token, &challenge).await;
        sqlx::query("INSERT INTO bans (user_id, banned_by) VALUES ($1::uuid, $2::uuid)")
            .bind(&dan.user_id)
            .bind(&owner.user_id)
            .execute(&db.owner)
            .await
            .expect("ban row");
        assert_eq!(handoff_rows(&db, &dan.user_id).await, 1);
        let (status, _) = redeem(&app, &code, &verifier).await;
        assert_eq!(status, StatusCode::UNAUTHORIZED);
        assert_eq!(handoff_rows(&db, &dan.user_id).await, 0);
        assert_logs_clean(&[&capability_id]);
    })
    .await;
}

#[tokio::test]
async fn device_handoff_is_audited_and_never_logs_grant_or_verifier() {
    logs();
    run(|db| async move {
        let owner = first_owner(&db).await;
        let app = app(&db);
        let (ada, token) = join(&db, &owner, "ada@tinyserver.test", "member").await;

        let (verifier, challenge) = pkce();
        let (status, body) = issue(&app, &token, &challenge, "Work desktop").await;
        assert_eq!(status, StatusCode::CREATED, "{body}");
        let code = body["grant_code"].as_str().expect("grant").to_string();

        // Only hashes are stored: of the grant and of the issuing session. The challenge is the
        // raw 32 bytes the client sent as base64url.
        let (grant_hash, issued_by, stored_challenge, label): (Vec<u8>, Vec<u8>, Vec<u8>, String) =
            sqlx::query_as(
                "SELECT grant_hash, issued_by_hash, pkce_challenge, device_label
                 FROM device_handoffs",
            )
            .fetch_one(&db.owner)
            .await
            .expect("row");
        assert_eq!(grant_hash, sha256(&code));
        assert_eq!(issued_by, sha256(&token));
        assert_eq!(
            stored_challenge,
            URL_SAFE_NO_PAD.decode(&challenge).expect("challenge")
        );
        assert_eq!(label, "Work desktop");

        let (status, body) = redeem(&app, &code, &verifier).await;
        assert_eq!(status, StatusCode::OK, "{body}");
        let new_token = body["token"].as_str().expect("token").to_string();

        let rows: Vec<(String, Value)> = sqlx::query_as(
            "SELECT action, detail FROM audit_log
             WHERE actor_id = $1::uuid AND action LIKE 'session.handoff_%'
             ORDER BY id",
        )
        .bind(&ada.user_id)
        .fetch_all(&db.owner)
        .await
        .expect("audit");
        assert_eq!(
            rows,
            vec![
                (
                    "session.handoff_issued".to_string(),
                    json!({ "device_label": "Work desktop" })
                ),
                (
                    "session.handoff_redeemed".to_string(),
                    json!({ "device_label": "Work desktop" })
                ),
            ]
        );
        // A refused try is not audited, and is logged with a fixed reason only.
        let (status, _) = redeem(&app, &code, &verifier).await;
        assert_eq!(status, StatusCode::UNAUTHORIZED);
        let text = logs().text();
        assert!(text.contains("device handoff grant refused"));
        assert!(text.contains("device handoff issued"));
        assert_logs_clean(&[&code, &verifier, &challenge, &new_token, &token]);
        let audit_text: String =
            sqlx::query_scalar("SELECT coalesce(string_agg(detail::text, ' '), '') FROM audit_log")
                .fetch_one(&db.owner)
                .await
                .expect("audit text");
        for secret in [&code, &verifier, &challenge, &new_token] {
            assert!(!audit_text.contains(secret.as_str()));
        }
    })
    .await;
}

// ---- the rendezvous relay -----------------------------------------------------------------------

#[tokio::test]
async fn transfer_rendezvous_relays_messages_and_blob_and_cleans_up_on_delete_and_expiry() {
    logs();
    run(|db| async move {
        let dir = upload_dir();
        let owner = first_owner(&db).await;
        let app = app(&db);
        let (_ada, token) = join(&db, &owner, "ada@tinyserver.test", "member").await;

        let (id, capability) = open(&app, &token).await;
        // The token is stored only as its hash.
        let stored: Vec<u8> = sqlx::query_scalar("SELECT token_hash FROM transfer_rendezvous")
            .fetch_one(&db.owner)
            .await
            .expect("row");
        assert_eq!(stored, sha256(&capability));

        // Both devices post with the token alone, no session.
        let first = opaque(65);
        let second = opaque(16 * 1024);
        let (status, body) = post(&app, &capability, "new", &first).await;
        assert_eq!(status, StatusCode::CREATED, "{body}");
        assert_eq!(body, json!({ "seq": 1 }));
        let (status, body) = post(&app, &capability, "old", &second).await;
        assert_eq!(status, StatusCode::CREATED, "{body}");
        assert_eq!(body, json!({ "seq": 2 }));
        let (status, body) = read(&app, &capability, "").await;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(
            body,
            json!([
                { "seq": 1, "sender": "new", "body": STANDARD.encode(&first) },
                { "seq": 2, "sender": "old", "body": STANDARD.encode(&second) },
            ])
        );
        let (_, body) = read(&app, &capability, "?after=1").await;
        assert_eq!(body.as_array().map(Vec::len), Some(1));

        // A read that waits is answered by the next post.
        let waiting = {
            let app = app.clone();
            let capability = capability.clone();
            tokio::spawn(async move { read(&app, &capability, "?after=2&wait=10").await })
        };
        tokio::time::sleep(Duration::from_millis(300)).await;
        let started = Instant::now();
        let third = opaque(100);
        let (status, _) = post(&app, &capability, "new", &third).await;
        assert_eq!(status, StatusCode::CREATED);
        let (status, body) = waiting.await.expect("read");
        assert_eq!(status, StatusCode::OK);
        assert_eq!(
            body,
            json!([{ "seq": 3, "sender": "new", "body": STANDARD.encode(&third) }])
        );
        assert!(started.elapsed() < Duration::from_secs(5));

        // The blob round-trips, with ranges, and is never in the media directory.
        let blob = opaque(200_000);
        let (status, body) = put_blob(&app, &capability, &blob).await;
        assert_eq!(
            status,
            StatusCode::NO_CONTENT,
            "{}",
            String::from_utf8_lossy(&body)
        );
        let files = blob_files(&dir);
        assert_eq!(files.len(), 1);
        assert_eq!(files[0].len(), 64);
        let (status, headers, body) = get_blob(&app, &capability, None).await;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(body, blob);
        assert_eq!(headers[header::ACCEPT_RANGES], "bytes");
        let (status, headers, body) = get_blob(&app, &capability, Some("bytes=10-19")).await;
        assert_eq!(status, StatusCode::PARTIAL_CONTENT);
        assert_eq!(body, blob[10..20].to_vec());
        assert_eq!(
            headers[header::CONTENT_RANGE],
            format!("bytes 10-19/{}", blob.len()).as_str()
        );

        // Either device closes it with the token: everything goes, at once.
        assert_eq!(close(&app, &capability, None).await, StatusCode::NO_CONTENT);
        assert_eq!(rendezvous_rows(&db).await, (0, 0));
        assert!(blob_files(&dir).is_empty());
        let (status, body) = read(&app, &capability, "").await;
        assert_eq!(status, StatusCode::NOT_FOUND);
        assert_eq!(body, json!({ "error": "not_found" }));
        let (status, _, _) = get_blob(&app, &capability, None).await;
        assert_eq!(status, StatusCode::NOT_FOUND);
        assert_eq!(close(&app, &capability, None).await, StatusCode::NOT_FOUND);

        // Expiry: the mailbox stops answering, and the sweep deletes it and its blob.
        let (bea, bea_token) = join(&db, &owner, "bea@tinyserver.test", "member").await;
        let (_, expiring) = open(&app, &bea_token).await;
        let (status, _) = put_blob(&app, &expiring, &opaque(1000)).await;
        assert_eq!(status, StatusCode::NO_CONTENT);
        expire(&db, &expiring).await;
        let (status, _) = read(&app, &expiring, "").await;
        assert_eq!(status, StatusCode::NOT_FOUND);
        let (status, _) = post(&app, &expiring, "new", &opaque(10)).await;
        assert_eq!(status, StatusCode::NOT_FOUND);
        let (status, _, _) = get_blob(&app, &expiring, None).await;
        assert_eq!(status, StatusCode::NOT_FOUND);
        // A file no row names, left by a crash, goes too.
        let orphan = "ab".repeat(32);
        std::fs::write(dir.join("transfer").join(format!("{orphan}.part")), b"x").expect("orphan");
        let swept = db::sweep(&db.runtime).await.expect("sweep");
        assert_eq!(swept.transfer_blobs, 2);
        assert_eq!(rendezvous_rows(&db).await, (0, 0));
        assert!(blob_files(&dir).is_empty());

        // The person who opened one may close it by id, with their session; nobody else may.
        let (cara, cara_token) = join(&db, &owner, "cara@tinyserver.test", "member").await;
        let (cara_id, cara_capability) = open(&app, &cara_token).await;
        assert_eq!(
            close(&app, &cara_id, Some(&bea_token)).await,
            StatusCode::NOT_FOUND
        );
        assert_eq!(close(&app, &cara_id, None).await, StatusCode::NOT_FOUND);
        let (status, _) = read(&app, &cara_capability, "").await;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(
            close(&app, &cara_id, Some(&cara_token)).await,
            StatusCode::NO_CONTENT
        );
        let (status, _) = read(&app, &cara_capability, "").await;
        assert_eq!(status, StatusCode::NOT_FOUND);

        // One at a time: opening another replaces the first, and wakes its readers to 404.
        let (_, replaced) = open(&app, &cara_token).await;
        let waiting = {
            let app = app.clone();
            let replaced = replaced.clone();
            tokio::spawn(async move { read(&app, &replaced, "?wait=10").await })
        };
        tokio::time::sleep(Duration::from_millis(300)).await;
        let (_, current) = open(&app, &cara_token).await;
        let (status, _) = waiting.await.expect("read");
        assert_eq!(status, StatusCode::NOT_FOUND);
        let (status, _) = read(&app, &current, "").await;
        assert_eq!(status, StatusCode::OK);
        let rows: i64 =
            sqlx::query_scalar("SELECT count(*) FROM transfer_rendezvous WHERE user_id = $1::uuid")
                .bind(&cara.user_id)
                .fetch_one(&db.owner)
                .await
                .expect("rows");
        assert_eq!(rows, 1);

        // Deleting the account takes the rest.
        let (status, _) = Call::new(Method::DELETE, "/v1/me")
            .token(&cara_token)
            .json(json!({ "confirm": "delete my account" }))
            .send(&app)
            .await;
        assert!(status.is_success(), "{status}");
        assert_eq!(rendezvous_rows(&db).await, (0, 0));
        let _ = bea;
        let _ = std::fs::remove_dir_all(dir);
        assert_logs_clean(&[&id, &capability, &expiring, &cara_capability, &current]);
    })
    .await;
}

#[tokio::test]
async fn transfer_rendezvous_enforces_size_count_rate_limits_and_uniform_404() {
    logs();
    run(|db| async move {
        let dir = upload_dir();
        let owner = first_owner(&db).await;
        let app = app(&db);
        let (_ada, token) = join(&db, &owner, "ada@tinyserver.test", "member").await;

        // No session, no rendezvous.
        let (status, _) = Call::new(Method::POST, "/v1/transfer/rendezvous")
            .send(&app)
            .await;
        assert_eq!(status, StatusCode::UNAUTHORIZED);

        let (_, capability) = open(&app, &token).await;

        // Messages: 16 KiB at most, not empty, labelled old or new.
        let (status, _) = post(&app, &capability, "new", &opaque(16 * 1024 + 1)).await;
        assert_eq!(status, StatusCode::PAYLOAD_TOO_LARGE);
        let (status, _) = post(&app, &capability, "new", &[]).await;
        assert_eq!(status, StatusCode::BAD_REQUEST);
        let (status, _) = post(&app, &capability, "middle", &opaque(10)).await;
        assert_eq!(status, StatusCode::BAD_REQUEST);
        let (status, _) = Call::new(Method::POST, &format!("/v1/transfer/{capability}/messages"))
            .json(json!({ "sender": "new", "body": "not base64!" }))
            .send(&app)
            .await;
        assert_eq!(status, StatusCode::BAD_REQUEST);
        // A body past 24 KiB is refused before it is read.
        let (status, _, _) = raw(
            &app,
            Method::POST,
            &format!("/v1/transfer/{capability}/messages"),
            None,
            None,
            &[(header::CONTENT_TYPE, "application/json".into())],
            vec![b' '; 25 * 1024],
        )
        .await;
        assert_eq!(status, StatusCode::PAYLOAD_TOO_LARGE);

        // 32 messages, then no more.
        for seq in 1..=32 {
            let (status, body) = post(&app, &capability, "old", &opaque(16)).await;
            assert_eq!(status, StatusCode::CREATED, "{seq}: {body}");
            assert_eq!(body["seq"], seq);
        }
        let (status, body) = post(&app, &capability, "old", &opaque(16)).await;
        assert_eq!(status, StatusCode::TOO_MANY_REQUESTS, "{body}");
        assert_eq!(body["error"], "slow_down");

        // The blob: octet-stream, a declared length, exactly that many bytes, under the cap, and
        // only one.
        sqlx::query("UPDATE server_settings SET e2ee_link_archive_max = 1048576")
            .execute(&db.owner)
            .await
            .expect("cap");
        let blob_path = format!("/v1/transfer/{capability}/blob");
        let (status, _, _) = raw(
            &app,
            Method::PUT,
            &blob_path,
            None,
            None,
            &[
                (header::CONTENT_TYPE, "application/octet-stream".into()),
                (header::CONTENT_LENGTH, "1048577".into()),
            ],
            vec![0u8; 1_048_577],
        )
        .await;
        assert_eq!(status, StatusCode::PAYLOAD_TOO_LARGE);
        let (status, _, _) = raw(
            &app,
            Method::PUT,
            &blob_path,
            None,
            None,
            &[(header::CONTENT_TYPE, "image/png".into())],
            opaque(10),
        )
        .await;
        assert_eq!(status, StatusCode::UNSUPPORTED_MEDIA_TYPE);
        let (status, _, _) = raw(
            &app,
            Method::PUT,
            &blob_path,
            None,
            None,
            &[
                (header::CONTENT_TYPE, "application/octet-stream".into()),
                (header::CONTENT_LENGTH, "100".into()),
            ],
            opaque(50),
        )
        .await;
        assert!(status.is_client_error(), "{status}");
        assert!(blob_files(&dir).is_empty());
        let (status, _) = put_blob(&app, &capability, &opaque(1000)).await;
        assert_eq!(status, StatusCode::NO_CONTENT);
        let (status, body) = put_blob(&app, &capability, &opaque(1000)).await;
        assert_eq!(
            status,
            StatusCode::CONFLICT,
            "{}",
            String::from_utf8_lossy(&body)
        );
        assert_eq!(blob_files(&dir).len(), 1);

        // Unknown, malformed and expired tokens are all the same 404.
        let unknown = URL_SAFE_NO_PAD.encode([7u8; 32]);
        let (_, expired) = {
            let (_bea, bea_token) = join(&db, &owner, "bea@tinyserver.test", "member").await;
            open(&app, &bea_token).await
        };
        expire(&db, &expired).await;
        for bad in [unknown.as_str(), "short", expired.as_str()] {
            let (status, body) = read(&app, bad, "").await;
            assert_eq!(status, StatusCode::NOT_FOUND, "{bad}");
            assert_eq!(body, json!({ "error": "not_found" }));
            let (status, body) = post(&app, bad, "new", &opaque(10)).await;
            assert_eq!(status, StatusCode::NOT_FOUND);
            assert_eq!(body, json!({ "error": "not_found" }));
            let (status, _, body) = get_blob(&app, bad, None).await;
            assert_eq!(status, StatusCode::NOT_FOUND);
            assert_eq!(
                serde_json::from_slice::<Value>(&body).expect("json"),
                json!({ "error": "not_found" })
            );
            let (status, _) = put_blob(&app, bad, &opaque(10)).await;
            assert_eq!(status, StatusCode::NOT_FOUND);
        }
        assert_eq!(close(&app, &unknown, None).await, StatusCode::NOT_FOUND);

        // One client that keeps guessing is told to slow down, even with a good token; another
        // client is not.
        let scanner = "198.51.100.77";
        for _ in 0..20 {
            let token = URL_SAFE_NO_PAD.encode(opaque(32));
            let (status, _, _) = raw(
                &app,
                Method::GET,
                &format!("/v1/transfer/{token}/messages"),
                None,
                Some(scanner),
                &[],
                Vec::new(),
            )
            .await;
            assert_eq!(status, StatusCode::NOT_FOUND);
        }
        let (status, _, body) = raw(
            &app,
            Method::GET,
            &format!("/v1/transfer/{capability}/messages"),
            None,
            Some(scanner),
            &[],
            Vec::new(),
        )
        .await;
        assert_eq!(status, StatusCode::TOO_MANY_REQUESTS);
        assert_eq!(
            serde_json::from_slice::<Value>(&body).expect("json"),
            json!({ "error": "slow_down" })
        );
        let (status, _) = read(&app, &capability, "").await;
        assert_eq!(status, StatusCode::OK);

        // Three rendezvous a minute per person.
        let (_cara, cara_token) = join(&db, &owner, "cara@tinyserver.test", "member").await;
        for _ in 0..3 {
            open(&app, &cara_token).await;
        }
        let (status, body) = Call::new(Method::POST, "/v1/transfer/rendezvous")
            .token(&cara_token)
            .send(&app)
            .await;
        assert_eq!(status, StatusCode::TOO_MANY_REQUESTS, "{body}");
        assert_eq!(body["error"], "slow_down");
        let _ = std::fs::remove_dir_all(dir);
        assert_logs_clean(&[&capability, &expired]);
    })
    .await;
}

#[tokio::test]
async fn transfer_rendezvous_path_token_is_redacted_from_http_logs() {
    logs();
    run(|db| async move {
        let dir = upload_dir();
        let owner = first_owner(&db).await;
        let app = app(&db);
        let (_ada, token) = join(&db, &owner, "ada@tinyserver.test", "member").await;
        let (id, capability) = open(&app, &token).await;

        // Every capability route, successes and refusals alike.
        let (status, _) = post(&app, &capability, "new", &opaque(64)).await;
        assert_eq!(status, StatusCode::CREATED);
        let (status, _) = read(&app, &capability, "?wait=1&after=1").await;
        assert_eq!(status, StatusCode::OK);
        let (status, _) = post(&app, &capability, "middle", &opaque(64)).await;
        assert_eq!(status, StatusCode::BAD_REQUEST);
        let (status, _) = put_blob(&app, &capability, &opaque(4096)).await;
        assert_eq!(status, StatusCode::NO_CONTENT);
        let (status, _, _) = get_blob(&app, &capability, Some("bytes=0-99")).await;
        assert_eq!(status, StatusCode::PARTIAL_CONTENT);
        let (status, _) = put_blob(&app, &capability, &opaque(4096)).await;
        assert_eq!(status, StatusCode::CONFLICT);
        assert_eq!(close(&app, &capability, None).await, StatusCode::NO_CONTENT);
        let (status, _) = read(&app, &capability, "").await;
        assert_eq!(status, StatusCode::NOT_FOUND);

        // The refusals were logged, under the route template and never the path itself.
        let text = logs().text();
        assert!(text.contains("transfer failed") || text.contains("transfer refused"));
        assert!(
            text.contains("/v1/transfer/{token}"),
            "the route template is on the span"
        );
        let hash_hex: String = sha256(&capability)
            .iter()
            .map(|byte| format!("{byte:02x}"))
            .collect();
        assert_logs_clean(&[&capability, &id, &hash_hex, &token]);
        let _ = std::fs::remove_dir_all(dir);
    })
    .await;
}

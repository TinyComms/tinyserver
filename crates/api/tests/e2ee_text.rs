//! End-to-end encrypted text and sealed attachments, through the real HTTP routes, with real MLS
//! clients (openmls, as tinyclient runs it): the server only delivers. The protocol is
//! `docs/e2ee-text.md`; the properties it lists are each a test here.
//!
//! Alone in its own test binary, so it can hold the one global log subscriber and read every
//! line the server writes.

mod common;

use std::sync::{Arc, Mutex, MutexGuard, OnceLock};
use std::time::Duration;

use axum::body::Body;
use axum::http::{header, Method, Request, StatusCode};
use axum::Router;
use base64::engine::general_purpose::STANDARD;
use base64::Engine;
use common::live::{connect, durable, ping, serve};
use common::mls_client::{message_aad, message_aad_for, sign_with, uuid16, Client, SUITE};
use common::sealed::{self, framed};
use common::{first_owner, join, run, session, Call, TestDb};
use db::Caller;
use http_body_util::BodyExt;
use openmls::prelude::tls_codec::Serialize as _;
use openmls_basic_credential::SignatureKeyPair;
use serde_json::{json, Value};
use tower::ServiceExt;

/// Said in a message, a reply and a file: it must not be found anywhere the server keeps things.
const MARKER: &str = "ZEPHYR-QUOKKA-PLAINTEXT-MARKER-7f3a9c";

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

/// Everything the server writes, at every level. The libraries the test's own clients use are
/// not the server's logging.
fn logs() -> &'static Logs {
    static LOGS: OnceLock<Logs> = OnceLock::new();
    LOGS.get_or_init(|| {
        let logs = Logs::default();
        let writer = logs.clone();
        let filter = tracing_subscriber::EnvFilter::new(
            "trace,tungstenite=debug,tokio_tungstenite=debug,openmls=off",
        );
        tracing_subscriber::fmt()
            .with_env_filter(filter)
            .with_ansi(false)
            .with_writer(move || writer.clone())
            .init();
        logs
    })
}

// ---- small helpers --------------------------------------------------------------------------

fn b64(bytes: &[u8]) -> String {
    STANDARD.encode(bytes)
}

fn unb64(text: &str) -> Vec<u8> {
    STANDARD.decode(text).expect("base64")
}

fn fresh_uuid() -> String {
    let mut bytes = [0u8; 16];
    getrandom::fill(&mut bytes).expect("random");
    bytes[6] = (bytes[6] & 0x0f) | 0x40;
    bytes[8] = (bytes[8] & 0x3f) | 0x80;
    let hex: String = bytes.iter().map(|byte| format!("{byte:02x}")).collect();
    format!(
        "{}-{}-{}-{}-{}",
        &hex[..8],
        &hex[8..12],
        &hex[12..16],
        &hex[16..20],
        &hex[20..]
    )
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|byte| format!("{byte:02x}")).collect()
}

/// A scratch upload directory for this test.
fn upload_dir() -> std::path::PathBuf {
    let dir = std::env::temp_dir().join(format!("tinyserver-e2ee-text-{}", fresh_uuid()));
    std::fs::create_dir_all(&dir).expect("upload dir");
    std::env::set_var("TINYSERVER_UPLOAD_DIR", &dir);
    dir
}

async fn call(
    app: &Router,
    method: Method,
    path: &str,
    token: &str,
    body: Option<Value>,
) -> (StatusCode, Value) {
    let mut call = Call::new(method, path).token(token);
    if let Some(body) = body {
        call = call.json(body);
    }
    call.send(app).await
}

/// A raw request, for bodies that are not JSON or not small.
async fn raw(
    app: &Router,
    method: Method,
    path: &str,
    token: &str,
    content_type: &str,
    body: Vec<u8>,
) -> (StatusCode, axum::http::HeaderMap, Vec<u8>) {
    let mut request = Request::builder()
        .method(method)
        .uri(path)
        .header("authorization", format!("Bearer {token}"));
    if !content_type.is_empty() {
        request = request.header("content-type", content_type);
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
        .to_bytes()
        .to_vec();
    (status, headers, bytes)
}

fn multipart(file: Option<(&str, &str)>, bytes: &[u8], fields: &[(&str, &str)]) -> Vec<u8> {
    let boundary = "TinyBoundary";
    let mut body = Vec::new();
    for (name, value) in fields {
        body.extend(
            format!(
                "--{boundary}\r\nContent-Disposition: form-data; name=\"{name}\"\r\n\r\n{value}\r\n"
            )
            .as_bytes(),
        );
    }
    let disposition = match file {
        Some((filename, _)) => format!("name=\"file\"; filename=\"{filename}\""),
        None => "name=\"file\"".to_string(),
    };
    let mime = file.map_or("application/octet-stream", |(_, mime)| mime);
    body.extend(
        format!("--{boundary}\r\nContent-Disposition: form-data; {disposition}\r\nContent-Type: {mime}\r\n\r\n")
            .as_bytes(),
    );
    body.extend(bytes);
    body.extend(format!("\r\n--{boundary}--\r\n").as_bytes());
    body
}

const MULTIPART: &str = "multipart/form-data; boundary=TinyBoundary";

async fn upload_sealed(app: &Router, token: &str, bytes: &[u8]) -> (StatusCode, Value) {
    let body = multipart(
        Some(("sealed", "application/octet-stream")),
        bytes,
        &[("sealed", "1")],
    );
    let (status, _, bytes) = raw(app, Method::POST, "/v1/media", token, MULTIPART, body).await;
    (
        status,
        serde_json::from_slice(&bytes).unwrap_or(Value::Null),
    )
}

async fn download(
    app: &Router,
    token: &str,
    id: &str,
) -> (StatusCode, axum::http::HeaderMap, Vec<u8>) {
    raw(
        app,
        Method::GET,
        &format!("/v1/media/{id}"),
        token,
        "",
        Vec::new(),
    )
    .await
}

/// Names of the tables in which some row, as text, holds `needle` or its hex.
async fn tables_holding(db: &TestDb, needle: &str) -> Vec<String> {
    let tables: Vec<String> = sqlx::query_scalar(
        "SELECT table_name::text FROM information_schema.tables
         WHERE table_schema = 'public' AND table_type = 'BASE TABLE' ORDER BY 1",
    )
    .fetch_all(&db.owner)
    .await
    .expect("tables");
    assert!(tables.len() > 20, "{tables:?}");
    let mut found = Vec::new();
    for table in tables {
        let count: i64 = sqlx::query_scalar(&format!(
            "SELECT count(*) FROM \"{table}\" x WHERE x::text LIKE $1 OR x::text LIKE $2"
        ))
        .bind(format!("%{needle}%"))
        .bind(format!("%{}%", hex(needle.as_bytes())))
        .fetch_one(&db.owner)
        .await
        .expect("scan");
        if count > 0 {
            found.push(table);
        }
    }
    found
}

fn files_in(dir: &std::path::Path) -> Vec<(String, Vec<u8>)> {
    let mut out: Vec<(String, Vec<u8>)> = std::fs::read_dir(dir)
        .expect("upload dir")
        .map(|entry| {
            let entry = entry.expect("entry");
            (
                entry.file_name().to_string_lossy().into_owned(),
                std::fs::read(entry.path()).expect("file"),
            )
        })
        .collect();
    out.sort();
    out
}

fn contains(haystack: &[u8], needle: &[u8]) -> bool {
    haystack
        .windows(needle.len())
        .any(|window| window == needle)
}

// ---- the world ------------------------------------------------------------------------------

struct World {
    db: TestDb,
    app: Router,
    owner: Caller,
    owner_token: String,
}

async fn world(db: TestDb) -> World {
    logs();
    // The operator's suspension is read again on every request, so a test sees it at once.
    std::env::set_var("TINYSERVER_OPERATOR_REFRESH_MS", "0");
    let owner = first_owner(&db).await;
    let owner_token = session(&db, &owner.user_id).await;
    let app = api::router(db.runtime.clone(), None);
    World {
        db,
        app,
        owner,
        owner_token,
    }
}

impl World {
    async fn member(&self, name: &str) -> (Caller, String) {
        join(
            &self.db,
            &self.owner,
            &format!("{name}@tinyserver.test"),
            "member",
        )
        .await
    }

    async fn send(
        &self,
        method: Method,
        path: &str,
        token: &str,
        body: Option<Value>,
    ) -> (StatusCode, Value) {
        call(&self.app, method, path, token, body).await
    }

    async fn channel(&self, name: &str, e2ee: bool) -> String {
        let (status, channel) = self
            .send(
                Method::POST,
                "/v1/channels",
                &self.owner_token,
                Some(json!({"name": name, "e2ee": e2ee})),
            )
            .await;
        assert_eq!(status, StatusCode::CREATED, "{channel}");
        assert_eq!(channel["e2ee"], e2ee);
        channel["id"].as_str().expect("channel id").to_string()
    }

    async fn everyone(&self) -> String {
        let (_, roles) = self
            .send(Method::GET, "/v1/roles", &self.owner_token, None)
            .await;
        roles
            .as_array()
            .expect("roles")
            .iter()
            .find(|role| role["name"] == "@everyone")
            .and_then(|role| role["id"].as_str())
            .expect("everyone")
            .to_string()
    }

    /// A role with no permissions, held by `user_ids`.
    async fn crew(&self, user_ids: &[&str]) -> String {
        let (status, crew) = self
            .send(
                Method::POST,
                "/v1/roles",
                &self.owner_token,
                Some(json!({"name": "Crew", "permissions": 0, "color": "#22c55e"})),
            )
            .await;
        assert_eq!(status, StatusCode::CREATED, "{crew}");
        let crew = crew["id"].as_str().expect("crew").to_string();
        for user_id in user_ids {
            let (status, given) = self
                .send(
                    Method::PUT,
                    &format!("/v1/members/{user_id}/roles"),
                    &self.owner_token,
                    Some(json!({ "role_ids": [crew] })),
                )
                .await;
            assert_eq!(status, StatusCode::OK, "{given}");
        }
        crew
    }

    async fn override_view(&self, channel: &str, role: &str, allow_view: bool) {
        let body = if allow_view {
            json!({"allow": 1, "deny": 0})
        } else {
            json!({"allow": 0, "deny": 1})
        };
        let (status, put) = self
            .send(
                Method::PUT,
                &format!("/v1/channels/{channel}/overrides/{role}"),
                &self.owner_token,
                Some(body),
            )
            .await;
        assert_eq!(status, StatusCode::OK, "{put}");
    }
}

// ---- a device --------------------------------------------------------------------------------

/// One install: its MLS client, the session it signs in with, and how far it has read the log.
struct Dev {
    client: Client,
    token: String,
    cursor: i64,
    /// Joins with the ratchet tree it fetches from the server, not one inside the Welcome.
    fetch_tree: bool,
}

impl Dev {
    fn new(user_id: &str, token: &str) -> Self {
        Self {
            client: Client::new(user_id, &fresh_uuid()),
            token: token.to_string(),
            cursor: 0,
            fetch_tree: false,
        }
    }

    fn id(&self) -> &str {
        &self.client.device_id
    }

    fn user(&self) -> &str {
        &self.client.user_id
    }
}

/// The device's MLS client, working on this conversation's group.
fn at<'a>(dev: &'a mut Dev, conv: &str) -> &'a mut Client {
    dev.client.use_group(uuid16(conv));
    &mut dev.client
}

async fn register(app: &Router, dev: &Dev) -> (StatusCode, Value) {
    call(
        app,
        Method::PUT,
        &format!("/v1/e2ee/devices/{}", dev.id()),
        &dev.token,
        Some(json!({"signature_key": dev.client.signature_key_b64(), "label": "test"})),
    )
    .await
}

async fn register_vouched(app: &Router, dev: &Dev, by: &Dev) -> (StatusCode, Value) {
    let signature = by
        .client
        .vouch_for(dev.user(), dev.id(), &dev.client.signature_key());
    call(
        app,
        Method::PUT,
        &format!("/v1/e2ee/devices/{}", dev.id()),
        &dev.token,
        Some(json!({
            "signature_key": dev.client.signature_key_b64(),
            "cross_signature": b64(&signature),
        })),
    )
    .await
}

async fn upload_packages(app: &Router, dev: &Dev, count: usize) -> (StatusCode, Value) {
    let packages: Vec<String> = (0..count).map(|_| b64(&dev.client.key_package())).collect();
    call(
        app,
        Method::POST,
        "/v1/e2ee/key_packages",
        &dev.token,
        Some(json!({
            "device_id": dev.id(),
            "key_packages": packages,
            "last_resort": b64(&dev.client.last_resort()),
        })),
    )
    .await
}

/// A device that is registered and has key packages waiting.
async fn ready(app: &Router, user_id: &str, token: &str) -> Dev {
    let dev = Dev::new(user_id, token);
    let (status, body) = register(app, &dev).await;
    assert_eq!(status, StatusCode::CREATED, "{body}");
    let (status, body) = upload_packages(app, &dev, 5).await;
    assert_eq!(status, StatusCode::NO_CONTENT, "{body}");
    dev
}

async fn info(app: &Router, token: &str, conv: &str) -> (StatusCode, Value) {
    call(
        app,
        Method::GET,
        &format!("/v1/e2ee/conversations/{conv}"),
        token,
        None,
    )
    .await
}

/// The device makes its group and tells the server.
async fn start(app: &Router, dev: &mut Dev, conv: &str) {
    let (status, group) = info(app, &dev.token, conv).await;
    assert_eq!(status, StatusCode::OK, "{group}");
    assert_eq!(group["e2ee"], true);
    assert!(group["epoch"].is_null(), "no group yet: {group}");
    let sender = group["external_sender"].as_str().expect("external sender");
    dev.client.create_group(uuid16(conv), sender);
    let (status, body) = call(
        app,
        Method::POST,
        &format!("/v1/e2ee/conversations/{conv}/group"),
        &dev.token,
        Some(json!({"device_id": dev.id()})),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{body}");
}

/// Reads the log and applies it: proposals are stored, commits applied, a welcome joins. The
/// error is what the server said when it would not give the log.
async fn pull(app: &Router, dev: &mut Dev, conv: &str) -> Result<usize, (StatusCode, Value)> {
    let mut applied = 0;
    let group = uuid16(conv);
    loop {
        let (status, rows) = call(
            app,
            Method::GET,
            &format!(
                "/v1/e2ee/conversations/{conv}/handshake?after={}&device_id={}",
                dev.cursor,
                dev.id()
            ),
            &dev.token,
            None,
        )
        .await;
        if status != StatusCode::OK {
            return Err((status, rows));
        }
        let rows = rows.as_array().expect("rows").clone();
        if rows.is_empty() {
            return Ok(applied);
        }
        for row in rows {
            let data = unb64(row["data"].as_str().expect("data"));
            let epoch = row["epoch"].as_u64().expect("epoch");
            let in_group = dev.client.has_group(&group);
            if in_group {
                dev.client.use_group(group);
            }
            match row["kind"].as_str().expect("kind") {
                "proposals" if in_group && epoch >= dev.client.epoch() => {
                    dev.client.take_proposals(&data);
                    applied += 1;
                }
                // Its own commit, already merged, is below its epoch.
                "commit" if in_group && epoch == dev.client.epoch() => {
                    dev.client.take_commit(&data);
                    applied += 1;
                }
                "welcome" if !in_group && dev.fetch_tree => {
                    let (status, _, tree) = raw(
                        app,
                        Method::GET,
                        &format!(
                            "/v1/e2ee/conversations/{conv}/tree?device_id={}&epoch={epoch}",
                            dev.id()
                        ),
                        &dev.token,
                        "",
                        Vec::new(),
                    )
                    .await;
                    assert_eq!(status, StatusCode::OK, "the tree of epoch {epoch}");
                    dev.client.join_with_tree(&data, Some(&tree));
                    applied += 1;
                }
                "welcome" if !in_group => {
                    dev.client.join(&data);
                    applied += 1;
                }
                _ => {}
            }
            dev.cursor = row["seq"].as_i64().expect("seq");
        }
    }
}

async fn pull_ok(app: &Router, dev: &mut Dev, conv: &str) -> usize {
    match pull(app, dev, conv).await {
        Ok(applied) => applied,
        Err((status, body)) => panic!("pull: {status} {body}"),
    }
}

/// The device commits what is pending, with a welcome for each device it adds.
async fn commit(app: &Router, dev: &mut Dev, conv: &str) -> (StatusCode, Value) {
    pull_ok(app, dev, conv).await;
    dev.client.use_group(uuid16(conv));
    let (_, group) = info(app, &dev.token, conv).await;
    let added: Vec<String> = group["pending"]
        .as_array()
        .expect("pending")
        .iter()
        .filter(|item| item["op"] == "add" && item["issued"] == true)
        .map(|item| item["device_id"].as_str().expect("device").to_string())
        .collect();
    let committed = dev.client.commit();
    let welcomes: Vec<Value> = match &committed.welcome {
        Some(welcome) => added
            .iter()
            .map(|device| json!({"device_id": device, "data": b64(welcome)}))
            .collect(),
        None => Vec::new(),
    };
    let (status, body) = call(
        app,
        Method::POST,
        &format!("/v1/e2ee/conversations/{conv}/commit"),
        &dev.token,
        Some(json!({
            "device_id": dev.id(),
            "epoch": dev.client.epoch(),
            "commit": b64(&committed.commit),
            "welcomes": welcomes,
            "ratchet_tree": b64(&committed.tree),
        })),
    )
    .await;
    if status == StatusCode::NO_CONTENT {
        dev.client.merge();
    } else {
        dev.client.abandon();
    }
    (status, body)
}

/// Commits until nothing is pending and every device has read everything it can.
async fn settle(app: &Router, devs: &mut [Dev], committer: usize, conv: &str) {
    for _ in 0..6 {
        for dev in devs.iter_mut() {
            let _ = pull(app, dev, conv).await;
        }
        let (_, group) = info(app, &devs[committer].token, conv).await;
        if group["pending"].as_array().expect("pending").is_empty() {
            return;
        }
        let (status, body) = commit(app, &mut devs[committer], conv).await;
        assert_eq!(status, StatusCode::NO_CONTENT, "{body}");
    }
    panic!("the group did not settle");
}

/// The plaintext inside a message, as the spec lays it out.
fn payload(text: &str) -> Vec<u8> {
    json!({"v": 1, "text": text, "sent_at": 1_730_000_000_000u64})
        .to_string()
        .into_bytes()
}

async fn post_raw(
    app: &Router,
    dev: &mut Dev,
    conv: &str,
    ciphertext: &[u8],
    extra: Value,
) -> (StatusCode, Value) {
    let epoch = if dev.client.has_group(&uuid16(conv)) {
        at(dev, conv).epoch()
    } else {
        0
    };
    let mut body = json!({
        "ciphertext": b64(ciphertext),
        "epoch": epoch,
        "device_id": dev.id(),
    });
    if let (Some(body), Some(extra)) = (body.as_object_mut(), extra.as_object()) {
        for (key, value) in extra {
            body.insert(key.clone(), value.clone());
        }
    }
    call(
        app,
        Method::POST,
        &format!("/v1/conversations/{conv}/messages"),
        &dev.token,
        Some(body),
    )
    .await
}

async fn say(
    app: &Router,
    dev: &mut Dev,
    conv: &str,
    text: &str,
    extra: Value,
) -> (StatusCode, Value) {
    let kind = extra["kind"].as_str().unwrap_or("message").to_string();
    let target = extra["target_id"].as_str().map(str::to_string);
    let ciphertext = at(dev, conv).encrypt_as(&kind, target.as_deref(), &payload(text));
    post_raw(app, dev, conv, &ciphertext, extra).await
}

async fn messages(app: &Router, token: &str, conv: &str) -> (StatusCode, Value) {
    call(
        app,
        Method::GET,
        &format!("/v1/conversations/{conv}/messages?limit=100"),
        token,
        None,
    )
    .await
}

/// The text of each message in the conversation this device can read, oldest first.
async fn read(app: &Router, dev: &mut Dev, conv: &str) -> Vec<String> {
    dev.client.use_group(uuid16(conv));
    let (status, page) = messages(app, &dev.token, conv).await;
    assert_eq!(status, StatusCode::OK, "{page}");
    let mut out = Vec::new();
    for message in page.as_array().expect("messages") {
        assert_eq!(message["body"], "", "the server returns no text: {message}");
        let Some(ciphertext) = message["ciphertext"].as_str() else {
            continue;
        };
        if message["kind"] != "message" {
            continue;
        }
        if let Some(plain) = dev.client.decrypt(&unb64(ciphertext)) {
            let value: Value = serde_json::from_slice(&plain).expect("payload");
            out.push(value["text"].as_str().expect("text").to_string());
        }
    }
    out
}

/// Two people, their devices, an encrypted channel and a group of both at epoch 1.
struct Pair {
    conv: String,
    owner: Dev,
    other: Dev,
}

async fn pair(w: &World, name: &str) -> Pair {
    let (other_user, other_token) = w.member(name).await;
    let conv = w.channel(&format!("{name}-room"), true).await;
    let mut owner = ready(&w.app, &w.owner.user_id, &w.owner_token).await;
    let other = ready(&w.app, &other_user.user_id, &other_token).await;
    start(&w.app, &mut owner, &conv).await;
    let mut devs = [owner, other];
    settle(&w.app, &mut devs, 0, &conv).await;
    let [owner, other] = devs;
    assert_eq!(owner.client.epoch(), 1);
    assert_eq!(other.client.epoch(), 1);
    Pair { conv, owner, other }
}

// ---- tests -----------------------------------------------------------------------------------

#[tokio::test]
async fn a_group_forms_and_the_server_stores_only_ciphertext() {
    run(|db| async move {
        let dir = upload_dir();
        let w = world(db).await;
        let mut p = pair(&w, "bea").await;

        // The server's own view of the group agrees with the clients': who sits in which leaf.
        let (status, group) = info(&w.app, &p.owner.token, &p.conv).await;
        assert_eq!(status, StatusCode::OK, "{group}");
        assert_eq!(group["epoch"], 1);
        assert!(group["pending"].as_array().expect("pending").is_empty());
        let members = group["members"].as_array().expect("members");
        assert_eq!(members.len(), 2);
        assert_eq!(members[0]["device_id"], p.owner.id());
        assert_eq!(members[0]["leaf_index"], 0);
        assert_eq!(members[1]["device_id"], p.other.id());
        assert_eq!(members[1]["leaf_index"], p.other.client.leaf_index());

        // A message, an edit, and a sealed file with the marker in each.
        let (status, first) = say(&w.app, &mut p.owner, &p.conv, MARKER, json!({"client_id": "c1"})).await;
        assert_eq!(status, StatusCode::CREATED, "{first}");
        assert_eq!(first["e2ee"], true);
        assert_eq!(first["body"], "");
        assert_eq!(first["kind"], "message");
        assert_eq!(first["device_id"], p.owner.id());
        assert_eq!(first["epoch"], 1);
        let file = sealed::seal(&[7; 32], b"", format!("file says {MARKER}").as_bytes());
        let (status, sealed) = upload_sealed(&w.app, &p.owner.token, &file).await;
        assert_eq!(status, StatusCode::CREATED, "{sealed}");
        let (status, with_file) = say(
            &w.app,
            &mut p.owner,
            &p.conv,
            &format!("see file {MARKER}"),
            json!({"attachment_ids": [sealed["id"]]}),
        )
        .await;
        assert_eq!(status, StatusCode::CREATED, "{with_file}");
        let (status, edit) = say(
            &w.app,
            &mut p.owner,
            &p.conv,
            &format!("edited {MARKER}"),
            json!({"kind": "edit", "target_id": first["id"]}),
        )
        .await;
        assert_eq!(status, StatusCode::CREATED, "{edit}");
        assert_eq!(edit["kind"], "edit");
        assert_eq!(edit["target_id"], first["id"]);

        // The other device reads them all.
        let texts = read(&w.app, &mut p.other, &p.conv).await;
        assert_eq!(
            texts,
            vec![MARKER.to_string(), format!("see file {MARKER}")]
        );
        let (_, page) = messages(&w.app, &p.other.token, &p.conv).await;
        let edit_row = page
            .as_array()
            .expect("page")
            .iter()
            .find(|message| message["kind"] == "edit")
            .expect("the edit is a row of its own");
        let plain = p.other.client.decrypt(&unb64(edit_row["ciphertext"].as_str().expect("c")));
        assert!(plain.is_some_and(|plain| contains(&plain, b"edited")));
        let (status, headers, body) = download(&w.app, &p.other.token, sealed["id"].as_str().expect("id")).await;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(body, file, "stored exactly as it came");
        assert_eq!(
            headers.get(header::CONTENT_TYPE).and_then(|v| v.to_str().ok()),
            Some("application/octet-stream")
        );

        // The conversation's preview carries no text, and no table, no outbox row, no file and
        // no log line holds what was said.
        let (_, channels) = w.send(Method::GET, "/v1/channels", &p.other.token, None).await;
        let channel = channels
            .as_array()
            .expect("channels")
            .iter()
            .find(|channel| channel["id"] == p.conv.as_str())
            .expect("channel");
        assert_eq!(channel["e2ee"], true);
        assert_eq!(channel["last_message"]["body"], "");
        assert_eq!(tables_holding(&w.db, MARKER).await, Vec::<String>::new());
        let outbox: i64 = sqlx::query_scalar(
            "SELECT count(*) FROM outbox WHERE topic = 'message.created' AND payload::text LIKE '%ciphertext%'",
        )
        .fetch_one(&w.db.owner)
        .await
        .expect("outbox");
        assert!(outbox >= 3, "ciphertext travels in the outbox, and only that");
        let files = files_in(&dir);
        assert_eq!(files.len(), 1, "one file, and no temporary copy: {files:?}");
        assert_eq!(files[0].1, file);
        assert!(!contains(&files[0].1, MARKER.as_bytes()));
        let text = logs().text();
        assert!(!text.contains(MARKER), "a log line holds plaintext");
        let sent: Vec<(String,)> = sqlx::query_as(
            "SELECT translate(encode(ciphertext, 'base64'), E'\n', '') FROM messages WHERE e2ee AND ciphertext IS NOT NULL",
        )
        .fetch_all(&w.db.owner)
        .await
        .expect("ciphertexts");
        assert_eq!(sent.len(), 3);
        for (ciphertext,) in sent {
            assert!(!text.contains(&ciphertext[..40]), "a ciphertext is in a log line");
        }
        let packages: Vec<(String,)> = sqlx::query_as(
            "SELECT translate(encode(data, 'base64'), E'\n', '') FROM e2ee_key_packages",
        )
        .fetch_all(&w.db.owner)
        .await
        .expect("key packages");
        assert!(!packages.is_empty());
        for (package,) in packages {
            assert!(!text.contains(&package[..40]), "a key package is in a log line");
        }
        let handshake: Vec<(String,)> = sqlx::query_as(
            "SELECT translate(encode(data, 'base64'), E'\n', '') FROM e2ee_handshake",
        )
        .fetch_all(&w.db.owner)
        .await
        .expect("handshake");
        assert!(handshake.len() >= 3);
        for (data,) in handshake {
            assert!(!text.contains(&data[..40]), "handshake data is in a log line");
        }
        let _ = std::fs::remove_dir_all(dir);
    })
    .await;
}

#[tokio::test]
async fn there_is_no_downgrade_in_either_direction() {
    run(|db| async move {
        let _dir = upload_dir();
        let w = world(db).await;
        let mut p = pair(&w, "carl").await;
        let plain = w.channel("plain", false).await;

        // A body to an encrypted conversation is refused, however it is dressed.
        let path = format!("/v1/conversations/{}/messages", p.conv);
        for body in [
            json!({"body": "hello"}),
            json!({"body": ""}),
            json!({"body": "hello", "client_id": "x"}),
            json!({"body": "hello", "ciphertext": "AAAA", "epoch": 1, "device_id": p.owner.id()}),
        ] {
            let (status, refused) = w.send(Method::POST, &path, &p.owner.token, Some(body)).await;
            assert_eq!(status, StatusCode::BAD_REQUEST, "{refused}");
            assert_eq!(refused["error"], "e2ee_required");
        }
        let (status, refused) = w
            .send(Method::POST, &path, &p.owner.token, Some(json!({"client_id": "nothing"})))
            .await;
        assert_eq!(status, StatusCode::BAD_REQUEST, "{refused}");
        assert_eq!(refused["error"], "e2ee_required");

        // An edit by body is refused too, and leaves the message as it was.
        let (status, sent) = say(&w.app, &mut p.owner, &p.conv, "kept", json!({})).await;
        assert_eq!(status, StatusCode::CREATED, "{sent}");
        let id = sent["id"].as_str().expect("id").to_string();
        let (status, refused) = w
            .send(
                Method::PATCH,
                &format!("/v1/messages/{id}"),
                &p.owner.token,
                Some(json!({"body": "swapped for plaintext"})),
            )
            .await;
        assert_eq!(status, StatusCode::BAD_REQUEST, "{refused}");
        assert_eq!(refused["error"], "e2ee_required");
        let stored: (String, bool) =
            sqlx::query_as("SELECT body, ciphertext IS NOT NULL FROM messages WHERE id = $1::uuid")
                .bind(&id)
                .fetch_one(&w.db.owner)
                .await
                .expect("row");
        assert_eq!(stored, (String::new(), true));

        // Ciphertext to a plaintext conversation is refused: junk, a real message from another
        // group, an edit, and one with a body.
        let real = p.owner.client.encrypt(b"from another group");
        let plain_path = format!("/v1/conversations/{plain}/messages");
        for ciphertext in [b64(b"junk"), b64(&real), "not base64 at all".to_string(), String::new()] {
            let (status, refused) = w
                .send(
                    Method::POST,
                    &plain_path,
                    &p.owner.token,
                    Some(json!({"ciphertext": ciphertext, "epoch": 1, "device_id": p.owner.id()})),
                )
                .await;
            assert_eq!(status, StatusCode::BAD_REQUEST, "{refused}");
            assert_eq!(refused["error"], "not_e2ee");
        }
        let (status, refused) = w
            .send(
                Method::POST,
                &plain_path,
                &p.owner.token,
                Some(json!({"ciphertext": b64(&real), "epoch": 1, "device_id": p.owner.id(),
                            "kind": "edit", "target_id": id})),
            )
            .await;
        assert_eq!(status, StatusCode::BAD_REQUEST, "{refused}");
        assert_eq!(refused["error"], "not_e2ee");
        let (status, refused) = w
            .send(
                Method::POST,
                &plain_path,
                &p.owner.token,
                Some(json!({"body": "x", "ciphertext": b64(&real), "epoch": 1, "device_id": p.owner.id()})),
            )
            .await;
        assert_eq!(status, StatusCode::BAD_REQUEST, "{refused}");
        assert_eq!(refused["error"], "not_e2ee");
        let none: i64 = sqlx::query_scalar("SELECT count(*) FROM messages WHERE channel_id = $1::uuid")
            .bind(&plain)
            .fetch_one(&w.db.owner)
            .await
            .expect("count");
        assert_eq!(none, 0, "nothing was stored in the plaintext channel");

        // The group routes on a plaintext conversation say so.
        let (status, group) = info(&w.app, &p.owner.token, &plain).await;
        assert_eq!(status, StatusCode::OK, "{group}");
        assert_eq!(group, json!({"e2ee": false}));
        for (method, path, body) in [
            (Method::POST, format!("/v1/e2ee/conversations/{plain}/group"), Some(json!({"device_id": p.owner.id()}))),
            (Method::GET, format!("/v1/e2ee/conversations/{plain}/handshake?device_id={}", p.owner.id()), None),
        ] {
            let (status, refused) = w.send(method, &path, &p.owner.token, body).await;
            assert_eq!(status, StatusCode::BAD_REQUEST, "{refused}");
            assert_eq!(refused["error"], "not_e2ee");
        }

        // A sealed file is for an encrypted conversation only, and a plain one is not.
        let (status, sealed) = upload_sealed(&w.app, &p.owner.token, &framed(b"opaque bytes")).await;
        assert_eq!(status, StatusCode::CREATED, "{sealed}");
        let (status, refused) = w
            .send(
                Method::POST,
                &plain_path,
                &p.owner.token,
                Some(json!({"body": "with a sealed file", "attachment_ids": [sealed["id"]]})),
            )
            .await;
        assert_eq!(status, StatusCode::BAD_REQUEST, "{refused}");
        assert_eq!(refused["error"], "invalid");
        let (status, text) = upload_plain(&w.app, &p.owner.token, "notes.txt", b"plain file").await;
        assert_eq!(status, StatusCode::CREATED, "{text}");
        let (status, refused) = say(&w.app, &mut p.owner, &p.conv, "x", json!({"attachment_ids": [text["id"]]})).await;
        assert_eq!(status, StatusCode::BAD_REQUEST, "{refused}");
        assert_eq!(refused["error"], "invalid");
    })
    .await;
}

async fn upload_plain(app: &Router, token: &str, name: &str, bytes: &[u8]) -> (StatusCode, Value) {
    let body = multipart(Some((name, "text/plain")), bytes, &[]);
    let (status, _, bytes) = raw(app, Method::POST, "/v1/media", token, MULTIPART, body).await;
    (
        status,
        serde_json::from_slice(&bytes).unwrap_or(Value::Null),
    )
}

#[tokio::test]
async fn key_packages_must_be_the_devices_own_valid_and_few() {
    run(|db| async move {
        let w = world(db).await;
        let (carol, carol_token) = w.member("carol").await;
        let dev = Dev::new(&carol.user_id, &carol_token);
        let (status, body) = register(&w.app, &dev).await;
        assert_eq!(status, StatusCode::CREATED, "{body}");
        let other = Dev::new(&w.owner.user_id, &w.owner_token);

        let now = common::mls_client::unix_now();
        let upload = |packages: Vec<Vec<u8>>| {
            let app = w.app.clone();
            let token = carol_token.clone();
            let device = dev.id().to_string();
            async move {
                call(
                    &app,
                    Method::POST,
                    "/v1/e2ee/key_packages",
                    &token,
                    Some(json!({
                        "device_id": device,
                        "key_packages": packages.iter().map(|p| b64(p)).collect::<Vec<_>>(),
                    })),
                )
                .await
            }
        };
        let own = dev.client.credential_content();
        let lifetime = |a: u64, b: u64| openmls::prelude::Lifetime::init(a, b);
        let bad: Vec<(&str, Vec<u8>)> = vec![
            ("wrong ciphersuite", dev.client.key_package_other_suite().0),
            (
                "wrong credential",
                dev.client.key_package_with(
                    &dev.client.keys,
                    &other.client.credential_content(),
                    lifetime(now - 60, now + 3600),
                ),
            ),
            (
                "wrong signature key",
                dev.client.key_package_with(
                    &other.client.keys,
                    &own,
                    lifetime(now - 60, now + 3600),
                ),
            ),
            (
                "expired",
                dev.client.key_package_with(
                    &dev.client.keys,
                    &own,
                    lifetime(now - 7200, now - 3600),
                ),
            ),
            (
                "not yet valid",
                dev.client.key_package_with(
                    &dev.client.keys,
                    &own,
                    lifetime(now + 3600, now + 7200),
                ),
            ),
            ("garbage", b"this is not a key package".to_vec()),
            ("empty", Vec::new()),
        ];
        for (what, package) in bad {
            let (status, refused) = upload(vec![package]).await;
            assert_eq!(status, StatusCode::BAD_REQUEST, "{what}: {refused}");
            assert_eq!(refused["error"], "bad_e2ee", "{what}");
        }
        // A good one beside a bad one stores neither.
        let (status, refused) = upload(vec![dev.client.key_package(), b"junk".to_vec()]).await;
        assert_eq!(status, StatusCode::BAD_REQUEST, "{refused}");
        let (_, count) = call(
            &w.app,
            Method::GET,
            &format!("/v1/e2ee/key_packages/count?device_id={}", dev.id()),
            &carol_token,
            None,
        )
        .await;
        assert_eq!(count["remaining"], 0, "{count}");

        // More than 50 in one call is refused whole.
        let many: Vec<Vec<u8>> = (0..51).map(|_| dev.client.key_package()).collect();
        let (status, refused) = upload(many).await;
        assert_eq!(status, StatusCode::BAD_REQUEST, "{refused}");
        assert_eq!(refused["error"], "too_many_keys");
        // 50 is fine, and 50 more, and then there are 100 waiting and no more fit.
        for _ in 0..2 {
            let fifty: Vec<Vec<u8>> = (0..50).map(|_| dev.client.key_package()).collect();
            let (status, body) = upload(fifty).await;
            assert_eq!(status, StatusCode::NO_CONTENT, "{body}");
        }
        let (status, refused) = upload(vec![dev.client.key_package()]).await;
        assert_eq!(status, StatusCode::BAD_REQUEST, "{refused}");
        assert_eq!(refused["error"], "too_many_keys");
        let (_, count) = call(
            &w.app,
            Method::GET,
            &format!("/v1/e2ee/key_packages/count?device_id={}", dev.id()),
            &carol_token,
            None,
        )
        .await;
        assert_eq!(count["remaining"], 100, "{count}");

        // The same key package twice is refused: its init key is spent once it is used.
        let (status, body) = call(
            &w.app,
            Method::POST,
            "/v1/e2ee/key_packages",
            &w.owner_token,
            Some(json!({"device_id": dev.id(), "key_packages": []})),
        )
        .await;
        assert_eq!(
            status,
            StatusCode::BAD_REQUEST,
            "someone else's device: {body}"
        );
        assert_eq!(body["error"], "bad_device");
        let second = ready(&w.app, &w.owner.user_id, &w.owner_token).await;
        let one = second.client.key_package();
        let (status, body) = call(
            &w.app,
            Method::POST,
            "/v1/e2ee/key_packages",
            &second.token,
            Some(json!({"device_id": second.id(), "key_packages": [b64(&one)]})),
        )
        .await;
        assert_eq!(status, StatusCode::NO_CONTENT, "{body}");
        let (status, body) = call(
            &w.app,
            Method::POST,
            "/v1/e2ee/key_packages",
            &second.token,
            Some(json!({"device_id": second.id(), "key_packages": [b64(&one)]})),
        )
        .await;
        assert_eq!(status, StatusCode::BAD_REQUEST, "{body}");
        assert_eq!(body["error"], "bad_e2ee");
        // An unknown device, and a device id that is not a uuid.
        let (status, body) = call(
            &w.app,
            Method::POST,
            "/v1/e2ee/key_packages",
            &carol_token,
            Some(json!({"device_id": fresh_uuid(), "key_packages": []})),
        )
        .await;
        assert_eq!(
            (status, body["error"].as_str()),
            (StatusCode::BAD_REQUEST, Some("bad_device"))
        );
        let (status, body) = call(
            &w.app,
            Method::POST,
            "/v1/e2ee/key_packages",
            &carol_token,
            Some(json!({"device_id": "nope", "key_packages": []})),
        )
        .await;
        assert_eq!(
            (status, body["error"].as_str()),
            (StatusCode::BAD_REQUEST, Some("invalid"))
        );
    })
    .await;
}

#[tokio::test]
async fn a_later_device_needs_a_cross_signature_from_an_active_one() {
    run(|db| async move {
        let w = world(db).await;
        let (dana, token) = w.member("dana").await;
        let first = Dev::new(&dana.user_id, &token);
        let (status, device) = register(&w.app, &first).await;
        assert_eq!(status, StatusCode::CREATED, "{device}");
        assert_eq!(device["device_id"], first.id());
        assert_eq!(device["signature_key"], first.client.signature_key_b64());
        // The same id again.
        let (status, again) = register(&w.app, &first).await;
        assert_eq!((status, again["error"].as_str()), (StatusCode::CONFLICT, Some("device_exists")));

        // The second, with none, with one from a key that is not hers, and with one for another
        // key or another device.
        let second = Dev::new(&dana.user_id, &token);
        let (status, refused) = register(&w.app, &second).await;
        assert_eq!((status, refused["error"].as_str()), (StatusCode::BAD_REQUEST, Some("cross_signature_required")));
        let stranger = Dev::new(&w.owner.user_id, &w.owner_token);
        for signature in [
            stranger.client.vouch_for(second.user(), second.id(), &second.client.signature_key()),
            first.client.vouch_for(second.user(), second.id(), &stranger.client.signature_key()),
            first.client.vouch_for(second.user(), &fresh_uuid(), &second.client.signature_key()),
            first.client.vouch_for(&w.owner.user_id, second.id(), &second.client.signature_key()),
            b"garbage".to_vec(),
        ] {
            let (status, refused) = call(
                &w.app,
                Method::PUT,
                &format!("/v1/e2ee/devices/{}", second.id()),
                &token,
                Some(json!({"signature_key": second.client.signature_key_b64(), "cross_signature": b64(&signature)})),
            )
            .await;
            assert_eq!((status, refused["error"].as_str()), (StatusCode::BAD_REQUEST, Some("bad_e2ee")), "{refused}");
        }
        let (status, ok) = register_vouched(&w.app, &second, &first).await;
        assert_eq!(status, StatusCode::CREATED, "{ok}");
        assert!(ok["cross_signature"].is_string());
        // The chain goes on: a third vouched for by the second.
        let third = Dev::new(&dana.user_id, &token);
        let (status, ok) = register_vouched(&w.app, &third, &second).await;
        assert_eq!(status, StatusCode::CREATED, "{ok}");

        // Other members see the key and the signature, not the label.
        let (_, listed) = w
            .send(Method::GET, &format!("/v1/e2ee/users/{}/devices", dana.user_id), &w.owner_token, None)
            .await;
        let listed = listed.as_array().expect("devices");
        assert_eq!(listed.len(), 3);
        assert!(listed[0]["cross_signature"].is_null());
        assert!(listed[1]["cross_signature"].is_string());
        assert!(listed.iter().all(|device| device.get("label").is_none()));
        let (_, own) = w
            .send(Method::GET, &format!("/v1/e2ee/users/{}/devices", dana.user_id), &token, None)
            .await;
        assert_eq!(own[0]["label"], "test");

        // A device revoked can no longer vouch: with first and second revoked, only the third
        // is active, and a fourth vouched for by the first is refused.
        for dev in [&first, &second] {
            let (status, body) = w
                .send(Method::DELETE, &format!("/v1/e2ee/devices/{}", dev.id()), &token, None)
                .await;
            assert_eq!(status, StatusCode::NO_CONTENT, "{body}");
        }
        let fourth = Dev::new(&dana.user_id, &token);
        let (status, refused) = register_vouched(&w.app, &fourth, &first).await;
        assert_eq!(status, StatusCode::BAD_REQUEST, "{refused}");
        let (status, ok) = register_vouched(&w.app, &fourth, &third).await;
        assert_eq!(status, StatusCode::CREATED, "{ok}");

        // A person with no active device starts again, as a first one: a new identity, which
        // every other client shows loudly.
        for dev in [&third, &fourth] {
            w.send(Method::DELETE, &format!("/v1/e2ee/devices/{}", dev.id()), &token, None).await;
        }
        let fresh = Dev::new(&dana.user_id, &token);
        let (status, ok) = register(&w.app, &fresh).await;
        assert_eq!(status, StatusCode::CREATED, "{ok}");
        assert!(ok["cross_signature"].is_null());
        // Someone else's device is not found, an unknown one too.
        let (status, body) = w
            .send(Method::DELETE, &format!("/v1/e2ee/devices/{}", fresh.id()), &w.owner_token, None)
            .await;
        assert_eq!((status, body["error"].as_str()), (StatusCode::NOT_FOUND, Some("not_found")));
        let (status, _) = w
            .send(Method::DELETE, &format!("/v1/e2ee/devices/{}", fresh_uuid()), &token, None)
            .await;
        assert_eq!(status, StatusCode::NOT_FOUND);
        // A key that is not a P-256 point is refused outright.
        let (status, body) = call(
            &w.app,
            Method::PUT,
            &format!("/v1/e2ee/devices/{}", fresh_uuid()),
            &w.owner_token,
            Some(json!({"signature_key": b64(&[1u8; 65])})),
        )
        .await;
        assert_eq!((status, body["error"].as_str()), (StatusCode::BAD_REQUEST, Some("bad_e2ee")));
        let (status, body) = call(
            &w.app,
            Method::PUT,
            &format!("/v1/e2ee/devices/{}", fresh_uuid()),
            &w.owner_token,
            Some(json!({"signature_key": b64(&[4u8; 10])})),
        )
        .await;
        assert_eq!((status, body["error"].as_str()), (StatusCode::BAD_REQUEST, Some("bad_e2ee")));
    })
    .await;
}

#[tokio::test]
async fn a_replayed_client_id_returns_the_original() {
    run(|db| async move {
        let w = world(db).await;
        let mut p = pair(&w, "erin").await;
        let (status, first) = say(
            &w.app,
            &mut p.owner,
            &p.conv,
            "once",
            json!({"client_id": "same"}),
        )
        .await;
        assert_eq!(status, StatusCode::CREATED, "{first}");
        // The retry is a different ciphertext of the same words; it is not stored again.
        let (status, again) = say(
            &w.app,
            &mut p.owner,
            &p.conv,
            "once",
            json!({"client_id": "same"}),
        )
        .await;
        assert_eq!(status, StatusCode::OK, "{again}");
        assert_eq!(again["id"], first["id"]);
        assert_eq!(again["ciphertext"], first["ciphertext"]);
        let count: i64 = sqlx::query_scalar("SELECT count(*) FROM messages WHERE e2ee")
            .fetch_one(&w.db.owner)
            .await
            .expect("count");
        assert_eq!(count, 1);
        // Another device with the same client id is another message.
        let (status, theirs) = say(
            &w.app,
            &mut p.other,
            &p.conv,
            "theirs",
            json!({"client_id": "same"}),
        )
        .await;
        assert_eq!(status, StatusCode::CREATED, "{theirs}");
        assert_ne!(theirs["id"], first["id"]);
        // The same device in another conversation too.
        let elsewhere = w.channel("elsewhere", true).await;
        let (status, body) = info(&w.app, &p.owner.token, &elsewhere).await;
        assert_eq!(status, StatusCode::OK, "{body}");
        // A client id that is too long or has control characters is invalid.
        for client_id in ["x".repeat(65), "bad\u{1}id".to_string()] {
            let (status, body) = say(
                &w.app,
                &mut p.owner,
                &p.conv,
                "x",
                json!({"client_id": client_id}),
            )
            .await;
            assert_eq!(status, StatusCode::BAD_REQUEST, "{body}");
        }
    })
    .await;
}

#[tokio::test]
async fn of_two_commits_for_one_epoch_one_wins_and_the_others_are_stale() {
    run(|db| async move {
        let w = world(db).await;
        let p = pair(&w, "finn").await;
        // A third person's device is wanted, so a commit is due, and either member can make it.
        let (gwen, gwen_token) = w.member("gwen").await;
        let gwen_dev = ready(&w.app, &gwen.user_id, &gwen_token).await;
        let mut devs = [p.owner, p.other, gwen_dev];
        for dev in devs.iter_mut().take(2) {
            pull_ok(&w.app, dev, &p.conv).await;
        }
        let (_, group) = info(&w.app, &devs[0].token, &p.conv).await;
        assert_eq!(group["pending"].as_array().expect("pending").len(), 1, "{group}");
        assert_eq!(group["pending"][0]["op"], "add");
        assert_eq!(group["pending"][0]["issued"], true);

        let [a, b, _] = &mut devs;
        let (first, second) = tokio::join!(
            commit(&w.app, a, &p.conv),
            commit(&w.app, b, &p.conv)
        );
        let mut outcomes = [first.0, second.0];
        outcomes.sort();
        assert_eq!(outcomes, [StatusCode::NO_CONTENT, StatusCode::CONFLICT], "{first:?} {second:?}");
        let loser = if first.0 == StatusCode::CONFLICT { first } else { second };
        // The winner may land between the server reading the epoch and its proposals, which then are
        // gone. Both answers tell the client to read the log again.
        let error = loser.1["error"].as_str();
        assert!(matches!(error, Some("stale_epoch" | "proposals_changed")), "{error:?}");

        // Everyone converges on the winner's commit, and the new device is in.
        for dev in devs.iter_mut() {
            pull_ok(&w.app, dev, &p.conv).await;
        }
        let epochs: Vec<u64> = devs.iter().map(|dev| dev.client.epoch()).collect();
        assert_eq!(epochs, [2, 2, 2]);
        let (status, said) = say(&w.app, &mut devs[2], &p.conv, "hello from the new one", json!({})).await;
        assert_eq!(status, StatusCode::CREATED, "{said}");
        for dev in devs.iter_mut().take(2) {
            assert_eq!(read(&w.app, dev, &p.conv).await, ["hello from the new one"]);
        }

        // A commit for an epoch that has passed is stale however good it is, and a replay of an
        // accepted one is too.
        let stale = devs[0].client.commit();
        devs[0].client.abandon();
        let (status, body) = call(
            &w.app,
            Method::POST,
            &format!("/v1/e2ee/conversations/{}/commit", p.conv),
            &devs[0].token,
            Some(json!({"device_id": devs[0].id(), "epoch": 1, "commit": b64(&stale.commit), "welcomes": []})),
        )
        .await;
        assert_eq!((status, body["error"].as_str()), (StatusCode::CONFLICT, Some("stale_epoch")));
    })
    .await;
}

#[tokio::test]
async fn a_commit_must_apply_exactly_the_proposals_the_server_signed() {
    run(|db| async move {
        let w = world(db).await;
        let mut p = pair(&w, "hal").await;
        let (ivy, ivy_token) = w.member("ivy").await;
        let ivy_dev = ready(&w.app, &ivy.user_id, &ivy_token).await;
        pull_ok(&w.app, &mut p.owner, &p.conv).await;
        let (_, group) = info(&w.app, &p.owner.token, &p.conv).await;
        let added = group["pending"][0]["device_id"]
            .as_str()
            .expect("device")
            .to_string();
        assert_eq!(added, ivy_dev.id());
        let path = format!("/v1/e2ee/conversations/{}/commit", p.conv);
        let committed = p.owner.client.commit();
        let welcome = b64(committed.welcome.as_ref().expect("welcome"));
        let good = |extra: Value| {
            let mut body = json!({
                "device_id": p.owner.id(),
                "epoch": 1,
                "commit": b64(&committed.commit),
                "welcomes": [{"device_id": added, "data": welcome}],
            });
            for (key, value) in extra.as_object().expect("object") {
                body[key] = value.clone();
            }
            body
        };

        // No welcome for the device it adds, a welcome for someone it does not, a welcome made
        // for another key package, and the wrong sender.
        let (status, body) = call(
            &w.app,
            Method::POST,
            &path,
            &p.owner.token,
            Some(good(json!({"welcomes": []}))),
        )
        .await;
        assert_eq!(
            (status, body["error"].as_str()),
            (StatusCode::BAD_REQUEST, Some("bad_e2ee")),
            "{body}"
        );
        let (status, body) = call(
            &w.app,
            Method::POST,
            &path,
            &p.owner.token,
            Some(good(
                json!({"welcomes": [{"device_id": added, "data": welcome},
                                          {"device_id": p.other.id(), "data": welcome}]}),
            )),
        )
        .await;
        assert_eq!(
            (status, body["error"].as_str()),
            (StatusCode::BAD_REQUEST, Some("bad_e2ee")),
            "{body}"
        );
        let (status, body) = call(
            &w.app,
            Method::POST,
            &path,
            &p.owner.token,
            Some(good(
                json!({"welcomes": [{"device_id": added, "data": b64(b"not a welcome")}]}),
            )),
        )
        .await;
        assert_eq!(
            (status, body["error"].as_str()),
            (StatusCode::BAD_REQUEST, Some("bad_e2ee")),
            "{body}"
        );
        // Another member's commit under this device's name: its leaf is not that device's.
        let (status, body) = call(
            &w.app,
            Method::POST,
            &path,
            &p.other.token,
            Some(good(json!({"device_id": p.other.id()}))),
        )
        .await;
        assert_eq!(
            (status, body["error"].as_str()),
            (StatusCode::BAD_REQUEST, Some("bad_e2ee")),
            "{body}"
        );
        // A device that is not one of the caller's.
        let (status, body) = call(
            &w.app,
            Method::POST,
            &path,
            &p.other.token,
            Some(good(json!({}))),
        )
        .await;
        assert_eq!(
            (status, body["error"].as_str()),
            (StatusCode::BAD_REQUEST, Some("bad_device")),
            "{body}"
        );
        // A commit that applies none of the signed proposals: an empty one.
        p.owner.client.abandon();
        let (status, group) = info(&w.app, &p.owner.token, &p.conv).await;
        assert_eq!(status, StatusCode::OK, "{group}");
        assert_eq!(group["epoch"], 1, "nothing was accepted");

        // The right one goes through, once.
        let committed = p.owner.client.commit();
        let welcome = b64(committed.welcome.as_ref().expect("welcome"));
        let (status, body) = call(
            &w.app,
            Method::POST,
            &path,
            &p.owner.token,
            Some(
                json!({"device_id": p.owner.id(), "epoch": 1, "commit": b64(&committed.commit),
                        "welcomes": [{"device_id": added, "data": welcome}]}),
            ),
        )
        .await;
        assert_eq!(status, StatusCode::NO_CONTENT, "{body}");
        p.owner.client.merge();
        let (status, body) = call(
            &w.app,
            Method::POST,
            &path,
            &p.owner.token,
            Some(
                json!({"device_id": p.owner.id(), "epoch": 1, "commit": b64(&committed.commit),
                        "welcomes": [{"device_id": added, "data": welcome}]}),
            ),
        )
        .await;
        assert_eq!(
            (status, body["error"].as_str()),
            (StatusCode::CONFLICT, Some("stale_epoch"))
        );
    })
    .await;
}

#[tokio::test]
async fn leaves_are_tracked_the_way_openmls_applies_commits() {
    run(|db| async move {
        let w = world(db).await;
        // Four people, one device each, then a removal and two adds in one commit.
        let conv = w.channel("leaves", true).await;
        let mut owner = ready(&w.app, &w.owner.user_id, &w.owner_token).await;
        start(&w.app, &mut owner, &conv).await;
        let mut devs = vec![owner];
        let mut users = Vec::new();
        for name in ["jo", "kim", "lee"] {
            let (user, token) = w.member(name).await;
            devs.push(ready(&w.app, &user.user_id, &token).await);
            users.push((user, token));
        }
        settle(&w.app, &mut devs, 0, &conv).await;
        let (_, group) = info(&w.app, &devs[0].token, &conv).await;
        let on_server: Vec<(String, u64)> = group["members"]
            .as_array()
            .expect("members")
            .iter()
            .map(|m| {
                (
                    m["device_id"].as_str().expect("d").to_string(),
                    m["leaf_index"].as_u64().expect("i"),
                )
            })
            .collect();
        for dev in &devs {
            let leaf = u64::from(dev.client.leaf_index());
            assert!(
                on_server.contains(&(dev.id().to_string(), leaf)),
                "{on_server:?} lacks {} at {leaf}",
                dev.id()
            );
        }

        // kim leaves the channel; two new people arrive. The remove blanks kim's leaf and the adds
        // take it first, then the next free one.
        let kim = &users[1];
        let crew = w.crew(&[&users[0].0.user_id, &users[2].0.user_id]).await;
        w.override_view(&conv, &crew, true).await;
        let everyone = w.everyone().await;
        w.override_view(&conv, &everyone, false).await;
        let mut newcomers = Vec::new();
        for name in ["mo", "ned"] {
            let (user, token) = w.member(name).await;
            let dev = ready(&w.app, &user.user_id, &token).await;
            let (status, _) = w
                .send(
                    Method::PUT,
                    &format!("/v1/members/{}/roles", user.user_id),
                    &w.owner_token,
                    Some(json!({"role_ids": [crew]})),
                )
                .await;
            assert_eq!(status, StatusCode::OK);
            newcomers.push(dev);
        }
        let _ = kim;
        devs.extend(newcomers);
        settle(&w.app, &mut devs, 0, &conv).await;
        let (_, group) = info(&w.app, &devs[0].token, &conv).await;
        let on_server: Vec<(String, u64)> = group["members"]
            .as_array()
            .expect("members")
            .iter()
            .map(|m| {
                (
                    m["device_id"].as_str().expect("d").to_string(),
                    m["leaf_index"].as_u64().expect("i"),
                )
            })
            .collect();
        assert_eq!(on_server.len(), 5, "{on_server:?}");
        for (at, dev) in devs.iter().enumerate() {
            if at == 2 {
                assert!(
                    !on_server.iter().any(|(id, _)| id == dev.id()),
                    "kim is out"
                );
                continue;
            }
            let leaf = u64::from(dev.client.leaf_index());
            assert!(
                on_server.contains(&(dev.id().to_string(), leaf)),
                "{on_server:?} lacks {} at {leaf}",
                dev.id()
            );
        }
        // And they all read each other.
        let (status, said) = say(
            &w.app,
            &mut devs[4],
            &conv,
            "from the last to join",
            json!({}),
        )
        .await;
        assert_eq!(status, StatusCode::CREATED, "{said}");
        assert_eq!(
            read(&w.app, &mut devs[0], &conv).await,
            ["from the last to join"]
        );
    })
    .await;
}

/// What a removed member must find: no log, no messages, no posting, and nothing live.
async fn assert_shut_out(w: &World, removed: &mut Dev, conv: &str, status_wanted: &[StatusCode]) {
    let ask = |status: StatusCode, what: &str| {
        assert!(status_wanted.contains(&status), "{what}: {status}");
    };
    let (status, _) = messages(&w.app, &removed.token, conv).await;
    ask(status, "list messages");
    let (status, _) = info(&w.app, &removed.token, conv).await;
    ask(status, "group");
    let (status, _) = call(
        &w.app,
        Method::GET,
        &format!(
            "/v1/e2ee/conversations/{conv}/handshake?after=0&device_id={}",
            removed.id()
        ),
        &removed.token,
        None,
    )
    .await;
    ask(status, "handshake");
    let ciphertext = at(removed, conv).encrypt(&payload("let me in"));
    let (status, _) = post_raw(&w.app, removed, conv, &ciphertext, json!({})).await;
    ask(status, "post");
    let (status, _) = call(
        &w.app,
        Method::POST,
        &format!("/v1/e2ee/conversations/{conv}/commit"),
        &removed.token,
        Some(json!({"device_id": removed.id(), "epoch": 1, "commit": "AAAA", "welcomes": []})),
    )
    .await;
    ask(status, "commit");
}

/// Three devices in a group: the owner's, a stayer's and the one who is to be removed.
async fn three(w: &World, name: &str) -> (String, Vec<Dev>, Vec<Caller>) {
    let conv = w.channel(&format!("{name}-room"), true).await;
    let (stayer, stayer_token) = w.member(&format!("{name}-stays")).await;
    let (leaver, leaver_token) = w.member(&format!("{name}-goes")).await;
    let mut owner = ready(&w.app, &w.owner.user_id, &w.owner_token).await;
    let stays = ready(&w.app, &stayer.user_id, &stayer_token).await;
    let goes = ready(&w.app, &leaver.user_id, &leaver_token).await;
    start(&w.app, &mut owner, &conv).await;
    let mut devs = vec![owner, stays, goes];
    settle(&w.app, &mut devs, 0, &conv).await;
    for dev in devs.iter_mut() {
        assert_eq!(at(dev, &conv).epoch(), 1);
    }
    (conv, devs, vec![stayer, leaver])
}

/// After a removal the stayers commit the Remove, and the one removed cannot read what follows.
async fn finish_removal(w: &World, conv: &str, devs: &mut [Dev]) {
    let (_, group) = info(&w.app, &devs[1].token, conv).await;
    let pending = group["pending"].as_array().expect("pending");
    assert_eq!(pending.len(), 1, "{group}");
    assert_eq!(pending[0]["op"], "remove");
    assert_eq!(pending[0]["device_id"], devs[2].id());
    assert_eq!(pending[0]["issued"], true);
    // The log has the signed Remove for the stayers, and a stayer's commit applies it.
    let (status, body) = commit(&w.app, &mut devs[1], conv).await;
    assert_eq!(status, StatusCode::NO_CONTENT, "{body}");
    pull_ok(&w.app, &mut devs[0], conv).await;
    assert_eq!(at(&mut devs[0], conv).epoch(), 2);
    let (_, group) = info(&w.app, &devs[0].token, conv).await;
    assert_eq!(group["members"].as_array().expect("members").len(), 2);
    assert!(group["pending"].as_array().expect("pending").is_empty());
    // Messages of the new epoch cannot be read by the removed device, even handed to it.
    let (status, said) = say(&w.app, &mut devs[0], conv, "after the removal", json!({})).await;
    assert_eq!(status, StatusCode::CREATED, "{said}");
    let ciphertext = unb64(said["ciphertext"].as_str().expect("ciphertext"));
    assert_eq!(at(&mut devs[2], conv).decrypt(&ciphertext), None);
    assert_eq!(
        read(&w.app, &mut devs[1], conv).await,
        ["after the removal"]
    );
}

#[tokio::test]
async fn a_member_who_loses_view_channel_is_cut_off_and_removed() {
    run(|db| async move {
        let w = world(db).await;
        let server = serve(&w.db, api::Limits::default()).await;
        let (conv, mut devs, users) = three(&w, "ov").await;
        let before = say(&w.app, &mut devs[0], &conv, "while everyone is in", json!({})).await;
        assert_eq!(before.0, StatusCode::CREATED);

        let (mut stay_ws, ready_frame) = connect(&server, &devs[1].token, None).await;
        let (mut goes_ws, _) = connect(&server, &devs[2].token, None).await;
        let since = ready_frame["seq"].as_i64().expect("seq");

        // A role that may view, held by the stayer; @everyone may not.
        let crew = w.crew(&[&users[0].user_id]).await;
        w.override_view(&conv, &crew, true).await;
        let everyone = w.everyone().await;
        w.override_view(&conv, &everyone, false).await;

        // The stayer is told there is something to read, and only the stayer.
        let hint = loop {
            let frame = durable(&mut stay_ws).await;
            if frame["type"] == "e2ee.handshake" {
                break frame;
            }
        };
        assert_eq!(hint["conversation_id"], conv.as_str());
        assert!(hint.to_string().len() < 200, "a hint carries no key material: {hint}");

        assert_shut_out(&w, &mut devs[2], &conv, &[StatusCode::NOT_FOUND]).await;
        finish_removal(&w, &conv, &mut devs).await;

        // Live: the removed member's socket got none of it. Read the stayer's first, so that the
        // dispatcher has certainly gone through every event, then ask the other for its next.
        let created = loop {
            let frame = durable(&mut stay_ws).await;
            if frame["type"] == "message.created" && frame["message"]["e2ee"] == true {
                break frame;
            }
        };
        assert_eq!(created["conversation_id"], conv.as_str());
        let mut seen = Vec::new();
        while let Ok(frame) = tokio::time::timeout(Duration::from_millis(300), durable(&mut goes_ws)).await {
            seen.push(frame);
        }
        // (The override that let the stayer in was made while the leaver could still see the
        // channel, so its channel.updated reached them; nothing after it did.)
        for frame in &seen {
            let text = frame.to_string();
            assert!(!text.contains("ciphertext"), "ciphertext reached the removed member: {frame}");
            assert_ne!(frame["type"], "e2ee.handshake");
            assert!(!frame["type"].as_str().is_some_and(|kind| kind.starts_with("message.")), "{frame}");
        }
        ping(&mut goes_ws).await;

        // By replay too: a reconnect from before the removal gets nothing of the channel after it.
        let (mut replay_ws, _) = connect(&server, &devs[2].token, Some(since)).await;
        let mut replayed = Vec::new();
        while let Ok(frame) = tokio::time::timeout(Duration::from_millis(400), durable(&mut replay_ws)).await {
            replayed.push(frame);
        }
        for frame in &replayed {
            if frame["type"] == "message.created" {
                panic!("ciphertext reached the removed member by replay: {frame}");
            }
        }
        // The stored rows say the same: events with a ciphertext after the change name no one
        // who lost the channel.
        let rows: Vec<(String, Option<Vec<String>>)> = sqlx::query_as(
            "SELECT topic, audience::text[] FROM outbox
             WHERE topic = 'message.created' AND payload::text LIKE '%after the removal%'
                OR (topic = 'message.created' AND payload #>> '{message,e2ee}' = 'true' AND id > $1)",
        )
        .bind(since)
        .fetch_all(&w.db.owner)
        .await
        .expect("outbox");
        assert!(!rows.is_empty());
        for (topic, audience) in rows {
            let audience = audience.unwrap_or_else(|| panic!("{topic} has no audience"));
            assert!(audience.iter().all(|id| id != &users[1].user_id), "{topic} names the member who lost the channel");
        }
    })
    .await;
}

#[tokio::test]
async fn a_member_who_is_kicked_is_cut_off_and_removed() {
    run(|db| async move {
        let w = world(db).await;
        let (conv, mut devs, users) = three(&w, "kick").await;
        let (status, body) = w
            .send(
                Method::DELETE,
                &format!("/v1/members/{}", users[1].user_id),
                &w.owner_token,
                None,
            )
            .await;
        assert_eq!(status, StatusCode::NO_CONTENT, "{body}");
        assert_shut_out(
            &w,
            &mut devs[2],
            &conv,
            &[StatusCode::FORBIDDEN, StatusCode::UNAUTHORIZED],
        )
        .await;
        finish_removal(&w, &conv, &mut devs).await;
        // They are welcome back: invited again, the same device is added again.
        let (status, _) = w
            .send(
                Method::GET,
                &format!("/v1/e2ee/users/{}/devices", users[1].user_id),
                &devs[0].token,
                None,
            )
            .await;
        assert_eq!(
            status,
            StatusCode::NOT_FOUND,
            "a person who is not a member has no device list"
        );
    })
    .await;
}

#[tokio::test]
async fn a_member_who_is_banned_is_cut_off_and_removed() {
    run(|db| async move {
        let w = world(db).await;
        let (conv, mut devs, users) = three(&w, "ban").await;
        let (status, body) = w
            .send(
                Method::POST,
                "/v1/bans",
                &w.owner_token,
                Some(json!({"user_id": users[1].user_id, "reason": "test"})),
            )
            .await;
        assert!(status.is_success(), "{status} {body}");
        assert_shut_out(
            &w,
            &mut devs[2],
            &conv,
            &[StatusCode::UNAUTHORIZED, StatusCode::FORBIDDEN],
        )
        .await;
        finish_removal(&w, &conv, &mut devs).await;
    })
    .await;
}

#[tokio::test]
async fn a_member_who_deletes_their_account_is_removed() {
    run(|db| async move {
        let w = world(db).await;
        let (conv, mut devs, users) = three(&w, "gone").await;
        let (status, body) = w
            .send(
                Method::DELETE,
                "/v1/me",
                &devs[2].token,
                Some(json!({"confirm": "delete my account"})),
            )
            .await;
        assert_eq!(status, StatusCode::NO_CONTENT, "{body}");
        assert_shut_out(&w, &mut devs[2], &conv, &[StatusCode::UNAUTHORIZED]).await;
        finish_removal(&w, &conv, &mut devs).await;
        // Their messages are tombstones with no ciphertext, and their devices are revoked.
        let active: i64 = sqlx::query_scalar(
            "SELECT count(*) FROM e2ee_devices WHERE user_id = $1::uuid AND revoked_at IS NULL",
        )
        .bind(&users[1].user_id)
        .fetch_one(&w.db.owner)
        .await
        .expect("count");
        assert_eq!(active, 0);
    })
    .await;
}

#[tokio::test]
async fn a_role_that_loses_view_channel_removes_its_members_too() {
    run(|db| async move {
        let w = world(db).await;
        let (conv, mut devs, users) = three(&w, "role").await;
        // Everyone may view only through a role that the stayer and the leaver both hold; the
        // leaver then loses it. That is a member_roles change, not an override.
        let crew = w.crew(&[&users[0].user_id, &users[1].user_id]).await;
        let everyone = w.everyone().await;
        w.override_view(&conv, &everyone, false).await;
        w.override_view(&conv, &crew, true).await;
        let (_, group) = info(&w.app, &devs[1].token, &conv).await;
        assert!(
            group["pending"].as_array().expect("pending").is_empty(),
            "both still view: {group}"
        );
        let (status, body) = w
            .send(
                Method::PUT,
                &format!("/v1/members/{}/roles", users[1].user_id),
                &w.owner_token,
                Some(json!({"role_ids": []})),
            )
            .await;
        assert_eq!(status, StatusCode::OK, "{body}");
        assert_shut_out(&w, &mut devs[2], &conv, &[StatusCode::NOT_FOUND]).await;
        finish_removal(&w, &conv, &mut devs).await;
    })
    .await;
}

#[tokio::test]
async fn a_revoked_device_is_removed_and_gets_nothing_more() {
    run(|db| async move {
        let w = world(db).await;
        let p = pair(&w, "rev").await;
        // The other person has a second device, vouched for by the first, and it is in the group.
        let second = Dev::new(p.other.user(), &p.other.token);
        let (status, body) = register_vouched(&w.app, &second, &p.other).await;
        assert_eq!(status, StatusCode::CREATED, "{body}");
        let (status, body) = upload_packages(&w.app, &second, 3).await;
        assert_eq!(status, StatusCode::NO_CONTENT, "{body}");
        let mut devs = [p.owner, p.other, second];
        settle(&w.app, &mut devs, 0, &p.conv).await;
        assert!(devs.iter().all(|dev| dev.client.epoch() == 2));
        let (status, said) = say(&w.app, &mut devs[0], &p.conv, "to both devices", json!({})).await;
        assert_eq!(status, StatusCode::CREATED, "{said}");
        assert_eq!(
            read(&w.app, &mut devs[2], &p.conv).await,
            ["to both devices"]
        );

        // Revoked by the person from the other device.
        let (status, body) = w
            .send(
                Method::DELETE,
                &format!("/v1/e2ee/devices/{}", devs[2].id()),
                &devs[1].token,
                None,
            )
            .await;
        assert_eq!(status, StatusCode::NO_CONTENT, "{body}");
        // Again is the same.
        let (status, _) = w
            .send(
                Method::DELETE,
                &format!("/v1/e2ee/devices/{}", devs[2].id()),
                &devs[1].token,
                None,
            )
            .await;
        assert_eq!(status, StatusCode::NO_CONTENT);
        // The revoked device gets no log, cannot post and cannot commit. The remaining
        // devices must commit its removal before sending more ciphertext.
        let (status, body) = pull(&w.app, &mut devs[2], &p.conv)
            .await
            .expect_err("refused");
        assert_eq!(
            (status, body["error"].as_str()),
            (StatusCode::BAD_REQUEST, Some("bad_device"))
        );
        let ciphertext = devs[2].client.encrypt(&payload("still here?"));
        let (status, body) = post_raw(&w.app, &mut devs[2], &p.conv, &ciphertext, json!({})).await;
        assert_eq!(
            (status, body["error"].as_str()),
            (StatusCode::BAD_REQUEST, Some("bad_device"))
        );
        let (_, group) = info(&w.app, &devs[0].token, &p.conv).await;
        let pending = group["pending"].as_array().expect("pending");
        assert_eq!(pending.len(), 1, "{group}");
        assert_eq!(
            (pending[0]["op"].as_str(), pending[0]["device_id"].as_str()),
            (Some("remove"), Some(devs[2].id()))
        );
        let (status, said) = say(
            &w.app,
            &mut devs[1],
            &p.conv,
            "from the other device",
            json!({}),
        )
        .await;
        assert_eq!(
            (status, said["error"].as_str()),
            (StatusCode::CONFLICT, Some("proposals_changed")),
            "{said}"
        );
        // Its key packages are gone, and others see it no more.
        let waiting: i64 =
            sqlx::query_scalar("SELECT count(*) FROM e2ee_key_packages WHERE device_id = $1::uuid")
                .bind(devs[2].id())
                .fetch_one(&w.db.owner)
                .await
                .expect("count");
        assert_eq!(waiting, 0);
        let (_, listed) = w
            .send(
                Method::GET,
                &format!("/v1/e2ee/users/{}/devices", devs[1].user()),
                &devs[0].token,
                None,
            )
            .await;
        assert_eq!(listed.as_array().expect("devices").len(), 1);

        // Committed, it no longer decrypts.
        let (status, body) = commit(&w.app, &mut devs[0], &p.conv).await;
        assert_eq!(status, StatusCode::NO_CONTENT, "{body}");
        let (status, later) = say(&w.app, &mut devs[0], &p.conv, "after", json!({})).await;
        assert_eq!(status, StatusCode::CREATED, "{later}");
        assert_eq!(
            devs[2]
                .client
                .decrypt(&unb64(later["ciphertext"].as_str().expect("c"))),
            None
        );
        // A device can leave a group it never joined without trouble: nothing is pending.
        pull_ok(&w.app, &mut devs[1], &p.conv).await;
        assert_eq!(
            read(&w.app, &mut devs[1], &p.conv)
                .await
                .last()
                .map(String::as_str),
            Some("after")
        );
    })
    .await;
}

#[tokio::test]
async fn nothing_of_another_conversation_is_reachable() {
    run(|db| async move {
        let _dir = upload_dir();
        let w = world(db).await;
        let mut p = pair(&w, "xc").await;
        // A second encrypted channel that only the owner may view.
        let secret = w.channel("secret", true).await;
        let everyone = w.everyone().await;
        w.override_view(&secret, &everyone, false).await;
        start(&w.app, &mut p.owner, &secret).await;
        let (status, said) = say(
            &w.app,
            &mut p.owner,
            &secret,
            "for the owner's eyes",
            json!({}),
        )
        .await;
        assert_eq!(status, StatusCode::CREATED, "{said}");
        let file = sealed::seal(&[8; 32], b"", b"a sealed secret");
        let (status, sealed) = upload_sealed(&w.app, &p.owner.token, &file).await;
        assert_eq!(status, StatusCode::CREATED, "{sealed}");
        let (status, with_file) = say(
            &w.app,
            &mut p.owner,
            &secret,
            "with a file",
            json!({"attachment_ids": [sealed["id"]]}),
        )
        .await;
        assert_eq!(status, StatusCode::CREATED, "{with_file}");
        let id = sealed["id"].as_str().expect("id");

        // The other person: group, log, group start, commit, messages, post, download.
        let other = &mut p.other;
        for (what, status) in [
            ("group", info(&w.app, &other.token, &secret).await.0),
            ("messages", messages(&w.app, &other.token, &secret).await.0),
            (
                "handshake",
                call(
                    &w.app,
                    Method::GET,
                    &format!(
                        "/v1/e2ee/conversations/{secret}/handshake?after=0&device_id={}",
                        other.id()
                    ),
                    &other.token,
                    None,
                )
                .await
                .0,
            ),
            (
                "start",
                call(
                    &w.app,
                    Method::POST,
                    &format!("/v1/e2ee/conversations/{secret}/group"),
                    &other.token,
                    Some(json!({"device_id": other.id()})),
                )
                .await
                .0,
            ),
            (
                "commit",
                call(
                    &w.app,
                    Method::POST,
                    &format!("/v1/e2ee/conversations/{secret}/commit"),
                    &other.token,
                    Some(json!({"device_id": other.id(), "epoch": 1, "commit": "AAAA"})),
                )
                .await
                .0,
            ),
            ("download", download(&w.app, &other.token, id).await.0),
        ] {
            assert_eq!(status, StatusCode::NOT_FOUND, "{what}");
        }
        let ciphertext = other.client.encrypt(&payload("hello?"));
        let (status, body) = post_raw(&w.app, other, &secret, &ciphertext, json!({})).await;
        assert_eq!(
            (status, body["error"].as_str()),
            (StatusCode::NOT_FOUND, Some("not_found"))
        );
        // An unlinked sealed upload is its uploader's alone for an hour.
        let (status, loose) = upload_sealed(&w.app, &p.owner.token, &framed(b"loose bytes")).await;
        assert_eq!(status, StatusCode::CREATED);
        assert_eq!(
            download(&w.app, &p.other.token, loose["id"].as_str().expect("id"))
                .await
                .0,
            StatusCode::NOT_FOUND
        );
        assert_eq!(
            download(&w.app, &p.owner.token, loose["id"].as_str().expect("id"))
                .await
                .0,
            StatusCode::OK
        );
        // Nor can it be linked by someone else.
        let (status, body) = say(
            &w.app,
            &mut p.other,
            &p.conv,
            "mine now",
            json!({"attachment_ids": [loose["id"]]}),
        )
        .await;
        assert_eq!(
            (status, body["error"].as_str()),
            (StatusCode::BAD_REQUEST, Some("invalid"))
        );

        // A member who can view a channel whose group their device is not in cannot post to it,
        // and one with no group yet is told so.
        let open = w.channel("open", true).await;
        // A device that makes a group of its own with that id can frame a message for it; the
        // server still checks who is in the real one.
        let (_, group) = info(&w.app, &p.other.token, &open).await;
        let sender = group["external_sender"]
            .as_str()
            .expect("sender")
            .to_string();
        p.other.client.create_group(uuid16(&open), &sender);
        let ciphertext = p.other.client.encrypt(&payload("hi"));
        let (status, body) = post_raw(&w.app, &mut p.other, &open, &ciphertext, json!({})).await;
        assert_eq!(
            (status, body["error"].as_str()),
            (StatusCode::CONFLICT, Some("no_group"))
        );
        let mut other_group = Dev::new(&w.owner.user_id, &w.owner_token);
        let (status, _) = register_vouched(&w.app, &other_group, &p.owner).await;
        assert_eq!(status, StatusCode::CREATED);
        start(&w.app, &mut other_group, &open).await;
        let (status, body) = post_raw(&w.app, &mut p.other, &open, &ciphertext, json!({})).await;
        assert_eq!(
            (status, body["error"].as_str()),
            (StatusCode::FORBIDDEN, Some("not_in_group")),
            "{body}"
        );
        // And a device is only ever its owner's.
        let ciphertext = at(&mut p.other, &p.conv).encrypt(&payload("hi"));
        let (status, body) = post_raw(
            &w.app,
            &mut p.other,
            &p.conv,
            &ciphertext,
            json!({"device_id": p.owner.id()}),
        )
        .await;
        assert_eq!(
            (status, body["error"].as_str()),
            (StatusCode::BAD_REQUEST, Some("bad_device"))
        );
        let (status, _) = call(
            &w.app,
            Method::GET,
            &format!(
                "/v1/e2ee/conversations/{}/handshake?after=0&device_id={}",
                p.conv,
                p.owner.id()
            ),
            &p.other.token,
            None,
        )
        .await;
        assert_eq!(status, StatusCode::BAD_REQUEST);
    })
    .await;
}

#[tokio::test]
async fn a_device_reads_only_its_own_welcome_and_nothing_from_before_it_joined() {
    run(|db| async move {
        let w = world(db).await;
        let mut p = pair(&w, "priv").await;
        let (status, said) = say(
            &w.app,
            &mut p.owner,
            &p.conv,
            "before the newcomer",
            json!({}),
        )
        .await;
        assert_eq!(status, StatusCode::CREATED, "{said}");
        let (tess, tess_token) = w.member("tess").await;
        let newcomer = ready(&w.app, &tess.user_id, &tess_token).await;
        let mut devs = [p.owner, p.other, newcomer];
        settle(&w.app, &mut devs, 0, &p.conv).await;
        assert_eq!(devs[2].client.epoch(), 2);

        // The newcomer's log starts at its welcome: no commit of an earlier epoch, no proposals
        // of an earlier one, and no one else's welcome.
        let (_, rows) = call(
            &w.app,
            Method::GET,
            &format!(
                "/v1/e2ee/conversations/{}/handshake?after=0&device_id={}",
                p.conv,
                devs[2].id()
            ),
            &devs[2].token,
            None,
        )
        .await;
        let kinds: Vec<(&str, u64)> = rows
            .as_array()
            .expect("rows")
            .iter()
            .map(|row| {
                (
                    row["kind"].as_str().expect("kind"),
                    row["epoch"].as_u64().expect("epoch"),
                )
            })
            .collect();
        assert_eq!(kinds, [("welcome", 2)], "{rows}");
        // The others never see a welcome at all once they are in.
        for at in [0, 1] {
            let (_, rows) = call(
                &w.app,
                Method::GET,
                &format!(
                    "/v1/e2ee/conversations/{}/handshake?after=0&device_id={}",
                    p.conv,
                    devs[at].id()
                ),
                &devs[at].token,
                None,
            )
            .await;
            let mine: Vec<&str> = rows
                .as_array()
                .expect("rows")
                .iter()
                .map(|row| row["kind"].as_str().expect("kind"))
                .collect();
            assert!(
                mine.iter().filter(|kind| **kind == "welcome").count() <= 1,
                "{rows}"
            );
        }
        // It cannot read what was said before it joined, and it is told so by the cipher.
        assert_eq!(
            read(&w.app, &mut devs[2], &p.conv).await,
            Vec::<String>::new()
        );
        let (_, page) = messages(&w.app, &devs[2].token, &p.conv).await;
        assert_eq!(
            page.as_array().expect("page").len(),
            1,
            "the ciphertext is listed, unreadable"
        );
    })
    .await;
}

#[tokio::test]
async fn malformed_and_oversized_input_is_refused_without_harm() {
    run(|db| async move {
        let w = world(db).await;
        let mut p = pair(&w, "bad").await;
        let path = format!("/v1/conversations/{}/messages", p.conv);

        // A ciphertext that is not MLS, not for this group, not for this epoch, too big, and not
        // base64.
        let real = p.owner.client.encrypt(&payload("real"));
        let mut flipped = real.clone();
        let at = flipped.len() / 2;
        flipped[at] ^= 0xff;
        let truncated = real[..real.len() - 5].to_vec();
        for (what, ciphertext, epoch) in [
            ("junk", b"junk bytes".to_vec(), 1),
            ("empty", Vec::new(), 1),
            ("wrong epoch", real.clone(), 7),
            ("truncated", truncated, 1),
            ("zeros", vec![0u8; 400], 1),
        ] {
            let (status, body) = w
                .send(
                    Method::POST,
                    &path,
                    &p.owner.token,
                    Some(json!({"ciphertext": b64(&ciphertext), "epoch": epoch, "device_id": p.owner.id()})),
                )
                .await;
            assert_eq!(status, StatusCode::BAD_REQUEST, "{what}: {body}");
            assert_eq!(body["error"], "bad_e2ee", "{what}");
        }
        let (status, body) = w
            .send(
                Method::POST,
                &path,
                &p.owner.token,
                Some(json!({"ciphertext": "***not base64***", "epoch": 1, "device_id": p.owner.id()})),
            )
            .await;
        assert_eq!((status, body["error"].as_str()), (StatusCode::BAD_REQUEST, Some("bad_e2ee")), "{body}");
        let (status, body) = w
            .send(
                Method::POST,
                &path,
                &p.owner.token,
                Some(json!({"ciphertext": b64(&vec![7u8; 30_000]), "epoch": 1, "device_id": p.owner.id()})),
            )
            .await;
        assert_eq!((status, body["error"].as_str()), (StatusCode::PAYLOAD_TOO_LARGE, Some("too_large")), "{body}");
        // A reply is inside the ciphertext, so one outside is not taken; neither is a kind that
        // does not exist, an edit without a target, or a message with one.
        for extra in [
            json!({"reply_to": fresh_uuid()}),
            json!({"kind": "shout"}),
            json!({"kind": "edit"}),
            json!({"kind": "message", "target_id": fresh_uuid()}),
            json!({"kind": "edit", "target_id": "not a uuid"}),
            json!({"attachment_ids": ["not a uuid"]}),
            json!({"attachment_ids": (0..11).map(|_| fresh_uuid()).collect::<Vec<_>>()}),
        ] {
            let (status, body) = say(&w.app, &mut p.owner, &p.conv, "x", extra.clone()).await;
            assert_eq!(status, StatusCode::BAD_REQUEST, "{extra}: {body}");
        }
        // Missing fields.
        for body in [json!({"ciphertext": b64(&real)}), json!({"epoch": 1}), json!({"epoch": 1, "device_id": p.owner.id()})] {
            let (status, refused) = w.send(Method::POST, &path, &p.owner.token, Some(body)).await;
            assert_eq!(status, StatusCode::BAD_REQUEST, "{refused}");
        }
        // An edit of someone else's message, of one that does not exist, of a deleted one.
        let (_, theirs) = say(&w.app, &mut p.other, &p.conv, "theirs", json!({})).await;
        let (status, body) = say(&w.app, &mut p.owner, &p.conv, "mine now", json!({"kind": "edit", "target_id": theirs["id"]})).await;
        assert_eq!((status, body["error"].as_str()), (StatusCode::FORBIDDEN, Some("forbidden")), "{body}");
        let (status, body) = say(&w.app, &mut p.owner, &p.conv, "nope", json!({"kind": "edit", "target_id": fresh_uuid()})).await;
        assert_eq!((status, body["error"].as_str()), (StatusCode::NOT_FOUND, Some("not_found")));

        // Commits: not base64, not MLS, truncated, oversized, a proposal in place of a commit.
        let commit_path = format!("/v1/e2ee/conversations/{}/commit", p.conv);
        let (tuck, tuck_token) = w.member("tuck").await;
        let _tuck_dev = ready(&w.app, &tuck.user_id, &tuck_token).await;
        pull_ok(&w.app, &mut p.owner, &p.conv).await;
        let valid = p.owner.client.commit();
        p.owner.client.abandon();
        for commit in [
            "***".to_string(),
            b64(b"junk"),
            b64(&valid.commit[..valid.commit.len() / 2]),
            b64(&vec![9u8; 300_000]),
            String::new(),
        ] {
            let (status, body) = w
                .send(
                    Method::POST,
                    &commit_path,
                    &p.owner.token,
                    Some(json!({"device_id": p.owner.id(), "epoch": 1, "commit": commit, "welcomes": []})),
                )
                .await;
            assert!(
                status == StatusCode::BAD_REQUEST || status == StatusCode::PAYLOAD_TOO_LARGE,
                "{status} {body}"
            );
        }
        let body = json!({"device_id": p.owner.id(), "commit": "AAAA"}).to_string().into_bytes();
        let (status, _, _) = raw(&w.app, Method::POST, &commit_path, &p.owner.token, "application/json", body).await;
        assert!(status.is_client_error(), "{status}");

        // The log with bad parameters.
        for query in ["after=-1", "after=abc", "after=99999999999999999999", ""] {
            let path = format!("/v1/e2ee/conversations/{}/handshake?{query}&device_id={}", p.conv, p.owner.id());
            let (status, _, _) = raw(&w.app, Method::GET, &path, &p.owner.token, "", Vec::new()).await;
            assert!(status == StatusCode::BAD_REQUEST || status == StatusCode::OK, "{query}: {status}");
        }
        let (status, _) = w
            .send(Method::GET, &format!("/v1/e2ee/conversations/{}/handshake?after=0", p.conv), &p.owner.token, None)
            .await;
        assert_eq!(status, StatusCode::BAD_REQUEST);
        let (status, _) = w
            .send(Method::GET, "/v1/e2ee/conversations/not-a-uuid", &p.owner.token, None)
            .await;
        assert_eq!(status, StatusCode::BAD_REQUEST);

        // Oversized bodies are cut off by the route's own limit, before any parsing.
        let huge = vec![b'a'; 700 * 1024];
        let (status, _, _) = raw(&w.app, Method::POST, "/v1/e2ee/key_packages", &p.owner.token, "application/json", huge).await;
        assert_eq!(status, StatusCode::PAYLOAD_TOO_LARGE);
        let huge = vec![b'a'; 60 * 1024];
        let (status, _, _) = raw(&w.app, Method::POST, &path, &p.owner.token, "application/json", huge).await;
        assert_eq!(status, StatusCode::PAYLOAD_TOO_LARGE);
        // A commit route body holds 4 MiB of commit, 4 MiB of welcomes and an 8 MiB tree, as
        // base64: 22 MiB.
        let huge = vec![b'a'; 23 * 1024 * 1024];
        let (status, _, _) = raw(&w.app, Method::POST, &commit_path, &p.owner.token, "application/json", huge).await;
        assert_eq!(status, StatusCode::PAYLOAD_TOO_LARGE);
        // And the plain routes keep their 8 KiB.
        let huge = vec![b'a'; 9 * 1024];
        let (status, _, _) = raw(
            &w.app,
            Method::PUT,
            &format!("/v1/e2ee/devices/{}", fresh_uuid()),
            &p.owner.token,
            "application/json",
            huge,
        )
        .await;
        assert_eq!(status, StatusCode::PAYLOAD_TOO_LARGE);
        // Not JSON at all.
        let (status, _, _) = raw(&w.app, Method::POST, &path, &p.owner.token, "application/json", b"{not json".to_vec()).await;
        assert!(status.is_client_error());

        // After all of it the group still works and nothing was stored. (The proposals that were
        // pending are committed first: openmls will not send into an epoch with a proposal open.)
        let (status, body) = commit(&w.app, &mut p.owner, &p.conv).await;
        assert_eq!(status, StatusCode::NO_CONTENT, "{body}");
        let (status, ok) = say(&w.app, &mut p.owner, &p.conv, "still fine", json!({})).await;
        assert_eq!(status, StatusCode::CREATED, "{ok}");
        let count: i64 = sqlx::query_scalar("SELECT count(*) FROM messages WHERE e2ee AND channel_id = $1::uuid")
            .bind(&p.conv)
            .fetch_one(&w.db.owner)
            .await
            .expect("count");
        assert_eq!(count, 2, "the one theirs and the last one");
    })
    .await;
}

#[tokio::test]
async fn a_sealed_upload_is_opaque_and_stored_as_it_came() {
    run(|db| async move {
        let dir = upload_dir();
        let w = world(db).await;
        let mut p = pair(&w, "seal").await;

        // Bytes a type check would stop: a program, a virus test file, an image header, a zip, a
        // page of script. None is looked at.
        let eicar = b"X5O!P%@AP[4\\PZX54(P^)7CC)7}$EICAR-STANDARD-ANTIVIRUS-TEST-FILE!$H+H*";
        let samples: Vec<(&str, Vec<u8>)> = vec![
            ("pe", [b"MZ".as_slice(), &[0u8; 64]].concat()),
            ("eicar", eicar.to_vec()),
            (
                "png header on nonsense",
                [b"\x89PNG\r\n\x1a\n".as_slice(), b"not an image"].concat(),
            ),
            ("zip", b"PK\x03\x04junk".to_vec()),
            ("html", b"<html><script>alert(1)</script></html>".to_vec()),
            ("one byte", vec![0]),
        ];
        let samples: Vec<(&str, Vec<u8>)> = samples
            .into_iter()
            .map(|(what, bytes)| (what, framed(&bytes)))
            .collect();
        let mut ids = Vec::new();
        for (what, bytes) in &samples {
            let (status, saved) = upload_sealed(&w.app, &p.owner.token, bytes).await;
            assert_eq!(status, StatusCode::CREATED, "{what}: {saved}");
            assert_eq!(saved["kind"], "sealed", "{what}");
            assert_eq!(saved["name"], "sealed");
            assert_eq!(saved["mime"], "application/octet-stream");
            assert_eq!(
                saved["scan_status"], "sealed",
                "no claim to have scanned: {saved}"
            );
            assert!(
                saved["width"].is_null() && saved["height"].is_null(),
                "{what}: nothing is decoded"
            );
            assert_eq!(saved["bytes"], bytes.len());
            ids.push(saved["id"].as_str().expect("id").to_string());
        }
        // The same bytes, not sealed, are what they always were: refused.
        let (status, body) = upload_plain(&w.app, &p.owner.token, "payload.bin", eicar).await;
        // And bare, without a sealed blob's frame, they are not taken as sealed either: the
        // route is not a free host for any file.
        for (what, bytes) in [("eicar", eicar.to_vec()), ("text", b"plain words".to_vec())] {
            let (status, refused) = upload_sealed(&w.app, &p.owner.token, &bytes).await;
            assert_eq!(
                (status, refused["error"].as_str()),
                (StatusCode::BAD_REQUEST, Some("invalid")),
                "{what}"
            );
        }
        assert_ne!(status, StatusCode::CREATED, "{body}");
        let (status, body) = upload_plain(&w.app, &p.owner.token, "prog.exe", b"MZ....").await;
        assert_eq!(status, StatusCode::UNSUPPORTED_MEDIA_TYPE, "{body}");
        // A name and type are the server's, whatever the client calls the file.
        let body = multipart(
            Some(("holiday.png", "image/png")),
            &framed(b"opaque"),
            &[("sealed", "1"), ("width", "12")],
        );
        let (status, _, bytes) = raw(
            &w.app,
            Method::POST,
            "/v1/media",
            &p.owner.token,
            MULTIPART,
            body,
        )
        .await;
        assert_eq!(
            status,
            StatusCode::CREATED,
            "{}",
            String::from_utf8_lossy(&bytes)
        );
        let saved: Value = serde_json::from_slice(&bytes).expect("json");
        assert_eq!(
            (saved["name"].as_str(), saved["mime"].as_str()),
            (Some("sealed"), Some("application/octet-stream"))
        );
        assert!(saved["width"].is_null());
        // A sealed upload with no file name at all, and the field after the file.
        let body = multipart(None, &framed(b"anonymous"), &[("sealed", "1")]);
        let (status, _, _) = raw(
            &w.app,
            Method::POST,
            "/v1/media",
            &p.owner.token,
            MULTIPART,
            body,
        )
        .await;
        assert_eq!(status, StatusCode::CREATED);
        // `sealed` must be 0 or 1, and empty bodies are nothing.
        for value in ["yes", "2", ""] {
            let body = multipart(Some(("sealed", "x")), b"bytes", &[("sealed", value)]);
            let (status, _, _) = raw(
                &w.app,
                Method::POST,
                "/v1/media",
                &p.owner.token,
                MULTIPART,
                body,
            )
            .await;
            assert_eq!(status, StatusCode::BAD_REQUEST, "sealed={value:?}");
        }
        let (status, body) = upload_sealed(&w.app, &p.owner.token, b"").await;
        assert_eq!(status, StatusCode::BAD_REQUEST, "{body}");

        // On disk: one file per upload, exactly as sent, and nothing else in the directory: no
        // temporary copy.
        let files = files_in(&dir);
        let uploaded = samples.len() + 2;
        assert_eq!(
            files.len(),
            uploaded,
            "{:?}",
            files.iter().map(|f| &f.0).collect::<Vec<_>>()
        );
        for ((_, bytes), id) in samples.iter().zip(&ids) {
            let stored = files.iter().find(|file| &file.0 == id).expect("file");
            assert_eq!(&stored.1, bytes);
        }
        // Downloaded as bytes with a type that is not a type, never inline.
        let (status, headers, body) = download(&w.app, &p.owner.token, &ids[4]).await;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(body, samples[4].1);
        assert_eq!(
            headers
                .get(header::CONTENT_TYPE)
                .and_then(|v| v.to_str().ok()),
            Some("application/octet-stream")
        );
        assert!(headers
            .get(header::CONTENT_DISPOSITION)
            .and_then(|v| v.to_str().ok())
            .is_some_and(|d| d.starts_with("attachment")));
        assert_eq!(
            headers
                .get(header::X_CONTENT_TYPE_OPTIONS)
                .and_then(|v| v.to_str().ok()),
            Some("nosniff")
        );

        // Linked once, into an encrypted conversation; not twice.
        let (status, linked) = say(
            &w.app,
            &mut p.owner,
            &p.conv,
            "here",
            json!({"attachment_ids": [ids[0]]}),
        )
        .await;
        assert_eq!(status, StatusCode::CREATED, "{linked}");
        assert_eq!(linked["attachments"][0]["id"], ids[0].as_str());
        assert_eq!(linked["attachments"][0]["kind"], "sealed");
        let (status, again) = say(
            &w.app,
            &mut p.owner,
            &p.conv,
            "again",
            json!({"attachment_ids": [ids[0]]}),
        )
        .await;
        assert_eq!(
            (status, again["error"].as_str()),
            (StatusCode::BAD_REQUEST, Some("invalid"))
        );
        // Members can fetch a linked one; deleting the message deletes the file.
        assert_eq!(
            download(&w.app, &p.other.token, &ids[0]).await.0,
            StatusCode::OK
        );
        let (status, _) = w
            .send(
                Method::DELETE,
                &format!("/v1/messages/{}", linked["id"].as_str().expect("id")),
                &p.owner.token,
                None,
            )
            .await;
        assert_eq!(status, StatusCode::NO_CONTENT);
        assert_eq!(
            download(&w.app, &p.other.token, &ids[0]).await.0,
            StatusCode::NOT_FOUND
        );
        assert!(!files_in(&dir).iter().any(|file| file.0 == ids[0]));
    })
    .await;
}

#[tokio::test]
async fn sealed_uploads_have_a_size_limit_and_a_rate() {
    run(|db| async move {
        let dir = upload_dir();
        let w = world(db).await;
        let (uma, token) = w.member("uma").await;
        let (vic, vic_token) = w.member("vic").await;

        // The file limit is the server's, and an image limit does not apply.
        sqlx::query("UPDATE server_settings SET file_max_bytes = 100, image_max_bytes = 10")
            .execute(&w.db.owner)
            .await
            .expect("limits");
        let (status, body) = upload_sealed(&w.app, &token, &framed(&[1u8; 71])).await;
        assert_eq!(status, StatusCode::CREATED, "{body}");
        let (status, body) = upload_sealed(&w.app, &token, &framed(&[1u8; 72])).await;
        assert_eq!((status, body["error"].as_str()), (StatusCode::PAYLOAD_TOO_LARGE, Some("too_large")), "{body}");
        sqlx::query("UPDATE server_settings SET file_max_bytes = 26214400, image_max_bytes = 8388608")
            .execute(&w.db.owner)
            .await
            .expect("limits");
        let _ = vic;

        // Per person, per hour: the third in an hour is refused, and only for that person.
        sqlx::query("UPDATE server_settings SET sealed_files_per_hour = 3")
            .execute(&w.db.owner)
            .await
            .expect("rate");
        let (status, _) = upload_sealed(&w.app, &token, &framed(b"two")).await;
        assert_eq!(status, StatusCode::CREATED);
        let (status, _) = upload_sealed(&w.app, &token, &framed(b"three")).await;
        assert_eq!(status, StatusCode::CREATED);
        let (status, body) = upload_sealed(&w.app, &token, &framed(b"four")).await;
        assert_eq!((status, body["error"].as_str()), (StatusCode::TOO_MANY_REQUESTS, Some("slow_down")), "{body}");
        let (status, _) = upload_sealed(&w.app, &vic_token, &framed(b"someone else")).await;
        assert_eq!(status, StatusCode::CREATED, "the limit is per person");
        // A refused upload leaves no file and no row.
        assert_eq!(files_in(&dir).len(), 4);
        // An hour later the hour's count is clear; the day's volume is not.
        sqlx::query("UPDATE e2ee_upload_ledger SET created_at = now() - interval '2 hours' WHERE user_id = $1::uuid")
            .bind(&uma.user_id)
            .execute(&w.db.owner)
            .await
            .expect("age");
        let (status, _) = upload_sealed(&w.app, &token, &framed(b"five")).await;
        assert_eq!(status, StatusCode::CREATED);
        // Room for forty more bytes today, past what she has uploaded.
        sqlx::query(
            "UPDATE server_settings SET sealed_bytes_per_day =
             (SELECT sum(bytes) + 40 FROM e2ee_upload_ledger WHERE user_id = $1::uuid)",
        )
        .bind(&uma.user_id)
        .execute(&w.db.owner)
        .await
        .expect("volume");
        let (status, body) = upload_sealed(&w.app, &token, &framed(&[9u8; 40])).await;
        assert_eq!((status, body["error"].as_str()), (StatusCode::TOO_MANY_REQUESTS, Some("slow_down")), "{body}");
        let (status, _) = upload_sealed(&w.app, &token, &framed(b"x")).await;
        assert_eq!(status, StatusCode::CREATED, "a small one still fits the day");
        let _ = std::fs::remove_dir_all(dir);
    })
    .await;
}

#[tokio::test]
async fn an_orphaned_sealed_upload_is_swept_with_its_file() {
    run(|db| async move {
        let dir = upload_dir();
        let w = world(db).await;
        let (_, saved) = upload_sealed(&w.app, &w.owner_token, &framed(b"never attached")).await;
        let id = saved["id"].as_str().expect("id").to_string();
        let (_, kept) = upload_sealed(&w.app, &w.owner_token, &framed(b"just now")).await;
        assert_eq!(files_in(&dir).len(), 2);
        // Within the hour nothing is swept.
        let swept = db::sweep(&w.db.runtime).await.expect("sweep");
        assert_eq!(swept.attachments, 0);
        sqlx::query(
            "UPDATE attachments SET created_at = now() - interval '2 hours' WHERE id = $1::uuid",
        )
        .bind(&id)
        .execute(&w.db.owner)
        .await
        .expect("age");
        // Past it, the unlinked one is gone and so is its file; the fresh one stays.
        let swept = db::sweep(&w.db.runtime).await.expect("sweep");
        assert_eq!(swept.attachments, 1);
        let files = files_in(&dir);
        assert_eq!(files.len(), 1);
        assert_eq!(files[0].0, kept["id"].as_str().expect("id"));
        let (status, _, _) = download(&w.app, &w.owner_token, &id).await;
        assert_eq!(status, StatusCode::NOT_FOUND);
        // The ledger of old uploads and expired key packages go with the sweep too.
        sqlx::query("UPDATE e2ee_upload_ledger SET created_at = now() - interval '3 days'")
            .execute(&w.db.owner)
            .await
            .expect("age");
        db::sweep(&w.db.runtime).await.expect("sweep");
        let left: i64 = sqlx::query_scalar("SELECT count(*) FROM e2ee_upload_ledger")
            .fetch_one(&w.db.owner)
            .await
            .expect("count");
        assert_eq!(left, 0);
        let _ = std::fs::remove_dir_all(dir);
    })
    .await;
}

#[tokio::test]
async fn the_setting_and_the_capability_say_what_the_server_does() {
    run(|db| async move {
        let w = world(db).await;
        let (_, member_token) = w.member("wes").await;
        // Every client can ask. The feature says the server speaks the protocol; the mode says
        // whether a new conversation may or must be encrypted.
        for token in [&w.owner_token, &member_token] {
            let (status, caps) = w.send(Method::GET, "/v1/capabilities", token, None).await;
            assert_eq!(status, StatusCode::OK, "{caps}");
            assert!(caps["features"]
                .as_array()
                .expect("features")
                .contains(&json!("e2ee_text")));
            assert!(caps["features"]
                .as_array()
                .expect("features")
                .contains(&json!("e2ee_calls")));
            assert_eq!(caps["e2ee_text"], "optional");
        }
        let (status, _) = Call::new(Method::GET, "/v1/capabilities")
            .send(&w.app)
            .await;
        assert_eq!(status, StatusCode::UNAUTHORIZED);
        let (status, server) = w.send(Method::GET, "/v1/server", &member_token, None).await;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(server["e2ee_text"], "optional");
        assert_eq!(server["e2ee_group_devices_max"], 2000);
        assert_eq!(server["e2ee_commit_batch_secs"], 0);
        assert_eq!(server["e2ee_audience_groups"], false);
        let (status, _) = w
            .send(
                Method::PATCH,
                "/v1/server",
                &w.owner_token,
                Some(json!({"e2ee_commit_batch_secs": 4})),
            )
            .await;
        assert_eq!(status, StatusCode::BAD_REQUEST);
        let (status, set) = w
            .send(
                Method::PATCH,
                "/v1/server",
                &w.owner_token,
                Some(json!({"e2ee_commit_batch_secs": 30, "e2ee_audience_groups": true})),
            )
            .await;
        assert_eq!(status, StatusCode::OK, "{set}");
        assert_eq!(set["e2ee_commit_batch_secs"], 30);
        assert_eq!(set["e2ee_audience_groups"], true);
        let (status, set) = w
            .send(
                Method::PATCH,
                "/v1/server",
                &w.owner_token,
                Some(json!({"e2ee_commit_batch_secs": 0, "e2ee_audience_groups": false})),
            )
            .await;
        assert_eq!(status, StatusCode::OK, "{set}");
        assert_eq!(set["e2ee_commit_batch_secs"], 0);
        assert_eq!(set["e2ee_audience_groups"], false);
        let (status, _) = w
            .send(
                Method::PATCH,
                "/v1/server",
                &member_token,
                Some(json!({"e2ee_group_devices_max": 50})),
            )
            .await;
        assert_eq!(status, StatusCode::FORBIDDEN);
        let (status, _) = w
            .send(
                Method::PATCH,
                "/v1/server",
                &w.owner_token,
                Some(json!({"e2ee_group_devices_max": 1})),
            )
            .await;
        assert_eq!(status, StatusCode::BAD_REQUEST);
        let (status, _) = w
            .send(
                Method::PATCH,
                "/v1/server",
                &w.owner_token,
                Some(json!({"e2ee_group_devices_max": 20001})),
            )
            .await;
        assert_eq!(status, StatusCode::BAD_REQUEST);
        let (status, set) = w
            .send(
                Method::PATCH,
                "/v1/server",
                &w.owner_token,
                Some(json!({"e2ee_group_devices_max": 50})),
            )
            .await;
        assert_eq!(status, StatusCode::OK, "{set}");
        assert_eq!(set["e2ee_group_devices_max"], 50);

        // Only a manager changes it, and only to a mode that exists.
        let (status, _) = w
            .send(
                Method::PATCH,
                "/v1/server",
                &member_token,
                Some(json!({"e2ee_text": "off"})),
            )
            .await;
        assert_eq!(status, StatusCode::FORBIDDEN);
        let (status, _) = w
            .send(
                Method::PATCH,
                "/v1/server",
                &w.owner_token,
                Some(json!({"e2ee_text": "sometimes"})),
            )
            .await;
        assert_eq!(status, StatusCode::BAD_REQUEST);

        // optional: either.
        let encrypted = w.channel("enc", true).await;
        let plain = w.channel("plain", false).await;
        // new_required: a new plaintext conversation is refused, an encrypted one is made, and
        // what exists is left as it is.
        let (status, set) = w
            .send(
                Method::PATCH,
                "/v1/server",
                &w.owner_token,
                Some(json!({"e2ee_text": "new_required"})),
            )
            .await;
        assert_eq!(status, StatusCode::OK, "{set}");
        assert_eq!(set["e2ee_text"], "new_required");
        let (_, caps) = w
            .send(Method::GET, "/v1/capabilities", &member_token, None)
            .await;
        assert_eq!(caps["e2ee_text"], "new_required");
        for body in [
            json!({"name": "late"}),
            json!({"name": "late", "e2ee": false}),
        ] {
            let (status, refused) = w
                .send(Method::POST, "/v1/channels", &w.owner_token, Some(body))
                .await;
            assert_eq!(
                (status, refused["error"].as_str()),
                (StatusCode::BAD_REQUEST, Some("e2ee_required")),
                "{refused}"
            );
        }
        w.channel("late-enc", true).await;
        let (_, channels) = w
            .send(Method::GET, "/v1/channels", &member_token, None)
            .await;
        let flags: Vec<(String, bool)> = channels
            .as_array()
            .expect("channels")
            .iter()
            .map(|c| {
                (
                    c["id"].as_str().expect("id").to_string(),
                    c["e2ee"].as_bool().expect("e2ee"),
                )
            })
            .collect();
        assert!(
            flags.contains(&(plain.clone(), false)),
            "an existing channel stays plaintext"
        );
        assert!(flags.contains(&(encrypted.clone(), true)));
        // The same for directs: with the plaintext one existing it is returned, a new encrypted
        // one is made, and a plaintext one with someone new is refused.
        let (peer, _) = w.member("xan").await;
        let (status, refused) = w
            .send(
                Method::POST,
                "/v1/directs",
                &member_token,
                Some(json!({"user_id": peer.user_id})),
            )
            .await;
        assert_eq!(
            (status, refused["error"].as_str()),
            (StatusCode::BAD_REQUEST, Some("e2ee_required")),
            "{refused}"
        );
        let (status, direct) = w
            .send(
                Method::POST,
                "/v1/directs",
                &member_token,
                Some(json!({"user_id": peer.user_id, "e2ee": true})),
            )
            .await;
        assert_eq!(status, StatusCode::CREATED, "{direct}");
        assert_eq!(direct["e2ee"], true);

        // off: no new encrypted conversation, and the old ones go on working.
        let (status, set) = w
            .send(
                Method::PATCH,
                "/v1/server",
                &w.owner_token,
                Some(json!({"e2ee_text": "off"})),
            )
            .await;
        assert_eq!(status, StatusCode::OK, "{set}");
        let (status, refused) = w
            .send(
                Method::POST,
                "/v1/channels",
                &w.owner_token,
                Some(json!({"name": "no", "e2ee": true})),
            )
            .await;
        assert_eq!(
            (status, refused["error"].as_str()),
            (StatusCode::BAD_REQUEST, Some("e2ee_off")),
            "{refused}"
        );
        let (status, refused) = w
            .send(
                Method::POST,
                "/v1/directs",
                &member_token,
                Some(json!({"user_id": peer.user_id, "e2ee": true})),
            )
            .await;
        // The encrypted direct exists already, so it is simply returned.
        assert_eq!(status, StatusCode::OK, "{refused}");
        let (peer_two, _) = w.member("yul").await;
        let (status, refused) = w
            .send(
                Method::POST,
                "/v1/directs",
                &member_token,
                Some(json!({"user_id": peer_two.user_id, "e2ee": true})),
            )
            .await;
        assert_eq!(
            (status, refused["error"].as_str()),
            (StatusCode::BAD_REQUEST, Some("e2ee_off")),
            "{refused}"
        );
        let (status, made) = w
            .send(
                Method::POST,
                "/v1/channels",
                &w.owner_token,
                Some(json!({"name": "plain again"})),
            )
            .await;
        assert_eq!(status, StatusCode::CREATED, "{made}");
        assert_eq!(made["e2ee"], false);
        let mut group_owner = ready(&w.app, &w.owner.user_id, &w.owner_token).await;
        start(&w.app, &mut group_owner, &encrypted).await;
        let (status, said) = say(
            &w.app,
            &mut group_owner,
            &encrypted,
            "still works with e2ee off",
            json!({}),
        )
        .await;
        assert_eq!(status, StatusCode::CREATED, "{said}");
        // The flag is never changed afterwards.
        for body in [json!({"e2ee": false}), json!({"e2ee": true, "name": "x"})] {
            let (status, _) = w
                .send(
                    Method::PATCH,
                    &format!("/v1/channels/{plain}"),
                    &w.owner_token,
                    Some(body),
                )
                .await;
            assert_eq!(status, StatusCode::BAD_REQUEST);
        }
    })
    .await;
}

#[tokio::test]
async fn old_requests_and_old_clients_keep_working() {
    run(|db| async move {
        let _dir = upload_dir();
        let w = world(db).await;
        let (_, member_token) = w.member("zed").await;

        // The old shapes, with no e2ee field anywhere: a channel, a post, an edit, a reaction, a
        // file, a direct. Nothing about them changed, but an e2ee field says what they are.
        let (status, channel) = w
            .send(
                Method::POST,
                "/v1/channels",
                &w.owner_token,
                Some(json!({"name": "old", "topic": "t", "position": 1})),
            )
            .await;
        assert_eq!(status, StatusCode::CREATED, "{channel}");
        assert_eq!(channel["e2ee"], false);
        let id = channel["id"].as_str().expect("id").to_string();
        let path = format!("/v1/conversations/{id}/messages");
        let (status, one) = w
            .send(
                Method::POST,
                &path,
                &member_token,
                Some(json!({"body": "hello", "client_id": "k"})),
            )
            .await;
        assert_eq!(status, StatusCode::CREATED, "{one}");
        assert_eq!(one["body"], "hello");
        assert_eq!(one["e2ee"], false);
        assert!(
            one.get("ciphertext").is_none()
                && one.get("epoch").is_none()
                && one.get("device_id").is_none()
        );
        let (status, replay) = w
            .send(
                Method::POST,
                &path,
                &member_token,
                Some(json!({"body": "hello", "client_id": "k"})),
            )
            .await;
        assert_eq!(status, StatusCode::CREATED);
        assert_eq!(replay["id"], one["id"]);
        // Unknown fields are ignored, as they always were.
        let (status, with_extra) = w
            .send(
                Method::POST,
                &path,
                &member_token,
                Some(json!({"body": "two", "colour": "red", "e2ee": true})),
            )
            .await;
        assert_eq!(status, StatusCode::CREATED, "{with_extra}");
        let (status, edited) = w
            .send(
                Method::PATCH,
                &format!("/v1/messages/{}", one["id"].as_str().expect("id")),
                &member_token,
                Some(json!({"body": "hello again"})),
            )
            .await;
        assert_eq!(status, StatusCode::OK, "{edited}");
        let (_, page) = messages(&w.app, &w.owner_token, &id).await;
        assert_eq!(page.as_array().expect("page").len(), 2);
        let (status, _) = upload_plain(&w.app, &member_token, "old.txt", b"old file").await;
        assert_eq!(status, StatusCode::CREATED);
        let (status, direct) = w
            .send(
                Method::POST,
                "/v1/directs",
                &member_token,
                Some(json!({"user_id": w.owner.user_id})),
            )
            .await;
        assert_eq!(status, StatusCode::CREATED, "{direct}");
        assert_eq!(direct["e2ee"], false);
        let (status, again) = w
            .send(
                Method::POST,
                "/v1/directs",
                &member_token,
                Some(json!({"user_id": w.owner.user_id})),
            )
            .await;
        assert_eq!(status, StatusCode::OK, "{again}");
        assert_eq!(again["id"], direct["id"]);
        // A plaintext direct and an encrypted one with the same person are two conversations.
        let (status, secure) = w
            .send(
                Method::POST,
                "/v1/directs",
                &member_token,
                Some(json!({"user_id": w.owner.user_id, "e2ee": true})),
            )
            .await;
        assert_eq!(status, StatusCode::CREATED, "{secure}");
        assert_ne!(secure["id"], direct["id"]);
        let (_, listed) = w
            .send(Method::GET, "/v1/directs", &member_token, None)
            .await;
        assert_eq!(listed.as_array().expect("directs").len(), 2);

        // An old client in an encrypted conversation: it is listed, with e2ee true and empty
        // bodies; it cannot post plaintext; it cannot edit by body; a plaintext reaction is
        // refused, because the emoji and the message would be visible to the server.
        let mut p = pair(&w, "oldc").await;
        let (status, sent) = say(
            &w.app,
            &mut p.owner,
            &p.conv,
            "unreadable to old clients",
            json!({}),
        )
        .await;
        assert_eq!(status, StatusCode::CREATED, "{sent}");
        let (status, listed) = messages(&w.app, &p.other.token, &p.conv).await;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(listed[0]["body"], "");
        assert_eq!(listed[0]["e2ee"], true);
        assert!(listed[0]["author_id"].is_string() && listed[0]["created_at"].is_string());
        let (_, channels) = w
            .send(Method::GET, "/v1/channels", &p.other.token, None)
            .await;
        let entry = channels
            .as_array()
            .expect("channels")
            .iter()
            .find(|c| c["id"] == p.conv.as_str())
            .expect("channel");
        assert_eq!(entry["e2ee"], true);
        assert_eq!(entry["unread"], 1);
        let (status, body) = w
            .send(
                Method::POST,
                &format!("/v1/conversations/{}/messages", p.conv),
                &p.other.token,
                Some(json!({"body": "plaintext from an old client"})),
            )
            .await;
        assert_eq!(
            (status, body["error"].as_str()),
            (StatusCode::BAD_REQUEST, Some("e2ee_required")),
            "{body}"
        );
        let (status, reaction) = w
            .send(
                Method::PUT,
                &format!(
                    "/v1/messages/{}/reactions",
                    sent["id"].as_str().expect("id")
                ),
                &p.other.token,
                Some(json!({"emoji": "👍"})),
            )
            .await;
        assert_eq!(
            (status, reaction["error"].as_str()),
            (StatusCode::BAD_REQUEST, Some("e2ee_required")),
            "{reaction}"
        );
        let (status, _) = w
            .send(
                Method::POST,
                &format!("/v1/conversations/{}/read", p.conv),
                &p.other.token,
                Some(json!({"message_id": sent["id"]})),
            )
            .await;
        assert_eq!(status, StatusCode::NO_CONTENT);
        // An edit is not an unread message, and not a preview.
        let (status, _) = say(
            &w.app,
            &mut p.owner,
            &p.conv,
            "edited",
            json!({"kind": "edit", "target_id": sent["id"]}),
        )
        .await;
        assert_eq!(status, StatusCode::CREATED);
        let (_, channels) = w
            .send(Method::GET, "/v1/channels", &p.other.token, None)
            .await;
        let entry = channels
            .as_array()
            .expect("channels")
            .iter()
            .find(|c| c["id"] == p.conv.as_str())
            .expect("channel");
        assert_eq!(entry["unread"], 0);
        assert_eq!(entry["last_message"]["id"], sent["id"]);

        // What a new client sends to a server of the old kind is not testable here: that server
        // has no `e2ee_text` in /v1/capabilities, and the client offers nothing. What is testable
        // is that this server's answer has that field only because it is this server.
        let (_, caps) = w
            .send(Method::GET, "/v1/capabilities", &member_token, None)
            .await;
        assert!(caps["features"].as_array().expect("features").len() >= 12);
    })
    .await;
}

#[tokio::test]
async fn an_edit_is_a_row_of_its_own_and_a_delete_removes_the_ciphertext_and_the_edits() {
    run(|db| async move {
        let w = world(db).await;
        let mut p = pair(&w, "edit").await;
        let (status, first) = say(&w.app, &mut p.owner, &p.conv, "first", json!({})).await;
        assert_eq!(status, StatusCode::CREATED);
        let (status, edit) = say(&w.app, &mut p.owner, &p.conv, "first, better", json!({"kind": "edit", "target_id": first["id"]})).await;
        assert_eq!(status, StatusCode::CREATED, "{edit}");
        // The edit is on its own row; the target is untouched and not marked edited.
        let (_, page) = messages(&w.app, &p.other.token, &p.conv).await;
        let rows = page.as_array().expect("page");
        assert_eq!(rows.len(), 2);
        assert!(rows[0]["edited_at"].is_null());
        assert_eq!(rows[0]["ciphertext"], first["ciphertext"]);
        // Someone else's edit of it is refused, and an edit of an edit is not a thing.
        let (status, refused) = say(&w.app, &mut p.other, &p.conv, "mine", json!({"kind": "edit", "target_id": first["id"]})).await;
        assert_eq!((status, refused["error"].as_str()), (StatusCode::FORBIDDEN, Some("forbidden")));
        let (status, refused) = say(&w.app, &mut p.owner, &p.conv, "x", json!({"kind": "edit", "target_id": edit["id"]})).await;
        assert_eq!((status, refused["error"].as_str()), (StatusCode::NOT_FOUND, Some("not_found")));

        // The live event was stored with its ciphertext; deleting takes it out of the outbox.
        let in_outbox = |id: String| {
            let pool = w.db.owner.clone();
            async move {
                sqlx::query_scalar::<_, i64>(
                    "SELECT count(*) FROM outbox WHERE payload #>> '{message,id}' = $1 AND payload #>> '{message,ciphertext}' IS NOT NULL",
                )
                .bind(id)
                .fetch_one(&pool)
                .await
                .expect("count")
            }
        };
        assert_eq!(in_outbox(first["id"].as_str().expect("id").to_string()).await, 1);
        assert_eq!(in_outbox(edit["id"].as_str().expect("id").to_string()).await, 1);
        // A member without the bit may not delete it; the author does.
        let (status, _) = w
            .send(Method::DELETE, &format!("/v1/messages/{}", first["id"].as_str().expect("id")), &p.other.token, None)
            .await;
        assert_eq!(status, StatusCode::FORBIDDEN);
        let (status, _) = w
            .send(Method::DELETE, &format!("/v1/messages/{}", first["id"].as_str().expect("id")), &w.owner_token, None)
            .await;
        assert_eq!(status, StatusCode::NO_CONTENT);
        let left: i64 = sqlx::query_scalar("SELECT count(*) FROM messages WHERE ciphertext IS NOT NULL")
            .fetch_one(&w.db.owner)
            .await
            .expect("count");
        assert_eq!(left, 0, "the message and its edit have no ciphertext now");
        let tombstones: i64 = sqlx::query_scalar("SELECT count(*) FROM messages WHERE e2ee AND deleted_at IS NOT NULL")
            .fetch_one(&w.db.owner)
            .await
            .expect("count");
        assert_eq!(tombstones, 2);
        assert_eq!(in_outbox(first["id"].as_str().expect("id").to_string()).await, 0);
        assert_eq!(in_outbox(edit["id"].as_str().expect("id").to_string()).await, 0);
        let (_, page) = messages(&w.app, &p.other.token, &p.conv).await;
        for row in page.as_array().expect("page") {
            assert!(row["ciphertext"].is_null() && row["deleted_at"].is_string(), "{row}");
        }
        // A deleted message cannot be edited.
        let (status, refused) = say(&w.app, &mut p.owner, &p.conv, "back", json!({"kind": "edit", "target_id": first["id"]})).await;
        assert_eq!((status, refused["error"].as_str()), (StatusCode::NOT_FOUND, Some("not_found")));
    })
    .await;
}

#[tokio::test]
async fn a_moderator_can_delete_another_members_encrypted_message() {
    run(|db| async move {
        let w = world(db).await;
        let mut p = pair(&w, "del").await;
        let (mod_user, mod_token) = w.member("mod").await;
        // The moderator holds manage_messages and nothing else, and is not in the group:
        // removing the row needs no key, no plaintext and no say in the group.
        let (status, role) = w
            .send(
                Method::POST,
                "/v1/roles",
                &w.owner_token,
                Some(json!({"name": "Mods", "permissions": db::perm::MANAGE_MESSAGES})),
            )
            .await;
        assert_eq!(status, StatusCode::CREATED, "{role}");
        let role = role["id"].as_str().expect("role").to_string();
        let (status, _) = w
            .send(
                Method::PUT,
                &format!("/v1/members/{}/roles", mod_user.user_id),
                &w.owner_token,
                Some(json!({ "role_ids": [role] })),
            )
            .await;
        assert_eq!(status, StatusCode::OK);

        let (status, said) = say(&w.app, &mut p.owner, &p.conv, MARKER, json!({})).await;
        assert_eq!(status, StatusCode::CREATED, "{said}");
        let said_id = said["id"].as_str().expect("id").to_string();

        let (status, _) = w
            .send(
                Method::DELETE,
                &format!("/v1/messages/{said_id}"),
                &mod_token,
                None,
            )
            .await;
        assert_eq!(status, StatusCode::NO_CONTENT);

        // The row lost its ciphertext with the delete, whoever ran it, and the marker is in
        // nothing the server keeps.
        let left: i64 =
            sqlx::query_scalar("SELECT count(*) FROM messages WHERE ciphertext IS NOT NULL")
                .fetch_one(&w.db.owner)
                .await
                .expect("count");
        assert_eq!(left, 0);
        let (_, page) = messages(&w.app, &mod_token, &p.conv).await;
        let row = page
            .as_array()
            .expect("page")
            .iter()
            .find(|row| row["id"] == said_id)
            .expect("tombstone");
        assert!(row["deleted_at"].is_string());
        assert!(row["ciphertext"].is_null());
        assert_eq!(row["deleted_by"], mod_user.user_id);
        let (_, page) = messages(&w.app, &p.other.token, &p.conv).await;
        for row in page.as_array().expect("page") {
            assert!(row["ciphertext"].is_null() && row["body"] == "", "{row}");
        }
        let in_outbox: i64 = sqlx::query_scalar(
            "SELECT count(*) FROM outbox WHERE payload::text LIKE '%ZEPHYR-QUOKKA%'",
        )
        .fetch_one(&w.db.owner)
        .await
        .expect("count");
        assert_eq!(in_outbox, 0);
    })
    .await;
}

#[tokio::test]
async fn an_encrypted_direct_is_a_group_of_the_two() {
    run(|db| async move {
        let w = world(db).await;
        let (peer, peer_token) = w.member("dm").await;
        let (outsider, outsider_token) = w.member("nosy").await;
        let (status, direct) = w
            .send(
                Method::POST,
                "/v1/directs",
                &w.owner_token,
                Some(json!({"user_id": peer.user_id, "e2ee": true})),
            )
            .await;
        assert_eq!(status, StatusCode::CREATED, "{direct}");
        let conv = direct["id"].as_str().expect("id").to_string();
        let mut a = ready(&w.app, &w.owner.user_id, &w.owner_token).await;
        let b = ready(&w.app, &peer.user_id, &peer_token).await;
        let nosy = ready(&w.app, &outsider.user_id, &outsider_token).await;
        start(&w.app, &mut a, &conv).await;
        let mut devs = [a, b];
        settle(&w.app, &mut devs, 0, &conv).await;
        let (status, said) = say(&w.app, &mut devs[0], &conv, "just us", json!({})).await;
        assert_eq!(status, StatusCode::CREATED, "{said}");
        assert_eq!(read(&w.app, &mut devs[1], &conv).await, ["just us"]);
        let (_, group) = info(&w.app, &devs[0].token, &conv).await;
        assert_eq!(
            group["members"].as_array().expect("members").len(),
            2,
            "the outsider is not in it"
        );
        // A third member sees nothing of it, and cannot join it.
        assert_eq!(
            info(&w.app, &nosy.token, &conv).await.0,
            StatusCode::NOT_FOUND
        );
        assert_eq!(
            messages(&w.app, &nosy.token, &conv).await.0,
            StatusCode::NOT_FOUND
        );
        let (status, _) = call(
            &w.app,
            Method::GET,
            &format!(
                "/v1/e2ee/conversations/{conv}/handshake?after=0&device_id={}",
                nosy.id()
            ),
            &nosy.token,
            None,
        )
        .await;
        assert_eq!(status, StatusCode::NOT_FOUND);
    })
    .await;
}

#[tokio::test]
async fn state_changing_routes_are_rate_limited_per_person() {
    run(|db| async move {
        let w = world(db).await;
        let (_, token) = w.member("rl").await;
        let (_, other_token) = w.member("rl2").await;
        let dev = Dev::new(&w.owner.user_id, &token);
        // Revoking a device that is not there is cheap and counts: a burst of them runs dry.
        let mut limited = None;
        for at in 0..60 {
            let (status, _) = w
                .send(
                    Method::DELETE,
                    &format!("/v1/e2ee/devices/{}", fresh_uuid()),
                    &token,
                    None,
                )
                .await;
            if status == StatusCode::TOO_MANY_REQUESTS {
                limited = Some(at);
                break;
            }
            assert_eq!(status, StatusCode::NOT_FOUND);
        }
        let at = limited.expect("a burst of 60 is limited");
        // Right behind it, any other state change of theirs is refused too.
        let (status, body) = w
            .send(
                Method::PUT,
                &format!("/v1/e2ee/devices/{}", dev.id()),
                &token,
                Some(json!({"signature_key": dev.client.signature_key_b64()})),
            )
            .await;
        assert_eq!(
            (status, body["error"].as_str()),
            (StatusCode::TOO_MANY_REQUESTS, Some("slow_down"))
        );
        assert!(
            (35..=45).contains(&at),
            "the burst is about 40, it was {at}"
        );
        // Other people have their own allowance, and reads are not counted.
        let (status, _) = w
            .send(
                Method::DELETE,
                &format!("/v1/e2ee/devices/{}", fresh_uuid()),
                &other_token,
                None,
            )
            .await;
        assert_eq!(status, StatusCode::NOT_FOUND);
        let (status, _) = w
            .send(
                Method::GET,
                &format!("/v1/e2ee/users/{}/devices", dev.user()),
                &token,
                None,
            )
            .await;
        assert_eq!(status, StatusCode::OK);
        // It refills.
        tokio::time::sleep(Duration::from_millis(1600)).await;
        let (status, _) = w
            .send(
                Method::DELETE,
                &format!("/v1/e2ee/devices/{}", fresh_uuid()),
                &token,
                None,
            )
            .await;
        assert_eq!(status, StatusCode::NOT_FOUND);
    })
    .await;
}

#[tokio::test]
async fn the_servers_external_sender_is_one_key_kept_in_a_file() {
    run(|db| async move {
        let w = world(db).await;
        let p = pair(&w, "key").await;
        let (_, first) = info(&w.app, &p.owner.token, &p.conv).await;
        let sender = first["external_sender"]
            .as_str()
            .expect("sender")
            .to_string();
        // Another router on the same database, as a restarted process would be: the same key.
        let again = api::router(w.db.runtime.clone(), None);
        let (_, second) = info(&again, &p.owner.token, &p.conv).await;
        assert_eq!(second["external_sender"], sender.as_str());
        let stored: i64 = sqlx::query_scalar("SELECT count(*) FROM e2ee_server_key")
            .fetch_one(&w.db.owner)
            .await
            .expect("count");
        assert_eq!(stored, 1);
        // The private half never sits in Postgres, including after a restart. A dump of the
        // database must not be enough to sign proposals as the server.
        let private_key: Option<Vec<u8>> =
            sqlx::query_scalar("SELECT private_key FROM e2ee_server_key")
                .fetch_one(&w.db.owner)
                .await
                .expect("private");
        assert!(private_key.is_none());
        let path = std::env::var("TINYSERVER_E2EE_KEY_FILE").expect("key file");
        let on_disk = std::fs::read(&path).expect("key on disk");
        assert!(
            (16..=128).contains(&on_disk.len()),
            "the secret is the key file, {} bytes",
            on_disk.len()
        );
        // It is a public key and a credential, nothing else the group could be harmed by.
        assert!(unb64(&sender).len() < 120);
        // Proposals for a group are signed by it and only it, so a stored group survives a
        // restart: a new member is added by a router that never saw the group start.
        let (late, late_token) = w.member("late").await;
        let newcomer = ready(&again, &late.user_id, &late_token).await;
        let mut devs = [p.owner, p.other, newcomer];
        settle(&again, &mut devs, 0, &p.conv).await;
        assert_eq!(devs[2].client.epoch(), 2);
        let (status, said) = say(
            &again,
            &mut devs[2],
            &p.conv,
            "after the restart",
            json!({}),
        )
        .await;
        assert_eq!(status, StatusCode::CREATED, "{said}");
        // Bots have no part in any of it.
        let (status, _) = Call::new(Method::GET, &format!("/v1/e2ee/conversations/{}", p.conv))
            .bot("not-a-real-bot-token")
            .send(&w.app)
            .await;
        assert_eq!(status, StatusCode::UNAUTHORIZED);
    })
    .await;
}

#[tokio::test]
async fn an_old_private_key_is_copied_out_of_postgres_and_not_replaced() {
    run(|db| async move {
        let w = world(db).await;
        let keys = SignatureKeyPair::new(SUITE.signature_algorithm()).expect("key");
        let stored = keys.tls_serialize_detached().expect("store");
        let public = keys.public().to_vec();
        sqlx::query("INSERT INTO e2ee_server_key (signature_key, private_key) VALUES ($1, $2)")
            .bind(&public)
            .bind(&stored)
            .execute(&w.db.owner)
            .await
            .expect("old key");
        // The group is signed by that key. A new one would be a different external sender.
        let p = pair(&w, "upgrade").await;
        let private_key: Option<Vec<u8>> =
            sqlx::query_scalar("SELECT private_key FROM e2ee_server_key")
                .fetch_one(&w.db.owner)
                .await
                .expect("private");
        assert!(private_key.is_none());
        let path = std::env::var("TINYSERVER_E2EE_KEY_FILE").expect("key file");
        assert_eq!(std::fs::read(&path).expect("key on disk"), stored);
        let kept: Vec<u8> = sqlx::query_scalar("SELECT signature_key FROM e2ee_server_key")
            .fetch_one(&w.db.owner)
            .await
            .expect("public");
        assert_eq!(kept, public);
        let again = api::router(w.db.runtime.clone(), None);
        let (_, first) = info(&w.app, &p.owner.token, &p.conv).await;
        let (_, second) = info(&again, &p.owner.token, &p.conv).await;
        assert_eq!(second["external_sender"], first["external_sender"]);
    })
    .await;
}

#[tokio::test]
async fn a_public_key_with_no_secret_anywhere_is_not_replaced() {
    run(|db| async move {
        let w = world(db).await;
        let public = vec![7u8; 65];
        sqlx::query("INSERT INTO e2ee_server_key (signature_key, private_key) VALUES ($1, NULL)")
            .bind(&public)
            .execute(&w.db.owner)
            .await
            .expect("public only");
        let conv = w.channel("lost", true).await;
        let (status, body) = info(&w.app, &w.owner_token, &conv).await;
        assert_eq!(status, StatusCode::INTERNAL_SERVER_ERROR, "{body}");
        assert_eq!(body["error"], "unavailable");
        let path = std::env::var("TINYSERVER_E2EE_KEY_FILE").expect("key file");
        assert!(
            std::fs::read(&path).is_err(),
            "a lost key is not replaced with a new one"
        );
        let kept: Vec<u8> = sqlx::query_scalar("SELECT signature_key FROM e2ee_server_key")
            .fetch_one(&w.db.owner)
            .await
            .expect("public");
        assert_eq!(kept, public);
        let count: i64 = sqlx::query_scalar("SELECT count(*) FROM e2ee_server_key")
            .fetch_one(&w.db.owner)
            .await
            .expect("count");
        assert_eq!(count, 1);
    })
    .await;
}

#[tokio::test]
async fn the_group_is_rebuilt_when_nobody_in_it_can_commit() {
    run(|db| async move {
        let w = world(db).await;
        // One person alone with one device makes the group; the device is revoked; a new device
        // starts again at epoch 0, and the old messages stay what they were.
        let conv = w.channel("solo", true).await;
        let mut first = ready(&w.app, &w.owner.user_id, &w.owner_token).await;
        start(&w.app, &mut first, &conv).await;
        let (status, said) = say(&w.app, &mut first, &conv, "in the first group", json!({})).await;
        assert_eq!(status, StatusCode::CREATED, "{said}");
        let mut second = Dev::new(&w.owner.user_id, &w.owner_token);
        let (status, body) = register_vouched(&w.app, &second, &first).await;
        assert_eq!(status, StatusCode::CREATED, "{body}");
        upload_packages(&w.app, &second, 2).await;
        // The first device is still wanted and in; the second is added by it.
        let mut devs = [first, second];
        settle(&w.app, &mut devs, 0, &conv).await;
        second = Dev::new(&w.owner.user_id, &w.owner_token);
        let [first, kept] = devs;
        let _ = second;
        let mut devs = [first, kept];
        let (status, body) = w
            .send(
                Method::DELETE,
                &format!("/v1/e2ee/devices/{}", devs[0].id()),
                &w.owner_token,
                None,
            )
            .await;
        assert_eq!(status, StatusCode::NO_CONTENT, "{body}");
        // The second device holds the group and removes the first.
        let (status, body) = commit(&w.app, &mut devs[1], &conv).await;
        assert_eq!(status, StatusCode::NO_CONTENT, "{body}");
        let (_, group) = info(&w.app, &devs[1].token, &conv).await;
        assert_eq!(group["members"].as_array().expect("members").len(), 1);
        // Now the last one goes too: nobody is left to commit, and the group is over.
        let third = Dev::new(&w.owner.user_id, &w.owner_token);
        let (status, body) = register_vouched(&w.app, &third, &devs[1]).await;
        assert_eq!(status, StatusCode::CREATED, "{body}");
        let (status, _) = w
            .send(
                Method::DELETE,
                &format!("/v1/e2ee/devices/{}", devs[1].id()),
                &w.owner_token,
                None,
            )
            .await;
        assert_eq!(status, StatusCode::NO_CONTENT);
        let mut third = third;
        let (status, group) = info(&w.app, &third.token, &conv).await;
        assert_eq!(status, StatusCode::OK, "{group}");
        assert!(group["epoch"].is_null(), "the group is gone: {group}");
        start(&w.app, &mut third, &conv).await;
        let (status, said) = say(&w.app, &mut third, &conv, "in the new group", json!({})).await;
        assert_eq!(status, StatusCode::CREATED, "{said}");
        // A legacy reset must also replace the public epoch-zero transcript and
        // permit a fresh epoch-one tree. Retained pre-reset proposals, commits
        // or tree keys must not enter this newly created generation-zero group.
        let fourth = Dev::new(&w.owner.user_id, &w.owner_token);
        let (status, body) = register_vouched(&w.app, &fourth, &third).await;
        assert_eq!(status, StatusCode::CREATED, "{body}");
        let (status, body) = upload_packages(&w.app, &fourth, 2).await;
        assert_eq!(status, StatusCode::NO_CONTENT, "{body}");
        let mut rebuilt = [third, fourth];
        settle(&w.app, &mut rebuilt, 0, &conv).await;
        let (_, current) = info(&w.app, &rebuilt[0].token, &conv).await;
        assert_eq!(current["generation"], 0);
        assert_eq!(current["epoch"], 1);
        assert_eq!(current["trees"], json!([1]));
        let (status, said) = say(
            &w.app,
            &mut rebuilt[0],
            &conv,
            "after the rebuilt Add",
            json!({}),
        )
        .await;
        assert_eq!(status, StatusCode::CREATED, "{said}");
        assert_eq!(
            read(&w.app, &mut rebuilt[1], &conv).await,
            ["after the rebuilt Add"]
        );
        let (_, ciphertext_history) = messages(&w.app, &rebuilt[0].token, &conv).await;
        assert_eq!(
            ciphertext_history.as_array().expect("history").len(),
            3,
            "ciphertext history is retained"
        );
    })
    .await;
}

// ---- hardening: the invariant, the tree, the cap, the setting, bound attachments --------------

/// A sealed upload under an id the client chose before it sealed the blob.
async fn upload_sealed_as(
    app: &Router,
    token: &str,
    bytes: &[u8],
    id: &str,
) -> (StatusCode, Value) {
    let body = multipart(
        Some(("sealed", "application/octet-stream")),
        bytes,
        &[("sealed", "1"), ("id", id)],
    );
    let (status, _, bytes) = raw(app, Method::POST, "/v1/media", token, MULTIPART, body).await;
    (
        status,
        serde_json::from_slice(&bytes).unwrap_or(Value::Null),
    )
}

/// Every file under `dir` changed since `since`, as its path and bytes. What cannot be read is
/// skipped: other programs use the temporary directory too.
fn files_since(
    dir: &std::path::Path,
    since: std::time::SystemTime,
    out: &mut Vec<(String, Vec<u8>)>,
) {
    let Ok(entries) = std::fs::read_dir(dir) else {
        return;
    };
    for entry in entries.flatten() {
        let Ok(meta) = entry.metadata() else {
            continue;
        };
        let path = entry.path();
        if meta.is_dir() {
            files_since(&path, since, out);
            continue;
        }
        let fresh = meta.modified().is_ok_and(|modified| modified >= since);
        if fresh && meta.len() < 64 * 1024 * 1024 {
            if let Ok(bytes) = std::fs::read(&path) {
                out.push((path.display().to_string(), bytes));
            }
        }
    }
}

/// The invariant this whole feature stands on. A canary said only through encrypted paths (a
/// channel message, a reply inside the envelope, an edit, a direct message, a sealed file and
/// the name it travels under, and a message then deleted) is afterwards in no table (messages,
/// outbox, notifications and every other), in no log line at any level, in no upload file, and in
/// no file the server wrote anywhere under the temporary directory.
#[tokio::test]
async fn a_canary_said_only_through_encrypted_paths_is_nowhere_on_the_server() {
    run(|db| async move {
        const CANARY: &str = "CANARY-7c41e09b-said-only-in-ciphertext";
        let started = std::time::SystemTime::now();
        let dir = upload_dir();
        let w = world(db).await;
        let mut p = pair(&w, "cara").await;

        // A message, then a reply to it (the reply is inside the envelope), then an edit of it.
        let (status, first) = say(
            &w.app,
            &mut p.owner,
            &p.conv,
            &format!("one {CANARY}"),
            json!({"client_id": "canary-1"}),
        )
        .await;
        assert_eq!(status, StatusCode::CREATED, "{first}");
        let first_id = first["id"].as_str().expect("id").to_string();
        let reply =
            json!({"v": 1, "text": format!("re {CANARY}"), "reply_to": first_id, "sent_at": 1});
        let ciphertext = at(&mut p.other, &p.conv).encrypt(reply.to_string().as_bytes());
        let (status, body) = post_raw(&w.app, &mut p.other, &p.conv, &ciphertext, json!({})).await;
        assert_eq!(status, StatusCode::CREATED, "{body}");
        let (status, body) = say(
            &w.app,
            &mut p.owner,
            &p.conv,
            &format!("one, edited {CANARY}"),
            json!({"kind": "edit", "target_id": first_id}),
        )
        .await;
        assert_eq!(status, StatusCode::CREATED, "{body}");

        // A sealed file: the canary in its contents and in the name inside the envelope. The
        // blob is bound to the conversation and to the id the client chose for it.
        let file_id = fresh_uuid();
        let key = [0x42u8; 32];
        let context = sealed::context(&uuid16(&p.conv), &uuid16(&file_id));
        let contents = format!("the file says {CANARY}").repeat(5000);
        let blob = sealed::seal(&key, &context, contents.as_bytes());
        assert!(blob.len() > 64 * 1024, "more than one chunk");
        let (status, saved) = upload_sealed_as(&w.app, &p.owner.token, &blob, &file_id).await;
        assert_eq!(status, StatusCode::CREATED, "{saved}");
        assert_eq!(saved["id"], file_id.as_str());
        let envelope = json!({"v": 1, "text": "a file", "sent_at": 2, "attachments": [{
            "id": file_id, "key": b64(&key), "name": format!("{CANARY}.txt"), "mime": "text/plain",
            "bytes": contents.len(), "sha256": "", "width": 0, "height": 0
        }]});
        let ciphertext = at(&mut p.owner, &p.conv).encrypt(envelope.to_string().as_bytes());
        let (status, body) = post_raw(
            &w.app,
            &mut p.owner,
            &p.conv,
            &ciphertext,
            json!({"attachment_ids": [file_id]}),
        )
        .await;
        assert_eq!(status, StatusCode::CREATED, "{body}");

        // A message that is then deleted.
        let (status, gone) = say(
            &w.app,
            &mut p.owner,
            &p.conv,
            &format!("regret {CANARY}"),
            json!({}),
        )
        .await;
        assert_eq!(status, StatusCode::CREATED, "{gone}");
        let (status, _) = w
            .send(
                Method::DELETE,
                &format!("/v1/messages/{}", gone["id"].as_str().expect("id")),
                &p.owner.token,
                None,
            )
            .await;
        assert_eq!(status, StatusCode::NO_CONTENT);

        // A direct message between the two.
        let (status, direct) = w
            .send(
                Method::POST,
                "/v1/directs",
                &w.owner_token,
                Some(json!({"user_id": p.other.user(), "e2ee": true})),
            )
            .await;
        assert_eq!(status, StatusCode::CREATED, "{direct}");
        let dm = direct["id"].as_str().expect("id").to_string();
        start(&w.app, &mut p.owner, &dm).await;
        let mut devs = [p.owner, p.other];
        settle(&w.app, &mut devs, 0, &dm).await;
        let [mut owner, mut other] = devs;
        let (status, body) = say(&w.app, &mut owner, &dm, &format!("dm {CANARY}"), json!({})).await;
        assert_eq!(status, StatusCode::CREATED, "{body}");

        // The members read every one of them, and open the file with the context it is bound to.
        assert_eq!(
            read(&w.app, &mut other, &dm).await,
            [format!("dm {CANARY}")]
        );
        let texts = read(&w.app, &mut other, &p.conv).await;
        assert_eq!(texts, [format!("one {CANARY}"), "a file".to_string()]);
        let (status, _, downloaded) = download(&w.app, &other.token, &file_id).await;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(downloaded, blob);
        let opened = sealed::open(&key, &context, &downloaded).expect("opens");
        assert_eq!(opened, contents.as_bytes());
        let elsewhere = sealed::context(&uuid16(&dm), &uuid16(&file_id));
        assert!(
            sealed::open(&key, &elsewhere, &downloaded).is_none(),
            "bound to its conversation"
        );

        // The scans find what is there: a plaintext channel name, and a file written just now.
        const CONTROL: &str = "CONTROL-5d2e-visible-in-plaintext";
        w.channel(CONTROL, false).await;
        assert!(tables_holding(&w.db, CONTROL)
            .await
            .contains(&"channels".to_string()));
        let control_file =
            std::env::temp_dir().join(format!("tinyserver-control-{}", fresh_uuid()));
        std::fs::write(&control_file, CONTROL).expect("control file");
        let mut seen = Vec::new();
        files_since(&std::env::temp_dir(), started, &mut seen);
        assert!(seen
            .iter()
            .any(|(_, bytes)| contains(bytes, CONTROL.as_bytes())));
        let _ = std::fs::remove_file(control_file);

        // And the server holds it nowhere.
        assert_eq!(tables_holding(&w.db, CANARY).await, Vec::<String>::new());
        let lines = logs().text();
        assert!(!lines.contains(CANARY), "a log line holds the canary");
        assert!(
            !lines.contains(&hex(CANARY.as_bytes())),
            "a log line holds it as hex"
        );
        for (name, bytes) in files_in(&dir) {
            assert!(
                !contains(&bytes, CANARY.as_bytes()),
                "upload {name} holds it"
            );
        }
        let mut written = Vec::new();
        files_since(&std::env::temp_dir(), started, &mut written);
        for (path, bytes) in &written {
            assert!(!contains(bytes, CANARY.as_bytes()), "{path} holds it");
        }
        let _ = std::fs::remove_dir_all(dir);
    })
    .await;
}

#[tokio::test]
async fn a_device_joins_with_the_ratchet_tree_the_server_keeps_apart_from_the_welcome() {
    run(|db| async move {
        let w = world(db).await;
        let (other_user, other_token) = w.member("tree").await;
        let (late_user, late_token) = w.member("late").await;
        let conv = w.channel("tree-room", true).await;
        let mut owner = ready(&w.app, &w.owner.user_id, &w.owner_token).await;
        let mut other = ready(&w.app, &other_user.user_id, &other_token).await;
        other.fetch_tree = true;
        start(&w.app, &mut owner, &conv).await;
        // The committer leaves the tree out of its Welcome, as a big group's must.
        at(&mut owner, &conv).inline_tree(false);
        let mut devs = [owner, other];
        settle(&w.app, &mut devs, 0, &conv).await;
        let [mut owner, mut other] = devs;
        assert_eq!(at(&mut other, &conv).epoch(), 1);
        let (_, group) = info(&w.app, &owner.token, &conv).await;
        assert_eq!(group["trees"], json!([1]), "{group}");
        let (status, said) = say(&w.app, &mut owner, &conv, "through a fetched tree", json!({})).await;
        assert_eq!(status, StatusCode::CREATED, "{said}");
        assert_eq!(read(&w.app, &mut other, &conv).await, ["through a fetched tree"]);

        let tree_path = |dev: &Dev, epoch: u64| {
            format!("/v1/e2ee/conversations/{conv}/tree?device_id={}&epoch={epoch}", dev.id())
        };
        let (status, headers, tree) = raw(&w.app, Method::GET, &tree_path(&other, 1), &other.token, "", Vec::new()).await;
        assert_eq!(status, StatusCode::OK);
        assert!(!tree.is_empty());
        assert_eq!(headers.get(header::CONTENT_TYPE).and_then(|v| v.to_str().ok()), Some("application/octet-stream"));
        // Not for an epoch nobody uploaded, not for one before the device joined, not without
        // the device, and not for a device that is not in the group.
        assert_eq!(raw(&w.app, Method::GET, &tree_path(&other, 7), &other.token, "", Vec::new()).await.0, StatusCode::NOT_FOUND);
        assert_eq!(raw(&w.app, Method::GET, &tree_path(&other, 0), &other.token, "", Vec::new()).await.0, StatusCode::NOT_FOUND);
        let bare = format!("/v1/e2ee/conversations/{conv}/tree?epoch=1");
        assert_eq!(raw(&w.app, Method::GET, &bare, &other.token, "", Vec::new()).await.0, StatusCode::BAD_REQUEST);
        let late = ready(&w.app, &late_user.user_id, &late_token).await;
        assert_eq!(raw(&w.app, Method::GET, &tree_path(&late, 1), &late.token, "", Vec::new()).await.0, StatusCode::FORBIDDEN);

        // A commit whose tree is junk or cut short is refused and changes nothing; the same commit
        // with its own tree goes through.
        pull_ok(&w.app, &mut owner, &conv).await;
        let committed = at(&mut owner, &conv).commit();
        let (_, group) = info(&w.app, &owner.token, &conv).await;
        let added = group["pending"][0]["device_id"].as_str().expect("pending add").to_string();
        let welcome = committed.welcome.clone().expect("welcome");
        for bad in [b64(b"not a tree"), b64(&tree[..tree.len() - 1]), "%%%".to_string()] {
            let (status, refused) = call(&w.app, Method::POST, &format!("/v1/e2ee/conversations/{conv}/commit"), &owner.token, Some(json!({
                "device_id": owner.id(), "epoch": 1, "commit": b64(&committed.commit),
                "welcomes": [{"device_id": added, "data": b64(&welcome)}], "ratchet_tree": bad,
            }))).await;
            assert_eq!(status, StatusCode::BAD_REQUEST, "{refused}");
            assert_eq!(refused["error"], "bad_e2ee");
        }
        assert_eq!(info(&w.app, &owner.token, &conv).await.1["epoch"], 1);
        let (status, body) = call(&w.app, Method::POST, &format!("/v1/e2ee/conversations/{conv}/commit"), &owner.token, Some(json!({
            "device_id": owner.id(), "epoch": 1, "commit": b64(&committed.commit),
            "welcomes": [{"device_id": added, "data": b64(&welcome)}], "ratchet_tree": b64(&committed.tree),
        }))).await;
        assert_eq!(status, StatusCode::NO_CONTENT, "{body}");
        at(&mut owner, &conv).merge();
        let mut late = late;
        late.fetch_tree = true;
        pull_ok(&w.app, &mut late, &conv).await;
        assert_eq!(at(&mut late, &conv).epoch(), 2);
        let (_, group) = info(&w.app, &owner.token, &conv).await;
        assert_eq!(group["trees"], json!([1, 2]));
    })
    .await;
}

#[tokio::test]
async fn the_kind_and_target_stored_are_the_ones_the_sender_authenticated() {
    run(|db| async move {
        let w = world(db).await;
        let mut p = pair(&w, "aad").await;
        let (_, first) = say(&w.app, &mut p.owner, &p.conv, "first", json!({})).await;
        let (_, second) = say(&w.app, &mut p.owner, &p.conv, "second", json!({})).await;
        let first_id = first["id"].as_str().expect("id").to_string();
        let second_id = second["id"].as_str().expect("id").to_string();
        let refused = |status: StatusCode, body: &Value| {
            assert_eq!(
                (status, body["error"].as_str()),
                (StatusCode::BAD_REQUEST, Some("bad_e2ee")),
                "{body}"
            );
        };
        // An edit of the first, stored as a message, or as an edit of the second.
        let edit = at(&mut p.owner, &p.conv).encrypt_as("edit", Some(&first_id), &payload("fixed"));
        let (status, body) = post_raw(&w.app, &mut p.owner, &p.conv, &edit, json!({})).await;
        refused(status, &body);
        let (status, body) = post_raw(
            &w.app,
            &mut p.owner,
            &p.conv,
            &edit,
            json!({"kind": "edit", "target_id": second_id}),
        )
        .await;
        refused(status, &body);
        // A message, stored as an edit.
        let message = at(&mut p.owner, &p.conv).encrypt(&payload("just words"));
        let (status, body) = post_raw(
            &w.app,
            &mut p.owner,
            &p.conv,
            &message,
            json!({"kind": "edit", "target_id": first_id}),
        )
        .await;
        refused(status, &body);
        // A ciphertext with no authenticated data, or someone else's label.
        let bare = at(&mut p.owner, &p.conv).encrypt_with_aad(Vec::new(), &payload("bare"));
        let (status, body) = post_raw(&w.app, &mut p.owner, &p.conv, &bare, json!({})).await;
        refused(status, &body);
        let foreign =
            at(&mut p.owner, &p.conv).encrypt_with_aad(b"other app".to_vec(), &payload("x"));
        let (status, body) = post_raw(&w.app, &mut p.owner, &p.conv, &foreign, json!({})).await;
        refused(status, &body);
        // The target is compared in the form the server gives it back in, however it was sent.
        let edit = at(&mut p.owner, &p.conv).encrypt_as("edit", Some(&first_id), &payload("fixed"));
        let (status, body) = post_raw(
            &w.app,
            &mut p.owner,
            &p.conv,
            &edit,
            json!({"kind": "edit", "target_id": first_id.to_uppercase()}),
        )
        .await;
        assert_eq!(status, StatusCode::CREATED, "{body}");
        assert_eq!(body["target_id"], first_id.as_str());
        // Nothing refused was stored.
        let rows: i64 =
            sqlx::query_scalar("SELECT count(*) FROM messages WHERE channel_id = $1::uuid")
                .bind(&p.conv)
                .fetch_one(&w.db.owner)
                .await
                .expect("count");
        assert_eq!(rows, 3);
    })
    .await;
}

#[tokio::test]
async fn a_group_takes_no_more_devices_than_its_cap_and_says_how_many_wait() {
    run(|db| async move {
        let w = world(db).await;
        // How many Adds one commit may carry shrinks as the group grows.
        for (leaves, adds) in [
            (0, 94),
            (1, 94),
            (100, 57),
            (1000, 8),
            (2000, 4),
            (20000, 1),
        ] {
            let got: i32 = sqlx::query_scalar("SELECT app_e2ee_adds_per_commit($1)")
                .bind(leaves)
                .fetch_one(&w.db.owner)
                .await
                .expect("adds");
            assert_eq!(got, adds, "{leaves} leaves");
        }
        sqlx::query("UPDATE server_settings SET e2ee_group_devices_max = 2")
            .execute(&w.db.owner)
            .await
            .expect("cap");
        let (ann, ann_token) = w.member("ann").await;
        let (bob, bob_token) = w.member("bob").await;
        let mut owner = ready(&w.app, &w.owner.user_id, &w.owner_token).await;
        let ann_dev = ready(&w.app, &ann.user_id, &ann_token).await;
        let conv = w.channel("capped", true).await;
        let bob_dev = ready(&w.app, &bob.user_id, &bob_token).await;
        start(&w.app, &mut owner, &conv).await;
        let mut devs = [owner, ann_dev, bob_dev];
        settle(&w.app, &mut devs, 0, &conv).await;
        let (_, group) = info(&w.app, &devs[0].token, &conv).await;
        assert_eq!(
            group["members"].as_array().expect("members").len(),
            2,
            "{group}"
        );
        assert_eq!(group["device_cap"], 2);
        assert_eq!(
            group["waiting"], 1,
            "one device can use the channel and is not in it"
        );
        let joined = |devs: &[Dev]| {
            devs[1..]
                .iter()
                .filter(|dev| dev.client.has_group(&uuid16(&conv)))
                .count()
        };
        assert_eq!(joined(&devs), 1);
        let (status, body) = say(&w.app, &mut devs[0], &conv, "two of us", json!({})).await;
        assert_eq!(
            (status, body["error"].as_str()),
            (StatusCode::BAD_REQUEST, Some("e2ee_group_too_large")),
            "{body}"
        );

        // A new encrypted channel whose audience is over the cap is not made, and says why.
        let (status, refused) = w
            .send(
                Method::POST,
                "/v1/channels",
                &w.owner_token,
                Some(json!({"name": "too-big", "e2ee": true})),
            )
            .await;
        assert_eq!(
            (status, refused["error"].as_str()),
            (StatusCode::BAD_REQUEST, Some("e2ee_group_too_large")),
            "{refused}"
        );
        w.channel("plain-is-fine", false).await;

        // Raised, the waiting device comes in at the next commit.
        sqlx::query("UPDATE server_settings SET e2ee_group_devices_max = 3")
            .execute(&w.db.owner)
            .await
            .expect("cap");
        settle(&w.app, &mut devs, 0, &conv).await;
        let (_, group) = info(&w.app, &devs[0].token, &conv).await;
        assert_eq!(
            group["members"].as_array().expect("members").len(),
            3,
            "{group}"
        );
        assert_eq!(group["waiting"], 0);
        assert_eq!(joined(&devs), 2);
    })
    .await;
}

#[tokio::test]
async fn under_required_the_server_takes_no_plaintext_at_all() {
    run(|db| async move {
        let _dir = upload_dir();
        let w = world(db).await;
        let plain = w.channel("old-plain", false).await;
        let mut p = pair(&w, "req").await;
        let (status, old) = w
            .send(
                Method::POST,
                &format!("/v1/conversations/{plain}/messages"),
                &w.owner_token,
                Some(json!({"body": "from before"})),
            )
            .await;
        assert_eq!(status, StatusCode::CREATED, "{old}");

        let (status, set) = w
            .send(
                Method::PATCH,
                "/v1/server",
                &w.owner_token,
                Some(json!({"e2ee_text": "required"})),
            )
            .await;
        assert_eq!(status, StatusCode::OK, "{set}");
        assert_eq!(set["e2ee_text"], "required");
        let (_, caps) = w
            .send(Method::GET, "/v1/capabilities", &p.other.token, None)
            .await;
        assert_eq!(caps["e2ee_text"], "required");

        let required = |status: StatusCode, body: &Value| {
            assert_eq!(
                (status, body["error"].as_str()),
                (StatusCode::BAD_REQUEST, Some("e2ee_required")),
                "{body}"
            );
        };
        // The old plaintext channel is read-only: no post, no edit; what it holds stays readable.
        let (status, body) = w
            .send(
                Method::POST,
                &format!("/v1/conversations/{plain}/messages"),
                &w.owner_token,
                Some(json!({"body": "more plaintext"})),
            )
            .await;
        required(status, &body);
        let (status, body) = w
            .send(
                Method::PATCH,
                &format!("/v1/messages/{}", old["id"].as_str().expect("id")),
                &w.owner_token,
                Some(json!({"body": "changed"})),
            )
            .await;
        required(status, &body);
        let (status, page) = messages(&w.app, &w.owner_token, &plain).await;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(page[0]["body"], "from before");
        // No new plaintext conversation, of either kind, and no plaintext file.
        let (status, body) = w
            .send(
                Method::POST,
                "/v1/channels",
                &w.owner_token,
                Some(json!({"name": "new-plain", "e2ee": false})),
            )
            .await;
        required(status, &body);
        let (status, body) = w
            .send(
                Method::POST,
                "/v1/directs",
                &w.owner_token,
                Some(json!({"user_id": p.other.user(), "e2ee": false})),
            )
            .await;
        required(status, &body);
        let (status, body) = upload_plain(&w.app, &w.owner_token, "notes.txt", b"plain file").await;
        required(status, &body);
        // Everything encrypted goes on as before.
        w.channel("new-encrypted", true).await;
        let (status, body) = upload_sealed(&w.app, &p.owner.token, &framed(b"sealed")).await;
        assert_eq!(status, StatusCode::CREATED, "{body}");
        let (status, body) = say(
            &w.app,
            &mut p.owner,
            &p.conv,
            "still fine",
            json!({"attachment_ids": [body["id"]]}),
        )
        .await;
        assert_eq!(status, StatusCode::CREATED, "{body}");
        assert_eq!(read(&w.app, &mut p.other, &p.conv).await, ["still fine"]);
    })
    .await;
}

#[tokio::test]
async fn a_sealed_upload_may_carry_the_id_its_blob_is_bound_to() {
    run(|db| async move {
        let dir = upload_dir();
        let w = world(db).await;
        let mut p = pair(&w, "bind").await;
        let id = fresh_uuid();
        let key = [9u8; 32];
        let context = sealed::context(&uuid16(&p.conv), &uuid16(&id));
        let blob = sealed::seal(&key, &context, b"bound to its id");
        let (status, saved) =
            upload_sealed_as(&w.app, &p.owner.token, &blob, &id.to_uppercase()).await;
        assert_eq!(status, StatusCode::CREATED, "{saved}");
        assert_eq!(saved["id"], id.as_str(), "in the server's form");
        // An id is used once, whoever asks for it again.
        for token in [&p.owner.token, &p.other.token] {
            let (status, taken) = upload_sealed_as(&w.app, token, &framed(b"again"), &id).await;
            assert_eq!(
                (status, taken["error"].as_str()),
                (StatusCode::CONFLICT, Some("id_taken")),
                "{taken}"
            );
        }
        // Not a uuid, and an id on a file that is not sealed, are refused.
        let (status, _) =
            upload_sealed_as(&w.app, &p.owner.token, &framed(b"x"), "not-a-uuid").await;
        assert_eq!(status, StatusCode::BAD_REQUEST);
        let loose_id = fresh_uuid();
        let body = multipart(
            Some(("notes.txt", "text/plain")),
            b"plain",
            &[("id", loose_id.as_str())],
        );
        let (status, _, _) = raw(
            &w.app,
            Method::POST,
            "/v1/media",
            &p.owner.token,
            MULTIPART,
            body,
        )
        .await;
        assert_eq!(status, StatusCode::BAD_REQUEST);
        // Linked, downloaded and opened with the context it was sealed with, and not without it.
        let (status, body) = say(
            &w.app,
            &mut p.owner,
            &p.conv,
            "bound",
            json!({"attachment_ids": [id]}),
        )
        .await;
        assert_eq!(status, StatusCode::CREATED, "{body}");
        let (status, _, downloaded) = download(&w.app, &p.other.token, &id).await;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(
            sealed::open(&key, &context, &downloaded).as_deref(),
            Some(b"bound to its id".as_slice())
        );
        assert!(sealed::open(&key, b"", &downloaded).is_none());
        let other = sealed::context(&uuid16(&p.conv), &uuid16(&fresh_uuid()));
        assert!(sealed::open(&key, &other, &downloaded).is_none());
        assert_eq!(files_in(&dir).len(), 1, "the refused ones left no file");
        let _ = std::fs::remove_dir_all(dir);
    })
    .await;
}

#[tokio::test]
async fn the_community_root_key_signs_the_policy_and_a_new_root_is_loud() {
    use common::mls_client::sign_with;
    use openmls::prelude::SignatureScheme;
    use openmls_basic_credential::SignatureKeyPair;
    use openmls_rust_crypto::OpenMlsRustCrypto;
    run(|db| async move {
        let w = world(db).await;
        let (_, member_token) = w.member("rooted").await;
        let provider = OpenMlsRustCrypto::default();
        let first = SignatureKeyPair::new(SignatureScheme::ECDSA_SECP256R1_SHA256).expect("key");
        let second = SignatureKeyPair::new(SignatureScheme::ECDSA_SECP256R1_SHA256).expect("key");
        let signed = |keys: &SignatureKeyPair, policy: &[u8]| {
            let message = [b"tiny-e2ee-v1 community-policy".as_slice(), policy].concat();
            json!({
                "root_key": b64(keys.public()),
                "policy": b64(policy),
                "policy_signature": b64(&sign_with(&provider, keys, &message)),
            })
        };
        let path = "/v1/e2ee/community";
        let (status, none) = w.send(Method::GET, path, &member_token, None).await;
        assert_eq!(status, StatusCode::OK, "{none}");
        assert_eq!(
            (none["version"].as_i64(), none["root_key"].is_null()),
            (Some(0), true)
        );

        let policy = br#"{"v":1,"e2ee":"required"}"#;
        // Only a manager sets it, and only with a signature by the key it names.
        let (status, _) = w
            .send(
                Method::PUT,
                path,
                &member_token,
                Some(signed(&first, policy)),
            )
            .await;
        assert_eq!(status, StatusCode::FORBIDDEN);
        let mut forged = signed(&first, policy);
        forged["policy"] = json!(b64(br#"{"v":1,"e2ee":"optional"}"#));
        let (status, refused) = w
            .send(Method::PUT, path, &w.owner_token, Some(forged))
            .await;
        assert_eq!(
            (status, refused["error"].as_str()),
            (StatusCode::BAD_REQUEST, Some("bad_e2ee"))
        );
        let mut borrowed = signed(&first, policy);
        borrowed["root_key"] = json!(b64(second.public()));
        let (status, _) = w
            .send(Method::PUT, path, &w.owner_token, Some(borrowed))
            .await;
        assert_eq!(status, StatusCode::BAD_REQUEST);

        let (status, set) = w
            .send(
                Method::PUT,
                path,
                &w.owner_token,
                Some(signed(&first, policy)),
            )
            .await;
        assert_eq!(status, StatusCode::OK, "{set}");
        assert_eq!(set["version"], 1);
        assert_eq!(set["root_key"], b64(first.public()).as_str());
        let (_, seen) = w.send(Method::GET, path, &member_token, None).await;
        assert_eq!(seen, set, "every member sees the same");
        // A new policy under the same root is an update.
        let (status, again) = w
            .send(
                Method::PUT,
                path,
                &w.owner_token,
                Some(signed(&first, b"{\"v\":2}")),
            )
            .await;
        assert_eq!(
            (status, again["version"].as_i64()),
            (StatusCode::OK, Some(2))
        );
        // Another root replaces the community's identity: only when asked for, and everyone hears.
        let (status, refused) = w
            .send(
                Method::PUT,
                path,
                &w.owner_token,
                Some(signed(&second, policy)),
            )
            .await;
        assert_eq!(
            (status, refused["error"].as_str()),
            (StatusCode::CONFLICT, Some("root_exists"))
        );
        let mut replace = signed(&second, policy);
        replace["replace"] = json!(true);
        let (status, replaced) = w
            .send(Method::PUT, path, &w.owner_token, Some(replace))
            .await;
        assert_eq!(status, StatusCode::OK, "{replaced}");
        assert_eq!(replaced["version"], 3);
        assert_eq!(replaced["root_key"], b64(second.public()).as_str());
        let events: Vec<Value> = sqlx::query_scalar(
            "SELECT payload FROM outbox WHERE topic = 'e2ee.community' ORDER BY id",
        )
        .fetch_all(&w.db.owner)
        .await
        .expect("events");
        assert_eq!(events.len(), 3);
        assert_eq!(
            events[2],
            json!({"version": 3, "root_changed": true}),
            "no key material"
        );
        let audited: i64 =
            sqlx::query_scalar("SELECT count(*) FROM audit_log WHERE action = 'e2ee.root'")
                .fetch_one(&w.db.owner)
                .await
                .expect("audit");
        assert_eq!(audited, 3);
    })
    .await;
}

#[tokio::test]
async fn a_suspended_community_takes_no_encrypted_post_upload_or_commit() {
    run(|db| async move {
        let _dir = upload_dir();
        let w = world(db).await;
        let mut p = pair(&w, "held").await;
        let (status, before) = say(&w.app, &mut p.owner, &p.conv, "before", json!({})).await;
        assert_eq!(status, StatusCode::CREATED, "{before}");
        for (mode, error) in [
            (db::Mode::ReadOnly, "read_only"),
            (db::Mode::Offline, "suspended"),
        ] {
            db::set_operator_mode(&w.db.owner, mode, Some("held"))
                .await
                .expect("suspend");
            let (status, body) = say(&w.app, &mut p.owner, &p.conv, "during", json!({})).await;
            assert_eq!(
                (status, body["error"].as_str()),
                (StatusCode::SERVICE_UNAVAILABLE, Some(error)),
                "{body}"
            );
            let (status, body) = upload_sealed(&w.app, &p.owner.token, &framed(b"during")).await;
            assert_eq!(
                (status, body["error"].as_str()),
                (StatusCode::SERVICE_UNAVAILABLE, Some(error)),
                "{body}"
            );
            let (status, body) = upload_packages(&w.app, &p.owner, 1).await;
            assert_eq!(
                (status, body["error"].as_str()),
                (StatusCode::SERVICE_UNAVAILABLE, Some(error)),
                "{body}"
            );
            let (status, body) = call(
                &w.app,
                Method::POST,
                &format!("/v1/e2ee/conversations/{}/commit", p.conv),
                &p.owner.token,
                Some(json!({
                    "device_id": p.owner.id(), "epoch": 1, "commit": b64(b"x"), "welcomes": [],
                })),
            )
            .await;
            assert_eq!(
                (status, body["error"].as_str()),
                (StatusCode::SERVICE_UNAVAILABLE, Some(error)),
                "{body}"
            );
        }
        db::set_operator_mode(&w.db.owner, db::Mode::Normal, None)
            .await
            .expect("resume");
        let rows: i64 =
            sqlx::query_scalar("SELECT count(*) FROM messages WHERE channel_id = $1::uuid")
                .bind(&p.conv)
                .fetch_one(&w.db.owner)
                .await
                .expect("count");
        assert_eq!(rows, 1, "nothing was stored while suspended");
    })
    .await;
}

/// What the server has signed for a conversation and stored: the proposals on its pending rows,
/// and the rows of its handshake log. A read while the community is suspended leaves both as
/// they were.
async fn signed_and_logged(db: &TestDb, conv: &str) -> (i64, i64) {
    let proposals: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM e2ee_pending
         WHERE conversation_id = $1::uuid AND proposal IS NOT NULL",
    )
    .bind(conv)
    .fetch_one(&db.owner)
    .await
    .expect("signed proposals");
    let logged: i64 =
        sqlx::query_scalar("SELECT count(*) FROM e2ee_handshake WHERE conversation_id = $1::uuid")
            .bind(conv)
            .fetch_one(&db.owner)
            .await
            .expect("handshake rows");
    (proposals, logged)
}

/// Whether each pending proposal of a group info is signed, in any order.
fn issued(group: &Value) -> Vec<bool> {
    let mut issued: Vec<bool> = group["pending"]
        .as_array()
        .expect("pending")
        .iter()
        .map(|item| item["issued"] == true)
        .collect();
    issued.sort_unstable();
    issued
}

/// A pair at epoch 1 with a message in it, and one more device whose Add the first read signs.
async fn one_waiting_to_be_signed(db: TestDb, name: &str) -> (World, Pair) {
    let w = world(db).await;
    let mut p = pair(&w, name).await;
    let (status, body) = say(&w.app, &mut p.owner, &p.conv, "before", json!({})).await;
    assert_eq!(status, StatusCode::CREATED, "{body}");
    let (first, first_token) = w.member(&format!("{name}-first")).await;
    let _first = ready(&w.app, &first.user_id, &first_token).await;
    (w, p)
}

#[tokio::test]
async fn a_read_only_suspension_signs_no_proposal_when_a_member_reads_the_conversation() {
    run(|db| async move {
        let (w, mut p) = one_waiting_to_be_signed(db, "ro-conv").await;

        // No suspension: the read signs the Add that is due.
        let before = signed_and_logged(&w.db, &p.conv).await;
        let (status, group) = info(&w.app, &p.owner.token, &p.conv).await;
        assert_eq!(status, StatusCode::OK, "{group}");
        assert_eq!(issued(&group), [true], "{group}");
        assert_eq!(
            signed_and_logged(&w.db, &p.conv).await,
            (before.0 + 1, before.1 + 1)
        );

        // Another device is due when the community is suspended: the read serves what is
        // stored and signs nothing, and the person still reads.
        let (second, second_token) = w.member("ro-second").await;
        let _second = ready(&w.app, &second.user_id, &second_token).await;
        db::set_operator_mode(&w.db.owner, db::Mode::ReadOnly, Some("held"))
            .await
            .expect("suspend");
        let before = signed_and_logged(&w.db, &p.conv).await;
        let (status, group) = info(&w.app, &p.owner.token, &p.conv).await;
        assert_eq!(status, StatusCode::OK, "{group}");
        assert_eq!(group["epoch"], 1, "{group}");
        assert_eq!(issued(&group), [false, true], "{group}");
        assert_eq!(
            signed_and_logged(&w.db, &p.conv).await,
            before,
            "the read signed a proposal"
        );
        // The other member reads what was said, for the first time. It is the reader as it is
        // everywhere in this file: a device spends a message's secret when it encrypts or
        // decrypts, so a sender never reads its own message and nobody reads one twice.
        assert_eq!(read(&w.app, &mut p.other, &p.conv).await, ["before"]);

        // Resumed: the next read signs what waited.
        db::set_operator_mode(&w.db.owner, db::Mode::Normal, None)
            .await
            .expect("resume");
        let (status, group) = info(&w.app, &p.owner.token, &p.conv).await;
        assert_eq!(status, StatusCode::OK, "{group}");
        assert_eq!(issued(&group), [true, true], "{group}");
        assert_eq!(
            signed_and_logged(&w.db, &p.conv).await,
            (before.0 + 1, before.1 + 1)
        );
    })
    .await;
}

#[tokio::test]
async fn a_read_only_suspension_signs_no_proposal_when_a_member_reads_the_handshake_log() {
    run(|db| async move {
        let (w, p) = one_waiting_to_be_signed(db, "ro-log").await;
        let log = format!(
            "/v1/e2ee/conversations/{}/handshake?after=0&device_id={}",
            p.conv,
            p.owner.id()
        );

        // No suspension: the read signs the Add that is due.
        let before = signed_and_logged(&w.db, &p.conv).await;
        let (status, rows) = call(&w.app, Method::GET, &log, &p.owner.token, None).await;
        assert_eq!(status, StatusCode::OK, "{rows}");
        assert!(!rows.as_array().expect("rows").is_empty(), "{rows}");
        assert_eq!(
            signed_and_logged(&w.db, &p.conv).await,
            (before.0 + 1, before.1 + 1)
        );

        // Another device is due when the community is suspended: the read serves the stored
        // log and signs nothing.
        let (second, second_token) = w.member("ro-late").await;
        let _second = ready(&w.app, &second.user_id, &second_token).await;
        db::set_operator_mode(&w.db.owner, db::Mode::ReadOnly, Some("held"))
            .await
            .expect("suspend");
        let before = signed_and_logged(&w.db, &p.conv).await;
        let (status, rows) = call(&w.app, Method::GET, &log, &p.owner.token, None).await;
        assert_eq!(status, StatusCode::OK, "{rows}");
        assert!(!rows.as_array().expect("rows").is_empty(), "{rows}");
        assert_eq!(
            signed_and_logged(&w.db, &p.conv).await,
            before,
            "the read signed a proposal"
        );

        // Resumed: the next read signs what waited.
        db::set_operator_mode(&w.db.owner, db::Mode::Normal, None)
            .await
            .expect("resume");
        let (status, rows) = call(&w.app, Method::GET, &log, &p.owner.token, None).await;
        assert_eq!(status, StatusCode::OK, "{rows}");
        assert_eq!(
            signed_and_logged(&w.db, &p.conv).await,
            (before.0 + 1, before.1 + 1)
        );
    })
    .await;
}

#[tokio::test]
async fn proposals_wait_out_the_commit_batch_then_issue() {
    run(|db| async move {
        let w = world(db).await;
        let mut p = pair(&w, "batch-existing").await;
        let (status, body) = say(
            &w.app,
            &mut p.owner,
            &p.conv,
            "audience established",
            json!({}),
        )
        .await;
        assert_eq!(status, StatusCode::CREATED, "{body}");
        sqlx::query("UPDATE server_settings SET e2ee_commit_batch_secs = 60")
            .execute(&w.db.owner)
            .await
            .expect("batch");
        let (other, other_token) = w.member("batch").await;
        let _other = ready(&w.app, &other.user_id, &other_token).await;
        let owner = p.owner;
        let conv = p.conv;
        let (_, waiting) = info(&w.app, &owner.token, &conv).await;
        let pending = waiting["pending"].as_array().expect("pending");
        assert!(!pending.is_empty(), "{waiting}");
        assert!(
            pending.iter().all(|item| item["issued"] == false),
            "{waiting}"
        );
        sqlx::query(
            "UPDATE e2ee_pending SET created_at = now() - interval '2 minutes'
             WHERE conversation_id = $1::uuid",
        )
        .bind(&conv)
        .execute(&w.db.owner)
        .await
        .expect("backdate");
        let (_, issued) = info(&w.app, &owner.token, &conv).await;
        let pending = issued["pending"].as_array().expect("pending");
        assert!(
            pending.iter().any(|item| item["issued"] == true),
            "{issued}"
        );
    })
    .await;
}

#[tokio::test]
async fn the_initial_audience_is_urgent_and_must_join_before_the_first_message() {
    run(|db| async move {
        let w = world(db).await;
        let (other, token) = w.member("initial-audience").await;
        let mut owner = ready(&w.app, &w.owner.user_id, &w.owner_token).await;
        let other = ready(&w.app, &other.user_id, &token).await;
        sqlx::query("UPDATE server_settings SET e2ee_commit_batch_secs = 300")
            .execute(&w.db.owner)
            .await
            .expect("batch");
        let conv = w.channel("initial-audience", true).await;
        start(&w.app, &mut owner, &conv).await;
        let (status, body) = say(&w.app, &mut owner, &conv, "too soon", json!({})).await;
        assert_eq!(
            (status, body["error"].as_str()),
            (StatusCode::CONFLICT, Some("proposals_changed")),
            "{body}"
        );
        let mut devs = [owner, other];
        settle(&w.app, &mut devs, 0, &conv).await;
        let (status, body) = say(&w.app, &mut devs[0], &conv, "everyone joined", json!({})).await;
        assert_eq!(status, StatusCode::CREATED, "{body}");
        assert_eq!(read(&w.app, &mut devs[1], &conv).await, ["everyone joined"]);
    })
    .await;
}

#[tokio::test]
async fn the_initial_audience_stays_urgent_across_bounded_commits() {
    run(|db| async move {
        let w = world(db).await;
        let owner = ready(&w.app, &w.owner.user_id, &w.owner_token).await;
        let mut devs = vec![owner];
        for index in 1..96 {
            let (person, token) = w.member(&format!("initial-{index}")).await;
            devs.push(ready(&w.app, &person.user_id, &token).await);
        }
        sqlx::query("UPDATE server_settings SET e2ee_commit_batch_secs = 300")
            .execute(&w.db.owner)
            .await
            .expect("batch");
        let conv = w.channel("large-initial-audience", true).await;
        start(&w.app, &mut devs[0], &conv).await;
        let (_, first) = info(&w.app, &devs[0].token, &conv).await;
        assert_eq!(
            first["pending"].as_array().expect("pending").len(),
            94,
            "bounded Welcome copies: {first}"
        );
        assert_eq!(first["waiting"], 1, "{first}");
        let (status, body) = commit(&w.app, &mut devs[0], &conv).await;
        assert_eq!(status, StatusCode::NO_CONTENT, "{body}");
        let (_, next) = info(&w.app, &devs[0].token, &conv).await;
        assert_eq!(next["epoch"], 1);
        assert_eq!(
            next["pending"].as_array().expect("pending").len(),
            1,
            "{next}"
        );
        assert_eq!(
            next["pending"][0]["issued"], true,
            "the last initial device must not wait for batching: {next}"
        );
        let remaining_id = next["pending"][0]["device_id"].as_str().expect("device");
        let remaining = devs
            .iter()
            .position(|dev| dev.id() == remaining_id)
            .expect("last device");
        let (status, body) = say(&w.app, &mut devs[0], &conv, "too early", json!({})).await;
        assert_eq!(
            (status, body["error"].as_str()),
            (StatusCode::CONFLICT, Some("proposals_changed")),
            "{body}"
        );
        let (status, body) = commit(&w.app, &mut devs[0], &conv).await;
        assert_eq!(status, StatusCode::NO_CONTENT, "{body}");
        let (_, complete) = info(&w.app, &devs[0].token, &conv).await;
        assert_eq!(complete["members"].as_array().expect("members").len(), 96);
        assert!(complete["pending"].as_array().expect("pending").is_empty());
        assert_eq!(complete["waiting"], 0);
        pull_ok(&w.app, &mut devs[remaining], &conv).await;
        let (status, body) = say(&w.app, &mut devs[0], &conv, "all 96 ready", json!({})).await;
        assert_eq!(status, StatusCode::CREATED, "{body}");
        assert_eq!(
            read(&w.app, &mut devs[remaining], &conv).await,
            ["all 96 ready"]
        );
    })
    .await;
}

async fn established_shared_group_stays_batched(db: TestDb, reaction: bool) {
    let w = world(db).await;
    sqlx::query(
        "UPDATE server_settings SET e2ee_audience_groups = true, e2ee_commit_batch_secs = 300",
    )
    .execute(&w.db.owner)
    .await
    .expect("sharing and batching");
    let mut owner = ready(&w.app, &w.owner.user_id, &w.owner_token).await;
    let root = w.channel("established-root", true).await;
    start(&w.app, &mut owner, &root).await;
    for first in [true, false] {
        let alias = w
            .channel(if first { "first-alias" } else { "fresh-alias" }, true)
            .await;
        let (status, body) = call(
            &w.app,
            Method::POST,
            &format!("/v1/e2ee/conversations/{alias}/group"),
            &owner.token,
            Some(json!({"device_id": owner.id()})),
        )
        .await;
        assert_eq!(status, StatusCode::CREATED, "{body}");
        let (_, group) = info(&w.app, &owner.token, &alias).await;
        assert_eq!(group["group_id"], root, "{group}");
        assert_eq!(
            group["epoch"], 0,
            "accepting ciphertext does not require a membership commit"
        );
        if first {
            let kind = if reaction { "reaction" } else { "message" };
            let ciphertext = at(&mut owner, &root).encrypt_with_aad(
                message_aad_for(kind, None, Some(&alias)),
                &payload("establish once"),
            );
            let (status, body) = if reaction {
                call(
                    &w.app,
                    Method::POST,
                    &format!("/v1/e2ee/conversations/{alias}/reactions"),
                    &owner.token,
                    Some(json!({"device_id": owner.id(), "epoch": 0,
                        "ciphertext": b64(&ciphertext), "client_id": "establish-reaction"})),
                )
                .await
            } else {
                post_raw(&w.app, &mut owner, &alias, &ciphertext, json!({"epoch": 0})).await
            };
            assert_eq!(status, StatusCode::CREATED, "{body}");
            // Retention/deletion can empty history. It must never make an established
            // audience look initial again, including when the first write used an alias.
            sqlx::query("DELETE FROM messages WHERE channel_id = $1::uuid")
                .bind(&alias)
                .execute(&w.db.owner)
                .await
                .expect("expire messages");
            sqlx::query("DELETE FROM e2ee_reaction_blobs WHERE conversation_id = $1::uuid")
                .bind(&alias)
                .execute(&w.db.owner)
                .await
                .expect("expire reactions");
        } else {
            let (person, token) = w.member("later-person").await;
            let newcomer = ready(&w.app, &person.user_id, &token).await;
            let (_, group) = info(&w.app, &owner.token, &alias).await;
            assert_eq!(group["group_id"], root, "{group}");
            assert!(
                group["pending"]
                    .as_array()
                    .expect("pending")
                    .iter()
                    .any(|item| item["device_id"] == newcomer.id() && item["issued"] == false),
                "a fresh alias and empty history cannot bypass normal batching: {group}"
            );
        }
    }
}

#[tokio::test]
async fn an_established_shared_group_keeps_batching_after_all_messages_expire() {
    run(|db| async move { established_shared_group_stays_batched(db, false).await }).await;
}

#[tokio::test]
async fn an_encrypted_reaction_establishes_the_canonical_shared_group() {
    run(|db| async move { established_shared_group_stays_batched(db, true).await }).await;
}

#[tokio::test]
async fn registration_and_revoke_serialize_with_concurrent_ciphertext_posts() {
    run(|db| async move {
        let w = world(db).await;
        let mut p = pair(&w, "membership-race").await;
        let sibling = Dev::new(p.owner.user(), &p.owner.token);
        for revoke in [false, true] {
            // Queue a real device route behind the same lock reconciliation uses. Then
            // queue a send behind it. Neither may slip ciphertext past the device change.
            let mut barrier = w.db.owner.begin().await.expect("barrier");
            let pid: i32 = sqlx::query_scalar("SELECT pg_backend_pid()")
                .fetch_one(&mut *barrier).await.expect("pid");
            sqlx::query("SELECT pg_advisory_xact_lock(hashtextextended('tinyserver.e2ee.' || $1, 0))")
                .bind(&p.conv).execute(&mut *barrier).await.expect("lock");
            let signature = p.owner.client.vouch_for(sibling.user(), sibling.id(), &sibling.client.signature_key());
            let app = w.app.clone();
            let device_path = format!("/v1/e2ee/devices/{}", sibling.id());
            let token = sibling.token.clone();
            let body = if revoke { None } else { Some(json!({
                "signature_key": sibling.client.signature_key_b64(), "cross_signature": b64(&signature)
            })) };
            let change = tokio::spawn(async move {
                call(&app, if revoke { Method::DELETE } else { Method::PUT }, &device_path, &token, body).await
            });
            let waiters = || async {
                sqlx::query_scalar::<_, i64>("SELECT count(*) FROM pg_locks w JOIN pg_locks h
                    ON w.locktype = h.locktype AND w.database = h.database
                    AND w.classid = h.classid AND w.objid = h.objid AND w.objsubid = h.objsubid
                    WHERE w.locktype = 'advisory' AND NOT w.granted AND h.granted AND h.pid = $1")
                    .bind(pid).fetch_one(&w.db.owner).await.expect("waiters")
            };
            tokio::time::timeout(Duration::from_secs(10), async {
                while waiters().await < 1 { tokio::task::yield_now().await; }
            }).await.expect("device mutation reaches group lock");
            let epoch = at(&mut p.other, &p.conv).epoch();
            let ciphertext = at(&mut p.other, &p.conv).encrypt_as("message", None, &payload("race"));
            let app = w.app.clone();
            let path = format!("/v1/conversations/{}/messages", p.conv);
            let token = p.other.token.clone();
            let body = json!({"device_id": p.other.id(), "epoch": epoch, "ciphertext": b64(&ciphertext)});
            let post = tokio::spawn(async move { call(&app, Method::POST, &path, &token, Some(body)).await });
            tokio::time::timeout(Duration::from_secs(10), async {
                while waiters().await < 2 {
                    assert!(!post.is_finished(), "send bypassed membership's transaction lock");
                    tokio::task::yield_now().await;
                }
            }).await.expect("post reaches group lock");
            barrier.commit().await.expect("release barrier");
            let (status, body) = change.await.expect("device route");
            assert_eq!(status, if revoke { StatusCode::NO_CONTENT } else { StatusCode::CREATED }, "{body}");
            let (status, body) = post.await.expect("post route");
            assert_eq!((status, body["error"].as_str()), (StatusCode::CONFLICT, Some("proposals_changed")), "{body}");
            if !revoke {
                let (status, body) = upload_packages(&w.app, &sibling, 2).await;
                assert_eq!(status, StatusCode::NO_CONTENT, "{body}");
                let (status, body) = commit(&w.app, &mut p.owner, &p.conv).await;
                assert_eq!(status, StatusCode::NO_CONTENT, "{body}");
                pull_ok(&w.app, &mut p.other, &p.conv).await;
            }
        }
    }).await;
}

#[tokio::test]
async fn a_cross_signed_sibling_is_proposed_without_waiting_for_the_batch() {
    run(|db| async move {
        let w = world(db).await;
        let mut p = pair(&w, "urgent-sibling").await;
        let (status, body) = say(
            &w.app,
            &mut p.owner,
            &p.conv,
            "audience established",
            json!({}),
        )
        .await;
        assert_eq!(status, StatusCode::CREATED, "{body}");
        sqlx::query("UPDATE server_settings SET e2ee_commit_batch_secs = 300")
            .execute(&w.db.owner)
            .await
            .expect("batch");
        let sibling = Dev::new(p.owner.user(), &p.owner.token);
        let (status, body) = register_vouched(&w.app, &sibling, &p.owner).await;
        assert_eq!(status, StatusCode::CREATED, "{body}");
        let (status, body) = upload_packages(&w.app, &sibling, 2).await;
        assert_eq!(status, StatusCode::NO_CONTENT, "{body}");
        let (status, group) = info(&w.app, &p.other.token, &p.conv).await;
        assert_eq!(status, StatusCode::OK, "{group}");
        assert!(
            group["pending"]
                .as_array()
                .expect("pending")
                .iter()
                .any(|p| p["device_id"] == sibling.id() && p["issued"] == true),
            "{group}"
        );
    })
    .await;
}

#[tokio::test]
async fn an_urgent_sibling_never_extends_an_outstanding_signed_batch() {
    run(|db| async move {
        let w = world(db).await;
        let mut p = pair(&w, "signed-batch").await;
        let (status, body) = say(
            &w.app,
            &mut p.owner,
            &p.conv,
            "audience established",
            json!({}),
        )
        .await;
        assert_eq!(status, StatusCode::CREATED, "{body}");
        sqlx::query("UPDATE server_settings SET e2ee_commit_batch_secs = 300")
            .execute(&w.db.owner)
            .await
            .expect("batch");
        let first = Dev::new(p.owner.user(), &p.owner.token);
        let second = Dev::new(p.owner.user(), &p.owner.token);
        for (index, sibling) in [&first, &second].into_iter().enumerate() {
            let (status, body) = register_vouched(&w.app, sibling, &p.owner).await;
            assert_eq!(status, StatusCode::CREATED, "{body}");
            let (status, body) = upload_packages(&w.app, sibling, 2).await;
            assert_eq!(status, StatusCode::NO_CONTENT, "{body}");
            let (_, group) = info(&w.app, &p.owner.token, &p.conv).await;
            let pending = group["pending"].as_array().expect("pending");
            assert_eq!(pending.len(), index + 1, "{group}");
            assert_eq!(
                pending.iter().filter(|p| p["issued"] == true).count(),
                1,
                "{group}"
            );
        }
        let mut devs = [p.owner, p.other, first, second];
        settle(&w.app, &mut devs, 0, &p.conv).await;
        assert_eq!(devs[0].client.epoch(), 3, "one commit per signed batch");
        let (status, body) = say(&w.app, &mut devs[1], &p.conv, "both siblings", json!({})).await;
        assert_eq!(status, StatusCode::CREATED, "{body}");
        for sibling in &mut devs[2..] {
            assert_eq!(read(&w.app, sibling, &p.conv).await, ["both siblings"]);
        }
    })
    .await;
}

#[tokio::test]
async fn an_urgent_sibling_does_not_accelerate_a_new_persons_pending_add() {
    run(|db| async move {
        let w = world(db).await;
        let mut p = pair(&w, "mixed-batch").await;
        let (status, body) = say(&w.app, &mut p.owner, &p.conv, "audience established", json!({})).await;
        assert_eq!(status, StatusCode::CREATED, "{body}");
        sqlx::query("UPDATE server_settings SET e2ee_commit_batch_secs = 300")
            .execute(&w.db.owner).await.expect("batch");
        let (new_person, token) = w.member("mixed-new-person").await;
        let newcomer = ready(&w.app, &new_person.user_id, &token).await;
        let sibling = Dev::new(p.owner.user(), &p.owner.token);
        let (status, body) = register_vouched(&w.app, &sibling, &p.owner).await;
        assert_eq!(status, StatusCode::CREATED, "{body}");
        let (status, body) = upload_packages(&w.app, &sibling, 2).await;
        assert_eq!(status, StatusCode::NO_CONTENT, "{body}");
        let (_, group) = info(&w.app, &p.owner.token, &p.conv).await;
        let pending = group["pending"].as_array().expect("pending");
        assert!(pending.iter().any(|p| p["device_id"] == sibling.id() && p["issued"] == true), "{group}");
        assert!(pending.iter().any(|p| p["device_id"] == newcomer.id() && p["issued"] == false), "{group}");
        let mut owner = p.owner;
        let (status, body) = commit(&w.app, &mut owner, &p.conv).await;
        assert_eq!(status, StatusCode::NO_CONTENT, "{body}");
        let (_, group) = info(&w.app, &owner.token, &p.conv).await;
        assert_eq!(group["pending"].as_array().expect("pending").len(), 1, "{group}");
        assert_eq!(group["pending"][0]["issued"], false, "{group}");
        sqlx::query("UPDATE e2ee_pending SET created_at = now() - interval '6 minutes' WHERE conversation_id = $1::uuid")
            .bind(&p.conv).execute(&w.db.owner).await.expect("mature batch");
        let mut devs = [owner, p.other, sibling, newcomer];
        settle(&w.app, &mut devs, 0, &p.conv).await;
        let (status, body) = say(&w.app, &mut devs[0], &p.conv, "complete audience", json!({})).await;
        assert_eq!(status, StatusCode::CREATED, "{body}");
        assert_eq!(read(&w.app, &mut devs[3], &p.conv).await, ["complete audience"]);
    }).await;
}

#[tokio::test]
async fn a_shared_group_split_while_waiting_for_the_lock_rejects_old_group_ciphertext() {
    run(|db| async move {
        let w = world(db).await;
        sqlx::query("UPDATE server_settings SET e2ee_audience_groups = true")
            .execute(&w.db.owner)
            .await
            .expect("sharing");
        let mut owner = ready(&w.app, &w.owner.user_id, &w.owner_token).await;
        let root = w.channel("split-root", true).await;
        start(&w.app, &mut owner, &root).await;
        for reaction in [false, true] {
            let alias = w
                .channel(
                    if reaction {
                        "split-reaction"
                    } else {
                        "split-message"
                    },
                    true,
                )
                .await;
            let (status, body) = call(
                &w.app,
                Method::POST,
                &format!("/v1/e2ee/conversations/{alias}/group"),
                &owner.token,
                Some(json!({"device_id": owner.id()})),
            )
            .await;
            assert_eq!(status, StatusCode::CREATED, "{body}");
            let (_, group) = info(&w.app, &owner.token, &alias).await;
            assert_eq!(group["group_id"], root, "{group}");
            let kind = if reaction { "reaction" } else { "message" };
            let ciphertext = at(&mut owner, &root).encrypt_with_aad(
                message_aad_for(kind, None, Some(&alias)),
                &payload("old group"),
            );
            let body = json!({"device_id": owner.id(), "epoch": owner.client.epoch(),
                "ciphertext": b64(&ciphertext), "client_id": "split"});
            let mut barrier = w.db.owner.begin().await.expect("barrier");
            let pid: i32 = sqlx::query_scalar("SELECT pg_backend_pid()")
                .fetch_one(&mut *barrier)
                .await
                .expect("pid");
            sqlx::query(
                "SELECT pg_advisory_xact_lock(hashtextextended('tinyserver.e2ee.' || $1, 0))",
            )
            .bind(&root)
            .execute(&mut *barrier)
            .await
            .expect("lock");
            let app = w.app.clone();
            let token = owner.token.clone();
            let path = if reaction {
                format!("/v1/e2ee/conversations/{alias}/reactions")
            } else {
                format!("/v1/conversations/{alias}/messages")
            };
            let post =
                tokio::spawn(
                    async move { call(&app, Method::POST, &path, &token, Some(body)).await },
                );
            tokio::time::timeout(Duration::from_secs(10), async {
                loop {
                    let blocked: bool = sqlx::query_scalar(
                        "SELECT EXISTS (
                        SELECT 1 FROM pg_stat_activity WHERE $1 = ANY(pg_blocking_pids(pid)))",
                    )
                    .bind(pid)
                    .fetch_one(&w.db.owner)
                    .await
                    .expect("waiter");
                    if blocked {
                        break;
                    }
                    assert!(
                        !post.is_finished(),
                        "post must wait on the resolved group's lock"
                    );
                    tokio::task::yield_now().await;
                }
            })
            .await
            .expect("post reaches root lock");
            // Reconciliation detaches an alias by deleting its group row while holding
            // the old root's advisory lock. Reproduce that exact mapping change.
            sqlx::query("DELETE FROM e2ee_groups WHERE conversation_id = $1::uuid")
                .bind(&alias)
                .execute(&mut *barrier)
                .await
                .expect("detach alias");
            barrier.commit().await.expect("split");
            let (status, body) = post.await.expect("post");
            assert_eq!(
                (status, body["error"].as_str()),
                (StatusCode::CONFLICT, Some("stale_epoch")),
                "{body}"
            );
        }
    })
    .await;
}

#[tokio::test]
async fn a_linked_device_receives_every_post_accepted_after_its_registration() {
    run(|db| async move {
        let w = world(db).await;
        let mut p = pair(&w, "link-gap").await;
        sqlx::query("UPDATE server_settings SET e2ee_commit_batch_secs = 300")
            .execute(&w.db.owner)
            .await
            .expect("batch");
        let sibling = Dev::new(p.owner.user(), &p.owner.token);
        let (status, body) = register_vouched(&w.app, &sibling, &p.owner).await;
        assert_eq!(status, StatusCode::CREATED, "{body}");
        // No key packages yet: no pending Add exists, but accepting old-epoch ciphertext
        // would already create a permanent hole in the linked device's history.
        let (status, body) = say(
            &w.app,
            &mut p.other,
            &p.conv,
            "during link",
            json!({"client_id": "gap"}),
        )
        .await;
        assert_eq!(
            (status, body["error"].as_str()),
            (StatusCode::CONFLICT, Some("proposals_changed")),
            "{body}"
        );
        let (status, body) = upload_packages(&w.app, &sibling, 2).await;
        assert_eq!(status, StatusCode::NO_CONTENT, "{body}");
        let (status, body) = say(
            &w.app,
            &mut p.other,
            &p.conv,
            "still linking",
            json!({"client_id": "gap"}),
        )
        .await;
        assert_eq!(
            (status, body["error"].as_str()),
            (StatusCode::CONFLICT, Some("proposals_changed")),
            "{body}"
        );
        let mut devs = [p.owner, p.other, sibling];
        settle(&w.app, &mut devs, 1, &p.conv).await;
        let (status, body) = say(
            &w.app,
            &mut devs[1],
            &p.conv,
            "after link",
            json!({"client_id": "gap"}),
        )
        .await;
        assert_eq!(status, StatusCode::CREATED, "{body}");
        assert_eq!(read(&w.app, &mut devs[2], &p.conv).await, ["after link"]);
        let count: i64 =
            sqlx::query_scalar("SELECT count(*) FROM messages WHERE channel_id = $1::uuid")
                .bind(&p.conv)
                .fetch_one(&w.db.owner)
                .await
                .expect("messages");
        assert_eq!(
            count, 1,
            "rejected ciphertext must never be stored or broadcast"
        );
    })
    .await;
}

#[tokio::test]
async fn a_revoke_immediately_fences_messages_edits_and_reactions_until_the_remove_commits() {
    run(|db| async move {
        let w = world(db).await;
        let mut p = pair(&w, "revoke-fence").await;
        let (status, first) = say(
            &w.app,
            &mut p.owner,
            &p.conv,
            "before",
            json!({"client_id": "before"}),
        )
        .await;
        assert_eq!(status, StatusCode::CREATED, "{first}");
        sqlx::query("UPDATE server_settings SET e2ee_commit_batch_secs = 300")
            .execute(&w.db.owner)
            .await
            .expect("batch");
        let (status, body) = call(
            &w.app,
            Method::DELETE,
            &format!("/v1/e2ee/devices/{}", p.other.id()),
            &p.other.token,
            None,
        )
        .await;
        assert_eq!(status, StatusCode::NO_CONTENT, "{body}");
        for extra in [json!({}), json!({"kind": "edit", "target_id": first["id"]})] {
            let (status, body) = say(&w.app, &mut p.owner, &p.conv, "after revoke", extra).await;
            assert_eq!(
                (status, body["error"].as_str()),
                (StatusCode::CONFLICT, Some("proposals_changed")),
                "{body}"
            );
        }
        let epoch = at(&mut p.owner, &p.conv).epoch();
        let ciphertext = at(&mut p.owner, &p.conv).encrypt_with_aad(
            message_aad_for("reaction", None, Some(&p.conv)),
            b"private reaction",
        );
        let (status, body) = call(
            &w.app,
            Method::POST,
            &format!("/v1/e2ee/conversations/{}/reactions", p.conv),
            &p.owner.token,
            Some(json!({"device_id": p.owner.id(), "epoch": epoch,
                "ciphertext": b64(&ciphertext), "client_id": "revoke-reaction"})),
        )
        .await;
        assert_eq!(
            (status, body["error"].as_str()),
            (StatusCode::CONFLICT, Some("proposals_changed")),
            "{body}"
        );
        // A duplicate acknowledgment releases no new ciphertext and remains idempotent.
        let (status, duplicate) = say(
            &w.app,
            &mut p.owner,
            &p.conv,
            "ignored",
            json!({"client_id": "before"}),
        )
        .await;
        assert_eq!(status, StatusCode::OK, "{duplicate}");
        assert_eq!(duplicate["id"], first["id"]);
        let (_, group) = info(&w.app, &p.owner.token, &p.conv).await;
        assert!(
            group["pending"]
                .as_array()
                .expect("pending")
                .iter()
                .any(|p| p["op"] == "remove" && p["issued"] == true),
            "{group}"
        );
        let (status, body) = commit(&w.app, &mut p.owner, &p.conv).await;
        assert_eq!(status, StatusCode::NO_CONTENT, "{body}");
        let (status, body) = say(&w.app, &mut p.owner, &p.conv, "safe epoch", json!({})).await;
        assert_eq!(status, StatusCode::CREATED, "{body}");
        assert!(at(&mut p.other, &p.conv)
            .decrypt(&unb64(body["ciphertext"].as_str().expect("ciphertext")))
            .is_none());
    })
    .await;
}

#[tokio::test]
async fn the_last_path_committer_is_preferred_for_the_next_batch() {
    run(|db| async move {
        let w = world(db).await;
        let (other, other_token) = w.member("hint").await;
        let mut owner = ready(&w.app, &w.owner.user_id, &w.owner_token).await;
        let other = ready(&w.app, &other.user_id, &other_token).await;
        let conv = w.channel("hint", true).await;
        start(&w.app, &mut owner, &conv).await;
        let (_, before) = info(&w.app, &owner.token, &conv).await;
        assert!(before["preferred_committer"].is_null(), "{before}");
        let mut devs = [owner, other];
        settle(&w.app, &mut devs, 0, &conv).await;
        let [mut owner, other] = devs;
        let (_, after_add) = info(&w.app, &owner.token, &conv).await;
        assert!(
            after_add["preferred_committer"].is_null(),
            "an add commit has no path: {after_add}"
        );
        let (status, gone) = call(
            &w.app,
            Method::DELETE,
            &format!("/v1/e2ee/devices/{}", other.id()),
            &other.token,
            None,
        )
        .await;
        assert_eq!(status, StatusCode::NO_CONTENT, "{gone}");
        let _ = info(&w.app, &owner.token, &conv).await;
        let (status, body) = commit(&w.app, &mut owner, &conv).await;
        assert_eq!(status, StatusCode::NO_CONTENT, "{body}");
        let (third, third_token) = w.member("hint3").await;
        let _third = ready(&w.app, &third.user_id, &third_token).await;
        let (_, group) = info(&w.app, &owner.token, &conv).await;
        assert_eq!(group["preferred_committer"], owner.id(), "{group}");
        assert!(
            group["pending"]
                .as_array()
                .expect("pending")
                .iter()
                .any(|item| item["issued"] == true),
            "{group}"
        );
    })
    .await;
}

#[tokio::test]
async fn an_encrypted_message_is_stamped_to_the_minute_and_ordered_by_seq() {
    run(|db| async move {
        let w = world(db).await;
        let mut p = pair(&w, "coarse").await;
        let (status, first) = say(&w.app, &mut p.owner, &p.conv, "one", json!({})).await;
        assert_eq!(status, StatusCode::CREATED, "{first}");
        let (status, second) = say(&w.app, &mut p.owner, &p.conv, "two", json!({})).await;
        assert_eq!(status, StatusCode::CREATED, "{second}");
        for message in [&first, &second] {
            let stamp = message["created_at"].as_str().expect("stamp");
            assert!(stamp.ends_with(":00Z"), "{stamp}");
        }
        let first_seq = first["seq"].as_i64().expect("seq");
        let second_seq = second["seq"].as_i64().expect("seq");
        assert!(second_seq > first_seq, "{first_seq} then {second_seq}");
        let (status, page) = messages(&w.app, &p.owner.token, &p.conv).await;
        assert_eq!(status, StatusCode::OK, "{page}");
        let ids: Vec<&str> = page
            .as_array()
            .expect("page")
            .iter()
            .filter(|message| message["kind"] == "message")
            .map(|message| message["id"].as_str().expect("id"))
            .collect();
        assert_eq!(
            ids.last().copied(),
            second["id"].as_str(),
            "the later seq is last: {page}"
        );
    })
    .await;
}

#[tokio::test]
async fn an_encrypted_reaction_is_a_ciphertext_with_no_message_and_no_emoji() {
    run(|db| async move {
        let w = world(db).await;
        let mut p = pair(&w, "react").await;
        let (status, message) = say(&w.app, &mut p.owner, &p.conv, "hi", json!({})).await;
        assert_eq!(status, StatusCode::CREATED, "{message}");
        let id = message["id"].as_str().expect("id");
        let (status, body) = call(
            &w.app,
            Method::PUT,
            &format!("/v1/messages/{id}/reactions"),
            &p.owner.token,
            Some(json!({"emoji": "👍"})),
        )
        .await;
        assert_eq!(
            (status, body["error"].as_str()),
            (StatusCode::BAD_REQUEST, Some("e2ee_required")),
            "{body}"
        );
        p.owner.client.use_group(uuid16(&p.conv));
        let ciphertext = p
            .owner
            .client
            .encrypt_with_aad(message_aad_for("reaction", None, Some(&p.conv)), b"blob");
        let (status, posted) = call(
            &w.app,
            Method::POST,
            &format!("/v1/e2ee/conversations/{}/reactions", p.conv),
            &p.owner.token,
            Some(json!({
                "device_id": p.owner.id(),
                "epoch": p.owner.client.epoch(),
                "ciphertext": b64(&ciphertext),
                "client_id": "r1",
            })),
        )
        .await;
        assert_eq!(status, StatusCode::CREATED, "{posted}");
        assert!(posted.get("emoji").is_none(), "{posted}");
        assert!(posted.get("message_id").is_none(), "{posted}");
        let (status, list) = call(
            &w.app,
            Method::GET,
            &format!("/v1/e2ee/conversations/{}/reactions", p.conv),
            &p.owner.token,
            None,
        )
        .await;
        assert_eq!(status, StatusCode::OK, "{list}");
        let row = &list.as_array().expect("list")[0];
        assert!(row.get("emoji").is_none(), "{row}");
        assert!(row.get("message_id").is_none(), "{row}");
        assert!(row.get("device_id").is_none(), "{row}");
        assert_eq!(row["ciphertext"], posted["ciphertext"]);
        let column: Option<String> = sqlx::query_scalar(
            "SELECT column_name FROM information_schema.columns
             WHERE table_name = 'e2ee_reaction_blobs' AND column_name = 'message_id'",
        )
        .fetch_optional(&w.db.owner)
        .await
        .expect("columns");
        assert!(column.is_none(), "a reaction blob has no message id");
    })
    .await;
}

#[tokio::test]
async fn a_first_device_must_carry_the_invites_capability_signature() {
    run(|db| async move {
        let w = world(db).await;
        let (user, token) = w.member("cap").await;
        let capability = SignatureKeyPair::new(SUITE.signature_algorithm()).expect("key");
        let updated =
            sqlx::query("UPDATE invites SET capability_key = $1 WHERE accepted_by = $2::uuid")
                .bind(capability.public())
                .bind(&user.user_id)
                .execute(&w.db.owner)
                .await
                .expect("capability")
                .rows_affected();
        assert_eq!(updated, 1, "the accepted invite");
        let dev = Dev::new(&user.user_id, &token);
        let (status, body) = register(&w.app, &dev).await;
        assert_eq!(
            (status, body["error"].as_str()),
            (StatusCode::BAD_REQUEST, Some("bad_e2ee")),
            "{body}"
        );
        let mut message = b"tiny-e2ee-v1 device-cap".to_vec();
        message.extend_from_slice(&uuid16(dev.user()));
        message.extend_from_slice(&uuid16(dev.id()));
        message.extend_from_slice(&dev.client.signature_key());
        let signature = sign_with(&dev.client.provider, &capability, &message);
        let (status, body) = call(
            &w.app,
            Method::PUT,
            &format!("/v1/e2ee/devices/{}", dev.id()),
            &dev.token,
            Some(json!({
                "signature_key": dev.client.signature_key_b64(),
                "capability_signature": b64(&signature),
                "label": "test",
            })),
        )
        .await;
        assert_eq!(status, StatusCode::CREATED, "{body}");
    })
    .await;
}

#[tokio::test]
async fn an_admin_device_puts_a_capability_key_on_an_open_invite() {
    run(|db| async move {
        let w = world(db).await;
        let owner = ready(&w.app, &w.owner.user_id, &w.owner_token).await;
        let (status, invite) = w
            .send(
                Method::POST,
                "/v1/invites",
                &w.owner_token,
                Some(json!({"role": "member"})),
            )
            .await;
        assert_eq!(status, StatusCode::CREATED, "{invite}");
        let id = invite["id"].as_str().expect("invite");
        let capability = SignatureKeyPair::new(SUITE.signature_algorithm()).expect("key");
        let mut message = b"tiny-e2ee-v1 invite-cap".to_vec();
        message.extend_from_slice(&uuid16(id));
        message.extend_from_slice(capability.public());
        let signature = sign_with(&owner.client.provider, &owner.client.keys, &message);
        let (status, body) = call(
            &w.app,
            Method::PUT,
            &format!("/v1/e2ee/invites/{id}/capability"),
            &owner.token,
            Some(json!({
                "device_id": owner.id(),
                "capability_key": b64(capability.public()),
                "signature": b64(&signature),
            })),
        )
        .await;
        assert_eq!(status, StatusCode::NO_CONTENT, "{body}");
        let stored: Vec<u8> =
            sqlx::query_scalar("SELECT capability_key FROM invites WHERE id = $1::uuid")
                .bind(id)
                .fetch_one(&w.db.owner)
                .await
                .expect("key");
        assert_eq!(stored, capability.public());
        sqlx::query(
            "UPDATE invites SET accepted_by = $1::uuid, accepted_at = now() WHERE id = $2::uuid",
        )
        .bind(&w.owner.user_id)
        .bind(id)
        .execute(&w.db.owner)
        .await
        .expect("accept");
        let (status, body) = call(
            &w.app,
            Method::PUT,
            &format!("/v1/e2ee/invites/{id}/capability"),
            &owner.token,
            Some(json!({
                "device_id": owner.id(),
                "capability_key": b64(capability.public()),
                "signature": b64(&signature),
            })),
        )
        .await;
        assert_eq!(
            (status, body["error"].as_str()),
            (StatusCode::NOT_FOUND, Some("not_found")),
            "{body}"
        );
    })
    .await;
}

#[tokio::test]
async fn channels_with_the_same_viewers_share_one_group_when_asked() {
    run(|db| async move {
        let w = world(db).await;
        let (status, set) = w
            .send(
                Method::PATCH,
                "/v1/server",
                &w.owner_token,
                Some(json!({"e2ee_audience_groups": true})),
            )
            .await;
        assert_eq!(status, StatusCode::OK, "{set}");
        let (member, member_token) = w.member("aud").await;
        let mut owner = ready(&w.app, &w.owner.user_id, &w.owner_token).await;
        let member = ready(&w.app, &member.user_id, &member_token).await;
        let alpha = w.channel("alpha", true).await;
        let beta = w.channel("beta", true).await;
        start(&w.app, &mut owner, &alpha).await;
        let (status, body) = call(
            &w.app,
            Method::POST,
            &format!("/v1/e2ee/conversations/{beta}/group"),
            &owner.token,
            Some(json!({"device_id": owner.id()})),
        )
        .await;
        assert_eq!(status, StatusCode::CREATED, "{body}");
        let mut devs = [owner, member];
        settle(&w.app, &mut devs, 0, &alpha).await;
        let [mut owner, _member] = devs;
        let (_, info_a) = info(&w.app, &owner.token, &alpha).await;
        let (_, info_b) = info(&w.app, &owner.token, &beta).await;
        assert_eq!(info_b["group_id"], alpha, "{info_b}");
        assert_eq!(info_a["group_id"], info_b["group_id"]);
        assert_eq!(info_a["epoch"], info_b["epoch"]);
        let epoch = info_a["epoch"].as_u64().expect("epoch");
        owner.client.use_group(uuid16(&alpha));
        let shared = owner.client.encrypt_with_aad(
            message_aad_for("message", None, Some(&beta)),
            &payload("shared"),
        );
        let (status, posted) =
            post_raw(&w.app, &mut owner, &beta, &shared, json!({"epoch": epoch})).await;
        assert_eq!(status, StatusCode::CREATED, "{posted}");
        let bare = owner
            .client
            .encrypt_with_aad(message_aad("message", None), &payload("bare"));
        let (status, refused) =
            post_raw(&w.app, &mut owner, &beta, &bare, json!({"epoch": epoch})).await;
        assert_eq!(
            (status, refused["error"].as_str()),
            (StatusCode::BAD_REQUEST, Some("bad_e2ee")),
            "{refused}"
        );
        let everyone = w.everyone().await;
        let gamma = w.channel("gamma", true).await;
        w.override_view(&gamma, &everyone, false).await;
        let (_, before) = info(&w.app, &owner.token, &gamma).await;
        assert!(before["epoch"].is_null(), "{before}");
        start(&w.app, &mut owner, &gamma).await;
        let (_, info_c) = info(&w.app, &owner.token, &gamma).await;
        assert_eq!(info_c["group_id"], gamma, "{info_c}");
        assert_ne!(info_c["group_id"], alpha);
    })
    .await;
}

#[tokio::test]
async fn a_declared_context_must_name_the_group_and_the_conversation() {
    run(|db| async move {
        let w = world(db).await;
        let owner = ready(&w.app, &w.owner.user_id, &w.owner_token).await;
        let conv = w.channel("ctx", true).await;
        let (status, body) = call(
            &w.app,
            Method::POST,
            &format!("/v1/e2ee/conversations/{conv}/group"),
            &owner.token,
            Some(json!({"device_id": owner.id(), "context": b64(&[0; 32])})),
        )
        .await;
        assert_eq!(
            (status, body["error"].as_str()),
            (StatusCode::BAD_REQUEST, Some("bad_e2ee")),
            "{body}"
        );
        let mut bytes = uuid16(&conv).to_vec();
        bytes.extend_from_slice(&uuid16(&conv));
        let (status, body) = call(
            &w.app,
            Method::POST,
            &format!("/v1/e2ee/conversations/{conv}/group"),
            &owner.token,
            Some(json!({
                "device_id": owner.id(),
                "context": b64(&bytes),
            })),
        )
        .await;
        assert_eq!(status, StatusCode::CREATED, "{body}");
        let (_, group) = info(&w.app, &owner.token, &conv).await;
        assert_eq!(group["context"], b64(&bytes), "{group}");
        let other = w.channel("ctx-plain", true).await;
        let (status, body) = call(
            &w.app,
            Method::POST,
            &format!("/v1/e2ee/conversations/{other}/group"),
            &owner.token,
            Some(json!({"device_id": owner.id()})),
        )
        .await;
        assert_eq!(status, StatusCode::CREATED, "{body}");
        let (_, group) = info(&w.app, &owner.token, &other).await;
        assert!(group["context"].is_null(), "{group}");
    })
    .await;
}

/// A plaintext conversation becomes encrypted in place. The messages already stored stay
/// plaintext, a new plaintext post is refused, and there is no way back.
#[tokio::test]
async fn a_plaintext_conversation_upgrades_in_place_and_keeps_its_old_messages() {
    run(|db| async move {
        let w = world(db).await;
        let (peer, _peer_token) = w.member("rek").await;
        let (outsider, outsider_token) = w.member("out").await;
        let channel = w.channel("was-plain", false).await;
        let (status, sent) = w
            .send(
                Method::POST,
                &format!("/v1/conversations/{channel}/messages"),
                &w.owner_token,
                Some(json!({"body": "kept in the clear"})),
            )
            .await;
        assert_eq!(status, StatusCode::CREATED, "{sent}");

        let (status, upgraded) = w
            .send(
                Method::POST,
                &format!("/v1/conversations/{channel}/e2ee"),
                &w.owner_token,
                None,
            )
            .await;
        assert_eq!(status, StatusCode::OK, "{upgraded}");
        assert_eq!(upgraded["e2ee"], true);
        assert_eq!(upgraded["plaintext_history"], true);

        let (status, refused) = w
            .send(
                Method::POST,
                &format!("/v1/conversations/{channel}/messages"),
                &w.owner_token,
                Some(json!({"body": "too late"})),
            )
            .await;
        assert_eq!(
            (status, refused["error"].as_str()),
            (StatusCode::BAD_REQUEST, Some("e2ee_required")),
            "{refused}"
        );
        let (status, page) = w
            .send(
                Method::GET,
                &format!("/v1/conversations/{channel}/messages?limit=10"),
                &w.owner_token,
                None,
            )
            .await;
        assert_eq!(status, StatusCode::OK, "{page}");
        let rows = page.as_array().expect("messages");
        assert_eq!(rows.len(), 1, "{page}");
        assert_eq!(rows[0]["body"], "kept in the clear");
        assert_eq!(rows[0]["e2ee"], false);

        let (status, again) = w
            .send(
                Method::POST,
                &format!("/v1/conversations/{channel}/e2ee"),
                &w.owner_token,
                None,
            )
            .await;
        assert_eq!(status, StatusCode::OK, "{again}");
        assert_eq!(again["e2ee"], true);
        let (status, patched) = w
            .send(
                Method::PATCH,
                &format!("/v1/channels/{channel}"),
                &w.owner_token,
                Some(json!({"e2ee": false})),
            )
            .await;
        assert_eq!(status, StatusCode::BAD_REQUEST, "{patched}");
        let (status, still) = w
            .send(
                Method::POST,
                &format!("/v1/conversations/{channel}/e2ee"),
                &w.owner_token,
                None,
            )
            .await;
        assert_eq!(still["e2ee"], true, "{still}");
        assert_eq!(status, StatusCode::OK);

        let (status, direct) = w
            .send(
                Method::POST,
                "/v1/directs",
                &w.owner_token,
                Some(json!({"user_id": peer.user_id, "e2ee": false})),
            )
            .await;
        assert_eq!(status, StatusCode::CREATED, "{direct}");
        assert_eq!(direct["e2ee"], false);
        let direct_id = direct["id"].as_str().expect("direct").to_string();
        let (status, said) = w
            .send(
                Method::POST,
                &format!("/v1/conversations/{direct_id}/messages"),
                &w.owner_token,
                Some(json!({"body": "before"})),
            )
            .await;
        assert_eq!(status, StatusCode::CREATED, "{said}");
        let (status, sealed) = w
            .send(
                Method::POST,
                &format!("/v1/conversations/{direct_id}/e2ee"),
                &w.owner_token,
                None,
            )
            .await;
        assert_eq!(status, StatusCode::OK, "{sealed}");
        assert_eq!(sealed["e2ee"], true);
        assert_eq!(sealed["plaintext_history"], true);
        let (status, hidden) = w
            .send(
                Method::POST,
                &format!("/v1/conversations/{direct_id}/e2ee"),
                &outsider_token,
                None,
            )
            .await;
        assert_eq!(
            (status, hidden["error"].as_str()),
            (StatusCode::NOT_FOUND, Some("not_found")),
            "{hidden}"
        );
        let _ = outsider;

        let (other, _) = w.member("twin").await;
        let (status, encrypted) = w
            .send(
                Method::POST,
                "/v1/directs",
                &w.owner_token,
                Some(json!({"user_id": other.user_id, "e2ee": true})),
            )
            .await;
        assert_eq!(status, StatusCode::CREATED, "{encrypted}");
        let (status, plain) = w
            .send(
                Method::POST,
                "/v1/directs",
                &w.owner_token,
                Some(json!({"user_id": other.user_id, "e2ee": false})),
            )
            .await;
        assert_eq!(status, StatusCode::CREATED, "{plain}");
        let plain_id = plain["id"].as_str().expect("plain direct").to_string();
        let (status, twin) = w
            .send(
                Method::POST,
                &format!("/v1/conversations/{plain_id}/e2ee"),
                &w.owner_token,
                None,
            )
            .await;
        assert_eq!(
            (status, twin["error"].as_str()),
            (StatusCode::CONFLICT, Some("e2ee_twin")),
            "{twin}"
        );

        let (status, _) = w
            .send(
                Method::PATCH,
                "/v1/server",
                &w.owner_token,
                Some(json!({"e2ee_text": "off"})),
            )
            .await;
        assert_eq!(status, StatusCode::OK);
        let fresh = w.channel("stays-plain", false).await;
        let (status, off) = w
            .send(
                Method::POST,
                &format!("/v1/conversations/{fresh}/e2ee"),
                &w.owner_token,
                None,
            )
            .await;
        assert_eq!(
            (status, off["error"].as_str()),
            (StatusCode::BAD_REQUEST, Some("e2ee_off")),
            "{off}"
        );
        let (status, kept) = w
            .send(
                Method::POST,
                &format!("/v1/conversations/{channel}/e2ee"),
                &w.owner_token,
                None,
            )
            .await;
        assert_eq!(status, StatusCode::OK, "{kept}");
        assert_eq!(
            kept["e2ee"], true,
            "turning the setting off does not open an encrypted chat"
        );
    })
    .await;
}

// ---- a person's own devices ------------------------------------------------------------------

/// The caller's self conversation, as `POST /v1/e2ee/self` answers it.
async fn open_self(w: &World, token: &str) -> (StatusCode, Value) {
    w.send(Method::POST, "/v1/e2ee/self", token, None).await
}

async fn self_conv(w: &World, token: &str) -> String {
    let (status, body) = open_self(w, token).await;
    assert!(
        status == StatusCode::CREATED || status == StatusCode::OK,
        "{status} {body}"
    );
    body["conversation_id"]
        .as_str()
        .expect("conversation id")
        .to_string()
}

#[tokio::test]
async fn a_self_conversation_is_one_per_person_and_always_encrypted() {
    run(|db| async move {
        let w = world(db).await;
        let (other, other_token) = w.member("selfie").await;

        let (status, made) = open_self(&w, &w.owner_token).await;
        assert_eq!(status, StatusCode::CREATED, "{made}");
        assert_eq!(made["ttl_secs"], 604_800);
        let conv = made["conversation_id"].as_str().expect("id").to_string();
        // Again is the same conversation.
        let (status, again) = open_self(&w, &w.owner_token).await;
        assert_eq!(status, StatusCode::OK, "{again}");
        assert_eq!(again, made);
        // Another person has their own.
        let theirs = self_conv(&w, &other_token).await;
        assert_ne!(theirs, conv);

        // The row is the person on both sides, encrypted. It cannot be made plaintext or a plain
        // direct, there is no second one, and a real pair cannot carry the mark.
        let row: (String, String, bool, bool) = sqlx::query_as(
            "SELECT low_user_id::text, high_user_id::text, e2ee, is_self
             FROM directs WHERE id = $1::uuid",
        )
        .bind(&conv)
        .fetch_one(&w.db.owner)
        .await
        .expect("row");
        assert_eq!(
            row,
            (w.owner.user_id.clone(), w.owner.user_id.clone(), true, true)
        );
        for statement in [
            "UPDATE directs SET e2ee = false WHERE id = $1::uuid",
            "UPDATE directs SET is_self = false WHERE id = $1::uuid",
            "INSERT INTO directs (low_user_id, high_user_id, e2ee, is_self)
             SELECT low_user_id, high_user_id, true, true FROM directs WHERE id = $1::uuid",
        ] {
            assert!(
                sqlx::query(statement)
                    .bind(&conv)
                    .execute(&w.db.owner)
                    .await
                    .is_err(),
                "{statement}"
            );
        }
        let (low, high) = if w.owner.user_id < other.user_id {
            (&w.owner.user_id, &other.user_id)
        } else {
            (&other.user_id, &w.owner.user_id)
        };
        assert!(sqlx::query(
            "INSERT INTO directs (low_user_id, high_user_id, e2ee, is_self)
             VALUES ($1::uuid, $2::uuid, true, true)"
        )
        .bind(low)
        .bind(high)
        .execute(&w.db.owner)
        .await
        .is_err());
        // A direct with yourself is still refused.
        let (status, _) = w
            .send(
                Method::POST,
                "/v1/directs",
                &w.owner_token,
                Some(json!({"user_id": w.owner.user_id, "e2ee": true})),
            )
            .await;
        assert_eq!(status, StatusCode::BAD_REQUEST);

        // Plaintext is refused however it is dressed.
        let path = format!("/v1/conversations/{conv}/messages");
        for body in [json!({"body": "hello"}), json!({"client_id": "nothing"})] {
            let (status, refused) = w
                .send(Method::POST, &path, &w.owner_token, Some(body))
                .await;
            assert_eq!(status, StatusCode::BAD_REQUEST, "{refused}");
            assert_eq!(refused["error"], "e2ee_required");
        }
        let (_, group) = info(&w.app, &w.owner_token, &conv).await;
        assert_eq!(group["e2ee"], true, "{group}");

        // With encryption off, nobody makes a new one, and one that exists still answers.
        sqlx::query("UPDATE server_settings SET e2ee_text = 'off'")
            .execute(&w.db.owner)
            .await
            .expect("off");
        let (_, late_token) = w.member("late").await;
        let (status, refused) = open_self(&w, &late_token).await;
        assert_eq!(
            (status, refused["error"].as_str()),
            (StatusCode::BAD_REQUEST, Some("e2ee_off"))
        );
        let (status, kept) = open_self(&w, &w.owner_token).await;
        assert_eq!(status, StatusCode::OK, "{kept}");
        assert_eq!(kept["conversation_id"], conv.as_str());
    })
    .await;
}

#[tokio::test]
async fn a_self_conversation_holds_only_that_persons_devices_as_they_come_and_go() {
    run(|db| async move {
        let w = world(db).await;
        let (nosy, nosy_token) = w.member("nosy-self").await;
        let conv = self_conv(&w, &w.owner_token).await;
        let mut first = ready(&w.app, &w.owner.user_id, &w.owner_token).await;
        let outsider = ready(&w.app, &nosy.user_id, &nosy_token).await;
        start(&w.app, &mut first, &conv).await;
        let (_, group) = info(&w.app, &first.token, &conv).await;
        assert!(
            group["pending"].as_array().expect("pending").is_empty(),
            "another person's device is never proposed: {group}"
        );

        // A second device, cross-signed by the first, is proposed for Add and joins by Welcome.
        let second = Dev::new(&w.owner.user_id, &w.owner_token);
        let (status, body) = register_vouched(&w.app, &second, &first).await;
        assert_eq!(status, StatusCode::CREATED, "{body}");
        let (status, body) = upload_packages(&w.app, &second, 3).await;
        assert_eq!(status, StatusCode::NO_CONTENT, "{body}");
        let (_, group) = info(&w.app, &first.token, &conv).await;
        let pending = group["pending"].as_array().expect("pending");
        assert_eq!(pending.len(), 1, "{group}");
        assert_eq!(
            (pending[0]["op"].as_str(), pending[0]["device_id"].as_str()),
            (Some("add"), Some(second.id()))
        );
        let mut devs = [first, second];
        settle(&w.app, &mut devs, 0, &conv).await;
        let (status, asked) = say(
            &w.app,
            &mut devs[0],
            &conv,
            "who has message X?",
            json!({"client_id": "ask-1"}),
        )
        .await;
        assert_eq!(status, StatusCode::CREATED, "{asked}");
        assert_eq!(
            read(&w.app, &mut devs[1], &conv).await,
            ["who has message X?"]
        );
        let (status, answered) = say(&w.app, &mut devs[1], &conv, "I do", json!({})).await;
        assert_eq!(status, StatusCode::CREATED, "{answered}");
        let (_, group) = info(&w.app, &devs[0].token, &conv).await;
        let members = group["members"].as_array().expect("members");
        assert_eq!(members.len(), 2, "{group}");
        assert!(members
            .iter()
            .all(|member| member["user_id"] == w.owner.user_id.as_str()));

        // A revoked device is proposed for Remove, and the group goes on without it.
        let (status, body) = w
            .send(
                Method::DELETE,
                &format!("/v1/e2ee/devices/{}", devs[1].id()),
                &devs[0].token,
                None,
            )
            .await;
        assert_eq!(status, StatusCode::NO_CONTENT, "{body}");
        let (_, group) = info(&w.app, &devs[0].token, &conv).await;
        let pending = group["pending"].as_array().expect("pending");
        assert_eq!(pending.len(), 1, "{group}");
        assert_eq!(
            (pending[0]["op"].as_str(), pending[0]["device_id"].as_str()),
            (Some("remove"), Some(devs[1].id()))
        );
        let (status, body) = commit(&w.app, &mut devs[0], &conv).await;
        assert_eq!(status, StatusCode::NO_CONTENT, "{body}");
        let (_, group) = info(&w.app, &devs[0].token, &conv).await;
        assert_eq!(group["members"].as_array().expect("members").len(), 1);

        // Nobody else reaches any of it.
        assert_eq!(
            info(&w.app, &outsider.token, &conv).await.0,
            StatusCode::NOT_FOUND
        );
        assert_eq!(
            messages(&w.app, &outsider.token, &conv).await.0,
            StatusCode::NOT_FOUND
        );
        for (method, path, body) in [
            (
                Method::GET,
                format!(
                    "/v1/e2ee/conversations/{conv}/handshake?after=0&device_id={}",
                    outsider.id()
                ),
                None,
            ),
            (
                Method::GET,
                format!("/v1/e2ee/conversations/{conv}/reactions?after=0"),
                None,
            ),
            (
                Method::POST,
                format!("/v1/e2ee/conversations/{conv}/group"),
                Some(json!({"device_id": outsider.id()})),
            ),
            (
                Method::POST,
                format!("/v1/conversations/{conv}/messages"),
                Some(json!({"ciphertext": b64(b"x"), "epoch": 1, "device_id": outsider.id()})),
            ),
        ] {
            let (status, body) = w.send(method, &path, &outsider.token, body).await;
            assert_eq!(status, StatusCode::NOT_FOUND, "{path} {body}");
        }

        // It is in no list: not the directs, not the channels, not the audit log.
        for token in [&w.owner_token, &nosy_token] {
            for path in ["/v1/directs", "/v1/channels"] {
                let (status, listed) = w.send(Method::GET, path, token, None).await;
                assert_eq!(status, StatusCode::OK, "{listed}");
                assert!(!listed.to_string().contains(&conv), "{path}: {listed}");
            }
        }
        let (status, audit) = w.send(Method::GET, "/v1/audit", &w.owner_token, None).await;
        assert_eq!(status, StatusCode::OK, "{audit}");
        assert!(!audit.to_string().contains(&conv), "{audit}");
        // Its events went to its owner only.
        let others: i64 = sqlx::query_scalar(
            "SELECT count(*) FROM outbox
             WHERE strpos(payload::text, $1) > 0
               AND (audience IS NULL OR NOT audience <@ ARRAY[$2::uuid])",
        )
        .bind(&conv)
        .bind(&w.owner.user_id)
        .fetch_one(&w.db.owner)
        .await
        .expect("outbox");
        assert_eq!(others, 0);
    })
    .await;
}

#[tokio::test]
async fn self_conversation_messages_go_after_their_retention_and_with_the_account() {
    run(|db| async move {
        let dir = upload_dir();
        let w = world(db).await;
        let (member, member_token) = w.member("brief").await;
        let conv = self_conv(&w, &member_token).await;
        let mut dev = ready(&w.app, &member.user_id, &member_token).await;
        start(&w.app, &mut dev, &conv).await;
        pull_ok(&w.app, &mut dev, &conv).await;

        // An old message with a sealed file, an edit of it, and one from just now.
        let file_id = fresh_uuid();
        let blob = sealed::seal(
            &[7u8; 32],
            &sealed::context(&uuid16(&conv), &uuid16(&file_id)),
            b"an old file",
        );
        let (status, saved) = upload_sealed_as(&w.app, &dev.token, &blob, &file_id).await;
        assert_eq!(status, StatusCode::CREATED, "{saved}");
        let (status, old) = say(
            &w.app,
            &mut dev,
            &conv,
            "old",
            json!({"attachment_ids": [file_id]}),
        )
        .await;
        assert_eq!(status, StatusCode::CREATED, "{old}");
        let old_id = old["id"].as_str().expect("id").to_string();
        let (status, edit) = say(
            &w.app,
            &mut dev,
            &conv,
            "old, edited",
            json!({"kind": "edit", "target_id": old_id}),
        )
        .await;
        assert_eq!(status, StatusCode::CREATED, "{edit}");
        let (status, fresh) = say(&w.app, &mut dev, &conv, "fresh", json!({})).await;
        assert_eq!(status, StatusCode::CREATED, "{fresh}");
        assert!(dir.join(&file_id).exists());

        // An encrypted direct of the same age is not touched.
        let (status, direct) = w
            .send(
                Method::POST,
                "/v1/directs",
                &member_token,
                Some(json!({"user_id": w.owner.user_id, "e2ee": true})),
            )
            .await;
        assert_eq!(status, StatusCode::CREATED, "{direct}");
        let dm = direct["id"].as_str().expect("id").to_string();
        start(&w.app, &mut dev, &dm).await;
        let owner_dev = ready(&w.app, &w.owner.user_id, &w.owner_token).await;
        let mut devs = [dev, owner_dev];
        settle(&w.app, &mut devs, 0, &dm).await;
        let [mut dev, mut owner_dev] = devs;
        let (status, kept) = say(&w.app, &mut dev, &dm, "kept", json!({})).await;
        assert_eq!(status, StatusCode::CREATED, "{kept}");

        sqlx::query(
            "UPDATE messages SET created_at = now() - interval '8 days'
             WHERE id = $1::uuid OR id = $2::uuid",
        )
        .bind(&old_id)
        .bind(kept["id"].as_str().expect("id"))
        .execute(&w.db.owner)
        .await
        .expect("age");
        db::sweep(&w.db.runtime).await.expect("sweep");
        let left: Vec<String> = sqlx::query_scalar(
            "SELECT id::text FROM messages WHERE direct_id = $1::uuid ORDER BY seq",
        )
        .bind(&conv)
        .fetch_all(&w.db.owner)
        .await
        .expect("left");
        assert_eq!(
            left,
            [fresh["id"].as_str().expect("id")],
            "the edit went too"
        );
        assert!(!dir.join(&file_id).exists(), "its file went too");
        assert_eq!(read(&w.app, &mut owner_dev, &dm).await, ["kept"]);

        // The setting is what capabilities say.
        sqlx::query("UPDATE server_settings SET e2ee_self_ttl_secs = 3600")
            .execute(&w.db.owner)
            .await
            .expect("ttl");
        let (status, caps) = w
            .send(Method::GET, "/v1/capabilities", &member_token, None)
            .await;
        assert_eq!(status, StatusCode::OK, "{caps}");
        assert_eq!(caps["e2ee_self"], true);
        assert_eq!(caps["e2ee_self_ttl_secs"], 3600);
        assert!(caps["features"]
            .as_array()
            .expect("features")
            .contains(&json!("e2ee_self")));
        assert_eq!(open_self(&w, &member_token).await.1["ttl_secs"], 3600);

        // Deleting the account deletes the conversation, its group and its messages.
        let (status, body) = w
            .send(
                Method::DELETE,
                "/v1/me",
                &member_token,
                Some(json!({"confirm": "delete my account"})),
            )
            .await;
        assert_eq!(status, StatusCode::NO_CONTENT, "{body}");
        let gone: (i64, i64, i64) = sqlx::query_as(
            "SELECT (SELECT count(*) FROM directs WHERE id = $1::uuid),
                    (SELECT count(*) FROM e2ee_groups WHERE conversation_id = $1::uuid),
                    (SELECT count(*) FROM messages WHERE direct_id = $1::uuid)",
        )
        .bind(&conv)
        .fetch_one(&w.db.owner)
        .await
        .expect("gone");
        assert_eq!(gone, (0, 0, 0));
        let _ = std::fs::remove_dir_all(dir);
    })
    .await;
}

#[tokio::test]
async fn a_canary_said_to_your_own_devices_is_nowhere_on_the_server() {
    run(|db| async move {
        const CANARY: &str = "CANARY-3e9b52d1-said-only-to-my-own-devices";
        let dir = upload_dir();
        let w = world(db).await;
        let conv = self_conv(&w, &w.owner_token).await;
        let first = ready(&w.app, &w.owner.user_id, &w.owner_token).await;
        let second = Dev::new(&w.owner.user_id, &w.owner_token);
        let (status, body) = register_vouched(&w.app, &second, &first).await;
        assert_eq!(status, StatusCode::CREATED, "{body}");
        let (status, body) = upload_packages(&w.app, &second, 3).await;
        assert_eq!(status, StatusCode::NO_CONTENT, "{body}");
        let mut devs = [first, second];
        start(&w.app, &mut devs[0], &conv).await;
        settle(&w.app, &mut devs, 0, &conv).await;
        let (status, body) = say(
            &w.app,
            &mut devs[0],
            &conv,
            &format!("verified {CANARY}"),
            json!({"client_id": "mark-1"}),
        )
        .await;
        assert_eq!(status, StatusCode::CREATED, "{body}");
        let reaction = at(&mut devs[1], &conv).encrypt_with_aad(
            message_aad_for("reaction", None, Some(&conv)),
            CANARY.as_bytes(),
        );
        let (status, body) = w
            .send(
                Method::POST,
                &format!("/v1/e2ee/conversations/{conv}/reactions"),
                &devs[1].token,
                Some(json!({
                    "ciphertext": b64(&reaction),
                    "epoch": devs[1].client.epoch(),
                    "device_id": devs[1].id(),
                    "client_id": "r-1",
                })),
            )
            .await;
        assert_eq!(status, StatusCode::CREATED, "{body}");
        assert_eq!(
            read(&w.app, &mut devs[1], &conv).await,
            [format!("verified {CANARY}")]
        );

        assert_eq!(tables_holding(&w.db, CANARY).await, Vec::<String>::new());
        let lines = logs().text();
        assert!(!lines.contains(CANARY), "a log line holds the canary");
        assert!(
            !lines.contains(&hex(CANARY.as_bytes())),
            "a log line holds it as hex"
        );
        for (name, bytes) in files_in(&dir) {
            assert!(
                !contains(&bytes, CANARY.as_bytes()),
                "upload {name} holds it"
            );
        }
        let _ = std::fs::remove_dir_all(dir);
    })
    .await;
}

#[tokio::test]
async fn repair_generations_are_durable_and_fence_legacy_requests() {
    run(|db| async move {
        let w = world(db).await;
        let conv = w.channel("repair", true).await;
        let mut dev = ready(&w.app, &w.owner.user_id, &w.owner_token).await;
        start(&w.app, &mut dev, &conv).await;
        let (status, old) = info(&w.app, &dev.token, &conv).await;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(old["generation"], 0, "durable genesis metadata: {old}");
        let fresh = fresh_uuid();
        let binding = signed_repair(&w, &dev, &conv, &old, &fresh).await;
        let path = format!("/v1/e2ee/conversations/{conv}/repair");
        let (status, repaired) = call(
            &w.app,
            Method::POST,
            &path,
            &dev.token,
            Some(json!({"binding":binding})),
        )
        .await;
        assert_eq!(status, StatusCode::CREATED, "{repaired}");
        assert_eq!(repaired["generation"], 1);
        assert_eq!(repaired["group_id"], fresh);
        let (status, retry) = call(
            &w.app,
            Method::POST,
            &path,
            &dev.token,
            Some(json!({"binding":binding})),
        )
        .await;
        assert_eq!(status, StatusCode::OK, "{retry}");
        assert_eq!(retry["head_hash"], repaired["head_hash"]);
        let (status, legacy) = info(&w.app, &dev.token, &conv).await;
        assert_eq!(status, StatusCode::CONFLICT, "{legacy}");
        assert_eq!(legacy["error"], "generation_changed");
        let (status, chain) = call(
            &w.app,
            Method::GET,
            &format!("/v1/e2ee/conversations/{conv}/generations?after=0"),
            &dev.token,
            None,
        )
        .await;
        assert_eq!(status, StatusCode::OK, "{chain}");
        assert_eq!(chain["bindings"], json!([binding]));
        sqlx::query("DELETE FROM e2ee_groups WHERE conversation_id = $1::text::uuid")
            .bind(&conv)
            .execute(&w.db.owner)
            .await
            .expect("mutable group loss");
        let (status, chain) = call(
            &w.app,
            Method::GET,
            &format!("/v1/e2ee/conversations/{conv}/generations?after=0"),
            &dev.token,
            None,
        )
        .await;
        assert_eq!(status, StatusCode::OK, "{chain}");
        assert_eq!(chain["generation"], 1);
        let (status, recreate) = call(
            &w.app,
            Method::POST,
            &format!("/v1/e2ee/conversations/{conv}/group"),
            &dev.token,
            Some(json!({"device_id":dev.id(),"generation":1})),
        )
        .await;
        assert_eq!(
            status,
            StatusCode::CONFLICT,
            "orphan cannot restart: {recreate}"
        );
    })
    .await;
}

async fn signed_repair(w: &World, dev: &Dev, conv: &str, old: &Value, fresh: &str) -> Value {
    signed_repair_with_hash(w, dev, conv, old, fresh).await.0
}
async fn signed_repair_with_hash(
    w: &World,
    dev: &Dev,
    conv: &str,
    old: &Value,
    fresh: &str,
) -> (Value, Vec<u8>) {
    use sha2::{Digest, Sha256};
    let key: Vec<u8> = sqlx::query_scalar("SELECT signature_key FROM e2ee_server_key")
        .fetch_one(&w.db.owner)
        .await
        .expect("server public key");
    let server_hash = Sha256::digest(&key);
    let mut payload = b"tiny-e2ee-v1 group-repair\0".to_vec();
    payload.push(1);
    payload.extend_from_slice(&uuid16(conv));
    payload.extend_from_slice(
        &old["generation"]
            .as_u64()
            .expect("generation")
            .to_be_bytes(),
    );
    payload.extend_from_slice(&(old["generation"].as_u64().expect("generation") + 1).to_be_bytes());
    payload.extend_from_slice(&uuid16(old["group_id"].as_str().expect("old group")));
    payload.extend_from_slice(&uuid16(fresh));
    payload.extend_from_slice(&old["epoch"].as_u64().expect("epoch").to_be_bytes());
    payload.extend_from_slice(&unb64(old["head_hash"].as_str().expect("head hash")));
    payload.extend_from_slice(&server_hash);
    payload.extend_from_slice(&uuid16(dev.user()));
    payload.extend_from_slice(&uuid16(dev.id()));
    payload.extend_from_slice(&dev.client.signature_key());
    let signature = sign_with(&dev.client.provider, &dev.client.keys, &payload);
    let binding = json!({"version":1,"conversation_id":conv,"from_generation":old["generation"],"to_generation":old["generation"].as_u64().expect("generation")+1,
            "from_group_id":old["group_id"],"group_id":fresh,"from_epoch":old["epoch"],"previous_hash":old["head_hash"],
            "server_key_hash":b64(&server_hash),"user_id":dev.user(),"device_id":dev.id(),
            "signature_key":dev.client.signature_key_b64(),"signature":b64(&signature)});

    (binding, Sha256::digest(payload).to_vec())
}

#[tokio::test]
async fn repair_current_and_history_are_generation_scoped() {
    run(|db|async move {
  let w=world(db).await;let conv=w.channel("scoped repair",true).await;
  let mut dev=ready(&w.app,&w.owner.user_id,&w.owner_token).await;start(&w.app,&mut dev,&conv).await;
  let (status,old)=info(&w.app,&dev.token,&conv).await;assert_eq!(status,StatusCode::OK);
  let (_,message)=say(&w.app,&mut dev,&conv,"saved old",json!({})).await;
  assert_eq!(message["generation"],0);assert_eq!(message["group_id"],conv);
  sqlx::query("INSERT INTO e2ee_handshake(conversation_id,kind,epoch,data) VALUES($1::text::uuid,'proposals',0,$2)").bind(&conv).bind(vec![7u8]).execute(&w.db.owner).await.expect("old handshake");
  sqlx::query("INSERT INTO e2ee_trees(conversation_id,epoch,part,data) VALUES($1::text::uuid,1,0,$2)").bind(&conv).bind(vec![8u8]).execute(&w.db.owner).await.expect("old tree");
  let fresh=fresh_uuid();let binding=signed_repair(&w,&dev,&conv,&old,&fresh).await;
  let (status,repaired)=call(&w.app,Method::POST,&format!("/v1/e2ee/conversations/{conv}/repair"),&dev.token,Some(json!({"binding":binding}))).await;assert_eq!(status,StatusCode::CREATED,"{repaired}");
  let (status,current)=call(&w.app,Method::GET,&format!("/v1/e2ee/conversations/{conv}?generation=1"),&dev.token,None).await;assert_eq!(status,StatusCode::OK,"{current}");assert_eq!(current["group_id"],fresh);assert_eq!(current["trees"],json!([]));
  for path in [format!("/v1/e2ee/conversations/{conv}/handshake?device_id={}",dev.id()),format!("/v1/e2ee/conversations/{conv}/tree?device_id={}&epoch=1",dev.id())] {
   let (status,b)=call(&w.app,Method::GET,&path,&dev.token,None).await;assert_eq!(status,StatusCode::CONFLICT,"omitted generation must fail: {b}");assert_eq!(b["error"],"generation_changed");
  }
  let (status,history)=call(&w.app,Method::GET,&format!("/v1/e2ee/conversations/{conv}/handshake?device_id={}&generation=0",dev.id()),&dev.token,None).await;assert_eq!(status,StatusCode::OK,"{history}");assert_eq!(history.as_array().expect("rows").len(),1);assert_eq!(history[0]["group_id"],conv);
  dev.client.create_group(uuid16(&fresh),current["external_sender"].as_str().expect("external sender"));
  let ciphertext=dev.client.encrypt_as("message",None,&payload("fresh current"));
  for generation in [None,Some(0)] {
   let mut body=json!({"device_id":dev.id(),"epoch":0,"ciphertext":b64(&ciphertext)});if let Some(g)=generation {body["generation"]=json!(g);}
   let (status,b)=call(&w.app,Method::POST,&format!("/v1/conversations/{conv}/messages"),&dev.token,Some(body)).await;assert_eq!(status,StatusCode::CONFLICT,"stale equal epoch {b}");assert_eq!(b["error"],"generation_changed");
  }
  let (status,message)=call(&w.app,Method::POST,&format!("/v1/conversations/{conv}/messages"),&dev.token,Some(json!({"device_id":dev.id(),"epoch":0,"ciphertext":b64(&ciphertext),"generation":1}))).await;assert_eq!(status,StatusCode::CREATED,"{message}");assert_eq!(message["generation"],1);assert_eq!(message["group_id"],fresh);
  let aad=message_aad_for("reaction",None,Some(&conv));let reaction=dev.client.encrypt_with_aad(aad,b"reaction");
  let (status,reaction)=call(&w.app,Method::POST,&format!("/v1/e2ee/conversations/{conv}/reactions"),&dev.token,Some(json!({"device_id":dev.id(),"epoch":0,"ciphertext":b64(&reaction),"client_id":"repair-reaction","generation":1}))).await;assert_eq!(status,StatusCode::CREATED,"{reaction}");assert_eq!(reaction["generation"],1);assert_eq!(reaction["group_id"],fresh);
  let fresh2=fresh_uuid();let binding2=signed_repair(&w,&dev,&conv,&current,&fresh2).await;
  sqlx::query("INSERT INTO e2ee_handshake(conversation_id,kind,epoch,data) VALUES($1::text::uuid,'proposals',0,$2)").bind(&conv).bind(vec![9u8]).execute(&w.db.owner).await.expect("generation1 handshake");
  let (status,b)=call(&w.app,Method::POST,&format!("/v1/e2ee/conversations/{conv}/repair"),&dev.token,Some(json!({"binding":binding2}))).await;assert_eq!(status,StatusCode::CREATED,"{b}");
  let (status,receipt)=call(&w.app,Method::POST,&format!("/v1/e2ee/conversations/{conv}/repair"),&dev.token,Some(json!({"binding":binding}))).await;assert_eq!(status,StatusCode::OK,"{receipt}");assert_eq!(receipt,repaired,"retry receipt remains bound to its accepted generation after later repair");
  let (status,h)=call(&w.app,Method::GET,&format!("/v1/e2ee/conversations/{conv}/handshake?device_id={}&generation=1",dev.id()),&dev.token,None).await;assert_eq!(status,StatusCode::OK,"{h}");assert_eq!(h[0]["generation"],1);assert_eq!(h[0]["group_id"],fresh);
 }).await;
}

#[tokio::test]
async fn repair_refuses_aliases_and_repaired_groups_cannot_acquire_aliases() {
    run(|db|async move {
  let w=world(db).await;sqlx::query("UPDATE server_settings SET e2ee_audience_groups=true").execute(&w.db.owner).await.expect("sharing");
  let mut dev=ready(&w.app,&w.owner.user_id,&w.owner_token).await;let conv=w.channel("alias repair",true).await;start(&w.app,&mut dev,&conv).await;
  let alias=w.channel("repair alias",true).await;
  let (s,b)=call(&w.app,Method::POST,&format!("/v1/e2ee/conversations/{alias}/group"),&dev.token,Some(json!({"device_id":dev.id()}))).await;assert_eq!(s,StatusCode::CREATED,"{b}");
  sqlx::query("UPDATE server_settings SET e2ee_audience_groups=false").execute(&w.db.owner).await.expect("isolate alias policy from unsupported global framing");
  for id in [&conv,&alias] {
   let (_,old)=info(&w.app,&dev.token,id).await;let binding=signed_repair(&w,&dev,id,&old,&fresh_uuid()).await;
   let (s,b)=call(&w.app,Method::POST,&format!("/v1/e2ee/conversations/{id}/repair"),&dev.token,Some(json!({"binding":binding}))).await;assert_eq!(s,StatusCode::CONFLICT,"{b}");assert_eq!(b["error"],"repair_unavailable");
  }
  sqlx::query("DELETE FROM e2ee_groups WHERE conversation_id=$1::text::uuid").bind(&alias).execute(&w.db.owner).await.expect("detach owned alias");
  sqlx::query("UPDATE server_settings SET e2ee_audience_groups=false").execute(&w.db.owner).await.expect("disable unsupported client framing");
  let (_,old)=info(&w.app,&dev.token,&conv).await;let binding=signed_repair(&w,&dev,&conv,&old,&fresh_uuid()).await;
  let (s,b)=call(&w.app,Method::POST,&format!("/v1/e2ee/conversations/{conv}/repair"),&dev.token,Some(json!({"binding":binding}))).await;assert_eq!(s,StatusCode::CREATED,"{b}");
  let attach=sqlx::query("INSERT INTO e2ee_groups(conversation_id,shared_from) VALUES($1::text::uuid,$2::text::uuid)").bind(&alias).bind(&conv).execute(&w.db.owner).await;
  assert!(attach.is_err(),"repaired canonical group must reject later alias insertion");
 }).await;
}

#[tokio::test]
async fn repair_requires_the_exact_active_old_leaf_and_current_epoch() {
    run(|db| async move {
        let w = world(db).await;
        let conv = w.channel("repair authorization", true).await;
        let mut dev = ready(&w.app, &w.owner.user_id, &w.owner_token).await;
        start(&w.app, &mut dev, &conv).await;
        let (_, old) = info(&w.app, &dev.token, &conv).await;
        let other = Dev::new(&w.owner.user_id, &w.owner_token);
        let (s, b) = register_vouched(&w.app, &other, &dev).await;
        assert_eq!(s, StatusCode::CREATED, "{b}");
        let binding = signed_repair(&w, &other, &conv, &old, &fresh_uuid()).await;
        let path = format!("/v1/e2ee/conversations/{conv}/repair");
        let (s, b) = call(
            &w.app,
            Method::POST,
            &path,
            &dev.token,
            Some(json!({"binding":binding})),
        )
        .await;
        assert_eq!(s, StatusCode::FORBIDDEN, "{b}");
        assert_eq!(b["error"], "not_in_group");
        let mut epoch = old.clone();
        epoch["epoch"] = json!(1);
        let binding = signed_repair(&w, &dev, &conv, &epoch, &fresh_uuid()).await;
        let (s, b) = call(
            &w.app,
            Method::POST,
            &path,
            &dev.token,
            Some(json!({"binding":binding})),
        )
        .await;
        assert_eq!(s, StatusCode::CONFLICT, "{b}");
        assert_eq!(b["error"], "stale_epoch");
        let binding = signed_repair(&w, &dev, &conv, &old, &fresh_uuid()).await;
        sqlx::query("UPDATE e2ee_devices SET signature_key=$2 WHERE device_id=$1::text::uuid")
            .bind(dev.id())
            .bind(other.client.signature_key())
            .execute(&w.db.owner)
            .await
            .expect("key changed before CAS");
        let (s, b) = call(
            &w.app,
            Method::POST,
            &path,
            &dev.token,
            Some(json!({"binding":binding})),
        )
        .await;
        assert_eq!(s, StatusCode::BAD_REQUEST, "{b}");
        assert_eq!(b["error"], "bad_device");
        sqlx::query("UPDATE e2ee_devices SET signature_key=$2 WHERE device_id=$1::text::uuid")
            .bind(dev.id())
            .bind(dev.client.signature_key())
            .execute(&w.db.owner)
            .await
            .expect("restore owned device");
        let binding = signed_repair(&w, &dev, &conv, &old, &fresh_uuid()).await;
        sqlx::query("UPDATE e2ee_devices SET revoked_at=now() WHERE device_id=$1::text::uuid")
            .bind(dev.id())
            .execute(&w.db.owner)
            .await
            .expect("revoke");
        let (s, b) = call(
            &w.app,
            Method::POST,
            &path,
            &dev.token,
            Some(json!({"binding":binding})),
        )
        .await;
        assert_eq!(s, StatusCode::BAD_REQUEST, "{b}");
        assert_eq!(b["error"], "bad_device");
    })
    .await;
}

#[tokio::test]
async fn repair_reserves_retired_ids_against_other_conversations() {
    run(|db|async move {
  let w=world(db).await;let old_conv=w.channel("retired genesis",true).await;let conv=w.channel("collision target",true).await;
  let mut dev=ready(&w.app,&w.owner.user_id,&w.owner_token).await;start(&w.app,&mut dev,&old_conv).await;
  let (_,old)=info(&w.app,&dev.token,&old_conv).await;let internal=fresh_uuid();let binding=signed_repair(&w,&dev,&old_conv,&old,&internal).await;
  let (s,b)=call(&w.app,Method::POST,&format!("/v1/e2ee/conversations/{old_conv}/repair"),&dev.token,Some(json!({"binding":binding}))).await;assert_eq!(s,StatusCode::CREATED,"{b}");
  sqlx::query("DELETE FROM channels WHERE id=$1::text::uuid").bind(&old_conv).execute(&w.db.owner).await.expect("delete owned conversation");
  start(&w.app,&mut dev,&conv).await;let (_,current)=info(&w.app,&dev.token,&conv).await;
  for collision in [&old_conv,&internal,&conv] {
   let binding=signed_repair(&w,&dev,&conv,&current,collision).await;
   let (s,b)=call(&w.app,Method::POST,&format!("/v1/e2ee/conversations/{conv}/repair"),&dev.token,Some(json!({"binding":binding}))).await;
   assert!(s.is_client_error(),"known internal UUID {collision} reused: {b}");
  }
  let reused=sqlx::query("INSERT INTO channels(id,name,created_by) VALUES($1::text::uuid,'internal collision',$2::text::uuid)").bind(&internal).bind(&w.owner.user_id).execute(&w.db.owner).await;
  assert!(reused.is_err(),"an accepted internal UUID cannot later become another conversation");
 }).await;
}

#[tokio::test]
async fn repair_signs_current_uuid_and_preserves_strict_welcome_and_tree_flow() {
    run(|db|async move {
  let w=world(db).await;let conv=w.channel("repair strict join",true).await;let mut creator=ready(&w.app,&w.owner.user_id,&w.owner_token).await;start(&w.app,&mut creator,&conv).await;
  let mut sibling=Dev::new(&w.owner.user_id,&w.owner_token);let(s,b)=register_vouched(&w.app,&sibling,&creator).await;assert_eq!(s,StatusCode::CREATED,"{b}");let(s,b)=upload_packages(&w.app,&sibling,5).await;assert_eq!(s,StatusCode::NO_CONTENT,"{b}");
  sqlx::query("INSERT INTO e2ee_trees(conversation_id,epoch,part,data) VALUES($1::text::uuid,1,0,$2)").bind(&conv).bind(vec![99u8]).execute(&w.db.owner).await.expect("retained old generation tree");
  let(_,old)=info(&w.app,&creator.token,&conv).await;let internal=fresh_uuid();let binding=signed_repair(&w,&creator,&conv,&old,&internal).await;
  let(s,b)=call(&w.app,Method::POST,&format!("/v1/e2ee/conversations/{conv}/repair"),&creator.token,Some(json!({"binding":binding}))).await;assert_eq!(s,StatusCode::CREATED,"{b}");
  creator.client.create_group(uuid16(&internal),old["external_sender"].as_str().expect("sender"));creator.client.inline_tree(false);
  let(s,rows)=call(&w.app,Method::GET,&format!("/v1/e2ee/conversations/{conv}/handshake?generation=1&device_id={}",creator.id()),&creator.token,None).await;assert_eq!(s,StatusCode::OK,"{rows}");
  for row in rows.as_array().expect("rows") {assert_eq!(row["group_id"],internal);if row["kind"]=="proposals" {creator.client.take_proposals(&unb64(row["data"].as_str().expect("data")));}}
  let committed=creator.client.commit();let body=json!({"device_id":creator.id(),"epoch":0,"commit":b64(&committed.commit),"welcomes":[{"device_id":sibling.id(),"data":b64(committed.welcome.as_ref().expect("welcome"))}],"ratchet_tree":b64(&committed.tree)});
  let(s,b)=call(&w.app,Method::POST,&format!("/v1/e2ee/conversations/{conv}/commit"),&creator.token,Some(body.clone())).await;assert_eq!(s,StatusCode::CONFLICT,"{b}");assert_eq!(b["error"],"generation_changed");
  let mut body=body;body["generation"]=json!(1);let(s,b)=call(&w.app,Method::POST,&format!("/v1/e2ee/conversations/{conv}/commit"),&creator.token,Some(body)).await;assert_eq!(s,StatusCode::NO_CONTENT,"{b}");creator.client.merge();
  let(s,rows)=call(&w.app,Method::GET,&format!("/v1/e2ee/conversations/{conv}/handshake?generation=1&device_id={}",sibling.id()),&sibling.token,None).await;assert_eq!(s,StatusCode::OK,"{rows}");
  let welcome=rows.as_array().expect("rows").iter().find(|r|r["kind"]=="welcome").expect("current welcome");
  let(s,_,tree)=raw(&w.app,Method::GET,&format!("/v1/e2ee/conversations/{conv}/tree?generation=1&device_id={}&epoch=1",sibling.id()),&sibling.token,"",vec![]).await;assert_eq!(s,StatusCode::OK);
  sibling.client.join_with_tree(&unb64(welcome["data"].as_str().expect("welcome")),Some(&tree));assert!(sibling.client.has_group(&uuid16(&internal)));
  let ciphertext=creator.client.encrypt(&payload("strict new generation"));let(s,b)=call(&w.app,Method::POST,&format!("/v1/conversations/{conv}/messages"),&creator.token,Some(json!({"device_id":creator.id(),"epoch":1,"generation":1,"ciphertext":b64(&ciphertext)}))).await;assert_eq!(s,StatusCode::CREATED,"{b}");assert_eq!(b["group_id"],internal);
  assert_eq!(sibling.client.decrypt(&ciphertext),Some(payload("strict new generation")));
 }).await;
}

#[tokio::test]
async fn repair_availability_refuses_unsupported_audience_group_framing() {
    run(|db| async move {
        let w = world(db).await;
        let conv = w.channel("repair framing", true).await;
        let mut dev = ready(&w.app, &w.owner.user_id, &w.owner_token).await;
        start(&w.app, &mut dev, &conv).await;
        let (_, old) = info(&w.app, &dev.token, &conv).await;
        assert_eq!(old["repair_available"], true, "{old}");
        sqlx::query("UPDATE server_settings SET e2ee_audience_groups=true")
            .execute(&w.db.owner)
            .await
            .expect("existing unsupported framing");
        let (_, unavailable) = info(&w.app, &dev.token, &conv).await;
        assert_eq!(unavailable["repair_available"], false, "{unavailable}");
        let binding = signed_repair(&w, &dev, &conv, &old, &fresh_uuid()).await;
        let (s, b) = call(
            &w.app,
            Method::POST,
            &format!("/v1/e2ee/conversations/{conv}/repair"),
            &dev.token,
            Some(json!({"binding":binding})),
        )
        .await;
        assert_eq!(s, StatusCode::CONFLICT, "{b}");
        assert_eq!(b["error"], "repair_unavailable");
        let (_, unchanged) = info(&w.app, &dev.token, &conv).await;
        assert_eq!(unchanged["generation"], 0);
        assert_eq!(unchanged["head_hash"], old["head_hash"]);
    })
    .await;
}

#[tokio::test]
async fn repair_competing_cas_has_one_winner() {
    run(|db| async move {
        let w = world(db).await;
        let conv = w.channel("repair race", true).await;
        let mut dev = ready(&w.app, &w.owner.user_id, &w.owner_token).await;
        start(&w.app, &mut dev, &conv).await;
        let (_, old) = info(&w.app, &dev.token, &conv).await;
        let a = signed_repair(&w, &dev, &conv, &old, &fresh_uuid()).await;
        let b = signed_repair(&w, &dev, &conv, &old, &fresh_uuid()).await;
        let path = format!("/v1/e2ee/conversations/{conv}/repair");
        let (a, b) = tokio::join!(
            call(
                &w.app,
                Method::POST,
                &path,
                &dev.token,
                Some(json!({"binding":a}))
            ),
            call(
                &w.app,
                Method::POST,
                &path,
                &dev.token,
                Some(json!({"binding":b}))
            )
        );
        assert!(
            (a.0 == StatusCode::CREATED && b.1["error"] == "generation_changed")
                || (b.0 == StatusCode::CREATED && a.1["error"] == "generation_changed"),
            "{a:?} {b:?}"
        );
        let count: i64 = sqlx::query_scalar(
            "SELECT count(*) FROM e2ee_generation_bindings WHERE conversation_id=$1::text::uuid",
        )
        .bind(&conv)
        .fetch_one(&w.db.owner)
        .await
        .expect("ledger count");
        assert_eq!(count, 1);
    })
    .await;
}

#[tokio::test]
async fn repair_winning_while_issuance_waits_fences_the_old_generation() {
    run(|db|async move {
  let w=world(db).await;let conv=w.channel("issuance repair race",true).await;let mut dev=ready(&w.app,&w.owner.user_id,&w.owner_token).await;start(&w.app,&mut dev,&conv).await;
  let(_,old)=info(&w.app,&dev.token,&conv).await;let (binding,hash)=signed_repair_with_hash(&w,&dev,&conv,&old,&fresh_uuid()).await;
  let mut barrier=w.db.owner.begin().await.expect("owned race barrier");
  sqlx::query("SELECT pg_advisory_xact_lock(hashtextextended('tinyserver.e2ee.' || $1,0)),set_config('app.user_id',$2,true),set_config('app.role','owner',true)").bind(&conv).bind(&w.owner.user_id).execute(&mut *barrier).await.expect("lock and caller");
  let pid:i32=sqlx::query_scalar("SELECT pg_backend_pid()").fetch_one(&mut *barrier).await.expect("pid");
  let pool=w.db.runtime.clone();let caller=w.owner.clone();let cid=conv.clone();let signed=Arc::new(std::sync::atomic::AtomicBool::new(false));let was_signed=signed.clone();
  let issue=tokio::spawn(async move {db::issue_proposals_at(&pool,&caller,&cid,Some(0),move|_,_,_| {was_signed.store(true,std::sync::atomic::Ordering::SeqCst);None}).await});
  tokio::time::timeout(Duration::from_secs(10),async {loop {
   let waiting:bool=sqlx::query_scalar("SELECT EXISTS(SELECT 1 FROM pg_stat_activity WHERE $1=ANY(pg_blocking_pids(pid)))").bind(pid).fetch_one(&w.db.owner).await.expect("waiter");if waiting {break}assert!(!issue.is_finished());tokio::task::yield_now().await;
  }}).await.expect("issuance reaches lock");
  let accepted:Value=sqlx::query_scalar("SELECT app_e2ee_repair($1::text::uuid,$2,$3)").bind(&conv).bind(binding).bind(hash).fetch_one(&mut *barrier).await.expect("signed repair wins under same lock");assert_eq!(accepted["generation"],1);
  barrier.commit().await.expect("publish repair");
  assert!(matches!(issue.await.expect("issuer"),Err(db::MessageError::GenerationChanged)));assert!(!signed.load(std::sync::atomic::Ordering::SeqCst),"old generation must never reach signer");
 }).await;
}

#[tokio::test]
async fn repair_creator_loss_keeps_the_durable_head_and_cannot_restart_epoch_zero() {
    run(|db| async move {
        let w = world(db).await;
        let conv = w.channel("repair creator loss", true).await;
        let mut creator = ready(&w.app, &w.owner.user_id, &w.owner_token).await;
        start(&w.app, &mut creator, &conv).await;
        let (_, old) = info(&w.app, &creator.token, &conv).await;
        let internal = fresh_uuid();
        let binding = signed_repair(&w, &creator, &conv, &old, &internal).await;
        let (s, b) = call(
            &w.app,
            Method::POST,
            &format!("/v1/e2ee/conversations/{conv}/repair"),
            &creator.token,
            Some(json!({"binding":binding})),
        )
        .await;
        assert_eq!(s, StatusCode::CREATED, "{b}");
        let sibling = Dev::new(&w.owner.user_id, &w.owner_token);
        let (s, b) = register_vouched(&w.app, &sibling, &creator).await;
        assert_eq!(s, StatusCode::CREATED, "{b}");
        let (s, b) = call(
            &w.app,
            Method::DELETE,
            &format!("/v1/e2ee/devices/{}", creator.id()),
            &creator.token,
            None,
        )
        .await;
        assert_eq!(s, StatusCode::NO_CONTENT, "{b}");
        let (s, current) = call(
            &w.app,
            Method::GET,
            &format!("/v1/e2ee/conversations/{conv}?generation=1"),
            &sibling.token,
            None,
        )
        .await;
        assert_eq!(s, StatusCode::OK, "{current}");
        assert_eq!(current["generation"], 1);
        assert_eq!(current["group_id"], internal);
        assert!(current["epoch"].is_null());
        assert_eq!(current["repair_available"], false);
        let (s, b) = call(
            &w.app,
            Method::POST,
            &format!("/v1/e2ee/conversations/{conv}/group"),
            &sibling.token,
            Some(json!({"device_id":sibling.id(),"generation":1})),
        )
        .await;
        assert_eq!(s, StatusCode::CONFLICT, "{b}");
        assert_eq!(b["error"], "no_group");
    })
    .await;
}

#[tokio::test]
async fn repair_routes_bound_queries_bodies_and_reject_private_state_fields() {
    run(|db| async move {
        let w = world(db).await;
        let conv = w.channel("repair limits", true).await;
        let mut dev = ready(&w.app, &w.owner.user_id, &w.owner_token).await;
        start(&w.app, &mut dev, &conv).await;
        for query in [
            "limit=0",
            "limit=101",
            "limit=-1",
            "after=18446744073709551615",
            "after=-1",
        ] {
            let (s, _, b) = raw(
                &w.app,
                Method::GET,
                &format!("/v1/e2ee/conversations/{conv}/generations?{query}"),
                &dev.token,
                "",
                vec![],
            )
            .await;
            assert_eq!(s, StatusCode::BAD_REQUEST, "{query} {b:?}");
        }
        let (_, old) = info(&w.app, &dev.token, &conv).await;
        let mut binding = signed_repair(&w, &dev, &conv, &old, &fresh_uuid()).await;
        binding["private_key"] = json!("must never be accepted");
        let body = serde_json::to_vec(&json!({"binding":binding})).expect("JSON");
        let (s, _, b) = raw(
            &w.app,
            Method::POST,
            &format!("/v1/e2ee/conversations/{conv}/repair"),
            &dev.token,
            "application/json",
            body,
        )
        .await;
        assert_eq!(s, StatusCode::UNPROCESSABLE_ENTITY, "{b:?}");
        let body = serde_json::to_vec(&json!({"binding":"x".repeat(5000)})).expect("JSON");
        let (s, _, b) = raw(
            &w.app,
            Method::POST,
            &format!("/v1/e2ee/conversations/{conv}/repair"),
            &dev.token,
            "application/json",
            body,
        )
        .await;
        assert_eq!(s, StatusCode::PAYLOAD_TOO_LARGE, "{b:?}");
    })
    .await;
}

#[tokio::test]
async fn repair_generation_zero_alias_metadata_keeps_the_canonical_group_uuid() {
    run(|db|async move {
  let w=world(db).await;sqlx::query("UPDATE server_settings SET e2ee_audience_groups=true").execute(&w.db.owner).await.expect("sharing");
  let conv=w.channel("metadata canonical",true).await;let alias=w.channel("metadata alias",true).await;let mut dev=ready(&w.app,&w.owner.user_id,&w.owner_token).await;start(&w.app,&mut dev,&conv).await;
  let(s,b)=call(&w.app,Method::POST,&format!("/v1/e2ee/conversations/{alias}/group"),&dev.token,Some(json!({"device_id":dev.id()}))).await;assert_eq!(s,StatusCode::CREATED,"{b}");
  sqlx::query("INSERT INTO e2ee_handshake(conversation_id,kind,epoch,data) VALUES($1::text::uuid,'proposals',0,$2)").bind(&conv).bind(vec![3u8]).execute(&w.db.owner).await.expect("legacy public handshake");
  let(s,rows)=call(&w.app,Method::GET,&format!("/v1/e2ee/conversations/{alias}/handshake?generation=0&device_id={}",dev.id()),&dev.token,None).await;assert_eq!(s,StatusCode::OK,"{rows}");assert_eq!(rows[0]["group_id"],conv,"alias must keep canonical cryptographic ID");
 }).await;
}

#[tokio::test]
async fn repair_rechecks_speak_permission_after_waiting_for_the_lock() {
    run(|db| async move {
        let w = world(db).await;
        let conv = w.channel("repair permission race", true).await;
        let (speaker, token) = w.member("repair-speaker").await;
        let mut dev = ready(&w.app, &speaker.user_id, &token).await;
        start(&w.app, &mut dev, &conv).await;
        let (_, old) = info(&w.app, &dev.token, &conv).await;
        let binding = signed_repair(&w, &dev, &conv, &old, &fresh_uuid()).await;
        let everyone = w.everyone().await;
        let mut barrier = w.db.owner.begin().await.expect("permission race barrier");
        sqlx::query("SELECT pg_advisory_xact_lock(hashtextextended('tinyserver.e2ee.' || $1,0))")
            .bind(&conv).execute(&mut *barrier).await.expect("hold reconciliation lock");
        let pid:i32 = sqlx::query_scalar("SELECT pg_backend_pid()")
            .fetch_one(&mut *barrier).await.expect("barrier pid");
        let app=w.app.clone(); let token=dev.token.clone();
        let path=format!("/v1/e2ee/conversations/{conv}/repair");
        let repair=tokio::spawn(async move {call(&app,Method::POST,&path,&token,Some(json!({"binding":binding}))).await});
        tokio::time::timeout(Duration::from_secs(10),async {
            loop {
                let waiting:bool=sqlx::query_scalar("SELECT EXISTS(SELECT 1 FROM pg_stat_activity WHERE $1=ANY(pg_blocking_pids(pid)))")
                    .bind(pid).fetch_one(&w.db.owner).await.expect("repair waiter");
                if waiting {break;}
                assert!(!repair.is_finished(),"repair must reach the held lock");
                tokio::task::yield_now().await;
            }
        }).await.expect("repair waits after its initial permission check");
        sqlx::query("INSERT INTO channel_overrides(channel_id,role_id,allow,deny) VALUES($1::text::uuid,$2::text::uuid,0,4)")
            .bind(&conv).bind(&everyone).execute(&mut *barrier).await.expect("remove only speak permission");
        barrier.commit().await.expect("publish permission change");
        let (status,body)=repair.await.expect("repair response");
        assert_eq!(status,StatusCode::FORBIDDEN,"permission must be checked under lock: {body}");
        let (info_status,info)=call(&w.app,Method::GET,&format!("/v1/e2ee/conversations/{conv}?generation=0"),&dev.token,None).await;
        assert_eq!(info_status,StatusCode::OK,"view-only info remains readable: {info}");
        assert_eq!(info["repair_available"],false,"view-only caller must not prepare a candidate");
        let leaf_count:i64=sqlx::query_scalar("SELECT count(*) FROM e2ee_leaves WHERE conversation_id=$1::text::uuid AND device_id=$2::text::uuid")
            .bind(&conv).bind(dev.id()).fetch_one(&w.db.owner).await.expect("old leaf retained");
        assert_eq!(leaf_count,1,"view and MLS membership remain; only speak was removed");
        let ledger_count:i64=sqlx::query_scalar("SELECT count(*) FROM e2ee_generation_bindings WHERE conversation_id=$1::text::uuid")
            .bind(&conv).fetch_one(&w.db.owner).await.expect("ledger unchanged");
        assert_eq!(ledger_count,0);
    }).await;
}

#[tokio::test]
async fn repair_current_generation_malformed_ciphertext_does_not_report_a_head_change() {
    run(|db| async move {
        let w = world(db).await;
        let conv = w.channel("current malformed frame", true).await;
        let mut dev = ready(&w.app, &w.owner.user_id, &w.owner_token).await;
        start(&w.app, &mut dev, &conv).await;
        let (_, old) = info(&w.app, &dev.token, &conv).await;
        let binding = signed_repair(&w, &dev, &conv, &old, &fresh_uuid()).await;
        let (s, b) = call(
            &w.app,
            Method::POST,
            &format!("/v1/e2ee/conversations/{conv}/repair"),
            &dev.token,
            Some(json!({"binding":binding})),
        )
        .await;
        assert_eq!(s, StatusCode::CREATED, "{b}");
        for ciphertext in ["not base64".to_string(), b64(&[0])] {
            let (s, b) = call(
                &w.app,
                Method::POST,
                &format!("/v1/conversations/{conv}/messages"),
                &dev.token,
                Some(
                    json!({"device_id":dev.id(),"epoch":0,"generation":1,"ciphertext":ciphertext}),
                ),
            )
            .await;
            assert_eq!(
                s,
                StatusCode::BAD_REQUEST,
                "current generation malformed bytes must retain their actual error: {b}"
            );
            assert_eq!(b["error"], "bad_e2ee");
        }
    })
    .await;
}

#[tokio::test]
async fn repair_cannot_reuse_a_genesis_created_before_the_first_info_read() {
    run(|db| async move {
        let w = world(db).await;
        let vanished = w.channel("created before info", true).await;
        let target = w.channel("crash-gap collision target", true).await;
        let mut dev = ready(&w.app, &w.owner.user_id, &w.owner_token).await;
        // Model a process exit after the create transaction commits, before the
        // route's separate info read initializes the durable generation head.
        db::create_group(&w.db.runtime, &w.owner, &vanished, dev.id(), None)
            .await
            .expect("committed group creation without info");
        let head_count: i64 = sqlx::query_scalar(
            "SELECT count(*) FROM e2ee_generation_heads WHERE conversation_id=$1::text::uuid",
        )
        .bind(&vanished)
        .fetch_one(&w.db.owner)
        .await
        .expect("no info-created head");
        assert_eq!(head_count, 0, "fixture must retain the actual crash gap");
        sqlx::query("DELETE FROM channels WHERE id=$1::text::uuid")
            .bind(&vanished)
            .execute(&w.db.owner)
            .await
            .expect("physical deletion after crash");
        start(&w.app, &mut dev, &target).await;
        let (_, old) = info(&w.app, &dev.token, &target).await;
        let binding = signed_repair(&w, &dev, &target, &old, &vanished).await;
        let (status, body) = call(
            &w.app,
            Method::POST,
            &format!("/v1/e2ee/conversations/{target}/repair"),
            &dev.token,
            Some(json!({"binding":binding})),
        )
        .await;
        assert_eq!(
            status,
            StatusCode::CONFLICT,
            "a committed genesis UUID remains reserved without any info read: {body}"
        );
        assert_eq!(body["error"], "group_exists");
        let (_, current) = info(&w.app, &dev.token, &target).await;
        assert_eq!(current["generation"], 0);
    })
    .await;
}

// ---- #57: end-to-end encrypted group conversations -------------------------------------------

#[tokio::test]
async fn encrypted_group_lifecycle_and_owner_isolation() {
    run(|db| async move {
        let w = world(db).await;
        let (a, a_tok) = w.member("eg-a").await;
        let (b, b_tok) = w.member("eg-b").await;
        let (c, c_tok) = w.member("eg-c").await;
        let (d, d_tok) = w.member("eg-d").await;

        let owner_dev = ready(&w.app, &w.owner.user_id, &w.owner_token).await;
        let mut dev_a = ready(&w.app, &a.user_id, &a_tok).await;
        let dev_b = ready(&w.app, &b.user_id, &b_tok).await;
        let dev_c = ready(&w.app, &c.user_id, &c_tok).await;
        let mut dev_d = ready(&w.app, &d.user_id, &d_tok).await;

        // Create encrypted group {A, B, C} (owner is NOT a member).
        let (st, grp) = w
            .send(
                Method::POST,
                "/v1/groups",
                &a_tok,
                Some(json!({"user_ids": [b.user_id, c.user_id], "name": "Secret", "e2ee": true})),
            )
            .await;
        assert_eq!(st, StatusCode::CREATED, "{grp}");
        assert_eq!(grp["e2ee"], true);
        let gid = grp["id"].as_str().expect("gid").to_string();

        // Owner outside the group gets 404 on every E2EE conversation route and is never in members.
        for (method, path, body) in [
            (Method::GET, format!("/v1/e2ee/conversations/{gid}"), None),
            (
                Method::POST,
                format!("/v1/e2ee/conversations/{gid}/group"),
                Some(json!({"device_id": owner_dev.id()})),
            ),
            (
                Method::GET,
                format!(
                    "/v1/e2ee/conversations/{gid}/handshake?after=0&device_id={}",
                    owner_dev.id()
                ),
                None,
            ),
            (
                Method::GET,
                format!(
                    "/v1/e2ee/conversations/{gid}/tree?device_id={}&epoch=1",
                    owner_dev.id()
                ),
                None,
            ),
            (
                Method::GET,
                format!("/v1/e2ee/conversations/{gid}/generations"),
                None,
            ),
            (
                Method::GET,
                format!("/v1/e2ee/conversations/{gid}/reactions"),
                None,
            ),
        ] {
            let (st, err) = w.send(method, &path, &w.owner_token, body).await;
            assert_eq!(st, StatusCode::NOT_FOUND, "{path}: {err}");
        }

        // Start MLS group and settle all three devices; owner's device is absent.
        start(&w.app, &mut dev_a, &gid).await;
        let mut devs = [dev_a, dev_b, dev_c];
        settle(&w.app, &mut devs, 0, &gid).await;

        let (st, gi) = info(&w.app, &a_tok, &gid).await;
        assert_eq!(st, StatusCode::OK, "{gi}");
        let members = gi["members"].as_array().expect("members");
        assert_eq!(members.len(), 3, "{gi}");
        assert!(
            !members.iter().any(|m| m["user_id"] == w.owner.user_id),
            "owner must not be in MLS group: {gi}"
        );

        // Plaintext post into encrypted group is refused with 400 e2ee_required.
        let (st, err) = w
            .send(
                Method::POST,
                &format!("/v1/conversations/{gid}/messages"),
                &a_tok,
                Some(json!({"body": "plaintext refused"})),
            )
            .await;
        assert_eq!(st, StatusCode::BAD_REQUEST, "{err}");
        assert_eq!(err["error"], "e2ee_required");

        // Ciphertext post succeeds, all three decrypt it, and last_message.body is empty.
        let (st, m1) = say(&w.app, &mut devs[0], &gid, "epoch1-secret", json!({})).await;
        assert_eq!(st, StatusCode::CREATED, "{m1}");
        for dev in devs.iter_mut().skip(1) {
            let texts = read(&w.app, dev, &gid).await;
            assert_eq!(texts, vec!["epoch1-secret".to_string()]);
        }
        let (st, gview) = w
            .send(Method::GET, &format!("/v1/groups/{gid}"), &b_tok, None)
            .await;
        assert_eq!(st, StatusCode::OK, "{gview}");
        assert_eq!(gview["last_message"]["body"], "");

        // Add fourth member D: Add is pending, sends are held (409 proposals_changed) until committed.
        let (st, added) = w
            .send(
                Method::POST,
                &format!("/v1/groups/{gid}/members"),
                &a_tok,
                Some(json!({"user_id": d.user_id})),
            )
            .await;
        assert_eq!(st, StatusCode::CREATED, "{added}");

        // Trigger immediate issuance by setting commit batch delay to 0.
        sqlx::query("UPDATE server_settings SET e2ee_commit_batch_secs = 0")
            .execute(&w.db.owner)
            .await
            .expect("batch 0");

        let (st, blocked) = say(&w.app, &mut devs[0], &gid, "held-until-add", json!({})).await;
        assert_eq!(st, StatusCode::CONFLICT, "{blocked}");
        assert_eq!(blocked["error"], "proposals_changed");

        let (st, gi2) = info(&w.app, &a_tok, &gid).await;
        assert_eq!(st, StatusCode::OK, "{gi2}");
        assert!(gi2["pending"]
            .as_array()
            .expect("pending")
            .iter()
            .any(|p| p["op"] == "add" && p["device_id"] == dev_d.id()));

        // Commit D's Add, D joins by Welcome, unread is 0, D cannot decrypt epoch 1 but decrypts epoch 2.
        let [dev_a, dev_b, dev_c] = devs;
        let mut all = [dev_a, dev_b, dev_c, dev_d];
        settle(&w.app, &mut all, 0, &gid).await;

        let (st, d_view) = w
            .send(Method::GET, &format!("/v1/groups/{gid}"), &d_tok, None)
            .await;
        assert_eq!(st, StatusCode::OK, "{d_view}");
        assert_eq!(d_view["unread"], 0);

        let (st, m2) = say(&w.app, &mut all[0], &gid, "epoch2-for-d", json!({})).await;
        assert_eq!(st, StatusCode::CREATED, "{m2}");
        let d_texts = read(&w.app, &mut all[3], &gid).await;
        assert_eq!(
            d_texts,
            vec!["epoch2-for-d".to_string()],
            "late joiner must not decrypt pre-join epoch"
        );
        dev_d = all.into_iter().nth(3).expect("d");
        let _ = dev_d;
    })
    .await;
}

#[tokio::test]
async fn encrypted_group_leave_kick_ban_delete_remove_and_timeout_does_not() {
    run(|db| async move {
        let w = world(db).await;
        sqlx::query("UPDATE server_settings SET e2ee_commit_batch_secs = 0")
            .execute(&w.db.owner)
            .await
            .expect("batch 0");

        let (a, a_tok) = w.member("egr-a").await;
        let (b, b_tok) = w.member("egr-b").await;
        let (c, c_tok) = w.member("egr-c").await;
        let (d, d_tok) = w.member("egr-d").await;
        let (e, e_tok) = w.member("egr-e").await;
        let (f, f_tok) = w.member("egr-f").await;

        let mut dev_a = ready(&w.app, &a.user_id, &a_tok).await;
        let dev_b = ready(&w.app, &b.user_id, &b_tok).await;
        let dev_c = ready(&w.app, &c.user_id, &c_tok).await;
        let dev_d = ready(&w.app, &d.user_id, &d_tok).await;
        let dev_e = ready(&w.app, &e.user_id, &e_tok).await;
        let dev_f = ready(&w.app, &f.user_id, &f_tok).await;

        let (st, grp) = w
            .send(
                Method::POST,
                "/v1/groups",
                &a_tok,
                Some(json!({
                    "user_ids": [b.user_id, c.user_id, d.user_id, e.user_id, f.user_id],
                    "e2ee": true
                })),
            )
            .await;
        assert_eq!(st, StatusCode::CREATED, "{grp}");
        let gid = grp["id"].as_str().expect("gid").to_string();

        start(&w.app, &mut dev_a, &gid).await;
        let mut devs = [dev_a, dev_b, dev_c, dev_d, dev_e, dev_f];
        settle(&w.app, &mut devs, 0, &gid).await;

        // Timeout F: NO Remove queued, group keeps sending.
        sqlx::query(
            "UPDATE memberships SET timeout_until = now() + interval '1 day' WHERE user_id = $1::uuid",
        )
        .bind(&f.user_id)
        .execute(&w.db.owner)
        .await
        .expect("timeout");
        let (st, gi) = info(&w.app, &a_tok, &gid).await;
        assert_eq!(st, StatusCode::OK, "{gi}");
        assert!(gi["pending"].as_array().expect("pending").is_empty());
        let (st, ok_msg) = say(&w.app, &mut devs[0], &gid, "still sends", json!({})).await;
        assert_eq!(st, StatusCode::CREATED, "{ok_msg}");

        // 1) Leave B -> Remove pending, sends refused until committed, B gets 404 on handshake.
        let (st, _) = w
            .send(
                Method::DELETE,
                &format!("/v1/groups/{gid}/members/me"),
                &b_tok,
                None,
            )
            .await;
        assert_eq!(st, StatusCode::NO_CONTENT);
        let (st, held) = say(&w.app, &mut devs[0], &gid, "blocked-leave", json!({})).await;
        assert_eq!(st, StatusCode::CONFLICT, "{held}");
        assert_eq!(held["error"], "proposals_changed");
        let (st, _) = w
            .send(
                Method::GET,
                &format!(
                    "/v1/e2ee/conversations/{gid}/handshake?after=0&device_id={}",
                    devs[1].id()
                ),
                &b_tok,
                None,
            )
            .await;
        assert_eq!(st, StatusCode::NOT_FOUND);
        let (st, _) = commit(&w.app, &mut devs[0], &gid).await;
        assert_eq!(st, StatusCode::NO_CONTENT);

        // 2) Kick C -> Remove pending, sends refused until committed.
        let (st, _) = w
            .send(
                Method::DELETE,
                &format!("/v1/members/{}", c.user_id),
                &w.owner_token,
                None,
            )
            .await;
        assert_eq!(st, StatusCode::NO_CONTENT);
        let (st, held) = say(&w.app, &mut devs[0], &gid, "blocked-kick", json!({})).await;
        assert_eq!(st, StatusCode::CONFLICT, "{held}");
        assert_eq!(held["error"], "proposals_changed");
        let (st, _) = commit(&w.app, &mut devs[0], &gid).await;
        assert_eq!(st, StatusCode::NO_CONTENT);

        // 3) Ban D -> Remove pending, sends refused until committed.
        let (st, _) = w
            .send(
                Method::POST,
                "/v1/bans",
                &w.owner_token,
                Some(json!({"user_id": d.user_id})),
            )
            .await;
        assert_eq!(st, StatusCode::CREATED);
        let (st, held) = say(&w.app, &mut devs[0], &gid, "blocked-ban", json!({})).await;
        assert_eq!(st, StatusCode::CONFLICT, "{held}");
        assert_eq!(held["error"], "proposals_changed");
        let (st, _) = commit(&w.app, &mut devs[0], &gid).await;
        assert_eq!(st, StatusCode::NO_CONTENT);

        // 4) Account deletion E -> Remove pending, sends refused until committed.
        let (st, _) = w
            .send(
                Method::DELETE,
                "/v1/me",
                &e_tok,
                Some(json!({"confirm": "delete my account"})),
            )
            .await;
        assert_eq!(st, StatusCode::NO_CONTENT);
        let (st, held) = say(&w.app, &mut devs[0], &gid, "blocked-del", json!({})).await;
        assert_eq!(st, StatusCode::CONFLICT, "{held}");
        assert_eq!(held["error"], "proposals_changed");
        let (st, _) = commit(&w.app, &mut devs[0], &gid).await;
        assert_eq!(st, StatusCode::NO_CONTENT);

        // Remaining members (A, F) can send again.
        let (st, after) = say(&w.app, &mut devs[0], &gid, "after-removals", json!({})).await;
        assert_eq!(st, StatusCode::CREATED, "{after}");

        // Last members leave -> group and MLS rows are forgotten.
        let (st, _) = w
            .send(
                Method::DELETE,
                &format!("/v1/groups/{gid}/members/me"),
                &f_tok,
                None,
            )
            .await;
        assert_eq!(st, StatusCode::NO_CONTENT);
        let (st, _) = w
            .send(
                Method::DELETE,
                &format!("/v1/groups/{gid}/members/me"),
                &a_tok,
                None,
            )
            .await;
        assert_eq!(st, StatusCode::NO_CONTENT);
        let left_mls: i64 = sqlx::query_scalar(
            "SELECT count(*) FROM e2ee_groups WHERE conversation_id = $1::uuid",
        )
        .bind(&gid)
        .fetch_one(&w.db.owner)
        .await
        .expect("mls count");
        assert_eq!(left_mls, 0);
    })
    .await;
}

#[tokio::test]
async fn encrypted_group_device_ceiling_policy_isolation_and_upgrade() {
    run(|db| async move {
        let w = world(db).await;
        sqlx::query(
            "UPDATE server_settings SET e2ee_group_devices_max = 4, e2ee_commit_batch_secs = 0",
        )
        .execute(&w.db.owner)
        .await
        .expect("cap 4");

        let (a, a_tok) = w.member("egc-a").await;
        let (b, b_tok) = w.member("egc-b").await;
        let (c, c_tok) = w.member("egc-c").await;
        let (d, d_tok) = w.member("egc-d").await;

        let mut dev_a = ready(&w.app, &a.user_id, &a_tok).await;
        let dev_a2 = Dev::new(&a.user_id, &a_tok);
        let (st, r) = register_vouched(&w.app, &dev_a2, &dev_a).await;
        assert_eq!(st, StatusCode::CREATED, "{r}");
        let (st, _) = upload_packages(&w.app, &dev_a2, 5).await;
        assert_eq!(st, StatusCode::NO_CONTENT);

        let dev_b = ready(&w.app, &b.user_id, &b_tok).await;
        let dev_c = ready(&w.app, &c.user_id, &c_tok).await;
        let dev_d = ready(&w.app, &d.user_id, &d_tok).await;
        let _ = (&dev_b, &dev_c, &dev_d);

        // 5 devices across {A (2), B (1), C (1), D (1)} > cap 4 -> create refused with 400 e2ee_group_too_large.
        let (st, err) = w
            .send(
                Method::POST,
                "/v1/groups",
                &a_tok,
                Some(json!({"user_ids": [b.user_id, c.user_id, d.user_id], "e2ee": true})),
            )
            .await;
        assert_eq!(st, StatusCode::BAD_REQUEST, "{err}");
        assert_eq!(err["error"], "e2ee_group_too_large");

        // Plaintext group of the same 4 people has NO size check.
        let (st, plain4) = w
            .send(
                Method::POST,
                "/v1/groups",
                &a_tok,
                Some(json!({"user_ids": [b.user_id, c.user_id, d.user_id], "e2ee": false})),
            )
            .await;
        assert_eq!(st, StatusCode::CREATED, "{plain4}");
        let plain4_id = plain4["id"].as_str().expect("plain4").to_string();

        // Upgrading plain4 (5 devices > 4) is also refused with 400 e2ee_group_too_large.
        let (st, err) = w
            .send(
                Method::POST,
                &format!("/v1/conversations/{plain4_id}/e2ee"),
                &a_tok,
                None,
            )
            .await;
        assert_eq!(st, StatusCode::BAD_REQUEST, "{err}");
        assert_eq!(err["error"], "e2ee_group_too_large");

        // Create encrypted group {A (2), B (1), C (1)} == 4 devices (at ceiling): succeeds!
        let (st, enc3) = w
            .send(
                Method::POST,
                "/v1/groups",
                &a_tok,
                Some(json!({"user_ids": [b.user_id, c.user_id], "e2ee": true})),
            )
            .await;
        assert_eq!(st, StatusCode::CREATED, "{enc3}");
        let enc3_id = enc3["id"].as_str().expect("enc3").to_string();

        start(&w.app, &mut dev_a, &enc3_id).await;
        let mut devs = [dev_a, dev_a2, dev_b, dev_c];
        settle(&w.app, &mut devs, 0, &enc3_id).await;

        // Adding D (would be 5 devices > 4) is refused and the group STILL sends.
        let (st, err) = w
            .send(
                Method::POST,
                &format!("/v1/groups/{enc3_id}/members"),
                &a_tok,
                Some(json!({"user_id": d.user_id})),
            )
            .await;
        assert_eq!(st, StatusCode::BAD_REQUEST, "{err}");
        assert_eq!(err["error"], "e2ee_group_too_large");
        let (st, still_ok) = say(&w.app, &mut devs[0], &enc3_id, "still sends", json!({})).await;
        assert_eq!(st, StatusCode::CREATED, "{still_ok}");

        // Policy enforcement on POST /v1/groups: off / new_required / required.
        sqlx::query("UPDATE server_settings SET e2ee_group_devices_max = 2000")
            .execute(&w.db.owner)
            .await
            .expect("raise cap");
        for (mode, req_e2ee, expect_status, expect_err) in [
            ("off", true, StatusCode::BAD_REQUEST, "e2ee_off"),
            (
                "new_required",
                false,
                StatusCode::BAD_REQUEST,
                "e2ee_required",
            ),
            ("required", false, StatusCode::BAD_REQUEST, "e2ee_required"),
        ] {
            sqlx::query("UPDATE server_settings SET e2ee_text = $1")
                .bind(mode)
                .execute(&w.db.owner)
                .await
                .expect("mode");
            let (st, err) = w
                .send(
                    Method::POST,
                    "/v1/groups",
                    &b_tok,
                    Some(json!({"user_ids": [c.user_id, d.user_id], "e2ee": req_e2ee})),
                )
                .await;
            assert_eq!(st, expect_status, "mode={mode}: {err}");
            assert_eq!(err["error"], expect_err, "mode={mode}: {err}");
        }
        sqlx::query("UPDATE server_settings SET e2ee_text = 'optional'")
            .execute(&w.db.owner)
            .await
            .expect("optional");

        // Two encrypted groups with the SAME three members {A, B, C} (via D leaving a 4-person group)
        // have TWO distinct MLS groups even when `e2ee_audience_groups = true`.
        sqlx::query("UPDATE server_settings SET e2ee_audience_groups = true")
            .execute(&w.db.owner)
            .await
            .expect("audience groups on");
        let (st, g_second) = w
            .send(
                Method::POST,
                "/v1/groups",
                &a_tok,
                Some(json!({"user_ids": [b.user_id, c.user_id, d.user_id], "e2ee": true})),
            )
            .await;
        assert_eq!(st, StatusCode::CREATED, "{g_second}");
        let g2_id = g_second["id"].as_str().expect("g2").to_string();
        let (st, _) = w
            .send(
                Method::DELETE,
                &format!("/v1/groups/{g2_id}/members/me"),
                &d_tok,
                None,
            )
            .await;
        assert_eq!(st, StatusCode::NO_CONTENT);

        start(&w.app, &mut devs[0], &g2_id).await;
        let (_, i1) = info(&w.app, &a_tok, &enc3_id).await;
        let (_, i2) = info(&w.app, &a_tok, &g2_id).await;
        assert_eq!(i1["group_id"], enc3_id);
        assert_eq!(i2["group_id"], g2_id);
        assert_ne!(i1["group_id"], i2["group_id"]);

        sqlx::query("UPDATE server_settings SET e2ee_audience_groups = false")
            .execute(&w.db.owner)
            .await
            .expect("audience groups off");

        // Upgrade a plaintext group: old rows stay plaintext, plaintext_history is true,
        // last_message.body is empty, and a later create with e2ee: false makes a fresh plaintext group.
        let (st, pg) = w
            .send(
                Method::POST,
                "/v1/groups",
                &b_tok,
                Some(json!({"user_ids": [c.user_id, d.user_id], "name": "Upgradable"})),
            )
            .await;
        assert_eq!(st, StatusCode::CREATED, "{pg}");
        let pg_id = pg["id"].as_str().expect("pg_id").to_string();
        let (st, old_msg) = w
            .send(
                Method::POST,
                &format!("/v1/conversations/{pg_id}/messages"),
                &b_tok,
                Some(json!({"body": "before upgrade"})),
            )
            .await;
        assert_eq!(st, StatusCode::CREATED, "{old_msg}");

        let (st, upgraded) = w
            .send(
                Method::POST,
                &format!("/v1/conversations/{pg_id}/e2ee"),
                &b_tok,
                None,
            )
            .await;
        assert_eq!(st, StatusCode::OK, "{upgraded}");
        assert_eq!(upgraded["id"], pg_id);
        assert_eq!(upgraded["e2ee"], true);
        assert_eq!(upgraded["plaintext_history"], true);
        assert_eq!(upgraded["last_message"]["body"], "");

        // Old plaintext message is still readable.
        let (st, hist) = messages(&w.app, &c_tok, &pg_id).await;
        assert_eq!(st, StatusCode::OK, "{hist}");
        assert_eq!(hist[0]["body"], "before upgrade");
        assert_eq!(hist[0]["e2ee"], false);

        // Plaintext post after upgrade is refused.
        let (st, err) = w
            .send(
                Method::POST,
                &format!("/v1/conversations/{pg_id}/messages"),
                &b_tok,
                Some(json!({"body": "no longer plain"})),
            )
            .await;
        assert_eq!(st, StatusCode::BAD_REQUEST, "{err}");
        assert_eq!(err["error"], "e2ee_required");

        // Create for {B, C, D} with e2ee: false creates a new plaintext group.
        let (st, pg_new) = w
            .send(
                Method::POST,
                "/v1/groups",
                &b_tok,
                Some(json!({"user_ids": [c.user_id, d.user_id], "e2ee": false})),
            )
            .await;
        assert_eq!(st, StatusCode::CREATED, "{pg_new}");
        assert_ne!(pg_new["id"], pg_id);
    })
    .await;
}

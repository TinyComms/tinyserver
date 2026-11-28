//! A fresh database for each test, migrated as `app_owner` and served as `app_runtime`.
//!
//! `TEST_DATABASE_URL_MIGRATE` connects as `app_owner`, which has CREATEDB.
//! `TEST_DATABASE_URL` connects as `app_runtime`. Only the database name is replaced.
//! When either is unset the test returns early and passes.

#![allow(dead_code)]

pub mod live;
pub mod mls_client;
pub mod oidc;
pub mod passkey;
pub mod pocket;
pub mod sealed;

use std::future::Future;
use std::str::FromStr;
use std::sync::atomic::{AtomicU32, Ordering};
use std::time::Duration;

use tokio::sync::Mutex;

use axum::body::Body;
use axum::http::{Method, Request, StatusCode};
use axum::Router;
use db::{Caller, PgPool, Wrote};
use http_body_util::BodyExt;
use serde_json::Value;
use sqlx::postgres::{PgConnectOptions, PgPoolOptions};
use sqlx::{Connection, Executor, PgConnection};
use tower::ServiceExt;

/// The passkey relying party every suite uses.
pub fn passkeys() -> api::Passkeys {
    api::Passkeys::new(passkey::ORIGIN, "Test", None).expect("relying party")
}

/// Sign-in as a deployment builds it: with `provider` configured beside the passkeys, or with
/// passkeys alone.
pub async fn sign_in_with(provider: Option<&oidc::Provider>) -> api::SignIn {
    match provider {
        Some(provider) => provider.sign_in().await,
        None => api::SignIn::passkey_only(passkey::ORIGIN, 30, passkeys()).expect("sign-in"),
    }
}

pub const OWNER_EMAIL: &str = "owner@tinyserver.test";
/// The issuer of identities made through `db` directly, without a provider.
pub const ISSUER: &str = "https://issuer.tinyserver.test";
/// 32-byte HMAC key as lowercase hex. Same value as `api::media_sign::TEST_SECRET_HEX`.
pub const MEDIA_HMAC_SECRET: &str = api::media_sign::TEST_SECRET_HEX;

#[derive(Clone)]
pub struct TestDb {
    /// `app_owner`. Bypasses RLS. Use it only to arrange rows and read them back.
    pub owner: PgPool,
    /// `app_runtime`. What the server uses.
    pub runtime: PgPool,
}

/// Runs `test` against a new database and drops the database afterwards, even on a panic.
pub async fn run<F, Fut>(test: F)
where
    F: FnOnce(TestDb) -> Fut,
    Fut: Future<Output = ()> + Send + 'static,
{
    let _run = RUN.lock().await;
    let (Ok(migrate_url), Ok(runtime_url)) = (
        std::env::var("TEST_DATABASE_URL_MIGRATE"),
        std::env::var("TEST_DATABASE_URL"),
    ) else {
        eprintln!("skipped: TEST_DATABASE_URL_MIGRATE and TEST_DATABASE_URL are not set");
        return;
    };
    std::env::set_var("TINYSERVER_MEDIA_HMAC_SECRET", MEDIA_HMAC_SECRET);
    std::env::set_var("TINYSERVER_ALLOW_FAKE_SCAN", "1");
    // A developer shell may export a socket. This suite stays on FakeEngine.
    std::env::remove_var("TINYSERVER_CLAMD_SOCKET");
    let admin = PgConnectOptions::from_str(&migrate_url).expect("TEST_DATABASE_URL_MIGRATE");
    let base_runtime = PgConnectOptions::from_str(&runtime_url).expect("TEST_DATABASE_URL");

    let mut connection = PgConnection::connect_with(&admin)
        .await
        .expect("connect as app_owner");
    let name: String = sqlx::query_scalar(
        "SELECT 'tinyserver_test_' || replace(gen_random_uuid()::text, '-', '')",
    )
    .fetch_one(&mut connection)
    .await
    .expect("database name");
    // One key file per database. The suite shares a process, and the mutex above is the only
    // thing that makes this environment variable safe. Without it the secret would land in
    // `tinyserver-data/` in the worktree.
    let key_dir = std::env::temp_dir().join(format!("tinyserver-e2ee-{name}"));
    let _key_cleanup = KeyCleanup(key_dir.clone());
    std::fs::create_dir_all(&key_dir).expect("e2ee key dir");
    std::env::set_var("TINYSERVER_E2EE_KEY_FILE", key_dir.join("key"));
    let template_db = std::env::var("TEST_TEMPLATE_DB")
        .ok()
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty() && s.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_'));

    let mut migrated = Ok(());
    if let Some(ref template) = template_db {
        // Serialize template init and cloning via a session advisory lock (~15ms per clone).
        sqlx::query("SELECT pg_advisory_lock(84729101)")
            .execute(&mut connection)
            .await
            .expect("acquire template advisory lock");
        let exists: bool =
            sqlx::query_scalar("SELECT EXISTS(SELECT 1 FROM pg_database WHERE datname = $1)")
                .bind(template)
                .fetch_one(&mut connection)
                .await
                .expect("check template database");
        if !exists {
            connection
                .execute(format!("CREATE DATABASE {template}").as_str())
                .await
                .expect("create template database");
            let tpl_owner = PgPoolOptions::new()
                .max_connections(2)
                .connect_with(admin.clone().database(template))
                .await
                .expect("template owner pool");
            migrated = db::migrate(&tpl_owner).await;
            if migrated.is_ok() {
                sqlx::query("UPDATE server_settings SET e2ee_commit_batch_secs = 0")
                    .execute(&tpl_owner)
                    .await
                    .expect("commit batching off in template");
            }
            tpl_owner.close().await;
            let _ = sqlx::query(
                "SELECT pg_terminate_backend(pid) FROM pg_stat_activity
                 WHERE datname = $1 AND usename = current_user AND pid <> pg_backend_pid()",
            )
            .bind(template)
            .execute(&mut connection)
            .await;
        }
        if migrated.is_ok() {
            for attempt in 1..=10 {
                match connection
                    .execute(format!("CREATE DATABASE {name} TEMPLATE {template}").as_str())
                    .await
                {
                    Ok(_) => break,
                    Err(_) if attempt < 10 => tokio::time::sleep(Duration::from_millis(50)).await,
                    Err(e) => panic!("create test database from template: {e}"),
                }
            }
        }
        let _ = sqlx::query("SELECT pg_advisory_unlock(84729101)")
            .execute(&mut connection)
            .await;
    } else {
        connection
            .execute(format!("CREATE DATABASE {name}").as_str())
            .await
            .expect("create test database");
    }

    let owner = PgPoolOptions::new()
        .max_connections(4)
        .connect_with(admin.clone().database(&name))
        .await
        .expect("owner pool");
    let runtime = PgPoolOptions::new()
        .max_connections(8)
        .connect_with(base_runtime.clone().database(&name))
        .await
        .expect("runtime pool");

    if template_db.is_none() {
        migrated = db::migrate(&owner).await;
        if migrated.is_ok() {
            // The column default waits 30 seconds. The suite signs proposals as soon as it asks.
            sqlx::query("UPDATE server_settings SET e2ee_commit_batch_secs = 0")
                .execute(&owner)
                .await
                .expect("commit batching off in tests");
        }
    }
    let outcome = match migrated {
        Ok(()) => Some(
            tokio::spawn(test(TestDb {
                owner: owner.clone(),
                runtime: runtime.clone(),
            }))
            .await,
        ),
        Err(_) => None,
    };

    runtime.close().await;
    owner.close().await;
    // A closed pool can leave idle backends behind, and DROP DATABASE waits on them.
    // Each role may end its own backends, so each one ends what it left in the test database.
    let ended = "SELECT pg_terminate_backend(pid) FROM pg_stat_activity
                 WHERE datname = $1 AND usename = current_user AND pid <> pg_backend_pid()";
    if let Ok(mut as_runtime) = PgConnection::connect_with(&base_runtime).await {
        let _ = sqlx::query(ended)
            .bind(&name)
            .execute(&mut as_runtime)
            .await;
        let _ = as_runtime.close().await;
    }
    let _ = sqlx::query(ended)
        .bind(&name)
        .execute(&mut connection)
        .await;
    for attempt in 1..=10 {
        match connection
            .execute(format!("DROP DATABASE IF EXISTS {name}").as_str())
            .await
        {
            Ok(_) => break,
            Err(error) if attempt == 10 => eprintln!("could not drop {name}: {error}"),
            Err(_) => tokio::time::sleep(Duration::from_millis(100)).await,
        }
    }
    let _ = connection.close().await;
    if let Err(error) = migrated {
        panic!("migrate: {error}");
    }
    if let Some(Err(error)) = outcome {
        std::panic::resume_unwind(error.into_panic());
    }
}

/// Removes the per-test external sender key file, including when the test panics.
struct KeyCleanup(std::path::PathBuf);

impl Drop for KeyCleanup {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
        std::env::remove_var("TINYSERVER_E2EE_KEY_FILE");
    }
}

/// A verified identity at `ISSUER`, with `subject` also its email.
pub fn profile(subject: &str) -> db::Profile {
    db::Profile {
        issuer: ISSUER.to_string(),
        subject: subject.to_string(),
        email: Some(subject.to_string()),
        name: Some("Person".to_string()),
        sid: None,
    }
}

/// The SHA-256 of an invite token, as a pending sign-in keeps it.
pub fn invite_hash(token: &str) -> Vec<u8> {
    use sha2::Digest;
    sha2::Sha256::digest(token.as_bytes()).to_vec()
}

/// Makes the owner invite as bootstrap does, signs in with it as `OWNER_EMAIL`, and returns the
/// caller for the new owner.
pub async fn first_owner(db: &TestDb) -> Caller {
    let issued = db::owner_invite(&db.owner, false)
        .await
        .expect("owner invite")
        .expect("no owner yet");
    let mut owner = profile(OWNER_EMAIL);
    owner.name = Some("Owner".to_string());
    let signed_in = db::sign_in(
        &db.runtime,
        &owner,
        Some(&invite_hash(&issued.token)),
        db::Groups::default(),
    )
    .await
    .expect("owner signs in");
    assert_eq!(signed_in.role, "owner");
    Caller {
        user_id: signed_in.user_id,
        role: signed_in.role,
        scopes: Vec::new(),
    }
}

/// A new session for `user_id`, as a redeemed one-time code opens it.
pub async fn session(db: &TestDb, user_id: &str) -> String {
    db::open_session(&db.runtime, user_id)
        .await
        .expect("session")
        .token
}

/// Invites a person and signs them in through the db functions, with `email` as their subject.
/// Returns the caller and a session token.
pub async fn join(db: &TestDb, by: &Caller, email: &str, role: &str) -> (Caller, String) {
    let issued = match db::create_invite(&db.runtime, by, role, None).await {
        Ok(Wrote::Fresh(issued)) => issued,
        Ok(Wrote::Replay(_)) => panic!("invite: a replay"),
        Err(error) => panic!("invite: {error:?}"),
    };
    let signed_in = db::sign_in(
        &db.runtime,
        &profile(email),
        Some(&invite_hash(&issued.token)),
        db::Groups::default(),
    )
    .await
    .expect("sign in with the invite");
    let token = session(db, &signed_in.user_id).await;
    (
        Caller {
            user_id: signed_in.user_id,
            role: signed_in.role,
            scopes: Vec::new(),
        },
        token,
    )
}

pub async fn owner_count(db: &TestDb) -> i64 {
    sqlx::query_scalar("SELECT count(*) FROM memberships WHERE owner")
        .fetch_one(&db.owner)
        .await
        .expect("owner count")
}

/// The SQLSTATE of a database error, or an empty string.
pub fn sqlstate(error: &sqlx::Error) -> String {
    error
        .as_database_error()
        .and_then(|error| error.code())
        .map(|code| code.to_string())
        .unwrap_or_default()
}

static ADDRESS: AtomicU32 = AtomicU32::new(1);
/// Upload dir and HMAC secret live in process env; one `run` at a time so tests do not
/// read another test's `TINYSERVER_UPLOAD_DIR`.
static RUN: Mutex<()> = Mutex::const_new(());

/// A different client address on every call, so tests do not share a rate limit bucket.
pub fn fresh_address() -> String {
    let n = ADDRESS.fetch_add(1, Ordering::Relaxed);
    format!("10.{}.{}.{}", (n >> 16) & 0xff, (n >> 8) & 0xff, n & 0xff)
}

pub struct Call<'a> {
    pub method: Method,
    pub path: &'a str,
    pub token: Option<&'a str>,
    pub scheme: Option<&'a str>,
    pub body: Option<Value>,
    pub address: Option<&'a str>,
    pub idempotency_key: Option<&'a str>,
}

impl<'a> Call<'a> {
    pub fn new(method: Method, path: &'a str) -> Self {
        Self {
            method,
            path,
            token: None,
            scheme: None,
            body: None,
            address: None,
            idempotency_key: None,
        }
    }

    pub fn token(mut self, token: &'a str) -> Self {
        self.token = Some(token);
        self
    }

    pub fn bot(mut self, token: &'a str) -> Self {
        self.token = Some(token);
        self.scheme = Some("Bot");
        self
    }

    pub fn json(mut self, body: Value) -> Self {
        self.body = Some(body);
        self
    }

    pub fn idempotency_key(mut self, key: &'a str) -> Self {
        self.idempotency_key = Some(key);
        self
    }

    pub fn address(mut self, address: &'a str) -> Self {
        self.address = Some(address);
        self
    }

    pub async fn send(self, app: &Router) -> (StatusCode, Value) {
        let address = match self.address {
            Some(address) => address.to_string(),
            None => fresh_address(),
        };
        let mut request = Request::builder()
            .method(self.method)
            .uri(self.path)
            .header("cf-connecting-ip", address);
        if let Some(key) = self.idempotency_key {
            request = request.header("idempotency-key", key);
        }
        if let Some(token) = self.token {
            let scheme = self.scheme.unwrap_or("Bearer");
            request = request.header("authorization", format!("{scheme} {token}"));
        }
        let body = match self.body {
            Some(body) => {
                request = request.header("content-type", "application/json");
                Body::from(body.to_string())
            }
            None => Body::empty(),
        };
        let response = app
            .clone()
            .oneshot(request.body(body).expect("request"))
            .await
            .expect("response");
        let status = response.status();
        let bytes = response
            .into_body()
            .collect()
            .await
            .expect("body")
            .to_bytes();
        let value = if bytes.is_empty() {
            Value::Null
        } else {
            serde_json::from_slice(&bytes).expect("json body")
        };
        (status, value)
    }
}

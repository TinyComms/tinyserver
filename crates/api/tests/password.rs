//! Built-in username and password sign-in, from the browser's side: joining, signing in, claim
//! links, recovery codes, and the owner's choice of which built-in ways the server takes.

mod common;

use axum::body::Body;
use axum::http::{Method, Request, StatusCode};
use axum::Router;
use common::passkey::{invite, note, redeem, sign_up, start, Device, ORIGIN, SECRETS};
use common::{first_owner, join, passkeys, run, session, Call, TestDb};
use http_body_util::BodyExt;
use serde_json::{json, Value};
use tower::ServiceExt;

const PASSWORD: &str = "a quiet harbour wall";
const ANOTHER: &str = "seven copper kettles";

async fn app(db: &TestDb, methods: &str) -> Router {
    choose(db, methods).await;
    let sign_in = api::SignIn::passkey_only(ORIGIN, 30, passkeys()).expect("sign-in");
    api::router(db.runtime.clone(), Some(sign_in))
}

/// The owner's choice, put straight in the row. The guards on switching have their own test.
async fn choose(db: &TestDb, methods: &str) {
    sqlx::query("UPDATE server_settings SET sign_in_methods = $1")
        .bind(methods)
        .execute(&db.owner)
        .await
        .expect("chosen");
}

async fn post(app: &Router, path: &str, body: Value) -> (StatusCode, Value) {
    Call::new(Method::POST, path).json(body).send(app).await
}

async fn page(app: &Router, path: &str) -> String {
    let response = app
        .clone()
        .oneshot(
            Request::get(path)
                .header("cf-connecting-ip", common::fresh_address())
                .body(Body::empty())
                .expect("request"),
        )
        .await
        .expect("response");
    assert_eq!(response.status(), StatusCode::OK);
    let bytes = response
        .into_body()
        .collect()
        .await
        .expect("body")
        .to_bytes();
    String::from_utf8_lossy(&bytes).into_owned()
}

async fn count(db: &TestDb, sql: &str) -> i64 {
    sqlx::query_scalar(sql)
        .fetch_one(&db.owner)
        .await
        .expect("count")
}

async fn try_sign_in(app: &Router, username: &str, password: &str) -> (StatusCode, Value) {
    let (state, path) = start(app, None).await;
    assert_eq!(path, "/signin");
    post(
        app,
        "/v1/auth/password/login",
        json!({"state": state, "username": username, "password": password}),
    )
    .await
}

/// Signs in, all the way to a session: the token and the member.
async fn sign_in(app: &Router, username: &str, password: &str) -> (String, String) {
    let (status, body) = try_sign_in(app, username, password).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    redeem(app, body["redirect"].as_str().expect("redirect")).await
}

fn codes(body: &Value) -> Vec<String> {
    let codes: Vec<String> = body["codes"]
        .as_array()
        .expect("codes")
        .iter()
        .map(|code| code.as_str().expect("code").to_string())
        .collect();
    codes.iter().for_each(|code| note(code));
    codes
}

struct Member {
    token: String,
    user_id: String,
    codes: Vec<String>,
}

/// Joins with an invite and a password, all the way to a session.
async fn join_with_password(
    app: &Router,
    db: &TestDb,
    owner: &db::Caller,
    username: &str,
) -> Member {
    let invite = invite(db, owner).await;
    let (state, _) = start(app, Some(&invite)).await;
    let (status, made) = post(
        app,
        "/v1/auth/password/signup",
        json!({"state": state, "display_name": "Ada Lovelace", "username": username,
               "password": PASSWORD}),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{made}");
    let codes = codes(&made);
    let (status, sent) = post(
        app,
        "/v1/auth/passkey/continue",
        json!({"state": state, "cont": made["cont"]}),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{sent}");
    let (token, user_id) = redeem(app, sent["redirect"].as_str().expect("redirect")).await;
    Member {
        token,
        user_id,
        codes,
    }
}

async fn session_works(app: &Router, token: &str) -> bool {
    let (status, _) = Call::new(Method::GET, "/v1/me/passkeys")
        .token(token)
        .send(app)
        .await;
    status == StatusCode::OK
}

#[tokio::test]
async fn an_invited_person_joins_with_a_password_and_signs_in_again_in_any_case() {
    run(|db| async move {
        let owner = first_owner(&db).await;
        let app = app(&db, "passkey_or_password").await;
        let ada = join_with_password(&app, &db, &owner, " Ada.Joins ").await;
        assert_eq!(ada.codes.len(), 10);
        assert!(session_works(&app, &ada.token).await);

        let (token, user_id) = sign_in(&app, "ADA.joins", PASSWORD).await;
        assert_eq!(user_id, ada.user_id);
        // A second sign-in ends nothing.
        assert!(session_works(&app, &token).await);
        assert!(session_works(&app, &ada.token).await);

        // They see their own username. The lists other people read do not have it.
        let (_, mine) = Call::new(Method::GET, "/v1/me/passkeys")
            .token(&token)
            .send(&app)
            .await;
        assert_eq!(mine["username"], "ada.joins", "{mine}");
        assert_eq!(mine["recovery_codes_left"], 10);
        let owner_token = session(&db, &owner.user_id).await;
        for path in ["/v1/members", "/v1/setup"] {
            let (status, body) = Call::new(Method::GET, path)
                .token(&owner_token)
                .send(&app)
                .await;
            assert_eq!(status, StatusCode::OK, "{path}: {body}");
            assert!(body.to_string().contains(&ada.user_id), "{path}");
            assert!(!body.to_string().contains("ada.joins"), "{path}: {body}");
        }
        // Only an Argon2id hash is stored, where the role the server runs as cannot read it.
        let hash: String = sqlx::query_scalar("SELECT password_hash FROM password_credentials")
            .fetch_one(&db.owner)
            .await
            .expect("hash");
        assert!(hash.starts_with("$argon2id$"));
        assert!(sqlx::query("SELECT 1 FROM password_credentials")
            .execute(&db.runtime)
            .await
            .is_err());
    })
    .await;
}

#[tokio::test]
async fn a_wrong_password_and_a_name_nobody_has_get_one_answer() {
    run(|db| async move {
        let owner = first_owner(&db).await;
        let app = app(&db, "password").await;
        join_with_password(&app, &db, &owner, "ada-wrong").await;
        let long = "x".repeat(200);
        for (username, password) in [
            ("ada-wrong", ANOTHER),
            ("nobody-here", PASSWORD),
            ("not a username", PASSWORD),
            ("ada-wrong", ""),
            ("ada-wrong", long.as_str()),
        ] {
            let (status, body) = try_sign_in(&app, username, password).await;
            assert_eq!(status, StatusCode::BAD_REQUEST, "{username}");
            assert_eq!(body, json!({"error": "wrong_password"}), "{username}");
        }
        // Without a sign-in that Tiny started there is nothing to try against.
        let (_, body) = post(
            &app,
            "/v1/auth/password/login",
            json!({"state": "made-up", "username": "ada-wrong", "password": PASSWORD}),
        )
        .await;
        assert_eq!(body["error"], "expired");
    })
    .await;
}

#[tokio::test]
async fn ten_wrong_tries_stop_a_username_and_the_same_for_one_nobody_has() {
    run(|db| async move {
        let owner = first_owner(&db).await;
        let app = app(&db, "passkey_or_password").await;
        let ada = join_with_password(&app, &db, &owner, "ada-limit").await;
        // A right password clears the count, so nine tries before it cost nothing.
        for _ in 0..9 {
            try_sign_in(&app, "ada-limit", ANOTHER).await;
        }
        sign_in(&app, "ada-limit", PASSWORD).await;

        for username in ["ada-limit", "nobody-limit"] {
            // Each from its own address, so only the count per username can stop them.
            for _ in 0..10 {
                let (_, body) = try_sign_in(&app, username, ANOTHER).await;
                assert_eq!(body["error"], "wrong_password", "{username}");
            }
            let (status, body) = try_sign_in(&app, username, PASSWORD).await;
            assert_eq!(status, StatusCode::TOO_MANY_REQUESTS, "{username}");
            assert_eq!(body["error"], "too_many_tries", "{username}");
        }

        // Someone guessing cannot keep her out: a recovery code works, and clears the count.
        let (state, _) = start(&app, None).await;
        let (status, body) = post(
            &app,
            "/v1/auth/password/recover",
            json!({"state": state, "code": ada.codes[0], "username": "ada-limit",
                   "password": ANOTHER}),
        )
        .await;
        assert_eq!(status, StatusCode::OK, "{body}");
        sign_in(&app, "ada-limit", ANOTHER).await;
    })
    .await;
}

#[tokio::test]
async fn one_address_gets_eight_tries_a_minute_and_can_still_recover() {
    run(|db| async move {
        let owner = first_owner(&db).await;
        let app = app(&db, "password").await;
        let ada = join_with_password(&app, &db, &owner, "ada-address").await;
        let (state, _) = start(&app, None).await;
        let address = "203.0.113.77";
        for n in 0..9 {
            let (status, body) = Call::new(Method::POST, "/v1/auth/password/login")
                .address(address)
                .json(json!({"state": state, "username": format!("guess-{n}"),
                             "password": PASSWORD}))
                .send(&app)
                .await;
            let expected = if n < 8 { "wrong_password" } else { "slow_down" };
            assert_eq!(body["error"], expected, "try {n}: {status}");
        }
        let (status, who) = Call::new(Method::POST, "/v1/auth/password/recover/peek")
            .address(address)
            .json(json!({"state": state, "code": ada.codes[0]}))
            .send(&app)
            .await;
        assert_eq!(status, StatusCode::OK, "{who}");
    })
    .await;
}

#[tokio::test]
async fn a_refused_signup_spends_no_invite_and_makes_nobody() {
    run(|db| async move {
        let owner = first_owner(&db).await;
        let app = app(&db, "passkey_or_password").await;
        join_with_password(&app, &db, &owner, "ada-taken").await;
        let users = count(&db, "SELECT count(*) FROM users").await;
        let invite = invite(&db, &owner).await;
        for (name, username, password, error) in [
            ("Bea", "Ada-Taken", PASSWORD, "username_taken"),
            ("Bea", "b", PASSWORD, "bad_username"),
            ("Bea", "bea@example.org", PASSWORD, "bad_username"),
            ("Bea", "bea", "short", "password_length"),
            ("Bea", "bea", "I am Bea of here", "password_has_username"),
            (" ", "bea", PASSWORD, "invalid"),
        ] {
            let (state, _) = start(&app, Some(&invite)).await;
            let (status, body) = post(
                &app,
                "/v1/auth/password/signup",
                json!({"state": state, "display_name": name, "username": username,
                       "password": password}),
            )
            .await;
            assert_eq!(status, StatusCode::BAD_REQUEST, "{error}");
            assert_eq!(body["error"], error);
        }
        // No invite, no account.
        let (state, _) = start(&app, None).await;
        let bea = |state: String| json!({"state": state, "display_name": "Bea", "username": "bea", "password": PASSWORD});
        let (_, body) = post(&app, "/v1/auth/password/signup", bea(state)).await;
        assert_eq!(body["error"], "no_invite");
        assert_eq!(count(&db, "SELECT count(*) FROM users").await, users);

        // The invite is still good.
        let (state, _) = start(&app, Some(&invite)).await;
        let (status, body) = post(&app, "/v1/auth/password/signup", bea(state)).await;
        assert_eq!(status, StatusCode::OK, "{body}");
    })
    .await;
}

#[tokio::test]
async fn two_people_after_one_username_leave_one_with_it() {
    run(|db| async move {
        let owner = first_owner(&db).await;
        let app = app(&db, "password").await;
        let users = count(&db, "SELECT count(*) FROM users").await;
        let mut states = Vec::new();
        for _ in 0..2 {
            let invite = invite(&db, &owner).await;
            states.push(start(&app, Some(&invite)).await.0);
        }
        let signup = |state: &str| {
            let body = json!({"state": state, "display_name": "Twin", "username": "twin",
                              "password": PASSWORD});
            post(&app, "/v1/auth/password/signup", body)
        };
        let ((one, a), (two, b)) = tokio::join!(signup(&states[0]), signup(&states[1]));
        let taken = json!({"error": "username_taken"});
        assert!(
            (one == StatusCode::OK && b == taken) || (two == StatusCode::OK && a == taken),
            "{one} {two}"
        );
        assert_eq!(count(&db, "SELECT count(*) FROM users").await, users + 1);
    })
    .await;
}

#[tokio::test]
async fn a_claim_link_sets_a_first_password_and_a_later_one_replaces_it() {
    run(|db| async move {
        let owner = first_owner(&db).await;
        let app = app(&db, "passkey_or_password").await;
        // Someone who joined through a provider and has nothing built in.
        let (grace, open) = join(&db, &owner, "grace@tinyserver.test", "member").await;
        let claim = |token: &str, password: &str| {
            let body = json!({"token": token, "username": "grace-claims", "password": password});
            post(&app, "/v1/auth/password/claim", body)
        };
        let link = db::mint_claim(&db.owner, &grace.user_id, 14)
            .await
            .expect("link");
        // A refusal leaves the link good.
        let (_, body) = claim(&link, "short").await;
        assert_eq!(body["error"], "password_length");
        let (status, first) = claim(&link, PASSWORD).await;
        assert_eq!(status, StatusCode::OK, "{first}");
        assert_eq!(codes(&first).len(), 10);
        // Once.
        let (_, body) = claim(&link, ANOTHER).await;
        assert_eq!(body["error"], "invalid_link");
        // A first password ends no session, and it is the same account.
        assert!(session_works(&app, &open).await);
        let (token, user_id) = sign_in(&app, "grace-claims", PASSWORD).await;
        assert_eq!(user_id, grace.user_id);

        // A reset link: the page knows the username, the new password ends the old sessions, and
        // the recovery codes stay.
        let reset = db::mint_claim(&db.owner, &grace.user_id, 14)
            .await
            .expect("link");
        let (_, who) = post(&app, "/v1/auth/passkey/claim/peek", json!({"token": reset})).await;
        assert_eq!(who["username"], "grace-claims", "{who}");
        let (status, again) = claim(&reset, ANOTHER).await;
        assert_eq!(status, StatusCode::OK, "{again}");
        assert_eq!(again["codes"], Value::Null);
        assert!(!session_works(&app, &token).await);
        assert!(!session_works(&app, &open).await);
        let (_, body) = try_sign_in(&app, "grace-claims", PASSWORD).await;
        assert_eq!(body["error"], "wrong_password");
        sign_in(&app, "grace-claims", ANOTHER).await;
        for action in ["password.add", "password.change"] {
            let sql = format!("SELECT count(*) FROM audit_log WHERE action = '{action}'");
            assert_eq!(count(&db, &sql).await, 1, "{action}");
        }
    })
    .await;
}

#[tokio::test]
async fn a_recovery_code_names_the_account_and_sets_a_new_password_once() {
    run(|db| async move {
        let owner = first_owner(&db).await;
        let app = app(&db, "password").await;
        let ada = join_with_password(&app, &db, &owner, "ada-recovers").await;
        // A link someone made while they knew the old password.
        let link = db::mint_claim(&db.owner, &ada.user_id, 1)
            .await
            .expect("link");
        let (state, _) = start(&app, None).await;
        let (status, who) = post(
            &app,
            "/v1/auth/password/recover/peek",
            json!({"state": state, "code": ada.codes[0].to_lowercase()}),
        )
        .await;
        assert_eq!(status, StatusCode::OK, "{who}");
        assert_eq!(
            who,
            json!({"name": "Ada Lovelace", "username": "ada-recovers"})
        );
        let (status, done) = post(
            &app,
            "/v1/auth/password/recover",
            json!({"state": state, "code": ada.codes[0], "username": "ada-renamed",
                   "password": ANOTHER}),
        )
        .await;
        assert_eq!(status, StatusCode::OK, "{done}");
        assert_eq!(done["codes_left"], 9);
        let (status, sent) = post(
            &app,
            "/v1/auth/passkey/continue",
            json!({"state": state, "cont": done["cont"]}),
        )
        .await;
        assert_eq!(status, StatusCode::OK, "{sent}");
        let (token, user_id) = redeem(&app, sent["redirect"].as_str().expect("redirect")).await;
        assert_eq!(user_id, ada.user_id);
        assert!(session_works(&app, &token).await);
        // Whoever was signed in with the old password is out.
        assert!(!session_works(&app, &ada.token).await);
        sign_in(&app, "ada-renamed", ANOTHER).await;
        let (_, body) = try_sign_in(&app, "ada-recovers", PASSWORD).await;
        assert_eq!(body["error"], "wrong_password");

        let (_, body) = post(
            &app,
            "/v1/auth/password/claim",
            json!({"token": link, "username": "not-ada", "password": PASSWORD}),
        )
        .await;
        assert_eq!(body["error"], "invalid_link");

        // The code is spent, and a made-up one was never good.
        for code in [
            ada.codes[0].as_str(),
            "00000-00000-00000-00000-00000",
            "nonsense",
        ] {
            let (state, _) = start(&app, None).await;
            let (_, body) = post(
                &app,
                "/v1/auth/password/recover/peek",
                json!({"state": state, "code": code}),
            )
            .await;
            assert_eq!(body["error"], "invalid_code");
        }
    })
    .await;
}

#[tokio::test]
async fn one_account_may_have_a_passkey_and_a_password() {
    run(|db| async move {
        let owner = first_owner(&db).await;
        let app = app(&db, "passkey_or_password").await;
        let mut device = Device::new();
        let invite = invite(&db, &owner).await;
        let ada = sign_up(&app, &db, &mut device, &invite, "Ada").await;
        // From Tiny, right after signing in: a link for herself.
        let (status, link) = Call::new(Method::POST, "/v1/me/passkeys/link")
            .token(&ada.token)
            .send(&app)
            .await;
        assert_eq!(status, StatusCode::OK, "{link}");
        let (_, token) = link["url"]
            .as_str()
            .and_then(|url| url.split_once('#'))
            .expect("token");
        let (status, body) = post(
            &app,
            "/v1/auth/password/claim",
            json!({"token": token, "username": "ada-both", "password": PASSWORD}),
        )
        .await;
        assert_eq!(status, StatusCode::OK, "{body}");
        // Her recovery codes stay hers.
        assert_eq!(body["codes"], Value::Null);
        assert_eq!(sign_in(&app, "ada-both", PASSWORD).await.1, ada.user_id);
        assert_eq!(
            count(&db, "SELECT count(*) FROM passkey_credentials").await,
            1
        );

        // With no codes left, her only passkey can go while the server takes her password.
        sqlx::query("DELETE FROM passkey_recovery_codes")
            .execute(&db.owner)
            .await
            .expect("no codes");
        let id: String = sqlx::query_scalar("SELECT id::text FROM passkey_credentials")
            .fetch_one(&db.owner)
            .await
            .expect("passkey");
        let (token, _) = sign_in(&app, "ada-both", PASSWORD).await;
        for (methods, left) in [("passkey", 1), ("passkey_or_password", 0)] {
            choose(&db, methods).await;
            Call::new(Method::DELETE, &format!("/v1/me/passkeys/{id}"))
                .token(&token)
                .send(&app)
                .await;
            assert_eq!(
                count(&db, "SELECT count(*) FROM passkey_credentials").await,
                left,
                "{methods}"
            );
        }
    })
    .await;
}

#[tokio::test]
async fn an_old_session_cannot_make_a_link_that_replaces_a_password() {
    run(|db| async move {
        let owner = first_owner(&db).await;
        let app = app(&db, "password").await;
        let ada = join_with_password(&app, &db, &owner, "ada-old").await;
        sqlx::query("UPDATE sessions SET created_at = now() - interval '1 hour'")
            .execute(&db.owner)
            .await
            .expect("aged");
        let (status, body) = Call::new(Method::POST, "/v1/me/passkeys/link")
            .token(&ada.token)
            .send(&app)
            .await;
        assert_eq!(status, StatusCode::FORBIDDEN);
        assert_eq!(body["error"], "recent_sign_in_required");
    })
    .await;
}

#[tokio::test]
async fn each_choice_takes_only_its_own_ways_and_shows_only_them() {
    run(|db| async move {
        let owner = first_owner(&db).await;
        let app = app(&db, "passkey_or_password").await;
        let mut device = Device::new();
        let ada = {
            let invite = invite(&db, &owner).await;
            sign_up(&app, &db, &mut device, &invite, "Ada").await
        };
        let invited = invite(&db, &owner).await;
        for (methods, passkey, password, name) in [
            ("passkey", true, false, "Passkey"),
            ("passkey_or_password", true, true, "passkey or password"),
            ("password", false, true, "username and password"),
            // Chosen before the provider was taken away.
            ("provider", true, false, "Passkey"),
            ("any", true, false, "Passkey"),
        ] {
            choose(&db, methods).await;
            let (_, config) = Call::new(Method::GET, "/v1/auth/config").send(&app).await;
            assert_eq!(config["provider_name"], name, "{methods}");
            assert_eq!(
                config["providers"],
                json!([{"id": "passkey", "name": name}]),
                "{methods}"
            );

            let (state, _) = start(&app, None).await;
            let (new, _) = start(&app, Some(&invited)).await;
            let link = db::mint_claim(&db.owner, &ada.user_id, 14)
                .await
                .expect("link");
            for (path, body) in [
                ("login/begin", json!({"state": state})),
                ("signup/begin", json!({"state": new, "display_name": "Bea"})),
                (
                    "recover/begin",
                    json!({"state": state, "code": ada.codes[0]}),
                ),
                ("claim/begin", json!({"token": link})),
            ] {
                let (status, body) = post(&app, &format!("/v1/auth/passkey/{path}"), body).await;
                if passkey {
                    assert_eq!(status, StatusCode::OK, "{methods} {path}: {body}");
                } else {
                    assert_eq!(body["error"], "passkeys_off", "{methods} {path}");
                }
            }
            for path in ["login", "signup", "recover", "recover/peek", "claim"] {
                let (_, body) = post(&app, &format!("/v1/auth/password/{path}"), json!({})).await;
                assert_eq!(
                    body["error"] == "passwords_off",
                    !password,
                    "{methods} {path}"
                );
            }

            let signin = page(&app, &format!("/signin?state={state}")).await;
            let joining = page(&app, &format!("/signin?state={new}")).await;
            let claiming = page(&app, "/claim").await;
            for (html, id, shown) in [
                (&signin, "login", passkey),
                (&joining, "signup", passkey),
                (&claiming, "claim-passkey", passkey),
                (&signin, "password-login", password),
                (&joining, "password-signup", password),
                (&claiming, "claim", password),
                (&signin, "recovery", password),
                (&signin, "recovery-passkey", passkey && password),
            ] {
                assert_eq!(
                    html.contains(&format!("id=\"{id}\"")),
                    shown,
                    "{methods} {id}"
                );
            }
        }
    })
    .await;
}

#[tokio::test]
async fn the_owner_sets_how_long_and_complex_a_new_password_is() {
    run(|db| async move {
        let owner = first_owner(&db).await;
        let app = app(&db, "passkey_or_password").await;
        let ada = join_with_password(&app, &db, &owner, "ada-rules").await;
        let owner_token = session(&db, &owner.user_id).await;
        let setup = |method: Method, token: String, body: Value| {
            let app = app.clone();
            async move {
                Call::new(method, "/v1/setup")
                    .token(&token)
                    .json(body)
                    .send(&app)
                    .await
            }
        };
        let rules = |min_length: i32| {
            json!({"password_rules": {
                "min_length": min_length, "mixed_case": true, "number": true, "symbol": true}})
        };

        // As every server starts.
        let (_, body) = setup(Method::GET, owner_token.clone(), json!({})).await;
        assert_eq!(
            body["password_rules"],
            json!({"min_length": 12, "mixed_case": false, "number": false, "symbol": false})
        );
        assert!(page(&app, "/claim")
            .await
            .contains("Use at least 12 characters."));

        // Only an owner, and only a length that can be asked for.
        let (status, _) = setup(Method::PUT, ada.token.clone(), rules(16)).await;
        assert_eq!(status, StatusCode::FORBIDDEN);
        for bad in [
            rules(7),
            rules(65),
            json!({"password_rules": {"min_length": 16}}),
        ] {
            let (status, _) = setup(Method::PUT, owner_token.clone(), bad).await;
            assert_eq!(status, StatusCode::BAD_REQUEST);
        }

        let (status, body) = setup(Method::PUT, owner_token.clone(), rules(16)).await;
        assert_eq!(status, StatusCode::OK, "{body}");
        assert_eq!(body["settings"]["password_rules"]["min_length"], 16);
        // It is not the owner's answer to setup, and it is in the audit log.
        assert_eq!(body["settings"]["setup_completed_at"], Value::Null);
        let audited = "SELECT count(*) FROM audit_log WHERE action = 'setup.password_rules'
                       AND detail->>'min_length' = '16'";
        assert_eq!(count(&db, audited).await, 1);

        // The password from before still signs in.
        sign_in(&app, "ada-rules", PASSWORD).await;

        // Whoever picks one now is told the rules, and held to them.
        let invite = invite(&db, &owner).await;
        let (state, _) = start(&app, Some(&invite)).await;
        let html = page(&app, &format!("/signin?state={state}")).await;
        let needs = "at least 16 characters, with upper and lower case letters, a number and a \
                     symbol";
        assert!(html.contains(&format!("Use {needs}.")), "{html}");
        assert!(html.contains("data-min=\"16\""), "{html}");
        for (password, error) in [
            ("Kettle 7 short", Some("password_length")),
            ("seven copper kettles", Some("password_complexity")),
            ("Seven copper kettles", Some("password_complexity")),
            ("SevenCopperKettles7", Some("password_complexity")),
            ("Seven copper kettles 7", None),
        ] {
            let (status, body) = post(
                &app,
                "/v1/auth/password/signup",
                json!({"state": state, "display_name": "Bea", "username": "bea-rules",
                       "password": password}),
            )
            .await;
            match error {
                Some(error) => assert_eq!(body["error"], error, "{password}"),
                None => assert_eq!(status, StatusCode::OK, "{body}"),
            }
        }
    })
    .await;
}

#[tokio::test]
async fn links_sent_before_the_pages_moved_still_open() {
    run(|db| async move {
        let owner = first_owner(&db).await;
        let app = app(&db, "passkey_or_password").await;
        let (state, path) = start(&app, None).await;
        assert_eq!(path, "/signin");
        for (old, new) in [
            ("/v1/auth/passkey/claim".to_string(), "/claim".to_string()),
            (
                format!("/v1/auth/passkey?state={state}"),
                format!("/signin?state={state}"),
            ),
        ] {
            assert_eq!(page(&app, &old).await, page(&app, &new).await, "{old}");
        }
        let token = session(&db, &owner.user_id).await;
        let (status, body) = Call::new(Method::POST, "/v1/setup/claim-links")
            .token(&token)
            .json(json!({"user_ids": [owner.user_id]}))
            .send(&app)
            .await;
        assert_eq!(status, StatusCode::OK, "{body}");
        let url = body["links"][0]["url"].as_str().expect("url");
        note(url.split('#').nth(1).expect("token"));
        assert!(url.starts_with(&format!("{ORIGIN}/claim#")), "{url}");
    })
    .await;
}

#[tokio::test]
async fn a_banned_member_and_a_deleted_one_do_not_get_in() {
    run(|db| async move {
        let owner = first_owner(&db).await;
        let app = app(&db, "password").await;
        let ada = join_with_password(&app, &db, &owner, "ada-gone").await;
        let bea = join_with_password(&app, &db, &owner, "bea-gone").await;
        let owner_token = session(&db, &owner.user_id).await;
        let (status, body) = Call::new(Method::POST, "/v1/bans")
            .token(&owner_token)
            .json(json!({"user_id": ada.user_id}))
            .send(&app)
            .await;
        assert!(status.is_success(), "{status} {body}");
        let (_, body) = try_sign_in(&app, "ada-gone", PASSWORD).await;
        assert!(
            body["redirect"]
                .as_str()
                .is_some_and(|url| url.contains("error=banned")),
            "{body}"
        );

        let (status, body) = Call::new(Method::DELETE, "/v1/me")
            .token(&bea.token)
            .json(json!({"confirm": "delete my account"}))
            .send(&app)
            .await;
        assert!(status.is_success(), "{status} {body}");
        let (_, body) = try_sign_in(&app, "bea-gone", PASSWORD).await;
        assert_eq!(body["error"], "wrong_password");
        // And someone else may have the name.
        join_with_password(&app, &db, &owner, "bea-gone").await;
    })
    .await;
}

#[tokio::test]
async fn the_owner_is_told_who_a_switch_locks_out_and_is_never_locked_out() {
    run(|db| async move {
        let owner = first_owner(&db).await;
        let app = app(&db, "passkey").await;
        let token = session(&db, &owner.user_id).await;
        join(&db, &owner, "grace@tinyserver.test", "member").await;
        let put = |body: Value| {
            Call::new(Method::PUT, "/v1/setup")
                .token(&token)
                .json(body)
                .send(&app)
        };
        // She has neither, so she would lock herself out either way, whatever she allows.
        for (methods, error) in [
            ("passkey_or_password", "owner_needs_passkey"),
            ("password", "owner_needs_password"),
        ] {
            let (status, body) =
                put(json!({"sign_in_methods": methods, "allow_lockout": true})).await;
            assert_eq!(status, StatusCode::CONFLICT, "{body}");
            assert_eq!(body["error"], error);
        }

        // With passwords let in, she sets one.
        choose(&db, "passkey_or_password").await;
        let link = db::mint_claim(&db.owner, &owner.user_id, 1)
            .await
            .expect("link");
        let (status, body) = post(
            &app,
            "/v1/auth/password/claim",
            json!({"token": link, "username": "owner-one", "password": PASSWORD}),
        )
        .await;
        assert_eq!(status, StatusCode::OK, "{body}");

        let (status, body) = put(json!({"sign_in_methods": "password"})).await;
        assert_eq!(status, StatusCode::CONFLICT);
        assert_eq!(
            body,
            json!({"error": "members_without_password", "count": 1})
        );
        let (_, body) = put(json!({"sign_in_methods": "passkey", "allow_lockout": true})).await;
        assert_eq!(body["error"], "owner_needs_passkey");
        let (status, body) =
            put(json!({"sign_in_methods": "password", "allow_lockout": true})).await;
        assert_eq!(status, StatusCode::OK, "{body}");
        assert_eq!(body["settings"]["sign_in_methods"], "password");
        // Back to either: Grace still has neither, and the owner is told so.
        let (_, body) = put(json!({"sign_in_methods": "passkey_or_password"})).await;
        assert_eq!(
            body,
            json!({"error": "members_without_passkey", "count": 1})
        );

        let (_, setup) = Call::new(Method::GET, "/v1/setup")
            .token(&token)
            .send(&app)
            .await;
        assert_eq!(setup["current"]["sign_in_methods"], "password");
        assert_eq!(setup["counts"]["owner_has_password"], true);
        assert_eq!(setup["counts"]["members_without_password"], 1);
        assert_eq!(setup["members"][0]["password"], false, "{setup}");

        // The choices that mean passkeys here, and the preset with one, would shut her out too.
        for body in [
            json!({"preset": "convenience", "allow_lockout": true}),
            json!({"sign_in_methods": "any", "allow_lockout": true}),
        ] {
            let (_, refused) = put(body.clone()).await;
            assert_eq!(refused["error"], "owner_needs_passkey", "{body}");
        }
        // And so would letting a provider in beside passkeys, on a server that has one, for an
        // owner with no account there.
        sqlx::query(
            "DELETE FROM user_identities
             WHERE user_id = $1::uuid AND issuer <> 'tinyserver:passkey'",
        )
        .bind(&owner.user_id)
        .execute(&db.owner)
        .await
        .expect("no provider account");
        let caller = db::Caller {
            user_id: owner.user_id.clone(),
            role: "owner".to_string(),
            scopes: Vec::new(),
        };
        let mut any = db::SetupChange {
            sign_in_methods: Some(db::SignInMethods::Any),
            ..Default::default()
        };
        any.allow_lockout = true;
        let switch = db::apply_setup(&db.runtime, &caller, &any, true).await;
        assert!(matches!(switch, Err(db::SetupError::OwnerNeedsPasskey)));

        // A passkey the server refuses is no way in; a good one is, and then Grace's provider
        // account counts for her.
        sqlx::query(
            "INSERT INTO passkey_credentials
                 (user_id, credential_id, passkey, backup_eligible, backup_state, label, flagged_at)
             VALUES ($1::uuid, decode(repeat('ab', 16), 'hex'), '{}', false, false, 'Key', now())",
        )
        .bind(&owner.user_id)
        .execute(&db.owner)
        .await
        .expect("flagged passkey");
        let switch = db::apply_setup(&db.runtime, &caller, &any, true).await;
        assert!(matches!(switch, Err(db::SetupError::OwnerNeedsPasskey)));
        sqlx::query("UPDATE passkey_credentials SET flagged_at = NULL")
            .execute(&db.owner)
            .await
            .expect("cleared");
        any.allow_lockout = false;
        db::apply_setup(&db.runtime, &caller, &any, true)
            .await
            .expect("nobody is shut out");
    })
    .await;
}

/// Everything this process logs, in one place.
#[derive(Clone, Default)]
struct Logs(std::sync::Arc<std::sync::Mutex<Vec<u8>>>);

impl std::io::Write for Logs {
    fn write(&mut self, bytes: &[u8]) -> std::io::Result<usize> {
        self.0
            .lock()
            .unwrap_or_else(|poison| poison.into_inner())
            .extend_from_slice(bytes);
        Ok(bytes.len())
    }

    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

#[tokio::test]
async fn no_username_password_or_code_reaches_the_logs() {
    let logs = Logs::default();
    let writer = logs.clone();
    tracing_subscriber::fmt()
        .with_env_filter("trace")
        .with_ansi(false)
        .with_writer(move || writer.clone())
        .try_init()
        .expect("the only subscriber in this file");
    run(|db| async move {
        let owner = first_owner(&db).await;
        let app = app(&db, "passkey_or_password").await;
        for secret in ["ada-logged", "nobody-logged", PASSWORD, ANOTHER] {
            note(secret);
        }
        let ada = join_with_password(&app, &db, &owner, "ada-logged").await;
        sign_in(&app, "ada-logged", PASSWORD).await;
        try_sign_in(&app, "ada-logged", ANOTHER).await;
        try_sign_in(&app, "nobody-logged", ANOTHER).await;
        let (state, _) = start(&app, None).await;
        let (status, _) = post(
            &app,
            "/v1/auth/password/recover",
            json!({"state": state, "code": ada.codes[0], "username": "ada-logged",
                   "password": ANOTHER}),
        )
        .await;
        assert_eq!(status, StatusCode::OK);
        let link = db::mint_claim(&db.owner, &ada.user_id, 14)
            .await
            .expect("link");
        note(&link);
        let (status, _) = post(
            &app,
            "/v1/auth/password/claim",
            json!({"token": link, "username": "ada-logged", "password": PASSWORD}),
        )
        .await;
        assert_eq!(status, StatusCode::OK);
    })
    .await;
    let bytes = logs
        .0
        .lock()
        .unwrap_or_else(|poison| poison.into_inner())
        .clone();
    let text = String::from_utf8_lossy(&bytes);
    if text.is_empty() {
        return; // No database: `run` said that it skipped.
    }
    for line in [
        "account made with a password",
        "signed in with a password",
        "password sign-in refused",
        "recovery code used to set a password",
        "password set on an existing account",
    ] {
        assert!(text.contains(line), "{line}");
    }
    let secrets = SECRETS
        .lock()
        .unwrap_or_else(|poison| poison.into_inner())
        .clone();
    for secret in secrets.iter().filter(|secret| secret.len() >= 8) {
        if let Some(line) = text.lines().find(|line| line.contains(secret.as_str())) {
            panic!("a log line holds a secret: {line}");
        }
    }
}

//! Built-in passkey sign-in (WebAuthn), for a community that has no identity provider of its own,
//! and the pages of the built-in sign-in, which also offer a password (`password.rs`) where the
//! owner allows one.
//!
//! A passkey is one more source of `(issuer, subject)`, beside OpenID Connect. Invites, bans,
//! roles, sessions and account deletion are the machinery `auth.rs` already runs; this module
//! only proves who is signing in and then hands the browser back to tinyclient exactly as the
//! OIDC callback does, so tinyclient needs no change.
//!
//! `POST /v1/auth/start` opens a pending sign-in as before and returns this page's address.
//! The page runs a ceremony: `begin` makes a challenge and keeps its state in Postgres under a
//! random id the page holds, `finish` spends that state (a challenge works once) and checks the
//! browser's answer with `webauthn-rs`. Nothing here implements WebAuthn or any cryptography.
//!
//! Stored about a person: the credential's public half, its counter and flags, and a label.
//! Never an address, a user agent, an email or a phone number. Recovery codes and claim links
//! are kept only as hashes, and no secret, challenge or credential id is ever logged.
//!
//! The pages are the only place that run script: one fixed inline script, named in the policy by
//! its hash, which loads nothing and talks only to this server.

use std::sync::{Arc, LazyLock};

use axum::extract::rejection::{JsonRejection, QueryRejection};
use axum::extract::{DefaultBodyLimit, Path, Query, State};
use axum::http::{header, HeaderMap, HeaderValue, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::routing::{get, patch, post};
use axum::{Extension, Json, Router};
use base64::engine::general_purpose::STANDARD;
use base64::Engine;
use db::{
    AuthError, Ceremony, Claim, NewCeremony, NewCredential, PasskeyAttach, PasskeyError,
    PendingPeek, PgPool, Recovery, Signup, CEREMONY_SECS, CONTINUE_SECS, PASSKEY_ISSUER,
    RECOVERY_CODES,
};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use sha2::{Digest, Sha256};
use url::Url;
use webauthn_rs::prelude::{
    CredentialID, DiscoverableAuthentication, Passkey, PasskeyRegistration, PublicKeyCredential,
    RegisterPublicKeyCredential, Uuid, Webauthn, WebauthnBuilder, WebauthnError,
};

use crate::auth::{
    client_url, effective, escape, expired, server_trouble, Outcome, STYLE, TINY_MARK_SVG, TOP_BAR,
};
use crate::community::{caller, lift, ApiError};
use crate::oidc::{ConfigError, SignIn};
use crate::operator::Operator;
use crate::session::bearer;

/// The provider id passkeys go by in `GET /v1/auth/config` and `POST /v1/auth/start`.
pub const PROVIDER_ID: &str = "passkey";

/// How recently someone must have signed in to add or remove a way of signing in.
const RECENT_SECS: i32 = 600;

/// A claim link made by the person themself, for another device of theirs.
const SELF_LINK_SECS: i32 = 3600;

/// The label a passkey gets when the person gave none.
const DEFAULT_LABEL: &str = "Passkey";

#[derive(Clone)]
pub struct Passkeys {
    webauthn: Arc<Webauthn>,
}

impl std::fmt::Debug for Passkeys {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Passkeys").finish_non_exhaustive()
    }
}

impl Passkeys {
    /// The relying party is the host of `public_url` unless `rp_id` names a domain above it. A
    /// passkey works only for the relying party it was made for, so changing either one later
    /// stops every passkey working: pick `rp_id` before anyone enrols.
    pub fn new(public_url: &str, rp_name: &str, rp_id: Option<&str>) -> Result<Self, ConfigError> {
        let origin = Url::parse(public_url)
            .map_err(|_| ConfigError::fatal("TINYSERVER_PUBLIC_URL is not a URL"))?;
        let host = origin
            .host_str()
            .ok_or_else(|| ConfigError::fatal("TINYSERVER_PUBLIC_URL has no host"))?
            .to_ascii_lowercase();
        let rp_id = match rp_id.map(|id| id.trim().trim_end_matches('.').to_ascii_lowercase()) {
            None => host,
            Some(id) if id.is_empty() => host,
            Some(id) => {
                // The WebAuthn rule: the host itself, or a registrable domain above it.
                let above = host.ends_with(&format!(".{id}")) && id.contains('.');
                if id != host && !above {
                    return Err(ConfigError::fatal(
                        "TINYSERVER_PASSKEY_RP_ID must be the host of TINYSERVER_PUBLIC_URL \
                         or a domain above it, such as example.org",
                    ));
                }
                id
            }
        };
        let webauthn = WebauthnBuilder::new(&rp_id, &origin)
            .map_err(|error| ConfigError::fatal(format!("passkey relying party: {error}")))?
            .rp_name(rp_name)
            .build()
            .map_err(|error| ConfigError::fatal(format!("passkey relying party: {error}")))?;
        Ok(Self {
            webauthn: Arc::new(webauthn),
        })
    }
}

/// The address of the sign-in page for the pending sign-in `state`.
pub(crate) fn page_url(public_url: &str, state: &str) -> String {
    let mut url = format!("{public_url}/signin");
    if let Ok(mut parsed) = Url::parse(&url) {
        parsed.query_pairs_mut().append_pair("state", state);
        url = parsed.to_string();
    }
    url
}

pub(crate) fn routes() -> Router<PgPool> {
    let flow = Router::new()
        .route("/signin", get(signin_page))
        .route("/claim", get(claim_page))
        .route("/", get(home_page))
        // The pages' addresses before servers took passwords. Links already sent out use them.
        .route("/v1/auth/passkey", get(signin_page))
        .route("/v1/auth/passkey/claim", get(claim_page))
        .route("/v1/auth/passkey/login/begin", post(login_begin))
        .route("/v1/auth/passkey/login/finish", post(login_finish))
        .route("/v1/auth/passkey/signup/begin", post(signup_begin))
        .route("/v1/auth/passkey/signup/finish", post(signup_finish))
        .route("/v1/auth/passkey/recover/begin", post(recover_begin))
        .route("/v1/auth/passkey/recover/finish", post(recover_finish))
        .route("/v1/auth/passkey/claim/peek", post(claim_peek))
        .route("/v1/auth/passkey/claim/begin", post(claim_begin))
        .route("/v1/auth/passkey/claim/finish", post(claim_finish))
        .route("/v1/auth/passkey/upgrade/begin", post(upgrade_begin))
        .route("/v1/auth/passkey/upgrade/finish", post(upgrade_finish))
        .route("/v1/auth/passkey/upgrade/continue", post(upgrade_continue))
        .route("/v1/auth/passkey/continue", post(continue_sign_in))
        // An attestation is a few KiB; the router's default is 8.
        .layer(DefaultBodyLimit::max(16 * 1024));
    let mine = Router::new()
        .route("/v1/me/passkeys", get(list_mine))
        .route(
            "/v1/me/passkeys/{id}",
            patch(rename_mine).delete(remove_mine),
        )
        .route("/v1/me/passkeys/link", post(link_mine))
        .route("/v1/me/recovery-codes", post(new_codes));
    flow.merge(mine)
}

// What the browser is sent and sends back.

#[derive(Serialize)]
struct Options {
    /// The id of the ceremony the browser holds until it calls `finish`.
    cid: String,
    options: Value,
}

#[derive(Serialize)]
pub(crate) struct Redirect {
    redirect: String,
}

#[derive(Serialize)]
pub(crate) struct Recorded {
    pub codes: Vec<String>,
    pub cont: String,
}

#[derive(Deserialize)]
struct StateBody {
    state: String,
}

#[derive(Deserialize)]
struct SignupBegin {
    state: String,
    display_name: String,
}

#[derive(Deserialize)]
struct LoginFinish {
    state: String,
    cid: String,
    credential: PublicKeyCredential,
}

#[derive(Deserialize)]
struct SignupFinish {
    state: String,
    cid: String,
    credential: RegisterPublicKeyCredential,
    label: Option<String>,
}

#[derive(Deserialize)]
struct RecoverBegin {
    state: String,
    code: String,
}

#[derive(Deserialize)]
struct RecoverFinish {
    state: String,
    cid: String,
    code: String,
    credential: RegisterPublicKeyCredential,
    label: Option<String>,
}

#[derive(Deserialize)]
struct TokenBody {
    token: String,
}

#[derive(Deserialize)]
struct ClaimFinish {
    token: String,
    cid: String,
    credential: RegisterPublicKeyCredential,
    label: Option<String>,
}

#[derive(Deserialize)]
struct ContinueBody {
    state: String,
    cont: String,
}

/// Why a call was refused, as the page reads it.
pub(crate) struct Failure {
    status: StatusCode,
    error: &'static str,
}

impl Failure {
    pub(crate) fn new(status: StatusCode, error: &'static str) -> Self {
        Self { status, error }
    }
}

#[derive(Serialize)]
struct ErrorBody {
    error: &'static str,
}

impl IntoResponse for Failure {
    fn into_response(self) -> Response {
        (self.status, Json(ErrorBody { error: self.error })).into_response()
    }
}

pub(crate) fn bad(error: &'static str) -> Failure {
    Failure {
        status: StatusCode::BAD_REQUEST,
        error,
    }
}

/// Signing in or up with a passkey is off when the owner chose another way. Checked before
/// anything is written.
async fn passkeys_allowed(pool: &PgPool, sign_in: &SignIn) -> Result<(), Failure> {
    let chosen = effective(pool, sign_in).await.map_err(|_| unavailable())?;
    if chosen.takes_passkey() {
        Ok(())
    } else {
        Err(bad("passkeys_off"))
    }
}

/// A recovery code or a claim link makes a passkey under every choice but passwords only: one
/// made while providers are the way in is ready for a switch.
async fn passkeys_makeable(pool: &PgPool, sign_in: &SignIn) -> Result<(), Failure> {
    let chosen = effective(pool, sign_in).await.map_err(|_| unavailable())?;
    if chosen == db::SignInMethods::Password {
        Err(bad("passkeys_off"))
    } else {
        Ok(())
    }
}

pub(crate) fn unavailable() -> Failure {
    Failure {
        status: StatusCode::INTERNAL_SERVER_ERROR,
        error: "unavailable",
    }
}

/// A database failure, as the page reads it. The cause is logged, never the data.
pub(crate) fn failed(error: PasskeyError) -> Failure {
    match error {
        PasskeyError::NotFound => bad("expired"),
        PasskeyError::Taken => bad("credential_taken"),
        PasskeyError::Busy => Failure {
            status: StatusCode::SERVICE_UNAVAILABLE,
            error: "busy",
        },
        PasskeyError::Refused | PasskeyError::Invalid => bad("invalid"),
        PasskeyError::Auth(AuthError::NotMember) => bad("invite_unusable"),
        PasskeyError::Auth(AuthError::Banned) => bad("banned"),
        PasskeyError::Auth(_) | PasskeyError::Database(_) => {
            tracing::warn!(%error, "passkey call failed");
            unavailable()
        }
    }
}

pub(crate) fn logged(error: impl std::fmt::Display, what: &'static str) -> Failure {
    tracing::warn!(%error, "{what}");
    unavailable()
}

/// 1 to `max` characters from the URL-safe base64 alphabet: what this server makes for a
/// sign-in state, a ceremony id and a claim token.
pub(crate) fn shaped(text: &str, max: usize) -> bool {
    (1..=max).contains(&text.len())
        && text
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_'))
}

pub(crate) fn display_name(text: &str) -> Option<String> {
    let name: String = text.trim().chars().filter(|c| !c.is_control()).collect();
    let name = name.trim().to_string();
    (1..=80).contains(&name.chars().count()).then_some(name)
}

fn label(text: Option<&str>) -> String {
    text.map(str::trim)
        .filter(|text| {
            !text.is_empty() && text.chars().count() <= 60 && !text.chars().any(char::is_control)
        })
        .unwrap_or(DEFAULT_LABEL)
        .to_string()
}

/// A random account id. Passkeys carry it as the user handle, so a sign-in can start with no
/// username: the browser offers the passkeys it has for this site and names the account.
pub(crate) fn new_subject() -> Uuid {
    let mut bytes = [0u8; 16];
    getrandom::fill(&mut bytes).expect("the OS random number generator failed");
    Uuid::from_bytes(bytes)
}

// The options the browser needs, with the two things the library leaves to the caller.

/// Registration options. The library asks for a resident key as "not required", and a hardware
/// key then makes a credential that cannot sign in without a username. This server has no
/// username to ask for, so the credential must be discoverable.
fn creation_options(options: &impl Serialize) -> Value {
    let mut value = serde_json::to_value(options).unwrap_or(Value::Null);
    if let Some(selection) = value
        .pointer_mut("/publicKey/authenticatorSelection")
        .and_then(Value::as_object_mut)
    {
        selection.insert("residentKey".to_string(), Value::from("required"));
        selection.insert("requireResidentKey".to_string(), Value::from(true));
    }
    value
}

/// Sign-in options. The library marks them for the browser's autofill (conditional mediation),
/// which only works behind an input field; this page asks with a button.
fn request_options(options: &impl Serialize) -> Value {
    let mut value = serde_json::to_value(options).unwrap_or(Value::Null);
    if let Some(object) = value.as_object_mut() {
        object.remove("mediation");
    }
    value
}

// Ceremony helpers.

pub(crate) async fn pending(pool: &PgPool, state: &str) -> Result<PendingPeek, Failure> {
    if !shaped(state, 256) {
        return Err(bad("expired"));
    }
    match db::peek_pending(pool, state).await {
        Ok(Some(pending)) => Ok(pending),
        Ok(None) => Err(bad("expired")),
        Err(error) => Err(logged(error, "pending sign-in not read")),
    }
}

async fn spend(
    pool: &PgPool,
    kind: &'static str,
    cid: &str,
    state: Option<&str>,
) -> Result<Ceremony, Failure> {
    if !shaped(cid, 128) {
        return Err(bad("expired"));
    }
    let ceremony = db::take_ceremony(pool, kind, cid)
        .await
        .map_err(failed)?
        .ok_or_else(|| bad("expired"))?;
    if state.is_some_and(|state| !ceremony.belongs_to(state)) {
        return Err(bad("expired"));
    }
    Ok(ceremony)
}

fn registration_state(ceremony: &Ceremony) -> Result<PasskeyRegistration, Failure> {
    ceremony
        .state
        .clone()
        .and_then(|state| serde_json::from_value(state).ok())
        .ok_or_else(|| bad("expired"))
}

/// What the library says about a registration, as the page reads it.
fn registration_failure(error: &WebauthnError) -> Failure {
    tracing::info!(%error, "passkey registration refused");
    bad("invalid")
}

/// The parts of a new credential the database keeps. The library's own serialisation is what
/// the next sign-in is checked against; the counter and flags are read back out of it.
struct Made {
    passkey: Passkey,
    json: Value,
}

impl Made {
    fn new(passkey: Passkey) -> Result<Self, Failure> {
        let json = serde_json::to_value(&passkey).map_err(|error| logged(error, "passkey"))?;
        Ok(Self { passkey, json })
    }

    fn flag(&self, name: &str) -> bool {
        self.json
            .pointer(&format!("/cred/{name}"))
            .and_then(Value::as_bool)
            .unwrap_or(false)
    }

    fn credential<'a>(&'a self, label: &'a str) -> NewCredential<'a> {
        NewCredential {
            credential_id: self.passkey.cred_id().as_ref(),
            passkey: &self.json,
            sign_count: self
                .json
                .pointer("/cred/counter")
                .and_then(Value::as_i64)
                .unwrap_or(0),
            backup_eligible: self.flag("backup_eligible"),
            backup_state: self.flag("backup_state"),
            label,
        }
    }
}

fn exclusions(ids: Vec<Vec<u8>>) -> Option<Vec<CredentialID>> {
    (!ids.is_empty()).then_some(ids)
}

/// Ends a sign-in: spends the pending state and sends tinyclient its one-time code, or the
/// reason it was refused, as the OIDC callback does. A suspended community signs a member in
/// and makes none: the invite is left out, so someone who is not a member is turned away.
/// `with` is what they proved it with, for the log.
pub(crate) async fn hand_back(
    pool: &PgPool,
    operator: &Operator,
    state: &str,
    subject: &str,
    with: &'static str,
) -> Result<Json<Redirect>, Failure> {
    let pending = db::take_pending(pool, state)
        .await
        .map_err(|error| logged(error, "pending sign-in not read"))?
        .ok_or_else(|| bad("expired"))?;
    let profile = db::Profile {
        issuer: PASSKEY_ISSUER.to_string(),
        subject: subject.to_string(),
        email: None,
        name: None,
        sid: None,
    };
    let to_client = |outcome: Outcome| {
        client_url(&pending.client_redirect, &pending.client_state, &outcome)
            .map(|redirect| Json(Redirect { redirect }))
            .ok_or_else(unavailable)
    };
    let invite = if operator.writes_allowed().await {
        pending.invite_hash.as_deref()
    } else {
        None
    };
    let signed_in = match db::sign_in(pool, &profile, invite, db::Groups::default()).await {
        Ok(signed_in) => signed_in,
        Err(AuthError::NotMember) => {
            tracing::info!("sign-in refused: not a member");
            return to_client(Outcome::Error("not_member"));
        }
        Err(AuthError::Banned) => {
            tracing::info!("sign-in refused: banned");
            return to_client(Outcome::Error("banned"));
        }
        Err(error) => {
            tracing::warn!(%error, "sign-in not recorded");
            return to_client(Outcome::Error("failed"));
        }
    };
    let code = db::issue_code(
        pool,
        &signed_in.user_id,
        &pending.client_challenge,
        PASSKEY_ISSUER,
        None,
    )
    .await
    .map_err(|error| logged(error, "one-time code not saved"))?;
    tracing::info!(
        user_id = %signed_in.user_id,
        role = %signed_in.role,
        joined = signed_in.joined,
        "signed in with {with}"
    );
    to_client(Outcome::Code(code))
}

// Sign-in.

async fn login_begin(
    State(pool): State<PgPool>,
    Extension(sign_in): Extension<SignIn>,
    body: Result<Json<StateBody>, JsonRejection>,
) -> Result<Json<Options>, Failure> {
    let passkeys = sign_in.passkeys();
    passkeys_allowed(&pool, &sign_in).await?;
    let Json(body) = body.map_err(|_| bad("invalid"))?;
    pending(&pool, &body.state).await?;
    let (challenge, state) = passkeys
        .webauthn
        .start_discoverable_authentication()
        .map_err(|error| logged(error, "passkey challenge"))?;
    let state_json =
        serde_json::to_value(&state).map_err(|error| logged(error, "passkey state"))?;
    let cid = db::random_id();
    db::begin_ceremony(
        &pool,
        &NewCeremony {
            kind: "login",
            id: &cid,
            state: Some(&state_json),
            user: None,
            subject: None,
            pending: Some(&body.state),
            display_name: None,
            secret: None,
            ttl_secs: CEREMONY_SECS,
        },
    )
    .await
    .map_err(failed)?;
    Ok(Json(Options {
        cid,
        options: request_options(&challenge),
    }))
}

async fn login_finish(
    State(pool): State<PgPool>,
    Extension(sign_in): Extension<SignIn>,
    Extension(operator): Extension<Operator>,
    body: Result<Json<LoginFinish>, JsonRejection>,
) -> Result<Json<Redirect>, Failure> {
    let passkeys = sign_in.passkeys();
    passkeys_allowed(&pool, &sign_in).await?;
    let Json(body) = body.map_err(|_| bad("invalid"))?;
    let ceremony = spend(&pool, "login", &body.cid, Some(&body.state)).await?;
    let state: DiscoverableAuthentication = ceremony
        .state
        .and_then(|state| serde_json::from_value(state).ok())
        .ok_or_else(|| bad("expired"))?;
    let (handle, credential_id) = passkeys
        .webauthn
        .identify_discoverable_authentication(&body.credential)
        .map_err(|_| bad("invalid"))?;
    let found = db::find_credential(&pool, credential_id)
        .await
        .map_err(failed)?
        .ok_or_else(|| bad("invalid"))?;
    // The user handle the authenticator holds must be the account this credential belongs to.
    if found.subject != handle.to_string() {
        tracing::warn!("passkey refused: user handle does not match its account");
        return Err(bad("invalid"));
    }
    if found.flagged {
        return Err(bad("flagged"));
    }
    let mut passkey: Passkey =
        serde_json::from_value(found.passkey.clone()).map_err(|error| logged(error, "passkey"))?;
    let result = match passkeys.webauthn.finish_discoverable_authentication_v2(
        &body.credential,
        state,
        &passkey,
    ) {
        Ok(result) => result,
        Err(WebauthnError::CredentialPossibleCompromise) => {
            // A valid signature, with a counter that did not go up: possibly a cloned
            // authenticator. It is turned off until its owner removes it.
            tracing::warn!(user_id = %found.user_id, "passkey flagged: its counter went back");
            db::flag_credential(&pool, &found.id)
                .await
                .map_err(failed)?;
            return Err(bad("flagged"));
        }
        Err(error) => {
            tracing::info!(%error, "passkey assertion refused");
            return Err(bad("invalid"));
        }
    };
    passkey.update_credential(&result);
    let json = serde_json::to_value(&passkey).map_err(|error| logged(error, "passkey"))?;
    db::record_use(
        &pool,
        &found.id,
        &json,
        i64::from(result.counter()),
        result.backup_eligible(),
        result.backup_state(),
    )
    .await
    .map_err(failed)?;
    hand_back(&pool, &operator, &body.state, &found.subject, "a passkey").await
}

// Sign-up with an invite.

async fn signup_begin(
    State(pool): State<PgPool>,
    Extension(sign_in): Extension<SignIn>,
    body: Result<Json<SignupBegin>, JsonRejection>,
) -> Result<Json<Options>, Failure> {
    let passkeys = sign_in.passkeys();
    passkeys_allowed(&pool, &sign_in).await?;
    let Json(body) = body.map_err(|_| bad("invalid"))?;
    let pending = pending(&pool, &body.state).await?;
    let Some(invite_hash) = pending.invite_hash else {
        return Err(bad("no_invite"));
    };
    if !db::invite_usable(&pool, &invite_hash)
        .await
        .map_err(|error| logged(error, "invite not read"))?
    {
        return Err(bad("invite_unusable"));
    }
    let name = display_name(&body.display_name).ok_or_else(|| bad("invalid"))?;
    let subject = new_subject();
    let (challenge, registration) = passkeys
        .webauthn
        .start_passkey_registration(subject, &name, &name, None)
        .map_err(|error| logged(error, "passkey challenge"))?;
    let state_json =
        serde_json::to_value(&registration).map_err(|error| logged(error, "passkey state"))?;
    let cid = db::random_id();
    db::begin_ceremony(
        &pool,
        &NewCeremony {
            kind: "signup",
            id: &cid,
            state: Some(&state_json),
            user: None,
            subject: Some(&subject.to_string()),
            pending: Some(&body.state),
            display_name: Some(&name),
            secret: None,
            ttl_secs: CEREMONY_SECS,
        },
    )
    .await
    .map_err(failed)?;
    Ok(Json(Options {
        cid,
        options: creation_options(&challenge),
    }))
}

async fn signup_finish(
    State(pool): State<PgPool>,
    Extension(sign_in): Extension<SignIn>,
    body: Result<Json<SignupFinish>, JsonRejection>,
) -> Result<Json<Recorded>, Failure> {
    let passkeys = sign_in.passkeys();
    passkeys_allowed(&pool, &sign_in).await?;
    let Json(body) = body.map_err(|_| bad("invalid"))?;
    let ceremony = spend(&pool, "signup", &body.cid, Some(&body.state)).await?;
    let (Some(subject), Some(name)) = (ceremony.subject.clone(), ceremony.display_name.clone())
    else {
        return Err(bad("expired"));
    };
    let registration = registration_state(&ceremony)?;
    let made = Made::new(
        passkeys
            .webauthn
            .finish_passkey_registration(&body.credential, &registration)
            .map_err(|error| registration_failure(&error))?,
    )?;
    let pending = pending(&pool, &body.state).await?;
    let invite_hash = pending.invite_hash.ok_or_else(|| bad("no_invite"))?;
    let codes = db::new_recovery_codes(RECOVERY_CODES);
    let label = label(body.label.as_deref());
    let signed_in = db::signup(
        &pool,
        &Signup {
            subject: &subject,
            display_name: &name,
            invite_hash: &invite_hash,
            credential: &made.credential(&label),
            codes: &codes,
        },
    )
    .await
    .map_err(failed)?;
    tracing::info!(user_id = %signed_in.user_id, "account made with a passkey");
    let cont = db::random_id();
    db::begin_continue(&pool, &cont, &signed_in.user_id, &subject, &body.state)
        .await
        .map_err(failed)?;
    Ok(Json(Recorded { codes, cont }))
}

/// The step after a passkey is made, or a password set, and the recovery codes are shown:
/// tinyclient gets its code.
async fn continue_sign_in(
    State(pool): State<PgPool>,
    Extension(operator): Extension<Operator>,
    body: Result<Json<ContinueBody>, JsonRejection>,
) -> Result<Json<Redirect>, Failure> {
    let Json(body) = body.map_err(|_| bad("invalid"))?;
    let ceremony = spend(&pool, "continue", &body.cont, Some(&body.state)).await?;
    let subject = ceremony.subject.ok_or_else(|| bad("expired"))?;
    hand_back(
        &pool,
        &operator,
        &body.state,
        &subject,
        "what they just set up",
    )
    .await
}

// A recovery code, when every passkey is lost.

async fn recover_begin(
    State(pool): State<PgPool>,
    Extension(sign_in): Extension<SignIn>,
    body: Result<Json<RecoverBegin>, JsonRejection>,
) -> Result<Json<Options>, Failure> {
    let passkeys = sign_in.passkeys();
    passkeys_makeable(&pool, &sign_in).await?;
    let Json(body) = body.map_err(|_| bad("invalid"))?;
    pending(&pool, &body.state).await?;
    let hash = db::recovery_hash(&body.code).ok_or_else(|| bad("invalid_code"))?;
    let user = db::recovery_owner(&pool, &hash)
        .await
        .map_err(failed)?
        .ok_or_else(|| bad("invalid_code"))?;
    let subject = db::subject_of(&pool, &user)
        .await
        .map_err(failed)?
        .ok_or_else(|| bad("invalid_code"))?;
    let handle = Uuid::parse_str(&subject).map_err(|error| logged(error, "passkey subject"))?;
    let name = db::display_name_of(&pool, &user)
        .await
        .map_err(failed)?
        .ok_or_else(|| bad("invalid_code"))?;
    let existing = db::credential_ids_of(&pool, &user).await.map_err(failed)?;
    let (challenge, registration) = passkeys
        .webauthn
        .start_passkey_registration(handle, &name, &name, exclusions(existing))
        .map_err(|error| logged(error, "passkey challenge"))?;
    let state_json =
        serde_json::to_value(&registration).map_err(|error| logged(error, "passkey state"))?;
    let cid = db::random_id();
    db::begin_ceremony(
        &pool,
        &NewCeremony {
            kind: "recover",
            id: &cid,
            state: Some(&state_json),
            user: Some(&user),
            subject: Some(&subject),
            pending: Some(&body.state),
            display_name: None,
            secret: Some(&hash),
            ttl_secs: CEREMONY_SECS,
        },
    )
    .await
    .map_err(failed)?;
    Ok(Json(Options {
        cid,
        options: creation_options(&challenge),
    }))
}

#[derive(Serialize)]
pub(crate) struct Recovered {
    pub codes_left: i32,
    pub cont: String,
}

async fn recover_finish(
    State(pool): State<PgPool>,
    Extension(sign_in): Extension<SignIn>,
    body: Result<Json<RecoverFinish>, JsonRejection>,
) -> Result<Json<Recovered>, Failure> {
    let passkeys = sign_in.passkeys();
    passkeys_makeable(&pool, &sign_in).await?;
    let Json(body) = body.map_err(|_| bad("invalid"))?;
    let ceremony = spend(&pool, "recover", &body.cid, Some(&body.state)).await?;
    let hash = db::recovery_hash(&body.code).ok_or_else(|| bad("invalid_code"))?;
    // The finishing call must carry the code the beginning one did.
    if !ceremony.has_secret(&hash) {
        return Err(bad("invalid_code"));
    }
    let (Some(user), Some(subject)) = (ceremony.user_id.clone(), ceremony.subject.clone()) else {
        return Err(bad("expired"));
    };
    let registration = registration_state(&ceremony)?;
    let made = Made::new(
        passkeys
            .webauthn
            .finish_passkey_registration(&body.credential, &registration)
            .map_err(|error| registration_failure(&error))?,
    )?;
    let label = label(body.label.as_deref());
    let codes_left = db::recover(
        &pool,
        &Recovery {
            code_hash: &hash,
            user_id: &user,
            subject: &subject,
            credential: &made.credential(&label),
        },
    )
    .await
    .map_err(|error| match error {
        // Spent by another try while this one was at the authenticator.
        PasskeyError::NotFound => bad("invalid_code"),
        other => failed(other),
    })?;
    tracing::info!(user_id = %user, codes_left, "recovery code used");
    let cont = db::random_id();
    db::begin_continue(&pool, &cont, &user, &subject, &body.state)
        .await
        .map_err(failed)?;
    Ok(Json(Recovered { codes_left, cont }))
}

// A claim link: an existing member's passkey, on their existing account.

#[derive(Serialize)]
struct Who {
    name: String,
    /// What they sign in with, when they have a password.
    username: Option<String>,
    /// The server's own name and icon, so the page can say which community this is for.
    server: String,
    icon: Option<String>,
}

async fn claim_peek(
    State(pool): State<PgPool>,
    body: Result<Json<TokenBody>, JsonRejection>,
) -> Result<Json<Who>, Failure> {
    let Json(body) = body.map_err(|_| bad("invalid_link"))?;
    if !shaped(&body.token, 128) {
        return Err(bad("invalid_link"));
    }
    let (user, name) = db::peek_claim(&pool, &body.token)
        .await
        .map_err(failed)?
        .ok_or_else(|| bad("invalid_link"))?;
    let username = db::username_of(&pool, &user).await.map_err(failed)?;
    let face = db::server_face(&pool)
        .await
        .map_err(|error| failed(error.into()))?;
    let icon = face.icon.map(|(content_type, bytes)| {
        format!("data:{content_type};base64,{}", STANDARD.encode(bytes))
    });
    Ok(Json(Who {
        name,
        username,
        server: face.name,
        icon,
    }))
}

async fn claim_begin(
    State(pool): State<PgPool>,
    Extension(sign_in): Extension<SignIn>,
    body: Result<Json<TokenBody>, JsonRejection>,
) -> Result<Json<Options>, Failure> {
    let passkeys = sign_in.passkeys();
    passkeys_makeable(&pool, &sign_in).await?;
    let Json(body) = body.map_err(|_| bad("invalid_link"))?;
    if !shaped(&body.token, 128) {
        return Err(bad("invalid_link"));
    }
    let (user, name) = db::peek_claim(&pool, &body.token)
        .await
        .map_err(failed)?
        .ok_or_else(|| bad("invalid_link"))?;
    // A member who already has a passkey identity keeps it: a second passkey, same account.
    let subject = match db::subject_of(&pool, &user).await.map_err(failed)? {
        Some(subject) => subject,
        None => new_subject().to_string(),
    };
    let handle = Uuid::parse_str(&subject).map_err(|error| logged(error, "passkey subject"))?;
    let existing = db::credential_ids_of(&pool, &user).await.map_err(failed)?;
    let (challenge, registration) = passkeys
        .webauthn
        .start_passkey_registration(handle, &name, &name, exclusions(existing))
        .map_err(|error| logged(error, "passkey challenge"))?;
    let state_json =
        serde_json::to_value(&registration).map_err(|error| logged(error, "passkey state"))?;
    let cid = db::random_id();
    let secret = db::claim_hash(&body.token);
    db::begin_ceremony(
        &pool,
        &NewCeremony {
            kind: "claim",
            id: &cid,
            state: Some(&state_json),
            user: Some(&user),
            subject: Some(&subject),
            pending: None,
            display_name: None,
            secret: Some(&secret),
            ttl_secs: CEREMONY_SECS,
        },
    )
    .await
    .map_err(failed)?;
    Ok(Json(Options {
        cid,
        options: creation_options(&challenge),
    }))
}

#[derive(Serialize)]
pub(crate) struct Claimed {
    /// Recovery codes, when the member had none. Shown once.
    pub codes: Option<Vec<String>>,
}

async fn claim_finish(
    State(pool): State<PgPool>,
    Extension(sign_in): Extension<SignIn>,
    body: Result<Json<ClaimFinish>, JsonRejection>,
) -> Result<Json<Claimed>, Failure> {
    let passkeys = sign_in.passkeys();
    passkeys_makeable(&pool, &sign_in).await?;
    let Json(body) = body.map_err(|_| bad("invalid"))?;
    let ceremony = spend(&pool, "claim", &body.cid, None).await?;
    if !shaped(&body.token, 128) || !ceremony.has_secret(&db::claim_hash(&body.token)) {
        return Err(bad("invalid_link"));
    }
    let (Some(user), Some(subject)) = (ceremony.user_id.clone(), ceremony.subject.clone()) else {
        return Err(bad("expired"));
    };
    let registration = registration_state(&ceremony)?;
    let made = Made::new(
        passkeys
            .webauthn
            .finish_passkey_registration(&body.credential, &registration)
            .map_err(|error| registration_failure(&error))?,
    )?;
    let codes = db::new_recovery_codes(RECOVERY_CODES);
    let label = label(body.label.as_deref());
    let seeded = db::claim(
        &pool,
        &Claim {
            token: &body.token,
            user_id: &user,
            subject: &subject,
            credential: &made.credential(&label),
            codes: &codes,
        },
    )
    .await
    .map_err(|error| match error {
        PasskeyError::NotFound => bad("invalid_link"),
        other => failed(other),
    })?;
    tracing::info!(user_id = %user, "passkey claimed on an existing account");
    Ok(Json(Claimed {
        codes: seeded.then_some(codes),
    }))
}

// Seamless OIDC-to-passkey upgrade right inside the provider sign-in callback.

#[derive(Serialize, Deserialize)]
pub(crate) struct UpgradeContext {
    pub client_redirect: String,
    pub client_state: String,
    pub client_challenge: String,
    pub issuer: String,
    pub sid: Option<String>,
}

/// Starts a 15-minute upgrade ceremony after a provider sign-in for a member with no passkey,
/// and returns the HTML page prompting them to register one before going back to Tiny.
pub(crate) async fn start_upgrade(
    pool: &PgPool,
    user_id: &str,
    provider_name: &str,
    context: &UpgradeContext,
) -> Result<Response, PasskeyError> {
    let id = db::random_id();
    let state_json = serde_json::to_value(context).map_err(|_| PasskeyError::Invalid)?;
    db::begin_ceremony(
        pool,
        &NewCeremony {
            kind: "upgrade",
            id: &id,
            state: Some(&state_json),
            user: Some(user_id),
            subject: None,
            pending: None,
            display_name: None,
            secret: None,
            ttl_secs: CONTINUE_SECS,
        },
    )
    .await?;
    let face = db::server_face(pool).await.ok();
    let name = db::display_name_of(pool, user_id)
        .await
        .ok()
        .flatten()
        .unwrap_or_else(|| "your account".to_string());
    let body = format!(
        "<div id=\"form\" class=\"stack\">\n\
         <p id=\"who\">This server is moving to built-in passkeys. Create one now for \
         <strong>{name}</strong> so you can sign in without {provider}.</p>\n\
         <button class=\"button\" id=\"upgrade\" type=\"button\" data-passkey>{KEY_ICON}Make my passkey\
         </button>\n\
         <p class=\"note\">Your passkey stays on your device. This server keeps only its public \
         half. Your account, roles and messages stay as they are.</p>\n\
         <button class=\"button quiet\" id=\"upgrade-skip\" type=\"button\">Skip for now\
         </button>\n\
         </div>\n{CODES}",
        name = escape(&name),
        provider = escape(provider_name),
    );
    Ok(render(
        "Set up your passkey",
        "upgrade",
        &id,
        face.as_ref(),
        "Set up your passkey",
        &body,
    ))
}

async fn upgrade_begin(
    State(pool): State<PgPool>,
    Extension(sign_in): Extension<SignIn>,
    body: Result<Json<StateBody>, JsonRejection>,
) -> Result<Json<Options>, Failure> {
    let passkeys = sign_in.passkeys();
    let Json(body) = body.map_err(|_| bad("invalid"))?;
    if !shaped(&body.state, 256) {
        return Err(bad("expired"));
    }
    let peek = db::peek_upgrade(&pool, &body.state)
        .await
        .map_err(failed)?
        .ok_or_else(|| bad("expired"))?;
    let subject = match db::subject_of(&pool, &peek.user_id).await.map_err(failed)? {
        Some(subject) => subject,
        None => new_subject().to_string(),
    };
    let handle = Uuid::parse_str(&subject).map_err(|error| logged(error, "passkey subject"))?;
    let existing = db::credential_ids_of(&pool, &peek.user_id)
        .await
        .map_err(failed)?;
    let (challenge, registration) = passkeys
        .webauthn
        .start_passkey_registration(
            handle,
            &peek.display_name,
            &peek.display_name,
            exclusions(existing),
        )
        .map_err(|error| logged(error, "passkey challenge"))?;
    let state_json =
        serde_json::to_value(&registration).map_err(|error| logged(error, "passkey state"))?;
    let cid = db::random_id();
    db::begin_ceremony(
        &pool,
        &NewCeremony {
            kind: "claim",
            id: &cid,
            state: Some(&state_json),
            user: Some(&peek.user_id),
            subject: Some(&subject),
            pending: Some(&body.state),
            display_name: None,
            secret: None,
            ttl_secs: CEREMONY_SECS,
        },
    )
    .await
    .map_err(failed)?;
    Ok(Json(Options {
        cid,
        options: creation_options(&challenge),
    }))
}

async fn upgrade_finish(
    State(pool): State<PgPool>,
    Extension(sign_in): Extension<SignIn>,
    body: Result<Json<SignupFinish>, JsonRejection>,
) -> Result<Json<Claimed>, Failure> {
    let passkeys = sign_in.passkeys();
    let Json(body) = body.map_err(|_| bad("invalid"))?;
    if !shaped(&body.state, 256) {
        return Err(bad("expired"));
    }
    // Verify the parent upgrade ceremony is still live and unbanned.
    let peek = db::peek_upgrade(&pool, &body.state)
        .await
        .map_err(failed)?
        .ok_or_else(|| bad("expired"))?;
    let ceremony = spend(&pool, "claim", &body.cid, Some(&body.state)).await?;
    let (Some(user), Some(subject)) = (ceremony.user_id.clone(), ceremony.subject.clone()) else {
        return Err(bad("expired"));
    };
    if user != peek.user_id {
        return Err(bad("expired"));
    }
    let registration = registration_state(&ceremony)?;
    let made = Made::new(
        passkeys
            .webauthn
            .finish_passkey_registration(&body.credential, &registration)
            .map_err(|error| registration_failure(&error))?,
    )?;
    let codes = db::new_recovery_codes(RECOVERY_CODES);
    let label = label(body.label.as_deref());
    let seeded = db::attach_passkey(
        &pool,
        &PasskeyAttach {
            user_id: &user,
            subject: &subject,
            credential: &made.credential(&label),
            codes: &codes,
        },
    )
    .await
    .map_err(failed)?;
    tracing::info!(user_id = %user, "passkey added during provider sign-in");
    Ok(Json(Claimed {
        codes: seeded.then_some(codes),
    }))
}

async fn upgrade_continue(
    State(pool): State<PgPool>,
    body: Result<Json<StateBody>, JsonRejection>,
) -> Result<Json<Redirect>, Failure> {
    let Json(body) = body.map_err(|_| bad("invalid"))?;
    if !shaped(&body.state, 256) {
        return Err(bad("expired"));
    }
    let ceremony = db::take_ceremony(&pool, "upgrade", &body.state)
        .await
        .map_err(failed)?
        .ok_or_else(|| bad("expired"))?;
    let Some(user_id) = ceremony.user_id else {
        return Err(bad("expired"));
    };
    let context: UpgradeContext = ceremony
        .state
        .and_then(|state| serde_json::from_value(state).ok())
        .ok_or_else(|| bad("expired"))?;
    let code = db::issue_code(
        &pool,
        &user_id,
        &context.client_challenge,
        &context.issuer,
        context.sid.as_deref(),
    )
    .await
    .map_err(|error| logged(error, "one-time code not saved"))?;
    client_url(
        &context.client_redirect,
        &context.client_state,
        &Outcome::Code(code),
    )
    .map(|redirect| Json(Redirect { redirect }))
    .ok_or_else(unavailable)
}

// A signed-in person's own passkeys.

/// What `/v1/me/passkeys` and the recovery-code calls refuse besides the usual.
enum Refusal {
    Api(ApiError),
    /// Adding or removing a way of signing in asks for a recent sign-in.
    NotRecent,
}

impl IntoResponse for Refusal {
    fn into_response(self) -> Response {
        match self {
            Self::Api(error) => error.into_response(),
            Self::NotRecent => Failure {
                status: StatusCode::FORBIDDEN,
                error: "recent_sign_in_required",
            }
            .into_response(),
        }
    }
}

impl From<ApiError> for Refusal {
    fn from(error: ApiError) -> Self {
        Self::Api(error)
    }
}

async fn person(pool: &PgPool, headers: &HeaderMap) -> Result<db::Caller, Refusal> {
    let caller = caller(pool, headers).await?;
    // A bot has no passkeys.
    if caller.scopes.is_empty() {
        Ok(caller)
    } else {
        Err(Refusal::Api(ApiError::Forbidden))
    }
}

/// The age of the session this request presents, not of the newest one the person has.
async fn recent(pool: &PgPool, headers: &HeaderMap) -> Result<(), Refusal> {
    let Some(token) = bearer(headers) else {
        return Err(Refusal::NotRecent);
    };
    match db::session_is_recent(pool, token, RECENT_SECS).await {
        Ok(true) => Ok(()),
        Ok(false) => Err(Refusal::NotRecent),
        Err(error) => {
            tracing::warn!(%error, "session age not read");
            Err(Refusal::Api(ApiError::Unavailable))
        }
    }
}

fn unread(error: PasskeyError) -> Refusal {
    tracing::warn!(%error, "sign-in credentials not read");
    Refusal::Api(ApiError::Unavailable)
}

#[derive(Serialize)]
struct PasskeyView {
    id: String,
    label: String,
    created_at: String,
    last_used_at: Option<String>,
    /// Whether the platform may sync this passkey to the person's other devices.
    synced: bool,
    /// Turned off because its counter went back. Remove it.
    flagged: bool,
}

#[derive(Serialize)]
struct Mine {
    passkeys: Vec<PasskeyView>,
    recovery_codes_left: i32,
    /// What the person signs in with when they have a password. No one else is shown it.
    username: Option<String>,
}

async fn list_mine(State(pool): State<PgPool>, headers: HeaderMap) -> Result<Json<Mine>, Refusal> {
    let caller = person(&pool, &headers).await?;
    let rows = db::list_mine(&pool, &caller).await.map_err(lift)?;
    let recovery_codes_left = db::codes_left(&pool, &caller).await.map_err(lift)?;
    let username = db::username_of(&pool, &caller.user_id)
        .await
        .map_err(unread)?;
    Ok(Json(Mine {
        passkeys: rows
            .into_iter()
            .map(|row| PasskeyView {
                id: row.id,
                label: row.label,
                created_at: row.created_at,
                last_used_at: row.last_used_at,
                synced: row.backup_state,
                flagged: row.flagged,
            })
            .collect(),
        recovery_codes_left,
        username,
    }))
}

#[derive(Deserialize)]
struct RenameBody {
    label: String,
}

async fn rename_mine(
    State(pool): State<PgPool>,
    headers: HeaderMap,
    Path(id): Path<String>,
    body: Result<Json<RenameBody>, JsonRejection>,
) -> Result<StatusCode, Refusal> {
    let caller = person(&pool, &headers).await?;
    let Json(body) = body.map_err(|_| Refusal::Api(ApiError::Invalid))?;
    db::rename_mine(&pool, &caller, &id, &body.label)
        .await
        .map_err(lift)?;
    Ok(StatusCode::NO_CONTENT)
}

async fn remove_mine(
    State(pool): State<PgPool>,
    headers: HeaderMap,
    Path(id): Path<String>,
) -> Result<StatusCode, Refusal> {
    let caller = person(&pool, &headers).await?;
    recent(&pool, &headers).await?;
    db::remove_mine(&pool, &caller, &id).await.map_err(lift)?;
    tracing::info!(user_id = %caller.user_id, "passkey removed");
    Ok(StatusCode::NO_CONTENT)
}

#[derive(Serialize)]
struct NewCodes {
    codes: Vec<String>,
}

/// A new set of recovery codes. Every code of the old set stops working.
async fn new_codes(
    State(pool): State<PgPool>,
    headers: HeaderMap,
) -> Result<Json<NewCodes>, Refusal> {
    let caller = person(&pool, &headers).await?;
    recent(&pool, &headers).await?;
    let codes = db::new_recovery_codes(RECOVERY_CODES);
    db::regenerate_codes(&pool, &caller, &codes)
        .await
        .map_err(lift)?;
    tracing::info!(user_id = %caller.user_id, "recovery codes replaced");
    Ok(Json(NewCodes { codes }))
}

#[derive(Serialize)]
struct Link {
    url: String,
}

/// A link for adding a passkey on another device, or setting a password: the claim page, for this
/// account, good for an hour. Someone who has a passkey or a password needs a recent sign-in, so
/// a session left open cannot be used to take the account; a member with neither (migrating from
/// an OIDC provider) can set up their first straight from an active session.
async fn link_mine(
    State(pool): State<PgPool>,
    Extension(sign_in): Extension<SignIn>,
    headers: HeaderMap,
) -> Result<Json<Link>, Refusal> {
    let caller = person(&pool, &headers).await?;
    let has_credential = !db::credential_ids_of(&pool, &caller.user_id)
        .await
        .map_err(unread)?
        .is_empty()
        || db::username_of(&pool, &caller.user_id)
            .await
            .map_err(unread)?
            .is_some();
    if has_credential {
        recent(&pool, &headers).await?;
    }
    let token = db::random_id();
    db::claim_link_for_me(&pool, &caller, &token, SELF_LINK_SECS)
        .await
        .map_err(lift)?;
    Ok(Json(Link {
        url: claim_url(sign_in.public_url(), &token),
    }))
}

/// The claim link. The token is in the fragment, which a browser never sends, so it reaches no
/// access log, proxy log or `Referer`: only the page's script reads it.
pub fn claim_url(public_url: &str, token: &str) -> String {
    format!("{public_url}/claim#{token}")
}

// The pages.

#[derive(Deserialize)]
struct PageQuery {
    state: Option<String>,
}

/// The one script every page carries. Fixed text, named in the policy by its hash.
///
/// A browser turns every CRLF in an inline script into LF before it hashes it for the policy. A
/// checkout that converts line endings (Windows) would give the file CRLFs, the hash here would
/// not be the browser's, and the page's script would be blocked. So the text is made LF-only
/// before it is hashed and before it is sent.
static SCRIPT: LazyLock<String> =
    LazyLock::new(|| include_str!("passkey.js").replace("\r\n", "\n"));

/// The pages' stylesheet: the shared one and what these pages add.
static PAGE_STYLE: LazyLock<String> = LazyLock::new(|| {
    format!(
        "{STYLE}\
         main{{max-width:38rem;padding:2rem 2.25rem 1.4rem}}\
         .brand{{display:flex;align-items:center;gap:.95rem;margin:0 0 1.6rem;\
         padding-bottom:1.25rem;border-bottom:1px solid var(--line)}}\
         .mark{{flex:none;width:3.35rem;height:3.35rem;border-radius:14px;overflow:hidden;\
         display:flex;align-items:center;justify-content:center;\
         background:linear-gradient(180deg,var(--accent-hi) 0%,var(--accent-lo) 100%);color:#fff;\
         font-size:1.45rem;font-weight:700;object-fit:cover;\
         box-shadow:0 4px 14px rgba(31,86,214,.32),inset 0 1px 0 rgba(255,255,255,.2)}}\
         .brand h1{{font-size:1.3rem;line-height:1.2;margin:0;overflow-wrap:anywhere}}\
         .kind{{display:inline-block;margin:.3rem 0 0;padding:.12rem .55rem;border-radius:999px;\
         background:rgba(47,111,235,.15);color:var(--link);font-size:.78rem;font-weight:600;\
         letter-spacing:.01em}}\
         label{{display:block;font-weight:600;font-size:.9rem;color:var(--text);margin:0 0 .4rem}}\
         input:not([type=checkbox]){{width:100%;padding:.72rem .85rem;border-radius:10px;\
         border:1px solid var(--border);font:inherit;background:var(--surface);color:var(--text);\
         transition:border-color .12s ease,box-shadow .12s ease}}\
         input::placeholder{{color:var(--faint)}}\
         input:not([type=checkbox]):focus{{outline:none;border-color:var(--accent-hi);\
         box-shadow:0 0 0 3px rgba(47,111,235,.22)}}\
         .button[disabled]{{opacity:.48;cursor:not-allowed;filter:none;transform:none}}\
         .btn-icon{{width:1.05rem;height:1.05rem;flex:none}}\
         .stack{{display:flex;flex-direction:column;gap:.75rem}}\
         .stack p{{margin:0}}\
         .divider{{display:flex;align-items:center;gap:.75rem;margin:.35rem 0;color:var(--faint);\
         font-size:.8rem}}\
         .divider::before,.divider::after{{content:'';flex:1;height:1px;background:var(--line)}}\
         .more{{margin-top:1.25rem;padding-top:1rem;border-top:1px solid var(--line);\
         font-size:.9rem;color:var(--soft)}}\
         .more summary{{cursor:pointer;width:max-content;color:var(--faint);font-weight:500;\
         user-select:none}}\
         .more summary:hover{{color:var(--text)}}\
         .show{{display:flex;align-items:center;gap:.5rem;margin:0;font-weight:500;\
         color:var(--soft);cursor:pointer}}\
         .show input{{accent-color:var(--accent);width:1rem;height:1rem;margin:0}}\
         .stack input+.note{{margin-top:.4rem}}\
         .more .stack{{margin-top:.9rem}}\
         pre{{margin:0;font:13px/1.85 ui-monospace,'SF Mono',SFMono-Regular,Menlo,Consolas,monospace;\
         background:var(--surface);color:var(--text);padding:.9rem 1.1rem;border-radius:10px;\
         overflow-x:auto;border:1px solid var(--border);user-select:all;column-count:2;\
         column-gap:2rem}}\
         @media (max-width:620px){{pre{{column-count:1}}}}\
         .code-actions{{display:grid;grid-template-columns:1fr 1fr;gap:.55rem}}\
         .ack{{display:flex;align-items:flex-start;gap:.6rem;padding:.75rem .85rem;\
         border-radius:10px;background:var(--surface);border:1px solid var(--border);\
         cursor:pointer;font-weight:500;margin:0}}\
         .ack input{{margin:.2rem 0 0;accent-color:var(--accent);width:1rem;height:1rem;flex:none}}\
         .done-card{{padding:1rem;border-radius:12px;background:rgba(63,191,122,.12);\
         border:1px solid rgba(63,191,122,.28);color:var(--text);font-weight:500}}\
         #status{{margin-top:1rem;min-height:0}}\
         [hidden]{{display:none !important}}"
    )
});

fn digest(text: &str) -> String {
    STANDARD.encode(Sha256::digest(text.as_bytes()))
}

/// Only the stylesheet and the script above run; the page talks to this server and no one else,
/// cannot be framed, and cannot submit a form anywhere.
static POLICY: LazyLock<HeaderValue> = LazyLock::new(|| {
    HeaderValue::from_str(&format!(
        "default-src 'none'; style-src 'sha256-{style}'; script-src 'sha256-{script}'; \
         img-src data: 'self'; connect-src 'self'; form-action 'none'; base-uri 'none'; \
         frame-ancestors 'none'",
        style = digest(&PAGE_STYLE),
        script = digest(&SCRIPT),
    ))
    .unwrap_or_else(|_| HeaderValue::from_static("default-src 'none'; frame-ancestors 'none'"))
});

/// Key icon for primary passkey buttons, inline so no asset is fetched.
const KEY_ICON: &str = "<svg class=\"btn-icon\" viewBox=\"0 0 24 24\" fill=\"none\" \
    stroke=\"currentColor\" stroke-width=\"2\" stroke-linecap=\"round\" stroke-linejoin=\"round\" \
    aria-hidden=\"true\"><path d=\"M2.586 17.414A2 2 0 0 0 2 18.828V21a1 1 0 0 0 1 1h3a1 1 0 0 0 \
    1-1v-1a1 1 0 0 1 1-1h1a1 1 0 0 0 1-1v-1a1 1 0 0 1 1-1h.172a2 2 0 0 0 1.414-.586l.814-.814a6.5 \
    6.5 0 1 0-4-4z\"/><circle cx=\"16.5\" cy=\"7.5\" r=\".5\" fill=\"currentColor\"/></svg>";

/// The name and mark at the top of a page: the server's own icon, or its first letter.
fn brand(face: Option<&db::Face>, kind: &str) -> String {
    let (name, mark) = match face {
        Some(face) => {
            let mark = match &face.icon {
                Some((content_type, bytes)) => format!(
                    "<img class=\"mark\" id=\"server-icon\" alt=\"\" src=\"data:{};base64,{}\">",
                    escape(content_type),
                    STANDARD.encode(bytes)
                ),
                None => initial(&face.name),
            };
            (face.name.as_str(), mark)
        }
        // The claim page does not know yet: its script fills this in once the link is checked.
        None => ("", initial("T")),
    };
    format!(
        "<header class=\"brand\">\n{mark}\n<div>\n<h1 id=\"server-name\">{name}</h1>\n\
         <p class=\"kind\">{kind}</p>\n</div>\n</header>",
        name = escape(name),
        kind = escape(kind),
    )
}

/// A tile with the first letter, for a server with no icon.
fn initial(name: &str) -> String {
    let letter: String = name
        .chars()
        .find(|c| c.is_alphanumeric())
        .map(|c| c.to_uppercase().collect())
        .unwrap_or_else(|| "T".to_string());
    format!(
        "<span class=\"mark\" id=\"server-icon\">{}</span>",
        escape(&letter)
    )
}

fn render(
    title: &str,
    mode: &str,
    state: &str,
    face: Option<&db::Face>,
    kind: &str,
    body: &str,
) -> Response {
    let title = escape(title);
    let brand = brand(face, kind);
    let page = format!(
        "<!doctype html>\n<html lang=\"en\">\n<head>\n<meta charset=\"utf-8\">\n\
         <meta name=\"viewport\" content=\"width=device-width, initial-scale=1\">\n\
         <meta name=\"referrer\" content=\"no-referrer\">\n<meta name=\"color-scheme\" \
         content=\"dark light\">\n<meta name=\"theme-color\" content=\"#121315\" \
         media=\"(prefers-color-scheme: dark)\">\n<meta name=\"theme-color\" content=\"#f4f6fa\" \
         media=\"(prefers-color-scheme: light)\">\n<link rel=\"icon\" href=\"/favicon.svg\" \
         type=\"image/svg+xml\">\n<title>{title}</title>\n<style>{style}</style>\n</head>\n<body>\n\
         {TOP_BAR}\n<main data-mode=\"{mode}\" data-state=\"{state}\">\n{brand}\n{body}\n\
         <p id=\"status\" class=\"note\" role=\"status\" aria-live=\"polite\"></p>\n\
         <noscript><p class=\"alert\">This page needs JavaScript. Turn it on to go on.</p>\
         </noscript>\n<footer class=\"by\">{TINY_MARK_SVG}<span>TinyServer</span></footer>\n\
         </main>\n<script>{script}</script>\n</body>\n</html>\n",
        style = *PAGE_STYLE,
        mode = escape(mode),
        state = escape(state),
        script = *SCRIPT,
    );
    (
        StatusCode::OK,
        [
            (
                header::CONTENT_TYPE,
                HeaderValue::from_static("text/html; charset=utf-8"),
            ),
            (header::CONTENT_SECURITY_POLICY, POLICY.clone()),
        ],
        page,
    )
        .into_response()
}

/// The text shown after a passkey is made or a password set: the recovery codes, and the way on.
const CODES: &str = "<section id=\"codes\" class=\"stack\" hidden>\n\
    <p id=\"codes-intro\"></p>\n\
    <pre id=\"codelist\"></pre>\n\
    <div id=\"codes-actions\" class=\"code-actions\">\n\
    <button class=\"button quiet\" id=\"copy-codes\" type=\"button\">Copy codes</button>\n\
    <button class=\"button quiet\" id=\"download-codes\" type=\"button\">Download .txt</button>\n\
    </div>\n\
    <div id=\"codes-ack\" class=\"stack\">\n\
    <label class=\"ack\"><input type=\"checkbox\" id=\"saved\"><span>I saved these recovery codes \
    somewhere safe</span></label>\n\
    <p class=\"note\">Each code works once. If you can't sign in, a code lets you set up a new \
    way in. With no codes left, only the server's owner can help, by sending you a reset link.\
    </p>\n\
    </div>\n\
    <button class=\"button\" id=\"go\" type=\"button\" disabled>Continue to Tiny</button>\n\
    </section>";

async fn signin_page(
    State(pool): State<PgPool>,
    Extension(sign_in): Extension<SignIn>,
    query: Result<Query<PageQuery>, QueryRejection>,
) -> Response {
    let Some(state) = query
        .ok()
        .and_then(|Query(query)| query.state)
        .filter(|state| shaped(state, 256))
    else {
        return expired();
    };
    let leg = match db::peek_pending(&pool, &state).await {
        Ok(Some(leg)) => leg,
        Ok(None) => return expired(),
        Err(error) => {
            tracing::warn!(%error, "pending sign-in not read");
            return server_trouble();
        }
    };
    // Someone who started a sign-in from Tiny may see which server it is. Anyone else is shown
    // nothing: the check above is what stands between this page and a stranger.
    let face = db::server_face(&pool).await.ok();
    let Ok(chosen) = effective(&pool, &sign_in).await else {
        return server_trouble();
    };
    let invited = leg.invite_hash.is_some();
    let provider = sign_in
        .provider(Some(&leg.provider))
        .filter(|_| chosen.takes_provider())
        .map(|provider| (provider.name().to_string(), provider));
    let other = provider
        .map(|(name, provider)| {
            let url = provider.authorize_url(&state, &leg.nonce, &leg.verifier);
            format!(
                "{OR}<a class=\"button quiet\" href=\"{url}\">Sign in with {name} instead</a>\n",
                url = escape(&url),
                name = escape(&name),
            )
        })
        .unwrap_or_default();
    let Ok(rules) = db::password_rules(&pool).await else {
        return server_trouble();
    };
    let lead = if chosen.takes_password() {
        lead_with_password(invited, chosen.takes_passkey(), &rules)
    } else {
        lead_with_passkey(invited)
    };
    // Where a password may be set, the code is checked first and the page then asks which.
    let (summary, reset, needs) = if chosen.takes_password() {
        (
            "Can't sign in?",
            format!(
                "<section id=\"reset\" class=\"stack\" hidden>\n<p id=\"reset-who\"></p>\n{}\n\
                 </section>\n",
                ways_to_set(
                    "recovery",
                    "Save my password",
                    chosen.takes_passkey(),
                    &rules
                )
            ),
            "",
        )
    } else {
        ("Lost your passkeys?", String::new(), " data-passkey")
    };
    let body = format!(
        "<div id=\"form\">\n{lead}\n{other}\
         <details class=\"more\">\n<summary>{summary}</summary>\n\
         <div class=\"stack\">\n\
         <div><label for=\"code\">A recovery code</label>\n\
         <input type=\"text\" id=\"code\" autocomplete=\"off\" autocapitalize=\"characters\" \
         spellcheck=\"false\" placeholder=\"XXXXX-XXXXX-XXXXX-XXXXX-XXXXX\"></div>\n\
         <button class=\"button quiet\" id=\"recover\" type=\"button\"{needs}>Use a recovery code\
         </button>\n\
         <p class=\"note\">No codes left? Ask the server's owner for a reset link.</p>\n\
         </div>\n</details>\n</div>\n{reset}{CODES}"
    );
    let kind = if invited { "You're invited" } else { "Sign in" };
    render(
        if invited { "Join" } else { "Sign in" },
        "signin",
        &state,
        face.as_ref(),
        kind,
        &body,
    )
}

const OR: &str = "<div class=\"divider\">or</div>\n";

/// The name an invited person gives before they make an account.
const YOUR_NAME: &str = "<div><label for=\"name\">Your name</label>\n\
    <input type=\"text\" id=\"name\" maxlength=\"80\" autocomplete=\"nickname\" \
    placeholder=\"What people will call you\"></div>\n";

/// What a new password must be, to follow "Use" or "Your password needs".
fn password_needs(rules: &db::PasswordRules) -> String {
    let parts: Vec<&str> = [
        (rules.mixed_case, "upper and lower case letters"),
        (rules.number, "a number"),
        (rules.symbol, "a symbol"),
    ]
    .into_iter()
    .filter_map(|(on, words)| on.then_some(words))
    .collect();
    let with = match parts.split_last() {
        None => String::new(),
        Some((last, [])) => format!(", with {last}"),
        Some((last, rest)) => format!(", with {} and {last}", rest.join(", ")),
    };
    format!("at least {} characters{with}", rules.min_length)
}

/// A username and password to type. The form submits to the page's script; the policy lets it go
/// nowhere else. `rules` is for a password being chosen, which a browser may then suggest: the
/// page's script reads them off the form, and the server checks them again.
fn password_form(id: &str, button: &str, quiet: bool, rules: Option<&db::PasswordRules>) -> String {
    let (kind, username_hint, password_hint, marks) = if let Some(rules) = rules {
        let needs = password_needs(rules);
        let tip = if *rules
            == (db::PasswordRules {
                min_length: rules.min_length,
                ..Default::default()
            }) {
            " A few unrelated words work well."
        } else {
            ""
        };
        let mut marks = format!(" data-min=\"{}\" data-needs=\"{needs}\"", rules.min_length);
        for (on, mark) in [
            (rules.mixed_case, " data-mixed-case"),
            (rules.number, " data-number"),
            (rules.symbol, " data-symbol"),
        ] {
            if on {
                marks.push_str(mark);
            }
        }
        (
            "new-password",
            "<p class=\"note\">You sign in with it. Other members don't see it.</p>\n",
            format!("<p class=\"note\">Use {needs}.{tip}</p>\n"),
            marks,
        )
    } else {
        ("current-password", "", String::new(), String::new())
    };
    format!(
        "<form id=\"{id}\" class=\"stack\" method=\"post\" novalidate{marks}>\n\
         <div><label for=\"{id}-username\">Username</label>\n\
         <input type=\"text\" id=\"{id}-username\" name=\"username\" maxlength=\"32\" \
         autocomplete=\"username\" autocapitalize=\"none\" autocorrect=\"off\" \
         spellcheck=\"false\">\n{username_hint}</div>\n\
         <div><label for=\"{id}-password\">Password</label>\n\
         <input type=\"password\" id=\"{id}-password\" name=\"password\" maxlength=\"128\" \
         autocomplete=\"{kind}\">\n{password_hint}</div>\n\
         <label class=\"show\"><input type=\"checkbox\" id=\"{id}-show\">Show password</label>\n\
         <button class=\"button{quiet}\" type=\"submit\">{button}</button>\n\
         </form>",
        quiet = if quiet { " quiet" } else { "" },
    )
}

/// The ways to set up signing in, on an account someone has proved is theirs.
fn ways_to_set(id: &str, button: &str, passkey: bool, rules: &db::PasswordRules) -> String {
    let passkey_way = if passkey {
        format!(
            "<button class=\"button\" id=\"{id}-passkey\" type=\"button\" data-passkey>{KEY_ICON}\
             Make a passkey</button>\n\
             <p class=\"note\">Your passkey stays on your device. This server keeps only its public \
             half.</p>\n{OR}"
        )
    } else {
        String::new()
    };
    format!(
        "{passkey_way}{}",
        password_form(id, button, passkey, Some(rules))
    )
}

/// The top of the sign-in page where passkeys are the only built-in way. An invited person is
/// here to make an account, so that comes first. Anyone else is here to sign in.
fn lead_with_passkey(invited: bool) -> String {
    if invited {
        format!(
            "<div class=\"stack\" id=\"new\">\n{YOUR_NAME}\
             <button class=\"button\" id=\"signup\" type=\"button\" data-passkey>{KEY_ICON}Create \
             my account</button>\n\
             <p class=\"note\">Your passkey stays on your device. This server keeps only its \
             public half: no email, no phone number.</p>\n\
             <button class=\"button quiet\" id=\"login\" type=\"button\" data-passkey>I already \
             have a passkey</button>\n\
             </div>"
        )
    } else {
        format!(
            "<div class=\"stack\">\n\
             <button class=\"button\" id=\"login\" type=\"button\" data-passkey>{KEY_ICON}Sign in \
             with a passkey</button>\n\
             <p class=\"note\">Use the passkey on this device, or a security key.</p>\n\
             </div>"
        )
    }
}

/// The top of the sign-in page where a password may be used. An invited person sees how to make
/// an account, and may turn to signing in with the one they have.
fn lead_with_password(invited: bool, passkey: bool, rules: &db::PasswordRules) -> String {
    let way_in = if passkey {
        format!(
            "<button class=\"button\" id=\"login\" type=\"button\" data-passkey>{KEY_ICON}Sign in \
             with a passkey</button>\n{OR}"
        )
    } else {
        String::new()
    };
    let known = format!(
        "{way_in}{}",
        password_form("password-login", "Sign in", passkey, None)
    );
    if !invited {
        return format!("<div class=\"stack\">\n{known}\n</div>");
    }
    let new_way = if passkey {
        format!(
            "<button class=\"button\" id=\"signup\" type=\"button\" data-passkey>{KEY_ICON}Create \
             my account with a passkey</button>\n\
             <p class=\"note\">Your passkey stays on your device. This server keeps only its \
             public half: no email, no phone number.</p>\n{OR}"
        )
    } else {
        String::new()
    };
    format!(
        "<div class=\"stack\" id=\"new\">\n{YOUR_NAME}{new_way}{}\n\
         <button class=\"button quiet\" id=\"have\" type=\"button\">I already have an account\
         </button>\n</div>\n\
         <div class=\"stack\" id=\"known\" hidden>\n{known}\n\
         <button class=\"button quiet\" id=\"havent\" type=\"button\">I'm new here</button>\n\
         </div>",
        password_form(
            "password-signup",
            if passkey {
                "Create my account with a password"
            } else {
                "Create my account"
            },
            passkey,
            Some(rules)
        )
    )
}

/// The app link that opens Tiny and signs in to this server, `tinyclient://signin#<origin>`.
/// It carries no secret: only the address, which the app confirms before signing in.
pub fn app_signin_link(public_url: &str) -> String {
    let origin = Url::parse(public_url)
        .map(|url| url.origin().ascii_serialization())
        .unwrap_or_else(|_| public_url.trim_end_matches('/').to_string());
    format!("tinyclient://signin#{origin}")
}

/// The address a person types into Tiny: the host, with the port only when it is not the usual
/// one, and the scheme only when it is not https (the app does the same).
pub fn shown_address(public_url: &str) -> String {
    match Url::parse(public_url) {
        Ok(url) if url.scheme() == "https" => match (url.host_str(), url.port()) {
            (Some(host), Some(port)) => format!("{host}:{port}"),
            (Some(host), None) => host.to_string(),
            _ => public_url.to_string(),
        },
        Ok(url) => url.origin().ascii_serialization(),
        Err(_) => public_url.trim_end_matches('/').to_string(),
    }
}

/// The way into this server from Tiny: a button that opens the app, and, for when it does not
/// open (no Tiny yet, or one too old for the link), the address to add by hand.
fn way_in(public_url: &str) -> String {
    format!(
        "<a class=\"button\" id=\"open-tiny\" href=\"{open}\">Open Tiny</a>\n\
         <p class=\"note\" id=\"server-address\">Tiny didn't open? In Tiny, add the server \
         <strong>{address}</strong>. No Tiny yet? <a id=\"get-tiny\" \
         href=\"https://tinyclient.io/\">Get Tiny</a></p>",
        open = escape(&app_signin_link(public_url)),
        address = escape(&shown_address(public_url)),
    )
}

/// The server's own address opened in a browser: say what it is and how to get in, rather than
/// a bare 404. It names no community: its name and icon are for members.
async fn home_page(Extension(sign_in): Extension<SignIn>) -> Response {
    let body = format!(
        "<section class=\"stack\">\n\
         <p>This is a Tiny server. You sign in to it from the Tiny app.</p>\n{}\n</section>",
        way_in(sign_in.public_url())
    );
    render("Tiny server", "home", "", None, "Tiny server", &body)
}

async fn claim_page(State(pool): State<PgPool>, Extension(sign_in): Extension<SignIn>) -> Response {
    let Ok(chosen) = effective(&pool, &sign_in).await else {
        return server_trouble();
    };
    let Ok(rules) = db::password_rules(&pool).await else {
        return server_trouble();
    };
    let way_in = way_in(sign_in.public_url());
    let (title, ways, note) = if chosen.takes_password() {
        (
            "Set up your sign-in",
            ways_to_set("claim", "Save my password", chosen.takes_passkey(), &rules),
            "Your account, roles and messages stay as they are.",
        )
    } else {
        (
            "Set up your passkey",
            format!(
                "<button class=\"button\" id=\"claim-passkey\" type=\"button\" data-passkey>\
                 {KEY_ICON}Make my passkey</button>"
            ),
            "Your passkey stays on your device. This server keeps only its public half. Your \
             account, roles and messages stay as they are.",
        )
    };
    let body = format!(
        "<div id=\"form\" class=\"stack\">\n\
         <p id=\"who\">Checking your link…</p>\n\
         <div id=\"ways\" class=\"stack\" hidden>\n{ways}\n</div>\n\
         <p class=\"note\">{note}</p>\n\
         </div>\n{CODES}\n\
         <section id=\"done\" class=\"stack\" hidden>\n\
         <p class=\"done-card\">All set. Open Tiny and sign in.</p>\n\
         <p class=\"note\" id=\"old-codes\" hidden>The recovery codes you already had still work. \
         If you no longer have them, make a new set in Tiny.</p>\n\
         {way_in}\n\
         </section>"
    );
    // The server's name is filled in by the script once the link is checked: until then this
    // page does not know whether the link is real.
    render(title, "claim", "", None, title, &body)
}

#[cfg(test)]
mod tests {
    use super::{
        app_signin_link, claim_url, creation_options, digest, display_name, label, page_url,
        password_needs, request_options, shaped, shown_address, POLICY, SCRIPT,
    };
    use serde_json::json;

    #[test]
    fn a_claim_token_travels_in_the_fragment() {
        let url = claim_url("https://chat.example.org", "abc_DEF-123");
        assert_eq!(url, "https://chat.example.org/claim#abc_DEF-123");
        assert!(!url.split('#').next().unwrap_or("").contains("abc_DEF"));
    }

    #[test]
    fn the_app_link_carries_only_the_origin() {
        for public in [
            "https://chat.example.org",
            "https://Chat.Example.org/",
            "https://chat.example.org:443",
        ] {
            assert_eq!(
                app_signin_link(public),
                "tinyclient://signin#https://chat.example.org"
            );
        }
        assert_eq!(
            app_signin_link("http://192.168.1.5:8080"),
            "tinyclient://signin#http://192.168.1.5:8080"
        );
    }

    #[test]
    fn the_shown_address_is_what_a_person_types_into_tiny() {
        assert_eq!(
            shown_address("https://chat.example.org/"),
            "chat.example.org"
        );
        assert_eq!(
            shown_address("https://chat.example.org:443"),
            "chat.example.org"
        );
        assert_eq!(
            shown_address("https://chat.example.org:8443"),
            "chat.example.org:8443"
        );
        assert_eq!(
            shown_address("http://192.168.1.5:8080"),
            "http://192.168.1.5:8080"
        );
    }

    #[test]
    fn a_new_password_is_told_what_it_needs() {
        let mut rules = db::PasswordRules::default();
        assert_eq!(password_needs(&rules), "at least 12 characters");
        rules.number = true;
        assert_eq!(
            password_needs(&rules),
            "at least 12 characters, with a number"
        );
        rules.mixed_case = true;
        rules.symbol = true;
        rules.min_length = 8;
        assert_eq!(
            password_needs(&rules),
            "at least 8 characters, with upper and lower case letters, a number and a symbol"
        );
    }

    #[test]
    fn the_sign_in_page_address_carries_only_the_state() {
        assert_eq!(
            page_url("https://chat.example.org", "s-1_x"),
            "https://chat.example.org/signin?state=s-1_x"
        );
    }

    #[test]
    fn ids_are_url_safe_and_bounded() {
        assert!(shaped("aZ09-_", 8));
        assert!(!shaped("", 8));
        assert!(!shaped("a b", 8));
        assert!(!shaped("a=b", 8));
        assert!(!shaped("a/b", 8));
        assert!(!shaped(&"a".repeat(9), 8));
    }

    #[test]
    fn a_display_name_is_trimmed_without_control_characters_and_80_long() {
        assert_eq!(
            display_name("  Ada \u{7} Lovelace  ").as_deref(),
            Some("Ada  Lovelace")
        );
        assert_eq!(display_name("   "), None);
        assert_eq!(display_name(&"x".repeat(81)), None);
        assert_eq!(
            display_name(&"x".repeat(80)).map(|name| name.len()),
            Some(80)
        );
    }

    #[test]
    fn a_label_falls_back_when_it_is_empty_long_or_has_control_characters() {
        assert_eq!(label(Some(" Laptop ")), "Laptop");
        assert_eq!(label(None), "Passkey");
        assert_eq!(label(Some("  ")), "Passkey");
        assert_eq!(label(Some(&"x".repeat(61))), "Passkey");
        assert_eq!(label(Some("a\nb")), "Passkey");
    }

    #[test]
    fn registration_asks_for_a_discoverable_credential() {
        let library = json!({"publicKey": {"authenticatorSelection": {
            "residentKey": "discouraged", "requireResidentKey": false,
            "userVerification": "required"}}});
        let adjusted = creation_options(&library);
        let selection = &adjusted["publicKey"]["authenticatorSelection"];
        assert_eq!(selection["residentKey"], "required");
        assert_eq!(selection["requireResidentKey"], true);
        assert_eq!(selection["userVerification"], "required");
    }

    #[test]
    fn sign_in_options_do_not_ask_for_conditional_mediation() {
        let library = json!({"publicKey": {"challenge": "x"}, "mediation": "conditional"});
        let adjusted = request_options(&library);
        assert!(adjusted.get("mediation").is_none());
        assert_eq!(adjusted["publicKey"]["challenge"], "x");
    }

    #[test]
    fn the_script_the_policy_names_is_the_text_a_browser_hashes() {
        // A browser reads every CRLF in an inline script as LF before it hashes it, so a script
        // with CRLFs (a checkout that converts line endings) would be blocked by its own policy.
        assert!(!SCRIPT.contains('\r'));
        let policy = POLICY.to_str().unwrap_or("");
        assert!(policy.contains(&format!("script-src 'sha256-{}'", digest(&SCRIPT))));
    }

    #[test]
    fn the_policy_names_the_script_and_allows_nothing_else_to_run_or_load() {
        let policy = POLICY.to_str().unwrap_or("");
        assert!(policy.contains("default-src 'none'"));
        assert!(policy.contains("script-src 'sha256-"));
        assert!(policy.contains("connect-src 'self'"));
        assert!(policy.contains("form-action 'none'"));
        assert!(policy.contains("frame-ancestors 'none'"));
        assert!(!policy.contains("unsafe-inline"));
        assert!(!policy.contains("unsafe-eval"));
    }

    #[test]
    fn the_script_loads_nothing_and_reads_no_secret_from_the_server_text() {
        // The only fetches go to this server's own paths.
        for line in SCRIPT.lines().filter(|line| line.contains("fetch(")) {
            assert!(!line.contains("http"), "{line}");
        }
        assert!(!SCRIPT.contains("innerHTML"));
        assert!(!SCRIPT.contains("document.write"));
        assert!(!SCRIPT.contains("eval("));
        assert!(!SCRIPT.contains("localStorage"));
        assert!(!SCRIPT.contains("sessionStorage"));
    }

    #[test]
    fn the_relying_party_is_the_host_unless_a_domain_above_it_is_named() {
        use super::Passkeys;
        let url = "https://chat.example.org";
        assert!(Passkeys::new(url, "T", None).is_ok());
        assert!(Passkeys::new(url, "T", Some("")).is_ok());
        assert!(Passkeys::new(url, "T", Some("chat.example.org")).is_ok());
        assert!(Passkeys::new(url, "T", Some("Example.ORG.")).is_ok());
        for bad in [
            "org",
            "other.org",
            "example.com",
            "hat.example.org",
            "evil-example.org",
            "a.chat.example.org",
        ] {
            assert!(Passkeys::new(url, "T", Some(bad)).is_err(), "{bad}");
        }
    }

    #[test]
    fn a_local_server_uses_localhost_because_an_ip_address_cannot_be_a_relying_party() {
        use super::Passkeys;
        assert!(Passkeys::new("http://localhost:8080", "T", None).is_ok());
        assert!(Passkeys::new("http://127.0.0.1:8080", "T", None).is_err());
        assert!(Passkeys::new("http://[::1]:8080", "T", None).is_err());
    }

    #[test]
    fn auth_pages_use_tinyserver_ts_mark_and_recovery_actions() {
        use super::{CODES, PAGE_STYLE, TINY_MARK_SVG};
        assert!(TINY_MARK_SVG.contains("ts-plate"));
        assert!(TINY_MARK_SVG.contains("M670 482"));
        assert!(CODES.contains("id=\"copy-codes\""));
        assert!(CODES.contains("id=\"download-codes\""));
        assert!(PAGE_STYLE.contains("prefers-color-scheme:light"));
    }
}

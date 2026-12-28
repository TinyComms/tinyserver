//! Built-in username and password sign-in, beside passkeys and off until the owner allows it.
//!
//! A password is one more credential on the account's built-in identity, so once it is checked
//! the browser is handed back to tinyclient exactly as after a passkey (`passkey.rs`, which also
//! holds the pages). Each call here is one post: there is no challenge to keep between two.
//!
//! What is kept is an Argon2id hash and the username in lower case, which only its owner sees. A
//! wrong username and a wrong password get the same answer after the same work, and neither a
//! username nor a password is ever logged.

use std::sync::{Arc, LazyLock};
use std::time::Duration;

use argon2::password_hash::{PasswordHash, PasswordHasher, PasswordVerifier, SaltString};
use argon2::{Algorithm, Argon2, Params, Version};
use axum::extract::rejection::JsonRejection;
use axum::extract::{DefaultBodyLimit, State};
use axum::http::StatusCode;
use axum::routing::post;
use axum::{Extension, Json, Router};
use db::{
    NewPassword, PasskeyError, PasswordClaim, PasswordRecovery, PasswordRules, PasswordSignup,
    PgPool, RECOVERY_CODES,
};
use serde::{Deserialize, Serialize};
use tokio::sync::Semaphore;

use crate::auth::effective;
use crate::limit::USERNAME;
use crate::oidc::SignIn;
use crate::operator::Operator;
use crate::passkey::{
    bad, display_name, failed, hand_back, logged, new_subject, pending, shaped, unavailable,
    Claimed, Failure, Recorded, Recovered, Redirect,
};

const LONGEST: usize = 128;

/// OWASP's Argon2id floor: 19 MiB, two passes, one lane.
const MEMORY_KIB: u32 = 19 * 1024;
const PASSES: u32 = 2;

/// Hashes at once. More would let a burst of sign-ins take the memory calls need.
static HASHING: LazyLock<Arc<Semaphore>> = LazyLock::new(|| Arc::new(Semaphore::new(2)));
const HASHING_WAIT: Duration = Duration::from_secs(10);

/// What a password for a username nobody has is checked against, so it takes as long.
static NOBODY: LazyLock<String> =
    LazyLock::new(|| hash(&db::random_id()).expect("argon2id with fixed parameters"));

pub(crate) fn routes() -> Router<PgPool> {
    Router::new()
        .route("/v1/auth/password/login", post(login))
        .route("/v1/auth/password/signup", post(signup))
        .route("/v1/auth/password/recover/peek", post(recover_peek))
        .route("/v1/auth/password/recover", post(recover))
        .route("/v1/auth/password/claim", post(claim))
        .layer(DefaultBodyLimit::max(16 * 1024))
}

fn argon() -> Result<Argon2<'static>, argon2::Error> {
    let params = Params::new(MEMORY_KIB, PASSES, 1, None)?;
    Ok(Argon2::new(Algorithm::Argon2id, Version::V0x13, params))
}

fn hash(password: &str) -> Result<String, argon2::password_hash::Error> {
    let mut salt = [0u8; 16];
    getrandom::fill(&mut salt).expect("the OS random number generator failed");
    let salt = SaltString::encode_b64(&salt)?;
    Ok(argon()?
        .hash_password(password.as_bytes(), &salt)?
        .to_string())
}

fn verify(password: &str, stored: Option<&str>) -> bool {
    let nobody = NOBODY.as_str();
    let matches = PasswordHash::new(stored.unwrap_or(nobody))
        .and_then(|parsed| argon()?.verify_password(password.as_bytes(), &parsed))
        .is_ok();
    matches && stored.is_some()
}

/// Runs a hash off the async threads. The permit goes with the work, so a caller who hangs up
/// does not free a place while their hash still runs.
async fn hashing<T: Send + 'static>(
    work: impl FnOnce() -> T + Send + 'static,
) -> Result<T, Failure> {
    let busy = || Failure::new(StatusCode::SERVICE_UNAVAILABLE, "busy");
    let permit = tokio::time::timeout(HASHING_WAIT, HASHING.clone().acquire_owned())
        .await
        .map_err(|_| busy())?
        .map_err(|_| busy())?;
    tokio::task::spawn_blocking(move || {
        let _permit = permit;
        work()
    })
    .await
    .map_err(|error| logged(error, "password hash"))
}

/// 3 to 32 letters, digits, dots, dashes and underscores. Case does not count.
fn username(text: &str) -> Option<String> {
    let name = text.trim().to_ascii_lowercase();
    ((3..=32).contains(&name.len())
        && name
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'.' | b'-' | b'_')))
    .then_some(name)
}

/// What stops a new password: the owner's rules, or that it gives the username away. A symbol is
/// anything that is not a letter or a number, a space too. The page's script checks the same.
fn password_problem(password: &str, username: &str, rules: &PasswordRules) -> Option<&'static str> {
    let length = password.chars().count();
    let has = |is: fn(char) -> bool| password.chars().any(is);
    if length > LONGEST || length < usize::try_from(rules.min_length).unwrap_or(LONGEST) {
        Some("password_length")
    } else if (rules.mixed_case && !(has(char::is_lowercase) && has(char::is_uppercase)))
        || (rules.number && !has(char::is_numeric))
        || (rules.symbol && !has(|c| !c.is_alphanumeric()))
    {
        Some("password_complexity")
    } else if password.to_lowercase().contains(username) {
        Some("password_has_username")
    } else {
        None
    }
}

async fn passwords_allowed(pool: &PgPool, sign_in: &SignIn) -> Result<(), Failure> {
    let chosen = effective(pool, sign_in).await.map_err(|_| unavailable())?;
    if chosen.takes_password() {
        Ok(())
    } else {
        Err(bad("passwords_off"))
    }
}

/// Checks a new username and password and hashes the password, for the account `user`, or for
/// one not made yet. Only someone with an invite, a claim link or a recovery code gets here, so
/// they may be told that a username is taken.
async fn checked(
    pool: &PgPool,
    user: Option<&str>,
    name: &str,
    password: String,
) -> Result<(String, String), Failure> {
    let name = username(name).ok_or_else(|| bad("bad_username"))?;
    let rules = db::password_rules(pool)
        .await
        .map_err(|error| logged(error, "password rules not read"))?;
    if let Some(problem) = password_problem(&password, &name, &rules) {
        return Err(bad(problem));
    }
    if db::username_taken(pool, &name, user)
        .await
        .map_err(failed)?
    {
        return Err(bad("username_taken"));
    }
    let hash = hashing(move || hash(&password))
        .await?
        .map_err(|error| logged(error, "password hash"))?;
    Ok((name, hash))
}

/// A database refusal of a new password. `gone` is what a spent invite, link or code reads as.
fn refused(error: PasskeyError, gone: &'static str) -> Failure {
    match error {
        // Someone took the username between the check and the write.
        PasskeyError::Taken => bad("username_taken"),
        PasskeyError::NotFound => bad(gone),
        other => failed(other),
    }
}

#[derive(Deserialize)]
struct Login {
    state: String,
    username: String,
    password: String,
}

async fn login(
    State(pool): State<PgPool>,
    Extension(sign_in): Extension<SignIn>,
    Extension(operator): Extension<Operator>,
    body: Result<Json<Login>, JsonRejection>,
) -> Result<Json<Redirect>, Failure> {
    passwords_allowed(&pool, &sign_in).await?;
    let Json(body) = body.map_err(|_| bad("invalid"))?;
    pending(&pool, &body.state).await?;
    let wrong = || bad("wrong_password");
    // Neither can be anyone's, and both rules are public, so saying so at once tells nothing.
    let name = username(&body.username).ok_or_else(wrong)?;
    if body.password.chars().count() > LONGEST {
        return Err(wrong());
    }
    // Counted before the check, so tries sent together count too, and the same whether or not
    // the username exists.
    if !USERNAME.allow(&name) {
        tracing::warn!("password sign-in refused: too many tries for one username");
        return Err(Failure::new(
            StatusCode::TOO_MANY_REQUESTS,
            "too_many_tries",
        ));
    }
    let found = db::find_password(&pool, &name).await.map_err(failed)?;
    let stored = found.as_ref().map(|found| found.password_hash.clone());
    let password = body.password;
    if !hashing(move || verify(&password, stored.as_deref())).await? {
        tracing::info!("password sign-in refused");
        return Err(wrong());
    }
    let found = found.ok_or_else(wrong)?;
    USERNAME.forgive(&name);
    hand_back(&pool, &operator, &body.state, &found.subject, "a password").await
}

#[derive(Deserialize)]
struct SignupBody {
    state: String,
    display_name: String,
    username: String,
    password: String,
}

async fn signup(
    State(pool): State<PgPool>,
    Extension(sign_in): Extension<SignIn>,
    body: Result<Json<SignupBody>, JsonRejection>,
) -> Result<Json<Recorded>, Failure> {
    passwords_allowed(&pool, &sign_in).await?;
    let Json(body) = body.map_err(|_| bad("invalid"))?;
    let invite_hash = pending(&pool, &body.state)
        .await?
        .invite_hash
        .ok_or_else(|| bad("no_invite"))?;
    if !db::invite_usable(&pool, &invite_hash)
        .await
        .map_err(|error| logged(error, "invite not read"))?
    {
        return Err(bad("invite_unusable"));
    }
    let display_name = display_name(&body.display_name).ok_or_else(|| bad("invalid"))?;
    let (username, hash) = checked(&pool, None, &body.username, body.password).await?;
    let subject = new_subject().to_string();
    let codes = db::new_recovery_codes(RECOVERY_CODES);
    let signed_in = db::signup_with_password(
        &pool,
        &PasswordSignup {
            subject: &subject,
            display_name: &display_name,
            invite_hash: &invite_hash,
            password: NewPassword {
                username: &username,
                hash: &hash,
            },
            codes: &codes,
        },
    )
    .await
    .map_err(|error| refused(error, "expired"))?;
    tracing::info!(user_id = %signed_in.user_id, "account made with a password");
    let cont = db::random_id();
    db::begin_continue(&pool, &cont, &signed_in.user_id, &subject, &body.state)
        .await
        .map_err(failed)?;
    Ok(Json(Recorded { codes, cont }))
}

#[derive(Deserialize)]
struct RecoverPeek {
    state: String,
    code: String,
}

#[derive(Serialize)]
struct Whose {
    name: String,
    /// What they sign in with, when they have a password: whoever forgot one may have forgotten
    /// the other.
    username: Option<String>,
}

/// The account a recovery code is for: its hash, the member, and their built-in subject.
async fn code_owner(pool: &PgPool, code: &str) -> Result<(Vec<u8>, String, String), Failure> {
    let hash = db::recovery_hash(code).ok_or_else(|| bad("invalid_code"))?;
    let user = db::recovery_owner(pool, &hash)
        .await
        .map_err(failed)?
        .ok_or_else(|| bad("invalid_code"))?;
    let subject = db::subject_of(pool, &user)
        .await
        .map_err(failed)?
        .ok_or_else(|| bad("invalid_code"))?;
    Ok((hash.to_vec(), user, subject))
}

/// Checks a recovery code without spending it, so the page can ask what to set.
async fn recover_peek(
    State(pool): State<PgPool>,
    Extension(sign_in): Extension<SignIn>,
    body: Result<Json<RecoverPeek>, JsonRejection>,
) -> Result<Json<Whose>, Failure> {
    passwords_allowed(&pool, &sign_in).await?;
    let Json(body) = body.map_err(|_| bad("invalid"))?;
    pending(&pool, &body.state).await?;
    let (_, user, _) = code_owner(&pool, &body.code).await?;
    let name = db::display_name_of(&pool, &user)
        .await
        .map_err(failed)?
        .ok_or_else(|| bad("invalid_code"))?;
    let username = db::username_of(&pool, &user).await.map_err(failed)?;
    Ok(Json(Whose { name, username }))
}

#[derive(Deserialize)]
struct RecoverBody {
    state: String,
    code: String,
    username: String,
    password: String,
}

async fn recover(
    State(pool): State<PgPool>,
    Extension(sign_in): Extension<SignIn>,
    body: Result<Json<RecoverBody>, JsonRejection>,
) -> Result<Json<Recovered>, Failure> {
    passwords_allowed(&pool, &sign_in).await?;
    let Json(body) = body.map_err(|_| bad("invalid"))?;
    pending(&pool, &body.state).await?;
    let (code_hash, user, subject) = code_owner(&pool, &body.code).await?;
    let (username, hash) = checked(&pool, Some(&user), &body.username, body.password).await?;
    let codes_left = db::recover_with_password(
        &pool,
        &PasswordRecovery {
            code_hash: &code_hash,
            user_id: &user,
            subject: &subject,
            password: NewPassword {
                username: &username,
                hash: &hash,
            },
        },
    )
    .await
    .map_err(|error| refused(error, "invalid_code"))?;
    // The old password is gone, so tries at it no longer count against the person.
    USERNAME.forgive(&username);
    tracing::info!(user_id = %user, codes_left, "recovery code used to set a password");
    let cont = db::random_id();
    db::begin_continue(&pool, &cont, &user, &subject, &body.state)
        .await
        .map_err(failed)?;
    Ok(Json(Recovered { codes_left, cont }))
}

#[derive(Deserialize)]
struct ClaimBody {
    token: String,
    username: String,
    password: String,
}

/// A claim link spent on a username and password, on the member's existing account.
async fn claim(
    State(pool): State<PgPool>,
    Extension(sign_in): Extension<SignIn>,
    body: Result<Json<ClaimBody>, JsonRejection>,
) -> Result<Json<Claimed>, Failure> {
    passwords_allowed(&pool, &sign_in).await?;
    let Json(body) = body.map_err(|_| bad("invalid_link"))?;
    if !shaped(&body.token, 128) {
        return Err(bad("invalid_link"));
    }
    let (user, _) = db::peek_claim(&pool, &body.token)
        .await
        .map_err(failed)?
        .ok_or_else(|| bad("invalid_link"))?;
    let (username, hash) = checked(&pool, Some(&user), &body.username, body.password).await?;
    // A member who already has a built-in identity keeps it: the same account either way.
    let subject = match db::subject_of(&pool, &user).await.map_err(failed)? {
        Some(subject) => subject,
        None => new_subject().to_string(),
    };
    let codes = db::new_recovery_codes(RECOVERY_CODES);
    let seeded = db::claim_with_password(
        &pool,
        &PasswordClaim {
            token: &body.token,
            user_id: &user,
            subject: &subject,
            password: NewPassword {
                username: &username,
                hash: &hash,
            },
            codes: &codes,
        },
    )
    .await
    .map_err(|error| refused(error, "invalid_link"))?;
    USERNAME.forgive(&username);
    tracing::info!(user_id = %user, "password set on an existing account");
    Ok(Json(Claimed {
        codes: seeded.then_some(codes),
    }))
}

#[cfg(test)]
mod tests {
    use super::{hash, username, verify};
    use db::PasswordRules;

    fn password_problem(password: &str, username: &str) -> Option<&'static str> {
        super::password_problem(password, username, &PasswordRules::default())
    }

    #[test]
    fn a_username_is_lower_case_letters_digits_and_three_marks() {
        assert_eq!(username(" Ada.L-1_ ").as_deref(), Some("ada.l-1_"));
        assert_eq!(username(&"a".repeat(32)).map(|name| name.len()), Some(32));
        for bad in ["", "ab", "a b c", "ada@example.org", "адa", "ada\n1x"] {
            assert_eq!(username(bad), None, "{bad}");
        }
        assert_eq!(username(&"a".repeat(33)), None);
    }

    #[test]
    fn a_password_is_12_to_128_characters_without_the_username() {
        assert_eq!(
            password_problem("elevenchars", "ada"),
            Some("password_length")
        );
        assert_eq!(password_problem("twelve chars", "ada"), None);
        // Characters, not bytes.
        assert_eq!(password_problem(&"é".repeat(128), "ada"), None);
        assert_eq!(
            password_problem(&"x".repeat(129), "ada"),
            Some("password_length")
        );
        assert_eq!(
            password_problem("My name is ADA!", "ada"),
            Some("password_has_username")
        );
    }

    #[test]
    fn the_owners_rules_are_what_a_password_is_held_to() {
        let rules = PasswordRules {
            min_length: 8,
            mixed_case: true,
            number: true,
            symbol: true,
        };
        let problem = |password| super::password_problem(password, "ada", &rules);
        assert_eq!(problem("Ab1!xyz"), Some("password_length"));
        for lacking in ["ab1!wxyz", "AB1!WXYZ", "Abc!wxyz", "Abc1wxyz"] {
            assert_eq!(problem(lacking), Some("password_complexity"), "{lacking}");
        }
        for fine in ["Ab1!wxyz", "Éé1 wxyz"] {
            assert_eq!(problem(fine), None, "{fine}");
        }
        let long = PasswordRules {
            min_length: 20,
            ..PasswordRules::default()
        };
        assert_eq!(
            super::password_problem("nineteen characters", "ada", &long),
            Some("password_length")
        );
    }

    #[test]
    fn a_hash_is_salted_argon2id_and_only_its_password_matches() {
        let first = hash("correct horse battery").expect("hash");
        let second = hash("correct horse battery").expect("hash");
        assert_ne!(first, second);
        assert!(
            first.starts_with("$argon2id$v=19$m=19456,t=2,p=1$"),
            "{first}"
        );
        assert!(first.len() <= 256);
        assert!(verify("correct horse battery", Some(&first)));
        assert!(!verify("correct horse batterz", Some(&first)));
        assert!(!verify("correct horse battery", None));
        assert!(!verify("correct horse battery", Some("not a hash")));
    }
}

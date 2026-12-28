//! Username and password sign-in, the rows behind it.
//!
//! A password is one more credential on the account's built-in identity, the one its passkeys use
//! (`passkey.rs`), so an account may have either or both. The table is reached only through the
//! `app_password_*` functions of migration 0066. A password never comes here, only its hash.

use serde::{Deserialize, Serialize};
use sqlx::{PgPool, Postgres, Transaction};

use crate::auth::{sign_in_in, Groups, Profile, SignedIn};
use crate::outbox::emit;
use crate::passkey::{attach_in, code_hashes, from_pg, seed_in, PasskeyError, PASSKEY_ISSUER};
use crate::session::token_digest;
use crate::transfer::{remove_transfer_blobs, revoke_user_transfers};
use crate::{CommunityError, DbError};

/// What the owner asks of a new password. Checked when one is set, never at sign-in.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PasswordRules {
    pub min_length: i16,
    /// An upper case letter and a lower case one.
    pub mixed_case: bool,
    pub number: bool,
    /// Something that is neither a letter nor a number.
    pub symbol: bool,
}

impl PasswordRules {
    /// The lengths an owner may choose from, as the columns' check has them.
    pub fn valid(&self) -> bool {
        (8..=64).contains(&self.min_length)
    }
}

/// What the columns start as.
impl Default for PasswordRules {
    fn default() -> Self {
        Self {
            min_length: 12,
            mixed_case: false,
            number: false,
            symbol: false,
        }
    }
}

/// No caller: the sign-in pages show these to whoever is choosing a password.
pub async fn password_rules(pool: &PgPool) -> Result<PasswordRules, DbError> {
    let (min_length, mixed_case, number, symbol) =
        sqlx::query_as("SELECT min_length, mixed_case, number, symbol FROM app_password_rules()")
            .fetch_one(pool)
            .await?;
    Ok(PasswordRules {
        min_length,
        mixed_case,
        number,
        symbol,
    })
}

/// What a sign-in is checked against.
pub struct FoundPassword {
    pub user_id: String,
    pub subject: String,
    pub password_hash: String,
}

pub async fn find_password(
    pool: &PgPool,
    username: &str,
) -> Result<Option<FoundPassword>, PasskeyError> {
    let row: Option<(String, String, String)> =
        sqlx::query_as("SELECT user_id::text, subject, password_hash FROM app_password_find($1)")
            .bind(username)
            .fetch_optional(pool)
            .await
            .map_err(from_pg)?;
    Ok(row.map(|(user_id, subject, password_hash)| FoundPassword {
        user_id,
        subject,
        password_hash,
    }))
}

/// The username an account signs in with. Only for someone who has proved the account is theirs.
pub async fn username_of(pool: &PgPool, user_id: &str) -> Result<Option<String>, PasskeyError> {
    sqlx::query_scalar("SELECT app_password_username($1::uuid)")
        .bind(user_id)
        .fetch_one(pool)
        .await
        .map_err(from_pg)
}

/// Whether anyone other than `user_id` signs in with `username`.
pub async fn username_taken(
    pool: &PgPool,
    username: &str,
    user_id: Option<&str>,
) -> Result<bool, PasskeyError> {
    sqlx::query_scalar("SELECT app_password_username_taken($1, $2::uuid)")
        .bind(username)
        .bind(user_id)
        .fetch_one(pool)
        .await
        .map_err(from_pg)
}

fn community(error: CommunityError) -> PasskeyError {
    match error {
        CommunityError::Database(error) => PasskeyError::Database(error),
        _ => PasskeyError::Invalid,
    }
}

/// A username and the hash of its password.
#[derive(Clone, Copy)]
pub struct NewPassword<'a> {
    pub username: &'a str,
    pub hash: &'a str,
}

/// Sets it, and ends every session the account has when it replaced another: whoever the old
/// password let in is out. Returns the transfer blobs to remove once the transaction holds.
async fn set_in(
    tx: &mut Transaction<'_, Postgres>,
    user_id: &str,
    subject: &str,
    password: NewPassword<'_>,
) -> Result<Vec<String>, PasskeyError> {
    let replaced: bool = sqlx::query_scalar("SELECT app_password_set($1::uuid, $2, $3, $4)")
        .bind(user_id)
        .bind(subject)
        .bind(password.username)
        .bind(password.hash)
        .fetch_one(&mut **tx)
        .await
        .map_err(from_pg)?;
    if !replaced {
        return Ok(Vec::new());
    }
    // They have just proved the account is theirs, and `app_transfer_revoke_user` asks who calls.
    sqlx::query("SELECT set_config('app.user_id', $1, true)")
        .bind(user_id)
        .execute(&mut **tx)
        .await
        .map_err(from_pg)?;
    sqlx::query("DELETE FROM sessions WHERE user_id = $1::uuid")
        .bind(user_id)
        .execute(&mut **tx)
        .await
        .map_err(from_pg)?;
    let blobs = revoke_user_transfers(tx, user_id)
        .await
        .map_err(community)?;
    emit(
        tx,
        "session.ended",
        serde_json::json!({ "user_id": user_id }),
    )
    .await
    .map_err(community)?;
    Ok(blobs)
}

pub struct PasswordSignup<'a> {
    pub subject: &'a str,
    pub display_name: &'a str,
    pub invite_hash: &'a [u8],
    pub password: NewPassword<'a>,
    pub codes: &'a [String],
}

/// A new member: the account, the invite, the password and the first recovery codes, or none of
/// them. A refused invite or a username someone just took spends nothing.
pub async fn signup_with_password(
    pool: &PgPool,
    signup: &PasswordSignup<'_>,
) -> Result<SignedIn, PasskeyError> {
    let hashes = code_hashes(signup.codes)?;
    let mut tx = pool.begin().await.map_err(from_pg)?;
    let profile = Profile {
        issuer: PASSKEY_ISSUER.to_string(),
        subject: signup.subject.to_string(),
        email: None,
        name: Some(signup.display_name.to_string()),
        sid: None,
    };
    let signed_in = sign_in_in(
        &mut tx,
        &profile,
        Some(signup.invite_hash),
        Groups::default(),
    )
    .await?;
    set_in(&mut tx, &signed_in.user_id, signup.subject, signup.password).await?;
    seed_in(&mut tx, &signed_in.user_id, &hashes).await?;
    tx.commit().await.map_err(from_pg)?;
    Ok(signed_in)
}

pub struct PasswordClaim<'a> {
    pub token: &'a str,
    pub user_id: &'a str,
    pub subject: &'a str,
    pub password: NewPassword<'a>,
    pub codes: &'a [String],
}

/// A claim link spent on a username and password: the first or a new one, on the existing
/// account. Returns whether a first set of recovery codes was made, as `claim` does.
pub async fn claim_with_password(
    pool: &PgPool,
    claim: &PasswordClaim<'_>,
) -> Result<bool, PasskeyError> {
    let hashes = code_hashes(claim.codes)?;
    let mut tx = pool.begin().await.map_err(from_pg)?;
    sqlx::query("SELECT app_passkey_claim_consume($1, $2::uuid)")
        .bind(token_digest(claim.token).as_slice())
        .bind(claim.user_id)
        .execute(&mut *tx)
        .await
        .map_err(from_pg)?;
    attach_in(&mut tx, claim.user_id, claim.subject).await?;
    let blobs = set_in(&mut tx, claim.user_id, claim.subject, claim.password).await?;
    let seeded = seed_in(&mut tx, claim.user_id, &hashes).await?;
    tx.commit().await.map_err(from_pg)?;
    remove_transfer_blobs(&blobs);
    Ok(seeded)
}

pub struct PasswordRecovery<'a> {
    pub code_hash: &'a [u8],
    pub user_id: &'a str,
    pub subject: &'a str,
    pub password: NewPassword<'a>,
}

/// Spends a recovery code on a new password, together. Returns the codes left.
pub async fn recover_with_password(
    pool: &PgPool,
    recovery: &PasswordRecovery<'_>,
) -> Result<i32, PasskeyError> {
    let mut tx = pool.begin().await.map_err(from_pg)?;
    let left: i32 = sqlx::query_scalar("SELECT app_passkey_recovery_consume($1, $2::uuid)")
        .bind(recovery.code_hash)
        .bind(recovery.user_id)
        .fetch_one(&mut *tx)
        .await
        .map_err(from_pg)?;
    attach_in(&mut tx, recovery.user_id, recovery.subject).await?;
    let blobs = set_in(
        &mut tx,
        recovery.user_id,
        recovery.subject,
        recovery.password,
    )
    .await?;
    tx.commit().await.map_err(from_pg)?;
    remove_transfer_blobs(&blobs);
    Ok(left)
}

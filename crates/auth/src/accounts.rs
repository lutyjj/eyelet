//! Accounts backed by argon2id passwords or verified OIDC identities.

use std::num::NonZero;
use std::sync::{Arc, LazyLock};

use serde::Serialize;
use sqlx::{Row, SqlitePool};
use tokio::sync::Semaphore;

use crate::clock::Clock;

/// A signed-in user account.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct Account {
    pub id: i64,
    pub name: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub username: Option<String>,
    pub administrator: bool,
}

#[derive(Debug, thiserror::Error)]
pub enum AccountError {
    #[error("account storage: {0}")]
    Storage(#[from] sqlx::Error),
    #[error("a password could not be hashed")]
    Hash,
}

/// SQLite-backed account store.
#[derive(Clone)]
pub struct Accounts {
    pool: SqlitePool,
    clock: Arc<dyn Clock>,
}

impl Accounts {
    #[must_use]
    pub fn new(pool: SqlitePool, clock: Arc<dyn Clock>) -> Self {
        // Made here, or the first unknown username would take longer than a known one.
        LazyLock::force(&UNKNOWN_USER_HASH);
        Self { pool, clock }
    }

    /// Returns whether at least one account exists.
    ///
    /// # Errors
    ///
    /// Returns an error when SQLite fails.
    pub async fn exist(&self) -> Result<bool, AccountError> {
        let row = sqlx::query("SELECT EXISTS (SELECT 1 FROM accounts) AS has_any")
            .fetch_one(&self.pool)
            .await?;
        Ok(row.get::<i64, _>("has_any") != 0)
    }

    /// Creates the first account (with `administrator = true`); returns `None`
    /// if an account already exists.
    ///
    /// # Errors
    ///
    /// Returns an error when storage or password hashing fails.
    pub async fn create_first(
        &self,
        name: &str,
        username: &str,
        password: String,
    ) -> Result<Option<Account>, AccountError> {
        if self.exist().await? {
            return Ok(None);
        }
        let password_hash = hash(password).await?;
        let now = self.clock.now();
        let mut tx = self.pool.begin_with("BEGIN IMMEDIATE").await?;
        let exists = sqlx::query("SELECT EXISTS (SELECT 1 FROM accounts) AS has_any")
            .fetch_one(&mut *tx)
            .await?
            .get::<i64, _>("has_any")
            != 0;
        if exists {
            return Ok(None);
        }
        let id: i64 = sqlx::query_scalar(
            "INSERT INTO accounts (name, username, password_hash, administrator, created_at)
             VALUES (?, ?, ?, 1, ?) RETURNING id",
        )
        .bind(name)
        .bind(username)
        .bind(&password_hash)
        .bind(now)
        .fetch_one(&mut *tx)
        .await?;
        tx.commit().await?;
        tracing::info!(account = id, administrator = true, "account created");
        Ok(Some(Account {
            id,
            name: name.to_owned(),
            username: Some(username.to_owned()),
            administrator: true,
        }))
    }

    /// Verifies a username and password. Unknown usernames run a decoy argon2id
    /// verification to avoid timing oracles.
    ///
    /// # Errors
    ///
    /// Returns an error when SQLite fails.
    pub async fn with_password(
        &self,
        username: &str,
        password: String,
    ) -> Result<Option<Account>, AccountError> {
        let row = sqlx::query(
            "SELECT id, name, password_hash, administrator
             FROM accounts WHERE username = ? AND password_hash IS NOT NULL",
        )
        .bind(username)
        .fetch_optional(&self.pool)
        .await?;
        let Some(row) = row else {
            verify_unknown(password).await;
            return Ok(None);
        };
        let stored: String = row.get("password_hash");
        Ok(verify(password, stored).await.then(|| Account {
            id: row.get("id"),
            name: row.get("name"),
            username: Some(username.to_owned()),
            administrator: row.get::<i64, _>("administrator") != 0,
        }))
    }

    /// Finds or provisions the account for `(issuer, subject)`. The first
    /// account created on an empty database becomes an administrator.
    ///
    /// # Errors
    ///
    /// Returns an error when SQLite fails.
    pub async fn with_oidc(
        &self,
        issuer: &str,
        subject: &str,
        name: &str,
    ) -> Result<Account, AccountError> {
        let now = self.clock.now();
        let mut tx = self.pool.begin_with("BEGIN IMMEDIATE").await?;
        let existing = sqlx::query(
            "SELECT id, name, username, administrator
             FROM accounts WHERE oidc_issuer = ? AND oidc_subject = ?",
        )
        .bind(issuer)
        .bind(subject)
        .fetch_optional(&mut *tx)
        .await?;
        if let Some(row) = existing {
            tx.commit().await?;
            return Ok(account_from_row(&row));
        }
        let has_any = sqlx::query("SELECT EXISTS (SELECT 1 FROM accounts) AS has_any")
            .fetch_one(&mut *tx)
            .await?
            .get::<i64, _>("has_any")
            != 0;
        let administrator = i64::from(!has_any);
        let id: i64 = sqlx::query_scalar(
            "INSERT INTO accounts (name, oidc_issuer, oidc_subject, administrator, created_at)
             VALUES (?, ?, ?, ?, ?) RETURNING id",
        )
        .bind(name)
        .bind(issuer)
        .bind(subject)
        .bind(administrator)
        .bind(now)
        .fetch_one(&mut *tx)
        .await?;
        tx.commit().await?;
        tracing::info!(account = id, administrator = !has_any, "account created");
        Ok(Account {
            id,
            name: name.to_owned(),
            username: None,
            administrator: !has_any,
        })
    }
}

pub(crate) fn account_from_row(row: &sqlx::sqlite::SqliteRow) -> Account {
    Account {
        id: row.get("id"),
        name: row.get("name"),
        username: row.get("username"),
        administrator: row.get::<i64, _>("administrator") != 0,
    }
}

/// Decoy argon2id hash verified against when a username does not exist.
static UNKNOWN_USER_HASH: LazyLock<String> =
    LazyLock::new(|| password_auth::generate_hash("no account has this password"));

/// Caps concurrent argon2id hashes (~19 MiB each) so unauthenticated requests
/// cannot exhaust memory.
static HASHING: LazyLock<Arc<Semaphore>> = LazyLock::new(|| {
    Arc::new(Semaphore::new(
        std::thread::available_parallelism().map_or(2, NonZero::get),
    ))
});

async fn bounded<T: Send + 'static>(
    places: &Arc<Semaphore>,
    work: impl FnOnce() -> T + Send + 'static,
) -> Option<T> {
    let place = Arc::clone(places).acquire_owned().await.ok()?;
    tokio::task::spawn_blocking(move || {
        let done = work();
        drop(place);
        done
    })
    .await
    .ok()
}

async fn hash(password: String) -> Result<String, AccountError> {
    bounded(&HASHING, move || password_auth::generate_hash(password))
        .await
        .ok_or(AccountError::Hash)
}

async fn verify(password: String, stored: String) -> bool {
    bounded(&HASHING, move || {
        password_auth::verify_password(password, &stored).is_ok()
    })
    .await
    .unwrap_or(false)
}

async fn verify_unknown(password: String) {
    bounded(&HASHING, move || {
        password_auth::verify_password(password, &UNKNOWN_USER_HASH).is_ok()
    })
    .await;
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn password_verifies_against_its_own_hash() {
        let stored = hash("correct horse battery".to_owned()).await.unwrap();
        assert!(stored.starts_with("$argon2id$"), "{stored}");
        assert!(verify("correct horse battery".to_owned(), stored.clone()).await);
        assert!(!verify("wrong password".to_owned(), stored).await);
    }

    #[tokio::test]
    async fn unknown_user_hash_matches_no_password() {
        assert!(UNKNOWN_USER_HASH.starts_with("$argon2id$"));
        assert!(!verify(String::new(), UNKNOWN_USER_HASH.clone()).await);
    }
}

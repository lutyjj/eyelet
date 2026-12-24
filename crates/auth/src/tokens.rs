//! Personal access tokens (`Authorization: Bearer <secret>`), stored as SHA-256
//! hashes in SQLite.

use std::sync::Arc;

use serde::Serialize;
use sqlx::{Row, SqlitePool};

use crate::accounts::{Account, account_from_row};
use crate::clock::Clock;
use crate::keys;

/// Seconds between two notes of a token's use, so that a busy token does not
/// take SQLite's one write lock on every request.
const NOTED_EVERY: i64 = 60;

/// A personal access token as returned to its owner (never includes the secret).
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct Token {
    pub id: i64,
    pub name: String,
    pub read_only: bool,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub scopes: Vec<String>,
    pub created_at: i64,
    pub last_used_at: Option<i64>,
}

/// The verified identity and restrictions of a personal access token.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Grant {
    pub account: Account,
    pub read_only: bool,
    pub scopes: Vec<String>,
}

/// SQLite-backed personal access token store.
#[derive(Clone)]
pub struct Tokens {
    pool: SqlitePool,
    clock: Arc<dyn Clock>,
}

impl Tokens {
    #[must_use]
    pub fn new(pool: SqlitePool, clock: Arc<dyn Clock>) -> Self {
        Self { pool, clock }
    }

    /// Creates a token for `account_id` and returns `(Token, secret)`. The
    /// plaintext secret is returned once and never stored.
    ///
    /// # Errors
    ///
    /// Returns an error when SQLite fails.
    pub async fn create(
        &self,
        account_id: i64,
        name: &str,
        read_only: bool,
        scopes: &[String],
    ) -> Result<(Token, String), sqlx::Error> {
        let secret = keys::new_token();
        let token_hash = keys::token_hash(&secret);
        let now = self.clock.now();
        let normalized = normalize_scopes(scopes);
        let scopes_text = (!normalized.is_empty()).then(|| normalized.join(" "));
        let id: i64 = sqlx::query_scalar(
            "INSERT INTO access_tokens (account_id, name, token_hash, read_only, scopes, created_at)
             VALUES (?, ?, ?, ?, ?, ?) RETURNING id",
        )
        .bind(account_id)
        .bind(name)
        .bind(&token_hash)
        .bind(i64::from(read_only))
        .bind(scopes_text.as_deref())
        .bind(now)
        .fetch_one(&self.pool)
        .await?;
        tracing::info!(
            account = account_id,
            token = id,
            read_only,
            "access token created"
        );
        let token = Token {
            id,
            name: name.to_owned(),
            read_only,
            scopes: normalized,
            created_at: now,
            last_used_at: None,
        };
        Ok((token, secret))
    }

    /// Lists all tokens belonging to `account_id`, newest first.
    ///
    /// # Errors
    ///
    /// Returns an error when SQLite fails.
    pub async fn list(&self, account_id: i64) -> Result<Vec<Token>, sqlx::Error> {
        let rows = sqlx::query(
            "SELECT id, name, read_only, scopes, created_at, last_used_at
             FROM access_tokens WHERE account_id = ? ORDER BY created_at DESC, id DESC",
        )
        .bind(account_id)
        .fetch_all(&self.pool)
        .await?;
        Ok(rows
            .into_iter()
            .map(|row| Token {
                id: row.get("id"),
                name: row.get("name"),
                read_only: row.get::<i64, _>("read_only") != 0,
                scopes: parse_scopes(row.get::<Option<String>, _>("scopes").as_deref()),
                created_at: row.get("created_at"),
                last_used_at: row.get("last_used_at"),
            })
            .collect())
    }

    /// Revokes one token belonging to `account_id`; returns `false` if not found.
    ///
    /// # Errors
    ///
    /// Returns an error when SQLite fails.
    pub async fn revoke(&self, account_id: i64, id: i64) -> Result<bool, sqlx::Error> {
        let result = sqlx::query("DELETE FROM access_tokens WHERE id = ? AND account_id = ?")
            .bind(id)
            .bind(account_id)
            .execute(&self.pool)
            .await?;
        let revoked = result.rows_affected() == 1;
        if revoked {
            tracing::info!(account = account_id, token = id, "access token revoked");
        }
        Ok(revoked)
    }

    /// Resolves a bearer secret into its [`Grant`], and notes its use when the last
    /// one noted is [`NOTED_EVERY`] old.
    ///
    /// # Errors
    ///
    /// Returns an error when SQLite fails.
    pub async fn grant(&self, secret: &str) -> Result<Option<Grant>, sqlx::Error> {
        let token_hash = keys::token_hash(secret);
        let now = self.clock.now();
        let row = sqlx::query(
            "SELECT accounts.id, accounts.name, accounts.username, accounts.administrator,
                    access_tokens.read_only, access_tokens.scopes, access_tokens.last_used_at
             FROM access_tokens JOIN accounts ON accounts.id = access_tokens.account_id
             WHERE access_tokens.token_hash = ?",
        )
        .bind(&token_hash)
        .fetch_optional(&self.pool)
        .await?;
        let Some(row) = row else {
            return Ok(None);
        };
        let noted: Option<i64> = row.get("last_used_at");
        if noted.is_none_or(|noted| now - noted >= NOTED_EVERY) {
            let written =
                sqlx::query("UPDATE access_tokens SET last_used_at = ? WHERE token_hash = ?")
                    .bind(now)
                    .bind(&token_hash)
                    .execute(&self.pool)
                    .await;
            if let Err(error) = written {
                tracing::warn!(%error, "a token's last use could not be noted");
            }
        }
        Ok(Some(Grant {
            account: account_from_row(&row),
            read_only: row.get::<i64, _>("read_only") != 0,
            scopes: parse_scopes(row.get::<Option<String>, _>("scopes").as_deref()),
        }))
    }
}

fn normalize_scopes(scopes: &[String]) -> Vec<String> {
    scopes
        .iter()
        .flat_map(|s| s.split_whitespace())
        .map(str::to_owned)
        .collect()
}

fn parse_scopes(raw: Option<&str>) -> Vec<String> {
    raw.unwrap_or_default()
        .split_whitespace()
        .map(str::to_owned)
        .collect()
}

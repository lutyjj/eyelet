//! Idempotent SQLite schema for accounts, sessions, OIDC flows, and personal
//! access tokens.

use sqlx::SqlitePool;

const STATEMENTS: &[&str] = &[
    "CREATE TABLE IF NOT EXISTS accounts (
        id INTEGER PRIMARY KEY,
        name TEXT NOT NULL,
        username TEXT UNIQUE,
        password_hash TEXT,
        oidc_issuer TEXT,
        oidc_subject TEXT,
        administrator INTEGER NOT NULL DEFAULT 0,
        created_at INTEGER NOT NULL,
        UNIQUE (oidc_issuer, oidc_subject),
        CHECK ((username IS NULL) = (password_hash IS NULL)),
        CHECK ((oidc_issuer IS NULL) = (oidc_subject IS NULL))
    ) STRICT",
    "CREATE TABLE IF NOT EXISTS sessions (
        token_hash BLOB PRIMARY KEY,
        account_id INTEGER NOT NULL REFERENCES accounts (id) ON DELETE CASCADE,
        expires_at INTEGER NOT NULL
    ) STRICT",
    "CREATE TABLE IF NOT EXISTS oidc_flows (
        binding_hash BLOB PRIMARY KEY,
        state TEXT NOT NULL,
        nonce TEXT NOT NULL,
        pkce_verifier TEXT NOT NULL,
        expires_at INTEGER NOT NULL
    ) STRICT",
    "CREATE TABLE IF NOT EXISTS access_tokens (
        id INTEGER PRIMARY KEY,
        account_id INTEGER NOT NULL REFERENCES accounts (id) ON DELETE CASCADE,
        name TEXT NOT NULL,
        token_hash BLOB NOT NULL UNIQUE,
        read_only INTEGER NOT NULL DEFAULT 0,
        scopes TEXT,
        created_at INTEGER NOT NULL,
        last_used_at INTEGER
    ) STRICT",
    "CREATE INDEX IF NOT EXISTS access_tokens_by_account ON access_tokens (account_id)",
];

/// Creates the auth tables and indexes if they do not already exist.
///
/// # Errors
///
/// Returns an error if SQLite rejects any DDL statement.
pub async fn migrate(pool: &SqlitePool) -> Result<(), sqlx::Error> {
    for statement in STATEMENTS {
        sqlx::query(*statement).execute(pool).await?;
    }
    Ok(())
}

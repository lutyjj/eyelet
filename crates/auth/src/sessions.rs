//! Opaque browser sessions stored as SHA-256 hashes in SQLite and carried in
//! `HttpOnly`, `SameSite=Lax` cookies.

use std::sync::Arc;

use cookie::{Cookie, SameSite};
use http::HeaderMap;
use sqlx::SqlitePool;

use crate::accounts::{Account, account_from_row};
use crate::clock::Clock;
use crate::keys;

/// Default session lifetime (30 days).
pub const DEFAULT_SESSION_SECONDS: i64 = 30 * 24 * 60 * 60;

/// SQLite-backed browser session store.
#[derive(Clone)]
pub struct Sessions {
    pool: SqlitePool,
    clock: Arc<dyn Clock>,
    lifetime_seconds: i64,
}

impl Sessions {
    #[must_use]
    pub fn new(pool: SqlitePool, clock: Arc<dyn Clock>, lifetime_seconds: i64) -> Self {
        Self {
            pool,
            clock,
            lifetime_seconds,
        }
    }

    #[must_use]
    pub fn lifetime_seconds(&self) -> i64 {
        self.lifetime_seconds
    }

    /// Starts a new session for `account_id` and returns its opaque secret.
    ///
    /// # Errors
    ///
    /// Returns an error when SQLite fails.
    pub async fn start(&self, account_id: i64) -> Result<String, sqlx::Error> {
        let token = keys::new_token();
        let token_hash = keys::token_hash(&token);
        let now = self.clock.now();
        let expires_at = now + self.lifetime_seconds;
        sqlx::query("DELETE FROM sessions WHERE expires_at <= ?")
            .bind(now)
            .execute(&self.pool)
            .await?;
        sqlx::query("INSERT INTO sessions (token_hash, account_id, expires_at) VALUES (?, ?, ?)")
            .bind(&token_hash)
            .bind(account_id)
            .bind(expires_at)
            .execute(&self.pool)
            .await?;
        Ok(token)
    }

    /// Looks up the account owning an active session token.
    ///
    /// # Errors
    ///
    /// Returns an error when SQLite fails.
    pub async fn account(&self, token: &str) -> Result<Option<Account>, sqlx::Error> {
        let token_hash = keys::token_hash(token);
        let now = self.clock.now();
        let row = sqlx::query(
            "SELECT accounts.id, accounts.name, accounts.username, accounts.administrator
             FROM sessions JOIN accounts ON accounts.id = sessions.account_id
             WHERE sessions.token_hash = ? AND sessions.expires_at > ?",
        )
        .bind(&token_hash)
        .bind(now)
        .fetch_optional(&self.pool)
        .await?;
        Ok(row.as_ref().map(account_from_row))
    }

    /// Deletes a session token.
    ///
    /// # Errors
    ///
    /// Returns an error when SQLite fails.
    pub async fn end(&self, token: &str) -> Result<(), sqlx::Error> {
        let token_hash = keys::token_hash(token);
        sqlx::query("DELETE FROM sessions WHERE token_hash = ?")
            .bind(&token_hash)
            .execute(&self.pool)
            .await?;
        Ok(())
    }
}

/// Decides whether cookies carry `Secure` and the `__Host-` prefix.
///
/// Uses the configured public URL scheme when set; otherwise falls back to
/// `X-Forwarded-Proto: https`.
#[derive(Debug, Clone, Copy)]
pub struct CookiePolicy {
    configured: Option<bool>,
}

impl CookiePolicy {
    #[must_use]
    pub fn new(public_url_is_https: Option<bool>) -> Self {
        Self {
            configured: public_url_is_https,
        }
    }

    #[must_use]
    pub fn secure(self, headers: &HeaderMap) -> bool {
        self.configured.unwrap_or_else(|| forwarded_https(headers))
    }
}

/// Whether `X-Forwarded-Proto` indicates HTTPS.
fn forwarded_https(headers: &HeaderMap) -> bool {
    headers
        .get("x-forwarded-proto")
        .and_then(|value| value.to_str().ok())
        .and_then(|value| value.split(',').next())
        .is_some_and(|proto| proto.trim().eq_ignore_ascii_case("https"))
}

/// Cookie kind owned by `eyelet-auth`.
#[derive(Debug, Clone, Copy)]
pub enum CookieKind {
    Session,
    OidcFlow,
}

/// Per-application cookie names (`{prefix}_session` / `__Host-{prefix}_session`).
#[derive(Debug, Clone)]
pub struct CookieNames {
    session: String,
    secure_session: String,
    oidc_flow: String,
    secure_oidc_flow: String,
}

impl CookieNames {
    #[must_use]
    pub fn new(prefix: &str) -> Self {
        Self {
            session: format!("{prefix}_session"),
            secure_session: format!("__Host-{prefix}_session"),
            oidc_flow: format!("{prefix}_oidc"),
            secure_oidc_flow: format!("__Host-{prefix}_oidc"),
        }
    }

    #[must_use]
    pub fn name(&self, kind: CookieKind, secure: bool) -> &str {
        match (kind, secure) {
            (CookieKind::Session, false) => &self.session,
            (CookieKind::Session, true) => &self.secure_session,
            (CookieKind::OidcFlow, false) => &self.oidc_flow,
            (CookieKind::OidcFlow, true) => &self.secure_oidc_flow,
        }
    }

    /// Formats a `Set-Cookie` header value with `HttpOnly; SameSite=Lax; Path=/`.
    #[must_use]
    pub fn set(&self, kind: CookieKind, value: String, seconds: i64, secure: bool) -> String {
        Cookie::build((self.name(kind, secure), value))
            .path("/")
            .http_only(true)
            .same_site(SameSite::Lax)
            .secure(secure)
            .max_age(cookie::time::Duration::seconds(seconds))
            .build()
            .to_string()
    }

    /// Formats a `Set-Cookie` header value that clears the cookie.
    #[must_use]
    pub fn clear(&self, kind: CookieKind, secure: bool) -> String {
        self.set(kind, String::new(), 0, secure)
    }

    /// Extracts this cookie's value from a `Cookie` request header.
    #[must_use]
    pub fn read(&self, kind: CookieKind, header: &str, secure: bool) -> Option<String> {
        let target = self.name(kind, secure);
        Cookie::split_parse(header)
            .filter_map(Result::ok)
            .find(|cookie| cookie.name() == target)
            .map(|cookie| cookie.value().to_owned())
            .filter(|value| !value.is_empty())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn cookies_use_prefix_and_host_prefix_over_tls() {
        let names = CookieNames::new("demo");
        let tls = names.set(CookieKind::Session, "abc".into(), 60, true);
        assert!(tls.starts_with("__Host-demo_session=abc"), "{tls}");
        for part in ["HttpOnly", "SameSite=Lax", "Secure", "Path=/", "Max-Age=60"] {
            assert!(tls.contains(part), "{tls} missing {part}");
        }
        let plain = names.set(CookieKind::Session, "abc".into(), 60, false);
        assert!(plain.starts_with("demo_session=abc") && !plain.contains("Secure"));
    }

    #[test]
    fn reads_only_matching_cookie_and_respects_policy() {
        let names = CookieNames::new("demo");
        let header = "other=1; demo_session=plain; __Host-demo_session=tls";
        assert_eq!(
            names.read(CookieKind::Session, header, false).as_deref(),
            Some("plain")
        );
        assert_eq!(
            names.read(CookieKind::Session, header, true).as_deref(),
            Some("tls")
        );
        assert_eq!(names.read(CookieKind::OidcFlow, header, false), None);

        let mut headers = HeaderMap::new();
        headers.insert("x-forwarded-proto", "HTTPS, http".parse().unwrap());
        assert!(CookiePolicy::new(None).secure(&headers));
        assert!(!CookiePolicy::new(Some(false)).secure(&headers));
    }
}

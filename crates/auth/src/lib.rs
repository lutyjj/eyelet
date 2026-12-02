//! Drop-in SQLite authentication, OIDC, personal access tokens, Tower
//! middleware, and `/auth/*` HTTP router.

mod accounts;
pub mod clock;
pub mod keys;
mod middleware;
mod oidc;
mod router;
mod schema;
mod sessions;
mod tokens;

use std::sync::Arc;

use axum::Router;
use bytes::Bytes;
use http::{HeaderMap, Method};
use sqlx::SqlitePool;
use url::Url;

pub use accounts::{Account, AccountError, Accounts};
pub use clock::{Clock, SystemClock};
pub use middleware::{AuthError, Caller, Credential, RequireAuthLayer, RequireAuthService};
pub use oidc::{FLOW_LIMIT, FLOW_SECONDS, Identity, Oidc, OidcError, OidcSettings, Started};
pub use sessions::{CookieKind, CookieNames, CookiePolicy, DEFAULT_SESSION_SECONDS, Sessions};
pub use tokens::{Grant, Token, Tokens};

/// Configuration errors returned by [`Auth::new`] or [`Config::from_env`].
#[derive(Debug, thiserror::Error)]
pub enum ConfigError {
    #[error("{0}")]
    Invalid(String),
}

/// Deployment configuration for [`Auth`].
#[derive(Debug, Clone)]
pub struct Config {
    /// Short application identifier used in cookie names (`{app}_session`) and
    /// HTTP User-Agent headers.
    pub app_name: String,
    /// Public origin URL (for example `https://app.example.test`). Required
    /// when OIDC is enabled; when set, its scheme decides `Secure` cookies.
    pub public_url: Option<String>,
    /// URL path prefix where [`Auth::router`] is mounted (default `"/auth"`).
    pub mount_prefix: String,
    /// Path the browser is redirected to after OIDC sign-in (default `"/"`).
    pub landing_path: String,
    /// Whether local password sign-in and first-account creation are enabled.
    pub password_sign_in: bool,
    /// Optional OpenID Connect provider settings.
    pub oidc: Option<OidcSettings>,
    /// Browser session lifetime in seconds (default 30 days).
    pub session_seconds: i64,
}

impl Config {
    /// Creates a default configuration for `app_name` (password sign-in on,
    /// mounted at `/auth`, landing at `/`, 30-day sessions).
    #[must_use]
    pub fn new(app_name: impl Into<String>) -> Self {
        Self {
            app_name: app_name.into(),
            public_url: None,
            mount_prefix: "/auth".to_owned(),
            landing_path: "/".to_owned(),
            password_sign_in: true,
            oidc: None,
            session_seconds: DEFAULT_SESSION_SECONDS,
        }
    }

    /// Reads configuration from environment variables prefixed with `env_prefix`:
    /// - `{PREFIX}_URL`
    /// - `{PREFIX}_PASSWORD_SIGN_IN` (default `true`)
    /// - `{PREFIX}_OIDC_ISSUER`
    /// - `{PREFIX}_OIDC_CLIENT_ID`
    /// - `{PREFIX}_OIDC_CLIENT_SECRET`
    /// - `{PREFIX}_OIDC_NAME` (default `"Single sign-on"`)
    ///
    /// # Errors
    ///
    /// Returns an error if OIDC settings are partially configured or if a
    /// boolean variable cannot be parsed.
    pub fn from_env(env_prefix: &str, app_name: impl Into<String>) -> Result<Self, ConfigError> {
        let mut config = Self::new(app_name);
        config.public_url = env_non_empty(&format!("{env_prefix}_URL"));
        if let Some(raw) = env_non_empty(&format!("{env_prefix}_PASSWORD_SIGN_IN")) {
            config.password_sign_in = match raw.to_ascii_lowercase().as_str() {
                "true" | "1" => true,
                "false" | "0" => false,
                _ => {
                    return Err(ConfigError::Invalid(format!(
                        "{env_prefix}_PASSWORD_SIGN_IN must be true or false"
                    )));
                }
            };
        }
        let issuer = env_non_empty(&format!("{env_prefix}_OIDC_ISSUER"));
        let client_id = env_non_empty(&format!("{env_prefix}_OIDC_CLIENT_ID"));
        let client_secret = env_non_empty(&format!("{env_prefix}_OIDC_CLIENT_SECRET"));
        let name = env_non_empty(&format!("{env_prefix}_OIDC_NAME"))
            .unwrap_or_else(|| "Single sign-on".to_owned());
        match (issuer, client_id, client_secret) {
            (Some(issuer), Some(client_id), Some(client_secret)) => {
                config.oidc = Some(OidcSettings {
                    issuer,
                    client_id,
                    client_secret,
                    name,
                });
            }
            (None, None, None) => {}
            _ => {
                return Err(ConfigError::Invalid(format!(
                    "set {env_prefix}_OIDC_ISSUER, {env_prefix}_OIDC_CLIENT_ID, and \
                     {env_prefix}_OIDC_CLIENT_SECRET together"
                )));
            }
        }
        Ok(config)
    }
}

fn env_non_empty(key: &str) -> Option<String> {
    std::env::var(key)
        .ok()
        .map(|value| value.trim().to_owned())
        .filter(|value| !value.is_empty())
}

struct Inner {
    accounts: Accounts,
    sessions: Sessions,
    tokens: Tokens,
    oidc: Option<Oidc>,
    cookie_policy: CookiePolicy,
    cookie_names: CookieNames,
    password_sign_in: bool,
    landing_path: String,
}

/// Shared, cheaply cloneable authentication handle owning SQLite stores, OIDC,
/// Tower middleware, and the `/auth/*` router.
#[derive(Clone)]
pub struct Auth(Arc<Inner>);

impl Auth {
    /// Creates the auth SQLite tables and indexes if they do not exist.
    ///
    /// # Errors
    ///
    /// Returns an error if SQLite rejects the schema statements.
    pub async fn migrate(pool: &SqlitePool) -> Result<(), sqlx::Error> {
        schema::migrate(pool).await
    }

    /// Constructs [`Auth`] from a SQLite pool, configuration, and clock.
    ///
    /// # Errors
    ///
    /// Returns an error if both password sign-in and OIDC are disabled, if OIDC
    /// is enabled without `public_url`, or if URLs or `app_name` are invalid.
    pub fn new(
        pool: SqlitePool,
        config: Config,
        clock: Arc<dyn Clock>,
    ) -> Result<Self, ConfigError> {
        if config.app_name.is_empty()
            || !config
                .app_name
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-'))
        {
            return Err(ConfigError::Invalid(
                "app_name must be non-empty ASCII letters, digits, `_`, or `-`".to_owned(),
            ));
        }
        if !config.password_sign_in && config.oidc.is_none() {
            return Err(ConfigError::Invalid(
                "disabling password sign-in requires OIDC configuration".to_owned(),
            ));
        }
        if config.session_seconds <= 0 {
            return Err(ConfigError::Invalid(
                "session_seconds must be positive".to_owned(),
            ));
        }
        let mount_prefix = normalize_mount_prefix(&config.mount_prefix)?;
        if !config.landing_path.starts_with('/')
            || http::HeaderValue::from_str(&config.landing_path).is_err()
        {
            return Err(ConfigError::Invalid(
                "landing_path must start with `/` and be a valid header value".to_owned(),
            ));
        }
        let public_url_is_https = match config.public_url.as_deref() {
            Some(raw) => {
                let parsed = Url::parse(raw).map_err(|error| {
                    ConfigError::Invalid(format!("invalid public_url: {error}"))
                })?;
                match parsed.scheme() {
                    "https" => Some(true),
                    "http" => Some(false),
                    scheme => {
                        return Err(ConfigError::Invalid(format!(
                            "public_url must use http or https, not {scheme}"
                        )));
                    }
                }
            }
            None => None,
        };
        let cookie_names = CookieNames::new(&config.app_name);
        let oidc = match config.oidc {
            Some(settings) => {
                let public_url = config.public_url.as_deref().ok_or_else(|| {
                    ConfigError::Invalid("OIDC sign-in requires public_url".to_owned())
                })?;
                let callback_url = format!(
                    "{}{mount_prefix}/oidc/callback",
                    public_url.trim_end_matches('/')
                );
                Some(
                    Oidc::new(
                        settings,
                        &callback_url,
                        &config.app_name,
                        cookie_names.clone(),
                        pool.clone(),
                        Arc::clone(&clock),
                    )
                    .map_err(ConfigError::Invalid)?,
                )
            }
            None => None,
        };
        let accounts = Accounts::new(pool.clone(), Arc::clone(&clock));
        let sessions = Sessions::new(pool.clone(), Arc::clone(&clock), config.session_seconds);
        let tokens = Tokens::new(pool, clock);
        Ok(Self(Arc::new(Inner {
            accounts,
            sessions,
            tokens,
            oidc,
            cookie_policy: CookiePolicy::new(public_url_is_https),
            cookie_names,
            password_sign_in: config.password_sign_in,
            landing_path: config.landing_path,
        })))
    }

    #[must_use]
    pub fn accounts(&self) -> &Accounts {
        &self.0.accounts
    }

    #[must_use]
    pub fn sessions(&self) -> &Sessions {
        &self.0.sessions
    }

    #[must_use]
    pub fn tokens(&self) -> &Tokens {
        &self.0.tokens
    }

    #[must_use]
    pub fn oidc(&self) -> Option<&Oidc> {
        self.0.oidc.as_ref()
    }

    #[must_use]
    pub fn cookie_policy(&self) -> CookiePolicy {
        self.0.cookie_policy
    }

    #[must_use]
    pub fn cookie_names(&self) -> &CookieNames {
        &self.0.cookie_names
    }

    #[must_use]
    pub fn password_sign_in(&self) -> bool {
        self.0.password_sign_in
    }

    #[must_use]
    pub fn landing_path(&self) -> &str {
        &self.0.landing_path
    }

    /// Authenticates one HTTP request from its headers and method.
    ///
    /// # Errors
    ///
    /// Returns [`AuthError::Unauthenticated`], [`AuthError::Forbidden`], or
    /// [`AuthError::Storage`].
    pub async fn authenticate(
        &self,
        headers: &HeaderMap,
        method: &Method,
    ) -> Result<Caller, AuthError> {
        middleware::authenticate(self, headers, method).await
    }

    /// Returns a Tower layer that enforces authentication and inserts
    /// [`Caller`] into request extensions, encoding rejections as
    /// `axum::body::Body`.
    #[must_use]
    pub fn layer(&self) -> RequireAuthLayer {
        RequireAuthLayer::new(self.clone())
    }

    /// Returns a Tower layer that enforces authentication with a custom
    /// response body adapter (for example `aws_smithy_http_server::body::boxed`).
    #[must_use]
    pub fn layer_with_body<RespB, F>(&self, wrap_body: F) -> RequireAuthLayer<F>
    where
        F: Fn(Bytes) -> RespB + Clone,
    {
        RequireAuthLayer::with_body(self.clone(), wrap_body)
    }

    /// Returns a drop-in `axum::Router` serving all `/auth/*` endpoints.
    pub fn router(&self) -> Router {
        router::router(self.clone())
    }
}

fn normalize_mount_prefix(prefix: &str) -> Result<String, ConfigError> {
    let trimmed = prefix.trim_end_matches('/');
    if trimmed.is_empty() || !trimmed.starts_with('/') {
        return Err(ConfigError::Invalid(
            "mount_prefix must start with `/` and not be root".to_owned(),
        ));
    }
    Ok(trimmed.to_owned())
}

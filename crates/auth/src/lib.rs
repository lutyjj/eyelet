//! Sign-in for a server that keeps its data in SQLite: passwords, an OpenID
//! Connect provider, browser sessions and personal access tokens, with the routes
//! that serve them and a Tower layer that asks for them.
//!
//! ```no_run
//! use std::sync::Arc;
//!
//! use axum::extract::Extension;
//! use axum::routing::get;
//! use axum::{Router, body::Body};
//! use eyelet_auth::{Auth, Caller, Config, SystemClock};
//!
//! # fn app(pool: sqlx::SqlitePool) -> Result<Router, eyelet_auth::ConfigError> {
//! // The pool's database holds the tables of `eyelet_auth::SCHEMA`.
//! let auth = Auth::new(pool, Config::new("demo"), Arc::new(SystemClock))?;
//! let api = Router::new()
//!     .route("/hello", get(|Extension(caller): Extension<Caller>| async move {
//!         format!("Hello, {}", caller.account.name)
//!     }))
//!     .layer(auth.layer(Body::from));
//! Ok(Router::new().nest("/auth", auth.router()).nest("/api", api))
//! # }
//! ```

mod accounts;
mod attempts;
mod clock;
mod keys;
mod middleware;
mod oidc;
mod router;
mod sessions;
mod tokens;

use std::sync::Arc;

use axum::Router;
use sqlx::SqlitePool;
use tower_http::auth::AsyncRequireAuthorizationLayer;
use url::Url;

pub use accounts::Account;
pub use clock::{Clock, SystemClock};
pub use middleware::{Caller, Credential, RequireAuth};
pub use oidc::OidcSettings;

use accounts::Accounts;
use attempts::Attempts;
use oidc::Oidc;
use sessions::{CookieNames, CookiePolicy, Sessions};
use tokens::Tokens;

/// The tables this crate reads and writes, as SQL that creates them. An app puts
/// them in a migration of its own; a release that changes them says how to.
pub const SCHEMA: &str = include_str!("../schema.sql");

/// What is wrong with a [`Config`].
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
    /// Whether local password sign-in and first-account creation are enabled.
    pub password_sign_in: bool,
    /// Optional OpenID Connect provider settings.
    pub oidc: Option<OidcSettings>,
}

impl Config {
    /// Password sign-in alone, mounted at `/auth`.
    #[must_use]
    pub fn new(app_name: impl Into<String>) -> Self {
        Self {
            app_name: app_name.into(),
            public_url: None,
            mount_prefix: "/auth".to_owned(),
            password_sign_in: true,
            oidc: None,
        }
    }
}

struct Inner {
    attempts: Attempts,
    accounts: Accounts,
    sessions: Sessions,
    tokens: Tokens,
    oidc: Option<Oidc>,
    cookie_policy: CookiePolicy,
    cookie_names: CookieNames,
    password_sign_in: bool,
}

/// Shared, cheaply cloneable authentication handle owning SQLite stores, OIDC,
/// Tower middleware, and the `/auth/*` router.
#[derive(Clone)]
pub struct Auth(Arc<Inner>);

impl Auth {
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
        let mount_prefix = normalize_mount_prefix(&config.mount_prefix)?;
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
        let sessions = Sessions::new(pool.clone(), Arc::clone(&clock));
        let tokens = Tokens::new(pool, clock);
        Ok(Self(Arc::new(Inner {
            attempts: Attempts::new(),
            accounts,
            sessions,
            tokens,
            oidc,
            cookie_policy: CookiePolicy::new(public_url_is_https),
            cookie_names,
            password_sign_in: config.password_sign_in,
        })))
    }

    fn attempts(&self) -> &Attempts {
        &self.0.attempts
    }

    fn accounts(&self) -> &Accounts {
        &self.0.accounts
    }

    fn sessions(&self) -> &Sessions {
        &self.0.sessions
    }

    fn tokens(&self) -> &Tokens {
        &self.0.tokens
    }

    fn oidc(&self) -> Option<&Oidc> {
        self.0.oidc.as_ref()
    }

    fn cookie_policy(&self) -> CookiePolicy {
        self.0.cookie_policy
    }

    fn cookie_names(&self) -> &CookieNames {
        &self.0.cookie_names
    }

    fn password_sign_in(&self) -> bool {
        self.0.password_sign_in
    }

    /// A Tower layer that answers a request without a good credential itself, and
    /// hands any other on with its [`Caller`] in the request's extensions.
    /// `wrap_body` makes the app's response body of the refusal's bytes, such as
    /// `axum::body::Body::from`.
    #[must_use]
    pub fn layer<F>(&self, wrap_body: F) -> AsyncRequireAuthorizationLayer<RequireAuth<F>> {
        AsyncRequireAuthorizationLayer::new(RequireAuth::new(self.clone(), wrap_body))
    }

    /// The routes, for the app to nest under [`Config::mount_prefix`].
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

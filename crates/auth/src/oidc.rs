//! OpenID Connect Authorization Code + PKCE flow with per-flow discovery and
//! browser-bound single-use flow state in SQLite.

use std::future::Future;
use std::pin::Pin;
use std::sync::Arc;
use std::time::Duration;

use chrono::{DateTime, Utc};
use openidconnect::core::{CoreAuthenticationFlow, CoreClient, CoreProviderMetadata};
use openidconnect::{
    AccessTokenHash, AuthorizationCode, ClientId, ClientSecret, CsrfToken, EndpointMaybeSet,
    EndpointNotSet, EndpointSet, HttpRequest, HttpResponse, IssuerUrl, Nonce, OAuth2TokenResponse,
    PkceCodeChallenge, PkceCodeVerifier, RedirectUrl, RequestTokenError, Scope, TokenResponse,
};
use sqlx::{Row, SqlitePool};

use crate::clock::Clock;
use crate::keys;
use crate::sessions::{CookieKind, CookieNames};

/// How long a browser has to finish an OIDC sign-in (10 minutes).
const FLOW_SECONDS: i64 = 10 * 60;

/// Sign-ins that may be under way at once. One more drops the oldest, so that
/// requests nobody finishes cannot fill the database.
const FLOW_LIMIT: i64 = 1024;

/// Deployment settings for one OpenID Connect provider.
#[derive(Clone)]
pub struct OidcSettings {
    pub issuer: String,
    pub client_id: String,
    pub client_secret: String,
    /// Display name shown on the sign-in button.
    pub name: String,
}

impl std::fmt::Debug for OidcSettings {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("OidcSettings")
            .field("issuer", &self.issuer)
            .field("client_id", &self.client_id)
            .field("client_secret", &"[redacted]")
            .field("name", &self.name)
            .finish()
    }
}

type DiscoveredClient = CoreClient<
    EndpointSet,
    EndpointNotSet,
    EndpointNotSet,
    EndpointNotSet,
    EndpointMaybeSet,
    EndpointMaybeSet,
>;

#[derive(Debug, thiserror::Error)]
pub enum OidcError {
    #[error("the OIDC provider could not be reached or described itself wrongly")]
    Unavailable,
    #[error("the OIDC provider's answer could not be verified")]
    Refused,
    #[error("sign-in storage: {0}")]
    Storage(#[from] sqlx::Error),
}

/// Output of starting an OIDC sign-in flow.
pub struct Started {
    pub location: String,
    pub cookie: String,
}

/// Verified user identity returned by the OIDC provider.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Identity {
    pub issuer: String,
    pub subject: String,
    pub name: String,
}

/// OpenID Connect client backed by SQLite flow storage.
#[derive(Clone)]
pub struct Oidc {
    issuer: IssuerUrl,
    client_id: ClientId,
    client_secret: ClientSecret,
    redirect: RedirectUrl,
    name: String,
    cookie_names: CookieNames,
    http: reqwest::Client,
    pool: SqlitePool,
    clock: Arc<dyn Clock>,
}

/// The client that reaches the provider. HTTPS trusts the host's certificate
/// store, so a provider behind a private CA works where the host trusts it.
/// Loading the store is the only part that can fail, as in a container without
/// one; the app still starts, and sign-in through the provider fails until the
/// host has a store and the app restarts. That is a workaround for reqwest, whose
/// builder fails without a store; it can go once a client loads the store when it
/// first needs it. The provider's redirects are the browser's to follow, never
/// this client's.
fn http_client(app_name: &str) -> reqwest::Client {
    let builder = || {
        reqwest::Client::builder()
            .timeout(Duration::from_secs(10))
            .user_agent(format!("{app_name}/eyelet-auth"))
            .redirect(reqwest::redirect::Policy::none())
    };
    builder().build().unwrap_or_else(|error| {
        tracing::warn!(
            %error,
            "OIDC sign-in over HTTPS will fail: the host's CA certificates could not be loaded; install them and restart"
        );
        builder()
            .tls_certs_only([])
            .build()
            .expect("a client that trusts no certificate needs no store")
    })
}

type Pending = Pin<Box<dyn Future<Output = Result<HttpResponse, reqwest::Error>> + Send>>;

/// Sends openidconnect's request. Its own `reqwest` feature brings an older
/// reqwest, which trusts only the roots built into it.
async fn send(http: reqwest::Client, request: HttpRequest) -> Result<HttpResponse, reqwest::Error> {
    let response = http.execute(reqwest::Request::try_from(request)?).await?;
    let status = response.status();
    let headers = response.headers().clone();
    let mut answer = HttpResponse::new(response.bytes().await?.to_vec());
    *answer.status_mut() = status;
    *answer.headers_mut() = headers;
    Ok(answer)
}

impl Oidc {
    /// Builds an OIDC client for `settings` and `callback_url`.
    ///
    /// # Errors
    ///
    /// Returns an error if `issuer` or `callback_url` is not a valid URL.
    pub fn new(
        settings: OidcSettings,
        callback_url: &str,
        app_name: &str,
        cookie_names: CookieNames,
        pool: SqlitePool,
        clock: Arc<dyn Clock>,
    ) -> Result<Self, String> {
        let issuer = IssuerUrl::new(settings.issuer)
            .map_err(|error| format!("the OIDC issuer is not a URL: {error}"))?;
        let redirect = RedirectUrl::new(callback_url.to_owned())
            .map_err(|error| format!("the OIDC callback URL is not a URL: {error}"))?;
        Ok(Self {
            issuer,
            client_id: ClientId::new(settings.client_id),
            client_secret: ClientSecret::new(settings.client_secret),
            redirect,
            name: settings.name,
            cookie_names,
            http: http_client(app_name),
            pool,
            clock,
        })
    }

    #[must_use]
    pub fn name(&self) -> &str {
        &self.name
    }

    fn sender(&self) -> impl Fn(HttpRequest) -> Pending + use<> {
        let http = self.http.clone();
        move |request| Box::pin(send(http.clone(), request))
    }

    /// Runs discovery on every flow so provider key rotation needs no restart.
    async fn client(&self) -> Result<DiscoveredClient, OidcError> {
        let metadata = CoreProviderMetadata::discover_async(self.issuer.clone(), &self.sender())
            .await
            .map_err(|error| {
                tracing::warn!(%error, "OIDC discovery failed");
                OidcError::Unavailable
            })?;
        Ok(CoreClient::from_provider_metadata(
            metadata,
            self.client_id.clone(),
            Some(self.client_secret.clone()),
        )
        .set_redirect_uri(self.redirect.clone()))
    }

    /// Begins an OIDC sign-in flow and returns the redirect URL plus browser
    /// binding `Set-Cookie` header.
    ///
    /// # Errors
    ///
    /// Returns an error if discovery fails or SQLite rejects the write.
    pub async fn start(&self, secure: bool) -> Result<Started, OidcError> {
        let now = self.clock.now();
        let client = self.client().await?;
        let (challenge, verifier) = PkceCodeChallenge::new_random_sha256();
        let (url, state, nonce) = client
            .authorize_url(
                CoreAuthenticationFlow::AuthorizationCode,
                CsrfToken::new_random,
                Nonce::new_random,
            )
            .add_scope(Scope::new("profile".into()))
            .set_pkce_challenge(challenge)
            .url();

        let binding = keys::new_token();
        let binding_hash = keys::token_hash(&binding);
        let expires_at = now + FLOW_SECONDS;

        let mut tx = self.pool.begin_with("BEGIN IMMEDIATE").await?;
        sqlx::query("DELETE FROM oidc_flows WHERE expires_at <= ?")
            .bind(now)
            .execute(&mut *tx)
            .await?;
        sqlx::query(
            "INSERT INTO oidc_flows (binding_hash, state, nonce, pkce_verifier, expires_at)
             VALUES (?, ?, ?, ?, ?)",
        )
        .bind(&binding_hash)
        .bind(state.secret())
        .bind(nonce.secret())
        .bind(verifier.secret())
        .bind(expires_at)
        .execute(&mut *tx)
        .await?;
        sqlx::query(
            "DELETE FROM oidc_flows WHERE binding_hash IN
             (SELECT binding_hash FROM oidc_flows ORDER BY expires_at DESC, rowid DESC LIMIT -1 OFFSET ?)",
        )
        .bind(FLOW_LIMIT)
        .execute(&mut *tx)
        .await?;
        tx.commit().await?;

        Ok(Started {
            location: url.to_string(),
            cookie: self
                .cookie_names
                .set(CookieKind::OidcFlow, binding, FLOW_SECONDS, secure),
        })
    }

    /// Consumes a pending flow and exchanges `code` for a verified [`Identity`].
    ///
    /// # Errors
    ///
    /// Returns [`OidcError::Refused`] when the flow is missing, expired,
    /// mismatched, or fails token verification; [`OidcError::Unavailable`] when
    /// the provider cannot be reached; or [`OidcError::Storage`] on SQLite error.
    pub async fn complete(
        &self,
        code: String,
        state: &str,
        binding: &str,
    ) -> Result<Identity, OidcError> {
        let binding_hash = keys::token_hash(binding);
        let now = self.clock.now();
        let row = sqlx::query(
            "DELETE FROM oidc_flows WHERE binding_hash = ? AND expires_at > ?
             RETURNING state, nonce, pkce_verifier",
        )
        .bind(&binding_hash)
        .bind(now)
        .fetch_optional(&self.pool)
        .await?
        .ok_or(OidcError::Refused)?;

        let expected_state: String = row.get("state");
        if expected_state != state {
            return Err(OidcError::Refused);
        }
        let expected_nonce: String = row.get("nonce");
        let pkce_verifier: String = row.get("pkce_verifier");

        let client = self.client().await?;
        let tokens = client
            .exchange_code(AuthorizationCode::new(code))
            .map_err(|_| OidcError::Unavailable)?
            .set_pkce_verifier(PkceCodeVerifier::new(pkce_verifier))
            .request_async(&self.sender())
            .await
            .map_err(|error| {
                tracing::warn!(%error, "OIDC code exchange failed");
                match error {
                    RequestTokenError::Request(_) | RequestTokenError::Other(_) => {
                        OidcError::Unavailable
                    }
                    RequestTokenError::ServerResponse(_) | RequestTokenError::Parse(..) => {
                        OidcError::Refused
                    }
                }
            })?;

        let token = tokens.id_token().ok_or(OidcError::Refused)?;
        let verifier = client.id_token_verifier().set_time_fn(|| {
            DateTime::from_timestamp(self.clock.now(), 0).unwrap_or(DateTime::<Utc>::MAX_UTC)
        });
        let claims = token
            .claims(&verifier, &Nonce::new(expected_nonce))
            .map_err(|_| OidcError::Refused)?;
        if let Some(expected) = claims.access_token_hash() {
            let actual = AccessTokenHash::from_token(
                tokens.access_token(),
                token.signing_alg().map_err(|_| OidcError::Refused)?,
                token
                    .signing_key(&verifier)
                    .map_err(|_| OidcError::Refused)?,
            )
            .map_err(|_| OidcError::Refused)?;
            if &actual != expected {
                return Err(OidcError::Refused);
            }
        }
        let subject = claims.subject().as_str();
        if subject.is_empty() || subject.len() > 255 {
            return Err(OidcError::Refused);
        }
        let profile_name = claims.name().and_then(|name| name.get(None));
        let username = claims.preferred_username();
        let name = [
            profile_name.map(|name| name.as_str()),
            username.map(|name| name.as_str()),
        ]
        .into_iter()
        .flatten()
        .map(|name| {
            name.trim()
                .chars()
                .take(64)
                .collect::<String>()
                .trim_end()
                .to_owned()
        })
        .find(|name| !name.is_empty())
        .unwrap_or_else(|| "Account".to_owned());

        Ok(Identity {
            issuer: self.issuer.as_str().to_owned(),
            subject: subject.to_owned(),
            name,
        })
    }
}

//! Credential resolution and generic Tower middleware for protecting API routes.

use std::convert::Infallible;
use std::future::Future;
use std::pin::Pin;
use std::task::{Context, Poll};

use bytes::Bytes;
use http::{HeaderMap, HeaderValue, Method, Request, Response, StatusCode, header};
use serde_json::json;
use tower::{Layer, Service};

use crate::Auth;
use crate::accounts::Account;
use crate::sessions::CookieKind;

/// How the caller proved their identity on this request.
#[derive(Clone, PartialEq, Eq)]
pub enum Credential {
    /// Browser session cookie (carries the raw session token for sign-out).
    Session(String),
    /// Personal access token sent as `Authorization: Bearer <secret>`.
    Token {
        read_only: bool,
        scopes: Vec<String>,
    },
}

impl std::fmt::Debug for Credential {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Session(_) => f.debug_tuple("Session").field(&"[redacted]").finish(),
            Self::Token { read_only, scopes } => f
                .debug_struct("Token")
                .field("read_only", read_only)
                .field("scopes", scopes)
                .finish(),
        }
    }
}

/// Authenticated caller inserted into request extensions by [`RequireAuthLayer`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Caller {
    pub account: Account,
    pub credential: Credential,
}

impl Caller {
    /// Returns `true` when the request authenticated with a browser session cookie.
    #[must_use]
    pub fn is_session(&self) -> bool {
        matches!(self.credential, Credential::Session(_))
    }
}

/// Failure modes returned by [`Auth::authenticate`].
#[derive(Debug, thiserror::Error)]
pub enum AuthError {
    #[error("Sign in to continue.")]
    Unauthenticated { invalid_token: bool },
    #[error("{0}")]
    Forbidden(String),
    #[error("authentication storage: {0}")]
    Storage(#[from] sqlx::Error),
}

impl AuthError {
    /// Serializes this error as an HTTP JSON response with appropriate status
    /// code and `WWW-Authenticate` header.
    #[must_use]
    pub fn to_response<B>(&self, wrap_body: impl FnOnce(Bytes) -> B) -> Response<B> {
        let (status, message, challenge) = match self {
            Self::Unauthenticated { invalid_token } => (
                StatusCode::UNAUTHORIZED,
                "Sign in to continue.",
                Some(if *invalid_token {
                    r#"Bearer error="invalid_token""#
                } else {
                    "Bearer"
                }),
            ),
            Self::Forbidden(message) => (StatusCode::FORBIDDEN, message.as_str(), None),
            Self::Storage(error) => {
                tracing::error!(%error, "authentication lookup failed");
                (
                    StatusCode::INTERNAL_SERVER_ERROR,
                    "The server failed to verify your session.",
                    None,
                )
            }
        };
        let payload = Bytes::from(json!({ "message": message }).to_string());
        let mut response = Response::new(wrap_body(payload));
        *response.status_mut() = status;
        response.headers_mut().insert(
            header::CONTENT_TYPE,
            HeaderValue::from_static("application/json"),
        );
        if let Some(challenge) = challenge {
            response.headers_mut().insert(
                header::WWW_AUTHENTICATE,
                HeaderValue::from_static(challenge),
            );
        }
        response
    }
}

/// Extracts a `Bearer` token from an `Authorization` header (case-insensitive
/// scheme per RFC 9110). Returns `Some("")` if `Bearer` is present with an
/// empty token so callers never fall back to a session cookie.
pub(crate) fn bearer_token(headers: &HeaderMap) -> Option<&str> {
    let raw = headers.get(header::AUTHORIZATION)?.to_str().ok()?;
    if raw.trim().eq_ignore_ascii_case("bearer") {
        return Some("");
    }
    let (scheme, rest) = raw.split_once(' ')?;
    scheme.eq_ignore_ascii_case("bearer").then(|| rest.trim())
}

pub(crate) async fn authenticate(
    auth: &Auth,
    headers: &HeaderMap,
    method: &Method,
) -> Result<Caller, AuthError> {
    if let Some(secret) = bearer_token(headers) {
        if secret.is_empty() {
            return Err(AuthError::Unauthenticated {
                invalid_token: true,
            });
        }
        let grant = auth
            .tokens()
            .grant(secret)
            .await?
            .ok_or(AuthError::Unauthenticated {
                invalid_token: true,
            })?;
        if grant.read_only && !matches!(*method, Method::GET | Method::HEAD) {
            return Err(AuthError::Forbidden(
                "This token is read-only and cannot make changes.".to_owned(),
            ));
        }
        return Ok(Caller {
            account: grant.account,
            credential: Credential::Token {
                read_only: grant.read_only,
                scopes: grant.scopes,
            },
        });
    }

    let secure = auth.cookie_policy().secure(headers);
    let token = headers
        .get_all(header::COOKIE)
        .iter()
        .filter_map(|value| value.to_str().ok())
        .find_map(|raw| auth.cookie_names().read(CookieKind::Session, raw, secure))
        .ok_or(AuthError::Unauthenticated {
            invalid_token: false,
        })?;
    let account = auth
        .sessions()
        .account(&token)
        .await?
        .ok_or(AuthError::Unauthenticated {
            invalid_token: false,
        })?;
    Ok(Caller {
        account,
        credential: Credential::Session(token),
    })
}

/// Tower layer that authenticates every request and inserts [`Caller`] into
/// request extensions.
#[derive(Clone)]
pub struct RequireAuthLayer<F = fn(Bytes) -> axum::body::Body> {
    auth: Auth,
    wrap_body: F,
}

impl RequireAuthLayer<fn(Bytes) -> axum::body::Body> {
    /// Creates a layer whose error responses use `axum::body::Body`.
    #[must_use]
    pub fn new(auth: Auth) -> Self {
        Self {
            auth,
            wrap_body: axum::body::Body::from,
        }
    }
}

impl<F> RequireAuthLayer<F> {
    /// Creates a layer whose error responses convert `Bytes` using `wrap_body`
    /// (for example, `aws_smithy_http_server::body::boxed`).
    #[must_use]
    pub fn with_body<RespB>(auth: Auth, wrap_body: F) -> Self
    where
        F: Fn(Bytes) -> RespB + Clone,
    {
        Self { auth, wrap_body }
    }
}

impl<S, F: Clone> Layer<S> for RequireAuthLayer<F> {
    type Service = RequireAuthService<S, F>;

    fn layer(&self, inner: S) -> Self::Service {
        RequireAuthService {
            inner,
            auth: self.auth.clone(),
            wrap_body: self.wrap_body.clone(),
        }
    }
}

/// Tower service produced by [`RequireAuthLayer`].
#[derive(Clone)]
pub struct RequireAuthService<S, F> {
    inner: S,
    auth: Auth,
    wrap_body: F,
}

impl<S, F, ReqB, RespB> Service<Request<ReqB>> for RequireAuthService<S, F>
where
    S: Service<Request<ReqB>, Response = Response<RespB>, Error = Infallible>
        + Clone
        + Send
        + 'static,
    S::Future: Send + 'static,
    F: Fn(Bytes) -> RespB + Clone + Send + 'static,
    ReqB: Send + 'static,
    RespB: Send + 'static,
{
    type Response = Response<RespB>;
    type Error = Infallible;
    type Future = Pin<Box<dyn Future<Output = Result<Response<RespB>, Infallible>> + Send>>;

    fn poll_ready(&mut self, cx: &mut Context<'_>) -> Poll<Result<(), Self::Error>> {
        self.inner.poll_ready(cx)
    }

    fn call(&mut self, mut request: Request<ReqB>) -> Self::Future {
        // Swap `self.inner` with a fresh clone so the instance that passed
        // `poll_ready` receives `call`, honoring Tower's readiness contract.
        let clone = self.inner.clone();
        let mut inner = std::mem::replace(&mut self.inner, clone);
        let auth = self.auth.clone();
        let wrap_body = self.wrap_body.clone();
        Box::pin(async move {
            match authenticate(&auth, request.headers(), request.method()).await {
                Ok(caller) => {
                    request.extensions_mut().insert(caller);
                    inner.call(request).await
                }
                Err(error) => Ok(error.to_response(wrap_body)),
            }
        })
    }
}

//! Who a request comes from, and the layer that lets no other request through.

use std::pin::Pin;

use bytes::Bytes;
use http::{HeaderMap, HeaderValue, Method, Request, Response, StatusCode, header};
use serde_json::json;
use tower_http::auth::AsyncAuthorizeRequest;

use crate::Auth;
use crate::accounts::Account;
use crate::sessions::CookieKind;

/// How the caller proved their identity on this request.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Credential {
    /// Browser session cookie.
    Session,
    /// Personal access token sent as `Authorization: Bearer <secret>`.
    Token {
        read_only: bool,
        scopes: Vec<String>,
    },
}

/// Who sent a request, in its extensions behind [`Auth::layer`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Caller {
    pub account: Account,
    pub credential: Credential,
}

impl Caller {
    /// Returns `true` when the request authenticated with a browser session cookie.
    #[must_use]
    pub fn is_session(&self) -> bool {
        self.credential == Credential::Session
    }
}

/// Why a request is refused.
#[derive(Debug, thiserror::Error)]
pub(crate) enum AuthError {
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
    pub(crate) fn to_response<B>(&self, wrap_body: impl FnOnce(Bytes) -> B) -> Response<B> {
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

/// The token of an `Authorization: Bearer` header, whose scheme has any case (RFC
/// 9110). One that is empty or cannot be read, or a second such header, is
/// `Some("")`, so that a request with a broken token never falls back to its
/// session. Another scheme alone is `None`: it may be a proxy's own.
fn bearer_token(headers: &HeaderMap) -> Option<&str> {
    let mut values = headers.get_all(header::AUTHORIZATION).iter();
    let value = values.next()?.to_str();
    let (Ok(value), None) = (value, values.next()) else {
        return Some("");
    };
    let value = value.trim();
    let (scheme, token) = value.split_once([' ', '\t']).unwrap_or((value, ""));
    scheme.eq_ignore_ascii_case("bearer").then(|| token.trim())
}

/// The value of one of this app's cookies.
pub(crate) fn cookie(auth: &Auth, headers: &HeaderMap, kind: CookieKind) -> Option<String> {
    let secure = auth.cookie_policy().secure(headers);
    headers
        .get_all(header::COOKIE)
        .iter()
        .filter_map(|value| value.to_str().ok())
        .find_map(|raw| auth.cookie_names().read(kind, raw, secure))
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

    let token = cookie(auth, headers, CookieKind::Session).ok_or(AuthError::Unauthenticated {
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
        credential: Credential::Session,
    })
}

/// Decides for [`Auth::layer`] whether a request goes on.
#[derive(Clone)]
pub struct RequireAuth<F> {
    auth: Auth,
    wrap_body: F,
}

impl<F> RequireAuth<F> {
    pub(crate) fn new(auth: Auth, wrap_body: F) -> Self {
        Self { auth, wrap_body }
    }
}

impl<F, ReqB, RespB> AsyncAuthorizeRequest<ReqB> for RequireAuth<F>
where
    F: Fn(Bytes) -> RespB + Clone + Send + 'static,
    ReqB: Send + 'static,
    RespB: 'static,
{
    type RequestBody = ReqB;
    type ResponseBody = RespB;
    type Future = Pin<Box<dyn Future<Output = Result<Request<ReqB>, Response<RespB>>> + Send>>;

    fn authorize(&mut self, request: Request<ReqB>) -> Self::Future {
        let Self { auth, wrap_body } = self.clone();
        Box::pin(async move {
            let (mut parts, body) = request.into_parts();
            match authenticate(&auth, &parts.headers, &parts.method).await {
                Ok(caller) => {
                    parts.extensions.insert(caller);
                    Ok(Request::from_parts(parts, body))
                }
                Err(error) => Err(error.to_response(wrap_body)),
            }
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_broken_bearer_token_is_still_one() {
        let read = |value: &[u8]| {
            let mut headers = HeaderMap::new();
            headers.insert(
                header::AUTHORIZATION,
                HeaderValue::from_bytes(value).unwrap(),
            );
            bearer_token(&headers).map(str::to_owned)
        };
        let some = |token: &str| Some(token.to_owned());
        assert_eq!(read(b"Bearer abc"), some("abc"));
        assert_eq!(read(b"bearer  abc "), some("abc"));
        assert_eq!(read(b"Bearer\tabc"), some("abc"));
        assert_eq!(read(b"Bearer"), some(""));
        assert_eq!(read(b"Bearer \xff"), some(""));
        assert_eq!(read(b"Basic abc"), None);
        assert_eq!(read(b"Bearers abc"), None);
        assert_eq!(bearer_token(&HeaderMap::new()), None);

        let mut two = HeaderMap::new();
        two.append(header::AUTHORIZATION, HeaderValue::from_static("Basic abc"));
        two.append(
            header::AUTHORIZATION,
            HeaderValue::from_static("Bearer abc"),
        );
        assert_eq!(bearer_token(&two), Some(""));
    }
}

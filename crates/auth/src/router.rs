//! The routes that sign people in and keep their tokens.

use std::ops::RangeInclusive;

use axum::extract::{Path, Query, State};
use axum::response::{IntoResponse, Response};
use axum::routing::{delete, get, post};
use axum::{Json, Router};
use http::{HeaderMap, HeaderValue, Method, StatusCode, header};
use serde::{Deserialize, Serialize};
use serde_json::json;

use crate::Auth;
use crate::accounts::Account;
use crate::middleware::{Caller, authenticate, cookie};
use crate::oidc::OidcError;
use crate::sessions::{CookieKind, SESSION_SECONDS};
use crate::tokens::Token;

/// Where a browser goes once the provider sent it back.
const LANDING: &str = "/";
/// Characters a password may have.
const PASSWORD_LENGTH: RangeInclusive<usize> = 10..=256;

/// Builds the drop-in auth HTTP router. Mount this under your configured
/// `mount_prefix` (default `/auth`).
pub fn router(auth: Auth) -> Router {
    Router::new()
        .route("/options", get(get_options))
        .route("/first-account", post(create_first_account))
        .route("/password", post(sign_in))
        .route("/oidc", get(start_oidc))
        .route("/oidc/callback", get(complete_oidc))
        .route("/sign-out", post(sign_out))
        .route("/account", get(get_account))
        .route("/tokens", get(list_tokens).post(create_token))
        .route("/tokens/{id}", delete(revoke_token))
        .with_state(auth)
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct OidcProviderInfo {
    name: String,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct SignInOptionsResponse {
    first_account: bool,
    password: bool,
    oidc: Option<OidcProviderInfo>,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct AccountResponse {
    account: Account,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct CreateFirstAccountRequest {
    name: String,
    username: String,
    password: String,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct SignInRequest {
    username: String,
    password: String,
}

#[derive(Deserialize)]
struct OidcCallbackQuery {
    code: Option<String>,
    state: Option<String>,
    error: Option<String>,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct TokensResponse {
    tokens: Vec<Token>,
}

/// An unknown field may be a limit the person meant, such as a misspelled
/// `readOnly`, so it is refused instead of making a token without the limit.
#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct CreateTokenRequest {
    name: String,
    #[serde(default)]
    read_only: bool,
    #[serde(default)]
    scopes: Vec<String>,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct CreateTokenResponse {
    token: Token,
    secret: String,
}

fn json_error(status: StatusCode, message: impl AsRef<str>) -> Response {
    (status, Json(json!({ "message": message.as_ref() }))).into_response()
}

fn internal_error(error: &impl std::fmt::Display) -> Response {
    tracing::error!(%error, "auth handler failed");
    json_error(
        StatusCode::INTERNAL_SERVER_ERROR,
        "An unexpected server error occurred.",
    )
}

fn set_cookie_header(response: &mut Response, cookie: &str) {
    if let Ok(value) = HeaderValue::from_str(cookie) {
        response.headers_mut().append(header::SET_COOKIE, value);
    }
}

fn redirect(location: &str) -> Response {
    let mut response = StatusCode::FOUND.into_response();
    if let Ok(value) = HeaderValue::from_str(location) {
        response.headers_mut().insert(header::LOCATION, value);
    }
    response
}

fn valid_username(username: &str) -> bool {
    let bytes = username.as_bytes();
    if !(2..=64).contains(&bytes.len()) {
        return false;
    }
    let first = bytes[0];
    if !(first.is_ascii_lowercase() || first.is_ascii_digit()) {
        return false;
    }
    bytes[1..]
        .iter()
        .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || matches!(b, b'.' | b'_' | b'-'))
}

fn require_session_credential(caller: &Caller, action: &str) -> Result<(), Response> {
    if caller.is_session() {
        Ok(())
    } else {
        Err(json_error(
            StatusCode::FORBIDDEN,
            format!("A token cannot {action}. Sign in to do that."),
        ))
    }
}

async fn get_options(State(auth): State<Auth>) -> Response {
    let exist = match auth.accounts().exist().await {
        Ok(exist) => exist,
        Err(error) => return internal_error(&error),
    };
    Json(SignInOptionsResponse {
        first_account: !exist,
        password: auth.password_sign_in(),
        oidc: auth.oidc().map(|oidc| OidcProviderInfo {
            name: oidc.name().to_owned(),
        }),
    })
    .into_response()
}

async fn create_first_account(
    State(auth): State<Auth>,
    headers: HeaderMap,
    Json(input): Json<CreateFirstAccountRequest>,
) -> Response {
    if !auth.password_sign_in() {
        return json_error(
            StatusCode::CONFLICT,
            "Password sign-in is off; sign in through the OIDC provider.",
        );
    }
    let name = input.name.trim();
    if name.is_empty() || name.chars().count() > 64 {
        return json_error(
            StatusCode::BAD_REQUEST,
            "Name must be between 1 and 64 characters.",
        );
    }
    if !valid_username(&input.username) {
        return json_error(
            StatusCode::BAD_REQUEST,
            "Username must be 2 to 64 lowercase letters, digits, dots, underscores, or dashes.",
        );
    }
    if !PASSWORD_LENGTH.contains(&input.password.chars().count()) {
        return json_error(
            StatusCode::BAD_REQUEST,
            "Password must be between 10 and 256 characters.",
        );
    }
    let account = match auth
        .accounts()
        .create_first(name, &input.username, input.password)
        .await
    {
        Ok(Some(account)) => account,
        Ok(None) => {
            return json_error(
                StatusCode::CONFLICT,
                "An account exists already; sign in instead.",
            );
        }
        Err(error) => return internal_error(&error),
    };
    let token = match auth.sessions().start(account.id).await {
        Ok(token) => token,
        Err(error) => return internal_error(&error),
    };
    let secure = auth.cookie_policy().secure(&headers);
    let cookie = auth
        .cookie_names()
        .set(CookieKind::Session, token, SESSION_SECONDS, secure);
    let mut response = (StatusCode::CREATED, Json(AccountResponse { account })).into_response();
    set_cookie_header(&mut response, &cookie);
    response
}

async fn sign_in(
    State(auth): State<Auth>,
    headers: HeaderMap,
    Json(input): Json<SignInRequest>,
) -> Response {
    // No account has such a username or password, so neither costs a hash.
    if !auth.password_sign_in()
        || !valid_username(&input.username)
        || !PASSWORD_LENGTH.contains(&input.password.chars().count())
    {
        return json_error(
            StatusCode::UNAUTHORIZED,
            "The username or password is wrong.",
        );
    }
    if let Err(wait) = auth.attempts().count(&input.username) {
        let mut response = json_error(
            StatusCode::TOO_MANY_REQUESTS,
            "Too many attempts for this username. Wait a moment and try again.",
        );
        response
            .headers_mut()
            .insert(header::RETRY_AFTER, (wait.as_secs() + 1).into());
        return response;
    }
    let account = match auth
        .accounts()
        .with_password(&input.username, input.password)
        .await
    {
        Ok(Some(account)) => account,
        Ok(None) => {
            return json_error(
                StatusCode::UNAUTHORIZED,
                "The username or password is wrong.",
            );
        }
        Err(error) => return internal_error(&error),
    };
    let token = match auth.sessions().start(account.id).await {
        Ok(token) => token,
        Err(error) => return internal_error(&error),
    };
    let secure = auth.cookie_policy().secure(&headers);
    let cookie = auth
        .cookie_names()
        .set(CookieKind::Session, token, SESSION_SECONDS, secure);
    let mut response = Json(AccountResponse { account }).into_response();
    set_cookie_header(&mut response, &cookie);
    response
}

fn oidc_failure_location(error: &OidcError) -> String {
    let reason = match error {
        OidcError::Refused => "refused",
        OidcError::Unavailable | OidcError::Storage(_) => "unavailable",
    };
    format!("{LANDING}?signInError={reason}")
}

async fn start_oidc(State(auth): State<Auth>, headers: HeaderMap) -> Response {
    let Some(oidc) = auth.oidc() else {
        return json_error(StatusCode::NOT_FOUND, "OIDC sign-in is not configured.");
    };
    let secure = auth.cookie_policy().secure(&headers);
    match oidc.start(secure).await {
        Ok(started) => {
            let mut response = redirect(&started.location);
            set_cookie_header(&mut response, &started.cookie);
            response
        }
        Err(error) => {
            tracing::warn!(%error, "OIDC sign-in could not start");
            redirect(&oidc_failure_location(&error))
        }
    }
}

async fn complete_oidc(
    State(auth): State<Auth>,
    headers: HeaderMap,
    Query(query): Query<OidcCallbackQuery>,
) -> Response {
    let secure = auth.cookie_policy().secure(&headers);
    let clear_flow = auth.cookie_names().clear(CookieKind::OidcFlow, secure);
    let fail = |error: OidcError| {
        tracing::warn!(%error, "OIDC sign-in failed");
        let mut response = redirect(&oidc_failure_location(&error));
        set_cookie_header(&mut response, &clear_flow);
        response
    };

    let Some(oidc) = auth.oidc() else {
        return fail(OidcError::Refused);
    };
    let binding = cookie(&auth, &headers, CookieKind::OidcFlow);
    let (Some(code), Some(state), Some(binding), None) =
        (query.code, query.state, binding, query.error)
    else {
        return fail(OidcError::Refused);
    };

    let identity = match oidc.complete(code, &state, &binding).await {
        Ok(identity) => identity,
        Err(error) => return fail(error),
    };
    let account = match auth
        .accounts()
        .with_oidc(&identity.issuer, &identity.subject, &identity.name)
        .await
    {
        Ok(account) => account,
        Err(error) => {
            tracing::error!(%error, "OIDC account lookup failed");
            return fail(OidcError::Unavailable);
        }
    };
    let token = match auth.sessions().start(account.id).await {
        Ok(token) => token,
        Err(error) => {
            tracing::error!(%error, "OIDC session start failed");
            return fail(OidcError::Unavailable);
        }
    };
    let session_cookie =
        auth.cookie_names()
            .set(CookieKind::Session, token, SESSION_SECONDS, secure);
    let mut response = redirect(LANDING);
    set_cookie_header(&mut response, &clear_flow);
    set_cookie_header(&mut response, &session_cookie);
    response
}

async fn sign_out(State(auth): State<Auth>, headers: HeaderMap) -> Response {
    let caller = match authenticate(&auth, &headers, &Method::POST).await {
        Ok(caller) => caller,
        Err(error) => return error.to_response(axum::body::Body::from),
    };
    if !caller.is_session() {
        return json_error(
            StatusCode::FORBIDDEN,
            "A token has no session to end. Revoke the token instead.",
        );
    }
    if let Some(token) = cookie(&auth, &headers, CookieKind::Session)
        && let Err(error) = auth.sessions().end(&token).await
    {
        return internal_error(&error);
    }
    let secure = auth.cookie_policy().secure(&headers);
    let clear = auth.cookie_names().clear(CookieKind::Session, secure);
    let mut response = StatusCode::NO_CONTENT.into_response();
    set_cookie_header(&mut response, &clear);
    response
}

async fn get_account(State(auth): State<Auth>, headers: HeaderMap) -> Response {
    let caller = match authenticate(&auth, &headers, &Method::GET).await {
        Ok(caller) => caller,
        Err(error) => return error.to_response(axum::body::Body::from),
    };
    Json(AccountResponse {
        account: caller.account,
    })
    .into_response()
}

async fn list_tokens(State(auth): State<Auth>, headers: HeaderMap) -> Response {
    let caller = match authenticate(&auth, &headers, &Method::GET).await {
        Ok(caller) => caller,
        Err(error) => return error.to_response(axum::body::Body::from),
    };
    if let Err(denied) = require_session_credential(&caller, "list tokens") {
        return denied;
    }
    let tokens = match auth.tokens().list(caller.account.id).await {
        Ok(tokens) => tokens,
        Err(error) => return internal_error(&error),
    };
    Json(TokensResponse { tokens }).into_response()
}

async fn create_token(
    State(auth): State<Auth>,
    headers: HeaderMap,
    Json(input): Json<CreateTokenRequest>,
) -> Response {
    let caller = match authenticate(&auth, &headers, &Method::POST).await {
        Ok(caller) => caller,
        Err(error) => return error.to_response(axum::body::Body::from),
    };
    if let Err(denied) = require_session_credential(&caller, "create tokens") {
        return denied;
    }
    let name = input.name.trim();
    if name.is_empty() || name.chars().count() > 64 {
        return json_error(
            StatusCode::BAD_REQUEST,
            "Token name must be between 1 and 64 characters.",
        );
    }
    let (token, secret) = match auth
        .tokens()
        .create(caller.account.id, name, input.read_only, &input.scopes)
        .await
    {
        Ok(created) => created,
        Err(error) => return internal_error(&error),
    };
    (
        StatusCode::CREATED,
        Json(CreateTokenResponse { token, secret }),
    )
        .into_response()
}

async fn revoke_token(
    State(auth): State<Auth>,
    headers: HeaderMap,
    Path(id): Path<i64>,
) -> Response {
    let caller = match authenticate(&auth, &headers, &Method::DELETE).await {
        Ok(caller) => caller,
        Err(error) => return error.to_response(axum::body::Body::from),
    };
    if let Err(denied) = require_session_credential(&caller, "revoke tokens") {
        return denied;
    }
    match auth.tokens().revoke(caller.account.id, id).await {
        Ok(true) => StatusCode::NO_CONTENT.into_response(),
        Ok(false) => json_error(StatusCode::NOT_FOUND, "This token does not exist."),
        Err(error) => internal_error(&error),
    }
}

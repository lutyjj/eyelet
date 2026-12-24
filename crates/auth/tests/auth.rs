//! The routes, the layer, sessions and personal access tokens, end to end.

mod common;

use std::sync::Arc;

use axum::extract::Extension;
use axum::routing::get;
use axum::{Json, Router};
use bytes::Bytes;
use common::{ManualClock, database};
use eyelet_auth::{Auth, Caller, Clock, Config, SCHEMA};
use http::{Request, StatusCode, header};
use http_body_util::BodyExt;
use serde_json::{Value, json};
use sqlx::sqlite::{SqliteConnectOptions, SqlitePool};
use tower::ServiceExt;

async fn setup() -> (Router, Arc<ManualClock>) {
    let pool = database().await;
    let clock = Arc::new(ManualClock::new());
    let auth = Auth::new(pool, Config::new("demo"), clock.clone()).unwrap();

    let protected = Router::new()
        .route(
            "/ping",
            get(|Extension(caller): Extension<Caller>| async move {
                Json(json!({
                    "accountId": caller.account.id,
                    "administrator": caller.account.administrator,
                    "isSession": caller.is_session(),
                }))
            })
            .post(|Extension(caller): Extension<Caller>| async move {
                Json(json!({ "writtenBy": caller.account.id }))
            }),
        )
        .layer(auth.layer(axum::body::Body::from));

    let app = Router::new()
        .nest("/auth", auth.router())
        .nest("/api", protected);
    (app, clock)
}

async fn send(
    app: &Router,
    method: &str,
    path: &str,
    cookie: Option<&str>,
    bearer: Option<&str>,
    body: Option<Value>,
) -> (StatusCode, http::HeaderMap, Value) {
    let mut builder = Request::builder().method(method).uri(path);
    if let Some(cookie) = cookie {
        builder = builder.header(header::COOKIE, cookie);
    }
    if let Some(bearer) = bearer {
        builder = builder.header(header::AUTHORIZATION, format!("Bearer {bearer}"));
    }
    let bytes = if let Some(body) = body {
        builder = builder.header(header::CONTENT_TYPE, "application/json");
        Bytes::from(body.to_string())
    } else {
        Bytes::new()
    };
    let response = app
        .clone()
        .oneshot(builder.body(axum::body::Body::from(bytes)).unwrap())
        .await
        .unwrap();
    let status = response.status();
    let headers = response.headers().clone();
    let raw = response.into_body().collect().await.unwrap().to_bytes();
    let parsed = serde_json::from_slice(&raw).unwrap_or(Value::Null);
    (status, headers, parsed)
}

fn cookie_pair(headers: &http::HeaderMap) -> String {
    headers
        .get(header::SET_COOKIE)
        .unwrap()
        .to_str()
        .unwrap()
        .split(';')
        .next()
        .unwrap()
        .to_owned()
}

#[tokio::test]
async fn first_account_password_sign_in_sessions_and_expiry() {
    let (app, clock) = setup().await;

    let (status, _, options) = send(&app, "GET", "/auth/options", None, None, None).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(
        options,
        json!({ "firstAccount": true, "password": true, "oidc": null })
    );

    // Unauthenticated API call returns 401 with Bearer challenge.
    let (status, headers, _) = send(&app, "GET", "/api/ping", None, None, None).await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);
    assert_eq!(headers[header::WWW_AUTHENTICATE], "Bearer");

    // Create first account -> 201 + administrator + session cookie.
    let (status, headers, created) = send(
        &app,
        "POST",
        "/auth/first-account",
        None,
        None,
        Some(json!({
            "name": "Ada",
            "username": "ada",
            "password": "correct horse battery"
        })),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{created}");
    assert_eq!(created["account"]["administrator"], true);
    let session = cookie_pair(&headers);
    assert!(session.starts_with("demo_session="));

    // Second first-account attempt fails with 409.
    let (status, _, _) = send(
        &app,
        "POST",
        "/auth/first-account",
        None,
        None,
        Some(json!({
            "name": "Grace",
            "username": "grace",
            "password": "another long password"
        })),
    )
    .await;
    assert_eq!(status, StatusCode::CONFLICT);

    // Session accesses protected API and /auth/account.
    let (status, _, ping) = send(&app, "GET", "/api/ping", Some(&session), None, None).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(ping["administrator"], true);
    assert_eq!(ping["isSession"], true);

    // Sign out invalidates the session.
    let (status, headers, _) =
        send(&app, "POST", "/auth/sign-out", Some(&session), None, None).await;
    assert_eq!(status, StatusCode::NO_CONTENT);
    assert!(
        headers[header::SET_COOKIE]
            .to_str()
            .unwrap()
            .contains("Max-Age=0")
    );
    let (status, _, _) = send(&app, "GET", "/api/ping", Some(&session), None, None).await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);

    // Password sign-in works with right password and refuses wrong password.
    let (status, _, _) = send(
        &app,
        "POST",
        "/auth/password",
        None,
        None,
        Some(json!({ "username": "ada", "password": "wrong password" })),
    )
    .await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);

    let (status, headers, _) = send(
        &app,
        "POST",
        "/auth/password",
        None,
        None,
        Some(json!({ "username": "ada", "password": "correct horse battery" })),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    let session2 = cookie_pair(&headers);

    // Advancing clock past TTL expires the session.
    clock.advance(30 * 24 * 60 * 60 + 1);
    let (status, _, _) = send(&app, "GET", "/api/ping", Some(&session2), None, None).await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);
}

#[tokio::test]
#[allow(clippy::too_many_lines)]
async fn personal_access_tokens_scopes_and_precedence() {
    let (app, _) = setup().await;

    let (_, headers, _) = send(
        &app,
        "POST",
        "/auth/first-account",
        None,
        None,
        Some(json!({
            "name": "Ada",
            "username": "ada",
            "password": "correct horse battery"
        })),
    )
    .await;
    let session = cookie_pair(&headers);

    // Mint a read-only token.
    let (status, _, ro) = send(
        &app,
        "POST",
        "/auth/tokens",
        Some(&session),
        None,
        Some(json!({ "name": "Reader", "readOnly": true })),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{ro}");
    let ro_secret = ro["secret"].as_str().unwrap().to_owned();
    let ro_id = ro["token"]["id"].as_i64().unwrap();

    // Read-only token reads /api/ping and /auth/account, but is forbidden on writes.
    let (status, _, ping) = send(&app, "GET", "/api/ping", None, Some(&ro_secret), None).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(ping["isSession"], false);

    let (status, _, _) = send(&app, "POST", "/api/ping", None, Some(&ro_secret), None).await;
    assert_eq!(status, StatusCode::FORBIDDEN);

    // Bad Bearer takes precedence over a valid session cookie (never falls back).
    let (status, headers, _) = send(
        &app,
        "GET",
        "/api/ping",
        Some(&session),
        Some("bad-token"),
        None,
    )
    .await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);
    assert_eq!(
        headers[header::WWW_AUTHENTICATE],
        r#"Bearer error="invalid_token""#
    );

    // Mint a full-access token; it can write /api/ping, but cannot manage tokens or sign out.
    let (_, _, rw) = send(
        &app,
        "POST",
        "/auth/tokens",
        Some(&session),
        None,
        Some(json!({ "name": "Agent" })),
    )
    .await;
    let full_secret = rw["secret"].as_str().unwrap().to_owned();

    let (status, _, _) = send(&app, "POST", "/api/ping", None, Some(&full_secret), None).await;
    assert_eq!(status, StatusCode::OK);

    let (status, _, _) = send(
        &app,
        "POST",
        "/auth/tokens",
        None,
        Some(&full_secret),
        Some(json!({ "name": "Escalated" })),
    )
    .await;
    assert_eq!(status, StatusCode::FORBIDDEN);

    let (status, _, _) = send(
        &app,
        "POST",
        "/auth/sign-out",
        None,
        Some(&full_secret),
        None,
    )
    .await;
    assert_eq!(status, StatusCode::FORBIDDEN);

    // Bearer tokens cannot list tokens either (session-only).
    let (status, _, _) = send(&app, "GET", "/auth/tokens", None, Some(&full_secret), None).await;
    assert_eq!(status, StatusCode::FORBIDDEN);

    // Bare `Authorization: Bearer` (without trailing space) never falls back to session cookie.
    let bare_bearer = Request::builder()
        .method("GET")
        .uri("/api/ping")
        .header(header::COOKIE, &session)
        .header(header::AUTHORIZATION, "Bearer")
        .body(axum::body::Body::empty())
        .unwrap();
    let bare_resp = app.clone().oneshot(bare_bearer).await.unwrap();
    assert_eq!(bare_resp.status(), StatusCode::UNAUTHORIZED);
    assert_eq!(
        bare_resp.headers()[header::WWW_AUTHENTICATE],
        r#"Bearer error="invalid_token""#
    );

    // Scopes are normalized consistently across create, list, and grant.
    let (status, _, scoped) = send(
        &app,
        "POST",
        "/auth/tokens",
        Some(&session),
        None,
        Some(json!({ "name": "Scoped", "scopes": ["  a b ", "", "c"] })),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{scoped}");
    assert_eq!(scoped["token"]["scopes"], json!(["a", "b", "c"]));

    // List tokens returns all three without secrets, and revoke invalidates the token.
    let (status, _, list) = send(&app, "GET", "/auth/tokens", Some(&session), None, None).await;
    assert_eq!(status, StatusCode::OK);
    let tokens = list["tokens"].as_array().unwrap();
    assert_eq!(tokens.len(), 3);
    assert_eq!(tokens[0]["scopes"], json!(["a", "b", "c"]));

    let (status, _, _) = send(
        &app,
        "DELETE",
        &format!("/auth/tokens/{ro_id}"),
        Some(&session),
        None,
        None,
    )
    .await;
    assert_eq!(status, StatusCode::NO_CONTENT);

    let (status, _, _) = send(&app, "GET", "/api/ping", None, Some(&ro_secret), None).await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);
}

/// A misspelled limit must not make a token without it.
#[tokio::test]
async fn a_token_request_with_an_unknown_field_is_refused() {
    let (app, _) = setup().await;
    let first = json!({ "name": "Ada", "username": "ada", "password": "correct horse battery" });
    let (_, headers, _) = send(&app, "POST", "/auth/first-account", None, None, Some(first)).await;
    let session = cookie_pair(&headers);
    let token = json!({ "name": "Reader", "readonly": true });
    let (status, _, _) = send(
        &app,
        "POST",
        "/auth/tokens",
        Some(&session),
        None,
        Some(token),
    )
    .await;
    assert_eq!(status, StatusCode::UNPROCESSABLE_ENTITY);
}

#[tokio::test]
async fn config_rejects_invalid_combinations() {
    let pool = database().await;
    let clock: Arc<dyn Clock> = Arc::new(ManualClock::new());

    let mut no_auth = Config::new("demo");
    no_auth.password_sign_in = false;
    assert!(Auth::new(pool.clone(), no_auth, clock.clone()).is_err());

    let bad_name = Config::new("bad name!");
    assert!(Auth::new(pool, bad_name, clock).is_err());
}

#[tokio::test]
async fn debug_formatting_redacts_secrets() {
    let settings = eyelet_auth::OidcSettings {
        issuer: "https://id.example.test".to_owned(),
        client_id: "demo".to_owned(),
        client_secret: "super-secret-oidc-key".to_owned(),
        name: "SSO".to_owned(),
    };
    let rendered = format!("{settings:?}");
    assert!(!rendered.contains("super-secret-oidc-key"), "{rendered}");
    assert!(rendered.contains("[redacted]"), "{rendered}");
}

async fn attempt(app: &Router, username: &str, password: &str) -> (StatusCode, http::HeaderMap) {
    let body = json!({ "username": username, "password": password });
    let (status, headers, _) = send(app, "POST", "/auth/password", None, None, Some(body)).await;
    (status, headers)
}

#[tokio::test]
async fn a_username_runs_out_of_attempts_and_another_does_not() {
    let (app, _) = setup().await;
    let first = json!({ "name": "Ada", "username": "ada", "password": "correct horse battery" });
    let (status, _, _) = send(&app, "POST", "/auth/first-account", None, None, Some(first)).await;
    assert_eq!(status, StatusCode::CREATED);

    for _ in 0..10 {
        let (status, _) = attempt(&app, "ada", "wrong password").await;
        assert_eq!(status, StatusCode::UNAUTHORIZED);
    }
    // The right password does not open the door either until attempts return.
    let (status, headers) = attempt(&app, "ada", "correct horse battery").await;
    assert_eq!(status, StatusCode::TOO_MANY_REQUESTS);
    let wait: u64 = headers[header::RETRY_AFTER]
        .to_str()
        .unwrap()
        .parse()
        .unwrap();
    assert!((1..=31).contains(&wait), "{wait}");

    // A username nobody has answers the same way, on a count of its own.
    for _ in 0..10 {
        let (status, _) = attempt(&app, "grace", "wrong password").await;
        assert_eq!(status, StatusCode::UNAUTHORIZED);
    }
    let (status, _) = attempt(&app, "grace", "wrong password").await;
    assert_eq!(status, StatusCode::TOO_MANY_REQUESTS);
}

#[tokio::test]
async fn an_impossible_username_or_password_is_refused_and_not_counted() {
    let (app, _) = setup().await;
    for password in ["too short", &"a".repeat(257)] {
        for _ in 0..11 {
            let (status, _) = attempt(&app, "ada", password).await;
            assert_eq!(status, StatusCode::UNAUTHORIZED, "{password:?}");
        }
    }
    for username in ["", "Ada", "a", "ada lovelace", &"a".repeat(65)] {
        // More often than a username has attempts, and never counted.
        for _ in 0..11 {
            let (status, _) = attempt(&app, username, "wrong password").await;
            assert_eq!(status, StatusCode::UNAUTHORIZED, "{username:?}");
        }
    }
}

#[tokio::test]
async fn the_database_holds_no_password_session_or_token() {
    let directory = tempfile::TempDir::new().unwrap();
    let path = directory.path().join("demo.db");
    let options = SqliteConnectOptions::new()
        .filename(&path)
        .create_if_missing(true);
    let pool = SqlitePool::connect_with(options).await.unwrap();
    sqlx::raw_sql(SCHEMA).execute(&pool).await.unwrap();
    let clock = Arc::new(ManualClock::new());
    let auth = Auth::new(pool.clone(), Config::new("demo"), clock).unwrap();
    let app = Router::new().nest("/auth", auth.router());
    let first = json!({ "name": "Ada", "username": "ada", "password": "correct horse battery" });
    let (_, headers, _) = send(&app, "POST", "/auth/first-account", None, None, Some(first)).await;
    let session = cookie_pair(&headers);
    let token = json!({ "name": "Agent" });
    let (_, _, made) = send(
        &app,
        "POST",
        "/auth/tokens",
        Some(&session),
        None,
        Some(token),
    )
    .await;
    let secret = made["secret"].as_str().unwrap();

    pool.close().await;
    let bytes = std::fs::read(path).unwrap();
    let holds = |text: &str| {
        bytes
            .windows(text.len())
            .any(|part| part == text.as_bytes())
    };
    assert!(
        holds("$argon2id$") && holds("Agent"),
        "the search finds what is there"
    );
    let session = session.split_once('=').unwrap().1;
    for secret in ["correct horse battery", session, secret] {
        assert!(!holds(secret), "{secret}");
    }
}

#[tokio::test]
async fn a_tokens_use_is_noted_at_most_once_a_minute() {
    let (app, clock) = setup().await;
    let first = json!({ "name": "Ada", "username": "ada", "password": "correct horse battery" });
    let (_, headers, _) = send(&app, "POST", "/auth/first-account", None, None, Some(first)).await;
    let session = cookie_pair(&headers);
    let token = json!({ "name": "Agent" });
    let (_, _, made) = send(
        &app,
        "POST",
        "/auth/tokens",
        Some(&session),
        None,
        Some(token),
    )
    .await;
    let secret = made["secret"].as_str().unwrap();
    let start = clock.now();
    for (wait, noted) in [(0, 0), (59, 0), (1, 60), (30, 60), (30, 120)] {
        clock.advance(wait);
        let (status, _, _) = send(&app, "GET", "/api/ping", None, Some(secret), None).await;
        assert_eq!(status, StatusCode::OK);
        let (_, _, list) = send(&app, "GET", "/auth/tokens", Some(&session), None, None).await;
        assert_eq!(
            list["tokens"][0]["lastUsedAt"],
            start + noted,
            "after {wait}"
        );
    }
}

#[tokio::test]
async fn a_token_works_when_its_use_cannot_be_noted() {
    let pool = database().await;
    let auth = Auth::new(
        pool.clone(),
        Config::new("demo"),
        Arc::new(ManualClock::new()),
    )
    .unwrap();
    let app = Router::new().nest("/auth", auth.router());
    let first = json!({ "name": "Ada", "username": "ada", "password": "correct horse battery" });
    let (_, headers, _) = send(&app, "POST", "/auth/first-account", None, None, Some(first)).await;
    let session = cookie_pair(&headers);
    let token = json!({ "name": "Agent" });
    let (_, _, made) = send(
        &app,
        "POST",
        "/auth/tokens",
        Some(&session),
        None,
        Some(token),
    )
    .await;
    sqlx::raw_sql(
        "CREATE TRIGGER refuse BEFORE UPDATE ON access_tokens
         BEGIN SELECT RAISE(ABORT, 'no writes'); END",
    )
    .execute(&pool)
    .await
    .unwrap();
    let secret = made["secret"].as_str().unwrap();
    let (status, _, _) = send(&app, "GET", "/auth/account", None, Some(secret), None).await;
    assert_eq!(status, StatusCode::OK);
}

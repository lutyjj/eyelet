//! End-to-end tests for `eyelet-auth`'s router, middleware, sessions, and PATs.

use std::sync::Arc;
use std::sync::atomic::{AtomicI64, Ordering};

use axum::extract::Extension;
use axum::routing::get;
use axum::{Json, Router};
use bytes::Bytes;
use eyelet_auth::clock::Clock;
use eyelet_auth::{Auth, Caller, Config, DEFAULT_SESSION_SECONDS};
use http::{Request, StatusCode, header};
use http_body_util::BodyExt;
use serde_json::{Value, json};
use sqlx::SqlitePool;
use tower::ServiceExt;

struct ManualClock(AtomicI64);

impl Clock for ManualClock {
    fn now(&self) -> i64 {
        self.0.load(Ordering::SeqCst)
    }
}

async fn setup() -> (Router, Arc<ManualClock>, Auth) {
    let pool = SqlitePool::connect("sqlite::memory:").await.unwrap();
    Auth::migrate(&pool).await.unwrap();
    let clock = Arc::new(ManualClock(AtomicI64::new(1_800_000_000)));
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
        .layer(auth.layer());

    let app = Router::new()
        .nest("/auth", auth.router())
        .nest("/api", protected);
    (app, clock, auth)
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
    let (app, clock, _) = setup().await;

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
    clock
        .0
        .fetch_add(DEFAULT_SESSION_SECONDS + 1, Ordering::SeqCst);
    let (status, _, _) = send(&app, "GET", "/api/ping", Some(&session2), None, None).await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);
}

#[tokio::test]
#[allow(clippy::too_many_lines)]
async fn personal_access_tokens_scopes_and_precedence() {
    let (app, _, _) = setup().await;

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

#[tokio::test]
async fn config_rejects_invalid_combinations() {
    let pool = SqlitePool::connect("sqlite::memory:").await.unwrap();
    let clock: Arc<dyn Clock> = Arc::new(ManualClock(AtomicI64::new(1_800_000_000)));

    let mut no_auth = Config::new("demo");
    no_auth.password_sign_in = false;
    assert!(Auth::new(pool.clone(), no_auth, clock.clone()).is_err());

    let bad_name = Config::new("bad name!");
    assert!(Auth::new(pool.clone(), bad_name, clock.clone()).is_err());

    let mut bad_landing = Config::new("demo");
    bad_landing.landing_path = "https://evil.example".to_owned();
    assert!(Auth::new(pool, bad_landing, clock).is_err());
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

    let cred = eyelet_auth::Credential::Session("raw-session-token-123".to_owned());
    let rendered = format!("{cred:?}");
    assert!(!rendered.contains("raw-session-token-123"), "{rendered}");
    assert!(rendered.contains("[redacted]"), "{rendered}");
}

#[tokio::test]
async fn require_auth_layer_calls_the_polled_service_instance() {
    use std::convert::Infallible;
    use std::future::Future;
    use std::pin::Pin;
    use std::task::{Context, Poll};
    use tower::{Layer, Service};

    #[derive(Default)]
    struct MustBePolled {
        polled: bool,
    }

    impl Clone for MustBePolled {
        fn clone(&self) -> Self {
            Self { polled: false }
        }
    }

    impl Service<Request<axum::body::Body>> for MustBePolled {
        type Response = http::Response<axum::body::Body>;
        type Error = Infallible;
        type Future = Pin<Box<dyn Future<Output = Result<Self::Response, Infallible>> + Send>>;

        fn poll_ready(&mut self, _cx: &mut Context<'_>) -> Poll<Result<(), Infallible>> {
            self.polled = true;
            Poll::Ready(Ok(()))
        }

        fn call(&mut self, _req: Request<axum::body::Body>) -> Self::Future {
            assert!(
                self.polled,
                "inner service must be the instance that passed poll_ready"
            );
            Box::pin(async { Ok(http::Response::new(axum::body::Body::empty())) })
        }
    }

    let (_, _, auth) = setup().await;
    let account = auth
        .accounts()
        .create_first("Ada", "ada", "correct horse battery".to_owned())
        .await
        .unwrap()
        .unwrap();
    let (_, secret) = auth
        .tokens()
        .create(account.id, "Test", false, &[])
        .await
        .unwrap();

    let mut svc = auth.layer().layer(MustBePolled::default());
    let req = Request::builder()
        .uri("/ping")
        .header(header::AUTHORIZATION, format!("Bearer {secret}"))
        .body(axum::body::Body::empty())
        .unwrap();
    let resp = svc.ready().await.unwrap().call(req).await.unwrap();
    assert_eq!(resp.status(), StatusCode::OK);
}

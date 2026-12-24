//! End-to-end OIDC Authorization Code + PKCE tests against a local mock provider.

use std::collections::HashMap;
use std::sync::atomic::{AtomicI64, Ordering};
use std::sync::{Arc, LazyLock, Mutex};
use std::time::Duration;

use axum::extract::{Form, Query, State};
use axum::response::{IntoResponse, Response};
use axum::routing::{get, post};
use axum::{Json, Router};
use chrono::{DateTime, Utc};
use eyelet_auth::clock::Clock;
use eyelet_auth::{Auth, Config, FLOW_SECONDS, OidcSettings};
use http::{HeaderMap, StatusCode, header};
use openidconnect::core::{
    CoreIdToken, CoreIdTokenClaims, CoreIdTokenFields, CoreJsonWebKeySet, CoreJwsSigningAlgorithm,
    CoreProviderMetadata, CoreResponseType, CoreRsaPrivateSigningKey, CoreSubjectIdentifierType,
    CoreTokenResponse, CoreTokenType,
};
use openidconnect::{
    AccessToken, Audience, AuthUrl, EmptyAdditionalClaims, EmptyAdditionalProviderMetadata,
    EmptyExtraTokenFields, EndUserName, IssuerUrl, JsonWebKeyId, JsonWebKeySetUrl, Nonce,
    PkceCodeChallenge, PkceCodeVerifier, PrivateSigningKey, ResponseTypes, StandardClaims,
    SubjectIdentifier, TokenUrl,
};
use rsa::pkcs1::{EncodeRsaPrivateKey, LineEnding};
use serde::Deserialize;
use serde_json::Value;
use sqlx::SqlitePool;
use tokio::net::TcpListener;

const CLIENT_ID: &str = "eyelet-test";
const CLIENT_SECRET: &str = "eyelet-test-secret";

static RSA_PEM: LazyLock<String> = LazyLock::new(|| {
    rsa::RsaPrivateKey::new(&mut rsa::rand_core::OsRng, 2048)
        .unwrap()
        .to_pkcs1_pem(LineEnding::LF)
        .unwrap()
        .to_string()
});

struct ManualClock(AtomicI64);

impl Clock for ManualClock {
    fn now(&self) -> i64 {
        self.0.load(Ordering::SeqCst)
    }
}

struct Grant {
    subject: String,
    name: String,
    nonce: String,
    challenge: String,
}

struct ProviderState {
    issuer: String,
    clock: Arc<ManualClock>,
    next_user: (String, String),
    grants: HashMap<String, Grant>,
    counter: usize,
}

#[derive(Clone)]
struct MockProvider {
    url: String,
    state: Arc<Mutex<ProviderState>>,
}

#[derive(Deserialize)]
struct AuthorizeParams {
    redirect_uri: String,
    state: String,
    nonce: String,
    code_challenge: String,
}

#[derive(Deserialize)]
struct TokenForm {
    code: String,
    code_verifier: String,
}

impl MockProvider {
    async fn start(clock: Arc<ManualClock>) -> Self {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let url = format!("http://{}", listener.local_addr().unwrap());
        let state = Arc::new(Mutex::new(ProviderState {
            issuer: url.clone(),
            clock,
            next_user: ("sub-1".to_owned(), "Ada Lovelace".to_owned()),
            grants: HashMap::new(),
            counter: 0,
        }));
        let app = Router::new()
            .route("/.well-known/openid-configuration", get(discovery))
            .route("/jwks", get(jwks))
            .route("/authorize", get(authorize))
            .route("/token", post(token))
            .with_state(Arc::clone(&state));
        tokio::spawn(async move {
            axum::serve(listener, app).await.unwrap();
        });
        Self { url, state }
    }

    fn set_user(&self, subject: &str, name: &str) {
        self.state.lock().unwrap().next_user = (subject.to_owned(), name.to_owned());
    }
}

fn signing_key() -> CoreRsaPrivateSigningKey {
    CoreRsaPrivateSigningKey::from_pem(&RSA_PEM, Some(JsonWebKeyId::new("k1".to_owned()))).unwrap()
}

async fn discovery(State(state): State<Arc<Mutex<ProviderState>>>) -> Response {
    let issuer = state.lock().unwrap().issuer.clone();
    let meta = CoreProviderMetadata::new(
        IssuerUrl::new(issuer.clone()).unwrap(),
        AuthUrl::new(format!("{issuer}/authorize")).unwrap(),
        JsonWebKeySetUrl::new(format!("{issuer}/jwks")).unwrap(),
        vec![ResponseTypes::new(vec![CoreResponseType::Code])],
        vec![CoreSubjectIdentifierType::Pairwise],
        vec![CoreJwsSigningAlgorithm::RsaSsaPkcs1V15Sha256],
        EmptyAdditionalProviderMetadata {},
    )
    .set_token_endpoint(Some(TokenUrl::new(format!("{issuer}/token")).unwrap()));
    Json(meta).into_response()
}

async fn jwks() -> Response {
    let key = signing_key().as_verification_key();
    Json(CoreJsonWebKeySet::new(vec![key])).into_response()
}

async fn authorize(
    State(state): State<Arc<Mutex<ProviderState>>>,
    Query(params): Query<AuthorizeParams>,
) -> Response {
    let code = {
        let mut guard = state.lock().unwrap();
        guard.counter += 1;
        let code = format!("code-{}", guard.counter);
        let (subject, name) = guard.next_user.clone();
        guard.grants.insert(
            code.clone(),
            Grant {
                subject,
                name,
                nonce: params.nonce,
                challenge: params.code_challenge,
            },
        );
        code
    };
    let location = format!("{}?code={code}&state={}", params.redirect_uri, params.state);
    (StatusCode::FOUND, [(header::LOCATION, location)]).into_response()
}

async fn token(
    State(state): State<Arc<Mutex<ProviderState>>>,
    headers: HeaderMap,
    Form(form): Form<TokenForm>,
) -> Response {
    let auth = headers
        .get(header::AUTHORIZATION)
        .and_then(|v| v.to_str().ok())
        .unwrap_or_default();
    if !auth.starts_with("Basic ") {
        return StatusCode::UNAUTHORIZED.into_response();
    }
    let (issuer, now, grant) = {
        let mut guard = state.lock().unwrap();
        let Some(grant) = guard.grants.remove(&form.code) else {
            return StatusCode::BAD_REQUEST.into_response();
        };
        (guard.issuer.clone(), guard.clock.now(), grant)
    };
    let computed =
        PkceCodeChallenge::from_code_verifier_sha256(&PkceCodeVerifier::new(form.code_verifier));
    if computed.as_str() != grant.challenge {
        return StatusCode::BAD_REQUEST.into_response();
    }
    let issued_at = DateTime::from_timestamp(now, 0).unwrap_or(DateTime::<Utc>::UNIX_EPOCH);
    let expires_at = issued_at + Duration::from_mins(5);
    let access_token = AccessToken::new("access-123".to_owned());
    let key = signing_key();
    let claims = CoreIdTokenClaims::new(
        IssuerUrl::new(issuer).unwrap(),
        vec![Audience::new(CLIENT_ID.to_owned())],
        expires_at,
        issued_at,
        StandardClaims::new(SubjectIdentifier::new(grant.subject))
            .set_name(Some(EndUserName::new(grant.name).into())),
        EmptyAdditionalClaims {},
    )
    .set_nonce(Some(Nonce::new(grant.nonce)));
    let id_token = CoreIdToken::new(
        claims,
        &key,
        CoreJwsSigningAlgorithm::RsaSsaPkcs1V15Sha256,
        Some(&access_token),
        None,
    )
    .unwrap();
    let response = CoreTokenResponse::new(
        access_token,
        CoreTokenType::Bearer,
        CoreIdTokenFields::new(Some(id_token), EmptyExtraTokenFields {}),
    );
    Json(response).into_response()
}

#[tokio::test]
#[allow(clippy::too_many_lines)]
async fn oidc_sign_in_promotes_first_account_and_rejects_replay_and_expiry() {
    let clock = Arc::new(ManualClock(AtomicI64::new(1_800_000_000)));
    let provider = MockProvider::start(Arc::clone(&clock)).await;

    let app_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let app_url = format!("http://{}", app_listener.local_addr().unwrap());

    let pool = SqlitePool::connect("sqlite::memory:").await.unwrap();
    Auth::migrate(&pool).await.unwrap();
    let mut config = Config::new("demo");
    config.public_url = Some(app_url.clone());
    config.password_sign_in = false;
    config.oidc = Some(OidcSettings {
        issuer: provider.url.clone(),
        client_id: CLIENT_ID.to_owned(),
        client_secret: CLIENT_SECRET.to_owned(),
        name: "Mock ID".to_owned(),
    });
    let auth = Auth::new(pool, config, clock.clone()).unwrap();
    let app = Router::new().nest("/auth", auth.router());
    tokio::spawn(async move {
        axum::serve(app_listener, app).await.unwrap();
    });

    // Browser 1 signs in via OIDC -> first account becomes administrator.
    let browser1 = reqwest::Client::builder()
        .cookie_store(true)
        .redirect(reqwest::redirect::Policy::none())
        .build()
        .unwrap();
    let start = browser1
        .get(format!("{app_url}/auth/oidc"))
        .send()
        .await
        .unwrap();
    assert_eq!(start.status(), StatusCode::FOUND);
    let auth_url = start.headers()[header::LOCATION]
        .to_str()
        .unwrap()
        .to_owned();

    let cb = browser1.get(&auth_url).send().await.unwrap();
    assert_eq!(cb.status(), StatusCode::FOUND);
    let callback_url = cb.headers()[header::LOCATION].to_str().unwrap().to_owned();

    let done = browser1.get(&callback_url).send().await.unwrap();
    assert_eq!(done.status(), StatusCode::FOUND);
    assert_eq!(done.headers()[header::LOCATION], "/");

    let account: Value = browser1
        .get(format!("{app_url}/auth/account"))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(account["account"]["name"], "Ada Lovelace");
    assert_eq!(account["account"]["administrator"], true);

    // Replaying the same callback URL fails (flow was consumed once).
    let replay = browser1.get(&callback_url).send().await.unwrap();
    assert_eq!(replay.status(), StatusCode::FOUND);
    assert_eq!(replay.headers()[header::LOCATION], "/?signInError=refused");

    // Browser 2 signs in as a second user -> non-administrator.
    provider.set_user("sub-2", "Grace Hopper");
    let browser2 = reqwest::Client::builder()
        .cookie_store(true)
        .redirect(reqwest::redirect::Policy::none())
        .build()
        .unwrap();
    let start2 = browser2
        .get(format!("{app_url}/auth/oidc"))
        .send()
        .await
        .unwrap();
    let cb2 = browser2
        .get(start2.headers()[header::LOCATION].to_str().unwrap())
        .send()
        .await
        .unwrap();
    let callback2 = cb2.headers()[header::LOCATION].to_str().unwrap().to_owned();
    let done2 = browser2.get(&callback2).send().await.unwrap();
    assert_eq!(done2.headers()[header::LOCATION], "/");
    let account2: Value = browser2
        .get(format!("{app_url}/auth/account"))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(account2["account"]["name"], "Grace Hopper");
    assert_eq!(account2["account"]["administrator"], false);

    // Expired flow is refused with signInError=refused.
    let start3 = browser2
        .get(format!("{app_url}/auth/oidc"))
        .send()
        .await
        .unwrap();
    let cb3 = browser2
        .get(start3.headers()[header::LOCATION].to_str().unwrap())
        .send()
        .await
        .unwrap();
    clock.0.fetch_add(FLOW_SECONDS + 1, Ordering::SeqCst);
    let expired = browser2
        .get(cb3.headers()[header::LOCATION].to_str().unwrap())
        .send()
        .await
        .unwrap();
    assert_eq!(expired.status(), StatusCode::FOUND);
    assert_eq!(expired.headers()[header::LOCATION], "/?signInError=refused");
}

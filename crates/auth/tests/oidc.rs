//! Signing in through an OIDC provider, against a stand-in provider that signs
//! its ID tokens at the server's time. The flake's checks have no certificate
//! store, so there these tests also hold that the server starts without one.

mod common;

use std::sync::Arc;

use axum::Router;
use common::provider::{Flaw, NAME, PUBLIC_URL, Person, Provider};
use common::{ManualClock, database};
use eyelet_auth::{Auth, Clock, Config};
use reqwest::StatusCode;
use serde_json::{Value, json};
use sqlx::SqlitePool;
use tokio::net::TcpListener;

/// Where the server sends a browser that signed in.
const LANDING: &str = "/";
const REFUSED: &str = "/?signInError=refused";

fn client() -> reqwest::ClientBuilder {
    // Plain HTTP needs no certificate store, which a build sandbox lacks.
    reqwest::Client::builder().tls_certs_only([])
}

struct Server {
    url: String,
    clock: Arc<ManualClock>,
    pool: SqlitePool,
}

impl Server {
    async fn call(&self, method: &str, path: &str, body: Option<Value>) -> (StatusCode, Value) {
        let mut request = client()
            .build()
            .unwrap()
            .request(method.parse().unwrap(), format!("{}{path}", self.url));
        if let Some(body) = body {
            request = request.json(&body);
        }
        let response = request.send().await.unwrap();
        let status = response.status();
        (status, response.json().await.unwrap_or(Value::Null))
    }
}

async fn start() -> (Server, Provider) {
    start_with(|_| {}).await
}

/// The routes with a provider at the server's time, and the settings `change`
/// makes of the usual ones.
async fn start_with(change: impl FnOnce(&mut Config)) -> (Server, Provider) {
    let clock = Arc::new(ManualClock::new());
    let provider = Provider::start(clock.clone()).await;
    let mut config = Config::new("demo");
    config.public_url = Some(PUBLIC_URL.to_owned());
    config.oidc = Some(provider.settings());
    change(&mut config);
    let pool = database().await;
    let auth = Auth::new(pool.clone(), config, clock.clone()).unwrap();
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let url = format!("http://{}", listener.local_addr().unwrap());
    let app = Router::new().nest("/auth", auth.router());
    tokio::spawn(async move { axum::serve(listener, app).await });
    (Server { url, clock, pool }, provider)
}

/// A browser of its own: it keeps cookies and follows a redirect only when the
/// test does, and it reaches the server under test at the server's public URL.
struct Browser {
    http: reqwest::Client,
}

impl Browser {
    fn new() -> Self {
        Self {
            http: client()
                .cookie_store(true)
                .redirect(reqwest::redirect::Policy::none())
                .build()
                .unwrap(),
        }
    }

    async fn get(&self, server: &Server, location: &str) -> reqwest::Response {
        let url = location.replacen(PUBLIC_URL, &server.url, 1);
        self.http.get(url).send().await.unwrap()
    }

    /// Starts a sign-in and lets the provider answer it; returns the provider's
    /// way back to the server, with its code and the flow's state.
    async fn authorize(&self, server: &Server) -> String {
        let start = self.get(server, &format!("{PUBLIC_URL}/auth/oidc")).await;
        assert_eq!(start.status(), StatusCode::FOUND);
        let at_provider = self.get(server, location(&start)).await;
        assert_eq!(at_provider.status(), StatusCode::FOUND);
        location(&at_provider).to_owned()
    }

    /// Follows the provider's way back; returns where the server sends the
    /// browser then.
    async fn finish(&self, server: &Server, callback: &str) -> String {
        let back = self.get(server, callback).await;
        assert_eq!(back.status(), StatusCode::FOUND);
        location(&back).to_owned()
    }

    async fn sign_in(&self, server: &Server) -> String {
        let callback = self.authorize(server).await;
        self.finish(server, &callback).await
    }

    /// The account this browser's session belongs to, if it has one.
    async fn account(&self, server: &Server) -> Option<Value> {
        let response = self
            .get(server, &format!("{PUBLIC_URL}/auth/account"))
            .await;
        match response.status() {
            StatusCode::OK => Some(response.json::<Value>().await.unwrap()["account"].clone()),
            StatusCode::UNAUTHORIZED => None,
            status => panic!("reading the account: {status}"),
        }
    }
}

fn location(response: &reqwest::Response) -> &str {
    response.headers()["location"].to_str().unwrap()
}

async fn accounts(server: &Server) -> i64 {
    sqlx::query_scalar("SELECT count(*) FROM accounts")
        .fetch_one(&server.pool)
        .await
        .unwrap()
}

#[tokio::test]
async fn oidc_sign_in_is_absent_until_configured() {
    let (server, _provider) = start_with(|config| config.oidc = None).await;
    let (_, options) = server.call("GET", "/auth/options", None).await;
    assert_eq!(options["oidc"], Value::Null);
    let (status, _) = server.call("GET", "/auth/oidc", None).await;
    assert_eq!(status, StatusCode::NOT_FOUND);
}

/// The provider's person signs in to the account of their issuer and subject,
/// made at their first sign-in and the same at every later one.
#[tokio::test]
async fn a_sign_in_through_the_provider_starts_a_session_for_its_account() {
    let (server, provider) = start().await;
    let (_, options) = server.call("GET", "/auth/options", None).await;
    assert_eq!(options["oidc"]["name"], NAME);

    let grace = Browser::new();
    assert_eq!(grace.sign_in(&server).await, LANDING);
    let account = grace.account(&server).await.expect("a session");
    assert_eq!(account["name"], "Grace");
    assert_eq!(account["administrator"], true, "the first account");
    assert!(account.get("username").is_none(), "{account}");

    let again = Browser::new();
    again.sign_in(&server).await;
    assert_eq!(again.account(&server).await.unwrap()["id"], account["id"]);

    provider.sign_in_as(Person::named("subject-2", "Ada"));
    let ada = Browser::new();
    ada.sign_in(&server).await;
    let other = ada.account(&server).await.unwrap();
    assert_ne!(other["id"], account["id"]);
    assert_eq!(other["name"], "Ada");
    assert_eq!(other["administrator"], false);
    assert_eq!(accounts(&server).await, 2);
}

/// An account is named from the profile the provider shares: the name, else the
/// username, else a placeholder; trimmed, at most 64 characters.
#[tokio::test]
async fn an_account_is_named_from_the_profile() {
    let (server, provider) = start().await;
    let long = "A".repeat(70);
    let cut_at_a_space = format!("{} Hopper", "A".repeat(63));
    for (index, (name, username, expected)) in [
        (Some("Grace Hopper"), Some("grace"), "Grace Hopper"),
        (None, Some("grace"), "grace"),
        (Some("  "), Some("grace"), "grace"),
        (Some(" Grace "), None, "Grace"),
        (None, None, "Account"),
        (Some(long.as_str()), None, &long[..64]),
        (Some(cut_at_a_space.as_str()), None, &long[..63]),
    ]
    .into_iter()
    .enumerate()
    {
        provider.sign_in_as(Person {
            subject: format!("subject-{index}"),
            name: name.map(str::to_owned),
            username: username.map(str::to_owned),
        });
        let browser = Browser::new();
        browser.sign_in(&server).await;
        assert_eq!(
            browser.account(&server).await.unwrap()["name"],
            expected,
            "{name:?} {username:?}"
        );
    }
}

/// An answer from the provider that does not verify signs no one in and makes
/// no account.
#[tokio::test]
async fn an_answer_that_does_not_verify_signs_no_one_in() {
    let (server, provider) = start().await;
    for flaw in [
        Flaw::Nonce,
        Flaw::Audience,
        Flaw::Issuer,
        Flaw::Expired,
        Flaw::Signature,
        Flaw::AccessTokenHash,
        Flaw::NoIdToken,
        Flaw::InvalidGrant,
    ] {
        provider.flaw_next(flaw);
        let browser = Browser::new();
        assert_eq!(browser.sign_in(&server).await, REFUSED, "{flaw:?}");
        assert!(browser.account(&server).await.is_none(), "{flaw:?}");
    }
    provider.sign_in_as(Person::named(&"s".repeat(256), "Grace"));
    let browser = Browser::new();
    assert_eq!(
        browser.sign_in(&server).await,
        REFUSED,
        "a subject too long"
    );
    assert_eq!(accounts(&server).await, 0);
}

/// A sign-in finishes only in the browser that started it, with the state it
/// was given, once.
#[tokio::test]
async fn a_sign_in_finishes_once_in_the_browser_that_started_it() {
    let (server, _provider) = start().await;
    let grace = Browser::new();
    let mallory = Browser::new();

    // The provider's code stays unused through these three, so each is refused
    // for the one reason it names.
    let callback = grace.authorize(&server).await;
    assert_eq!(
        mallory.finish(&server, &callback).await,
        REFUSED,
        "a browser with no flow"
    );
    let state = callback.split("state=").nth(1).unwrap();
    let altered = callback.replace(state, "another-state");
    assert_eq!(
        grace.finish(&server, &altered).await,
        REFUSED,
        "another state"
    );
    assert_eq!(
        grace.finish(&server, &callback).await,
        REFUSED,
        "a flow that attempt used up"
    );
    assert!(grace.account(&server).await.is_none());

    let callback = grace.authorize(&server).await;
    mallory.authorize(&server).await;
    assert_eq!(
        mallory.finish(&server, &callback).await,
        REFUSED,
        "another browser's flow"
    );
    assert!(mallory.account(&server).await.is_none());

    let callback = grace.authorize(&server).await;
    assert_eq!(grace.finish(&server, &callback).await, LANDING);
    assert!(grace.account(&server).await.is_some());
    assert_eq!(grace.finish(&server, &callback).await, REFUSED, "a replay");
}

/// A browser has ten minutes to come back from the provider.
#[tokio::test]
async fn a_sign_in_expires_after_ten_minutes() {
    let (server, _provider) = start().await;
    let late = Browser::new();
    let callback = late.authorize(&server).await;
    server.clock.advance(10 * 60);
    assert_eq!(late.finish(&server, &callback).await, REFUSED);

    let in_time = Browser::new();
    let callback = in_time.authorize(&server).await;
    server.clock.advance(10 * 60 - 1);
    assert_eq!(in_time.finish(&server, &callback).await, LANDING);
}

/// The provider's keys are read at each sign-in, so a rotation needs no restart.
#[tokio::test]
async fn the_provider_may_rotate_its_key() {
    let (server, provider) = start().await;
    assert_eq!(Browser::new().sign_in(&server).await, LANDING);
    provider.rotate_key();
    let browser = Browser::new();
    assert_eq!(browser.sign_in(&server).await, LANDING);
    assert!(browser.account(&server).await.is_some());
}

/// With password sign-in off, no password signs anyone in and the provider does.
#[tokio::test]
async fn with_password_sign_in_off_only_the_provider_signs_in() {
    let (server, _provider) = start_with(|config| config.password_sign_in = false).await;
    let (_, options) = server.call("GET", "/auth/options", None).await;
    assert_eq!(options["password"], false);
    let account = json!({ "name": "Ada", "username": "ada", "password": "correct horse battery" });
    assert_eq!(
        server
            .call("POST", "/auth/first-account", Some(account))
            .await
            .0,
        StatusCode::CONFLICT
    );
    let credentials = json!({ "username": "ada", "password": "correct horse battery" });
    assert_eq!(
        server
            .call("POST", "/auth/password", Some(credentials))
            .await
            .0,
        StatusCode::UNAUTHORIZED
    );
    let browser = Browser::new();
    assert_eq!(browser.sign_in(&server).await, LANDING);
    assert!(browser.account(&server).await.is_some());
}

/// A sign-in that cannot finish because the provider is out of reach sends the
/// browser back to the web UI with the reason, and starts no session.
#[tokio::test]
async fn a_sign_in_with_the_provider_out_of_reach_returns_to_the_web_ui() {
    let (server, _provider) = start_with(|config| {
        config.oidc.as_mut().unwrap().issuer = "http://127.0.0.1:9".to_owned();
    })
    .await;
    let browser = Browser::new();
    let started = browser
        .get(&server, &format!("{PUBLIC_URL}/auth/oidc"))
        .await;
    assert_eq!(started.status(), StatusCode::FOUND);
    assert_eq!(location(&started), "/?signInError=unavailable");
    assert!(started.headers().get("set-cookie").is_none());

    for query in ["?code=c&state=s", "?error=access_denied", ""] {
        let back = browser
            .finish(&server, &format!("{PUBLIC_URL}/auth/oidc/callback{query}"))
            .await;
        assert_eq!(back, REFUSED, "{query}");
    }
    assert!(browser.account(&server).await.is_none());
    assert_eq!(accounts(&server).await, 0);
}

/// Puts sign-ins under way that end later than any the test started.
async fn crowd(server: &Server, count: i64) {
    sqlx::query(
        "WITH RECURSIVE n (i) AS (SELECT 1 UNION ALL SELECT i + 1 FROM n WHERE i < ?)
         INSERT INTO oidc_flows SELECT randomblob(32), 's', 'n', 'v', ? FROM n",
    )
    .bind(count)
    .bind(server.clock.now() + 10 * 60 + 1)
    .execute(&server.pool)
    .await
    .unwrap();
}

/// Sign-ins nobody finishes cannot fill the database: 1024 may be under way, and
/// one more takes the place of the oldest.
#[tokio::test]
async fn the_oldest_of_too_many_sign_ins_gives_way() {
    for (others, landing) in [(1022, LANDING), (1023, REFUSED)] {
        let (server, _provider) = start().await;
        let oldest = Browser::new();
        let first = oldest.authorize(&server).await;
        crowd(&server, others).await;
        server.clock.advance(2);
        let newest = Browser::new();
        let last = newest.authorize(&server).await;
        assert_eq!(oldest.finish(&server, &first).await, landing, "{others}");
        assert_eq!(newest.finish(&server, &last).await, LANDING, "{others}");
    }
}

/// Whoever comes first is the administrator, by password or through the provider.
#[tokio::test]
async fn an_account_from_the_provider_after_a_password_account_is_no_administrator() {
    let (server, _provider) = start().await;
    let ada = json!({ "name": "Ada", "username": "ada", "password": "correct horse battery" });
    let (status, body) = server.call("POST", "/auth/first-account", Some(ada)).await;
    assert_eq!(status, StatusCode::CREATED);
    assert_eq!(body["account"]["administrator"], true);
    let grace = Browser::new();
    grace.sign_in(&server).await;
    assert_eq!(
        grace.account(&server).await.unwrap()["administrator"],
        false
    );
}

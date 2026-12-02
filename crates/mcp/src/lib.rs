//! A stateless Streamable HTTP MCP endpoint derived from an `OpenAPI` document.
//!
//! Operations tagged [`TAG`] become MCP tools automatically. Tool calls are
//! dispatched in-process to an [`Api`] Tower service carrying only the caller's
//! `Authorization` header (cookies are never forwarded), so the API's own auth
//! and authorization rules remain the single source of truth.

mod catalog;
mod handler;

use std::convert::Infallible;
use std::fmt::Display;
use std::future::Future;
use std::pin::Pin;
use std::sync::{Arc, Mutex};
use std::task::{Context, Poll};

use bytes::Bytes;
use http::{HeaderValue, Request, Response, StatusCode, header};
use http_body::Body;
use http_body_util::combinators::BoxBody;
use http_body_util::{BodyExt, Full};
use rmcp::transport::streamable_http_server::session::never::NeverSessionManager;
use rmcp::transport::streamable_http_server::{StreamableHttpServerConfig, StreamableHttpService};
use tower::util::BoxCloneService;
use tower::{Service, ServiceExt, service_fn};

pub use catalog::{Catalog, CatalogError, DESTRUCTIVE, TAG, Tool, WITHOUT};
pub use handler::{DEFAULT_LIST_TTL_MS, DEFAULT_MAX_TEXT_BYTES};

use handler::{HandlerConfig, Tools};

/// Default cap on incoming MCP request bodies.
pub const DEFAULT_MAX_REQUEST_BYTES: usize = 512 * 1024;

type Boxed = BoxCloneService<Request<Bytes>, Response<Bytes>, Infallible>;

/// The target API reached in-process: whole-body requests and responses with no
/// loopback socket.
#[derive(Clone)]
pub struct Api(Arc<Mutex<Boxed>>);

impl Api {
    /// Wraps an infallible Tower service that already speaks `Bytes` bodies.
    pub fn new<S>(service: S) -> Self
    where
        S: Service<Request<Bytes>, Response = Response<Bytes>, Error = Infallible>
            + Clone
            + Send
            + 'static,
        S::Future: Send + 'static,
    {
        Self(Arc::new(Mutex::new(BoxCloneService::new(service))))
    }

    /// Adapts an infallible Tower service with arbitrary HTTP request and
    /// response body types for in-process MCP dispatch.
    pub fn from_body_service<S, ReqB, RespB, F>(service: S, wrap_body: F) -> Self
    where
        S: Service<Request<ReqB>, Response = Response<RespB>, Error = Infallible>
            + Clone
            + Send
            + 'static,
        S::Future: Send + 'static,
        ReqB: Send + 'static,
        RespB: Body + Send + 'static,
        RespB::Data: Send + 'static,
        RespB::Error: Display,
        F: Fn(Bytes) -> ReqB + Clone + Send + 'static,
    {
        Self::new(service_fn(move |request: Request<Bytes>| {
            let service = service.clone();
            let wrap_body = wrap_body.clone();
            async move {
                let response = service.oneshot(request.map(wrap_body)).await?;
                let (parts, body) = response.into_parts();
                Ok(match body.collect().await {
                    Ok(collected) => Response::from_parts(parts, collected.to_bytes()),
                    Err(error) => {
                        tracing::error!(%error, "an MCP call's response body could not be read");
                        let mut failed =
                            Response::new(Bytes::from_static(b"the response could not be read"));
                        *failed.status_mut() = StatusCode::INTERNAL_SERVER_ERROR;
                        failed
                    }
                })
            }
        }))
    }

    async fn call(&self, request: Request<Bytes>) -> Response<Bytes> {
        // `rmcp::ServerHandler` requires `Sync`, while smithy-rs routers are
        // `Send` + `Clone` only. Clone out under the lock and drop before await.
        let service = self
            .0
            .lock()
            .expect("no call panics holding the lock")
            .clone();
        match service.oneshot(request).await {
            Ok(response) => response,
            Err(never) => match never {},
        }
    }
}

/// Builder for configuring an [`Endpoint`].
pub struct EndpointBuilder {
    catalog: Catalog,
    api: Api,
    server_name: String,
    server_version: String,
    instructions: Option<String>,
    max_request_bytes: usize,
    max_text_bytes: usize,
    list_ttl_ms: u64,
    open_world: Option<bool>,
    explicit_non_destructive: bool,
}

impl EndpointBuilder {
    /// Sets the MCP server implementation name and version reported on
    /// `initialize`.
    #[must_use]
    pub fn server_info(mut self, name: impl Into<String>, version: impl Into<String>) -> Self {
        self.server_name = name.into();
        self.server_version = version.into();
        self
    }

    /// Overrides the instructions derived from `OpenAPI` `/info/description`.
    #[must_use]
    pub fn instructions(mut self, instructions: impl Into<String>) -> Self {
        self.instructions = Some(instructions.into());
        self
    }

    /// Sets the maximum accepted MCP HTTP request body size in bytes.
    #[must_use]
    pub fn max_request_bytes(mut self, bytes: usize) -> Self {
        self.max_request_bytes = bytes;
        self
    }

    /// Sets the maximum text response size returned for one tool call.
    #[must_use]
    pub fn max_text_bytes(mut self, bytes: usize) -> Self {
        self.max_text_bytes = bytes;
        self
    }

    /// Sets the `ttl_ms` cache hint attached to `tools/list`.
    #[must_use]
    pub fn list_ttl_ms(mut self, ms: u64) -> Self {
        self.list_ttl_ms = ms;
        self
    }

    /// Sets the `openWorldHint` annotation on every tool descriptor.
    #[must_use]
    pub fn open_world(mut self, open_world: bool) -> Self {
        self.open_world = Some(open_world);
        self
    }

    /// When enabled, tools that are not `DELETE` and do not carry
    /// [`DESTRUCTIVE`] explicitly advertise `destructiveHint: false` instead of
    /// leaving the hint unset.
    #[must_use]
    pub fn explicit_non_destructive(mut self, enabled: bool) -> Self {
        self.explicit_non_destructive = enabled;
        self
    }

    #[must_use]
    pub fn build(self) -> Endpoint {
        let catalog = Arc::new(self.catalog);
        let config = Arc::new(HandlerConfig {
            server_name: self.server_name,
            server_version: self.server_version,
            instructions: self.instructions,
            max_text_bytes: self.max_text_bytes,
            list_ttl_ms: self.list_ttl_ms,
            open_world: self.open_world,
            explicit_non_destructive: self.explicit_non_destructive,
        });
        let tools = Tools {
            catalog: Arc::clone(&catalog),
            api: self.api.clone(),
            config,
        };
        // Stateless JSON responses. Any `Host` is accepted because bearer auth
        // blocks cross-origin browser requests without credentials.
        let transport_config = StreamableHttpServerConfig::default()
            .with_legacy_session_mode(false)
            .with_json_response(true)
            .disable_allowed_hosts()
            .with_max_request_body_bytes(self.max_request_bytes);
        Endpoint {
            catalog,
            api: self.api,
            transport: StreamableHttpService::new(
                move || Ok(tools.clone()),
                Arc::new(NeverSessionManager::default()),
                transport_config,
            ),
        }
    }
}

/// Mountable Tower service serving MCP over Streamable HTTP.
#[derive(Clone)]
pub struct Endpoint {
    catalog: Arc<Catalog>,
    api: Api,
    transport: StreamableHttpService<Tools, NeverSessionManager>,
}

impl Endpoint {
    /// Creates an [`EndpointBuilder`] with default limits and metadata.
    #[must_use]
    pub fn builder(catalog: Catalog, api: Api) -> EndpointBuilder {
        EndpointBuilder {
            catalog,
            api,
            server_name: env!("CARGO_PKG_NAME").to_owned(),
            server_version: env!("CARGO_PKG_VERSION").to_owned(),
            instructions: None,
            max_request_bytes: DEFAULT_MAX_REQUEST_BYTES,
            max_text_bytes: DEFAULT_MAX_TEXT_BYTES,
            list_ttl_ms: DEFAULT_LIST_TTL_MS,
            open_world: None,
            explicit_non_destructive: false,
        }
    }

    /// Creates an endpoint with default configuration.
    #[must_use]
    pub fn new(catalog: Catalog, api: Api) -> Self {
        Self::builder(catalog, api).build()
    }

    /// Probes the API's configured check operation using only `Authorization`.
    async fn check(&self, authorization: Option<HeaderValue>) -> Response<Bytes> {
        let mut check = Request::get(self.catalog.check.as_str())
            .body(Bytes::new())
            .expect("a path from the OpenAPI document is a valid URI");
        if let Some(authorization) = authorization {
            check
                .headers_mut()
                .insert(header::AUTHORIZATION, authorization);
        }
        self.api.call(check).await
    }
}

type Answer = Response<BoxBody<Bytes, Infallible>>;

impl<B> Service<Request<B>> for Endpoint
where
    B: Body + Send + 'static,
    B::Error: Display,
    B::Data: Send + 'static,
{
    type Response = Answer;
    type Error = Infallible;
    type Future = Pin<Box<dyn Future<Output = Result<Answer, Infallible>> + Send>>;

    fn poll_ready(&mut self, _context: &mut Context<'_>) -> Poll<Result<(), Infallible>> {
        Poll::Ready(Ok(()))
    }

    fn call(&mut self, request: Request<B>) -> Self::Future {
        let endpoint = self.clone();
        Box::pin(async move {
            // Reject unauthenticated or unauthorized callers upfront before MCP
            // protocol handling. Cookies never cross into `check`.
            let authorization = request.headers().get(header::AUTHORIZATION).cloned();
            let mut check = endpoint.check(authorization).await;
            if !check.status().is_success() {
                if check.status() == StatusCode::FORBIDDEN {
                    *check.status_mut() = StatusCode::UNAUTHORIZED;
                }
                if check.status() == StatusCode::UNAUTHORIZED
                    && !check.headers().contains_key(header::WWW_AUTHENTICATE)
                {
                    check
                        .headers_mut()
                        .insert(header::WWW_AUTHENTICATE, HeaderValue::from_static("Bearer"));
                }
                return Ok(check.map(|body| Full::new(body).boxed()));
            }
            endpoint.transport.oneshot(request).await
        })
    }
}

#[cfg(test)]
mod tests {
    use serde_json::{Value, json};

    use super::*;

    fn fixture_openapi() -> String {
        json!({
            "info": { "description": "Test API." },
            "paths": {
                "/me": {
                    "get": { "operationId": "GetMe", "description": "Current user." }
                },
                "/items/{id}": {
                    "get": {
                        "operationId": "GetItem",
                        "description": "Reads one item.",
                        "tags": ["mcp"],
                        "parameters": [
                            { "name": "id", "in": "path", "required": true, "schema": { "type": "string" } }
                        ]
                    }
                }
            }
        })
        .to_string()
    }

    fn stub_api(reject_status: StatusCode) -> Api {
        Api::new(service_fn(move |request: Request<Bytes>| async move {
            assert!(
                !request.headers().contains_key(header::COOKIE),
                "cookies must never be forwarded to the API"
            );
            let auth = request
                .headers()
                .get(header::AUTHORIZATION)
                .and_then(|v| v.to_str().ok());
            if auth != Some("Bearer good-token") {
                let mut denied = Response::new(Bytes::from_static(br#"{"message":"denied"}"#));
                *denied.status_mut() = reject_status;
                if reject_status == StatusCode::UNAUTHORIZED {
                    denied.headers_mut().insert(
                        header::WWW_AUTHENTICATE,
                        HeaderValue::from_static(r#"Bearer error="invalid_token""#),
                    );
                }
                return Ok::<_, Infallible>(denied);
            }
            let body = match request.uri().path() {
                "/me" => Bytes::from_static(br#"{"user":"alice"}"#),
                "/items/42" => Bytes::from_static(br#"{"id":"42","name":"bolt"}"#),
                _ => {
                    let mut not_found = Response::new(Bytes::from_static(b"not found"));
                    *not_found.status_mut() = StatusCode::NOT_FOUND;
                    return Ok(not_found);
                }
            };
            Ok(Response::builder()
                .header(header::CONTENT_TYPE, "application/json")
                .body(body)
                .unwrap())
        }))
    }

    async fn post_mcp(
        endpoint: &Endpoint,
        auth: Option<&str>,
        cookie: Option<&str>,
        method: &str,
        mut params: Value,
    ) -> Response<Bytes> {
        params["_meta"] = json!({
            "io.modelcontextprotocol/protocolVersion": "2026-07-28",
            "io.modelcontextprotocol/clientInfo": { "name": "test", "version": "1" },
            "io.modelcontextprotocol/clientCapabilities": {}
        });
        let mut builder = Request::post("/mcp")
            .header(header::HOST, "example.test")
            .header(header::CONTENT_TYPE, "application/json")
            .header(header::ACCEPT, "application/json, text/event-stream")
            .header("MCP-Protocol-Version", "2026-07-28")
            .header("Mcp-Method", method);
        if let Some(name) = params.get("name").and_then(Value::as_str) {
            builder = builder.header("Mcp-Name", name);
        }
        if let Some(auth) = auth {
            builder = builder.header(header::AUTHORIZATION, auth);
        }
        if let Some(cookie) = cookie {
            builder = builder.header(header::COOKIE, cookie);
        }
        let payload = json!({
            "jsonrpc": "2.0",
            "id": 1,
            "method": method,
            "params": params,
        });
        let request = builder
            .body(Full::new(Bytes::from(payload.to_string())))
            .unwrap();
        let response = endpoint.clone().oneshot(request).await.unwrap();
        let (parts, body) = response.into_parts();
        let bytes = body.collect().await.unwrap().to_bytes();
        Response::from_parts(parts, bytes)
    }

    #[tokio::test]
    async fn rejects_missing_bad_or_cookie_only_auth_with_401_and_bearer_challenge() {
        let catalog = Catalog::from_openapi(&fixture_openapi(), "GetMe").unwrap();

        // API returning 401 with custom WWW-Authenticate preserves it verbatim.
        let endpoint = Endpoint::new(catalog.clone(), stub_api(StatusCode::UNAUTHORIZED));
        let response = post_mcp(
            &endpoint,
            Some("Bearer wrong"),
            None,
            "tools/list",
            json!({}),
        )
        .await;
        assert_eq!(response.status(), StatusCode::UNAUTHORIZED);
        assert_eq!(
            response.headers()[header::WWW_AUTHENTICATE],
            r#"Bearer error="invalid_token""#
        );

        // API returning 403 without WWW-Authenticate is normalized to 401 Bearer,
        // and cookies are never forwarded to the check operation.
        let endpoint = Endpoint::new(catalog, stub_api(StatusCode::FORBIDDEN));
        let response = post_mcp(
            &endpoint,
            None,
            Some("session=secret"),
            "tools/list",
            json!({}),
        )
        .await;
        assert_eq!(response.status(), StatusCode::UNAUTHORIZED);
        assert_eq!(response.headers()[header::WWW_AUTHENTICATE], "Bearer");
    }

    #[tokio::test]
    async fn lists_and_calls_tools_in_process() {
        let catalog = Catalog::from_openapi(&fixture_openapi(), "GetMe").unwrap();
        let endpoint = Endpoint::builder(catalog, stub_api(StatusCode::UNAUTHORIZED))
            .server_info("fixture", "1.0.0")
            .open_world(false)
            .build();

        let list = post_mcp(
            &endpoint,
            Some("Bearer good-token"),
            None,
            "tools/list",
            json!({}),
        )
        .await;
        assert_eq!(list.status(), StatusCode::OK, "{:?}", list.body());
        let list_json: Value = serde_json::from_slice(list.body()).unwrap();
        assert_eq!(list_json["result"]["tools"][0]["name"], "GetItem");
        assert!(list_json["result"]["ttlMs"].is_u64(), "{list_json}");
        assert_eq!(list_json["result"]["cacheScope"], "private", "{list_json}");

        let call = post_mcp(
            &endpoint,
            Some("Bearer good-token"),
            Some("session=should-be-stripped"),
            "tools/call",
            json!({ "name": "GetItem", "arguments": { "id": "42" } }),
        )
        .await;
        assert_eq!(call.status(), StatusCode::OK, "{:?}", call.body());
        let call_json: Value = serde_json::from_slice(call.body()).unwrap();
        assert_eq!(
            call_json["result"]["content"][0]["text"],
            r#"{"id":"42","name":"bolt"}"#
        );

        let missing = post_mcp(
            &endpoint,
            Some("Bearer good-token"),
            None,
            "tools/call",
            json!({ "name": "GetItem", "arguments": { "id": "999" } }),
        )
        .await;
        let missing_json: Value = serde_json::from_slice(missing.body()).unwrap();
        assert_eq!(missing_json["result"]["isError"], true, "{missing_json}");
        assert!(
            missing_json["result"]["content"][0]["text"]
                .as_str()
                .unwrap()
                .contains("404")
        );

        let unknown = post_mcp(
            &endpoint,
            Some("Bearer good-token"),
            None,
            "tools/call",
            json!({ "name": "NotATool", "arguments": {} }),
        )
        .await;
        let unknown_json: Value = serde_json::from_slice(unknown.body()).unwrap();
        assert!(unknown_json["error"].is_object(), "{unknown_json}");
    }

    #[tokio::test]
    async fn builder_options_and_from_body_service_work_including_body_errors() {
        let catalog = Catalog::from_openapi(&fixture_openapi(), "GetMe").unwrap();
        let api = Api::from_body_service(
            service_fn(|request: Request<Full<Bytes>>| async move {
                if request.uri().path() == "/fail-body" {
                    return Ok::<_, Infallible>(Response::new(BoxBody::new(FailingBody)));
                }
                let path = request.uri().path().to_owned();
                let body = request.into_body().collect().await.unwrap().to_bytes();
                let resp = match path.as_str() {
                    "/me" => Bytes::from_static(br#"{"user":"alice"}"#),
                    "/items/42" => Bytes::from_static(br#"{"id":"42"}"#),
                    _ => body,
                };
                Ok(Response::new(Full::new(resp).map_err(|_| "").boxed()))
            }),
            Full::new,
        );

        let failed = api
            .call(Request::get("/fail-body").body(Bytes::new()).unwrap())
            .await;
        assert_eq!(failed.status(), StatusCode::INTERNAL_SERVER_ERROR);

        let endpoint = Endpoint::builder(catalog, api)
            .server_info("custom", "2.0.0")
            .instructions("Custom instructions.")
            .explicit_non_destructive(true)
            .max_request_bytes(64 * 1024)
            .build();
        let list = post_mcp(
            &endpoint,
            Some("Bearer good-token"),
            None,
            "tools/list",
            json!({}),
        )
        .await;
        let list_json: Value = serde_json::from_slice(list.body()).unwrap();
        assert_eq!(
            list_json["result"]["tools"][0]["annotations"]["destructiveHint"],
            false
        );
    }

    struct FailingBody;

    impl Body for FailingBody {
        type Data = Bytes;
        type Error = &'static str;

        fn poll_frame(
            self: Pin<&mut Self>,
            _cx: &mut Context<'_>,
        ) -> Poll<Option<Result<http_body::Frame<Self::Data>, Self::Error>>> {
            Poll::Ready(Some(Err("stream broke")))
        }
    }
}

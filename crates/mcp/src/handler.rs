//! The `rmcp` handler: serves tool metadata and forwards each call in-process.

use std::sync::Arc;

use base64::Engine;
use base64::engine::general_purpose::STANDARD;
use bytes::Bytes;
use http::{Method, Response, header};
use rmcp::model::{
    CacheScope, CallToolRequestParams, CallToolResponse, CallToolResult, ContentBlock,
    Implementation, ListToolsResult, PaginatedRequestParams, ServerCapabilities, ServerConfig,
    Tool as Descriptor, ToolAnnotations,
};
use rmcp::service::RequestContext;
use rmcp::{ErrorData, RoleServer, ServerHandler};
use serde_json::Value;

use crate::Api;
use crate::catalog::{Catalog, Tool};

/// Default cap on text returned from one tool call.
pub const DEFAULT_MAX_TEXT_BYTES: usize = 256 * 1024;

/// The largest image returned from one tool call.
const MAX_IMAGE_BYTES: usize = 5 * 1024 * 1024;

/// How long a client may keep the list of tools, which changes only with the
/// server's build.
const LIST_TTL_MS: u64 = 5 * 60 * 1000;

#[derive(Clone)]
pub(crate) struct HandlerConfig {
    pub(crate) server_name: String,
    pub(crate) server_version: String,
    pub(crate) instructions: Option<String>,
    pub(crate) max_text_bytes: usize,
}

#[derive(Clone)]
pub(crate) struct Tools {
    pub(crate) catalog: Arc<Catalog>,
    pub(crate) api: Api,
    pub(crate) config: Arc<HandlerConfig>,
}

fn descriptor(tool: &Tool) -> Descriptor {
    let mut descriptor = Descriptor::new(
        tool.name.clone(),
        tool.description.clone(),
        tool.input_schema.clone(),
    );
    // Every hint is said, since a client takes a missing one for the worst case.
    descriptor.annotations = Some(
        ToolAnnotations::new()
            .read_only(tool.read_only())
            .idempotent(tool.idempotent())
            .destructive(tool.destructive())
            .open_world(tool.open_world()),
    );
    descriptor
}

fn failure(message: impl Into<String>) -> CallToolResponse {
    CallToolResult::error(vec![ContentBlock::text(message)]).into()
}

impl ServerHandler for Tools {
    fn get_info(&self) -> ServerConfig {
        let server = ServerConfig::new(ServerCapabilities::builder().enable_tools().build())
            .with_server_info(Implementation::new(
                self.config.server_name.clone(),
                self.config.server_version.clone(),
            ));
        let instructions = self
            .config
            .instructions
            .as_ref()
            .or(self.catalog.instructions.as_ref());
        match instructions {
            Some(instructions) => server.with_instructions(instructions.clone()),
            None => server,
        }
    }

    fn list_tools(
        &self,
        _request: Option<PaginatedRequestParams>,
        _context: RequestContext<RoleServer>,
    ) -> impl Future<Output = Result<ListToolsResult, ErrorData>> + Send + '_ {
        // Private because the endpoint requires a bearer token.
        std::future::ready(Ok(ListToolsResult::with_all_items(
            self.catalog.tools().iter().map(descriptor).collect(),
        )
        .with_ttl_ms(LIST_TTL_MS)
        .with_cache_scope(CacheScope::Private)))
    }

    async fn call_tool(
        &self,
        request: CallToolRequestParams,
        context: RequestContext<RoleServer>,
    ) -> Result<CallToolResponse, ErrorData> {
        let tool = self.catalog.get(&request.name).ok_or_else(|| {
            ErrorData::invalid_params(format!("there is no tool named `{}`", request.name), None)
        })?;
        let authorization = context
            .extensions
            .get::<http::request::Parts>()
            .and_then(|parts| parts.headers.get(header::AUTHORIZATION))
            .cloned()
            .ok_or_else(|| ErrorData::invalid_request("the request carries no credential", None))?;
        let call = match tool.request(&request.arguments.unwrap_or_default(), authorization) {
            Ok(call) => call,
            Err(message) => return Ok(failure(message)),
        };
        Ok(answer(
            tool,
            self.api.call(call).await,
            self.config.max_text_bytes,
        ))
    }
}

/// Formats an API response as MCP content blocks: JSON as text, and direct
/// `image/*` responses or base64 binary JSON members as `ContentBlock::image`.
fn answer(tool: &Tool, response: Response<Bytes>, max_text_bytes: usize) -> CallToolResponse {
    let status = response.status();
    let mime = response
        .headers()
        .get(header::CONTENT_TYPE)
        .and_then(|value| value.to_str().ok())
        .and_then(|value| value.split(';').next())
        .map(|essence| essence.trim().to_ascii_lowercase())
        .unwrap_or_default();
    let body = response.into_body();
    if !status.is_success() {
        let shown = &body[..body.len().min(max_text_bytes)];
        return failure(format!("HTTP {status}: {}", String::from_utf8_lossy(shown)));
    }
    if mime.starts_with("image/") {
        if body.len() > MAX_IMAGE_BYTES {
            return too_large(tool, MAX_IMAGE_BYTES);
        }
        return CallToolResult::success(vec![ContentBlock::image(STANDARD.encode(&body), mime)])
            .into();
    }
    if body.is_empty() {
        return CallToolResult::success(vec![ContentBlock::text("Done.")]).into();
    }

    let mut content = Vec::new();
    let mut text = body;
    if !tool.binary_members.is_empty()
        && let Ok(Value::Object(mut members)) = serde_json::from_slice::<Value>(&text)
    {
        for name in &tool.binary_members {
            let image = members
                .get(name)
                .and_then(Value::as_str)
                .and_then(|encoded| STANDARD.decode(encoded).ok())
                .and_then(|bytes| image_type(&bytes).map(|mime| (bytes, mime)));
            if let Some((bytes, mime)) = image {
                if bytes.len() > MAX_IMAGE_BYTES {
                    return too_large(tool, MAX_IMAGE_BYTES);
                }
                members.remove(name);
                content.push(ContentBlock::image(STANDARD.encode(bytes), mime));
            }
        }
        text = Bytes::from(serde_json::to_vec(&members).expect("a JSON object serializes"));
    }
    if text.len() > max_text_bytes {
        return too_large(tool, max_text_bytes);
    }
    content.insert(0, ContentBlock::text(String::from_utf8_lossy(&text)));
    CallToolResult::success(content).into()
}

/// Says that an answer is over `limit` bytes. A write has already succeeded, so it
/// is reported done rather than failed, which would ask the caller to repeat it.
fn too_large(tool: &Tool, limit: usize) -> CallToolResponse {
    if tool.method == Method::GET {
        return failure(format!("the answer is over {limit} bytes; ask for less"));
    }
    CallToolResult::success(vec![ContentBlock::text(format!(
        "Done. The answer is over {limit} bytes and is left out."
    ))])
    .into()
}

fn image_type(bytes: &[u8]) -> Option<&'static str> {
    const SIGNATURES: [(&[u8], &str); 3] = [
        (b"\x89PNG\r\n\x1a\n", "image/png"),
        (b"\xff\xd8\xff", "image/jpeg"),
        (b"GIF8", "image/gif"),
    ];
    SIGNATURES
        .iter()
        .find(|(signature, _)| bytes.starts_with(signature))
        .map(|(_, mime)| *mime)
}

#[cfg(test)]
mod tests {
    use serde_json::json;

    use super::*;

    fn test_catalog() -> Catalog {
        let operation =
            |id: &str| json!({ "operationId": id, "description": "A tool.", "tags": ["mcp"] });
        let document = json!({
            "paths": {
                "/thing": {
                    "get": operation("ReadThing"),
                    "post": operation("MakeThing")
                },
                "/me": { "get": { "operationId": "WhoAmI", "description": "Who." } }
            }
        });
        Catalog::from_openapi(&document.to_string(), "WhoAmI").unwrap()
    }

    fn outcome(answer: CallToolResponse) -> (bool, String) {
        let CallToolResponse::Complete(result) = answer else {
            panic!("expected complete tool response");
        };
        let text = result.content[0]
            .as_text()
            .map(|text| text.text.clone())
            .unwrap_or_default();
        (result.is_error == Some(true), text)
    }

    #[test]
    fn write_over_cap_reports_done_and_read_over_cap_errors() {
        let catalog = test_catalog();
        let cap = 64;
        let big = Response::new(Bytes::from(json!({ "text": "x".repeat(cap) }).to_string()));

        let (failed, text) = outcome(answer(catalog.get("MakeThing").unwrap(), big.clone(), cap));
        assert!(!failed);
        assert!(text.starts_with("Done."), "{text}");

        let (failed, text) = outcome(answer(catalog.get("ReadThing").unwrap(), big, cap));
        assert!(failed);
        assert!(text.ends_with("ask for less"), "{text}");
    }

    #[test]
    fn a_long_error_is_cut_and_a_huge_image_left_out() {
        let catalog = test_catalog();
        let tool = catalog.get("ReadThing").unwrap();
        let error = Response::builder()
            .status(500)
            .body(Bytes::from("e".repeat(1000)))
            .unwrap();
        let (failed, text) = outcome(answer(tool, error, 64));
        assert!(failed);
        assert_eq!(
            text.matches('e').count(),
            64 + "Internal Server Error".matches('e').count()
        );

        let image = Response::builder()
            .header(header::CONTENT_TYPE, "image/png")
            .body(Bytes::from(vec![0; MAX_IMAGE_BYTES + 1]))
            .unwrap();
        let (failed, text) = outcome(answer(tool, image, 64));
        assert!(failed);
        assert!(text.ends_with("ask for less"), "{text}");
    }

    #[test]
    fn binary_json_member_becomes_image_content_block() {
        let document = json!({
            "paths": {
                "/preview": {
                    "get": {
                        "operationId": "Preview",
                        "description": "Renders a preview.",
                        "tags": ["mcp"],
                        "responses": {
                            "200": {
                                "content": {
                                    "application/json": {
                                        "schema": {
                                            "type": "object",
                                            "properties": {
                                                "png": { "type": "string", "format": "byte" },
                                                "width": { "type": "integer" }
                                            }
                                        }
                                    }
                                }
                            }
                        }
                    }
                },
                "/me": { "get": { "operationId": "WhoAmI", "description": "Who." } }
            }
        });
        let catalog = Catalog::from_openapi(&document.to_string(), "WhoAmI").unwrap();
        let png = b"\x89PNG\r\n\x1a\nfake";
        let payload = json!({ "png": STANDARD.encode(png), "width": 800 });
        let response = Response::new(Bytes::from(payload.to_string()));

        let CallToolResponse::Complete(result) = answer(
            catalog.get("Preview").unwrap(),
            response,
            DEFAULT_MAX_TEXT_BYTES,
        ) else {
            panic!("expected complete response");
        };
        assert_eq!(result.content.len(), 2);
        assert_eq!(
            result.content[0].as_text().unwrap().text,
            r#"{"width":800}"#
        );
        let image = result.content[1].as_image().unwrap();
        assert_eq!(image.mime_type, "image/png");
        assert_eq!(image.data, STANDARD.encode(png));
    }

    #[test]
    fn ref_binary_member_and_direct_image_headers_emit_image_blocks() {
        let document = json!({
            "components": {
                "schemas": {
                    "ImageBytes": { "type": "string", "format": "byte" }
                }
            },
            "paths": {
                "/preview": {
                    "get": {
                        "operationId": "Preview",
                        "description": "Renders a preview.",
                        "tags": ["mcp"],
                        "responses": {
                            "200": {
                                "content": {
                                    "application/json": {
                                        "schema": {
                                            "type": "object",
                                            "properties": {
                                                "png": { "$ref": "#/components/schemas/ImageBytes" }
                                            }
                                        }
                                    }
                                }
                            }
                        }
                    }
                },
                "/me": { "get": { "operationId": "WhoAmI", "description": "Who." } }
            }
        });
        let catalog = Catalog::from_openapi(&document.to_string(), "WhoAmI").unwrap();
        let tool = catalog.get("Preview").unwrap();
        let png = b"\x89PNG\r\n\x1a\nfake";

        let json_response = Response::new(Bytes::from(
            json!({ "png": STANDARD.encode(png) }).to_string(),
        ));
        let CallToolResponse::Complete(result) =
            answer(tool, json_response, DEFAULT_MAX_TEXT_BYTES)
        else {
            panic!("expected complete response");
        };
        assert_eq!(result.content[1].as_image().unwrap().mime_type, "image/png");

        for content_type in ["image/png", "IMAGE/PNG", "image/png; charset=binary"] {
            let direct = Response::builder()
                .header(header::CONTENT_TYPE, content_type)
                .body(Bytes::from_static(png))
                .unwrap();
            let CallToolResponse::Complete(result) = answer(tool, direct, DEFAULT_MAX_TEXT_BYTES)
            else {
                panic!("expected complete response");
            };
            let image = result.content[0].as_image().unwrap();
            assert_eq!(image.mime_type, "image/png");
            assert_eq!(image.data, STANDARD.encode(png));
        }
    }
}

//! Tool definitions derived from an `OpenAPI` document.
//!
//! An operation becomes a tool when it carries [`TAG`]. Its name is the
//! operation's `operationId`, its description is the operation's `description`,
//! and its input schema merges path parameters, query parameters, and JSON
//! request body members into one namespace.

use std::collections::BTreeSet;

use bytes::Bytes;
use http::{HeaderValue, Method, Request, Uri, header};
use percent_encoding::{AsciiSet, NON_ALPHANUMERIC, utf8_percent_encode};
use serde_json::{Map, Value};

/// The tag an `OpenAPI` operation carries to be exposed as an MCP tool.
const TAG: &str = "mcp";

/// Prefix of a tag that withholds one optional input member from a tool, as in
/// `mcp-without:scope`.
const WITHOUT: &str = "mcp-without:";

/// Tag that marks a `POST` as destructive, such as a batch deletion or a merge.
/// Any `DELETE`, `PUT` or `PATCH` is, since it removes or overwrites something.
const DESTRUCTIVE: &str = "mcp-destructive";

/// Tag that marks an operation whose work reaches past the API, such as one that
/// fetches an address its caller names.
const OPEN_WORLD: &str = "mcp-open-world";

const SCHEMAS: &str = "#/components/schemas/";
const METHODS: [&str; 5] = ["get", "put", "post", "delete", "patch"];

/// Everything outside RFC 3986 unreserved characters, escaped in path segments
/// and query values.
const ESCAPED: &AsciiSet = &NON_ALPHANUMERIC
    .remove(b'-')
    .remove(b'.')
    .remove(b'_')
    .remove(b'~');

/// Errors returned when building a [`Catalog`] from an `OpenAPI` document.
#[derive(Debug, thiserror::Error)]
pub enum CatalogError {
    #[error("the OpenAPI document is not valid JSON: {0}")]
    Json(#[from] serde_json::Error),
    /// The document contains a tagged operation this crate cannot turn into a
    /// tool. Refused at startup so a tool never silently drops an input.
    #[error("{operation} cannot be a tool: {reason}")]
    Unsupported { operation: String, reason: String },
    #[error("the OpenAPI document has no GET operation `{0}` without inputs")]
    NoCheck(String),
    #[error("no operation in the OpenAPI document carries the `{TAG}` tag")]
    Empty,
}

/// Every tagged tool in name order, plus the API's description and auth probe.
#[derive(Debug, Clone)]
pub struct Catalog {
    /// API description from `/info/description`, used as default MCP
    /// instructions unless overridden on [`crate::EndpointBuilder`].
    pub(crate) instructions: Option<String>,
    /// Path of the parameterless GET operation used to validate credentials.
    pub(crate) check: String,
    tools: Vec<Tool>,
}

/// One MCP tool derived from a single `OpenAPI` operation.
#[derive(Debug, Clone)]
pub(crate) struct Tool {
    pub(crate) name: String,
    pub(crate) description: String,
    pub(crate) input_schema: Map<String, Value>,
    pub(crate) method: Method,
    path: String,
    path_parameters: Vec<String>,
    query_parameters: Vec<String>,
    body_members: Option<BTreeSet<String>>,
    /// Response JSON members whose values carry base64-encoded bytes.
    pub(crate) binary_members: Vec<String>,
    destructive: bool,
    open_world: bool,
}

#[derive(Clone, Copy)]
enum CheckSource<'a> {
    OperationId(&'a str),
    ExplicitPath(&'a str),
}

impl Catalog {
    /// Builds a catalog from an `OpenAPI` JSON document and the `operationId` of
    /// a parameterless `GET` operation that returns 2xx for accepted
    /// credentials.
    ///
    /// # Errors
    ///
    /// Returns an error if `document` is invalid JSON, `check` is missing,
    /// no operations carry the `mcp` tag, or a tagged operation uses an unsupported
    /// shape.
    pub fn from_openapi(document: &str, check: &str) -> Result<Self, CatalogError> {
        Self::parse_openapi(document, CheckSource::OperationId(check))
    }

    /// Builds a catalog from an `OpenAPI` JSON document using an explicit `GET`
    /// check path (for example `"/auth/account"` when authentication routes are
    /// mounted outside the OpenAPI contract).
    ///
    /// # Errors
    ///
    /// Returns an error if `document` is invalid JSON, `check_path` is not a
    /// valid non-templated URI path, no operations carry the `mcp` tag, or a tagged
    /// operation uses an unsupported shape.
    pub fn from_openapi_with_check_path(
        document: &str,
        check_path: &str,
    ) -> Result<Self, CatalogError> {
        if check_path.is_empty()
            || !check_path.starts_with('/')
            || check_path.contains('{')
            || check_path.contains('}')
            || Uri::try_from(check_path).is_err()
        {
            return Err(CatalogError::NoCheck(check_path.to_owned()));
        }
        Self::parse_openapi(document, CheckSource::ExplicitPath(check_path))
    }

    fn parse_openapi(document: &str, check_source: CheckSource<'_>) -> Result<Self, CatalogError> {
        let document: Value = serde_json::from_str(document)?;
        let schemas = document
            .pointer("/components/schemas")
            .and_then(Value::as_object)
            .cloned()
            .unwrap_or_default();

        let mut tools = Vec::new();
        let mut check_path = match check_source {
            CheckSource::ExplicitPath(path) => Some(path.to_owned()),
            CheckSource::OperationId(_) => None,
        };
        for (path, item) in document
            .get("paths")
            .and_then(Value::as_object)
            .into_iter()
            .flatten()
        {
            let has_item_parameters = item
                .get("parameters")
                .and_then(Value::as_array)
                .is_some_and(|params| !params.is_empty());
            for method in ["head", "options", "trace"] {
                if item
                    .get(method)
                    .is_some_and(|operation| is_tagged(operation, TAG))
                {
                    return Err(CatalogError::Unsupported {
                        operation: format!("{method} {path}"),
                        reason: "its method is not one a tool can call".to_owned(),
                    });
                }
            }
            for method in METHODS {
                let Some(operation) = item.get(method) else {
                    continue;
                };
                if let CheckSource::OperationId(check) = check_source
                    && method == "get"
                    && operation.get("operationId").and_then(Value::as_str) == Some(check)
                    && !has_item_parameters
                    && operation
                        .get("parameters")
                        .and_then(Value::as_array)
                        .is_none_or(Vec::is_empty)
                    && !path.contains('{')
                    && !path.contains('}')
                    && Uri::try_from(path.as_str()).is_ok()
                {
                    check_path = Some(path.clone());
                }
                if is_tagged(operation, TAG) {
                    if has_item_parameters {
                        let op_name = operation
                            .get("operationId")
                            .and_then(Value::as_str)
                            .map_or_else(|| format!("{method} {path}"), str::to_owned);
                        return Err(CatalogError::Unsupported {
                            operation: op_name,
                            reason: "path-level parameters are not supported".to_owned(),
                        });
                    }
                    tools.push(build_tool(path, method, operation, &schemas)?);
                }
            }
        }

        let check = check_path.ok_or_else(|| match check_source {
            CheckSource::OperationId(id) | CheckSource::ExplicitPath(id) => {
                CatalogError::NoCheck(id.to_owned())
            }
        })?;
        if tools.is_empty() {
            return Err(CatalogError::Empty);
        }
        tools.sort_by(|a, b| a.name.cmp(&b.name));
        if let Some([same, _]) = tools.array_windows().find(|[a, b]| a.name == b.name) {
            return Err(CatalogError::Unsupported {
                operation: same.name.clone(),
                reason: "another operation has the same operationId".to_owned(),
            });
        }

        Ok(Self {
            instructions: document
                .pointer("/info/description")
                .and_then(Value::as_str)
                .map(str::trim)
                .filter(|text| !text.is_empty())
                .map(str::to_owned),
            check,
            tools,
        })
    }

    /// The tools' names, in order.
    pub fn tool_names(&self) -> impl Iterator<Item = &str> {
        self.tools.iter().map(|tool| tool.name.as_str())
    }

    pub(crate) fn tools(&self) -> &[Tool] {
        &self.tools
    }

    pub(crate) fn get(&self, name: &str) -> Option<&Tool> {
        self.tools.iter().find(|tool| tool.name == name)
    }
}

impl Tool {
    /// Whether the underlying HTTP operation only reads state.
    pub(crate) fn read_only(&self) -> bool {
        self.method == Method::GET
    }

    /// Whether the operation may remove or overwrite something.
    pub(crate) fn destructive(&self) -> bool {
        self.destructive
    }

    /// Whether the operation reaches past the API ([`OPEN_WORLD`]).
    pub(crate) fn open_world(&self) -> bool {
        self.open_world
    }

    /// Whether repeating the operation leaves the same state.
    pub(crate) fn idempotent(&self) -> bool {
        self.method.is_idempotent()
    }

    /// Builds an in-process HTTP request from MCP tool arguments and the
    /// caller's `Authorization` header.
    ///
    /// # Errors
    ///
    /// Returns a human-readable message for the caller when an argument is
    /// unknown, missing, or has the wrong scalar type for a path or query
    /// parameter.
    pub(crate) fn request(
        &self,
        arguments: &Map<String, Value>,
        authorization: HeaderValue,
    ) -> Result<Request<Bytes>, String> {
        let is_known = |name: &String| {
            self.path_parameters.contains(name)
                || self.query_parameters.contains(name)
                || self
                    .body_members
                    .as_ref()
                    .is_some_and(|members| members.contains(name))
        };
        if let Some(unknown) = arguments.keys().find(|name| !is_known(name)) {
            return Err(format!("`{unknown}` is not an input of {}", self.name));
        }

        let mut target = String::with_capacity(self.path.len());
        let mut rest = self.path.as_str();
        while let Some(open) = rest.find('{') {
            let close = rest[open..].find('}').map_or(rest.len(), |at| open + at);
            target.push_str(&rest[..open]);
            let name = &rest[open + 1..close];
            let value = arguments
                .get(name)
                .ok_or_else(|| format!("`{name}` is required"))?;
            let segment = scalar(name, value)?;
            if segment.is_empty() || segment == "." || segment == ".." {
                return Err(format!("`{name}` must not be empty, `.`, or `..`"));
            }
            target.push_str(&utf8_percent_encode(&segment, ESCAPED).to_string());
            rest = &rest[(close + 1).min(rest.len())..];
        }
        target.push_str(rest);

        let mut query = Vec::new();
        for name in &self.query_parameters {
            match arguments.get(name) {
                None | Some(Value::Null) => {}
                Some(Value::Array(items)) => {
                    for item in items {
                        query.push(query_pair(name, item)?);
                    }
                }
                Some(value) => query.push(query_pair(name, value)?),
            }
        }
        if !query.is_empty() {
            target.push('?');
            target.push_str(&query.join("&"));
        }

        let mut request = Request::builder()
            .method(self.method.clone())
            .uri(target)
            .header(header::AUTHORIZATION, authorization);
        let body = match &self.body_members {
            Some(members) => {
                request = request.header(header::CONTENT_TYPE, "application/json");
                let body: Map<String, Value> = arguments
                    .iter()
                    .filter(|(name, _)| members.contains(*name))
                    .map(|(name, value)| (name.clone(), value.clone()))
                    .collect();
                Bytes::from(serde_json::to_vec(&body).expect("a JSON object serializes"))
            }
            None => Bytes::new(),
        };
        request
            .body(body)
            .map_err(|error| format!("the request cannot be made: {error}"))
    }
}

fn is_tagged(operation: &Value, expected: &str) -> bool {
    operation
        .get("tags")
        .and_then(Value::as_array)
        .is_some_and(|tags| tags.iter().any(|tag| tag == expected))
}

fn query_pair(name: &str, value: &Value) -> Result<String, String> {
    Ok(format!(
        "{}={}",
        utf8_percent_encode(name, ESCAPED),
        utf8_percent_encode(&scalar(name, value)?, ESCAPED)
    ))
}

fn scalar(name: &str, value: &Value) -> Result<String, String> {
    match value {
        Value::String(text) => Ok(text.clone()),
        Value::Number(number) => Ok(number.to_string()),
        Value::Bool(flag) => Ok(flag.to_string()),
        _ => Err(format!("`{name}` must be a string, a number, or a boolean")),
    }
}

struct ParsedInputs {
    properties: Map<String, Value>,
    required: Vec<String>,
    path_parameters: Vec<String>,
    query_parameters: Vec<String>,
    body_members: Option<BTreeSet<String>>,
}

fn parse_inputs(operation: &Value, schemas: &Map<String, Value>) -> Result<ParsedInputs, String> {
    let mut properties = Map::new();
    let mut required = Vec::new();
    let mut path_parameters = Vec::new();
    let mut query_parameters = Vec::new();

    for parameter in operation
        .get("parameters")
        .and_then(Value::as_array)
        .into_iter()
        .flatten()
    {
        let (Some(member), Some(location)) = (
            parameter.get("name").and_then(Value::as_str),
            parameter.get("in").and_then(Value::as_str),
        ) else {
            return Err("a parameter is a reference or has no name".to_owned());
        };
        match location {
            "path" => path_parameters.push(member.to_owned()),
            "query" => query_parameters.push(member.to_owned()),
            other => return Err(format!("`{member}` is a {other} parameter")),
        }
        let schema = parameter
            .get("schema")
            .ok_or_else(|| format!("`{member}` has no schema"))?;
        plain(parameter, location, schema, schemas)
            .map_err(|reason| format!("`{member}` {reason}"))?;
        let mut schema = schema.clone();
        if let (Some(text), Some(object)) = (parameter.get("description"), schema.as_object_mut()) {
            object.insert("description".to_owned(), text.clone());
        }
        if location == "path" || parameter.get("required") == Some(&Value::Bool(true)) {
            required.push(member.to_owned());
        }
        if properties.insert(member.to_owned(), schema).is_some() {
            return Err(format!("`{member}` is declared more than once"));
        }
    }

    let body_members = if let Some(body) = operation.get("requestBody") {
        let content = body
            .get("content")
            .and_then(Value::as_object)
            .filter(|content| content.len() == 1)
            .and_then(|content| content.get("application/json"))
            .ok_or_else(|| "its request body is not exclusively application/json".to_owned())?;
        let schema = content
            .get("schema")
            .ok_or_else(|| "its body has no schema".to_owned())?;
        let resolved = resolve(schema, schemas)
            .ok_or_else(|| "its body schema reference is missing".to_owned())?;
        if ["allOf", "oneOf", "anyOf"]
            .iter()
            .any(|key| resolved.get(key).is_some())
        {
            return Err("its body is composed of several schemas".to_owned());
        }
        let members = resolved
            .get("properties")
            .and_then(Value::as_object)
            .ok_or_else(|| "its body is not an object with properties".to_owned())?;
        let mut names = BTreeSet::new();
        for (member, member_schema) in members {
            if properties
                .insert(member.clone(), member_schema.clone())
                .is_some()
            {
                return Err(format!("`{member}` is both a parameter and a body member"));
            }
            names.insert(member.clone());
        }
        required.extend(
            resolved
                .get("required")
                .and_then(Value::as_array)
                .into_iter()
                .flatten()
                .filter_map(Value::as_str)
                .map(str::to_owned),
        );
        Some(names)
    } else {
        None
    };

    Ok(ParsedInputs {
        properties,
        required,
        path_parameters,
        query_parameters,
        body_members,
    })
}

/// Refuses a parameter that is not sent the way `Tool::request` sends one: a value
/// in the path, and in the query a value or one pair for each of a list.
fn plain(
    parameter: &Value,
    location: &str,
    schema: &Value,
    schemas: &Map<String, Value>,
) -> Result<(), String> {
    let style = parameter.get("style").and_then(Value::as_str);
    let usual = if location == "path" { "simple" } else { "form" };
    if style.is_some_and(|style| style != usual) {
        return Err(format!("is not in the `{usual}` style"));
    }
    let shape = Shape::of(schema, schemas)?;
    if shape.kinds.contains("object") {
        return Err("is an object".to_owned());
    }
    if !shape.kinds.contains("array") {
        return Ok(());
    }
    if location == "path" {
        return Err("is a list in the path".to_owned());
    }
    if parameter.get("explode") == Some(&Value::Bool(false)) {
        return Err("is a list sent as one value".to_owned());
    }
    for items in shape.items {
        let kinds = Shape::of(items, schemas)?.kinds;
        if kinds.contains("object") || kinds.contains("array") {
            return Err("is a list of more than plain values".to_owned());
        }
    }
    Ok(())
}

/// What a parameter's schema says its value may be, through references and
/// compositions.
#[derive(Default)]
struct Shape<'a> {
    kinds: BTreeSet<&'a str>,
    items: Vec<&'a Value>,
}

impl<'a> Shape<'a> {
    fn of(schema: &'a Value, schemas: &'a Map<String, Value>) -> Result<Self, String> {
        let mut shape = Self::default();
        let mut open = vec![schema];
        let mut followed = BTreeSet::new();
        while let Some(schema) = open.pop() {
            if let Some(reference) = schema.get("$ref").and_then(Value::as_str) {
                if followed.insert(reference) {
                    open.push(resolve(schema, schemas).ok_or("refers to a missing schema")?);
                }
                continue;
            }
            match schema.get("type") {
                Some(Value::String(kind)) => {
                    shape.kinds.insert(kind);
                }
                Some(Value::Array(kinds)) => {
                    shape.kinds.extend(kinds.iter().filter_map(Value::as_str));
                }
                _ => {}
            }
            shape.items.extend(schema.get("items"));
            // An object may be told by its members alone.
            if schema.get("properties").is_some() {
                shape.kinds.insert("object");
            }
            for composition in ["allOf", "oneOf", "anyOf"] {
                open.extend(
                    schema
                        .get(composition)
                        .and_then(Value::as_array)
                        .into_iter()
                        .flatten(),
                );
            }
        }
        Ok(shape)
    }
}

fn build_tool(
    path: &str,
    method: &str,
    operation: &Value,
    schemas: &Map<String, Value>,
) -> Result<Tool, CatalogError> {
    let name = operation
        .get("operationId")
        .and_then(Value::as_str)
        .ok_or_else(|| CatalogError::Unsupported {
            operation: format!("{method} {path}"),
            reason: "it has no operationId".to_owned(),
        })?
        .to_owned();
    let refuse = |reason: String| CatalogError::Unsupported {
        operation: name.clone(),
        reason,
    };

    let mut inputs = parse_inputs(operation, schemas).map_err(refuse)?;
    validate_path_placeholders(path, &inputs.path_parameters).map_err(refuse)?;
    let tags: Vec<&str> = operation
        .get("tags")
        .and_then(Value::as_array)
        .into_iter()
        .flatten()
        .filter_map(Value::as_str)
        .collect();
    let method: Method = method
        .to_uppercase()
        .parse()
        .expect("METHODS contains only valid HTTP methods");
    let destructive = matches!(method, Method::DELETE | Method::PUT | Method::PATCH)
        || tags.contains(&DESTRUCTIVE);
    if destructive && method == Method::GET {
        return Err(refuse(format!(
            "it is a GET operation carrying `{DESTRUCTIVE}`"
        )));
    }
    for member in tags.iter().filter_map(|tag| tag.strip_prefix(WITHOUT)) {
        if inputs.required.iter().any(|name| name == member)
            || inputs.path_parameters.iter().any(|n| n == member)
        {
            return Err(refuse(format!(
                "it withholds `{member}`, which a call cannot omit"
            )));
        }
        if inputs.properties.remove(member).is_none() {
            return Err(refuse(format!(
                "it withholds `{member}`, which is not one of its inputs"
            )));
        }
        inputs.query_parameters.retain(|name| name != member);
        if let Some(members) = &mut inputs.body_members {
            members.remove(member);
        }
    }

    let binary_members = binary_members(operation, schemas);
    let input_schema =
        build_input_schema(inputs.properties, inputs.required, schemas).map_err(refuse)?;

    let description = operation
        .get("description")
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|text| !text.is_empty())
        .ok_or_else(|| refuse("it has no description".to_owned()))?
        .to_owned();

    Ok(Tool {
        name,
        description,
        input_schema,
        method,
        path: path.to_owned(),
        path_parameters: inputs.path_parameters,
        query_parameters: inputs.query_parameters,
        body_members: inputs.body_members,
        binary_members,
        destructive,
        open_world: tags.contains(&OPEN_WORLD),
    })
}

/// Verifies every `{placeholder}` in `path` is well-formed and declared as a
/// path parameter.
fn validate_path_placeholders(path: &str, declared: &[String]) -> Result<(), String> {
    let mut rest = path;
    while let Some(open) = rest.find('{') {
        let Some(offset) = rest[open..].find('}') else {
            return Err("its path has an unclosed `{` placeholder".to_owned());
        };
        let name = &rest[open + 1..open + offset];
        if !declared.iter().any(|param| param == name) {
            return Err(format!(
                "path placeholder `{{{name}}}` has no matching path parameter"
            ));
        }
        rest = &rest[open + offset + 1..];
    }
    if rest.contains('}') {
        return Err("its path has an unmatched `}`".to_owned());
    }
    Ok(())
}

/// Response JSON properties whose values are base64-encoded bytes.
fn binary_members(operation: &Value, schemas: &Map<String, Value>) -> Vec<String> {
    operation
        .get("responses")
        .and_then(Value::as_object)
        .into_iter()
        .flatten()
        .filter(|(status, _)| status.starts_with('2'))
        .filter_map(|(_, response)| response.pointer("/content/application~1json/schema"))
        .filter_map(|schema| resolve(schema, schemas))
        .filter_map(|schema| schema.get("properties").and_then(Value::as_object))
        .flatten()
        .filter(|(_, schema)| {
            resolve(schema, schemas)
                .and_then(|resolved| resolved.get("format"))
                .and_then(Value::as_str)
                == Some("byte")
        })
        .map(|(member, _)| member.clone())
        .collect::<BTreeSet<_>>()
        .into_iter()
        .collect()
}

/// Builds a self-contained JSON Schema with transitive `$defs`.
fn build_input_schema(
    properties: Map<String, Value>,
    mut required: Vec<String>,
    schemas: &Map<String, Value>,
) -> Result<Map<String, Value>, String> {
    let mut properties = Value::Object(properties);
    let mut reached = BTreeSet::new();
    rewrite_references(&mut properties, &mut reached);

    let mut definitions = Map::new();
    while let Some(next) = reached
        .iter()
        .find(|name| !definitions.contains_key(*name))
        .cloned()
    {
        let mut schema = schemas
            .get(&next)
            .cloned()
            .ok_or_else(|| format!("`{next}` is not a schema in the document"))?;
        rewrite_references(&mut schema, &mut reached);
        definitions.insert(next, schema);
    }

    required.sort();
    required.dedup();
    let mut input = Map::new();
    input.insert("type".to_owned(), "object".into());
    input.insert("properties".to_owned(), properties);
    input.insert("required".to_owned(), required.into());
    input.insert("additionalProperties".to_owned(), false.into());
    if !definitions.is_empty() {
        input.insert("$defs".to_owned(), Value::Object(definitions));
    }
    Ok(input)
}

fn resolve<'a>(schema: &'a Value, schemas: &'a Map<String, Value>) -> Option<&'a Value> {
    match schema.get("$ref").and_then(Value::as_str) {
        Some(reference) => schemas.get(reference.strip_prefix(SCHEMAS)?),
        None => Some(schema),
    }
}

fn rewrite_references(value: &mut Value, reached: &mut BTreeSet<String>) {
    match value {
        Value::Object(object) => {
            if let Some(Value::String(reference)) = object.get_mut("$ref")
                && let Some(name) = reference.strip_prefix(SCHEMAS)
            {
                reached.insert(name.to_owned());
                *reference = format!("#/$defs/{name}");
            }
            for child in object.values_mut() {
                rewrite_references(child, reached);
            }
        }
        Value::Array(items) => {
            for child in items {
                rewrite_references(child, reached);
            }
        }
        _ => {}
    }
}

#[cfg(test)]
mod tests {
    use serde_json::json;

    use super::*;

    fn doc_with_operation(path: &str, method: &str, operation: &Value) -> String {
        json!({
            "info": { "description": "Inventory API." },
            "paths": {
                path: { method: operation },
                "/me": { "get": { "operationId": "WhoAmI", "description": "Current user." } }
            }
        })
        .to_string()
    }

    #[test]
    fn path_query_and_body_parameters_map_to_request() {
        let operation = json!({
            "operationId": "UpdateThing",
            "description": "Updates a thing.",
            "tags": ["mcp"],
            "parameters": [
                { "name": "name", "in": "path", "required": true, "schema": { "type": "string" } },
                { "name": "tag", "in": "query", "schema": { "type": "array", "items": { "type": "string" } } },
                { "name": "dryRun", "in": "query", "schema": { "type": "boolean" } }
            ],
            "requestBody": {
                "content": {
                    "application/json": {
                        "schema": {
                            "type": "object",
                            "properties": { "size": { "type": "integer" } }
                        }
                    }
                }
            }
        });
        let catalog = Catalog::from_openapi(
            &doc_with_operation("/things/{name}", "put", &operation),
            "WhoAmI",
        )
        .unwrap();
        let tool = catalog.get("UpdateThing").unwrap();
        let arguments = json!({ "name": "a b/c", "tag": ["x", "y z"], "dryRun": true, "size": 3 });

        let request = tool
            .request(
                arguments.as_object().unwrap(),
                HeaderValue::from_static("Bearer secret"),
            )
            .unwrap();

        assert_eq!(request.method(), Method::PUT);
        assert_eq!(
            request.uri(),
            "/things/a%20b%2Fc?tag=x&tag=y%20z&dryRun=true"
        );
        assert_eq!(request.headers()[header::AUTHORIZATION], "Bearer secret");
        assert_eq!(request.body().as_ref(), br#"{"size":3}"#);
        assert_eq!(catalog.check, "/me");
        assert_eq!(catalog.instructions.as_deref(), Some("Inventory API."));
    }

    #[test]
    fn without_tag_removes_optional_member_from_schema_and_call() {
        let operation = json!({
            "operationId": "UpdateThing",
            "description": "Updates a thing.",
            "tags": ["mcp", "mcp-without:hidden"],
            "requestBody": {
                "content": {
                    "application/json": {
                        "schema": {
                            "type": "object",
                            "properties": {
                                "visible": { "type": "string" },
                                "hidden": { "type": "string" }
                            }
                        }
                    }
                }
            }
        });
        let catalog =
            Catalog::from_openapi(&doc_with_operation("/things", "post", &operation), "WhoAmI")
                .unwrap();
        let tool = catalog.get("UpdateThing").unwrap();
        let props = tool.input_schema["properties"].as_object().unwrap();
        assert!(props.contains_key("visible"));
        assert!(!props.contains_key("hidden"));

        let err = tool
            .request(
                json!({ "hidden": "nope" }).as_object().unwrap(),
                HeaderValue::from_static("Bearer t"),
            )
            .unwrap_err();
        assert!(err.contains("hidden"), "{err}");
    }

    #[test]
    fn destructive_tag_and_delete_mark_tool_destructive() {
        let batch = json!({
            "operationId": "DeleteMany",
            "description": "Deletes many things.",
            "tags": ["mcp", "mcp-destructive"]
        });
        let catalog = Catalog::from_openapi(
            &doc_with_operation("/things/delete", "post", &batch),
            "WhoAmI",
        )
        .unwrap();
        assert!(catalog.get("DeleteMany").unwrap().destructive());

        let invalid_get = json!({
            "operationId": "ReadThing",
            "description": "Reads.",
            "tags": ["mcp", "mcp-destructive"]
        });
        assert!(matches!(
            Catalog::from_openapi(
                &doc_with_operation("/things", "get", &invalid_get),
                "WhoAmI"
            ),
            Err(CatalogError::Unsupported { .. })
        ));
    }

    #[test]
    fn refuses_header_params_missing_check_and_empty_catalog() {
        let header_param = json!({
            "operationId": "ReadThing",
            "description": "Reads.",
            "tags": ["mcp"],
            "parameters": [{ "name": "X-Foo", "in": "header", "schema": { "type": "string" } }]
        });
        assert!(matches!(
            Catalog::from_openapi(
                &doc_with_operation("/things", "get", &header_param),
                "WhoAmI"
            ),
            Err(CatalogError::Unsupported { .. })
        ));

        let valid = json!({
            "operationId": "ReadThing",
            "description": "Reads.",
            "tags": ["mcp"]
        });
        assert!(matches!(
            Catalog::from_openapi(&doc_with_operation("/things", "get", &valid), "Missing"),
            Err(CatalogError::NoCheck(_))
        ));

        let untagged = json!({
            "operationId": "ReadThing",
            "description": "Reads."
        });
        assert!(matches!(
            Catalog::from_openapi(&doc_with_operation("/things", "get", &untagged), "WhoAmI"),
            Err(CatalogError::Empty)
        ));
    }

    #[test]
    fn refuses_a_parameter_it_would_not_send_as_declared() {
        let list = json!({ "type": "array", "items": { "type": "string" } });
        let object = json!({ "type": "object" });
        let text = json!({ "type": "string" });
        for (parameter, accepted) in [
            (json!({ "in": "query", "schema": list }), true),
            (
                json!({ "in": "query", "schema": text, "explode": false }),
                true,
            ),
            (
                json!({ "in": "query", "schema": list, "style": "form", "explode": true }),
                true,
            ),
            (
                json!({ "in": "query", "schema": list, "explode": false }),
                false,
            ),
            (
                json!({ "in": "query", "schema": list, "style": "pipeDelimited" }),
                false,
            ),
            (json!({ "in": "query", "schema": object }), false),
            (
                json!({ "in": "query", "content": { "application/json": {} } }),
                false,
            ),
            (
                json!({ "in": "query", "schema": { "$ref": "#/components/schemas/Gone" } }),
                false,
            ),
            (
                json!({ "in": "query", "schema": { "allOf": [text], "default": "a" } }),
                true,
            ),
            (
                json!({ "in": "query", "schema": { "allOf": [object] } }),
                false,
            ),
            (
                json!({ "in": "query", "schema": { "oneOf": [text, list] } }),
                true,
            ),
            (
                json!({ "in": "query", "schema": { "anyOf": [text, { "type": "null" }] } }),
                true,
            ),
            (
                json!({ "in": "query", "schema": { "anyOf": [object, { "type": "null" }] } }),
                false,
            ),
            (
                json!({ "in": "query", "schema": { "properties": { "a": text } } }),
                false,
            ),
            (
                json!({ "in": "query", "schema": { "type": ["array", "null"], "items": text }, "explode": false }),
                false,
            ),
            (
                json!({ "in": "query", "schema": { "type": "array", "items": object } }),
                false,
            ),
        ] {
            let mut parameter = parameter;
            parameter["name"] = "filter".into();
            let operation = json!({
                "operationId": "ReadThing",
                "description": "Reads.",
                "tags": ["mcp"],
                "parameters": [parameter]
            });
            let built =
                Catalog::from_openapi(&doc_with_operation("/things", "get", &operation), "WhoAmI");
            assert_eq!(built.is_ok(), accepted, "{operation}: {built:?}");
        }
    }

    #[test]
    fn follows_references_and_refuses_a_composed_body() {
        let document = |parameter: Value, body: Value| {
            json!({
                "components": { "schemas": {
                    "Alias": { "$ref": "#/components/schemas/Names" },
                    "Names": { "type": "array", "items": { "type": "string" } }
                } },
                "paths": {
                    "/things": { "post": {
                        "operationId": "MakeThing",
                        "description": "Makes.",
                        "tags": ["mcp"],
                        "parameters": [parameter],
                        "requestBody": { "content": { "application/json": { "schema": body } } }
                    } },
                    "/me": { "get": { "operationId": "WhoAmI", "description": "Who." } }
                }
            })
            .to_string()
        };
        let alias = |explode: bool| {
            json!({
                "name": "names", "in": "query", "explode": explode,
                "schema": { "$ref": "#/components/schemas/Alias" }
            })
        };
        let plain = json!({ "type": "object", "properties": { "size": { "type": "integer" } } });
        assert!(Catalog::from_openapi(&document(alias(true), plain.clone()), "WhoAmI").is_ok());
        assert!(Catalog::from_openapi(&document(alias(false), plain.clone()), "WhoAmI").is_err());
        let mut composed = plain;
        composed["allOf"] = json!([{ "required": ["color"] }]);
        assert!(Catalog::from_openapi(&document(alias(true), composed), "WhoAmI").is_err());
    }

    #[test]
    fn refuses_a_method_no_tool_calls_and_two_operations_of_one_name() {
        let operation =
            json!({ "operationId": "ReadThing", "description": "Reads.", "tags": ["mcp"] });
        assert!(matches!(
            Catalog::from_openapi(&doc_with_operation("/things", "head", &operation), "WhoAmI"),
            Err(CatalogError::Unsupported { .. })
        ));
        let twice = json!({
            "paths": {
                "/things": { "get": operation },
                "/others": { "get": operation },
                "/me": { "get": { "operationId": "WhoAmI", "description": "Who." } }
            }
        });
        assert!(matches!(
            Catalog::from_openapi(&twice.to_string(), "WhoAmI"),
            Err(CatalogError::Unsupported { .. })
        ));
    }

    #[test]
    fn what_overwrites_is_destructive_and_what_reaches_out_says_so() {
        for (method, tags, destructive, open_world) in [
            ("get", json!(["mcp"]), false, false),
            ("post", json!(["mcp"]), false, false),
            ("post", json!(["mcp", "mcp-destructive"]), true, false),
            ("post", json!(["mcp", "mcp-open-world"]), false, true),
            ("put", json!(["mcp"]), true, false),
            ("patch", json!(["mcp"]), true, false),
            ("delete", json!(["mcp"]), true, false),
        ] {
            let operation = json!({ "operationId": "Act", "description": "Acts.", "tags": tags });
            let catalog =
                Catalog::from_openapi(&doc_with_operation("/things", method, &operation), "WhoAmI")
                    .unwrap();
            let tool = catalog.get("Act").unwrap();
            assert_eq!(
                (tool.destructive(), tool.open_world()),
                (destructive, open_world),
                "{method} {tags}"
            );
        }
    }

    #[test]
    fn rejects_empty_and_dot_segment_path_parameters() {
        let operation = json!({
            "operationId": "ReadThing",
            "description": "Reads one thing.",
            "tags": ["mcp"],
            "parameters": [
                { "name": "id", "in": "path", "required": true, "schema": { "type": "string" } }
            ]
        });
        let catalog = Catalog::from_openapi(
            &doc_with_operation("/items/{id}/details", "get", &operation),
            "WhoAmI",
        )
        .unwrap();
        let tool = catalog.get("ReadThing").unwrap();
        for bad in ["", ".", ".."] {
            let err = tool
                .request(
                    json!({ "id": bad }).as_object().unwrap(),
                    HeaderValue::from_static("Bearer t"),
                )
                .unwrap_err();
            assert!(err.contains("`id`"), "{bad}: {err}");
        }
    }

    #[test]
    fn refuses_templated_check_path_level_params_unmatched_placeholder_and_duplicate_params() {
        let valid_op = json!({
            "operationId": "ReadThing",
            "description": "Reads.",
            "tags": ["mcp"]
        });

        let templated_check = json!({
            "paths": {
                "/things": { "get": valid_op },
                "/users/{id}": { "get": { "operationId": "WhoAmI", "description": "Who." } }
            }
        })
        .to_string();
        assert!(matches!(
            Catalog::from_openapi(&templated_check, "WhoAmI"),
            Err(CatalogError::NoCheck(_))
        ));

        let path_level_params = json!({
            "paths": {
                "/things": {
                    "parameters": [{ "name": "id", "in": "query", "schema": { "type": "string" } }],
                    "get": valid_op
                },
                "/me": { "get": { "operationId": "WhoAmI", "description": "Who." } }
            }
        })
        .to_string();
        assert!(matches!(
            Catalog::from_openapi(&path_level_params, "WhoAmI"),
            Err(CatalogError::Unsupported { .. })
        ));

        assert!(matches!(
            Catalog::from_openapi(
                &doc_with_operation("/items/{missing}", "get", &valid_op),
                "WhoAmI"
            ),
            Err(CatalogError::Unsupported { .. })
        ));

        let duplicate_params = json!({
            "operationId": "ReadThing",
            "description": "Reads.",
            "tags": ["mcp"],
            "parameters": [
                { "name": "id", "in": "path", "required": true, "schema": { "type": "string" } },
                { "name": "id", "in": "query", "schema": { "type": "string" } }
            ]
        });
        assert!(matches!(
            Catalog::from_openapi(
                &doc_with_operation("/items/{id}", "get", &duplicate_params),
                "WhoAmI"
            ),
            Err(CatalogError::Unsupported { .. })
        ));
    }

    #[test]
    fn rewrites_transitive_schema_refs_and_refuses_missing_schema() {
        let doc = json!({
            "components": {
                "schemas": {
                    "Outer": {
                        "type": "object",
                        "properties": { "inner": { "$ref": "#/components/schemas/Inner" } }
                    },
                    "Inner": { "type": "string" },
                    "Unused": { "type": "integer" }
                }
            },
            "paths": {
                "/things": {
                    "post": {
                        "operationId": "MakeThing",
                        "description": "Creates a thing.",
                        "tags": ["mcp"],
                        "requestBody": {
                            "content": {
                                "application/json": {
                                    "schema": {
                                        "type": "object",
                                        "properties": { "outer": { "$ref": "#/components/schemas/Outer" } }
                                    }
                                }
                            }
                        }
                    }
                },
                "/me": { "get": { "operationId": "WhoAmI", "description": "Who." } }
            }
        })
        .to_string();
        let catalog = Catalog::from_openapi(&doc, "WhoAmI").unwrap();
        let schema = &catalog.get("MakeThing").unwrap().input_schema;
        let defs = schema["$defs"].as_object().unwrap();
        assert!(defs.contains_key("Outer"));
        assert!(defs.contains_key("Inner"));
        assert!(!defs.contains_key("Unused"));
        assert!(
            !Value::Object(schema.clone())
                .to_string()
                .contains("#/components")
        );

        let broken = {
            let mut broken: Value = serde_json::from_str(&doc).unwrap();
            broken["components"]["schemas"]
                .as_object_mut()
                .unwrap()
                .remove("Inner");
            broken.to_string()
        };
        assert!(matches!(
            Catalog::from_openapi(&broken, "WhoAmI"),
            Err(CatalogError::Unsupported { .. })
        ));
    }

    #[test]
    fn explicit_check_path_works_without_check_operation_in_openapi() {
        let doc = json!({
            "paths": {
                "/things": {
                    "get": {
                        "operationId": "ListThings",
                        "description": "Lists things.",
                        "tags": ["mcp"]
                    }
                }
            }
        })
        .to_string();
        let catalog = Catalog::from_openapi_with_check_path(&doc, "/auth/account").unwrap();
        assert_eq!(catalog.check, "/auth/account");
        assert_eq!(catalog.tools().len(), 1);
        assert!(matches!(
            Catalog::from_openapi_with_check_path(&doc, "/auth/{id}"),
            Err(CatalogError::NoCheck(_))
        ));
        assert!(matches!(
            Catalog::from_openapi_with_check_path(&doc, "relative"),
            Err(CatalogError::NoCheck(_))
        ));
    }
}

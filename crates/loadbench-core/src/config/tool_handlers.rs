//! `sse.agentic_loop.tool_handlers` (M6 #118): static URL / JSON templates for live tool
//! handlers and their semantic validation.
//!
//! This module is not feature-gated so validation behaves the same in every build (specs that use
//! `agentic_loop` are still rejected without the `llm` feature by the feature gate).
//!
//! Security model (ADR-0012 Driver 2): tool arguments are produced by the model and therefore
//! untrusted. They can never change *where* a request goes:
//!
//! - the `scheme://host[:port]` origin of every HTTP / gRPC tool (and the whole endpoint URL of
//!   every MCP tool, M6 #179) is static YAML (placeholders are
//!   rejected there) and is checked against the run's `EffectivePolicy` SSRF policy before load;
//! - `{arg}` placeholders are allowed only in the URL path and query, and every substituted value
//!   is encoded with [`percent_encoding::NON_ALPHANUMERIC`] (so `/`, `?`, `#`, `%`, `.` and `@`
//!   are always escaped);
//! - JSON body templates are rendered as `serde_json` values, so scalar arguments interpolated
//!   into strings are JSON-escaped by construction;
//! - `stdio` handlers (spawning a local process) are always rejected.

use std::fmt;

use percent_encoding::{NON_ALPHANUMERIC, utf8_percent_encode};
use serde_json::{Map, Value};

use super::ConfigError;
use super::types::{
    AgenticLoopConfig, GrpcToolHandlerConfig, HttpToolHandlerConfig, MAX_TOOL_HANDLERS,
    MAX_TOOL_PAYLOAD_BYTES, McpToolHandlerConfig, MockToolHandlerConfig, TOOL_HANDLER_WILDCARD,
    ToolHandlerConfig, parse_duration,
};

/// MCP session header assigned by the server in the `initialize` response.
pub const MCP_SESSION_ID_HEADER: &str = "mcp-session-id";
/// Negotiated MCP protocol revision, sent on every request after `initialize`.
pub const MCP_PROTOCOL_VERSION_HEADER: &str = "mcp-protocol-version";
/// Request headers the MCP client sets itself; `tool_handlers.*.mcp.headers` may not set them.
pub const MCP_RESERVED_HEADERS: &[&str] = &[
    "accept",
    "connection",
    "content-length",
    "content-type",
    "host",
    MCP_PROTOCOL_VERSION_HEADER,
    MCP_SESSION_ID_HEADER,
    "transfer-encoding",
];
/// Maximum length of an MCP tool name (`tool_handlers.*.mcp.tool`).
pub const MAX_MCP_TOOL_NAME_LEN: usize = 128;

/// `true` when `name` is a header the MCP client manages itself (case-insensitive).
#[must_use]
pub fn is_reserved_mcp_header(name: &str) -> bool {
    MCP_RESERVED_HEADERS
        .iter()
        .any(|r| r.eq_ignore_ascii_case(name))
}

/// Validate a static MCP endpoint URL: `http(s)://host[:port]/path[?query]` with no `{arg}`
/// placeholders anywhere (the model can never choose where an MCP request goes).
pub fn validate_static_mcp_url(raw: &str) -> Result<(), String> {
    let template = ToolUrlTemplate::compile(raw)?;
    if template.arguments().next().is_some() {
        return Err(format!(
            "MCP tool URL '{raw}' must be static: {{arg}} placeholders are not allowed (pass tool arguments with 'json')"
        ));
    }
    Ok(())
}

/// `true` for a valid MCP tool name (`^[A-Za-z0-9_.-]{1,128}$`).
#[must_use]
pub fn valid_mcp_tool_name(name: &str) -> bool {
    !name.is_empty()
        && name.len() <= MAX_MCP_TOOL_NAME_LEN
        && name
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-' | b'.'))
}

/// Methods accepted by `tool_handlers.<name>.http.method`.
pub const TOOL_HTTP_METHODS: &[&str] = &["GET", "POST", "PUT", "PATCH", "DELETE"];
/// Upper bound on a tool handler `timeout`.
pub const MAX_TOOL_TIMEOUT_SECS: u64 = 300;
/// Upper bound on a rendered tool URL (path + query included).
pub const MAX_TOOL_URL_BYTES: usize = MAX_TOOL_PAYLOAD_BYTES as usize;

/// Why a tool template could not be rendered for one call (reported to the model as a tool
/// error; no request is sent).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ToolTemplateError {
    /// The arguments are not a JSON object although the template references arguments.
    ArgumentsNotObject,
    /// A referenced argument is missing.
    MissingArgument(String),
    /// A URL / interpolated argument is an object or array.
    NotScalar(String),
    /// The rendered URL or body exceeds 64 KiB.
    TooLarge { what: &'static str, limit: usize },
}

impl fmt::Display for ToolTemplateError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::ArgumentsNotObject => write!(f, "tool arguments must be a JSON object"),
            Self::MissingArgument(name) => write!(f, "missing tool argument '{name}'"),
            Self::NotScalar(name) => write!(
                f,
                "tool argument '{name}' must be a string, number, boolean or null"
            ),
            Self::TooLarge { what, limit } => {
                write!(f, "rendered tool {what} exceeds {limit} bytes")
            }
        }
    }
}

impl std::error::Error for ToolTemplateError {}

#[derive(Debug, Clone, PartialEq, Eq)]
enum Part {
    Literal(String),
    Arg(String),
}

fn is_placeholder_name(name: &str) -> bool {
    let mut bytes = name.bytes();
    matches!(bytes.next(), Some(b) if b.is_ascii_alphabetic() || b == b'_')
        && name.len() <= 64
        && bytes.all(|b| b.is_ascii_alphanumeric() || b == b'_')
}

/// Lenient split used for JSON strings: only `{ident}` is a placeholder, anything else is text.
fn split_lenient(raw: &str) -> Vec<Part> {
    let mut parts = Vec::new();
    let mut literal = String::new();
    let mut rest = raw;
    while let Some(open) = rest.find('{') {
        let after = &rest[open + 1..];
        match after.find('}') {
            Some(close) if is_placeholder_name(&after[..close]) => {
                literal.push_str(&rest[..open]);
                if !literal.is_empty() {
                    parts.push(Part::Literal(std::mem::take(&mut literal)));
                }
                parts.push(Part::Arg(after[..close].to_string()));
                rest = &after[close + 1..];
            }
            _ => {
                literal.push_str(&rest[..=open]);
                rest = after;
            }
        }
    }
    literal.push_str(rest);
    if !literal.is_empty() {
        parts.push(Part::Literal(literal));
    }
    parts
}

/// Strict split used for URLs: every `{` must open a valid `{ident}` placeholder.
fn split_strict(raw: &str) -> Result<Vec<Part>, String> {
    let mut parts = Vec::new();
    let mut rest = raw;
    loop {
        let open = rest.find('{');
        let stray_close = rest.find('}');
        match open {
            None => {
                if stray_close.is_some() {
                    return Err("unmatched '}' in URL template".to_string());
                }
                if !rest.is_empty() {
                    parts.push(Part::Literal(rest.to_string()));
                }
                return Ok(parts);
            }
            Some(open) => {
                if stray_close.is_some_and(|c| c < open) {
                    return Err("unmatched '}' in URL template".to_string());
                }
                if open > 0 {
                    parts.push(Part::Literal(rest[..open].to_string()));
                }
                let after = &rest[open + 1..];
                let close = after
                    .find('}')
                    .ok_or_else(|| "unclosed '{' in URL template".to_string())?;
                let name = &after[..close];
                if !is_placeholder_name(name) {
                    return Err(format!(
                        "invalid URL placeholder '{{{name}}}': use {{arg}} where arg matches ^[A-Za-z_][A-Za-z0-9_]{{0,63}}$ (VU '{{{{var}}}}' templates are not supported in tool URLs)"
                    ));
                }
                parts.push(Part::Arg(name.to_string()));
                rest = &after[close + 1..];
            }
        }
    }
}

/// Text form of a scalar argument (`null` renders as an empty string).
fn scalar_text(name: &str, value: &Value) -> Result<String, ToolTemplateError> {
    match value {
        Value::String(s) => Ok(s.clone()),
        Value::Number(n) => Ok(n.to_string()),
        Value::Bool(b) => Ok(b.to_string()),
        Value::Null => Ok(String::new()),
        Value::Array(_) | Value::Object(_) => Err(ToolTemplateError::NotScalar(name.to_string())),
    }
}

fn lookup<'a>(
    args: Option<&'a Map<String, Value>>,
    name: &str,
) -> Result<&'a Value, ToolTemplateError> {
    args.ok_or(ToolTemplateError::ArgumentsNotObject)?
        .get(name)
        .ok_or_else(|| ToolTemplateError::MissingArgument(name.to_string()))
}

/// A tool URL: a static `scheme://authority` origin plus a path / query template.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ToolUrlTemplate {
    origin: String,
    parts: Vec<Part>,
}

impl ToolUrlTemplate {
    /// Compile `raw` (`http(s)://host[:port]/path/{arg}?q={arg}`).
    pub fn compile(raw: &str) -> Result<Self, String> {
        let origin_len = static_origin_len(raw)?;
        let (origin, path_query) = raw.split_at(origin_len);
        if path_query.contains('#') {
            return Err("tool URLs must not contain a '#' fragment".to_string());
        }
        let mut parts = split_strict(path_query)?;
        if !path_query.starts_with('/') {
            parts.insert(0, Part::Literal("/".to_string()));
        }
        let template = Self {
            origin: origin.to_string(),
            parts,
        };
        // Every literal must already be valid URI text.
        let sample = template.render_with(|_| Ok::<_, String>("x".to_string()))?;
        sample
            .parse::<http::Uri>()
            .map_err(|e| format!("invalid tool URL '{raw}': {e}"))?;
        Ok(template)
    }

    /// Static `scheme://authority` origin (checked against the SSRF policy before load).
    #[must_use]
    pub fn origin(&self) -> &str {
        &self.origin
    }

    /// Names of the referenced arguments, in order.
    pub fn arguments(&self) -> impl Iterator<Item = &str> {
        self.parts.iter().filter_map(|p| match p {
            Part::Arg(name) => Some(name.as_str()),
            Part::Literal(_) => None,
        })
    }

    fn render_with<E>(
        &self,
        mut value: impl FnMut(&str) -> Result<String, E>,
    ) -> Result<String, E> {
        let mut out = self.origin.clone();
        for part in &self.parts {
            match part {
                Part::Literal(text) => out.push_str(text),
                Part::Arg(name) => {
                    let raw = value(name)?;
                    out.extend(utf8_percent_encode(&raw, NON_ALPHANUMERIC));
                }
            }
        }
        Ok(out)
    }

    /// Render the URL for one call. Every argument is percent-encoded with `NON_ALPHANUMERIC`.
    pub fn render(&self, args: Option<&Map<String, Value>>) -> Result<String, ToolTemplateError> {
        let url = self.render_with(|name| scalar_text(name, lookup(args, name)?))?;
        if url.len() > MAX_TOOL_URL_BYTES {
            return Err(ToolTemplateError::TooLarge {
                what: "URL",
                limit: MAX_TOOL_URL_BYTES,
            });
        }
        Ok(url)
    }
}

/// Length of the `http(s)://authority` prefix of `raw`, rejecting templated / unusual origins.
fn static_origin_len(raw: &str) -> Result<usize, String> {
    let lower = raw.get(..8).unwrap_or(raw).to_ascii_lowercase();
    let scheme_len = if lower.starts_with("http://") {
        7
    } else if lower.starts_with("https://") {
        8
    } else {
        return Err(format!(
            "tool URL '{raw}' must start with http:// or https:// (stdio and other transports are not allowed)"
        ));
    };
    let rest = &raw[scheme_len..];
    let auth_end = rest.find(['/', '?', '#']).unwrap_or(rest.len());
    let authority = &rest[..auth_end];
    if authority.is_empty() {
        return Err(format!("tool URL '{raw}' must include a host"));
    }
    if authority.contains(['{', '}', '@', '$']) || authority.chars().any(char::is_whitespace) {
        return Err(format!(
            "tool URL origin '{authority}' must be static: placeholders and user-info are not allowed in scheme://host[:port]"
        ));
    }
    let origin = &raw[..scheme_len + auth_end];
    let parsed =
        url::Url::parse(origin).map_err(|e| format!("invalid tool URL origin '{origin}': {e}"))?;
    if parsed.host_str().is_none_or(str::is_empty) {
        return Err(format!("tool URL '{raw}' must include a host"));
    }
    Ok(scheme_len + auth_end)
}

/// Validate a static gRPC tool `target` (`http(s)://host[:port]`, optional trailing `/`).
pub fn parse_static_grpc_target(raw: &str) -> Result<http::Uri, String> {
    let origin_len = static_origin_len(raw)?;
    let tail = &raw[origin_len..];
    if !(tail.is_empty() || tail == "/") {
        return Err(format!(
            "gRPC tool target '{raw}' must be an origin only (http(s)://host[:port]); the method is set with 'method'"
        ));
    }
    raw[..origin_len]
        .parse::<http::Uri>()
        .map_err(|e| format!("invalid gRPC tool target '{raw}': {e}"))
}

#[derive(Debug, Clone, PartialEq)]
enum JsonNode {
    Literal(Value),
    /// The whole string is `{arg}`: substituted by the argument's JSON value.
    Whole(String),
    /// `{arg}` inside a longer string: scalar text interpolation.
    Interp(Vec<Part>),
    Array(Vec<JsonNode>),
    Object(Vec<(String, JsonNode)>),
}

impl JsonNode {
    fn compile(value: &Value) -> Self {
        match value {
            Value::String(s) => {
                let parts = split_lenient(s);
                match parts.as_slice() {
                    [Part::Arg(name)] => Self::Whole(name.clone()),
                    _ if parts.iter().any(|p| matches!(p, Part::Arg(_))) => Self::Interp(parts),
                    _ => Self::Literal(value.clone()),
                }
            }
            Value::Array(items) => {
                let nodes: Vec<Self> = items.iter().map(Self::compile).collect();
                if nodes.iter().all(|n| matches!(n, Self::Literal(_))) {
                    Self::Literal(value.clone())
                } else {
                    Self::Array(nodes)
                }
            }
            Value::Object(map) => {
                let nodes: Vec<(String, Self)> = map
                    .iter()
                    .map(|(k, v)| (k.clone(), Self::compile(v)))
                    .collect();
                if nodes.iter().all(|(_, n)| matches!(n, Self::Literal(_))) {
                    Self::Literal(value.clone())
                } else {
                    Self::Object(nodes)
                }
            }
            other => Self::Literal(other.clone()),
        }
    }

    fn render(&self, args: Option<&Map<String, Value>>) -> Result<Value, ToolTemplateError> {
        Ok(match self {
            Self::Literal(v) => v.clone(),
            Self::Whole(name) => lookup(args, name)?.clone(),
            Self::Interp(parts) => {
                let mut text = String::new();
                for part in parts {
                    match part {
                        Part::Literal(t) => text.push_str(t),
                        Part::Arg(name) => text.push_str(&scalar_text(name, lookup(args, name)?)?),
                    }
                }
                Value::String(text)
            }
            Self::Array(items) => Value::Array(
                items
                    .iter()
                    .map(|n| n.render(args))
                    .collect::<Result<_, _>>()?,
            ),
            Self::Object(fields) => {
                let mut map = Map::with_capacity(fields.len());
                for (k, n) in fields {
                    map.insert(k.clone(), n.render(args)?);
                }
                Value::Object(map)
            }
        })
    }
}

/// JSON body / request-message template for HTTP and gRPC tools.
#[derive(Debug, Clone, PartialEq)]
pub struct ToolJsonTemplate {
    root: JsonNode,
}

impl ToolJsonTemplate {
    #[must_use]
    pub fn compile(value: &Value) -> Self {
        Self {
            root: JsonNode::compile(value),
        }
    }

    /// Render the template for one call (string interpolation is JSON-escaped on serialization).
    pub fn render(&self, args: Option<&Map<String, Value>>) -> Result<Value, ToolTemplateError> {
        self.root.render(args)
    }
}

fn valid_handler_name(name: &str) -> bool {
    name == TOOL_HANDLER_WILDCARD
        || (!name.is_empty()
            && name.len() <= 64
            && name
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'-'))
}

fn validate_timeout(raw: Option<&str>, path: &str) -> Result<(), ConfigError> {
    let Some(raw) = raw else { return Ok(()) };
    let d = parse_duration(raw, path)?;
    if d.is_zero() || d.as_secs() > MAX_TOOL_TIMEOUT_SECS {
        return Err(ConfigError::SemanticValidation {
            instance_path: path.to_string(),
            message: format!(
                "tool handler timeout must be greater than 0 and at most {MAX_TOOL_TIMEOUT_SECS}s"
            ),
        });
    }
    Ok(())
}

fn validate_headers<'a>(
    headers: impl Iterator<Item = (&'a String, &'a String)>,
    path: &str,
    field: &str,
) -> Result<(), ConfigError> {
    for (k, v) in headers {
        let name_ok = http::HeaderName::from_bytes(k.as_bytes()).is_ok();
        let value_ok = http::HeaderValue::from_str(v).is_ok();
        if !name_ok || !value_ok {
            return Err(ConfigError::SemanticValidation {
                instance_path: format!("{path}/{field}/{k}"),
                message: format!("invalid tool handler {field} entry '{k}'"),
            });
        }
    }
    Ok(())
}

fn validate_mock(cfg: &MockToolHandlerConfig, path: &str) -> Result<(), ConfigError> {
    if let Some(raw) = cfg.latency.as_deref() {
        crate::engine::ThinkTime::parse(raw, &format!("{path}/latency"))?;
    }
    if let Some(result) = &cfg.result {
        let len = match result {
            Value::String(s) => s.len(),
            other => other.to_string().len(),
        };
        if len > MAX_TOOL_PAYLOAD_BYTES as usize {
            return Err(ConfigError::SemanticValidation {
                instance_path: format!("{path}/result"),
                message: format!(
                    "mock tool result is {len} bytes; the limit is {MAX_TOOL_PAYLOAD_BYTES} (64 KiB)"
                ),
            });
        }
    }
    Ok(())
}

fn validate_http(cfg: &HttpToolHandlerConfig, path: &str) -> Result<(), ConfigError> {
    let err = |suffix: &str, message: String| ConfigError::SemanticValidation {
        instance_path: format!("{path}{suffix}"),
        message,
    };
    let method = cfg.method.as_deref().unwrap_or("POST");
    if !TOOL_HTTP_METHODS.contains(&method) {
        return Err(err(
            "/method",
            format!(
                "tool handler http.method must be one of {}",
                TOOL_HTTP_METHODS.join(", ")
            ),
        ));
    }
    if method == "GET" && cfg.json.is_some() {
        return Err(err(
            "/json",
            "http.json is not allowed with method GET".to_string(),
        ));
    }
    // An unresolved `${ENV}` (deferred validation) is checked once the environment is known.
    if !cfg.url.contains("${") {
        ToolUrlTemplate::compile(&cfg.url).map_err(|m| err("/url", m))?;
    }
    validate_headers(cfg.headers.iter(), path, "headers")?;
    validate_timeout(cfg.timeout.as_deref(), &format!("{path}/timeout"))
}

fn validate_grpc(cfg: &GrpcToolHandlerConfig, path: &str) -> Result<(), ConfigError> {
    let err = |suffix: &str, message: String| ConfigError::SemanticValidation {
        instance_path: format!("{path}{suffix}"),
        message,
    };
    if !cfg.target.contains("${") {
        parse_static_grpc_target(&cfg.target).map_err(|m| err("/target", m))?;
    }
    let method = cfg.method.trim_start_matches('/');
    let valid = method
        .split_once('/')
        .is_some_and(|(svc, m)| !svc.is_empty() && !m.is_empty() && !m.contains('/'));
    if !valid {
        return Err(err(
            "/method",
            format!(
                "gRPC tool method '{}' must be 'package.Service/Method'",
                cfg.method
            ),
        ));
    }
    validate_headers(cfg.metadata.iter(), path, "metadata")?;
    validate_timeout(cfg.timeout.as_deref(), &format!("{path}/timeout"))
}

fn validate_mcp(cfg: &McpToolHandlerConfig, path: &str) -> Result<(), ConfigError> {
    let err = |suffix: &str, message: String| ConfigError::SemanticValidation {
        instance_path: format!("{path}{suffix}"),
        message,
    };
    // An unresolved `${ENV}` (deferred validation) is checked once the environment is known.
    if !cfg.url.contains("${") {
        validate_static_mcp_url(&cfg.url).map_err(|m| err("/url", m))?;
    }
    if let Some(tool) = cfg.tool.as_deref()
        && !valid_mcp_tool_name(tool)
    {
        return Err(err(
            "/tool",
            format!(
                "MCP tool name '{tool}' must match ^[A-Za-z0-9_.-]{{1,{MAX_MCP_TOOL_NAME_LEN}}}$"
            ),
        ));
    }
    if let Some(name) = cfg.headers.keys().find(|k| is_reserved_mcp_header(k)) {
        return Err(err(
            &format!("/headers/{name}"),
            format!("header '{name}' is set by the MCP client and cannot be overridden"),
        ));
    }
    if let Some(json) = &cfg.json
        && !json.is_object()
    {
        return Err(err(
            "/json",
            "mcp.json must be a JSON object (MCP tool arguments are an object)".to_string(),
        ));
    }
    validate_headers(cfg.headers.iter(), path, "headers")?;
    validate_timeout(cfg.timeout.as_deref(), &format!("{path}/timeout"))
}

/// Validate `sse.agentic_loop.tool_handlers` (`base` is the `.../agentic_loop` pointer).
pub(crate) fn validate_tool_handlers(
    cfg: &AgenticLoopConfig,
    base: &str,
) -> Result<(), ConfigError> {
    if cfg.tool_handlers.len() > MAX_TOOL_HANDLERS {
        return Err(ConfigError::SemanticValidation {
            instance_path: format!("{base}/tool_handlers"),
            message: format!("at most {MAX_TOOL_HANDLERS} tool_handlers entries are allowed"),
        });
    }
    for (name, handler) in &cfg.tool_handlers {
        let path = format!("{base}/tool_handlers/{}", super::escape_json_pointer(name));
        validate_tool_handler(name, handler, &path)?;
    }
    Ok(())
}

fn validate_tool_handler(
    name: &str,
    handler: &ToolHandlerConfig,
    path: &str,
) -> Result<(), ConfigError> {
    if !valid_handler_name(name) {
        return Err(ConfigError::SemanticValidation {
            instance_path: path.to_string(),
            message: format!(
                "tool handler name '{name}' must match ^[A-Za-z0-9_-]{{1,64}}$ or be '{TOOL_HANDLER_WILDCARD}'"
            ),
        });
    }
    if handler.stdio.is_some() {
        return Err(ConfigError::SemanticValidation {
            instance_path: format!("{path}/stdio"),
            message: "stdio tool handlers are forbidden: loadbench never spawns tool processes; use mock, http, grpc or mcp (Streamable HTTP)".to_string(),
        });
    }
    if handler.kind().is_none() {
        return Err(ConfigError::SemanticValidation {
            instance_path: path.to_string(),
            message: format!(
                "tool handler '{name}' must set exactly one of mock, http, grpc or mcp"
            ),
        });
    }
    if let Some(mock) = &handler.mock {
        validate_mock(mock, &format!("{path}/mock"))?;
    }
    if let Some(http) = &handler.http {
        validate_http(http, &format!("{path}/http"))?;
    }
    if let Some(grpc) = &handler.grpc {
        validate_grpc(grpc, &format!("{path}/grpc"))?;
    }
    if let Some(mcp) = &handler.mcp {
        validate_mcp(mcp, &format!("{path}/mcp"))?;
    }
    Ok(())
}

/// Every static tool URL / gRPC target of `cfg` as `(instance_path, url)` (for SSRF checks).
pub(crate) fn tool_handler_urls<'a>(
    cfg: &'a AgenticLoopConfig,
    base: &str,
) -> Vec<(String, &'a str)> {
    let mut out = Vec::new();
    for (name, handler) in &cfg.tool_handlers {
        let path = format!("{base}/tool_handlers/{}", super::escape_json_pointer(name));
        if let Some(http) = &handler.http {
            out.push((format!("{path}/http/url"), http.url.as_str()));
        }
        if let Some(grpc) = &handler.grpc {
            out.push((format!("{path}/grpc/target"), grpc.target.as_str()));
        }
        if let Some(mcp) = &handler.mcp {
            out.push((format!("{path}/mcp/url"), mcp.url.as_str()));
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn args(v: Value) -> Map<String, Value> {
        v.as_object().unwrap().clone()
    }

    #[test]
    fn url_placeholders_are_non_alphanumeric_encoded() {
        let t =
            ToolUrlTemplate::compile("http://tools.test:8080/v1/weather/{city}?units={units}&q=1")
                .unwrap();
        assert_eq!(t.origin(), "http://tools.test:8080");
        assert_eq!(t.arguments().collect::<Vec<_>>(), ["city", "units"]);
        let a = args(json!({ "city": "../../admin?x=1#frag", "units": "c f/%2e" }));
        let url = t.render(Some(&a)).unwrap();
        assert_eq!(
            url,
            "http://tools.test:8080/v1/weather/%2E%2E%2F%2E%2E%2Fadmin%3Fx%3D1%23frag?units=c%20f%2F%252e&q=1"
        );
        // Scalars render as text; null renders empty.
        let a = args(json!({ "city": 42, "units": null }));
        assert_eq!(
            t.render(Some(&a)).unwrap(),
            "http://tools.test:8080/v1/weather/42?units=&q=1"
        );
        let uri: http::Uri = url.parse().unwrap();
        assert_eq!(uri.host(), Some("tools.test"));
    }

    #[test]
    fn url_render_errors_do_not_send() {
        let t = ToolUrlTemplate::compile("https://tools.test/{id}").unwrap();
        assert_eq!(
            t.render(Some(&args(json!({})))),
            Err(ToolTemplateError::MissingArgument("id".to_string()))
        );
        assert_eq!(
            t.render(Some(&args(json!({ "id": { "a": 1 } })))),
            Err(ToolTemplateError::NotScalar("id".to_string()))
        );
        assert_eq!(t.render(None), Err(ToolTemplateError::ArgumentsNotObject));
        let big = "a".repeat(MAX_TOOL_URL_BYTES);
        assert!(matches!(
            t.render(Some(&args(json!({ "id": big })))),
            Err(ToolTemplateError::TooLarge { .. })
        ));
        // No placeholders: arguments are not needed.
        let fixed = ToolUrlTemplate::compile("https://tools.test").unwrap();
        assert_eq!(fixed.render(None).unwrap(), "https://tools.test/");
    }

    #[test]
    fn url_origin_must_be_static() {
        for bad in [
            "http://{host}/x",
            "http://tools.test:{port}/x",
            "http://user@tools.test/x",
            "ftp://tools.test/x",
            "stdio:///bin/sh",
            "/relative/{x}",
            "http:///x",
            "http://tools.test/x#{frag}",
            "http://tools.test/{{var}}",
            "http://tools.test/{bad-name}",
            "http://tools.test/{unclosed",
            "http://tools.test/x}",
            "http://tools.test/a b",
        ] {
            assert!(
                ToolUrlTemplate::compile(bad).is_err(),
                "{bad} must be rejected"
            );
        }
        assert!(parse_static_grpc_target("http://127.0.0.1:50051").is_ok());
        assert!(parse_static_grpc_target("https://grpc.test/").is_ok());
        assert!(parse_static_grpc_target("http://grpc.test/pkg.Svc/M").is_err());
        assert!(parse_static_grpc_target("http://{h}:1").is_err());
    }

    #[test]
    fn json_template_escapes_scalars_and_keeps_types() {
        let t = ToolJsonTemplate::compile(&json!({
            "query": "{q}",
            "label": "city={q}; limit={limit} {not a placeholder}",
            "nested": ["{limit}", { "flag": "{flag}" }],
            "static": { "k": "v" }
        }));
        let a = args(json!({
            "q": "a\"b\\c\n</x>",
            "limit": 5,
            "flag": true
        }));
        let out = t.render(Some(&a)).unwrap();
        assert_eq!(out["query"], json!("a\"b\\c\n</x>"));
        assert_eq!(
            out["label"],
            json!("city=a\"b\\c\n</x>; limit=5 {not a placeholder}")
        );
        assert_eq!(out["nested"], json!([5, { "flag": true }]));
        assert_eq!(out["static"], json!({ "k": "v" }));
        // Serialization round-trips: interpolated quotes / newlines are escaped.
        let text = out.to_string();
        assert_eq!(serde_json::from_str::<Value>(&text).unwrap(), out);
        assert!(text.contains(r#"a\"b\\c\n</x>"#));
        assert_eq!(
            t.render(Some(&args(json!({ "q": "x", "limit": [1], "flag": 1 })))),
            Err(ToolTemplateError::NotScalar("limit".to_string()))
        );
    }

    #[test]
    fn mcp_endpoints_are_static_http_urls_and_listed_for_ssrf() {
        assert!(validate_static_mcp_url("https://mcp.example.test/mcp").is_ok());
        assert!(validate_static_mcp_url("http://127.0.0.1:8931/mcp?tenant=a").is_ok());
        for bad in [
            "ws://mcp.example.test/mcp",
            "stdio:///usr/bin/mcp",
            "http://mcp.example.test/{tenant}/mcp",
            "http://{host}/mcp",
            "http://user@mcp.example.test/mcp",
            "http://mcp.example.test/mcp#frag",
        ] {
            assert!(validate_static_mcp_url(bad).is_err(), "{bad}");
        }
        assert!(valid_mcp_tool_name("tickets.get"));
        assert!(valid_mcp_tool_name(&"a".repeat(MAX_MCP_TOOL_NAME_LEN)));
        assert!(!valid_mcp_tool_name(""));
        assert!(!valid_mcp_tool_name("bad name"));
        assert!(!valid_mcp_tool_name(&"a".repeat(MAX_MCP_TOOL_NAME_LEN + 1)));
        for h in [
            "Mcp-Session-Id",
            "MCP-PROTOCOL-VERSION",
            "Accept",
            "content-type",
        ] {
            assert!(is_reserved_mcp_header(h), "{h}");
        }
        assert!(!is_reserved_mcp_header("authorization"));

        let cfg: AgenticLoopConfig = serde_json::from_value(json!({
            "max_turns": 2,
            "max_context_tokens": 100,
            "tool_handlers": { "t": { "mcp": { "url": "http://169.254.169.254/mcp" } } }
        }))
        .unwrap();
        assert_eq!(
            tool_handler_urls(&cfg, "/a"),
            vec![(
                "/a/tool_handlers/t/mcp/url".to_string(),
                "http://169.254.169.254/mcp"
            )]
        );
        assert_eq!(cfg.tool_handlers["t"].kind(), Some("mcp"));
    }
}

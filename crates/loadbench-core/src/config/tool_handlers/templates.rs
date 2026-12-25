//! Static URL/gRPC target checks, MCP constants, and URL/JSON tool argument templates.

use std::fmt;

use percent_encoding::{NON_ALPHANUMERIC, utf8_percent_encode};
use serde_json::{Map, Value};

use super::super::types::MAX_TOOL_PAYLOAD_BYTES;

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

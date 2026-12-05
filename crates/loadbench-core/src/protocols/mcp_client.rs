//! Pure-Rust MCP client for `agentic_loop` tool handlers (M6 #179, `llm` feature).
//!
//! Speaks the MCP **Streamable HTTP** transport: every JSON-RPC 2.0 message is one `POST` to a
//! single static endpoint, sent with `Accept: application/json, text/event-stream`. The server
//! answers a request either with one `application/json` body or with a `text/event-stream`
//! whose events carry JSON-RPC messages; the client reads events (through the shared
//! [`SseFramer`]) only until the response with its request id arrives, then drops the stream.
//!
//! Only what a benchmarked agent needs is implemented:
//!
//! - lazy `initialize` + `notifications/initialized` handshake, shared by every VU of a handler;
//!   the `Mcp-Session-Id` the server assigns and the negotiated `MCP-Protocol-Version` are sent
//!   on every later request, and a `404` on a session re-initializes once;
//! - `tools/call`, whose `result.content[]` is flattened to text (text parts verbatim, other
//!   parts as compact JSON, `structuredContent` when there is no content) and cut to the
//!   caller's cap (at most 64 KiB, `MAX_TOOL_PAYLOAD_BYTES`) before it reaches the
//!   `ConversationState`.
//!
//! Every request goes through the run's SSRF-pinned [`ProtocolConnector`] (`EffectivePolicy`
//! host allowlist, canonical CIDR checks on every resolved address, DNS pinning, `max_rps` and
//! `max_in_flight`). Only `http://` / `https://` endpoints are accepted, redirects are never
//! followed, raw response bodies are bounded by [`MAX_MCP_RESPONSE_BYTES`], and nothing here ever
//! spawns a process: there is no `stdio` transport and no `rmcp` client.

use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, Instant};

use bytes::{Bytes, BytesMut};
use http::header::{ACCEPT, CONTENT_TYPE};
use http::{HeaderMap, HeaderName, HeaderValue, Method, StatusCode, Uri};
use http_body_util::BodyExt as _;
use serde_json::{Value, json};
use thiserror::Error;

pub use crate::config::tool_handlers::{
    MCP_PROTOCOL_VERSION_HEADER, MCP_RESERVED_HEADERS, MCP_SESSION_ID_HEADER,
    is_reserved_mcp_header,
};

use super::llm_conversation::truncate_on_char_boundary;
use super::sse::SseFramer;
use super::{ProtocolConnector, ProtocolError};

/// MCP protocol revision offered in `initialize` (the server may negotiate another one).
pub const MCP_PROTOCOL_VERSION: &str = "2025-06-18";
/// Upper bound on the raw HTTP body read for one MCP response (JSON or SSE). The tool result
/// text extracted from it is further capped at the handler's `max_tool_result_bytes` (<= 64 KiB).
pub const MAX_MCP_RESPONSE_BYTES: usize = 256 * 1024;
const ACCEPT_BOTH: &str = "application/json, text/event-stream";
const METHOD_INITIALIZE: &str = "initialize";
const METHOD_INITIALIZED: &str = "notifications/initialized";
const METHOD_TOOLS_CALL: &str = "tools/call";

/// Failure of one MCP exchange. Tool dispatch turns every variant into a tool error result.
#[derive(Debug, Error)]
pub enum McpClientError {
    #[error("MCP endpoint '{0}' must be an http:// or https:// URL (stdio is not supported)")]
    UnsupportedEndpoint(String),
    #[error("invalid MCP endpoint '{url}': {reason}")]
    InvalidEndpoint { url: String, reason: String },
    #[error("MCP request failed: {0}")]
    Protocol(#[from] ProtocolError),
    #[error("MCP tool call timed out after {ms}ms")]
    Timeout { ms: u128 },
    #[error("MCP {method} returned HTTP {status}")]
    HttpStatus { method: &'static str, status: u16 },
    #[error("MCP session expired (HTTP 404)")]
    SessionExpired,
    #[error("MCP {method} response has unsupported content type '{content_type}'")]
    UnsupportedContentType {
        method: &'static str,
        content_type: String,
    },
    #[error("MCP {method} response exceeded {limit} bytes")]
    ResponseTooLarge { method: &'static str, limit: usize },
    #[error("MCP {method} response did not contain the JSON-RPC response with id {id}")]
    MissingResponse { method: &'static str, id: u64 },
    #[error("invalid MCP {method} response: {detail}")]
    InvalidResponse {
        method: &'static str,
        detail: String,
    },
    #[error("MCP {method} JSON-RPC error {code}: {message}")]
    JsonRpc {
        method: &'static str,
        code: i64,
        message: String,
    },
}

/// Session negotiated by `initialize`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct McpSession {
    /// `Mcp-Session-Id` assigned by the server (stateless servers assign none).
    pub session_id: Option<HeaderValue>,
    /// Protocol revision the server answered with.
    pub protocol_version: String,
}

/// Flattened `tools/call` result.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct McpToolResult {
    /// Tool output text, at most the caller's `max_result_bytes`.
    pub content: String,
    /// `result.isError` of the MCP response.
    pub is_error: bool,
    /// `true` when `content` was cut to fit `max_result_bytes`.
    pub truncated: bool,
}

/// Streamable-HTTP MCP client bound to one static endpoint (shared by every VU of a handler).
#[derive(Debug)]
pub struct McpClient {
    endpoint: Uri,
    headers: HeaderMap,
    timeout: Option<Duration>,
    max_response_bytes: usize,
    next_id: AtomicU64,
    session: tokio::sync::Mutex<Option<Arc<McpSession>>>,
}

/// Validate an MCP endpoint: an absolute `http://` / `https://` URL with a host.
pub fn parse_mcp_endpoint(raw: &str) -> Result<Uri, McpClientError> {
    let lower = raw.get(..8).unwrap_or(raw).to_ascii_lowercase();
    if !(lower.starts_with("http://") || lower.starts_with("https://")) {
        return Err(McpClientError::UnsupportedEndpoint(raw.to_string()));
    }
    let uri: Uri =
        raw.parse()
            .map_err(|e: http::uri::InvalidUri| McpClientError::InvalidEndpoint {
                url: raw.to_string(),
                reason: e.to_string(),
            })?;
    match uri.scheme_str() {
        Some(s) if s.eq_ignore_ascii_case("http") || s.eq_ignore_ascii_case("https") => {}
        _ => return Err(McpClientError::UnsupportedEndpoint(raw.to_string())),
    }
    if uri.host().is_none_or(str::is_empty) {
        return Err(McpClientError::InvalidEndpoint {
            url: raw.to_string(),
            reason: "missing host".to_string(),
        });
    }
    Ok(uri)
}

impl McpClient {
    /// Build a client for `endpoint` with static extra `headers` and an optional per-call
    /// `timeout` (default: the connector's request timeout). Rejects non-HTTP(S) endpoints and
    /// reserved headers.
    pub fn new(
        endpoint: &str,
        headers: HeaderMap,
        timeout: Option<Duration>,
    ) -> Result<Self, McpClientError> {
        let endpoint = parse_mcp_endpoint(endpoint)?;
        if let Some(name) = headers.keys().find(|k| is_reserved_mcp_header(k.as_str())) {
            return Err(McpClientError::InvalidEndpoint {
                url: endpoint.to_string(),
                reason: format!("header '{name}' is set by loadbench and cannot be overridden"),
            });
        }
        Ok(Self {
            endpoint,
            headers,
            timeout,
            max_response_bytes: MAX_MCP_RESPONSE_BYTES,
            next_id: AtomicU64::new(1),
            session: tokio::sync::Mutex::new(None),
        })
    }

    /// Override the raw response body bound (default [`MAX_MCP_RESPONSE_BYTES`]).
    #[must_use]
    pub fn with_max_response_bytes(mut self, max_bytes: usize) -> Self {
        self.max_response_bytes = max_bytes;
        self
    }

    /// The static endpoint.
    #[must_use]
    pub const fn endpoint(&self) -> &Uri {
        &self.endpoint
    }

    /// The current session, if `initialize` has completed.
    pub async fn session(&self) -> Option<Arc<McpSession>> {
        self.session.lock().await.clone()
    }

    /// Call MCP tool `name` with `arguments` (a JSON object) and return its flattened result,
    /// cut to `max_result_bytes`. Initializes the shared session first when needed. The whole
    /// call (including a first `initialize`) is bounded by the client timeout.
    pub async fn call_tool(
        &self,
        connector: &ProtocolConnector,
        vu_id: u64,
        name: &str,
        arguments: Value,
        max_result_bytes: usize,
    ) -> Result<McpToolResult, McpClientError> {
        self.call_tool_redacted(connector, vu_id, name, arguments, max_result_bytes, None)
            .await
    }

    /// Call MCP tool `name` with `arguments`, scrubbing the flattened result via `redactor`
    /// (when `Some`) *before* cutting to `max_result_bytes` so secrets spanning the truncation
    /// boundary cannot be sliced into an unmatchable prefix.
    pub async fn call_tool_redacted(
        &self,
        connector: &ProtocolConnector,
        vu_id: u64,
        name: &str,
        arguments: Value,
        max_result_bytes: usize,
        redactor: Option<&crate::safety::Redactor>,
    ) -> Result<McpToolResult, McpClientError> {
        let limit = self.timeout.unwrap_or_else(|| connector.timeouts().request);
        tokio::time::timeout(
            limit,
            self.call_tool_inner(
                connector,
                vu_id,
                name,
                arguments,
                max_result_bytes,
                redactor,
            ),
        )
        .await
        .map_err(|_| McpClientError::Timeout {
            ms: limit.as_millis(),
        })?
    }

    async fn call_tool_inner(
        &self,
        connector: &ProtocolConnector,
        vu_id: u64,
        name: &str,
        arguments: Value,
        max_result_bytes: usize,
        redactor: Option<&crate::safety::Redactor>,
    ) -> Result<McpToolResult, McpClientError> {
        let params = json!({ "name": name, "arguments": arguments });
        let mut retried = false;
        loop {
            let session = self.ensure_session(connector, vu_id).await?;
            let id = self.next_id.fetch_add(1, Ordering::Relaxed);
            let message = json!({
                "jsonrpc": "2.0",
                "id": id,
                "method": METHOD_TOOLS_CALL,
                "params": params,
            });
            match self
                .request(
                    connector,
                    vu_id,
                    Some(&session),
                    METHOD_TOOLS_CALL,
                    &message,
                    Some(id),
                )
                .await
            {
                Err(McpClientError::SessionExpired) if !retried => {
                    retried = true;
                    self.reset_session(&session).await;
                }
                Err(e) => return Err(e),
                Ok((_, result)) => {
                    return tool_result_text_redacted(&result, max_result_bytes, redactor);
                }
            }
        }
    }

    async fn ensure_session(
        &self,
        connector: &ProtocolConnector,
        vu_id: u64,
    ) -> Result<Arc<McpSession>, McpClientError> {
        let mut guard = self.session.lock().await;
        if let Some(session) = guard.as_ref() {
            return Ok(Arc::clone(session));
        }
        let id = self.next_id.fetch_add(1, Ordering::Relaxed);
        let init = json!({
            "jsonrpc": "2.0",
            "id": id,
            "method": METHOD_INITIALIZE,
            "params": {
                "protocolVersion": MCP_PROTOCOL_VERSION,
                "capabilities": {},
                "clientInfo": { "name": "loadbench", "version": env!("CARGO_PKG_VERSION") },
            },
        });
        let (headers, result) = self
            .request(connector, vu_id, None, METHOD_INITIALIZE, &init, Some(id))
            .await?;
        let protocol_version = result
            .get("protocolVersion")
            .and_then(Value::as_str)
            .filter(|v| !v.is_empty())
            .ok_or_else(|| McpClientError::InvalidResponse {
                method: METHOD_INITIALIZE,
                detail: "result.protocolVersion is missing".to_string(),
            })?
            .to_string();
        let session = Arc::new(McpSession {
            session_id: headers.get(MCP_SESSION_ID_HEADER).cloned(),
            protocol_version,
        });
        let initialized = json!({ "jsonrpc": "2.0", "method": METHOD_INITIALIZED });
        self.request(
            connector,
            vu_id,
            Some(&session),
            METHOD_INITIALIZED,
            &initialized,
            None,
        )
        .await?;
        *guard = Some(Arc::clone(&session));
        Ok(session)
    }

    async fn reset_session(&self, stale: &Arc<McpSession>) {
        let mut guard = self.session.lock().await;
        if guard.as_ref().is_some_and(|s| Arc::ptr_eq(s, stale)) {
            *guard = None;
        }
    }

    /// POST one JSON-RPC message. For requests (`id` set) returns the response headers and the
    /// JSON-RPC `result`; for notifications only checks for a 2xx status.
    async fn request(
        &self,
        connector: &ProtocolConnector,
        vu_id: u64,
        session: Option<&McpSession>,
        method: &'static str,
        message: &Value,
        id: Option<u64>,
    ) -> Result<(HeaderMap, Value), McpClientError> {
        let mut headers = self.headers.clone();
        headers.insert(CONTENT_TYPE, HeaderValue::from_static("application/json"));
        headers.insert(ACCEPT, HeaderValue::from_static(ACCEPT_BOTH));
        if let Some(session) = session {
            if let Some(sid) = &session.session_id {
                headers.insert(HeaderName::from_static(MCP_SESSION_ID_HEADER), sid.clone());
            }
            if let Ok(v) = HeaderValue::from_str(&session.protocol_version) {
                headers.insert(HeaderName::from_static(MCP_PROTOCOL_VERSION_HEADER), v);
            }
        }
        let body = Bytes::from(message.to_string());
        let response = connector
            .request_streaming(Method::POST, &self.endpoint, headers, Some(body), vu_id)
            .await?;
        let status = response.status;
        if status == StatusCode::NOT_FOUND && session.is_some_and(|s| s.session_id.is_some()) {
            return Err(McpClientError::SessionExpired);
        }
        if !status.is_success() {
            return Err(McpClientError::HttpStatus {
                method,
                status: status.as_u16(),
            });
        }
        let Some(id) = id else {
            return Ok((response.headers, Value::Null));
        };
        let content_type = response
            .headers
            .get(CONTENT_TYPE)
            .and_then(|v| v.to_str().ok())
            .map(media_type)
            .unwrap_or_default();
        let headers = response.headers.clone();
        let result = match content_type.as_str() {
            "application/json" => {
                let raw = read_capped(response.body, self.max_response_bytes, method).await?;
                let value: Value =
                    serde_json::from_slice(&raw).map_err(|e| McpClientError::InvalidResponse {
                        method,
                        detail: e.to_string(),
                    })?;
                find_response(&value, id, method)?
                    .ok_or(McpClientError::MissingResponse { method, id })?
            }
            "text/event-stream" => {
                read_sse_response(response.body, self.max_response_bytes, method, id).await?
            }
            other => {
                return Err(McpClientError::UnsupportedContentType {
                    method,
                    content_type: other.to_string(),
                });
            }
        };
        Ok((headers, result))
    }
}

/// Lower-cased media type of a `Content-Type` value (parameters dropped).
fn media_type(raw: &str) -> String {
    raw.split(';')
        .next()
        .unwrap_or("")
        .trim()
        .to_ascii_lowercase()
}

async fn read_capped(
    mut body: hyper::body::Incoming,
    max_bytes: usize,
    method: &'static str,
) -> Result<Bytes, McpClientError> {
    let mut out = BytesMut::new();
    while let Some(frame) = body.frame().await {
        let frame = frame.map_err(|e| ProtocolError::Http(e.to_string()))?;
        if let Ok(data) = frame.into_data() {
            if out.len() + data.len() > max_bytes {
                return Err(McpClientError::ResponseTooLarge {
                    method,
                    limit: max_bytes,
                });
            }
            out.extend_from_slice(&data);
        }
    }
    Ok(out.freeze())
}

/// Read SSE events until the JSON-RPC response with `id` arrives (other messages, such as
/// progress notifications or server-to-client requests, are skipped).
async fn read_sse_response(
    mut body: hyper::body::Incoming,
    max_bytes: usize,
    method: &'static str,
    id: u64,
) -> Result<Value, McpClientError> {
    let mut framer = SseFramer::new();
    let mut read = 0usize;
    while let Some(frame) = body.frame().await {
        let frame = frame.map_err(|e| ProtocolError::Http(e.to_string()))?;
        let Ok(data) = frame.into_data() else {
            continue;
        };
        read += data.len();
        if read > max_bytes {
            return Err(McpClientError::ResponseTooLarge {
                method,
                limit: max_bytes,
            });
        }
        for event in framer.push_chunk(data, Instant::now()) {
            if let Some(result) = sse_event_response(event.event.as_ref(), &event.data, id, method)?
            {
                return Ok(result);
            }
        }
        if framer.overflowed() {
            return Err(McpClientError::ResponseTooLarge {
                method,
                limit: framer.max_event_bytes(),
            });
        }
    }
    if let Some(event) = framer.finish(Instant::now())
        && let Some(result) = sse_event_response(event.event.as_ref(), &event.data, id, method)?
    {
        return Ok(result);
    }
    Err(McpClientError::MissingResponse { method, id })
}

fn sse_event_response(
    event: Option<&Bytes>,
    data: &[u8],
    id: u64,
    method: &'static str,
) -> Result<Option<Value>, McpClientError> {
    if event.is_some_and(|e| e.as_ref() != b"message") || data.is_empty() {
        return Ok(None);
    }
    // Keep-alives and non-JSON payloads are not JSON-RPC messages: skip them.
    let Ok(value) = serde_json::from_slice::<Value>(data) else {
        return Ok(None);
    };
    find_response(&value, id, method)
}

/// Find the JSON-RPC response with `id` in one message or batch; `Ok(None)` when absent.
fn find_response(
    value: &Value,
    id: u64,
    method: &'static str,
) -> Result<Option<Value>, McpClientError> {
    match value {
        Value::Array(items) => {
            for item in items {
                if let Some(r) = find_response(item, id, method)? {
                    return Ok(Some(r));
                }
            }
            Ok(None)
        }
        Value::Object(obj) => {
            // Requests and notifications from the server carry a `method`.
            if obj.contains_key("method") || !id_matches(obj.get("id"), id) {
                return Ok(None);
            }
            if let Some(err) = obj.get("error") {
                return Err(McpClientError::JsonRpc {
                    method,
                    code: err.get("code").and_then(Value::as_i64).unwrap_or(0),
                    message: err
                        .get("message")
                        .and_then(Value::as_str)
                        .unwrap_or("")
                        .to_string(),
                });
            }
            obj.get("result")
                .cloned()
                .map(Some)
                .ok_or_else(|| McpClientError::InvalidResponse {
                    method,
                    detail: "JSON-RPC response has neither result nor error".to_string(),
                })
        }
        _ => Ok(None),
    }
}

fn id_matches(got: Option<&Value>, id: u64) -> bool {
    match got {
        Some(Value::Number(n)) => n.as_u64() == Some(id),
        Some(Value::String(s)) => s.parse::<u64>().ok() == Some(id),
        _ => false,
    }
}

/// Flatten a `tools/call` result into tool text cut to `max_result_bytes`: `text` parts
/// verbatim (joined by newlines), other parts as compact JSON, `structuredContent` when
/// `content` is empty.
pub fn tool_result_text(
    result: &Value,
    max_result_bytes: usize,
) -> Result<McpToolResult, McpClientError> {
    tool_result_text_redacted(result, max_result_bytes, None)
}

/// Flatten a `tools/call` result, scrubbing through `redactor` (if `Some`) *before* cutting
/// to `max_result_bytes` so secrets spanning the truncation boundary are redacted intact.
pub fn tool_result_text_redacted(
    result: &Value,
    max_result_bytes: usize,
    redactor: Option<&crate::safety::Redactor>,
) -> Result<McpToolResult, McpClientError> {
    let is_error = result
        .get("isError")
        .and_then(Value::as_bool)
        .unwrap_or(false);
    let parts = match result.get("content") {
        Some(Value::Array(items)) => items.as_slice(),
        Some(_) => {
            return Err(McpClientError::InvalidResponse {
                method: METHOD_TOOLS_CALL,
                detail: "result.content is not an array".to_string(),
            });
        }
        None if result.get("structuredContent").is_some() => &[],
        None => {
            return Err(McpClientError::InvalidResponse {
                method: METHOD_TOOLS_CALL,
                detail: "result.content is missing".to_string(),
            });
        }
    };
    let mut content = String::new();
    for (i, part) in parts.iter().enumerate() {
        if i > 0 {
            content.push('\n');
        }
        match (part.get("type").and_then(Value::as_str), part.get("text")) {
            (Some("text"), Some(Value::String(text))) => content.push_str(text),
            _ => content.push_str(&part.to_string()),
        }
        // Without a redactor, stop early once the cap is exceeded. With a redactor, flatten
        // the full (already `max_response_bytes`-bounded) result so secrets spanning
        // `max_result_bytes` are scrubbed intact before truncation.
        if redactor.is_none() && content.len() > max_result_bytes {
            break;
        }
    }
    if parts.is_empty()
        && let Some(structured) = result.get("structuredContent")
    {
        content = structured.to_string();
    }
    if let Some(r) = redactor {
        content = r.scrub_str(&content);
    }
    let truncated = truncate_on_char_boundary(&mut content, max_result_bytes);
    Ok(McpToolResult {
        content,
        is_error,
        truncated,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn endpoints_must_be_http_or_https() {
        assert!(parse_mcp_endpoint("http://127.0.0.1:9000/mcp").is_ok());
        assert!(parse_mcp_endpoint("HTTPS://mcp.example.test/mcp").is_ok());
        for bad in [
            "ws://mcp.example.test/mcp",
            "stdio:///usr/bin/server",
            "file:///etc/passwd",
            "unix:/tmp/mcp.sock",
        ] {
            assert!(
                matches!(
                    parse_mcp_endpoint(bad),
                    Err(McpClientError::UnsupportedEndpoint(_))
                ),
                "{bad}"
            );
        }
        assert!(matches!(
            parse_mcp_endpoint("/relative/mcp"),
            Err(McpClientError::UnsupportedEndpoint(_))
        ));
    }

    #[test]
    fn reserved_headers_are_rejected() {
        let mut headers = HeaderMap::new();
        headers.insert("Mcp-Session-Id", HeaderValue::from_static("forged"));
        let err = McpClient::new("http://mcp.example.test/mcp", headers, None).unwrap_err();
        assert!(err.to_string().contains("mcp-session-id"), "{err}");
        let mut ok = HeaderMap::new();
        ok.insert(
            "authorization",
            HeaderValue::from_static("Bearer test-key-not-real"),
        );
        assert!(McpClient::new("http://mcp.example.test/mcp", ok, None).is_ok());
    }

    #[test]
    fn responses_are_matched_by_id_and_errors_surface() {
        let batch = json!([
            { "jsonrpc": "2.0", "method": "notifications/progress", "params": {} },
            { "jsonrpc": "2.0", "id": 6, "method": "sampling/createMessage", "params": {} },
            { "jsonrpc": "2.0", "id": 5, "result": { "other": true } },
            { "jsonrpc": "2.0", "id": 6, "result": { "ok": true } },
        ]);
        assert_eq!(
            find_response(&batch, 6, "tools/call").unwrap(),
            Some(json!({ "ok": true }))
        );
        assert_eq!(find_response(&batch, 7, "tools/call").unwrap(), None);
        assert_eq!(
            find_response(&json!({ "id": "9", "result": 1 }), 9, "x").unwrap(),
            Some(json!(1))
        );
        let err = find_response(
            &json!({ "jsonrpc": "2.0", "id": 3, "error": { "code": -32602, "message": "Unknown tool" } }),
            3,
            "tools/call",
        )
        .unwrap_err();
        assert!(
            matches!(err, McpClientError::JsonRpc { code: -32602, ref message, .. } if message == "Unknown tool"),
            "{err}"
        );
        assert!(matches!(
            find_response(&json!({ "id": 3 }), 3, "tools/call"),
            Err(McpClientError::InvalidResponse { .. })
        ));
    }

    #[test]
    fn tool_results_are_flattened_and_capped() {
        let r = tool_result_text(
            &json!({ "content": [
                { "type": "text", "text": "line one" },
                { "type": "image", "data": "AAAA", "mimeType": "image/png" },
                { "type": "text", "text": "line two" }
            ], "isError": true }),
            1024,
        )
        .unwrap();
        assert_eq!(
            r.content,
            "line one\n{\"data\":\"AAAA\",\"mimeType\":\"image/png\",\"type\":\"image\"}\nline two"
        );
        assert!(r.is_error && !r.truncated);

        let structured = tool_result_text(
            &json!({ "content": [], "structuredContent": { "t": 21 } }),
            64,
        )
        .unwrap();
        assert_eq!(structured.content, r#"{"t":21}"#);
        assert!(!structured.is_error);

        // Multi-byte text is cut on a char boundary at the cap.
        let big = "é".repeat(40_000); // 80,000 bytes
        let capped = tool_result_text(
            &json!({ "content": [{ "type": "text", "text": big }] }),
            65_536,
        )
        .unwrap();
        assert!(capped.truncated);
        assert_eq!(capped.content.len(), 65_536);
        assert!(capped.content.chars().all(|c| c == 'é'));

        assert!(tool_result_text(&json!({}), 10).is_err());
        assert!(tool_result_text(&json!({ "content": "x" }), 10).is_err());
    }

    #[test]
    fn sse_events_other_than_message_are_skipped() {
        let data = br#"{"jsonrpc":"2.0","id":1,"result":{"content":[]}}"#;
        assert!(
            sse_event_response(Some(&Bytes::from_static(b"ping")), data, 1, "x")
                .unwrap()
                .is_none()
        );
        assert!(
            sse_event_response(None, b": keep-alive", 1, "x")
                .unwrap()
                .is_none()
        );
        assert_eq!(
            sse_event_response(Some(&Bytes::from_static(b"message")), data, 1, "x").unwrap(),
            Some(json!({ "content": [] }))
        );
        assert_eq!(
            media_type("Text/Event-Stream; charset=utf-8"),
            "text/event-stream"
        );
    }

    #[test]
    fn tool_result_text_redacted_scrubs_secrets_spanning_cap() {
        let secret = "sk_mcp_boundary_secret_12345678";
        let redactor = crate::safety::Redactor::new();
        redactor.add_global_secret(secret);
        let res = tool_result_text_redacted(
            &json!({ "content": [
                { "type": "text", "text": "prefix_012345678_" },
                { "type": "text", "text": format!("mid_{secret}_tail") }
            ]}),
            32,
            Some(&redactor),
        )
        .unwrap();
        assert!(res.truncated);
        assert!(res.content.len() <= 32, "{}", res.content);
        assert!(!res.content.contains("sk_mcp_"), "{}", res.content);
        assert_eq!(
            res.content,
            format!("prefix_012345678_\nmid_{}", crate::safety::REDACTED)
        );
    }
}

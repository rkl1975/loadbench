use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Duration;

use bytes::Bytes;
use http::header::{ACCEPT, CONTENT_TYPE};
use http::{HeaderMap, HeaderName, HeaderValue, Method, StatusCode, Uri};
use serde_json::{Value, json};

use super::super::ProtocolConnector;
use super::sse_rpc::{
    METHOD_TOOLS_CALL, McpClientError, McpToolResult, find_response, media_type, read_capped,
    read_sse_response, tool_result_text_redacted,
};
use crate::config::tool_handlers::{
    MCP_PROTOCOL_VERSION_HEADER, MCP_SESSION_ID_HEADER, is_reserved_mcp_header,
};

/// MCP protocol revision offered in `initialize` (the server may negotiate another one).
pub const MCP_PROTOCOL_VERSION: &str = "2025-06-18";
/// Upper bound on the raw HTTP body read for one MCP response (JSON or SSE). The tool result
/// text extracted from it is further capped at the handler's `max_tool_result_bytes` (<= 64 KiB).
pub const MAX_MCP_RESPONSE_BYTES: usize = 256 * 1024;
const ACCEPT_BOTH: &str = "application/json, text/event-stream";
const METHOD_INITIALIZE: &str = "initialize";
const METHOD_INITIALIZED: &str = "notifications/initialized";

/// Session negotiated by `initialize`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct McpSession {
    /// `Mcp-Session-Id` assigned by the server (stateless servers assign none).
    pub session_id: Option<HeaderValue>,
    /// Protocol revision the server answered with.
    pub protocol_version: String,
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

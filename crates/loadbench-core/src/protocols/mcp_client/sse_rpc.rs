use std::time::Instant;

use bytes::{Bytes, BytesMut};
use http_body_util::BodyExt as _;
use serde_json::Value;
use thiserror::Error;

use super::super::ProtocolError;
use super::super::sse::SseFramer;
use crate::util::text::truncate_string_in_place;

pub(super) const METHOD_TOOLS_CALL: &str = "tools/call";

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

/// Lower-cased media type of a `Content-Type` value (parameters dropped).
pub(super) fn media_type(raw: &str) -> String {
    raw.split(';')
        .next()
        .unwrap_or("")
        .trim()
        .to_ascii_lowercase()
}

pub(super) async fn read_capped(
    mut body: hyper::body::Incoming,
    max_bytes: usize,
    method: &'static str,
) -> Result<Bytes, McpClientError> {
    let mut out = BytesMut::new();
    while let Some(frame) = body.frame().await {
        let frame = frame.map_err(|e| ProtocolError::Http(e.to_string()))?;
        if let Ok(data) = frame.into_data() {
            if out.len().saturating_add(data.len()) > max_bytes {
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
pub(super) async fn read_sse_response(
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
        read = read.saturating_add(data.len());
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

pub(super) fn sse_event_response(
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
pub(super) fn find_response(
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
#[cfg(test)]
pub(crate) fn tool_result_text(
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
    let truncated = truncate_string_in_place(&mut content, max_result_bytes);
    Ok(McpToolResult {
        content,
        is_error,
        truncated,
    })
}

//! Pure-Rust MCP client for `agentic_loop` tool handlers (M6 #179, `llm` feature).
//!
//! Speaks the MCP **Streamable HTTP** transport: every JSON-RPC 2.0 message is one `POST` to a
//! single static endpoint, sent with `Accept: application/json, text/event-stream`. The server
//! answers a request either with one `application/json` body or with a `text/event-stream`
//! whose events carry JSON-RPC messages; the client reads events (through the shared
//! [`SseFramer`](super::sse::SseFramer)) only until the response with its request id arrives, then
//! drops the stream.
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
//! Every request goes through the run's SSRF-pinned [`ProtocolConnector`](super::ProtocolConnector)
//! (`EffectivePolicy` host allowlist, canonical CIDR checks on every resolved address, DNS pinning,
//! `max_rps` and `max_in_flight`). Only `http://` / `https://` endpoints are accepted, redirects
//! are never followed, raw response bodies are bounded by [`MAX_MCP_RESPONSE_BYTES`], and nothing
//! here ever spawns a process: there is no `stdio` transport and no `rmcp` client.

mod client;
mod sse_rpc;

pub use crate::config::tool_handlers::{
    MCP_PROTOCOL_VERSION_HEADER, MCP_RESERVED_HEADERS, MCP_SESSION_ID_HEADER,
    is_reserved_mcp_header,
};
pub use client::{
    MAX_MCP_RESPONSE_BYTES, MCP_PROTOCOL_VERSION, McpClient, McpSession, parse_mcp_endpoint,
};
pub use sse_rpc::{McpClientError, McpToolResult, tool_result_text_redacted};

#[cfg(test)]
use {
    bytes::Bytes,
    http::{HeaderMap, HeaderValue},
    serde_json::json,
    sse_rpc::{find_response, media_type, sse_event_response, tool_result_text},
};

#[cfg(test)]
#[path = "mcp_client_tests.rs"]
mod tests;

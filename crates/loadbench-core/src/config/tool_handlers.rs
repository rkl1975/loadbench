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

mod templates;
mod validate;

pub use templates::{
    MAX_MCP_TOOL_NAME_LEN, MAX_TOOL_TIMEOUT_SECS, MAX_TOOL_URL_BYTES, MCP_PROTOCOL_VERSION_HEADER,
    MCP_RESERVED_HEADERS, MCP_SESSION_ID_HEADER, TOOL_HTTP_METHODS, ToolJsonTemplate,
    ToolTemplateError, ToolUrlTemplate, is_reserved_mcp_header, parse_static_grpc_target,
    valid_mcp_tool_name, validate_static_mcp_url,
};
pub(crate) use validate::{tool_handler_urls, validate_tool_handlers};

#[cfg(test)]
use super::types::AgenticLoopConfig;
#[cfg(test)]
use serde_json::{Map, Value};

#[cfg(test)]
#[path = "tool_handlers_tests.rs"]
mod tests;

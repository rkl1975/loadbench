//! `agentic_loop` tool dispatch (M6 #118, `llm` feature).
//!
//! [`CompiledToolHandlers`] is compiled once per step from `sse.agentic_loop.tool_handlers` and
//! shared by every VU. For each agent task the runner wraps it in a [`ToolDispatcher`], the
//! [`ToolExecutor`](super::agentic::ToolExecutor) the loop calls for every tool call the model
//! requests:
//!
//! - **`mock`** — sleeps for a latency sampled from a per-VU `StdRng` seeded with
//!   `seed` and the VU id (same `think_time` distribution syntax), then returns a static JSON
//!   result. No network I/O.
//! - **`http`** — renders the static-origin URL template (arguments percent-encoded with
//!   `NON_ALPHANUMERIC`) and the optional JSON body template, then sends the request through the
//!   run's SSRF-pinned [`ProtocolConnector`](crate::protocols::ProtocolConnector) (same
//!   `EffectivePolicy`, DNS pinning, `max_rps` and `max_in_flight` as every other dial). The
//!   response body is read up to `max_tool_result_bytes` (<= 64 KiB).
//! - **`grpc`**: a unary call through [`DynamicGrpcClient`](crate::protocols::DynamicGrpcClient)
//!   over the same connector, with descriptors from the spec-level `grpc` block (`proto_files` /
//!   `descriptor_set` / `reflection`, maintainer decision D9).
//! - **`mcp`** — a JSON-RPC 2.0 `tools/call` on a static MCP Streamable-HTTP endpoint through the
//!   pure-Rust [`McpClient`](crate::protocols::mcp_client::McpClient) (M6 #179) over the same
//!   connector; the `initialize` session is shared by every VU of the handler and the flattened
//!   result is cut to `max_tool_result_bytes` (<= 64 KiB) before it is appended to the
//!   conversation.
//!
//! Failures never abort the task: they are returned to the model as tool errors
//! (`is_error: true`) with a short JSON message, exactly like a real agent framework would.
//! Nothing here ever spawns a process (`stdio` handlers are rejected at validation).

mod dispatch;
mod grpc;
mod http;
mod mcp;
mod mock;

pub use dispatch::{CompiledToolHandlers, ToolDispatcher};
pub use mock::mock_vu_seed;

#[cfg(test)]
#[path = "tool_dispatch_tests.rs"]
mod tests;

//! Native `agentic_loop` execution (M6 #117, `llm` feature).
//!
//! [`run_agentic_loop`] runs one agent task for one VU:
//!
//! 1. Seed a bounded [`ConversationState`](crate::protocols::llm_conversation::ConversationState)
//!    from the step's first rendered request body.
//! 2. Send the conversation through the single LLM choke point
//!    ([`run_llm_call`](super::llm_exec::run_llm_call)): every turn is decoded, timestamped,
//!    and recorded in the run's LLM sink (telemetry / cost ledger) exactly like a single call.
//! 3. If the model finished with `finish_reason == "stop"`, the task completed. If it requested
//!    tool calls, execute at most `max_tool_calls_per_turn` of them through a
//!    [`ToolExecutor`], append the assistant turn and the (`<= 64 KiB`) results, bound the
//!    context to `max_context_tokens`, and send again — until `stop` or `max_turns` requests.
//!
//! Tool execution is pluggable: `sse.agentic_loop.tool_handlers` (mock / HTTP / gRPC, #118) are
//! dispatched by [`super::tool_dispatch::ToolDispatcher`] (#179 adds MCP). Steps without
//! `tool_handlers` use [`PlaceholderToolExecutor`], which answers every call immediately with a
//! deterministic JSON acknowledgement.

mod loop_exec;
mod stats;
mod types;

pub use loop_exec::run_agentic_loop;
pub use stats::{AgentTurnStats, AgenticRunStats, AgenticRunTotals, AgenticSummary};
pub use types::{
    AgenticRun, AgenticTermination, PlaceholderToolExecutor, ToolExecutor, ToolFuture,
    ToolInvocation, ToolOutput,
};

#[cfg(test)]
#[path = "agentic_tests.rs"]
mod tests;

//! LLM streaming (SSE) decoding for the `llm` Cargo feature (M6, ADR-0012).
//!
//! Provides, with zero tokenizer or C dependencies:
//!
//! * [`LlmProfile`] (re-exported from the config layer): `openai_chat | openai_responses |
//!   anthropic_messages | gemini_sse | custom_sse`.
//! * [`LlmDecoder`]: a per-stream, per-profile decoder turning one SSE `data:` payload into
//!   [`LlmEvent`]s (content / reasoning / tool-call deltas, `finish_reason`, `usage`).
//! * [`LlmAccumulator`]: records the exact arrival [`std::time::Instant`] of every token-bearing
//!   event, assembles tool calls and usage, and keeps a bounded copy of the assistant text.
//! * [`estimate_tokens`]: the deterministic `ceil(chars / 4)` fallback used when the server
//!   omits `usage` (aborted streams, local servers without `stream_options.include_usage`).
//! * [`LlmObserver`]: an [`super::sse::SseObserver`] that feeds the above from
//!   `run_sse_stream_observed`.
//! * [`LlmCallOutcome`]: the single result type every LLM request produces (see
//!   `engine::llm_exec::run_llm_call`, the one choke point all LLM traffic flows through).
//!
//! Finish reasons are normalised to the OpenAI vocabulary (`stop`, `length`, `tool_calls`,
//! `content_filter`) so distributions are comparable across providers; unknown provider values
//! are passed through lower-cased.

mod accumulator;
pub mod conversation;
mod decoder;
mod observer;
pub mod request;
pub mod tools;
mod types;

pub use crate::config::{LlmCustomPaths, LlmProfile};

pub use accumulator::{LlmAccumulator, LlmCallOutcome, TokenArrival, TokenEventKind, TokenSource};
pub use decoder::{LlmDecoder, normalize_finish_reason};
pub use observer::{LlmObserver, StreamEnd};
pub use types::{
    CompiledCustomPaths, LlmDecodeError, LlmEvent, LlmStreamSpec, LlmToolCall, LlmUsage,
    MAX_LLM_SSE_EVENT_BYTES, MAX_RETAINED_ARRIVALS, MAX_RETAINED_CONTENT_BYTES,
    MAX_TOOL_ARGUMENT_BYTES, MAX_TOOL_CALL_ID_BYTES, MAX_TOOL_CALLS, MAX_TOOL_NAME_BYTES,
    ToolCallDelta, estimate_tokens, estimate_tokens_from_chars,
};

#[cfg(test)]
#[path = "llm_tests.rs"]
mod tests;

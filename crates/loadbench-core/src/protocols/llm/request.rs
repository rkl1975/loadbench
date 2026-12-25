//! Provider request bodies and request-side token estimation for the `llm` feature (M6 #116).
//!
//! * [`build_request_body`] renders a valid streaming request body for each built-in
//!   [`LlmProfile`](super::LlmProfile) from provider-neutral [`LlmRequestParts`] (model, system
//!   prompt, ordered [`LlmMessage`]s, `max_tokens`, `temperature`, `tools[]`). The `sse.llm` preset
//!   (`feeders::llm_prompt`) renders through it once per VU iteration; the agentic loop (#117)
//!   can reuse it with a longer message history.
//! * [`LlmRequestEstimate`] inspects any LLM request body (rendered by the preset *or* written by
//!   hand in `sse.json`) and extracts the deterministic `ceil(chars / 4)` prompt-token estimate,
//!   the requested output cap (`max_tokens` and its per-provider spellings) and the model. The
//!   single LLM choke point (`engine::llm_exec::run_llm_call`) attaches it to every
//!   [`LlmCallOutcome`](super::LlmCallOutcome) so the input side has the same
//!   server-`usage`-else-estimate fallback as the output side.
//!
//! No tokenizer crates are used: the estimate counts Unicode scalar values.

mod builder;
mod estimate;
mod messages;

pub use builder::{LlmRequestParts, build_request_body};
pub use estimate::LlmRequestEstimate;
pub(crate) use estimate::text_chars;
pub use messages::{LlmMessage, LlmMessageToolCall, messages_field, render_messages};

#[cfg(test)]
#[path = "request_tests.rs"]
mod tests;

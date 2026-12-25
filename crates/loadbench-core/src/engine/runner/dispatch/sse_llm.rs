//! SSE and LLM (including agentic loop) step executor for `--smoke` and load iterations.

mod dispatch;
mod llm_sink;

pub(super) use dispatch::{execute_sse_step_iteration, execute_sse_step_smoke};

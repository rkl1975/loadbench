//! The single choke point every LLM request flows through (M6, `llm` feature).
//!
//! `kind: llm` specs, `sse.profile` steps (including inside `kind: mixed`), and every
//! `agentic_loop` turn (#117) call [`run_llm_call`]. Telemetry (#113), the cost ledger (#120)
//! and the agentic loop hook in here instead of at the call sites, so a request can never reach
//! an LLM endpoint without being decoded, timestamped and accounted.
//!
//! The transport itself is the existing SSRF-pinned, `EffectivePolicy`-enforced SSE client
//! ([`run_sse_stream_observed`](crate::protocols::run_sse_stream_observed)); this module adds the
//! provider decoder and the [`LlmCallOutcome`](crate::protocols::llm::LlmCallOutcome).
//!
//! # Cost ledger (#120)
//!
//! When the sink exposes a [`CostLedger`](crate::safety::CostLedger)
//! ([`LlmOutcomeSink::cost_ledger`]), every call runs the 3-phase nano-USD protocol here, so no
//! caller can bypass it:
//!
//! 1. **Reserve** `prompt_est * input + max_tokens * max(output, reasoning)` *before dialing*
//!    (`prompt_est` = prompt-field `char/4` estimate from
//!    [`LlmRequestEstimate::from_body`](crate::protocols::llm_request::LlmRequestEstimate::from_body),
//!    falling back to whole-body `char/4` when no prompt-bearing fields are recognized;
//!    `max_tokens` from the rendered body or the step's pre-flight fallback). A denied reservation
//!    sends nothing, marks the outcome `budget_refused` and calls [`LlmOutcomeSink::budget_exhausted`]
//!    (graceful stop, exit `2`).
//!    A call without a pre-flight [`LlmCostRule`](crate::safety::LlmCostRule) is refused whenever
//!    a cap is active.
//!    A reservation refused only because other calls' in-flight worst-case reservations fill
//!    the cap ([`BudgetExhausted::in_flight`](crate::safety::BudgetExhausted::in_flight)) does
//!    not trip the breaker: the call backs off and retries until those calls settle.
//! 2. **Reconcile** the server `usage`, refunding the unused reservation; `$0` only on HTTP `429`
//!    or a failure before response headers. A completed 2xx stream that reports no
//!    `completion_tokens` keeps its full output reservation (`max(char/4, max_tokens)` tokens at
//!    `max(output, reasoning)`), because hidden reasoning tokens are billed but never streamed.
//! 3. **Settle** aborted / timed-out / cancelled streams from the emitted `char/4` estimate.
//!
//! A step whose pre-flight rule classified it as loopback (`$0`, exempt from the MCP
//! `allow_external_llm` guardrail) is refused before dialing if the rendered request URI (after
//! templating and Rhai `before_request` hooks) points at a non-loopback host. That refusal sets
//! `outcome.policy_refused` (not `budget_refused`) and returns a stream error, so callers count
//! it as a failed request rather than a cost-cap stop.

mod budget;
mod executor;
mod sinks;

pub use budget::settle_cost_nano;
pub use executor::{LlmCall, run_llm_call};
pub use sinks::{
    BudgetedSink, LlmOutcomeSink, LlmRunStats, LlmRunTotals, NoopLlmSink, PhasedLlmSink,
};

#[cfg(test)]
#[path = "llm_exec_tests.rs"]
mod tests;

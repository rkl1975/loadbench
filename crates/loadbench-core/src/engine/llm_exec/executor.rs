//! Single choke-point executor for streaming LLM requests.

use crate::protocols::llm::{
    LlmCallOutcome, LlmObserver, LlmStreamSpec, StreamEnd, estimate_tokens,
    estimate_tokens_from_chars,
};
use crate::protocols::llm_request::LlmRequestEstimate;
use crate::protocols::sse::run_sse_stream_observed_with_loopback;
use crate::protocols::{ProtocolConnector, ProtocolError, SseConfig, SseStreamSummary};
use crate::safety::is_loopback_url;

use super::budget::{HeldBudget, ReserveError, reserve_waiting_for_in_flight, settle_cost_nano};
use super::sinks::LlmOutcomeSink;

/// Result of [`run_llm_call`]: the LLM-level outcome (always present, even on failure) and the
/// raw SSE transport result (so existing SSE histograms/checks keep working).
#[derive(Debug)]
pub struct LlmCall {
    pub outcome: LlmCallOutcome,
    pub stream: Result<SseStreamSummary, ProtocolError>,
}

/// Settles the reservation and records the outcome exactly once: on completion, or on drop if
/// the call future is cancelled mid-flight.
pub(super) struct CancelGuard<'a> {
    pub(super) observer: LlmObserver,
    pub(super) profile: crate::config::LlmProfile,
    pub(super) request: LlmRequestEstimate,
    pub(super) sink: &'a dyn LlmOutcomeSink,
    pub(super) budget: Option<HeldBudget<'a>>,
    pub(super) armed: bool,
}

impl CancelGuard<'_> {
    fn finish(&mut self, end: StreamEnd, policy_refused: bool) -> LlmCallOutcome {
        self.armed = false;
        let mut outcome = self.observer.outcome(self.profile, end);
        outcome.policy_refused = policy_refused;
        outcome.request = self.request.clone();
        if let Some(b) = self.budget.take() {
            outcome.cost_nano_usd = settle_cost_nano(b.rule, &outcome, b.prompt_est, b.max_tokens);
            if b.ledger.settle(b.reservation, outcome.cost_nano_usd) {
                self.sink.budget_exhausted();
            }
        }
        self.sink.record(&outcome);
        outcome
    }
}

impl Drop for CancelGuard<'_> {
    fn drop(&mut self) {
        if self.armed {
            let _ = self.finish(StreamEnd::Cancelled, false);
        }
    }
}

fn whole_body_estimate_tokens(body: &[u8]) -> u64 {
    std::str::from_utf8(body).map_or_else(
        |_| estimate_tokens_from_chars(body.len() as u64),
        estimate_tokens,
    )
}

/// Execute one LLM streaming request. **Every** LLM request in the engine goes through here.
///
/// Signature contract relied on by later stories:
/// `(connector, sse_cfg, vu_id, spec, sink) -> LlmCall { outcome, stream }`.
///
/// * If `sink.cost_ledger()` is `Some`, the call reserves its worst-case cost first; when the
///   reservation is denied nothing is dialed, `outcome.budget_refused` is set, `stream` is an
///   error, and `sink.budget_exhausted()` is called. The settled cost is `outcome.cost_nano_usd`.
/// * `sink.record(&outcome)` is called exactly once: before returning, or from a drop guard
///   with `outcome.cancelled = true` if the future is dropped (run stop, graceful-stop deadline).
/// * `outcome.status/headers_received` are set as soon as response headers arrive.
/// * A request timeout yields `outcome.timed_out`; any other failure after headers yields
///   `outcome.aborted`; both keep the partial `emitted_chars`/`usage` seen so far so the cost
///   ledger can settle the call.
/// * HTTP 429 sets `outcome.rate_limited` (+ `retry_after`).
/// * `outcome.request` ([`LlmRequestEstimate`]) is derived from `sse_cfg.body` before dialing:
///   the `ceil(chars / 4)` prompt estimate, the requested `max_tokens` and the model.
pub async fn run_llm_call(
    connector: &ProtocolConnector,
    sse_cfg: &SseConfig,
    vu_id: u64,
    spec: &LlmStreamSpec,
    sink: &dyn LlmOutcomeSink,
) -> LlmCall {
    // A `$0` loopback rule must never price a call that (after templating / Rhai hooks) dials a
    // non-loopback host: refuse before dialing (fail closed).
    if let Some(rule) = spec.cost_rule()
        && rule.loopback
        && !is_loopback_url(&sse_cfg.uri.to_string())
    {
        // Not a cost-cap refusal: callers must count this as a failed request (transport-error
        // class, `http_req_failed`, error ring), never as a graceful budget stop.
        let mut outcome = LlmCallOutcome::empty(spec.profile);
        outcome.policy_refused = true;
        sink.record(&outcome);
        return LlmCall {
            outcome,
            stream: Err(ProtocolError::Http(format!(
                "LLM step was priced as loopback ($0) but the rendered request targets \
                 non-loopback host '{}'; refusing to dial",
                sse_cfg.uri.host().unwrap_or("<none>")
            ))),
        };
    }
    let body = sse_cfg.body.as_deref();
    let request = LlmRequestEstimate::from_body(spec.profile, sse_cfg.uri.path(), body);
    let budget = match sink.cost_ledger() {
        None => {
            if sink.stop_requested() {
                let mut outcome = LlmCallOutcome::empty(spec.profile);
                outcome.request = request;
                outcome.cancelled = true;
                sink.record(&outcome);
                return LlmCall {
                    outcome,
                    stream: Err(ProtocolError::Http(
                        "LLM call skipped: graceful stop requested".into(),
                    )),
                };
            }
            None
        }
        Some(ledger) => {
            let rule = spec.cost_rule();
            let prompt_est = if request.estimated_prompt_tokens > 0 {
                request.estimated_prompt_tokens
            } else {
                body.map_or(0, whole_body_estimate_tokens)
            };
            let max_tokens = rule.map_or(0, |r| r.max_tokens_for(body));
            // Unpriced calls are refused (fail closed) whenever a cap is active.
            let amount = match rule {
                Some(r) => r.pricing.reservation_nano(prompt_est, max_tokens),
                None if ledger.cap().is_some() => u64::MAX,
                None => 0,
            };
            match reserve_waiting_for_in_flight(ledger, amount, sink).await {
                Ok(reservation) => Some(HeldBudget {
                    ledger,
                    reservation,
                    rule,
                    prompt_est,
                    max_tokens,
                }),
                Err(ReserveError::Budget(denied)) => {
                    let mut outcome = LlmCallOutcome::empty(spec.profile);
                    outcome.request = request;
                    outcome.budget_refused = true;
                    sink.record(&outcome);
                    sink.budget_exhausted();
                    return LlmCall {
                        outcome,
                        stream: Err(ProtocolError::Http(denied.to_string())),
                    };
                }
                Err(ReserveError::Stopped) => {
                    let mut outcome = LlmCallOutcome::empty(spec.profile);
                    outcome.request = request;
                    outcome.cancelled = true;
                    sink.record(&outcome);
                    return LlmCall {
                        outcome,
                        stream: Err(ProtocolError::Http(
                            "LLM call skipped: graceful stop requested".into(),
                        )),
                    };
                }
            }
        }
    };
    let mut guard = CancelGuard {
        observer: LlmObserver::new(spec),
        profile: spec.profile,
        request,
        sink,
        budget,
        armed: true,
    };
    if let Some(body) = &sse_cfg.body {
        guard.observer.set_request_body(body);
    }
    let require_loopback = spec.cost_rule().is_some_and(|r| r.loopback);
    let stream = run_sse_stream_observed_with_loopback(
        connector,
        sse_cfg,
        vu_id,
        &mut guard.observer,
        require_loopback,
    )
    .await;
    let policy_refused = matches!(stream, Err(ProtocolError::LoopbackRequired { .. }));
    let end = match &stream {
        Ok(_) => StreamEnd::Completed,
        Err(ProtocolError::Timeout { .. }) => StreamEnd::TimedOut,
        Err(_) => StreamEnd::Failed,
    };
    let outcome = guard.finish(end, policy_refused);
    LlmCall { outcome, stream }
}

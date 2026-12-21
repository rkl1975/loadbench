//! The single choke point every LLM request flows through (M6, `llm` feature).
//!
//! `kind: llm` specs, `sse.profile` steps (including inside `kind: mixed`), and every
//! `agentic_loop` turn (#117) call [`run_llm_call`]. Telemetry (#113), the cost ledger (#120)
//! and the agentic loop hook in here instead of at the call sites, so a request can never reach
//! an LLM endpoint without being decoded, timestamped and accounted.
//!
//! The transport itself is the existing SSRF-pinned, `EffectivePolicy`-enforced SSE client
//! ([`run_sse_stream_observed`]); this module adds the provider decoder and the
//! [`LlmCallOutcome`].
//!
//! # Cost ledger (#120)
//!
//! When the sink exposes a [`CostLedger`] ([`LlmOutcomeSink::cost_ledger`]), every call runs the
//! 3-phase nano-USD protocol here, so no caller can bypass it:
//!
//! 1. **Reserve** `prompt_est * input + max_tokens * max(output, reasoning)` *before dialing*
//!    (`prompt_est` = prompt-field `char/4` estimate from [`LlmRequestEstimate::from_body`],
//!    falling back to whole-body `char/4` when no prompt-bearing fields are recognized;
//!    `max_tokens` from the rendered body or the step's pre-flight fallback). A denied reservation
//!    sends nothing, marks the outcome `budget_refused` and calls [`LlmOutcomeSink::budget_exhausted`]
//!    (graceful stop, exit `2`).
//!    A call without a pre-flight [`LlmCostRule`] is refused whenever a cap is active.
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

use std::sync::atomic::{AtomicU64, Ordering};

use crate::protocols::llm::{
    LlmCallOutcome, LlmObserver, LlmStreamSpec, StreamEnd, estimate_tokens,
    estimate_tokens_from_chars,
};
use crate::protocols::llm_request::LlmRequestEstimate;
use crate::protocols::{
    ProtocolConnector, ProtocolError, SseConfig, SseStreamSummary, run_sse_stream_observed,
};
use crate::safety::cost::ChargedTokens;
use crate::safety::{BudgetExhausted, CostLedger, CostReservation, LlmCostRule, is_loopback_url};

/// Receives every [`LlmCallOutcome`] produced by [`run_llm_call`], exactly once per call.
///
/// Telemetry (#113) and the cost ledger (#120) implement this (or are folded into the runner's
/// sink) instead of instrumenting call sites.
pub trait LlmOutcomeSink: Send + Sync {
    /// Called once per LLM request, including retried attempts, cancelled calls and calls the
    /// cost ledger refused before dialing (`outcome.budget_refused`).
    fn record(&self, outcome: &LlmCallOutcome);

    /// Cost ledger every call must reserve against (#120). Default: no budget accounting.
    fn cost_ledger(&self) -> Option<&CostLedger> {
        None
    }

    /// Called when the cost ledger trips (reservation denied, or settled spend reached the cap).
    /// The runner triggers a graceful stop here (exit `2`).
    fn budget_exhausted(&self) {}

    /// Returns `true` once a graceful or hard stop has been requested for the run.
    fn stop_requested(&self) -> bool {
        false
    }

    /// Optional shutdown stage watch (`>= 1` means graceful stop requested).
    fn stop_watch(&self) -> Option<tokio::sync::watch::Receiver<u8>> {
        None
    }

    /// Optional secret-value redactor applied before appending tool outputs to `ConversationState`.
    fn redactor(&self) -> Option<&crate::safety::Redactor> {
        None
    }
}

/// Wraps a sink with a [`CostLedger`] and a trip callback (the runner's graceful stop).
pub struct BudgetedSink<'a> {
    pub inner: &'a dyn LlmOutcomeSink,
    pub ledger: &'a CostLedger,
    pub on_exhausted: &'a (dyn Fn() + Send + Sync),
}

impl LlmOutcomeSink for BudgetedSink<'_> {
    fn record(&self, outcome: &LlmCallOutcome) {
        self.inner.record(outcome);
    }

    fn cost_ledger(&self) -> Option<&CostLedger> {
        Some(self.ledger)
    }

    fn budget_exhausted(&self) {
        (self.on_exhausted)();
        self.inner.budget_exhausted();
    }

    fn stop_requested(&self) -> bool {
        self.inner.stop_requested()
    }

    fn stop_watch(&self) -> Option<tokio::sync::watch::Receiver<u8>> {
        self.inner.stop_watch()
    }

    fn redactor(&self) -> Option<&crate::safety::Redactor> {
        self.inner.redactor()
    }
}

/// Reconciled cost of one finished (or abandoned) call in nano-USD (ledger phases 2 and 3).
///
/// * `$0` for HTTP `429` and for failures before response headers, or without a cost rule.
/// * Aborted / timed-out / cancelled streams: prompt (server value else `prompt_est`) plus
///   `max(char/4 of emitted text, reported completion)` output tokens at `max(output, reasoning)`.
/// * Completed 2xx streams without server `completion_tokens`: `max(char/4, max_tokens)` output
///   tokens at `max(output, reasoning)` (the full output reservation), since hidden reasoning
///   tokens are billed by the provider but never streamed.
/// * Other completed streams: server `usage`, with `prompt_est` / `char/4` fallbacks per field.
#[must_use]
pub fn settle_cost_nano(
    rule: Option<&LlmCostRule>,
    o: &LlmCallOutcome,
    prompt_est: u64,
    max_tokens: u64,
) -> u64 {
    let Some(rule) = rule else {
        return 0;
    };
    if o.rate_limited || !o.headers_received {
        return 0;
    }
    let usage = o.usage.unwrap_or_default();
    let prompt = usage.prompt_tokens.unwrap_or(prompt_est);
    let cached = usage.cached_tokens.unwrap_or(0);
    if o.aborted || o.timed_out || o.cancelled {
        let out =
            estimate_tokens_from_chars(o.emitted_chars).max(usage.completion_tokens.unwrap_or(0));
        return rule.pricing.aborted_cost_nano(prompt, cached, out);
    }
    if usage.completion_tokens.is_none() && o.status.is_some_and(|s| (200..300).contains(&s)) {
        let out = o.estimated_output_tokens.max(max_tokens);
        return rule.pricing.aborted_cost_nano(prompt, cached, out);
    }
    rule.pricing.cost_nano(ChargedTokens {
        prompt,
        cached,
        completion: usage.completion_tokens.unwrap_or(o.estimated_output_tokens),
        reasoning: usage.reasoning_tokens.unwrap_or(0),
    })
}

/// Sink that discards outcomes (for callers that only want the returned [`LlmCall`]).
#[derive(Debug, Clone, Copy, Default)]
pub struct NoopLlmSink;

impl LlmOutcomeSink for NoopLlmSink {
    fn record(&self, _outcome: &LlmCallOutcome) {}
}

/// Result of [`run_llm_call`]: the LLM-level outcome (always present, even on failure) and the
/// raw SSE transport result (so existing SSE histograms/checks keep working).
#[derive(Debug)]
pub struct LlmCall {
    pub outcome: LlmCallOutcome,
    pub stream: Result<SseStreamSummary, ProtocolError>,
}

/// Reservation held by an in-flight call until it is settled.
struct HeldBudget<'a> {
    ledger: &'a CostLedger,
    reservation: CostReservation,
    rule: Option<&'a LlmCostRule>,
    prompt_est: u64,
    /// Output-token limit the reservation was sized with.
    max_tokens: u64,
}

/// Settles the reservation and records the outcome exactly once — on completion, or on drop if
/// the call future is cancelled mid-flight.
struct CancelGuard<'a> {
    observer: LlmObserver,
    profile: crate::config::LlmProfile,
    request: LlmRequestEstimate,
    sink: &'a dyn LlmOutcomeSink,
    budget: Option<HeldBudget<'a>>,
    armed: bool,
}

impl CancelGuard<'_> {
    fn finish(&mut self, end: StreamEnd) -> LlmCallOutcome {
        self.armed = false;
        let mut outcome = self.observer.outcome(self.profile, end);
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
            let _ = self.finish(StreamEnd::Cancelled);
        }
    }
}

fn whole_body_estimate_tokens(body: &[u8]) -> u64 {
    std::str::from_utf8(body).map_or_else(
        |_| estimate_tokens_from_chars(body.len() as u64),
        estimate_tokens,
    )
}

enum ReserveError {
    Budget(BudgetExhausted),
    Stopped,
}

async fn wait_for_stop_watch(rx: &mut tokio::sync::watch::Receiver<u8>) {
    while *rx.borrow() == 0 {
        if rx.changed().await.is_err() {
            std::future::pending::<()>().await;
        }
    }
}

/// Reserve `amount`, backing off while only other calls' in-flight reservations block it
/// ([`BudgetExhausted::in_flight`]). Returns the first non-retryable refusal (breaker tripped)
/// or [`ReserveError::Stopped`] if graceful stop is requested while waiting.
async fn reserve_waiting_for_in_flight(
    ledger: &CostLedger,
    amount: u64,
    sink: &dyn LlmOutcomeSink,
) -> Result<CostReservation, ReserveError> {
    let mut backoff = std::time::Duration::from_millis(2);
    let mut stop_rx = sink.stop_watch();
    loop {
        if sink.stop_requested() {
            if ledger.is_tripped() {
                return ledger.reserve(amount).map_err(ReserveError::Budget);
            }
            return Err(ReserveError::Stopped);
        }
        match ledger.reserve(amount) {
            Ok(r) => return Ok(r),
            Err(e) if e.in_flight => {
                if sink.stop_requested() {
                    if ledger.is_tripped() {
                        return ledger.reserve(amount).map_err(ReserveError::Budget);
                    }
                    return Err(ReserveError::Stopped);
                }
                match stop_rx.as_mut() {
                    Some(rx) => {
                        tokio::select! {
                            biased;
                            _ = wait_for_stop_watch(rx) => {
                                if ledger.is_tripped() {
                                    return ledger.reserve(amount).map_err(ReserveError::Budget);
                                }
                                return Err(ReserveError::Stopped);
                            }
                            () = tokio::time::sleep(backoff) => {}
                        }
                    }
                    None => tokio::time::sleep(backoff).await,
                }
                backoff = (backoff * 2).min(std::time::Duration::from_millis(50));
            }
            Err(e) => return Err(ReserveError::Budget(e)),
        }
    }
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
    let stream = run_sse_stream_observed(connector, sse_cfg, vu_id, &mut guard.observer).await;
    let end = match &stream {
        Ok(_) => StreamEnd::Completed,
        Err(ProtocolError::Timeout { .. }) => StreamEnd::TimedOut,
        Err(_) => StreamEnd::Failed,
    };
    let outcome = guard.finish(end);
    LlmCall { outcome, stream }
}

/// Sink adapter that records counters for every call but latency distributions only when the
/// dispatching phase records metrics (warmup phases set `record_metrics: false`).
#[derive(Debug, Clone, Copy)]
pub struct PhasedLlmSink<'a> {
    pub stats: &'a LlmRunStats,
    pub record_distributions: bool,
}

impl LlmOutcomeSink for PhasedLlmSink<'_> {
    fn record(&self, outcome: &LlmCallOutcome) {
        self.stats.record_phased(outcome, self.record_distributions);
    }

    fn redactor(&self) -> Option<&crate::safety::Redactor> {
        self.stats.redactor()
    }
}

/// Run-wide LLM counters, updated once per [`LlmCallOutcome`] (including retried attempts).
///
/// #113 adds the latency histograms / `finish_reason` / tool-call validity in
/// [`LlmTelemetry`](crate::metrics::LlmTelemetry); #120 adds the cost ledger.
#[derive(Debug, Default)]
pub struct LlmRunStats {
    pub calls: AtomicU64,
    pub rate_limited: AtomicU64,
    pub timed_out: AtomicU64,
    pub aborted: AtomicU64,
    pub cancelled: AtomicU64,
    pub prompt_tokens: AtomicU64,
    pub completion_tokens: AtomicU64,
    pub cached_tokens: AtomicU64,
    pub reasoning_tokens: AtomicU64,
    /// Characters emitted by the model (content + reasoning + tool call text).
    pub emitted_chars: AtomicU64,
    /// Output tokens, server-reported where available else the char/4 estimate.
    pub output_tokens: AtomicU64,
    pub tool_calls: AtomicU64,
    /// Input tokens, server-reported where available else the request-body char/4 estimate.
    /// `429`s and pre-header failures add nothing ([`LlmCallOutcome::is_unbilled`]).
    pub input_tokens: AtomicU64,
    /// TTFT/ITL/TPOT/e2e histograms, `finish_reason` counts, tool-call validity, activity window.
    pub telemetry: crate::metrics::LlmTelemetry,
    /// Calls refused by the cost ledger before dialing (not counted in `calls`).
    pub budget_refused: AtomicU64,
    /// Calls refused by a safety policy before dialing (loopback-priced step rendered to a
    /// non-loopback host; not counted in `calls`).
    pub policy_refused: AtomicU64,
    /// Settled estimated cost, exact nano-USD.
    pub cost_nano_usd: AtomicU64,
}

/// Plain-value snapshot of [`LlmRunStats`].
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct LlmRunTotals {
    pub calls: u64,
    pub rate_limited: u64,
    pub timed_out: u64,
    pub aborted: u64,
    pub cancelled: u64,
    pub prompt_tokens: u64,
    pub completion_tokens: u64,
    pub cached_tokens: u64,
    pub reasoning_tokens: u64,
    pub input_tokens: u64,
    pub emitted_chars: u64,
    pub output_tokens: u64,
    pub tool_calls: u64,
    pub budget_refused: u64,
    pub policy_refused: u64,
    pub cost_nano_usd: u64,
}

impl LlmOutcomeSink for LlmRunStats {
    fn record(&self, o: &LlmCallOutcome) {
        LlmRunStats::record(self, o);
    }
}

impl LlmRunStats {
    /// Fold one outcome into the run totals (including latency distributions).
    pub fn record(&self, o: &LlmCallOutcome) {
        self.record_phased(o, true);
    }

    /// Fold one outcome into the run totals. Latency histograms (TTFT/ITL/TPOT/e2e) are only
    /// updated when `record_distributions` is set and the response was a 2xx; counters, token
    /// totals, `finish_reason`s, tool-call validity and the activity window always are.
    pub fn record_phased(&self, o: &LlmCallOutcome, record_distributions: bool) {
        if o.budget_refused {
            self.budget_refused.fetch_add(1, Ordering::Relaxed);
            return;
        }
        if o.policy_refused {
            self.policy_refused.fetch_add(1, Ordering::Relaxed);
            return;
        }
        self.calls.fetch_add(1, Ordering::Relaxed);
        self.cost_nano_usd
            .fetch_add(o.cost_nano_usd, Ordering::Relaxed);
        if o.rate_limited {
            self.rate_limited.fetch_add(1, Ordering::Relaxed);
        }
        if o.timed_out {
            self.timed_out.fetch_add(1, Ordering::Relaxed);
        }
        if o.aborted {
            self.aborted.fetch_add(1, Ordering::Relaxed);
        }
        if o.cancelled {
            self.cancelled.fetch_add(1, Ordering::Relaxed);
        }
        if let Some(u) = &o.usage {
            self.prompt_tokens
                .fetch_add(u.prompt_tokens.unwrap_or(0), Ordering::Relaxed);
            self.completion_tokens
                .fetch_add(u.completion_tokens.unwrap_or(0), Ordering::Relaxed);
            self.cached_tokens
                .fetch_add(u.cached_tokens.unwrap_or(0), Ordering::Relaxed);
            self.reasoning_tokens
                .fetch_add(u.reasoning_tokens.unwrap_or(0), Ordering::Relaxed);
        }
        self.emitted_chars
            .fetch_add(o.emitted_chars, Ordering::Relaxed);
        self.output_tokens
            .fetch_add(o.output_tokens().0, Ordering::Relaxed);
        self.tool_calls
            .fetch_add(o.tool_calls.len() as u64, Ordering::Relaxed);
        self.input_tokens
            .fetch_add(o.billable_input_tokens(), Ordering::Relaxed);

        let tel = &self.telemetry;
        if record_distributions && o.status.is_some_and(|s| (200..300).contains(&s)) {
            tel.record_timings(&o.timings());
        }
        if let Some(reason) = &o.finish_reason {
            tel.record_finish_reason(reason);
        }
        if !o.tool_calls.is_empty() {
            tel.record_tool_calls(o.tool_calls.len() as u64, o.tool_calls_valid);
        }
        if let Some(start) = o.request_start {
            let end = o
                .response_end
                .or_else(|| o.arrivals.last().map(|a| a.at))
                .unwrap_or(start);
            tel.extend_window(start, end);
        }
    }

    /// Run-level telemetry summary (counters + distributions + tokens/sec).
    #[must_use]
    pub fn summary(&self) -> crate::metrics::LlmTelemetrySummary {
        let t = self.snapshot();
        self.telemetry
            .summarize(crate::metrics::LlmTelemetrySummary {
                calls: t.calls,
                rate_limited: t.rate_limited,
                timed_out: t.timed_out,
                aborted: t.aborted,
                cancelled: t.cancelled,
                input_tokens: self.input_tokens.load(Ordering::Relaxed),
                output_tokens: t.output_tokens,
                cached_tokens: t.cached_tokens,
                reasoning_tokens: t.reasoning_tokens,
                ..Default::default()
            })
    }

    /// Current totals.
    #[must_use]
    pub fn snapshot(&self) -> LlmRunTotals {
        let g = |a: &AtomicU64| a.load(Ordering::Relaxed);
        LlmRunTotals {
            calls: g(&self.calls),
            rate_limited: g(&self.rate_limited),
            timed_out: g(&self.timed_out),
            aborted: g(&self.aborted),
            cancelled: g(&self.cancelled),
            prompt_tokens: g(&self.prompt_tokens),
            completion_tokens: g(&self.completion_tokens),
            cached_tokens: g(&self.cached_tokens),
            reasoning_tokens: g(&self.reasoning_tokens),
            input_tokens: g(&self.input_tokens),
            emitted_chars: g(&self.emitted_chars),
            output_tokens: g(&self.output_tokens),
            tool_calls: g(&self.tool_calls),
            budget_refused: g(&self.budget_refused),
            policy_refused: g(&self.policy_refused),
            cost_nano_usd: g(&self.cost_nano_usd),
        }
    }
}

#[cfg(test)]
#[path = "llm_exec_tests.rs"]
mod tests;

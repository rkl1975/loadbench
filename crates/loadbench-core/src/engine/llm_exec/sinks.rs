//! Outcome sinks and run-wide LLM counters/telemetry aggregation.

use std::sync::atomic::{AtomicU64, Ordering};

use crate::protocols::llm::LlmCallOutcome;
use crate::safety::CostLedger;

/// Receives every [`LlmCallOutcome`] produced by [`super::run_llm_call`], exactly once per call.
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

/// Sink that discards outcomes (for callers that only want the returned [`super::LlmCall`]).
#[derive(Debug, Clone, Copy, Default)]
pub struct NoopLlmSink;

impl LlmOutcomeSink for NoopLlmSink {
    fn record(&self, _outcome: &LlmCallOutcome) {}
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

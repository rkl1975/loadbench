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
//!    (`prompt_est` = `char/4` of the rendered body, `max_tokens` from the rendered body or the
//!    step's pre-flight fallback). A denied reservation sends nothing, marks the outcome
//!    `budget_refused` and calls [`LlmOutcomeSink::budget_exhausted`] (graceful stop, exit `2`).
//!    A call without a pre-flight [`LlmCostRule`] is refused whenever a cap is active.
//! 2. **Reconcile** the server `usage` (falling back to `char/4`), refunding the unused
//!    reservation; `$0` only on HTTP `429` or a failure before response headers.
//! 3. **Settle** aborted / timed-out / cancelled streams from the emitted `char/4` estimate.

use std::sync::atomic::{AtomicU64, Ordering};

use crate::protocols::llm::{
    LlmCallOutcome, LlmObserver, LlmStreamSpec, StreamEnd, estimate_tokens,
    estimate_tokens_from_chars,
};
use crate::protocols::{
    ProtocolConnector, ProtocolError, SseConfig, SseStreamSummary, run_sse_stream_observed,
};
use crate::safety::cost::ChargedTokens;
use crate::safety::{CostLedger, CostReservation, LlmCostRule};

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
}

/// Reconciled cost of one finished (or abandoned) call in nano-USD (ledger phases 2 and 3).
///
/// * `$0` for HTTP `429` and for failures before response headers, or without a cost rule.
/// * Aborted / timed-out / cancelled streams: prompt (server value else `prompt_est`) plus
///   `max(char/4 of emitted text, reported completion)` output tokens at `max(output, reasoning)`.
/// * Completed streams: server `usage`, with `prompt_est` / `char/4` fallbacks per field.
#[must_use]
pub fn settle_cost_nano(rule: Option<&LlmCostRule>, o: &LlmCallOutcome, prompt_est: u64) -> u64 {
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
}

/// Settles the reservation and records the outcome exactly once — on completion, or on drop if
/// the call future is cancelled mid-flight.
struct CancelGuard<'a> {
    observer: LlmObserver,
    profile: crate::config::LlmProfile,
    sink: &'a dyn LlmOutcomeSink,
    budget: Option<HeldBudget<'a>>,
    armed: bool,
}

impl CancelGuard<'_> {
    fn finish(&mut self, end: StreamEnd) -> LlmCallOutcome {
        self.armed = false;
        let mut outcome = self.observer.outcome(self.profile, end);
        if let Some(b) = self.budget.take() {
            outcome.cost_nano_usd = settle_cost_nano(b.rule, &outcome, b.prompt_est);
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
pub async fn run_llm_call(
    connector: &ProtocolConnector,
    sse_cfg: &SseConfig,
    vu_id: u64,
    spec: &LlmStreamSpec,
    sink: &dyn LlmOutcomeSink,
) -> LlmCall {
    let budget = match sink.cost_ledger() {
        None => None,
        Some(ledger) => {
            let rule = spec.cost_rule();
            let body = sse_cfg.body.as_deref();
            let prompt_est = body.map_or(0, |b| estimate_tokens(&String::from_utf8_lossy(b)));
            // Unpriced calls are refused (fail closed) whenever a cap is active.
            let amount = match rule {
                Some(r) => r.reservation_nano(prompt_est, body),
                None if ledger.cap().is_some() => u64::MAX,
                None => 0,
            };
            match ledger.reserve(amount) {
                Ok(reservation) => Some(HeldBudget {
                    ledger,
                    reservation,
                    rule,
                    prompt_est,
                }),
                Err(denied) => {
                    let mut outcome = LlmCallOutcome::empty(spec.profile);
                    outcome.budget_refused = true;
                    sink.record(&outcome);
                    sink.budget_exhausted();
                    return LlmCall {
                        outcome,
                        stream: Err(ProtocolError::Http(denied.to_string())),
                    };
                }
            }
        }
    };
    let mut guard = CancelGuard {
        observer: LlmObserver::new(spec),
        profile: spec.profile,
        sink,
        budget,
        armed: true,
    };
    let stream = run_sse_stream_observed(connector, sse_cfg, vu_id, &mut guard.observer).await;
    let end = match &stream {
        Ok(_) => StreamEnd::Completed,
        Err(ProtocolError::Timeout { .. }) => StreamEnd::TimedOut,
        Err(_) => StreamEnd::Failed,
    };
    let outcome = guard.finish(end);
    LlmCall { outcome, stream }
}

/// Run-wide LLM counters, updated once per [`LlmCallOutcome`] (including retried attempts).
///
/// This is the foundation aggregate; #113 adds latency histograms and #120 the cost ledger.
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
    /// Calls refused by the cost ledger before dialing (not counted in `calls`).
    pub budget_refused: AtomicU64,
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
    pub emitted_chars: u64,
    pub output_tokens: u64,
    pub tool_calls: u64,
    pub budget_refused: u64,
    pub cost_nano_usd: u64,
}

impl LlmOutcomeSink for LlmRunStats {
    fn record(&self, o: &LlmCallOutcome) {
        LlmRunStats::record(self, o);
    }
}

impl LlmRunStats {
    /// Fold one outcome into the run totals.
    pub fn record(&self, o: &LlmCallOutcome) {
        if o.budget_refused {
            self.budget_refused.fetch_add(1, Ordering::Relaxed);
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
            emitted_chars: g(&self.emitted_chars),
            output_tokens: g(&self.output_tokens),
            tool_calls: g(&self.tool_calls),
            budget_refused: g(&self.budget_refused),
            cost_nano_usd: g(&self.cost_nano_usd),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::LlmProfile;

    #[test]
    fn cancel_guard_records_once_only_when_armed() {
        let stats = LlmRunStats::default();
        let spec = LlmStreamSpec::new(LlmProfile::OpenaiChat, None).unwrap();
        drop(CancelGuard {
            observer: LlmObserver::new(&spec),
            profile: spec.profile,
            sink: &stats,
            budget: None,
            armed: true,
        });
        let t = stats.snapshot();
        assert_eq!((t.calls, t.cancelled, t.aborted), (1, 1, 0));
        drop(CancelGuard {
            observer: LlmObserver::new(&spec),
            profile: spec.profile,
            sink: &stats,
            budget: None,
            armed: false,
        });
        assert_eq!(stats.snapshot().calls, 1);
    }

    fn rule() -> LlmCostRule {
        LlmCostRule {
            model: Some("m".into()),
            // 1000 nano/token input, 100 cached, 2000 output, 5000 reasoning.
            pricing: crate::safety::ModelPricing {
                input_per_1m: 1_000_000_000,
                output_per_1m: 2_000_000_000,
                cached_per_1m: Some(100_000_000),
                reasoning_per_1m: Some(5_000_000_000),
            },
            loopback: false,
            fallback_max_tokens: 16,
        }
    }

    fn with_headers(status: u16) -> LlmCallOutcome {
        let mut o = LlmCallOutcome::empty(LlmProfile::OpenaiChat);
        o.status = Some(status);
        o.headers_received = true;
        o.rate_limited = status == 429;
        o
    }

    #[test]
    fn settle_reconciles_server_usage() {
        let mut o = with_headers(200);
        o.usage = Some(crate::protocols::llm::LlmUsage {
            prompt_tokens: Some(10),
            completion_tokens: Some(6),
            cached_tokens: Some(4),
            reasoning_tokens: Some(2),
        });
        // 6*1000 + 4*100 + 4*2000 + 2*5000
        assert_eq!(
            settle_cost_nano(Some(&rule()), &o, 999),
            6000 + 400 + 8000 + 10_000
        );
        // No usage: prompt estimate + char/4 completion estimate.
        let mut o = with_headers(200);
        o.emitted_chars = 9;
        o.estimated_output_tokens = 3;
        assert_eq!(settle_cost_nano(Some(&rule()), &o, 5), 5 * 1000 + 3 * 2000);
        // Without a rule nothing is charged.
        assert_eq!(settle_cost_nano(None, &o, 5), 0);
    }

    #[test]
    fn settle_is_free_only_for_429_and_pre_header_failures() {
        let mut o = with_headers(429);
        o.emitted_chars = 100;
        assert_eq!(settle_cost_nano(Some(&rule()), &o, 50), 0);
        let mut pre = LlmCallOutcome::empty(LlmProfile::OpenaiChat);
        pre.timed_out = true;
        assert_eq!(settle_cost_nano(Some(&rule()), &pre, 50), 0);
        // A 500 after headers still pays for the prompt.
        assert_eq!(
            settle_cost_nano(Some(&rule()), &with_headers(500), 50),
            50 * 1000
        );
    }

    #[test]
    fn settle_aborted_streams_from_emitted_chars() {
        for flag in 0..3 {
            let mut o = with_headers(200);
            match flag {
                0 => o.aborted = true,
                1 => o.timed_out = true,
                _ => o.cancelled = true,
            }
            o.emitted_chars = 10; // ceil(10/4) = 3 tokens at max(output, reasoning) = 5000
            assert_eq!(settle_cost_nano(Some(&rule()), &o, 7), 7 * 1000 + 3 * 5000);
            // A larger reported partial completion wins over the estimate.
            o.usage = Some(crate::protocols::llm::LlmUsage {
                completion_tokens: Some(5),
                ..Default::default()
            });
            assert_eq!(settle_cost_nano(Some(&rule()), &o, 7), 7 * 1000 + 5 * 5000);
        }
    }

    #[test]
    fn cancelled_call_settles_its_reservation_on_drop() {
        struct Sink {
            stats: LlmRunStats,
            ledger: CostLedger,
            exhausted: AtomicU64,
        }
        impl LlmOutcomeSink for Sink {
            fn record(&self, o: &LlmCallOutcome) {
                self.stats.record(o);
            }
            fn cost_ledger(&self) -> Option<&CostLedger> {
                Some(&self.ledger)
            }
            fn budget_exhausted(&self) {
                self.exhausted.fetch_add(1, Ordering::Relaxed);
            }
        }
        let sink = Sink {
            stats: LlmRunStats::default(),
            ledger: CostLedger::new(Some(1_000_000)),
            exhausted: AtomicU64::new(0),
        };
        let r = rule();
        let mut spec = LlmStreamSpec::new(LlmProfile::OpenaiChat, None).unwrap();
        spec.set_cost_rule(r.clone());
        let reservation = sink.ledger.reserve(500_000).unwrap();
        drop(CancelGuard {
            observer: LlmObserver::new(&spec),
            profile: spec.profile,
            sink: &sink,
            budget: Some(HeldBudget {
                ledger: &sink.ledger,
                reservation,
                rule: spec.cost_rule(),
                prompt_est: 3,
            }),
            armed: true,
        });
        // No headers arrived before cancellation: the reservation is fully refunded.
        let snap = sink.ledger.snapshot();
        assert_eq!(snap.reserved_nano_usd, 0);
        assert_eq!(snap.estimated_cost_nano_usd, 0);
        assert_eq!(snap.calls_settled, 1);
        let t = sink.stats.snapshot();
        assert_eq!((t.calls, t.cancelled, t.cost_nano_usd), (1, 1, 0));
        assert_eq!(sink.exhausted.load(Ordering::Relaxed), 0);

        let refused = LlmCallOutcome {
            budget_refused: true,
            ..LlmCallOutcome::empty(LlmProfile::OpenaiChat)
        };
        sink.stats.record(&refused);
        let t = sink.stats.snapshot();
        assert_eq!(
            (t.calls, t.budget_refused),
            (1, 1),
            "refusals are not calls"
        );
    }

    #[test]
    fn budgeted_sink_forwards_and_exposes_the_ledger() {
        let stats = LlmRunStats::default();
        let ledger = CostLedger::new(Some(5));
        let hits = AtomicU64::new(0);
        let cb = || {
            hits.fetch_add(1, Ordering::Relaxed);
        };
        let sink = BudgetedSink {
            inner: &stats,
            ledger: &ledger,
            on_exhausted: &cb,
        };
        assert_eq!(sink.cost_ledger().and_then(CostLedger::cap), Some(5));
        sink.budget_exhausted();
        sink.record(&LlmCallOutcome::empty(LlmProfile::OpenaiChat));
        assert_eq!(hits.load(Ordering::Relaxed), 1);
        assert_eq!(stats.snapshot().calls, 1);
        assert!(NoopLlmSink.cost_ledger().is_none());
    }

    #[test]
    fn stats_fold_usage_and_estimates() {
        let stats = LlmRunStats::default();
        let mut o = LlmCallOutcome::empty(LlmProfile::OpenaiChat);
        o.emitted_chars = 9;
        o.estimated_output_tokens = 3;
        o.rate_limited = true;
        LlmOutcomeSink::record(&stats, &o);
        let mut o2 = LlmCallOutcome::empty(LlmProfile::AnthropicMessages);
        o2.usage = Some(crate::protocols::llm::LlmUsage {
            prompt_tokens: Some(10),
            completion_tokens: Some(4),
            cached_tokens: Some(2),
            reasoning_tokens: Some(1),
        });
        stats.record(&o2);
        let t = stats.snapshot();
        assert_eq!(t.calls, 2);
        assert_eq!(t.rate_limited, 1);
        assert_eq!(t.output_tokens, 3 + 4);
        assert_eq!(
            (
                t.prompt_tokens,
                t.completion_tokens,
                t.cached_tokens,
                t.reasoning_tokens
            ),
            (10, 4, 2, 1)
        );
        assert_eq!(t.emitted_chars, 9);
        NoopLlmSink.record(&o2);
    }
}

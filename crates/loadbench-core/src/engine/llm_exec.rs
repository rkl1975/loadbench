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

use std::sync::atomic::{AtomicU64, Ordering};

use crate::protocols::llm::{LlmCallOutcome, LlmObserver, LlmStreamSpec, StreamEnd};
use crate::protocols::llm_request::LlmRequestEstimate;
use crate::protocols::{
    ProtocolConnector, ProtocolError, SseConfig, SseStreamSummary, run_sse_stream_observed,
};

/// Receives every [`LlmCallOutcome`] produced by [`run_llm_call`], exactly once per call.
///
/// Telemetry (#113) and the cost ledger (#120) implement this (or are folded into the runner's
/// sink) instead of instrumenting call sites.
pub trait LlmOutcomeSink: Send + Sync {
    /// Called once per LLM request, including retried attempts and cancelled calls.
    fn record(&self, outcome: &LlmCallOutcome);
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

/// Records the outcome on drop if the call future is cancelled mid-flight.
struct CancelGuard<'a> {
    observer: LlmObserver,
    profile: crate::config::LlmProfile,
    request: LlmRequestEstimate,
    sink: &'a dyn LlmOutcomeSink,
    armed: bool,
}

impl CancelGuard<'_> {
    fn outcome(&self, end: StreamEnd) -> LlmCallOutcome {
        let mut outcome = self.observer.outcome(self.profile, end);
        outcome.request = self.request.clone();
        outcome
    }
}

impl Drop for CancelGuard<'_> {
    fn drop(&mut self) {
        if self.armed {
            self.sink.record(&self.outcome(StreamEnd::Cancelled));
        }
    }
}

/// Execute one LLM streaming request. **Every** LLM request in the engine goes through here.
///
/// Signature contract relied on by later stories:
/// `(connector, sse_cfg, vu_id, spec, sink) -> LlmCall { outcome, stream }`.
///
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
    let mut guard = CancelGuard {
        observer: LlmObserver::new(spec),
        profile: spec.profile,
        request: LlmRequestEstimate::from_body(
            spec.profile,
            sse_cfg.uri.path(),
            sse_cfg.body.as_deref(),
        ),
        sink,
        armed: true,
    };
    if let Some(body) = &sse_cfg.body {
        guard.observer.set_request_body(body);
    }
    let stream = run_sse_stream_observed(connector, sse_cfg, vu_id, &mut guard.observer).await;
    guard.armed = false;
    let end = match &stream {
        Ok(_) => StreamEnd::Completed,
        Err(ProtocolError::Timeout { .. }) => StreamEnd::TimedOut,
        Err(_) => StreamEnd::Failed,
    };
    let outcome = guard.outcome(end);
    sink.record(&outcome);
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
        self.calls.fetch_add(1, Ordering::Relaxed);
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
            request: LlmRequestEstimate::default(),
            sink: &stats,
            armed: true,
        });
        let t = stats.snapshot();
        assert_eq!((t.calls, t.cancelled, t.aborted), (1, 1, 0));
        drop(CancelGuard {
            observer: LlmObserver::new(&spec),
            profile: spec.profile,
            request: LlmRequestEstimate::default(),
            sink: &stats,
            armed: false,
        });
        assert_eq!(stats.snapshot().calls, 1);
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

    #[test]
    fn phased_sink_skips_distributions_but_keeps_counters_and_summary() {
        use std::time::{Duration, Instant};

        use crate::protocols::llm::{TokenArrival, TokenEventKind};

        let stats = LlmRunStats::default();
        let t0 = Instant::now();
        let ms = Duration::from_millis;
        let mut o = LlmCallOutcome::empty(LlmProfile::OpenaiChat);
        o.status = Some(200);
        o.headers_received = true;
        o.request_start = Some(t0);
        o.response_end = Some(t0 + ms(1000));
        o.arrivals = [100, 120, 140]
            .iter()
            .map(|m| TokenArrival {
                at: t0 + ms(*m),
                kind: TokenEventKind::Content,
            })
            .collect();
        o.usage = Some(crate::protocols::llm::LlmUsage {
            prompt_tokens: Some(50),
            completion_tokens: Some(10),
            cached_tokens: Some(20),
            reasoning_tokens: None,
        });
        o.finish_reason = Some("stop".into());

        // Warmup: counters only.
        PhasedLlmSink {
            stats: &stats,
            record_distributions: false,
        }
        .record(&o);
        let s = stats.summary();
        assert_eq!(s.calls, 1);
        assert_eq!(s.ttft.samples, 0);
        assert_eq!(s.finish_reasons.get("stop"), Some(&1));

        // Measured phase: distributions too.
        PhasedLlmSink {
            stats: &stats,
            record_distributions: true,
        }
        .record(&o);
        // A 429 never contributes latency samples.
        let mut limited = LlmCallOutcome::empty(LlmProfile::OpenaiChat);
        limited.status = Some(429);
        limited.rate_limited = true;
        limited.request_start = Some(t0);
        stats.record(&limited);

        let s = stats.summary();
        assert_eq!((s.calls, s.rate_limited), (3, 1));
        assert_eq!(s.ttft.samples, 1);
        assert!((s.ttft.p50_ms - 100.0).abs() < 0.5);
        assert_eq!(s.itl.samples, 2);
        // (1000 - 100) / (10 - 1) = 100 ms
        assert!((s.tpot.p50_ms - 100.0).abs() < 0.5);
        assert!((s.e2e.p50_ms - 1000.0).abs() < 1.0);
        assert_eq!(
            (s.input_tokens, s.output_tokens, s.cached_tokens),
            (100, 20, 40)
        );
        assert!((s.window_secs - 1.0).abs() < 1e-9);
        assert!((s.output_tokens_per_sec - 20.0).abs() < 1e-9);
        assert!((s.input_tokens_per_sec - 100.0).abs() < 1e-9);
        assert!((s.cached_tokens_per_sec - 40.0).abs() < 1e-9);
        assert_eq!(s.finish_reasons.get("stop"), Some(&2));
    }

    #[test]
    fn rate_limited_and_pre_header_calls_add_no_input_tokens() {
        let stats = LlmRunStats::default();
        // A 429 whose request body would estimate to 25 input tokens: charged $0 (D6).
        let mut limited = LlmCallOutcome::empty(LlmProfile::OpenaiChat);
        limited.status = Some(429);
        limited.headers_received = true;
        limited.rate_limited = true;
        limited.estimated_input_tokens = 25;
        assert!(limited.is_unbilled());
        assert_eq!(limited.billable_input_tokens(), 0);
        stats.record(&limited);
        // Pre-header failure (connect refused, request timeout before headers): $0 too.
        let mut pre_header = LlmCallOutcome::empty(LlmProfile::OpenaiChat);
        pre_header.estimated_input_tokens = 25;
        assert!(pre_header.is_unbilled());
        stats.record(&pre_header);
        // A 2xx without server usage falls back to the request-body estimate.
        let mut ok = LlmCallOutcome::empty(LlmProfile::OpenaiChat);
        ok.status = Some(200);
        ok.headers_received = true;
        ok.estimated_input_tokens = 25;
        assert!(!ok.is_unbilled());
        assert_eq!(ok.billable_input_tokens(), 25);
        stats.record(&ok);
        let s = stats.summary();
        assert_eq!((s.calls, s.rate_limited, s.input_tokens), (3, 1, 25));
        assert_eq!(s.output_tokens, 0);
    }

    #[test]
    fn input_tokens_use_server_usage_else_request_estimate_for_answered_calls() {
        let stats = LlmRunStats::default();
        let request = LlmRequestEstimate::from_body(
            LlmProfile::OpenaiChat,
            "/v1/chat/completions",
            Some(br#"{"messages":[{"role":"user","content":"abcdefghij"}]}"#),
        );
        assert_eq!(request.estimated_prompt_tokens, 3, "ceil(10 / 4)");

        // Answered, no usage: estimate.
        let mut est = LlmCallOutcome::empty(LlmProfile::OpenaiChat);
        est.headers_received = true;
        est.status = Some(200);
        est.request = request.clone();
        assert_eq!(
            est.prompt_tokens(),
            (3, crate::protocols::llm::TokenSource::Estimated)
        );
        stats.record(&est);

        // Answered with usage: server value wins.
        let mut server = est.clone();
        server.usage = Some(crate::protocols::llm::LlmUsage {
            prompt_tokens: Some(40),
            ..Default::default()
        });
        assert_eq!(
            server.prompt_tokens(),
            (40, crate::protocols::llm::TokenSource::Server)
        );
        stats.record(&server);

        // 429 and never-answered calls consume no input.
        let mut limited = est.clone();
        limited.status = Some(429);
        limited.rate_limited = true;
        stats.record(&limited);
        let mut unanswered = LlmCallOutcome::empty(LlmProfile::OpenaiChat);
        unanswered.request = request;
        stats.record(&unanswered);

        let t = stats.snapshot();
        assert_eq!(t.calls, 4);
        assert_eq!(t.input_tokens, 3 + 40);
        assert_eq!(t.prompt_tokens, 40);
    }
}

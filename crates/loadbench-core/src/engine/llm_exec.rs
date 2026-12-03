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
    /// Input tokens of answered calls (2xx/4xx/5xx headers, not 429): server `prompt_tokens`
    /// where reported, else the request body's `char/4` estimate.
    pub input_tokens: AtomicU64,
    /// Characters emitted by the model (content + reasoning + tool call text).
    pub emitted_chars: AtomicU64,
    /// Output tokens, server-reported where available else the char/4 estimate.
    pub output_tokens: AtomicU64,
    pub tool_calls: AtomicU64,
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
    /// Fold one outcome into the run totals.
    pub fn record(&self, o: &LlmCallOutcome) {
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
        if o.headers_received && !o.rate_limited {
            self.input_tokens
                .fetch_add(o.prompt_tokens().0, Ordering::Relaxed);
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

//! LLM streaming telemetry (M6, #113): TTFT, ITL, TPOT, token throughput, `finish_reason`
//! counts, tool-call argument validity and the `llm_rate_limited` counter.
//!
//! The types in this module are compiled into every build so that run reports and the threshold
//! grammar can name the `llm_*` metrics unconditionally; they are only *populated* by builds with
//! the `llm` feature (via `engine::llm_exec::LlmRunStats`, fed by the single LLM choke point).
//!
//! All latencies are derived from the `hyper::body::Body::poll_frame()` arrival `Instant`s that
//! `protocols::sse::run_sse_stream_observed` stamps on every framed SSE event (ADR-0012 calls this
//! `SseFramer::poll_frame()`), never from JSON-decode time.

use std::collections::BTreeMap;
use std::sync::Mutex;
use std::time::{Duration, Instant};

use hdrhistogram::Histogram;
use serde::{Deserialize, Serialize};

use super::histogram::{HISTOGRAM_MAX_US, HISTOGRAM_MIN_US, new_u64_aggregate};
use crate::engine::LatencyStatsMs;

/// Maximum number of distinct `finish_reason` labels retained per run. Further distinct values
/// are folded into [`FINISH_REASON_OTHER`] so a misbehaving server cannot grow the map unbounded.
pub const MAX_FINISH_REASON_KEYS: usize = 16;

/// Label that absorbs distinct `finish_reason` values beyond [`MAX_FINISH_REASON_KEYS`].
pub const FINISH_REASON_OTHER: &str = "other";

/// Maximum byte length of a retained `finish_reason` label (longer values are folded into
/// [`FINISH_REASON_OTHER`]).
pub const MAX_FINISH_REASON_LEN: usize = 64;

/// Time per output token: `(e2e - ttft) / (output_tokens - 1)`.
///
/// Returns `None` when `output_tokens <= 1` (the first token is already covered by TTFT, so there
/// is no decode interval to divide) or when `e2e < ttft`.
#[must_use]
pub fn time_per_output_token(
    e2e: Duration,
    ttft: Duration,
    output_tokens: u64,
) -> Option<Duration> {
    if output_tokens <= 1 {
        return None;
    }
    let decode = e2e.checked_sub(ttft)?;
    let n = u32::try_from(output_tokens - 1).unwrap_or(u32::MAX);
    Some(decode / n)
}

/// Inter-token latencies: the gap between each pair of consecutive token-bearing arrivals.
///
/// Arrivals that share one network read (several deltas framed from the same `poll_frame()`
/// chunk) legitimately produce zero-length gaps.
#[must_use]
pub fn inter_token_latencies(arrivals: &[Instant]) -> Vec<Duration> {
    arrivals
        .windows(2)
        .map(|w| w[1].saturating_duration_since(w[0]))
        .collect()
}

/// `tokens / window` in tokens per second (`0.0` for an empty window).
#[must_use]
pub fn tokens_per_sec(tokens: u64, window: Duration) -> f64 {
    let secs = window.as_secs_f64();
    if secs > 0.0 {
        tokens as f64 / secs
    } else {
        0.0
    }
}

/// Timing derived from one LLM call (see `protocols::llm::LlmCallOutcome::timings`).
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct LlmCallTimings {
    /// Request start to the first non-empty content/reasoning delta.
    pub ttft: Option<Duration>,
    /// Gaps between consecutive token-bearing arrivals.
    pub itl: Vec<Duration>,
    /// `(e2e - ttft) / (output_tokens - 1)`, only for completed streams with `output_tokens > 1`.
    pub tpot: Option<Duration>,
    /// Request start to the end of the response stream (completed streams only).
    pub e2e: Option<Duration>,
}

/// Run-level LLM telemetry snapshot, embedded in `engine::RunSummary::llm` and rendered into
/// `RunReport.summary.metrics` by `loadbench run`.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
pub struct LlmTelemetrySummary {
    /// LLM requests made (including retried attempts and cancelled calls).
    pub calls: u64,
    /// HTTP 429 responses (decision D6: counted separately, charged `$0`).
    pub rate_limited: u64,
    pub timed_out: u64,
    pub aborted: u64,
    pub cancelled: u64,
    /// Input tokens: server `usage` where reported, else `ceil(request_body_chars / 4)`.
    /// `429` responses and pre-header failures contribute `0` (charged `$0`, D6).
    pub input_tokens: u64,
    /// Output tokens: server `usage` where reported, else `ceil(emitted_chars / 4)`.
    pub output_tokens: u64,
    /// Server-reported cached prompt tokens.
    pub cached_tokens: u64,
    /// Server-reported reasoning tokens.
    pub reasoning_tokens: u64,
    pub ttft: LatencyStatsMs,
    pub itl: LatencyStatsMs,
    pub tpot: LatencyStatsMs,
    pub e2e: LatencyStatsMs,
    /// Seconds between the first LLM request start and the last LLM response end.
    pub window_secs: f64,
    pub input_tokens_per_sec: f64,
    pub output_tokens_per_sec: f64,
    pub cached_tokens_per_sec: f64,
    /// Normalised `finish_reason` counts (bounded to [`MAX_FINISH_REASON_KEYS`] labels).
    pub finish_reasons: BTreeMap<String, u64>,
    /// Assembled tool calls observed.
    pub tool_calls_total: u64,
    /// Tool calls whose arguments parsed and validated against the declared JSON Schema.
    pub tool_calls_valid: u64,
}

impl LlmTelemetrySummary {
    /// `tool_calls_valid / tool_calls_total`, or `None` when no tool calls were observed.
    #[must_use]
    pub fn tool_call_valid_rate(&self) -> Option<f64> {
        (self.tool_calls_total > 0)
            .then_some(self.tool_calls_valid as f64 / self.tool_calls_total as f64)
    }

    /// Token throughput (tokens/sec) for `kind` (`input`, `output` or `cached`).
    #[must_use]
    pub fn tokens_per_sec(&self, kind: &str) -> Option<f64> {
        match kind.trim().to_ascii_lowercase().as_str() {
            "input" | "prompt" => Some(self.input_tokens_per_sec),
            "output" | "completion" => Some(self.output_tokens_per_sec),
            "cached" => Some(self.cached_tokens_per_sec),
            _ => None,
        }
    }
}

#[derive(Debug, Default)]
struct TelemetryInner {
    ttft: Option<Histogram<u64>>,
    itl: Option<Histogram<u64>>,
    tpot: Option<Histogram<u64>>,
    e2e: Option<Histogram<u64>>,
    finish_reasons: BTreeMap<String, u64>,
    tool_calls_total: u64,
    tool_calls_valid: u64,
    window_start: Option<Instant>,
    window_end: Option<Instant>,
}

fn record_hist(slot: &mut Option<Histogram<u64>>, d: Duration) {
    if slot.is_none() {
        *slot = new_u64_aggregate().ok();
    }
    if let Some(h) = slot {
        let us = u64::try_from(d.as_micros())
            .unwrap_or(u64::MAX)
            .clamp(HISTOGRAM_MIN_US, HISTOGRAM_MAX_US);
        let _ = h.record(us);
    }
}

fn stats(slot: Option<&Histogram<u64>>) -> LatencyStatsMs {
    slot.map_or_else(
        LatencyStatsMs::default,
        crate::engine::runner::latency_stats_from_hist,
    )
}

/// Thread-safe run-wide LLM latency histograms and distribution counters.
///
/// Token and outcome counters live in `engine::llm_exec::LlmRunStats` (atomics); this struct holds
/// everything that needs a lock (HDR histograms, the `finish_reason` map, the activity window).
#[derive(Debug, Default)]
pub struct LlmTelemetry {
    inner: Mutex<TelemetryInner>,
}

impl LlmTelemetry {
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    fn lock(&self) -> std::sync::MutexGuard<'_, TelemetryInner> {
        self.inner.lock().unwrap_or_else(|p| p.into_inner())
    }

    /// Record the latency distributions of one call.
    pub fn record_timings(&self, t: &LlmCallTimings) {
        let mut g = self.lock();
        if let Some(d) = t.ttft {
            record_hist(&mut g.ttft, d);
        }
        for d in &t.itl {
            record_hist(&mut g.itl, *d);
        }
        if let Some(d) = t.tpot {
            record_hist(&mut g.tpot, d);
        }
        if let Some(d) = t.e2e {
            record_hist(&mut g.e2e, d);
        }
    }

    /// Count one normalised `finish_reason` (bounded label set).
    ///
    /// The value is server-controlled and becomes a report / MCP metric name
    /// (`llm_finish_reason:<reason>`), so only `^[a-z0-9_.-]{1,64}$` labels are kept; anything
    /// else (spaces, punctuation, upper case, control characters, ...) is counted as
    /// [`FINISH_REASON_OTHER`] (review round 2: no free-text channel into the MCP client).
    pub fn record_finish_reason(&self, reason: &str) {
        let mut g = self.lock();
        let well_formed = !reason.is_empty()
            && reason.len() <= MAX_FINISH_REASON_LEN
            && reason.bytes().all(|b| {
                b.is_ascii_lowercase() || b.is_ascii_digit() || matches!(b, b'_' | b'.' | b'-')
            });
        let known = well_formed && g.finish_reasons.contains_key(reason);
        let key = if known || (well_formed && g.finish_reasons.len() < MAX_FINISH_REASON_KEYS) {
            reason
        } else {
            FINISH_REASON_OTHER
        };
        *g.finish_reasons.entry(key.to_string()).or_insert(0) += 1;
    }

    /// Count `total` assembled tool calls, `valid` of which passed argument validation.
    pub fn record_tool_calls(&self, total: u64, valid: u64) {
        let mut g = self.lock();
        g.tool_calls_total = g.tool_calls_total.saturating_add(total);
        g.tool_calls_valid = g.tool_calls_valid.saturating_add(valid.min(total));
    }

    /// Widen the LLM activity window used as the denominator of tokens/sec.
    pub fn extend_window(&self, start: Instant, end: Instant) {
        let mut g = self.lock();
        g.window_start = Some(g.window_start.map_or(start, |s| s.min(start)));
        g.window_end = Some(g.window_end.map_or(end, |e| e.max(end)));
    }

    /// Fill the distribution fields of `base` (whose counters/token totals are already set) and
    /// derive the tokens/sec rates.
    #[must_use]
    pub fn summarize(&self, mut base: LlmTelemetrySummary) -> LlmTelemetrySummary {
        let g = self.lock();
        base.ttft = stats(g.ttft.as_ref());
        base.itl = stats(g.itl.as_ref());
        base.tpot = stats(g.tpot.as_ref());
        base.e2e = stats(g.e2e.as_ref());
        base.finish_reasons = g.finish_reasons.clone();
        base.tool_calls_total = g.tool_calls_total;
        base.tool_calls_valid = g.tool_calls_valid;
        let window = match (g.window_start, g.window_end) {
            (Some(s), Some(e)) => e.saturating_duration_since(s),
            _ => Duration::ZERO,
        };
        base.window_secs = window.as_secs_f64();
        base.input_tokens_per_sec = tokens_per_sec(base.input_tokens, window);
        base.output_tokens_per_sec = tokens_per_sec(base.output_tokens, window);
        base.cached_tokens_per_sec = tokens_per_sec(base.cached_tokens, window);
        base
    }
}

#[cfg(test)]
#[path = "llm_tests.rs"]
mod tests;

//! Live snapshot, run summary, latency stats, threshold outcome, smoke trace, and dry-run types.

use std::collections::BTreeMap;

use serde::{Deserialize, Serialize};

use crate::engine::lifecycle::TeardownReport;
use crate::metrics::error_ring::ErrorRecord;

/// Outcome of [`ScenarioRunner::set_rate_override`](super::super::ScenarioRunner::set_rate_override) (M8 #173).
#[derive(Debug, Clone, Copy, PartialEq, Default, Serialize, Deserialize)]
pub struct RateOverrideOutcome {
    pub requested_rps: Option<f64>,
    pub applied_rps: Option<f64>,
    pub clamped: bool,
    pub rejected: bool,
}

/// Per-step latency quantiles for live views (M8 #173).
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
pub struct StepLatencySnapshot {
    pub scenario: String,
    pub step: String,
    pub count: u64,
    pub errors: u64,
    pub p50_ms: f64,
    pub p95_ms: f64,
    pub p99_ms: f64,
    pub max_ms: f64,
}

/// One already-redacted error-ring tail entry (no headers or bodies) for live views.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
pub struct ErrorTailEntry {
    pub timestamp_ms: u64,
    pub scenario: String,
    pub step: String,
    pub status: Option<u16>,
    pub error: String,
}

/// Distance of a circuit breaker / threshold from tripping, for live views.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
pub struct BreakerMargin {
    pub name: String,
    pub current: f64,
    pub limit: f64,
    pub margin: f64,
    pub tripped: bool,
}

/// Live metrics snapshot from a running or completed [`ScenarioRunner`](super::super::ScenarioRunner).
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct LiveMetricsSnapshot {
    pub http_reqs_total: u64,
    pub http_req_failed: u64,
    pub error_rate: f64,
    pub retries_total: u64,
    pub check_failures_total: u64,
    pub extract_failures_total: u64,
    pub policy_throttled_total: u64,
    pub completed_iterations: u64,
    pub p50_service_ms: f64,
    pub p95_service_ms: f64,
    pub p99_service_ms: f64,
    #[serde(default)]
    pub max_service_ms: f64,
    #[serde(default)]
    pub status_1xx: u64,
    #[serde(default)]
    pub status_2xx: u64,
    #[serde(default)]
    pub status_3xx: u64,
    #[serde(default)]
    pub status_4xx: u64,
    #[serde(default)]
    pub status_5xx: u64,
    #[serde(default)]
    pub status_transport_error: u64,
    #[serde(default)]
    pub in_flight_requests: u64,
    #[serde(default)]
    pub open_pool_connections: u64,
    pub max_rps: Option<u64>,
    pub aborted_by_circuit_breaker: bool,
    pub aborted_by_sigint: bool,
    #[serde(default)]
    pub elapsed_ms: u64,
    #[serde(default)]
    pub paused: bool,
    #[serde(default)]
    pub paused_total_ms: u64,
    #[serde(default)]
    pub rate_override_rps: Option<f64>,
    #[serde(default)]
    pub target_rps: Option<f64>,
    #[serde(default)]
    pub steps: Vec<StepLatencySnapshot>,
    /// Redacted error-ring tail (capped at 20 entries).
    #[serde(default)]
    pub recent_errors: Vec<ErrorTailEntry>,
    #[serde(default)]
    pub breaker_margins: Vec<BreakerMargin>,
}

/// Summary metrics produced by a [`ScenarioRunner`](super::super::ScenarioRunner) execution.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct RunSummary {
    pub http_reqs_total: u64,
    pub http_req_failed: u64,
    pub error_rate: f64,
    pub retries_total: u64,
    pub check_failures_total: u64,
    pub extract_failures_total: u64,
    pub policy_throttled_total: u64,
    pub dropped_iterations: u64,
    pub interrupted_iterations: u64,
    pub completed_iterations: u64,
    pub p50_service_ms: f64,
    pub p95_service_ms: f64,
    pub p99_service_ms: f64,
    pub p95_co_ms: f64,
    /// p99 open-loop dispatch lag in milliseconds (`IterationClock::dispatch_lag`), `0.0`
    /// for closed-loop executors.
    pub dispatch_lag_p99_ms: f64,
    pub aborted_by_circuit_breaker: bool,
    pub aborted_by_sigint: bool,
    pub feeder_exhausted_error: bool,
    pub teardown: TeardownSummary,
    pub errors: Vec<ErrorRecord>,
    /// LLM streaming telemetry (#113); `None` when the run made no LLM calls or the build lacks
    /// the `llm` feature.
    #[serde(default)]
    pub llm: Option<crate::metrics::LlmTelemetrySummary>,
    /// `agentic_loop` aggregate (`agent_turns`, `agent_task_success_rate`, tool-call counts);
    /// `None` when the run started no agent task (always `None` without the `llm` feature).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub agentic: Option<crate::metrics::AgenticSummary>,
    /// Estimated LLM spend and cost-cap state (#120); `None` without LLM steps or a cost cap.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub llm_cost: Option<crate::safety::LlmCostSummary>,
}

/// Genuine histogram-derived latency statistics in milliseconds.
#[derive(Debug, Clone, Copy, Default, PartialEq, Serialize, Deserialize)]
pub struct LatencyStatsMs {
    pub samples: u64,
    pub min_ms: f64,
    pub mean_ms: f64,
    pub p50_ms: f64,
    pub p90_ms: f64,
    pub p95_ms: f64,
    pub p99_ms: f64,
    pub p999_ms: f64,
    pub max_ms: f64,
}

impl LatencyStatsMs {
    /// Look up a quantile/aggregation value in milliseconds (e.g. `min`, `mean`, `p50`, `p90`, `p95`, `p99`, `p999`, `max`).
    #[must_use]
    pub fn quantile_ms(&self, quantile: &str) -> Option<f64> {
        match quantile.trim().to_ascii_lowercase().as_str() {
            "min" => Some(self.min_ms),
            "mean" | "avg" => Some(self.mean_ms),
            "p50" | "0.5" | "0.50" => Some(self.p50_ms),
            "p90" | "0.9" | "0.90" => Some(self.p90_ms),
            "p95" | "0.95" => Some(self.p95_ms),
            "p99" | "0.99" => Some(self.p99_ms),
            "p99.9" | "p999" | "0.999" => Some(self.p999_ms),
            "max" => Some(self.max_ms),
            _ => None,
        }
    }
}

/// Per-scenario execution counters and latency distributions.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
pub struct ScenarioRunStats {
    pub http_reqs_total: u64,
    pub http_req_failed: u64,
    pub error_rate: f64,
    pub service_latency: LatencyStatsMs,
    pub co_latency: LatencyStatsMs,
}

/// Evaluation result for a single threshold expression.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RunThresholdOutcome {
    pub expression: String,
    pub passed: bool,
    pub actual: Option<String>,
    pub message: Option<String>,
}

/// Extended run output pairing [`RunSummary`] with full histogram distributions,
/// per-scenario stats, and evaluated threshold outcomes.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DetailedRunSummary {
    pub summary: RunSummary,
    pub service_latency: LatencyStatsMs,
    pub co_latency: LatencyStatsMs,
    pub scenario_stats: BTreeMap<String, ScenarioRunStats>,
    pub thresholds_passed: bool,
    pub threshold_outcomes: Vec<RunThresholdOutcome>,
}

/// Serializable summary of `teardown` execution.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct TeardownSummary {
    pub attempted_steps: usize,
    pub succeeded_steps: usize,
    pub failed_steps: usize,
    pub timed_out: bool,
    pub hard_aborted: bool,
    pub errors: Vec<String>,
}

impl From<TeardownReport> for TeardownSummary {
    fn from(r: TeardownReport) -> Self {
        Self {
            attempted_steps: r.attempted_steps,
            succeeded_steps: r.succeeded_steps,
            failed_steps: r.failed_steps,
            timed_out: r.timed_out,
            hard_aborted: r.hard_aborted,
            errors: r.errors,
        }
    }
}

/// Redacted single-step trace produced by `loadbench run --smoke`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SmokeStepTrace {
    pub scenario: String,
    pub step: String,
    pub method: String,
    pub url: String,
    pub status: Option<u16>,
    pub duration_ms: f64,
    pub request_headers: Vec<(String, String)>,
    pub response_headers: Vec<(String, String)>,
    pub response_body_snippet: Option<String>,
    pub error: Option<String>,
}

/// Output of `loadbench run --smoke`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SmokeTrace {
    pub passed: bool,
    pub steps: Vec<SmokeStepTrace>,
}

/// Output of `loadbench run --dry-run`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DryRunSummary {
    pub target: String,
    pub scenarios: usize,
    pub phases: usize,
    pub feeders: BTreeMap<String, usize>,
    pub rendered_preview_urls: Vec<String>,
}

/// Maximum number of error-ring tail entries exposed in [`LiveMetricsSnapshot::recent_errors`].
pub const LIVE_ERROR_TAIL_CAP: usize = 20;
/// Maximum characters of a redacted error message exposed in a live error-tail entry.
pub const LIVE_ERROR_MESSAGE_MAX_CHARS: usize = 512;

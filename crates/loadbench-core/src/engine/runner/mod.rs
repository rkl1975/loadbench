//! Multi-scenario workload runner: weighted selection, `extract` chaining,
//! `think_time` distributions, per-VU cookie isolation, feeders, retries, and `abort_on`.

use std::sync::Arc;

use crate::config::Spec;
use crate::safety::EffectivePolicy;

mod dispatch;
mod error_rec;
mod feeders;
mod hooks;
mod init;
mod iteration;
mod metrics_rec;
mod orchestrator;
mod runtime;
mod schedule_util;
mod smoke;
mod snapshot;
mod taint_rec;
mod telemetry;
mod thresholds;
mod types;

#[cfg(test)]
mod tests;

#[cfg(feature = "scripting")]
pub use hooks::validate_spec_rhai_hooks;
#[cfg(feature = "wasm-hooks")]
pub use hooks::{validate_spec_wasm_hooks, validate_spec_wasm_hooks_with_preloaded};
pub use snapshot::latency_stats_from_hist;
pub use thresholds::{
    evaluate_run_thresholds, evaluate_run_thresholds_detailed, evaluate_thresholds_with_stats,
};
pub use types::{
    BreakerMargin, DEFAULT_ABORT_ON_MIN_SAMPLES, DetailedRunSummary, DryRunSummary, ErrorTailEntry,
    LIVE_ERROR_MESSAGE_MAX_CHARS, LIVE_ERROR_TAIL_CAP, LatencyStatsMs, LiveMetricsSnapshot,
    MAX_STEP_JUMPS_PER_ITERATION, RateOverrideOutcome, RunSummary, RunThresholdOutcome,
    RunnerError, RunnerOptions, ScenarioRunStats, SmokeStepTrace, SmokeTrace, StepLatencySnapshot,
    TeardownSummary, ThinkTime,
};

use runtime::RunnerRuntime;

/// End-to-end scenario runner coordinating `setup`, `auth`, `phases`, `teardown`, and metrics.
pub struct ScenarioRunner {
    spec: Spec,
    effective_policy: EffectivePolicy,
    runtime: Arc<RunnerRuntime>,
    sleep_zero_work_phases: bool,
}

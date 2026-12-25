//! Public and internal data types, errors, options, think-time distributions,
//! scenario selection, and circuit-breaker tracking for the workload runner.

mod compiled;
mod error;
mod options;
mod summary;

pub use compiled::ThinkTime;
pub(super) use compiled::{
    AbortOnTracker, CompiledScenario, CompiledScenarioStep, WeightedSelector,
};
pub use error::{DEFAULT_ABORT_ON_MIN_SAMPLES, MAX_STEP_JUMPS_PER_ITERATION, RunnerError};
pub use options::RunnerOptions;
pub use summary::{
    BreakerMargin, DetailedRunSummary, DryRunSummary, ErrorTailEntry, LIVE_ERROR_MESSAGE_MAX_CHARS,
    LIVE_ERROR_TAIL_CAP, LatencyStatsMs, LiveMetricsSnapshot, RateOverrideOutcome, RunSummary,
    RunThresholdOutcome, ScenarioRunStats, SmokeStepTrace, SmokeTrace, StepLatencySnapshot,
    TeardownSummary,
};

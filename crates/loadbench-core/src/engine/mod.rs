//! Workload execution engine: monotonic open-loop/closed-loop pacing, VU slot management, and bounded retry.

#[cfg(feature = "llm")]
pub mod agentic;
pub mod find_limit;
pub mod lifecycle;
#[cfg(feature = "llm")]
pub mod llm_exec;
pub mod pacer;
pub mod retry;
pub mod runner;
pub mod secret_files;
#[cfg(feature = "llm")]
pub mod tool_dispatch;

pub use lifecycle::{
    AuthRefresher, CompiledCheck, CompiledExtractor, CompiledStep, CompiledStepKind,
    LifecycleError, SharedVars, ShutdownSignal, TeardownReport,
    evaluate_compiled_checks_with_protocol, evaluate_compiled_grpc_checks, new_shared_vars,
    run_setup, run_teardown, start_auth_refresh,
};
pub use pacer::{
    ArrivalSchedule, DEFAULT_SHARD_COUNT, IterationClock, IterationContext, IterationReport,
    PacerConfig, PacerControl, PhaseSchedule, PhaseSummary, SHARD_THRESHOLD_RPS, StepSample,
    VuSlot, VuSlotPool, run_phase,
};
#[cfg(feature = "scripting")]
pub use runner::validate_spec_rhai_hooks;
pub use runner::{
    BreakerMargin, DetailedRunSummary, DryRunSummary, ErrorTailEntry, LatencyStatsMs,
    LiveMetricsSnapshot, MAX_STEP_JUMPS_PER_ITERATION, RateOverrideOutcome, RunSummary,
    RunThresholdOutcome, RunnerError, RunnerOptions, ScenarioRunStats, ScenarioRunner,
    SmokeStepTrace, SmokeTrace, StepLatencySnapshot, TeardownSummary, ThinkTime,
    evaluate_run_thresholds, evaluate_run_thresholds_detailed, evaluate_thresholds_with_stats,
};
#[cfg(feature = "wasm-hooks")]
pub use runner::{validate_spec_wasm_hooks, validate_spec_wasm_hooks_with_preloaded};

//! Adaptive AIMD + binary-search capacity probe controller for `loadbench find-limit`
//! (ADR-0013, #123/#125). Local [`ScenarioRunner`](crate::engine::runner::ScenarioRunner) only in M7.
//!
//! # Search algorithm
//!
//! Every probe runs the spec's scenarios at a fixed open-loop arrival rate (iterations/s) for
//! `warmup + step_duration` and is judged by [`evaluate_probe`]:
//! a probe **fails** if any spec threshold fails, or `dropped / scheduled > 1%`, or
//! `dispatch_lag_p99_ms > 50 ms` (ADR-0013 generator-health gate; `worker_cpu_pct` is not
//! populated and is ignored).
//!
//! 1. **Ramp (AIMD increase).** Starting at `start_rate`, the rate grows *multiplicatively*
//!    (×[`FindLimitConfig::growth_factor`], default 2) while p99 stays within
//!    [`LATENCY_INFLATION_RATIO`] (1.5×) of the first passing probe's p99 (and within
//!    [`LATENCY_INFLATION_MIN_DELTA_MS`] absolute). Once latency inflates past that the knee is near, so the ramp switches to *additive* increase with a
//!    fixed step of [`ADDITIVE_STEP_FRACTION`] (25%) of the rate at the switch. The ramp ends at
//!    the first failing probe (the AIMD "decrease": the search falls back to the last passing
//!    rate) or when the rate ceiling passes.
//! 2. **Bisection.** Probes `floor((lo + hi) / 2)` of `[last_passing, first_failing]`, with a
//!    cooldown pause before every probe, until `hi - lo <= max(1, precision × lo)`.
//!
//! # Cost caps (#125)
//!
//! * Every probe rate is clamped to `min(max_rate, policy_max_rps)` before it starts.
//! * At most `max_probes` probes run.
//! * Total wall time is bounded by `min(max_total_duration, policy_max_duration)`: a probe (and
//!   its preceding cooldown) is never started unless `elapsed + cooldown + warmup + step +
//!   overhead` fits in the remaining budget, where `overhead` is the largest overrun observed so
//!   far (initially [`FindLimitConfig::probe_overhead`]). Each probe also receives a hard
//!   `deadline` so a stalled probe is stopped by the executor.

mod runner_probe;
mod search;
mod types;

pub use runner_probe::{RunnerFuture, RunnerProbeExecutor, observation_from_details, probe_spec};
pub use search::{evaluate_probe, is_converged, ramp_next_rate, run_find_limit};
pub use types::{
    ADDITIVE_STEP_FRACTION, CeilingKind, DEFAULT_GROWTH_FACTOR, DEFAULT_MAX_DISPATCH_LAG_P99_MS,
    DEFAULT_MAX_DROPPED_RATIO, DEFAULT_PROBE_OVERHEAD, FailureClass, FindLimitConfig,
    FindLimitError, FindLimitOutcome, FindLimitStopReason, GeneratorHealthGate,
    LATENCY_INFLATION_MIN_DELTA_MS, LATENCY_INFLATION_RATIO, MIN_ACHIEVED_RATE_RATIO,
    ProbeExecutor, ProbeObservation, ProbeRecord, ProbeRequest, ProbeVerdict,
};

#[cfg(test)]
#[path = "find_limit_tests.rs"]
mod tests;

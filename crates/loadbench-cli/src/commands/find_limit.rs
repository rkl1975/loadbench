//! `loadbench find-limit` (#122, ADR-0013): discover the maximum sustainable arrival rate and
//! the latency knee of a target with an AIMD ramp + bisection over fixed-rate probes.
//!
//! The controller lives in [`loadbench_core::engine::find_limit`], the knee detection and
//! [`loadbench_report::CapacityReport`] construction in [`loadbench_report::capacity`]; this
//! command loads the spec and operator policy like `loadbench run`, wires a
//! [`loadbench_core::engine::find_limit::RunnerProbeExecutor`], and emits a normal `RunReport`
//! (built from the best probe) with `capacity` populated.
//!
//! Exit codes: `0` capacity found (any stop reason except `failed_at_start`/`aborted`),
//! `1` the start rate already fails, `2` aborted by a circuit breaker (`abort_on` / cost cap),
//! `3` config/usage, `4` runtime error, `130` interrupted by `SIGINT` (during a probe or a
//! cooldown; detected via `ShutdownSignal::sigint_triggered()`, never summary flags).

mod args;
mod executor;
mod run;

pub use args::FindLimitArgs;
pub use run::execute_find_limit;

#[cfg(test)]
#[path = "find_limit_tests.rs"]
mod tests;

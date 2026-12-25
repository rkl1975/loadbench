//! `loadbench coordinator` CLI entrypoint, workload derivation, and lifecycle helpers.

mod args;
mod bootstrap;
mod finalize;
mod spec_prepare;
mod spec_run;
mod wait_loop;

pub use args::CoordinatorArgs;
pub use bootstrap::execute_coordinator;

#[cfg(test)]
pub(super) use args::derive_cluster_workload;
#[cfg(test)]
pub(super) use finalize::{coordinator_exit_code, finalize_coordinator_outcome};
#[cfg(test)]
pub(super) use wait_loop::{
    CoordinatorLoopOutcome, MinWorkersWait, min_workers_wait_exit_code,
    run_coordinator_completion_loop, setup_or_auth_error_exit_code, shutdown_coordinator_server,
    wait_for_pruned_min_workers,
};

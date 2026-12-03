//! Warm-pool worker reuse: per-run state reset and the multi-run worker loop (M8 #176).

use std::sync::Arc;

use tokio::sync::watch;

use crate::grpc::{ConnectRetryConfig, WorkerRuntimeState, WorkerSessionOptions};
use crate::{ClusterError, EndpointSecurityConfig, WorkerPolicyCeiling};

/// ADR-0014 naming alias for [`WorkerRuntimeState`].
pub type WorkerRunState = WorkerRuntimeState;

/// What [`WorkerRuntimeState::reset`] released.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct WorkerResetReport {
    pub dropped_runner: bool,
    pub secrets_cleared: usize,
}

impl WorkerRuntimeState {
    /// Drop the active runner (and its `CostLedger` / `ShutdownSignal`), clear per-run
    /// flags / reasons, and wipe the secret store so the next run starts clean.
    pub async fn reset(&self) -> WorkerResetReport {
        todo!("M8 B6: WorkerRuntimeState::reset")
    }
}

/// Run up to `max_runs` worker sessions back-to-back, resetting state between runs.
/// Returns the number of completed runs.
#[allow(clippy::too_many_arguments)]
pub async fn run_warm_worker_loop(
    security: &EndpointSecurityConfig,
    worker_id: String,
    policy_ceiling: WorkerPolicyCeiling,
    runtime_state: Arc<WorkerRuntimeState>,
    external_shutdown: watch::Receiver<bool>,
    retry: ConnectRetryConfig,
    options: WorkerSessionOptions,
    max_runs: Option<u64>,
) -> Result<u64, ClusterError> {
    let _ = (
        security,
        worker_id,
        policy_ceiling,
        runtime_state,
        external_shutdown,
        retry,
        options,
        max_runs,
    );
    todo!("M8 B6: run_warm_worker_loop")
}

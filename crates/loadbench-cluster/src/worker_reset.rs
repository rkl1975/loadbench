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
        use std::sync::atomic::Ordering;
        // Release the runner first: this drops its CostLedger and ShutdownSignal so an
        // exhausted budget or tripped breaker cannot leak into the next run.
        let runner = self
            .active_runner
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .take();
        let dropped_runner = runner.is_some();
        drop(runner);
        for flag in [
            &self.partitioned,
            &self.local_abort_tripped,
            &self.aborted,
            &self.lease_expired,
            &self.run_completed,
            &self.pause_requested,
        ] {
            flag.store(false, Ordering::SeqCst);
        }
        for counter in [
            &self.effective_rate_per_sec,
            &self.effective_vus,
            &self.effective_max_in_flight,
            &self.effective_max_rps,
            &self.effective_connections,
            &self.global_vu_offset,
            &self.scheduled_start_at_unix_ms,
        ] {
            counter.store(0, Ordering::SeqCst);
        }
        // Pooled session token belongs to the finished session; the next registration mints one.
        *self
            .session_token
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner) = None;
        *self
            .stop_reason
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner) = None;
        *self
            .run_error
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner) = None;
        // Secret set, taints, shared vars and the redactor's global taints.
        // ProtoBundle descriptor caches are session-local and die with the session.
        let secrets_cleared = self.secret_store.clear();
        WorkerResetReport {
            dropped_runner,
            secrets_cleared,
        }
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
    let mut completed = 0u64;
    loop {
        if *external_shutdown.borrow() || max_runs.is_some_and(|m| completed >= m) {
            break;
        }
        let result = crate::grpc::run_worker_session_with_options(
            security,
            worker_id.clone(),
            policy_ceiling.clone(),
            Arc::clone(&runtime_state),
            external_shutdown.clone(),
            retry,
            options.clone(),
        )
        .await;
        let ran = runtime_state
            .run_completed
            .load(std::sync::atomic::Ordering::SeqCst);
        runtime_state.reset().await;
        result?;
        if ran {
            completed += 1;
        } else if !*external_shutdown.borrow() {
            // Session ended without a finished run (e.g. lease expiry): back off briefly.
            tokio::time::sleep(std::time::Duration::from_millis(100)).await;
        }
    }
    Ok(completed)
}

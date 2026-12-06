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
    /// WASM hook modules dropped from the run's [`WasmBundle`](crate::data_sync::WasmBundle).
    pub wasm_modules_cleared: usize,
}

impl WorkerRuntimeState {
    /// Drop the active runner (and its `CostLedger` / `ShutdownSignal`), clear per-run
    /// flags / reasons, and wipe the secret store so the next run starts clean.
    pub async fn reset(&self) -> WorkerResetReport {
        use std::sync::atomic::Ordering;
        // Release the runner first: this drops its CostLedger and ShutdownSignal so an
        // exhausted budget or tripped breaker cannot leak into the next run.
        // Bumping the run generation under the runner lock invalidates any older run task, so
        // a straggler can no longer install a runner or set `run_completed` after the reset.
        let runner = {
            let mut guard = self
                .active_runner
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            self.run_generation.fetch_add(1, Ordering::SeqCst);
            // Always acquire `active_runner` before `baseline_max_rps` (matching `install_runner`
            // and `set_rate_override`), and clear `rate_override_requested` atomically with taking
            // the runner so a stale override cannot carry into the next run.
            self.rate_override_requested.store(false, Ordering::SeqCst);
            *self
                .baseline_max_rps
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner) = None;
            guard.take()
        };
        let dropped_runner = runner.is_some();
        drop(runner);
        for flag in [
            &self.partitioned,
            &self.local_abort_tripped,
            &self.aborted,
            &self.lease_expired,
            &self.run_completed,
            &self.pause_requested,
            &self.rate_override_requested,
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
        *self
            .active_client_cert
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner) =
            crate::grpc::ClientCertReloadState::default();
        let secrets_cleared = self.secret_store.clear();
        let wasm_modules_cleared = self
            .wasm_bundle
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .clear();
        WorkerResetReport {
            dropped_runner,
            secrets_cleared,
            wasm_modules_cleared,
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
    let mut backoff = WARM_LOOP_MIN_BACKOFF;
    let mut external_shutdown = external_shutdown;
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
        if ran {
            completed += 1;
        }
        match result {
            Ok(()) if ran => {
                backoff = WARM_LOOP_MIN_BACKOFF;
                continue;
            }
            Ok(()) => {}
            // Lease expiry, coordinator not up yet / restarting, or a previous incarnation's
            // session still live: the pool pod stays warm and retries.
            Err(e) if is_recoverable_session_error(&e) => {}
            // Auth / config / policy failures will not fix themselves.
            Err(e) => return Err(e),
        }
        if *external_shutdown.borrow() {
            break;
        }
        // Session ended without a finished run: back off (exponentially, capped).
        tokio::select! {
            () = tokio::time::sleep(backoff) => {}
            _ = external_shutdown.changed() => {}
        }
        backoff = (backoff * 2).min(WARM_LOOP_MAX_BACKOFF);
    }
    Ok(completed)
}

const WARM_LOOP_MIN_BACKOFF: std::time::Duration = std::time::Duration::from_millis(100);
const WARM_LOOP_MAX_BACKOFF: std::time::Duration = std::time::Duration::from_secs(5);

/// Whether a warm-pool session error is transient (retry with backoff) rather than fatal.
///
/// Recoverable: dead-man lease expiry, transport / I/O connect failures, transient metrics
/// upload/ack/timeout failures (`ClusterError::MetricsAck`), transient gRPC statuses
/// (`Unavailable`, `DeadlineExceeded`, `Aborted`, `Cancelled`, `ResourceExhausted`, `Unknown`),
/// `AlreadyExists` (a previous incarnation's session has not yet expired), and a registration
/// rejected because a run is already in progress. Authentication / authorization failures
/// (`Unauthenticated`, `PermissionDenied`, invalid token, CA pin mismatch) and configuration /
/// policy errors are fatal.
#[must_use]
pub fn is_recoverable_session_error(err: &ClusterError) -> bool {
    use tonic::Code;
    match err {
        ClusterError::LeaseExpired(_)
        | ClusterError::Transport(_)
        | ClusterError::Io(_)
        | ClusterError::RegistrationRejected(_)
        | ClusterError::MetricsAck(_) => true,
        ClusterError::RpcStatus(status) => matches!(
            status.code(),
            Code::Unavailable
                | Code::DeadlineExceeded
                | Code::Aborted
                | Code::Cancelled
                | Code::ResourceExhausted
                | Code::Unknown
                | Code::AlreadyExists
        ),
        _ => false,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn metrics_ack_and_transient_rpc_errors_are_recoverable_while_auth_and_invalid_are_fatal() {
        assert!(is_recoverable_session_error(&ClusterError::MetricsAck(
            "timed out waiting for final MetricsAck".to_string()
        )));
        assert!(is_recoverable_session_error(&ClusterError::RpcStatus(
            Box::new(tonic::Status::unavailable("coordinator restarting"))
        )));
        assert!(is_recoverable_session_error(&ClusterError::RpcStatus(
            Box::new(tonic::Status::deadline_exceeded("ack deadline"))
        )));

        assert!(!is_recoverable_session_error(&ClusterError::RpcStatus(
            Box::new(tonic::Status::permission_denied("bad cert"))
        )));
        assert!(!is_recoverable_session_error(&ClusterError::RpcStatus(
            Box::new(tonic::Status::unauthenticated("missing token"))
        )));
        assert!(!is_recoverable_session_error(&ClusterError::RpcStatus(
            Box::new(tonic::Status::invalid_argument("bad delta"))
        )));
    }
}

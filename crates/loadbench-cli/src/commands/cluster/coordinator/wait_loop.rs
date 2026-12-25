//! Coordinator worker-wait, completion polling, and gRPC server shutdown helpers.

use std::sync::Arc;
use std::time::Duration;

use loadbench_cluster::ClusterError;
use loadbench_cluster::coordinator::WorkerDropAction;
use loadbench_cluster::grpc::CoordinatorState;
use tokio::sync::watch;

use crate::exit_codes::SigintLatch;

/// Terminal outcome of [`run_coordinator_completion_loop`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(in crate::commands::cluster) enum CoordinatorLoopOutcome {
    /// All dispatched workers finished, or an operator/safety stop terminated the run.
    CompletedOrStopped { worker_drop_aborted: bool },
    /// `SIGINT` interrupted the completion wait.
    Sigint { worker_drop_aborted: bool },
    /// Every active worker dropped mid-run before completion.
    AllWorkersLost { worker_drop_aborted: bool },
    /// Completion deadline elapsed while one or more workers had not sent `is_final = true`.
    CompletionDeadlineExceeded {
        missing_final_frames: usize,
        worker_drop_aborted: bool,
    },
}

/// Why [`wait_for_pruned_min_workers`] returned.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(in crate::commands::cluster) enum MinWorkersWait {
    /// Enough workers are connected: continue towards dispatch.
    Ready,
    /// A `SIGINT` arrived (now or earlier, via the latch): the run was stopped.
    Sigint,
    /// The run was stopped before dispatch by an operator (`Stop` RPC, dashboard, TUI).
    Stopped,
}

/// Exit code for a coordinator that stopped while waiting for `--min-workers`, or `None` to
/// continue. A `SIGINT` (or the TUI's Ctrl+C key, which stops the run as a `SIGINT`) exits
/// `130`; an operator stop exits `0` (operator stops exit by results, and nothing ran).
pub(in crate::commands::cluster) fn min_workers_wait_exit_code(
    wait: MinWorkersWait,
    tui_ctrl_c: bool,
) -> Option<u8> {
    match wait {
        MinWorkersWait::Ready => None,
        MinWorkersWait::Sigint => Some(crate::exit_codes::SIGINT),
        MinWorkersWait::Stopped if tui_ctrl_c => Some(crate::exit_codes::SIGINT),
        MinWorkersWait::Stopped => Some(crate::exit_codes::SUCCESS),
    }
}

/// Exit code when coordinator pre-run setup or auth fails: `SIGINT` (`130`) supersedes the
/// underlying setup (`4`) or auth (`3`/`4`) failure when Ctrl-C arrived during setup/auth.
pub(in crate::commands::cluster) fn setup_or_auth_error_exit_code(
    sigint: bool,
    fallback_code: u8,
) -> u8 {
    if sigint {
        crate::exit_codes::SIGINT
    } else {
        fallback_code
    }
}

pub(super) async fn shutdown_coordinator_server_checked(
    shutdown_tx: watch::Sender<bool>,
    mut server_handle: tokio::task::JoinHandle<Result<(), ClusterError>>,
) -> Option<Result<Result<(), ClusterError>, tokio::task::JoinError>> {
    let _ = shutdown_tx.send(true);
    match tokio::time::timeout(Duration::from_secs(1), &mut server_handle).await {
        Ok(res) => Some(res),
        Err(_) => {
            server_handle.abort();
            let _ = server_handle.await;
            None
        }
    }
}

pub(in crate::commands::cluster) async fn shutdown_coordinator_server(
    shutdown_tx: watch::Sender<bool>,
    server_handle: tokio::task::JoinHandle<Result<(), ClusterError>>,
) {
    let _ = shutdown_coordinator_server_checked(shutdown_tx, server_handle).await;
}

/// Wait until `min_workers` workers are connected. A `SIGINT` seen by `sigint` (also one that
/// arrived before this call, e.g. during setup) stops the run; an operator stop ends the wait.
pub(in crate::commands::cluster) async fn wait_for_pruned_min_workers(
    state: &CoordinatorState,
    min_workers: usize,
    run_id: &str,
    sigint: &SigintLatch,
) -> MinWorkersWait {
    loop {
        if sigint.triggered() {
            let _ = state.broadcast_stop(run_id, "operator ctrl-c").await;
            return MinWorkersWait::Sigint;
        }
        // An operator Stop (RPC, dashboard, or TUI) before dispatch ends the wait.
        if state.is_stopped() {
            return MinWorkersWait::Stopped;
        }
        let _ = state.prune_prerun_dropped_workers().await;
        if state.connected_control_count().await >= min_workers {
            return MinWorkersWait::Ready;
        }
        tokio::select! {
            () = tokio::time::sleep(Duration::from_millis(25)) => {}
            () = sigint.wait() => {}
        }
    }
}

pub(in crate::commands::cluster) async fn run_coordinator_completion_loop(
    state: &Arc<CoordinatorState>,
    run_id: &str,
    deadline: tokio::time::Instant,
    sigint_latch: &SigintLatch,
) -> CoordinatorLoopOutcome {
    // Tracked explicitly: only these stops map to exit `2` / `4`, never "any stop".
    let mut worker_drop_aborted = false;
    loop {
        let dropped = state.reap_dropped_workers().await;
        for (worker_id, action) in dropped {
            match action {
                WorkerDropAction::Abort { reason } => {
                    worker_drop_aborted = true;
                    eprintln!("error: {reason}");
                }
                WorkerDropAction::Continue { remaining_workers } => {
                    eprintln!(
                        "warning: worker '{worker_id}' dropped; continuing with {remaining_workers} remaining worker(s)"
                    );
                }
                WorkerDropAction::Rebalance { updated_slices } => {
                    eprintln!(
                        "warning: worker '{worker_id}' dropped; rebalanced workload across {} remaining worker(s)",
                        updated_slices.len()
                    );
                }
            }
        }
        if state.all_workers_finished().await || state.is_stopped() {
            return CoordinatorLoopOutcome::CompletedOrStopped {
                worker_drop_aborted,
            };
        }
        if state.worker_count().await == 0 {
            eprintln!("error: all active workers dropped before run completion");
            let _ = state.broadcast_stop(run_id, "all workers dropped").await;
            return CoordinatorLoopOutcome::AllWorkersLost {
                worker_drop_aborted,
            };
        }
        if tokio::time::Instant::now() >= deadline {
            if sigint_latch.triggered() {
                if !state.is_stopped() {
                    let _ = state.broadcast_stop(run_id, "operator ctrl-c").await;
                }
                return CoordinatorLoopOutcome::Sigint {
                    worker_drop_aborted,
                };
            }
            if state.all_workers_finished().await || state.is_stopped() {
                return CoordinatorLoopOutcome::CompletedOrStopped {
                    worker_drop_aborted,
                };
            }
            let missing_final_frames = state.missing_final_frame_count().await;
            if missing_final_frames == 0 && state.all_workers_finished().await {
                return CoordinatorLoopOutcome::CompletedOrStopped {
                    worker_drop_aborted,
                };
            }
            return CoordinatorLoopOutcome::CompletionDeadlineExceeded {
                missing_final_frames,
                worker_drop_aborted,
            };
        }
        tokio::select! {
            () = tokio::time::sleep(Duration::from_millis(25)) => {}
            () = sigint_latch.wait() => {
                let _ = state.broadcast_stop(run_id, "operator ctrl-c").await;
                return CoordinatorLoopOutcome::Sigint {
                    worker_drop_aborted,
                };
            }
        }
    }
}

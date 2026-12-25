//! Coordinator exit-code verdict mapping and terminal outcome finalization.

use loadbench_cluster::grpc::CoordinatorState;

use super::wait_loop::CoordinatorLoopOutcome;

/// Coordinator `--spec` run verdict, matching [`crate::exit_codes::load_run_exit_code`]:
/// `SIGINT` (`130`, incl. the TUI's Ctrl+C key) wins over a safety abort (`2`: global `abort_on`
/// circuit breaker, LLM cost cap, `--on-worker-drop abort`), which wins over a cluster internal
/// error (`4`: all workers dropped mid-run or completion deadline expired with missing final
/// metrics). Anything else (a normal finish or an operator stop via `Stop` RPC, dashboard, or
/// TUI `q`/`x`) exits `0`: the coordinator evaluates no thresholds.
pub(in crate::commands::cluster) fn coordinator_exit_code(
    sigint: bool,
    safety_aborted: bool,
    cluster_internal_error: bool,
) -> u8 {
    crate::exit_codes::load_run_exit_code(
        sigint,
        safety_aborted,
        cluster_internal_error.then_some(crate::exit_codes::INTERNAL),
        false,
    )
}

pub(super) async fn finalize_coordinator_outcome_with_safety(
    state: &CoordinatorState,
    run_id: &str,
    outcome: CoordinatorLoopOutcome,
    sigint: bool,
) -> (u8, bool) {
    let (safety_aborted, cluster_internal_error) = match outcome {
        CoordinatorLoopOutcome::CompletedOrStopped {
            worker_drop_aborted,
        }
        | CoordinatorLoopOutcome::Sigint {
            worker_drop_aborted,
        } => {
            if !state.is_stopped() {
                let reason = if sigint {
                    "operator ctrl-c"
                } else {
                    "run completed"
                };
                let _ = state.broadcast_stop(run_id, reason).await;
            }
            (worker_drop_aborted || state.safety_aborted().await, false)
        }
        CoordinatorLoopOutcome::AllWorkersLost {
            worker_drop_aborted,
        } => {
            state.mark_terminal_aborted("all workers dropped");
            (worker_drop_aborted || state.safety_aborted().await, true)
        }
        CoordinatorLoopOutcome::CompletionDeadlineExceeded {
            missing_final_frames,
            worker_drop_aborted,
        } => {
            // Exit 2 only for an actual safety abort (breaker / cost cap / `--on-worker-drop abort`),
            // never for an operator stop. Preserve any pre-existing safety abort_reason.
            let safety_aborted = worker_drop_aborted || state.safety_aborted().await;
            if safety_aborted {
                if !state.is_stopped() {
                    let _ = state
                        .broadcast_stop(run_id, "safety abort triggered before completion deadline")
                        .await;
                }
                (true, true)
            } else if sigint {
                if !state.is_stopped() {
                    let _ = state.broadcast_stop(run_id, "operator ctrl-c").await;
                }
                (false, false)
            } else {
                let reason = format!(
                    "completion deadline exceeded: {missing_final_frames} worker(s) missing final metrics"
                );
                eprintln!("error: {reason}");
                state.mark_terminal_aborted(reason.clone());
                let _ = state.broadcast_stop(run_id, &reason).await;
                (false, true)
            }
        }
    };
    (
        coordinator_exit_code(sigint, safety_aborted, cluster_internal_error),
        safety_aborted,
    )
}

#[cfg(test)]
pub(in crate::commands::cluster) async fn finalize_coordinator_outcome(
    state: &CoordinatorState,
    run_id: &str,
    outcome: CoordinatorLoopOutcome,
    sigint: bool,
) -> u8 {
    let (exit_code, safety_aborted) =
        finalize_coordinator_outcome_with_safety(state, run_id, outcome, sigint).await;
    crate::exit_codes::print_sigint_supersedes_abort_note(sigint, safety_aborted);
    exit_code
}

pub(super) fn report_llm_budget_exhausted(state: &CoordinatorState) {
    if state.llm_budget_exhausted() {
        eprintln!(
            "error: LLM cost circuit breaker tripped: cluster-wide estimated spend {} nano-USD (cap {} nano-USD)",
            state.total_llm_cost_nano_usd(),
            state
                .llm_cost_cap_nano_usd()
                .map_or_else(|| "none".to_string(), |c| c.to_string())
        );
    }
}

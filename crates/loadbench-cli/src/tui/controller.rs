use std::sync::Arc;

use loadbench_core::engine::{LiveMetricsSnapshot, ScenarioRunner};

use super::TuiState;

/// Live control action requested from the TUI (M8 #143).
#[derive(Debug, Clone, Copy, PartialEq)]
pub enum ControlAction {
    SetRate {
        rps: f64,
    },
    Pause,
    Resume,
    Stop,
    ForceStop,
    /// The Ctrl+C key, treated as `SIGINT` (exit `130`); `hard` for the second one.
    Interrupt {
        hard: bool,
    },
}

/// Result of applying a [`ControlAction`].
#[derive(Debug, Clone, Default, PartialEq)]
pub struct ControlOutcome {
    pub applied_rps: Option<f64>,
    pub clamped: bool,
    pub message: String,
}

/// One worker row in the cluster TUI view.
#[derive(Debug, Clone, Default, PartialEq)]
pub struct TuiWorkerRow {
    pub worker_id: String,
    pub state: String,
    pub rps: f64,
    pub active_vus: u64,
    pub last_heartbeat_ms: u64,
}

/// Source of live metrics and sink for control actions (local runner or cluster attach).
pub trait TuiController: Send + Sync {
    fn label(&self) -> String;
    fn snapshot(&self) -> LiveMetricsSnapshot;
    fn workers(&self) -> Vec<TuiWorkerRow> {
        Vec::new()
    }
    /// Synchronous; the cluster implementation queues to an mpsc task.
    fn apply(&self, action: ControlAction) -> Result<ControlOutcome, String>;
    /// Drain asynchronous control outcomes (e.g., coordinator/RPC errors) since the last poll.
    fn drain_outcomes(&self) -> Vec<(ControlAction, Result<ControlOutcome, String>)> {
        Vec::new()
    }
    /// Upstream connection warning (`Some(...)` when the live stream is disconnected/stale).
    fn connection_status(&self) -> Option<String> {
        None
    }
}

/// [`TuiController`] backed by an in-process [`ScenarioRunner`].
pub struct LocalRunnerController {
    runner: Arc<ScenarioRunner>,
    label: String,
}

impl LocalRunnerController {
    #[must_use]
    pub fn new(runner: Arc<ScenarioRunner>, label: impl Into<String>) -> Self {
        Self {
            runner,
            label: label.into(),
        }
    }
}

impl TuiController for LocalRunnerController {
    fn label(&self) -> String {
        self.label.clone()
    }

    fn snapshot(&self) -> LiveMetricsSnapshot {
        self.runner.live_metrics()
    }

    fn apply(&self, action: ControlAction) -> Result<ControlOutcome, String> {
        match action {
            ControlAction::SetRate { rps } => {
                let out = self.runner.set_rate_override(Some(rps));
                if out.rejected {
                    return Err(format!("invalid rate: {rps}"));
                }
                Ok(ControlOutcome {
                    applied_rps: out.applied_rps,
                    clamped: out.clamped,
                    message: String::new(),
                })
            }
            ControlAction::Pause => {
                self.runner.pause();
                Ok(ControlOutcome::default())
            }
            ControlAction::Resume => {
                self.runner.resume();
                Ok(ControlOutcome::default())
            }
            ControlAction::Stop => {
                self.runner.shutdown_signal().trigger_graceful_stop();
                Ok(ControlOutcome::default())
            }
            ControlAction::ForceStop => {
                self.runner.shutdown_signal().trigger_hard_stop();
                Ok(ControlOutcome::default())
            }
            // Same two-stage path as an OS SIGINT, so the run reports `sigint_triggered()`.
            ControlAction::Interrupt { .. } => {
                self.runner.shutdown_signal().handle_sigint();
                Ok(ControlOutcome::default())
            }
        }
    }
}

pub(super) fn sync_controller_feedback(state: &mut TuiState, controller: &dyn TuiController) {
    for (action, result) in controller.drain_outcomes() {
        state.record_outcome(action, result);
    }
    state.connection_warning = controller.connection_status();
}

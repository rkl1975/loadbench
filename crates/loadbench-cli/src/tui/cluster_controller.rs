//! Cluster [`TuiController`] for `coordinator --tui` and `ui --tui --attach` (M8 #143).

use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Duration;

use loadbench_cluster::grpc::CoordinatorState;
use loadbench_cluster::observe::live_event_to_snapshot;
use loadbench_cluster::pb;
use loadbench_core::engine::LiveMetricsSnapshot;
use tokio::sync::{mpsc, watch};

use super::{ControlAction, ControlOutcome, TuiController, TuiWorkerRow};

const COORDINATOR_TUI_POLL: Duration = Duration::from_millis(250);

/// Clamp `requested` to an optional policy ceiling. Returns `(applied, clamped)`.
#[must_use]
pub fn clamp_to_policy(requested: u64, max_rps: Option<u64>) -> (u64, bool) {
    match max_rps {
        Some(cap) if requested > cap => (cap, true),
        _ => (requested, false),
    }
}

/// Snapshots come from the latest [`pb::ClusterLiveEvent`]; [`TuiController::apply`]
/// never blocks: actions are queued to an mpsc task that talks to the coordinator
/// (in-process state or remote RPCs). The returned outcome reports the clamp the
/// coordinator will apply (`policy_max_rps` from the latest event).
pub struct ClusterTuiController {
    label: String,
    latest: watch::Receiver<pb::ClusterLiveEvent>,
    actions: mpsc::UnboundedSender<ControlAction>,
    outcomes:
        std::sync::Mutex<mpsc::UnboundedReceiver<(ControlAction, Result<ControlOutcome, String>)>>,
    observe_error: Option<watch::Receiver<Option<String>>>,
}

impl ClusterTuiController {
    #[must_use]
    pub fn new(
        label: impl Into<String>,
        latest: watch::Receiver<pb::ClusterLiveEvent>,
        actions: mpsc::UnboundedSender<ControlAction>,
        outcomes: mpsc::UnboundedReceiver<(ControlAction, Result<ControlOutcome, String>)>,
        observe_error: Option<watch::Receiver<Option<String>>>,
    ) -> Self {
        Self {
            label: label.into(),
            latest,
            actions,
            outcomes: std::sync::Mutex::new(outcomes),
            observe_error,
        }
    }
}

impl TuiController for ClusterTuiController {
    fn label(&self) -> String {
        self.label.clone()
    }

    fn snapshot(&self) -> LiveMetricsSnapshot {
        live_event_to_snapshot(&self.latest.borrow())
    }

    fn workers(&self) -> Vec<TuiWorkerRow> {
        let ev = self.latest.borrow();
        ev.workers
            .iter()
            .map(|w| TuiWorkerRow {
                worker_id: w.worker_id.clone(),
                state: w.state.clone(),
                rps: w.rate_per_sec as f64,
                active_vus: w.active_vus,
                last_heartbeat_ms: if w.last_heartbeat_unix_ms == 0 {
                    0
                } else {
                    ev.timestamp_unix_ms
                        .saturating_sub(w.last_heartbeat_unix_ms)
                },
            })
            .collect()
    }

    fn apply(&self, action: ControlAction) -> Result<ControlOutcome, String> {
        let outcome = match action {
            ControlAction::SetRate { rps } => {
                if !rps.is_finite() || rps <= 0.0 {
                    return Err(format!("invalid rate: {rps}"));
                }
                let requested = rps.round().max(1.0) as u64;
                let (applied, clamped) =
                    clamp_to_policy(requested, self.latest.borrow().policy_max_rps);
                ControlOutcome {
                    applied_rps: Some(applied as f64),
                    clamped,
                    message: String::new(),
                }
            }
            _ => ControlOutcome::default(),
        };
        self.actions
            .send(action)
            .map_err(|_| "cluster control channel closed".to_string())?;
        Ok(outcome)
    }

    fn drain_outcomes(&self) -> Vec<(ControlAction, Result<ControlOutcome, String>)> {
        let mut guard = self.outcomes.lock().unwrap_or_else(|e| e.into_inner());
        let mut out = Vec::new();
        while let Ok(item) = guard.try_recv() {
            out.push(item);
        }
        out
    }

    fn connection_status(&self) -> Option<String> {
        self.observe_error
            .as_ref()
            .and_then(|rx| rx.borrow().clone())
    }
}

/// Apply a TUI action to an in-process coordinator. Returns the delivered-worker count.
pub async fn apply_coordinator_action(
    state: &CoordinatorState,
    action: ControlAction,
) -> Result<u32, String> {
    let run_id = state.run_id.as_str();
    let require_active = |what: &str| -> Result<(), String> {
        if state.is_stopped() {
            Err("run is stopping".to_string())
        } else if !state.is_run_dispatched() {
            Err(format!("no active run to {what}"))
        } else {
            Ok(())
        }
    };
    match action {
        ControlAction::SetRate { rps } => {
            if !rps.is_finite() || rps <= 0.0 {
                return Err(format!("invalid rate: {rps}"));
            }
            require_active("scale")?;
            let (applied, _) = state.clamp_rate(rps.round().max(1.0) as u64);
            Ok(state.broadcast_scale_rate(run_id, applied).await)
        }
        ControlAction::Pause => {
            require_active("pause")?;
            Ok(state.broadcast_pause(run_id, "operator pause (tui)").await)
        }
        ControlAction::Resume => {
            require_active("resume")?;
            Ok(state.broadcast_resume(run_id).await)
        }
        ControlAction::Stop | ControlAction::Interrupt { hard: false } => {
            Ok(state.broadcast_stop(run_id, "operator stop (tui)").await)
        }
        ControlAction::ForceStop | ControlAction::Interrupt { hard: true } => Ok(state
            .broadcast_force_stop(run_id, "operator force stop (tui)")
            .await),
    }
}

/// `coordinator --tui`: poll `CoordinatorState::live_event` and execute queued actions.
/// The task ends when the controller is dropped. A Ctrl+C key
/// ([`ControlAction::Interrupt`]) sets `interrupted` before the stop is broadcast, so the
/// coordinator reports it as `SIGINT` (exit `130`).
#[must_use]
pub fn spawn_coordinator_tui_controller(
    state: Arc<CoordinatorState>,
    label: impl Into<String>,
    interrupted: Arc<AtomicBool>,
) -> (Arc<ClusterTuiController>, tokio::task::JoinHandle<()>) {
    let (latest_tx, latest_rx) = watch::channel(pb::ClusterLiveEvent::default());
    let (tx, mut rx) = mpsc::unbounded_channel();
    let (outcomes_tx, outcomes_rx) = mpsc::unbounded_channel();
    let handle = tokio::spawn(async move {
        let mut ticker = tokio::time::interval(COORDINATOR_TUI_POLL);
        ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
        loop {
            tokio::select! {
                _ = ticker.tick() => {
                    if latest_tx.send(state.live_event().await).is_err() {
                        break;
                    }
                }
                action = rx.recv() => match action {
                    Some(action) => {
                        if matches!(action, ControlAction::Interrupt { .. }) {
                            interrupted.store(true, Ordering::SeqCst);
                        }
                        if let Err(err) = apply_coordinator_action(&state, action).await {
                            let _ = outcomes_tx.send((action, Err(err)));
                        }
                    }
                    None => break,
                }
            }
        }
    });
    (
        Arc::new(ClusterTuiController::new(
            label,
            latest_rx,
            tx,
            outcomes_rx,
            None,
        )),
        handle,
    )
}

#[cfg(test)]
#[path = "cluster_controller_tests.rs"]
mod tests;

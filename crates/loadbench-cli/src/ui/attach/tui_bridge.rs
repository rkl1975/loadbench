use std::sync::Arc;

use loadbench_cluster::pb;
use tokio::sync::{mpsc, watch};

use super::super::ControlError;
use super::remote_client::ClusterControl;
use crate::tui::ControlAction;

/// Apply a TUI control action to a cluster target.
pub async fn apply_tui_action(
    control: &ClusterControl,
    action: ControlAction,
) -> Result<u32, ControlError> {
    match action {
        ControlAction::SetRate { rps } => {
            if !rps.is_finite() || rps <= 0.0 {
                return Err(ControlError::InvalidRequest(format!("invalid rate: {rps}")));
            }
            control
                .scale(rps.round().max(1.0) as u64)
                .await
                .map(|o| o.delivered_workers)
        }
        ControlAction::Pause => control.pause("operator pause (tui)").await,
        ControlAction::Resume => control.resume().await,
        // `ui --attach` is a server mode: the Ctrl+C key stops the attached run like `q` and
        // the process still exits 0 (only load-running subcommands report SIGINT as 130).
        ControlAction::Stop | ControlAction::Interrupt { hard: false } => {
            control.stop("operator stop (tui)").await
        }
        ControlAction::ForceStop | ControlAction::Interrupt { hard: true } => {
            control.force_stop("operator force stop (tui)").await
        }
    }
}

/// Build the `ui --tui --attach` controller: snapshots from `ObserveCluster`, actions
/// queued to a task that issues the RPCs.
pub(super) fn attach_tui_controller(
    control: &ClusterControl,
    endpoint: &str,
) -> (
    Arc<dyn crate::tui::TuiController>,
    tokio::task::JoinHandle<()>,
) {
    let (latest, observe_error) = match control {
        ClusterControl::Attach(remote) => (remote.subscribe(), Some(remote.observe_error())),
        ClusterControl::Coordinator(_) => (watch::channel(pb::ClusterLiveEvent::default()).1, None),
    };
    let (tx, mut rx) = mpsc::unbounded_channel();
    let (outcomes_tx, outcomes_rx) = mpsc::unbounded_channel();
    let exec = control.clone();
    let handle = tokio::spawn(async move {
        while let Some(action) = rx.recv().await {
            if let Err(err) = apply_tui_action(&exec, action).await {
                let _ = outcomes_tx.send((action, Err(err.to_string())));
            }
        }
    });
    let controller = Arc::new(crate::tui::ClusterTuiController::new(
        format!("cluster {endpoint}"),
        latest,
        tx,
        outcomes_rx,
        observe_error,
    ));
    (controller, handle)
}

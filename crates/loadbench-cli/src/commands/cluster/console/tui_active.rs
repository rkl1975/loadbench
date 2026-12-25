//! Active coordinator TUI wiring (compiled with `--features tui`).

use std::sync::Arc;
use std::sync::atomic::AtomicBool;
use std::time::Duration;

use loadbench_cluster::grpc::CoordinatorState;
use tokio::sync::watch;

#[derive(Default)]
pub(super) struct TuiHandle(
    Option<(
        watch::Sender<bool>,
        tokio::task::JoinHandle<()>,
        tokio::task::JoinHandle<()>,
    )>,
);

impl TuiHandle {
    pub(super) fn start(
        enabled: bool,
        state: &Arc<CoordinatorState>,
        label: String,
        interrupted: &Arc<AtomicBool>,
    ) -> Self {
        if !enabled {
            return Self::default();
        }
        if crate::tui::is_interactive_tty() {
            let (controller, feeder) = crate::tui::spawn_coordinator_tui_controller(
                Arc::clone(state),
                label,
                Arc::clone(interrupted),
            );
            let (finished_tx, finished_rx) = watch::channel(false);
            let handle = tokio::spawn(async move {
                let _ = crate::tui::run_controlled_tui(controller, finished_rx).await;
            });
            Self(Some((finished_tx, handle, feeder)))
        } else {
            eprintln!("warning: --tui ignored: stdout/stderr is not an interactive terminal");
            Self::default()
        }
    }

    pub(super) async fn exited(&mut self) {
        if let Some((_, handle, _)) = self.0.as_mut() {
            let _ = handle.await;
            if let Some((_, _, feeder)) = self.0.take() {
                let _ = tokio::time::timeout(Duration::from_secs(2), feeder).await;
            }
            return;
        }
        std::future::pending::<()>().await;
    }

    pub(super) async fn finish(self) {
        if let Some((finished_tx, handle, feeder)) = self.0 {
            let _ = finished_tx.send(true);
            let _ = tokio::time::timeout(Duration::from_secs(2), handle).await;
            let _ = tokio::time::timeout(Duration::from_secs(2), feeder).await;
        }
    }
}

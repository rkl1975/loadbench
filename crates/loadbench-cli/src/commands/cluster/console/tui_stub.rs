//! Stub coordinator TUI wiring (compiled without `--features tui`).

use std::sync::Arc;
use std::sync::atomic::AtomicBool;

use loadbench_cluster::grpc::CoordinatorState;

#[derive(Default)]
pub(super) struct TuiHandle;

impl TuiHandle {
    pub(super) fn start(
        _enabled: bool,
        _state: &Arc<CoordinatorState>,
        _label: String,
        _interrupted: &Arc<AtomicBool>,
    ) -> Self {
        Self
    }

    pub(super) async fn exited(&mut self) {
        std::future::pending::<()>().await;
    }

    #[cfg_attr(not(feature = "tui"), allow(clippy::unused_async))]
    pub(super) async fn finish(self) {}
}

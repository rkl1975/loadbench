//! Stub coordinator dashboard wiring (compiled without `--features dashboard`).

use std::process::ExitCode;
use std::sync::Arc;

use loadbench_cluster::grpc::CoordinatorState;
use loadbench_core::safety::OperatorPolicy;
use tokio::sync::watch;

use super::CoordinatorUiArgs;

pub(super) type UiConfig = Option<std::convert::Infallible>;

pub(super) fn prepare(
    ui: &CoordinatorUiArgs,
    _idp_policy: &OperatorPolicy,
) -> Result<UiConfig, ExitCode> {
    if ui.ui_bind.is_some() {
        eprintln!(
            "error: --ui-bind requires a loadbench build with the 'dashboard' feature (rebuild with --features cluster,dashboard)"
        );
        return Err(ExitCode::from(3));
    }
    Ok(None)
}

#[cfg_attr(not(feature = "dashboard"), allow(clippy::unused_async))]
pub(super) async fn start(
    _ui_config: UiConfig,
    _state: &Arc<CoordinatorState>,
    _shutdown: &watch::Receiver<bool>,
) -> Result<(), String> {
    Ok(())
}

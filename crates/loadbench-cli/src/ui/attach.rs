//! Cluster dashboard backends (M8 #136 / #137):
//!
//! - `loadbench coordinator --ui-bind`: dashboard controls act directly on the in-process
//!   [`loadbench_cluster::grpc::CoordinatorState`] (rates clamped by `CoordinatorState::clamp_rate` to the
//!   coordinator's `OperatorPolicy`), metrics come from `CoordinatorState::live_event`.
//! - `loadbench ui --attach <endpoint>`: an mTLS bridge using an operator certificate
//!   (`OU=loadbench-operator`). `ObserveCluster` frames feed `/api/events`; dashboard POSTs
//!   become `ScaleRate` / `Pause` / `Resume` / `Stop` RPCs (clamped server-side).

mod events;
mod pump;
mod remote_client;
#[cfg(feature = "tui")]
mod tui_bridge;

#[cfg(test)]
use events::{
    AttachError, CODE_FAILED_PRECONDITION, CODE_PERMISSION_DENIED, CODE_UNAUTHENTICATED,
    live_event_to_dashboard, parse_applied_rate, status_attach_error, status_control_error,
};
#[cfg(test)]
use pump::spawn_dashboard_pump;
pub use pump::{execute_ui_attach, spawn_cluster_dashboard};
pub use remote_client::ClusterControl;
#[cfg(test)]
use remote_client::connect_remote;
#[cfg(all(test, feature = "tui"))]
use tui_bridge::{apply_tui_action, attach_tui_controller};

#[cfg(test)]
use std::process::ExitCode;
#[cfg(test)]
use std::sync::Arc;
#[cfg(test)]
use std::time::Duration;

#[cfg(test)]
use loadbench_cluster::{EndpointSecurityConfig, pb};
#[cfg(test)]
use tokio::sync::{mpsc, watch};

#[cfg(test)]
use super::{ControlBackend, ControlError, DashboardMode, DashboardState, UiArgs};

#[cfg(test)]
#[path = "attach_tests.rs"]
mod tests;

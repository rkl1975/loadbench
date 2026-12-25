//! Dashboard CLI arguments, configuration/state types, TCP/TLS listener, and `loadbench ui` entrypoint.

#[allow(clippy::module_inception)]
mod server;
mod state;
mod types;

pub use server::execute_ui;
#[cfg(feature = "cluster")]
pub use server::spawn_dashboard_server;
pub use state::DashboardState;
#[cfg(any(test, feature = "cluster"))]
pub use state::config_from_args;
#[cfg(feature = "cluster")]
pub use state::{ControlBackend, build_dashboard_config};
#[cfg(any(test, feature = "cluster"))]
pub use types::{DashboardConfig, LiveMetricsEvent, WorkerHealthSnapshot};
pub use types::{DashboardControlCommand, RunSummaryEntry, UiArgs};
#[cfg(feature = "cluster")]
pub use types::{DashboardMode, DashboardSecurityOptions};

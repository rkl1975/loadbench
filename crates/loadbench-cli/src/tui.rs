#[cfg(feature = "cluster")]
mod cluster_controller;
mod controller;
mod render;
mod state;
mod terminal;

#[cfg(all(feature = "cluster", feature = "dashboard"))]
pub use cluster_controller::ClusterTuiController;
#[cfg(feature = "cluster")]
pub use cluster_controller::spawn_coordinator_tui_controller;
use controller::sync_controller_feedback;
pub use controller::{
    ControlAction, ControlOutcome, LocalRunnerController, TuiController, TuiWorkerRow,
};
pub use render::render_frame;
pub use state::{TuiState, View};
#[cfg(feature = "cluster")]
pub use terminal::{is_interactive_tty, run_controlled_tui};
pub use terminal::{run_with_tui, should_enable_tui};

#[cfg(test)]
use std::time::{Duration, Instant};

#[cfg(test)]
use crossterm::event::{KeyCode, KeyEvent, KeyEventKind, KeyModifiers};
#[cfg(test)]
use loadbench_core::engine::LiveMetricsSnapshot;
#[cfg(test)]
use ratatui::Terminal;

#[cfg(test)]
#[path = "tui_tests.rs"]
mod tests;

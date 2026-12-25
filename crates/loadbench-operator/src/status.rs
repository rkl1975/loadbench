//! `ObserveCluster` -> `LoadTest.status` synchronisation tasks.

mod observe;
mod sync_loop;
mod transitions;

pub use observe::{
    build_observe_security, observe_once, observe_once_with_endpoint, observe_target,
};
pub use sync_loop::{
    ensure_status_sync, format_bounded_observe_error, spawn_leader_demotion_cleanup,
    stop_all_status_sync, stop_status_sync,
};
pub use transitions::{apply_phase_transition, is_terminal, status_from_event, upsert_condition};

#[cfg(test)]
use crate::context::Context;
#[cfg(test)]
use std::time::Duration;
#[cfg(test)]
use sync_loop::sync_loop;
#[cfg(test)]
use tokio::sync::watch;

#[cfg(test)]
#[path = "status_tests.rs"]
mod tests;

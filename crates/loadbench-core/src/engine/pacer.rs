//! Monotonic `Instant` open-loop & closed-loop arrival scheduler, indexed VU slot pool,
//! and multi-step coordinated-omission-corrected latency attribution.

mod clock;
mod loops;
mod schedule;
mod vu_pool;

pub use clock::{IterationClock, IterationReport, MIN_RATE_OVERRIDE_RPS, PacerControl, StepSample};
pub(crate) use loops::run_phase_controlled;
#[allow(unused_imports)]
pub(crate) use loops::run_phase_two_stage;
pub use loops::{IterationContext, PhaseSummary, run_phase};
pub use schedule::{
    ArrivalSchedule, DEFAULT_SHARD_COUNT, PacerConfig, PhaseSchedule, SHARD_THRESHOLD_RPS,
};
pub use vu_pool::{VuSlot, VuSlotPool};

#[cfg(test)]
use clock::{ClosedGate, OpenPlan, PhaseClock};
#[cfg(test)]
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
#[cfg(test)]
use std::sync::{Arc, Mutex};
#[cfg(test)]
use std::time::{Duration, Instant};
#[cfg(test)]
use tokio::sync::watch;

#[cfg(test)]
#[path = "pacer_tests.rs"]
mod tests;

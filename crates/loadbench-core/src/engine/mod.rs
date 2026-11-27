//! Workload execution engine: monotonic open-loop/closed-loop pacing, VU slot management, and bounded retry.

pub mod pacer;
pub mod retry;

pub use pacer::{
    ArrivalSchedule, DEFAULT_SHARD_COUNT, IterationClock, IterationContext, IterationReport,
    PacerConfig, PhaseSchedule, PhaseSummary, SHARD_THRESHOLD_RPS, StepSample, VuSlot, VuSlotPool,
    run_phase,
};

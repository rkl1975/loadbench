//! Workload execution engine: monotonic open-loop/closed-loop pacing and VU slot management.

pub mod pacer;

pub use pacer::{
    ArrivalSchedule, DEFAULT_SHARD_COUNT, IterationClock, IterationContext, IterationReport,
    PacerConfig, PhaseSchedule, PhaseSummary, SHARD_THRESHOLD_RPS, StepSample, VuSlot, VuSlotPool,
    run_phase,
};

//! Coordinator workload sharding (`rate`, `vus`, `max_in_flight`, `max_rps`),
//! RTT-compensated synchronized start scheduling, dynamic `SCALE_RATE` / worker-drop
//! rebalancing, and global/local `abort_on` evaluation.

mod planner;
mod schedule;
mod sharding;

pub use planner::{CoordinatorClusterPlanner, WorkerDropAction, WorkerLocalAbortFallback};
pub use schedule::{
    MIN_START_LEAD_MS, READY_RTT_PROBE_COUNT, START_LEAD_OVERHEAD_MS, StartSchedule,
    WorkerRttProbes, WorkerStartAssignment, compute_start_schedule, compute_t_lead,
};
pub use sharding::{
    ClusterWorkload, OnWorkerDrop, WorkerPhaseAllocation, WorkerSlice,
    compute_worker_phase_allocations, shard_u64, shard_workload,
};

#[cfg(test)]
#[path = "coordinator_tests.rs"]
mod tests;

use std::collections::{BTreeSet, HashMap};
use std::time::{Duration, Instant};

use loadbench_core::thresholds::{AbortOnDecision, AbortOnEvaluator};

use super::schedule::{StartSchedule, WorkerRttProbes, compute_start_schedule};
use super::sharding::{ClusterWorkload, OnWorkerDrop, WorkerSlice, shard_workload};

/// Action returned by [`CoordinatorClusterPlanner::handle_worker_drop`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum WorkerDropAction {
    Abort { reason: String },
    Continue { remaining_workers: usize },
    Rebalance { updated_slices: Vec<WorkerSlice> },
}

/// Coordinator-side planner managing active worker roster, sharding, RTT start scheduling,
/// `SCALE_RATE`, `--on-worker-drop`, and global `abort_on`.
#[derive(Debug, Clone)]
pub struct CoordinatorClusterPlanner {
    workload: ClusterWorkload,
    on_worker_drop: OnWorkerDrop,
    active_workers: BTreeSet<String>,
    current_slices: HashMap<String, WorkerSlice>,
    rtt_probes: HashMap<String, WorkerRttProbes>,
    global_abort_on: Option<AbortOnEvaluator>,
    abort_on_limit: Option<f64>,
    aborted: bool,
    abort_reason: Option<String>,
}

impl CoordinatorClusterPlanner {
    /// Create a new planner with the given global workload and worker-drop policy.
    #[must_use]
    pub fn new(workload: ClusterWorkload, on_worker_drop: OnWorkerDrop) -> Self {
        Self {
            workload,
            on_worker_drop,
            active_workers: BTreeSet::new(),
            current_slices: HashMap::new(),
            rtt_probes: HashMap::new(),
            global_abort_on: None,
            abort_on_limit: None,
            aborted: false,
            abort_reason: None,
        }
    }

    /// Attach a global `abort_on` evaluator.
    pub fn set_abort_on(&mut self, evaluator: AbortOnEvaluator) {
        self.global_abort_on = Some(evaluator);
    }

    /// Record the `abort_on` error-rate threshold (for live breaker-margin reporting only).
    pub fn set_abort_on_limit(&mut self, error_rate: f64) {
        self.abort_on_limit = Some(error_rate);
    }

    /// Live `abort_on` circuit-breaker margin at `now`: `(error_rate, limit, tripped)`.
    ///
    /// `None` when no evaluator or threshold is configured.
    pub fn abort_on_margin(&mut self, now: Instant) -> Option<(f64, f64, bool)> {
        let limit = self.abort_on_limit?;
        let eval = self.global_abort_on.as_mut()?;
        let d = eval.evaluate(now);
        Some((d.error_rate, limit, d.tripped))
    }

    /// Update the global workload definition.
    pub fn set_workload(&mut self, workload: ClusterWorkload) {
        self.workload = workload;
    }

    #[must_use]
    pub const fn workload(&self) -> ClusterWorkload {
        self.workload
    }

    #[must_use]
    pub const fn on_worker_drop(&self) -> OnWorkerDrop {
        self.on_worker_drop
    }

    #[must_use]
    pub const fn is_aborted(&self) -> bool {
        self.aborted
    }

    #[must_use]
    pub fn abort_reason(&self) -> Option<&str> {
        self.abort_reason.as_deref()
    }

    /// Register an active worker.
    pub fn register_worker(&mut self, worker_id: impl Into<String>) {
        let id = worker_id.into();
        self.active_workers.insert(id.clone());
        self.rtt_probes.entry(id).or_default();
    }

    /// Remove a disconnected/expired worker prior to `StartRun` without triggering
    /// [`OnWorkerDrop::Abort`] or marking the planner aborted.
    pub fn remove_prerun_worker(&mut self, worker_id: &str) -> bool {
        let removed = self.active_workers.remove(worker_id);
        self.current_slices.remove(worker_id);
        self.rtt_probes.remove(worker_id);
        removed
    }

    /// Record an RTT probe sample for `worker_id` during `READY`.
    pub fn record_rtt_probe(&mut self, worker_id: &str, rtt: Duration) {
        self.rtt_probes
            .entry(worker_id.to_string())
            .or_default()
            .record_probe(rtt);
    }

    /// Returns `true` when all active workers have completed 3 RTT probes.
    #[cfg(test)]
    #[must_use]
    pub(crate) fn all_workers_rtt_ready(&self) -> bool {
        !self.active_workers.is_empty()
            && self.active_workers.iter().all(|id| {
                self.rtt_probes
                    .get(id)
                    .is_some_and(WorkerRttProbes::is_ready)
            })
    }

    /// Compute and store initial [`WorkerSlice`] assignments across all active workers.
    pub fn compute_slices(&mut self) -> Vec<WorkerSlice> {
        let ids: Vec<String> = self.active_workers.iter().cloned().collect();
        let slices = shard_workload(self.workload, &ids);
        self.current_slices = slices
            .iter()
            .map(|s| (s.worker_id.clone(), s.clone()))
            .collect();
        slices
    }

    /// Get the current slice for `worker_id`, if assigned.
    #[must_use]
    pub fn slice_for(&self, worker_id: &str) -> Option<&WorkerSlice> {
        self.current_slices.get(worker_id)
    }

    /// Compute RTT-compensated [`StartSchedule`] for all active workers.
    #[must_use]
    pub fn compute_start_schedule(&self, now_unix_ms: u64) -> StartSchedule {
        let worker_rtts: HashMap<String, Duration> = self
            .active_workers
            .iter()
            .map(|id| {
                let rtt = self
                    .rtt_probes
                    .get(id)
                    .and_then(WorkerRttProbes::estimated_rtt)
                    .unwrap_or(Duration::ZERO);
                (id.clone(), rtt)
            })
            .collect();
        compute_start_schedule(now_unix_ms, &worker_rtts)
    }

    /// Apply `SCALE_RATE` to the global `rate_per_sec` and recompute slices across active workers.
    pub fn scale_rate(&mut self, new_rate_per_sec: u64) -> Vec<WorkerSlice> {
        self.workload.rate_per_sec = new_rate_per_sec;
        self.compute_slices()
    }

    /// Handle an active worker dropping according to [`OnWorkerDrop`].
    pub fn handle_worker_drop(&mut self, worker_id: &str) -> WorkerDropAction {
        self.active_workers.remove(worker_id);
        self.current_slices.remove(worker_id);
        self.rtt_probes.remove(worker_id);

        match self.on_worker_drop {
            OnWorkerDrop::Abort => {
                let reason = format!("worker '{worker_id}' dropped (--on-worker-drop=abort)");
                self.aborted = true;
                self.abort_reason = Some(reason.clone());
                WorkerDropAction::Abort { reason }
            }
            OnWorkerDrop::Continue => WorkerDropAction::Continue {
                remaining_workers: self.active_workers.len(),
            },
            OnWorkerDrop::Rebalance => {
                let updated_slices = self.compute_slices();
                WorkerDropAction::Rebalance { updated_slices }
            }
        }
    }

    /// Evaluate global `abort_on` over a newly merged bucket's request/failure counts.
    pub fn evaluate_global_abort_on(
        &mut self,
        now: Instant,
        http_reqs: u64,
        http_req_failed: u64,
    ) -> Option<AbortOnDecision> {
        let eval = self.global_abort_on.as_mut()?;
        let failed = http_req_failed.min(http_reqs);
        let succeeded = http_reqs.saturating_sub(failed);

        let decision = eval.record_batch(now, failed, succeeded);
        if decision.tripped && !self.aborted {
            self.aborted = true;
            self.abort_reason = Some(format!(
                "global abort_on tripped: error_rate={:.4} ({}/{})",
                decision.error_rate, decision.error_count, decision.sample_count
            ));
        }
        Some(decision)
    }

    /// Whether `worker_id` is currently tracked as an active worker.
    #[must_use]
    pub fn is_active_worker(&self, worker_id: &str) -> bool {
        self.active_workers.contains(worker_id)
    }
}

/// Worker-side local `abort_on` fallback activated when partitioned from the coordinator.
#[derive(Debug, Clone)]
pub struct WorkerLocalAbortFallback {
    evaluator: Option<AbortOnEvaluator>,
    partitioned: bool,
    tripped: bool,
}

impl WorkerLocalAbortFallback {
    /// Create a new local fallback evaluator (inactive until partitioned).
    #[must_use]
    pub fn new(evaluator: Option<AbortOnEvaluator>) -> Self {
        Self {
            evaluator,
            partitioned: false,
            tripped: false,
        }
    }

    /// Mark whether the worker is currently partitioned from the coordinator.
    #[cfg(test)]
    pub(crate) fn set_partitioned(&mut self, partitioned: bool) {
        self.partitioned = partitioned;
    }

    #[must_use]
    pub const fn is_tripped(&self) -> bool {
        self.tripped
    }

    /// Record a request outcome; only trips local abort when `partitioned` is true.
    pub fn record_outcome(&mut self, now: Instant, is_error: bool) -> Option<AbortOnDecision> {
        let eval = self.evaluator.as_mut()?;
        let decision = eval.record(now, is_error);
        if self.partitioned && decision.tripped {
            self.tripped = true;
            Some(decision)
        } else {
            None
        }
    }
}

//! Coordinator workload sharding (`rate`, `vus`, `max_in_flight`, `max_rps`),
//! RTT-compensated synchronized start scheduling, dynamic `SCALE_RATE` / worker-drop
//! rebalancing, and global/local `abort_on` evaluation.

use std::collections::{BTreeSet, HashMap};
use std::fmt;
use std::str::FromStr;
use std::time::{Duration, Instant};

use loadbench_core::config::{AbortOnConfig, ConfigError};
use loadbench_core::thresholds::{AbortOnDecision, AbortOnEvaluator};
use serde::{Deserialize, Serialize};

/// Minimum synchronized start lead time `T_lead` in milliseconds.
pub const MIN_START_LEAD_MS: u64 = 500;

/// Fixed scheduling margin added to `max_rtt / 2` when computing `T_lead`.
pub const START_LEAD_OVERHEAD_MS: u64 = 100;

/// Number of RTT probes collected per worker during `READY`.
pub const READY_RTT_PROBE_COUNT: usize = 3;

/// Policy controlling coordinator behavior when an active worker drops.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum OnWorkerDrop {
    /// Abort the entire cluster run immediately.
    #[default]
    Abort,
    /// Continue the run with remaining workers keeping their existing slices.
    Continue,
    /// Recompute `N / W + remainder` slices across the remaining active workers.
    Rebalance,
}

impl FromStr for OnWorkerDrop {
    type Err = String;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        match s.trim().to_ascii_lowercase().as_str() {
            "abort" => Ok(Self::Abort),
            "continue" => Ok(Self::Continue),
            "rebalance" => Ok(Self::Rebalance),
            other => Err(format!(
                "invalid --on-worker-drop value '{other}', expected abort|continue|rebalance"
            )),
        }
    }
}

impl fmt::Display for OnWorkerDrop {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Abort => f.write_str("abort"),
            Self::Continue => f.write_str("continue"),
            Self::Rebalance => f.write_str("rebalance"),
        }
    }
}

/// Global cluster workload limits to shard across `W` active workers.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct ClusterWorkload {
    pub rate_per_sec: u64,
    pub vus: u64,
    pub max_in_flight: Option<u64>,
    pub max_rps: Option<u64>,
    pub connections: Option<u64>,
}

/// Per-worker sharded slice computed from [`ClusterWorkload`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct WorkerSlice {
    pub worker_id: String,
    pub rate_per_sec: u64,
    pub vus: u64,
    pub max_in_flight: Option<u64>,
    pub max_rps: Option<u64>,
    pub connections: Option<u64>,
}

/// Shard `total` across `worker_count` workers using `N / W` + remainder.
///
/// The first `total % worker_count` workers receive `total / worker_count + 1`,
/// and the rest receive `total / worker_count`, ensuring exact sum conservation.
#[must_use]
pub fn shard_u64(total: u64, worker_count: usize) -> Vec<u64> {
    if worker_count == 0 {
        return Vec::new();
    }
    let w = worker_count as u64;
    let base = total / w;
    let rem = (total % w) as usize;
    (0..worker_count)
        .map(|idx| if idx < rem { base + 1 } else { base })
        .collect()
}

fn shard_opt_u64(total: Option<u64>, active_w: usize, total_w: usize) -> Vec<Option<u64>> {
    match total {
        None => vec![None; total_w],
        Some(n) => {
            if active_w == 0 {
                vec![Some(0); total_w]
            } else {
                let mut s = shard_u64(n, active_w);
                s.resize(total_w, 0);
                s.into_iter().map(Some).collect()
            }
        }
    }
}

/// Shard [`ClusterWorkload`] deterministically across `worker_ids` (sorted lexicographically).
#[must_use]
pub fn shard_workload(workload: ClusterWorkload, worker_ids: &[String]) -> Vec<WorkerSlice> {
    if worker_ids.is_empty() {
        return Vec::new();
    }
    let mut sorted_ids = worker_ids.to_vec();
    sorted_ids.sort();

    let w = sorted_ids.len();
    let (conn_slices, active_w) = match workload.connections {
        Some(total_conns) => {
            let conns = shard_u64(total_conns, w);
            let active = conns.iter().filter(|&&c| c > 0).count();
            (conns.into_iter().map(Some).collect::<Vec<_>>(), active)
        }
        None => (vec![None; w], w),
    };

    let (rates, vus) = if active_w == 0 {
        (vec![0; w], vec![0; w])
    } else {
        let mut r = shard_u64(workload.rate_per_sec, active_w);
        let mut v = shard_u64(workload.vus, active_w);
        r.resize(w, 0);
        v.resize(w, 0);
        (r, v)
    };
    let max_in_flight = shard_opt_u64(workload.max_in_flight, active_w, w);
    let max_rps = shard_opt_u64(workload.max_rps, active_w, w);

    sorted_ids
        .into_iter()
        .enumerate()
        .map(|(i, worker_id)| WorkerSlice {
            worker_id,
            rate_per_sec: rates[i],
            vus: vus[i],
            max_in_flight: max_in_flight[i],
            max_rps: max_rps[i],
            connections: conn_slices[i],
        })
        .collect()
}

/// Per-phase deterministic worker allocation computed by the coordinator.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct WorkerPhaseAllocation {
    pub vus: Option<u64>,
    pub start_vus: Option<u64>,
    pub end_vus: Option<u64>,
    pub rate: Option<u64>,
    pub start_rate: Option<u64>,
    pub end_rate: Option<u64>,
    pub max_in_flight: Option<u64>,
}

/// Compute deterministic per-phase allocations for each worker in `slices` (ordered
/// identically to `slices`).
///
/// For each phase in `spec.phases`, the sum across all workers of every active phase field
/// (`vus`, `start_vus`, `end_vus`, `rate`, `start_rate`, `end_rate`, and `max_in_flight` when
/// `Some`) equals the spec's phase target. When `slices` includes `--connections` sharding,
/// workers with `connections == Some(0)` receive `0` for all active fields.
#[must_use]
pub fn compute_worker_phase_allocations(
    spec: &loadbench_core::config::Spec,
    slices: &[WorkerSlice],
) -> HashMap<String, Vec<WorkerPhaseAllocation>> {
    use loadbench_core::config::ExecutorKind;

    let total_w = slices.len();
    let mut out: HashMap<String, Vec<WorkerPhaseAllocation>> = slices
        .iter()
        .map(|s| (s.worker_id.clone(), Vec::with_capacity(spec.phases.len())))
        .collect();
    if total_w == 0 || spec.phases.is_empty() {
        return out;
    }

    let has_conn_cap = slices.iter().any(|s| s.connections.is_some());
    let active_w = if has_conn_cap {
        slices
            .iter()
            .filter(|s| s.connections.unwrap_or(0) > 0)
            .count()
    } else {
        total_w
    };

    for phase in &spec.phases {
        let mut vus_vec = vec![None; total_w];
        let mut start_vus_vec = vec![None; total_w];
        let mut end_vus_vec = vec![None; total_w];
        let mut rate_vec = vec![None; total_w];
        let mut start_rate_vec = vec![None; total_w];
        let mut end_rate_vec = vec![None; total_w];

        match phase.executor {
            ExecutorKind::ConstantVus => {
                let total = phase.vus.unwrap_or(1);
                vus_vec = shard_opt_u64(Some(total), active_w, total_w);
            }
            ExecutorKind::RampingVus => {
                let total_s = phase.start_vus.unwrap_or(0);
                let total_e = phase.end_vus.unwrap_or(1);
                start_vus_vec = shard_opt_u64(Some(total_s), active_w, total_w);
                end_vus_vec = shard_opt_u64(Some(total_e), active_w, total_w);
            }
            ExecutorKind::ConstantArrivalRate => {
                let total = phase.rate.unwrap_or(1);
                rate_vec = shard_opt_u64(Some(total), active_w, total_w);
            }
            ExecutorKind::RampingArrivalRate => {
                let total_s = phase.start_rate.unwrap_or(0);
                let total_e = phase.end_rate.unwrap_or(1);
                start_rate_vec = shard_opt_u64(Some(total_s), active_w, total_w);
                end_rate_vec = shard_opt_u64(Some(total_e), active_w, total_w);
            }
        }
        let mif_vec = shard_opt_u64(phase.max_in_flight, active_w, total_w);

        for (i, slice) in slices.iter().enumerate() {
            if let Some(vec) = out.get_mut(&slice.worker_id) {
                vec.push(WorkerPhaseAllocation {
                    vus: vus_vec[i],
                    start_vus: start_vus_vec[i],
                    end_vus: end_vus_vec[i],
                    rate: rate_vec[i],
                    start_rate: start_rate_vec[i],
                    end_rate: end_rate_vec[i],
                    max_in_flight: mif_vec[i],
                });
            }
        }
    }

    out
}

/// Per-worker RTT probe collector during `READY` (collects 3 probes).
#[derive(Debug, Clone, Default)]
pub struct WorkerRttProbes {
    samples: Vec<Duration>,
}

impl WorkerRttProbes {
    /// Record an RTT probe sample (retaining up to [`READY_RTT_PROBE_COUNT`] samples).
    pub fn record_probe(&mut self, rtt: Duration) {
        if self.samples.len() < READY_RTT_PROBE_COUNT {
            self.samples.push(rtt);
        } else {
            self.samples.rotate_left(1);
            if let Some(last) = self.samples.last_mut() {
                *last = rtt;
            }
        }
    }

    /// Returns `true` once 3 probes have been collected.
    #[must_use]
    pub fn is_ready(&self) -> bool {
        self.samples.len() >= READY_RTT_PROBE_COUNT
    }

    /// Number of collected probes.
    #[must_use]
    pub fn len(&self) -> usize {
        self.samples.len()
    }

    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.samples.is_empty()
    }

    /// Return the median RTT across collected probes.
    #[must_use]
    pub fn estimated_rtt(&self) -> Option<Duration> {
        if self.samples.is_empty() {
            return None;
        }
        let mut sorted = self.samples.clone();
        sorted.sort();
        Some(sorted[sorted.len() / 2])
    }
}

/// Compute `T_lead = max(500ms, max_rtt / 2 + 100ms)`.
#[must_use]
pub fn compute_t_lead(max_rtt: Duration) -> Duration {
    let min_lead = Duration::from_millis(MIN_START_LEAD_MS);
    let overhead = Duration::from_millis(START_LEAD_OVERHEAD_MS);
    let rtt_based = (max_rtt / 2).saturating_add(overhead);
    min_lead.max(rtt_based)
}

/// Per-worker RTT-compensated start scheduling assignment.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WorkerStartAssignment {
    pub worker_id: String,
    pub rtt: Duration,
    /// Remaining wait after one-way propagation (`T_lead.saturating_sub(rtt / 2)`).
    pub lead_delay: Duration,
    /// Coordinated global start timestamp in Unix milliseconds.
    pub start_at_unix_ms: u64,
}

/// Synchronized start schedule across all active workers.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct StartSchedule {
    pub max_rtt: Duration,
    pub t_lead: Duration,
    pub start_at_unix_ms: u64,
    pub assignments: HashMap<String, WorkerStartAssignment>,
}

/// Compute synchronized start schedule with `T_lead = max(500ms, max_rtt / 2 + 100ms)`
/// and saturating subtraction `T_lead.saturating_sub(worker_rtt / 2)`.
#[must_use]
pub fn compute_start_schedule(
    now_unix_ms: u64,
    worker_rtts: &HashMap<String, Duration>,
) -> StartSchedule {
    let max_rtt = worker_rtts
        .values()
        .copied()
        .max()
        .unwrap_or(Duration::ZERO);
    let t_lead = compute_t_lead(max_rtt);
    let t_lead_ms = u64::try_from(t_lead.as_millis()).unwrap_or(u64::MAX);
    let start_at_unix_ms = now_unix_ms.saturating_add(t_lead_ms);

    let assignments = worker_rtts
        .iter()
        .map(|(worker_id, &rtt)| {
            let one_way = rtt / 2;
            let lead_delay = t_lead.saturating_sub(one_way);
            (
                worker_id.clone(),
                WorkerStartAssignment {
                    worker_id: worker_id.clone(),
                    rtt,
                    lead_delay,
                    start_at_unix_ms,
                },
            )
        })
        .collect();

    StartSchedule {
        max_rtt,
        t_lead,
        start_at_unix_ms,
        assignments,
    }
}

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

    /// Configure global `abort_on` from [`AbortOnConfig`].
    pub fn set_abort_on_config(&mut self, cfg: &AbortOnConfig) -> Result<(), ConfigError> {
        self.global_abort_on = Some(AbortOnEvaluator::from_config(cfg)?);
        self.abort_on_limit = Some(cfg.error_rate);
        Ok(())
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
    #[must_use]
    pub fn all_workers_rtt_ready(&self) -> bool {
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

        for _ in 0..failed {
            let _ = eval.record(now, true);
        }
        for _ in 0..succeeded {
            let _ = eval.record(now, false);
        }
        let decision = eval.evaluate(now);
        if decision.tripped && !self.aborted {
            self.aborted = true;
            self.abort_reason = Some(format!(
                "global abort_on tripped: error_rate={:.4} ({}/{})",
                decision.error_rate, decision.error_count, decision.sample_count
            ));
        }
        Some(decision)
    }

    /// Number of active workers tracked by this planner.
    #[must_use]
    pub fn active_worker_count(&self) -> usize {
        self.active_workers.len()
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
    pub fn set_partitioned(&mut self, partitioned: bool) {
        self.partitioned = partitioned;
    }

    #[must_use]
    pub const fn is_partitioned(&self) -> bool {
        self.partitioned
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

#[cfg(test)]
#[path = "coordinator_tests.rs"]
mod tests;

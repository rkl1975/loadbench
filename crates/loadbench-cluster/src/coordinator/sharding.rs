use std::collections::HashMap;
use std::fmt;
use std::str::FromStr;

use serde::{Deserialize, Serialize};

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

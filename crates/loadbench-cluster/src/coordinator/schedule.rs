use std::collections::HashMap;
use std::time::Duration;

/// Minimum synchronized start lead time `T_lead` in milliseconds.
pub const MIN_START_LEAD_MS: u64 = 500;

/// Fixed scheduling margin added to `max_rtt / 2` when computing `T_lead`.
pub const START_LEAD_OVERHEAD_MS: u64 = 100;

/// Number of RTT probes collected per worker during `READY`.
pub const READY_RTT_PROBE_COUNT: usize = 3;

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
    #[cfg(test)]
    #[must_use]
    pub(crate) fn is_ready(&self) -> bool {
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

//! Metrics accumulation, slot pool guard, error scrubbing, and task reaping for replay runs.

use std::collections::{BTreeMap, BTreeSet};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use hdrhistogram::Histogram;
use tokio::sync::OwnedSemaphorePermit;

use super::types::{ERROR_OVERFLOW_KEY, MAX_ERROR_COUNT_KEYS, ReplayError, ReplaySummary};
use loadbench_core::metrics::histogram::{HISTOGRAM_MAX_US, HISTOGRAM_MIN_US, new_u64_aggregate};
use loadbench_core::safety::Redactor;
use loadbench_core::util::text::truncate_utf8;

pub(super) struct Accum {
    pub(super) sent: u64,
    pub(super) succeeded: u64,
    pub(super) failed: u64,
    pub(super) ssrf_blocked: u64,
    pub(super) interrupted: u64,
    pub(super) latency_hist: Histogram<u64>,
    pub(super) status_counts: BTreeMap<u16, u64>,
    pub(super) error_counts: BTreeMap<String, u64>,
    pub(super) ssrf_hosts: BTreeSet<String>,
}

impl Default for Accum {
    fn default() -> Self {
        Self {
            sent: 0,
            succeeded: 0,
            failed: 0,
            ssrf_blocked: 0,
            interrupted: 0,
            latency_hist: new_u64_aggregate().expect("fixed histogram bounds are valid"),
            status_counts: BTreeMap::new(),
            error_counts: BTreeMap::new(),
            ssrf_hosts: BTreeSet::new(),
        }
    }
}

impl Accum {
    pub(super) fn record_latency(&mut self, d: Duration) {
        record_duration_into_hist(&mut self.latency_hist, d);
    }

    pub(super) fn record_error(&mut self, msg: String) {
        if let Some(count) = self.error_counts.get_mut(&msg) {
            *count += 1;
        } else if self.error_counts.len() < MAX_ERROR_COUNT_KEYS {
            self.error_counts.insert(msg, 1);
        } else {
            *self
                .error_counts
                .entry(ERROR_OVERFLOW_KEY.to_string())
                .or_default() += 1;
        }
    }
}

pub(super) fn record_duration_into_hist(hist: &mut Histogram<u64>, d: Duration) {
    let us = u64::try_from(d.as_micros())
        .unwrap_or(HISTOGRAM_MAX_US)
        .clamp(HISTOGRAM_MIN_US, HISTOGRAM_MAX_US);
    hist.saturating_record(us);
}

pub(super) struct SlotGuard {
    pub(super) slot: usize,
    pub(super) free_slots: Arc<Mutex<Vec<usize>>>,
    // Released automatically after `Drop::drop` returns `slot` to `free_slots`.
    pub(super) _permit: OwnedSemaphorePermit,
}

impl Drop for SlotGuard {
    fn drop(&mut self) {
        if let Ok(mut s) = self.free_slots.lock() {
            s.push(self.slot);
        }
    }
}

pub(super) fn allocate_slot(free_slots: &Mutex<Vec<usize>>) -> Result<usize, ReplayError> {
    let mut guard = free_slots
        .lock()
        .map_err(|_| ReplayError::Internal("replay slot pool mutex poisoned".to_string()))?;
    guard.pop().ok_or_else(|| {
        ReplayError::Internal("replay slot pool exhausted while permit held".to_string())
    })
}

pub(super) fn format_scrubbed_error(raw: &str, redactor: &Redactor) -> String {
    truncate_utf8(&redactor.scrub_str(raw), 200).to_string()
}

pub(super) fn observe_replay_task_result(
    res: Result<Result<(), ReplayError>, tokio::task::JoinError>,
    accum: &Arc<Mutex<Accum>>,
    redactor: &Redactor,
    summary: &mut ReplaySummary,
    internal_error: &mut Option<ReplayError>,
) {
    match res {
        Ok(Ok(())) => {}
        Ok(Err(err)) => {
            internal_error.get_or_insert(err);
        }
        Err(join_err) => {
            if join_err.is_panic() {
                summary.task_panics += 1;
            }
            match accum.lock() {
                Ok(mut acc) => {
                    acc.failed += 1;
                    let msg = format!("replay task failed: {join_err}");
                    acc.record_error(format_scrubbed_error(&msg, redactor));
                }
                Err(_) => {
                    let scrubbed = format_scrubbed_error(&join_err.to_string(), redactor);
                    let msg =
                        format!("replay accumulator mutex poisoned after task failure: {scrubbed}");
                    internal_error.get_or_insert_with(|| ReplayError::Internal(msg));
                }
            }
        }
    }
}

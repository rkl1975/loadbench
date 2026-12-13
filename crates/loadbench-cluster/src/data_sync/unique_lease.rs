//! Coordinator-side dynamic batch leasing for `unique` feeders with crashed-lease quarantine.

use std::collections::{HashMap, VecDeque};
use std::time::{Duration, Instant};

use serde::{Deserialize, Serialize};

/// Half-open row index range `[start_row, end_row)`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct RowRange {
    pub start_row: u64,
    pub end_row: u64,
}

impl RowRange {
    #[must_use]
    pub const fn len(&self) -> u64 {
        self.end_row.saturating_sub(self.start_row)
    }

    #[must_use]
    pub const fn is_empty(&self) -> bool {
        self.end_row <= self.start_row
    }
}

/// Active batch lease held by a worker for a `unique` feeder.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BatchLease {
    pub lease_id: u64,
    pub worker_id: String,
    pub feeder_name: String,
    pub start_row: u64,
    pub end_row: u64,
    pub consumed_up_to: u64,
    pub started: bool,
    pub leased_at: Instant,
    pub expires_at: Instant,
}

/// Quarantined row range from a crashed/expired in-flight batch.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct QuarantinedBatch {
    pub lease_id: u64,
    pub worker_id: String,
    pub start_row: u64,
    pub end_row: u64,
    pub reason: String,
}

/// Summary of expired/crashed leases processed by [`UniqueBatchLeaser`].
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct LeaseExpiryReport {
    pub expired_lease_ids: Vec<u64>,
    pub re_leased_ranges: Vec<RowRange>,
    pub quarantined_ranges: Vec<QuarantinedBatch>,
}

/// Coordinator-side dynamic batch leaser for `unique` feeders with crashed-lease quarantine.
///
/// - Never duplicates already-leased/consumed rows (`[start_row, consumed_up_to)`).
/// - Unstarted/unconsumed batches from crashed workers are placed back in the re-leasable queue.
/// - Mid-batch in-flight remainders (`started && consumed_up_to < end_row`) are quarantined
///   by default (or re-leased if `quarantine_in_flight` is `false`).
#[derive(Debug)]
pub struct UniqueBatchLeaser {
    feeder_name: String,
    total_rows: u64,
    default_batch_size: u64,
    lease_ttl: Duration,
    quarantine_in_flight: bool,
    next_row: u64,
    next_lease_id: u64,
    active_leases: HashMap<u64, BatchLease>,
    re_leasable: VecDeque<RowRange>,
    quarantined: Vec<QuarantinedBatch>,
}

impl UniqueBatchLeaser {
    /// Create a new [`UniqueBatchLeaser`] for `feeder_name` covering `0..total_rows`.
    #[must_use]
    pub fn new(
        feeder_name: impl Into<String>,
        total_rows: u64,
        default_batch_size: u64,
        lease_ttl: Duration,
    ) -> Self {
        Self {
            feeder_name: feeder_name.into(),
            total_rows,
            default_batch_size: default_batch_size.max(1),
            lease_ttl: if lease_ttl.is_zero() {
                Duration::from_secs(15)
            } else {
                lease_ttl
            },
            quarantine_in_flight: true,
            next_row: 0,
            next_lease_id: 1,
            active_leases: HashMap::new(),
            re_leasable: VecDeque::new(),
            quarantined: Vec::new(),
        }
    }

    /// Configure whether mid-batch in-flight remainders are quarantined (`true`, default)
    /// or re-leased (`false`).
    pub fn set_quarantine_in_flight(&mut self, quarantine: bool) {
        self.quarantine_in_flight = quarantine;
    }

    /// Lease the next batch of up to `requested_rows` (or `default_batch_size`) for `worker_id`.
    ///
    /// Returns `None` when all rows have been leased or quarantined.
    pub fn lease_batch(
        &mut self,
        worker_id: &str,
        requested_rows: Option<u64>,
        now: Instant,
    ) -> Option<BatchLease> {
        let count = requested_rows
            .filter(|&r| r > 0)
            .unwrap_or(self.default_batch_size);

        let range = if let Some(mut front) = self.re_leasable.pop_front() {
            if front.len() > count {
                let split = front.start_row.saturating_add(count);
                let remainder = RowRange {
                    start_row: split,
                    end_row: front.end_row,
                };
                front.end_row = split;
                self.re_leasable.push_front(remainder);
            }
            front
        } else if self.next_row < self.total_rows {
            let start_row = self.next_row;
            let end_row = start_row.saturating_add(count).min(self.total_rows);
            self.next_row = end_row;
            RowRange { start_row, end_row }
        } else {
            return None;
        };

        let lease_id = self.next_lease_id;
        self.next_lease_id = self.next_lease_id.saturating_add(1);
        let lease = BatchLease {
            lease_id,
            worker_id: worker_id.to_string(),
            feeder_name: self.feeder_name.clone(),
            start_row: range.start_row,
            end_row: range.end_row,
            consumed_up_to: range.start_row,
            started: false,
            leased_at: now,
            expires_at: now + self.lease_ttl,
        };
        self.active_leases.insert(lease_id, lease.clone());
        Some(lease)
    }

    /// Worker holding active lease `lease_id`, if any.
    #[must_use]
    pub fn lease_owner(&self, lease_id: u64) -> Option<&str> {
        self.active_leases
            .get(&lease_id)
            .map(|l| l.worker_id.as_str())
    }

    /// Acknowledge progress or completion for `lease_id` held by `worker_id` and renew its
    /// lease TTL. Returns `false` (and changes nothing) for an unknown lease or one leased to a
    /// different worker, so one worker can never complete or extend another worker's batch.
    pub fn ack_progress(
        &mut self,
        worker_id: &str,
        lease_id: u64,
        consumed_rows: u64,
        completed: bool,
        now: Instant,
    ) -> bool {
        let Some(lease) = self.active_leases.get_mut(&lease_id) else {
            return false;
        };
        if lease.worker_id != worker_id {
            return false;
        }
        lease.started = true;
        let new_pos = lease
            .start_row
            .saturating_add(consumed_rows)
            .min(lease.end_row);
        if new_pos > lease.consumed_up_to {
            lease.consumed_up_to = new_pos;
        }
        lease.expires_at = now + self.lease_ttl;

        if completed || lease.consumed_up_to >= lease.end_row {
            self.active_leases.remove(&lease_id);
        }
        true
    }

    /// Expire all leases with `expires_at <= now`, quarantining mid-batch remainders
    /// and re-queuing unstarted batches without duplicating already-leased rows.
    pub fn expire_stale_leases(&mut self, now: Instant) -> LeaseExpiryReport {
        let expired_ids: Vec<u64> = self
            .active_leases
            .iter()
            .filter_map(|(&id, lease)| (now >= lease.expires_at).then_some(id))
            .collect();
        self.expire_lease_ids(&expired_ids, "lease expired")
    }

    /// Immediately expire all active leases held by `worker_id` (e.g. on worker drop).
    pub fn expire_worker_leases(&mut self, worker_id: &str, reason: &str) -> LeaseExpiryReport {
        let expired_ids: Vec<u64> = self
            .active_leases
            .iter()
            .filter_map(|(&id, lease)| (lease.worker_id == worker_id).then_some(id))
            .collect();
        self.expire_lease_ids(&expired_ids, reason)
    }

    fn expire_lease_ids(&mut self, lease_ids: &[u64], reason: &str) -> LeaseExpiryReport {
        let mut report = LeaseExpiryReport::default();
        let mut sorted_ids = lease_ids.to_vec();
        sorted_ids.sort_unstable();

        for id in sorted_ids {
            let Some(lease) = self.active_leases.remove(&id) else {
                continue;
            };
            report.expired_lease_ids.push(id);
            if lease.consumed_up_to >= lease.end_row {
                continue;
            }
            let unconsumed = RowRange {
                start_row: lease.consumed_up_to,
                end_row: lease.end_row,
            };
            if lease.started && self.quarantine_in_flight {
                let q = QuarantinedBatch {
                    lease_id: id,
                    worker_id: lease.worker_id,
                    start_row: unconsumed.start_row,
                    end_row: unconsumed.end_row,
                    reason: reason.to_string(),
                };
                self.quarantined.push(q.clone());
                report.quarantined_ranges.push(q);
            } else {
                self.re_leasable.push_back(unconsumed);
                report.re_leased_ranges.push(unconsumed);
            }
        }
        report
    }

    /// Number of currently active leases.
    #[must_use]
    pub fn active_lease_count(&self) -> usize {
        self.active_leases.len()
    }

    /// Number of queued unconsumed ranges waiting for re-lease.
    #[must_use]
    pub fn re_leasable_count(&self) -> usize {
        self.re_leasable.len()
    }

    /// Quarantined ranges recorded from crashed in-flight leases.
    #[must_use]
    pub fn quarantined_batches(&self) -> &[QuarantinedBatch] {
        &self.quarantined
    }

    /// Configured lease TTL.
    #[must_use]
    pub const fn lease_ttl(&self) -> Duration {
        self.lease_ttl
    }

    /// Whether all rows have been leased and no active or re-leasable batches remain.
    #[must_use]
    pub fn is_exhausted(&self) -> bool {
        self.next_row >= self.total_rows
            && self.re_leasable.is_empty()
            && self.active_leases.is_empty()
    }
}

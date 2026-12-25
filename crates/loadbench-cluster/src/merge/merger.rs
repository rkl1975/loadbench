use std::collections::{HashMap, HashSet, VecDeque};
use std::time::{Duration, Instant};

use hdrhistogram::Histogram;
use loadbench_core::engine::runner::LIVE_ERROR_TAIL_CAP;
use loadbench_core::metrics::histogram::{HistogramAggregator, new_u64_aggregate};
use loadbench_core::metrics::{CounterDelta, MetricKey, PhaseStamp, StatusClass};
use loadbench_core::safety::Redactor;

use super::codec::{MergeError, decode_histogram_v2_deflate, sanitize_error_tail_entry, us_to_ms};
use crate::pb::{ErrorTailEntry, MetricsDeltaMsg, StepLatency};

/// Sliding window over which [`ClusterMetricsMerger::recent_rps`] measures throughput.
pub const LIVE_RPS_WINDOW: Duration = Duration::from_secs(5);

/// Outcome of applying a [`MetricsDeltaMsg`] to [`ClusterMetricsMerger`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum MergeOutcome {
    /// Fresh `(worker_id, bucket_seq)` merged into the run-total aggregate.
    Merged,
    /// Duplicate `(worker_id, bucket_seq)` ignored idempotently.
    DuplicateIgnored,
}

/// Coordinator-side lossless, idempotent `(worker_id, bucket_seq)` metrics & histogram merger.
#[derive(Debug)]
pub struct ClusterMetricsMerger {
    seen_buckets: HashSet<(String, u64)>,
    run_total_histogram: Histogram<u64>,
    histogram_aggregator: HistogramAggregator,
    total_http_reqs: u64,
    total_http_req_failed: u64,
    total_policy_throttled: u64,
    total_retries: u64,
    total_histogram_overflow: u64,
    total_interrupted_iterations: u64,
    total_bytes_in: u64,
    total_bytes_out: u64,
    merged_bucket_count: u64,
    duplicate_bucket_count: u64,
    worker_gauges: HashMap<String, (u64, u64)>,
    finished_workers: HashSet<String>,
    max_elapsed_ms: u64,
    rate_samples: VecDeque<(Instant, u64)>,
    recent_errors: VecDeque<ErrorTailEntry>,
}

impl ClusterMetricsMerger {
    /// Construct a new [`ClusterMetricsMerger`] with a fixed-bound `Histogram<u64>` aggregate.
    pub fn new() -> Result<Self, MergeError> {
        Ok(Self {
            seen_buckets: HashSet::new(),
            run_total_histogram: new_u64_aggregate()?,
            histogram_aggregator: HistogramAggregator::new()?,
            total_http_reqs: 0,
            total_http_req_failed: 0,
            total_policy_throttled: 0,
            total_retries: 0,
            total_histogram_overflow: 0,
            total_interrupted_iterations: 0,
            total_bytes_in: 0,
            total_bytes_out: 0,
            merged_bucket_count: 0,
            duplicate_bucket_count: 0,
            worker_gauges: HashMap::new(),
            finished_workers: HashSet::new(),
            max_elapsed_ms: 0,
            rate_samples: VecDeque::new(),
            recent_errors: VecDeque::with_capacity(LIVE_ERROR_TAIL_CAP),
        })
    }

    /// Merge a worker [`MetricsDeltaMsg`] idempotently keyed by `(worker_id, bucket_seq)`.
    ///
    /// Deserializes all `V2DeflateSerializer` payloads and validates all `status_class` labels
    /// before mutating any state so a corrupt payload cannot poison deduplication or counters.
    // allow-public-api: called by fuzz/fuzz_targets/fuzz_cluster_proto.rs and crate tests
    pub fn merge_delta(&mut self, msg: &MetricsDeltaMsg) -> Result<MergeOutcome, MergeError> {
        self.merge_delta_with_redactor(msg, None)
    }

    /// Merge a worker [`MetricsDeltaMsg`] idempotently, optionally scrubbing incoming error-tail
    /// entries through `redactor` before storing them in the bounded tail buffer.
    pub fn merge_delta_with_redactor(
        &mut self,
        msg: &MetricsDeltaMsg,
        redactor: Option<&Redactor>,
    ) -> Result<MergeOutcome, MergeError> {
        self.merge_delta_with_redactor_opt(msg, redactor, true)
    }

    /// Merge a worker [`MetricsDeltaMsg`] idempotently, optionally deferring insertion into
    /// `finished_workers` (so the gRPC `stream_metrics` handler can mark completion only after
    /// reading the full stream and preparing `MetricsAck`).
    pub fn merge_delta_with_redactor_opt(
        &mut self,
        msg: &MetricsDeltaMsg,
        redactor: Option<&Redactor>,
        mark_finished_on_final: bool,
    ) -> Result<MergeOutcome, MergeError> {
        if msg.worker_id.trim().is_empty() {
            return Err(MergeError::EmptyWorkerId);
        }

        let key = (msg.worker_id.clone(), msg.bucket_seq);
        if self.seen_buckets.contains(&key) {
            self.duplicate_bucket_count = self.duplicate_bucket_count.saturating_add(1);
            return Ok(MergeOutcome::DuplicateIgnored);
        }

        let flat_hist = if msg.hdr_histogram_v2_deflate.is_empty() {
            None
        } else {
            Some(decode_histogram_v2_deflate(&msg.hdr_histogram_v2_deflate)?)
        };

        let mut decoded_series = Vec::with_capacity(msg.series_deltas.len());
        for s in &msg.series_deltas {
            let status_class = StatusClass::from_label(&s.status_class)
                .ok_or_else(|| MergeError::InvalidStatusClass(s.status_class.clone()))?;
            let hist = if s.hdr_histogram_v2_deflate.is_empty() {
                new_u64_aggregate()?
            } else {
                decode_histogram_v2_deflate(&s.hdr_histogram_v2_deflate)?
            };
            decoded_series.push((
                MetricKey {
                    scenario: s.scenario.clone(),
                    step: s.step.clone(),
                    status_class,
                    phase_id: None,
                },
                hist,
                s.overflow_count,
            ));
        }

        let stamp = PhaseStamp {
            phase_id: 0,
            record_metrics: true,
        };
        let has_flat = flat_hist.is_some();
        let include_series_in_run_total = !has_flat;

        if let Some(ref flat) = flat_hist {
            self.run_total_histogram.add(flat)?;
            self.histogram_aggregator
                .add_run_total_histogram(flat, msg.histogram_overflow_total)?;
        }

        let mut series_overflow_sum = 0u64;
        for (mkey, hist, overflow) in decoded_series {
            series_overflow_sum = series_overflow_sum.saturating_add(overflow);
            if include_series_in_run_total {
                self.run_total_histogram.add(&hist)?;
            }
            self.histogram_aggregator.merge_histogram_delta(
                stamp,
                mkey,
                &hist,
                overflow,
                include_series_in_run_total,
            )?;
        }
        if include_series_in_run_total && msg.histogram_overflow_total > series_overflow_sum {
            let extra = msg.histogram_overflow_total - series_overflow_sum;
            let empty_hist = new_u64_aggregate()?;
            self.histogram_aggregator
                .add_run_total_histogram(&empty_hist, extra)?;
        }

        self.histogram_aggregator.record_counters(
            stamp,
            CounterDelta {
                http_reqs_total: msg.http_reqs,
                retries_total: msg.retries_total,
                http_req_failed: msg.http_req_failed,
                policy_throttled_total: msg.policy_throttled_total,
            },
        );

        self.seen_buckets.insert(key);
        let now = Instant::now();
        if self.rate_samples.is_empty() {
            // Baseline so the first bucket contributes to the live rate.
            self.rate_samples.push_back((now, self.total_http_reqs));
        }
        self.max_elapsed_ms = self.max_elapsed_ms.max(msg.elapsed_ms);
        self.total_http_reqs = self.total_http_reqs.saturating_add(msg.http_reqs);
        self.total_http_req_failed = self
            .total_http_req_failed
            .saturating_add(msg.http_req_failed);
        self.total_policy_throttled = self
            .total_policy_throttled
            .saturating_add(msg.policy_throttled_total);
        self.total_retries = self.total_retries.saturating_add(msg.retries_total);
        self.total_histogram_overflow = self
            .total_histogram_overflow
            .saturating_add(msg.histogram_overflow_total.max(series_overflow_sum));
        self.total_interrupted_iterations = self
            .total_interrupted_iterations
            .saturating_add(msg.interrupted_iterations_total);
        self.total_bytes_in = self.total_bytes_in.saturating_add(msg.bytes_in);
        self.total_bytes_out = self.total_bytes_out.saturating_add(msg.bytes_out);
        self.merged_bucket_count = self.merged_bucket_count.saturating_add(1);
        self.rate_samples.push_back((now, self.total_http_reqs));
        while self.rate_samples.len() > 2
            && self
                .rate_samples
                .get(1)
                .is_some_and(|(t, _)| now.saturating_duration_since(*t) > LIVE_RPS_WINDOW)
        {
            self.rate_samples.pop_front();
        }

        if msg.is_final {
            self.worker_gauges.remove(&msg.worker_id);
            if mark_finished_on_final {
                self.finished_workers.insert(msg.worker_id.clone());
            }
        } else {
            self.worker_gauges.insert(
                msg.worker_id.clone(),
                (msg.active_vus, msg.in_flight_requests),
            );
        }

        for entry in &msg.recent_errors {
            if self.recent_errors.len() >= LIVE_ERROR_TAIL_CAP {
                self.recent_errors.pop_front();
            }
            self.recent_errors.push_back(sanitize_error_tail_entry(
                entry,
                redactor,
                &msg.worker_id,
            ));
        }

        Ok(MergeOutcome::Merged)
    }

    /// Bounded tail of up to [`LIVE_ERROR_TAIL_CAP`] newest merged error entries (oldest first).
    #[must_use]
    pub fn recent_errors(&self) -> Vec<ErrorTailEntry> {
        self.recent_errors.iter().cloned().collect()
    }

    /// Largest `elapsed_ms` reported by any worker bucket (live run elapsed time).
    #[must_use]
    pub const fn max_elapsed_ms(&self) -> u64 {
        self.max_elapsed_ms
    }

    /// Requests per second over the trailing [`LIVE_RPS_WINDOW`] ending at `now`.
    ///
    /// Decays to `0.0` once workers stop reporting (for example while paused).
    #[must_use]
    pub fn recent_rps(&self, now: Instant) -> f64 {
        let Some(&(_, newest_total)) = self.rate_samples.back() else {
            return 0.0;
        };
        // Oldest sample still inside the window (or the newest older-than-window one).
        let base = self
            .rate_samples
            .iter()
            .rev()
            .find(|(t, _)| now.saturating_duration_since(*t) >= LIVE_RPS_WINDOW)
            .or_else(|| self.rate_samples.front());
        let Some(&(t0, c0)) = base else {
            return 0.0;
        };
        let span = now.saturating_duration_since(t0).as_secs_f64();
        if span <= 0.0 {
            return 0.0;
        }
        newest_total.saturating_sub(c0) as f64 / span
    }

    /// Run-total latency quantiles in milliseconds: `(p50, p95, p99, max)`.
    #[must_use]
    pub fn latency_quantiles_ms(&self) -> (f64, f64, f64, f64) {
        let h = &self.run_total_histogram;
        if h.is_empty() {
            return (0.0, 0.0, 0.0, 0.0);
        }
        (
            us_to_ms(h.value_at_quantile(0.50)),
            us_to_ms(h.value_at_quantile(0.95)),
            us_to_ms(h.value_at_quantile(0.99)),
            us_to_ms(h.max()),
        )
    }

    /// Per-`(scenario, step)` latency quantiles merged across status classes, sorted by key.
    ///
    /// `errors` counts samples in the `4xx`, `5xx`, and transport-error status classes.
    #[must_use]
    pub fn step_latencies(&self) -> Vec<StepLatency> {
        use std::collections::BTreeMap;
        let mut by_step: BTreeMap<(String, String), (Histogram<u64>, u64)> = BTreeMap::new();
        for (key, hist) in self.histogram_aggregator.iter_by_key() {
            let entry = match by_step.entry((key.scenario.clone(), key.step.clone())) {
                std::collections::btree_map::Entry::Occupied(o) => o.into_mut(),
                std::collections::btree_map::Entry::Vacant(v) => {
                    let Ok(h) = new_u64_aggregate() else { continue };
                    v.insert((h, 0))
                }
            };
            if entry.0.add(hist).is_err() {
                continue;
            }
            if matches!(
                key.status_class,
                StatusClass::ClientError4xx
                    | StatusClass::ServerError5xx
                    | StatusClass::TransportError
            ) {
                entry.1 = entry.1.saturating_add(hist.len());
            }
        }
        by_step
            .into_iter()
            .map(|((scenario, step), (h, errors))| StepLatency {
                scenario,
                step,
                count: h.len(),
                errors,
                p50_ms: us_to_ms(h.value_at_quantile(0.50)),
                p95_ms: us_to_ms(h.value_at_quantile(0.95)),
                p99_ms: us_to_ms(h.value_at_quantile(0.99)),
                max_ms: us_to_ms(h.max()),
            })
            .collect()
    }

    /// Latest `(active_vus, in_flight_requests)` gauge reported by `worker_id`.
    #[must_use]
    pub fn worker_gauge(&self, worker_id: &str) -> Option<(u64, u64)> {
        self.worker_gauges.get(worker_id).copied()
    }

    /// Clear live gauges for a dropped/disconnected worker.
    pub fn remove_worker(&mut self, worker_id: &str) {
        self.worker_gauges.remove(worker_id);
    }

    /// Reference to the merged `Histogram<u64>` run-total aggregate.
    #[must_use]
    pub const fn histogram(&self) -> &Histogram<u64> {
        &self.run_total_histogram
    }

    /// Reference to the merged per-`(scenario, step, status_class)` [`HistogramAggregator`].
    #[must_use]
    pub const fn histogram_aggregator(&self) -> &HistogramAggregator {
        &self.histogram_aggregator
    }

    /// Clone of the merged `Histogram<u64>` run-total aggregate.
    #[must_use]
    pub fn histogram_clone(&self) -> Histogram<u64> {
        self.run_total_histogram.clone()
    }

    #[must_use]
    pub const fn total_http_reqs(&self) -> u64 {
        self.total_http_reqs
    }

    #[must_use]
    pub const fn total_http_req_failed(&self) -> u64 {
        self.total_http_req_failed
    }

    #[must_use]
    pub const fn total_policy_throttled(&self) -> u64 {
        self.total_policy_throttled
    }

    #[must_use]
    pub const fn total_retries(&self) -> u64 {
        self.total_retries
    }

    #[must_use]
    pub const fn total_histogram_overflow(&self) -> u64 {
        self.total_histogram_overflow
    }

    #[must_use]
    pub const fn total_interrupted_iterations(&self) -> u64 {
        self.total_interrupted_iterations
    }

    #[must_use]
    pub fn active_vus(&self) -> u64 {
        self.worker_gauges
            .values()
            .fold(0u64, |acc, (vus, _)| acc.saturating_add(*vus))
    }

    #[must_use]
    pub fn in_flight_requests(&self) -> u64 {
        self.worker_gauges
            .values()
            .fold(0u64, |acc, (_, inflight)| acc.saturating_add(*inflight))
    }

    #[must_use]
    pub fn finished_worker_count(&self) -> usize {
        self.finished_workers.len()
    }

    #[must_use]
    pub fn is_worker_finished(&self, worker_id: &str) -> bool {
        self.finished_workers.contains(worker_id)
    }

    /// Explicitly mark `worker_id` as finished (used by `CoordinatorService::stream_metrics`
    /// after reading the full metrics stream to EOF and before returning `MetricsAck`).
    pub fn mark_worker_finished(&mut self, worker_id: impl Into<String>) {
        self.finished_workers.insert(worker_id.into());
    }

    /// Build cluster-wide [`GeneratorHealth`](loadbench_core::telemetry::GeneratorHealth)
    /// from merged worker gauges and counters.
    #[cfg(feature = "telemetry")]
    #[must_use]
    pub fn generator_health(&self) -> loadbench_core::telemetry::GeneratorHealth {
        loadbench_core::telemetry::GeneratorHealth {
            active_vus: self.active_vus(),
            in_flight_requests: self.in_flight_requests(),
            retries_total: self.total_retries,
            policy_throttled_total: self.total_policy_throttled,
            histogram_overflow_total: self.total_histogram_overflow,
            interrupted_iterations_total: self.total_interrupted_iterations,
        }
    }

    #[must_use]
    pub const fn total_bytes_in(&self) -> u64 {
        self.total_bytes_in
    }

    #[must_use]
    pub const fn total_bytes_out(&self) -> u64 {
        self.total_bytes_out
    }

    #[must_use]
    pub const fn merged_bucket_count(&self) -> u64 {
        self.merged_bucket_count
    }

    #[must_use]
    pub const fn duplicate_bucket_count(&self) -> u64 {
        self.duplicate_bucket_count
    }

    /// Aggregate error rate (`total_http_req_failed / total_http_reqs`).
    #[must_use]
    pub fn error_rate(&self) -> f64 {
        if self.total_http_reqs == 0 {
            0.0
        } else {
            (self.total_http_req_failed as f64) / (self.total_http_reqs as f64)
        }
    }
}

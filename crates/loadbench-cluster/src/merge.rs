//! Lossless `(worker_id, bucket_seq)` deduplicated `HdrHistogram` delta merging
//! and bounded worker-side unacked delta buffering.

use std::collections::{HashMap, HashSet, VecDeque};
use std::io::Cursor;
use std::time::{Duration, Instant};

use hdrhistogram::Histogram;
use hdrhistogram::serialization::{
    Deserializer, Serializer, V2DeflateSerializeError, V2DeflateSerializer,
};
use loadbench_core::engine::ScenarioRunner;
use loadbench_core::engine::runner::{LIVE_ERROR_MESSAGE_MAX_CHARS, LIVE_ERROR_TAIL_CAP};
use loadbench_core::metrics::histogram::{HistogramAggregator, HistogramError, new_u64_aggregate};
use loadbench_core::metrics::{CounterDelta, MetricKey, PhaseStamp, StatusClass};
use loadbench_core::safety::Redactor;
use thiserror::Error;

use crate::pb::{ErrorTailEntry, MetricsDeltaMsg, SeriesMetricsDelta, StepLatency};

/// Sliding window over which [`ClusterMetricsMerger::recent_rps`] measures throughput.
pub const LIVE_RPS_WINDOW: Duration = Duration::from_secs(5);

fn us_to_ms(us: u64) -> f64 {
    us as f64 / 1000.0
}

fn truncate_error_message(s: &str) -> String {
    s.chars().take(LIVE_ERROR_MESSAGE_MAX_CHARS).collect()
}

pub(crate) fn sanitize_error_tail_entry(
    entry: &ErrorTailEntry,
    redactor: Option<&Redactor>,
    fallback_worker_id: &str,
) -> ErrorTailEntry {
    let (scenario, step, error) = match redactor {
        Some(r) => (
            r.scrub_str(&entry.scenario),
            r.scrub_url(&entry.step),
            truncate_error_message(&r.scrub_str(&entry.error)),
        ),
        None => (
            entry.scenario.clone(),
            entry.step.clone(),
            truncate_error_message(&entry.error),
        ),
    };
    let worker_id = if entry.worker_id.is_empty() {
        fallback_worker_id.to_string()
    } else {
        entry.worker_id.clone()
    };
    ErrorTailEntry {
        timestamp_unix_ms: entry.timestamp_unix_ms,
        scenario,
        step,
        status: entry.status,
        error,
        worker_id,
    }
}

/// Default capacity of the worker-side unacked `MetricsDeltaMsg` ring buffer.
pub const DEFAULT_UNACKED_BUFFER_CAPACITY: usize = 256;

/// Errors raised while encoding, decoding, or merging cluster histogram deltas.
#[derive(Debug, Error)]
pub enum MergeError {
    #[error("worker_id must not be empty")]
    EmptyWorkerId,

    #[error("invalid status_class label '{0}' in SeriesMetricsDelta")]
    InvalidStatusClass(String),

    #[error("histogram construction error: {0}")]
    Histogram(#[from] HistogramError),

    #[error("failed to serialize HdrHistogram delta: {0}")]
    Serialize(#[from] V2DeflateSerializeError),

    #[error("failed to deserialize HdrHistogram delta: {0}")]
    Deserialize(String),

    #[error("failed to merge HdrHistogram delta: {0}")]
    Addition(#[from] hdrhistogram::AdditionError),

    #[error("failed to subtract HdrHistogram delta: {0}")]
    Subtraction(String),
}

/// Outcome of applying a [`MetricsDeltaMsg`] to [`ClusterMetricsMerger`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum MergeOutcome {
    /// Fresh `(worker_id, bucket_seq)` merged into the run-total aggregate.
    Merged,
    /// Duplicate `(worker_id, bucket_seq)` ignored idempotently.
    DuplicateIgnored,
}

/// Encode a `Histogram<T>` into `V2DeflateSerializer` bytes for transport in [`MetricsDeltaMsg`].
pub fn encode_histogram_v2_deflate<T: hdrhistogram::Counter>(
    hist: &Histogram<T>,
) -> Result<Vec<u8>, MergeError> {
    let mut buf = Vec::new();
    let mut serializer = V2DeflateSerializer::new();
    serializer.serialize(hist, &mut buf)?;
    Ok(buf)
}

/// Decode `V2DeflateSerializer` bytes into a `Histogram<u64>`.
pub fn decode_histogram_v2_deflate(bytes: &[u8]) -> Result<Histogram<u64>, MergeError> {
    let mut cursor = Cursor::new(bytes);
    let mut deserializer = Deserializer::new();
    deserializer
        .deserialize(&mut cursor)
        .map_err(|e| MergeError::Deserialize(e.to_string()))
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

    #[must_use]
    pub fn seen_count(&self) -> usize {
        self.seen_buckets.len()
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

/// Result of pushing a delta into [`BoundedDeltaBuffer`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct BufferPushOutcome {
    pub buffered_len: usize,
    pub dropped_oldest: bool,
    pub total_dropped: u64,
}

/// Worker-side bounded ring/queue for unacked [`MetricsDeltaMsg`] deltas under backpressure.
///
/// Note: The current production `grpc.rs` worker metrics upload uses a single bounded
/// `tokio::sync::mpsc::channel(64)` stream with a bounded final `MetricsAck` check rather than
/// multi-stream retransmission; `BoundedDeltaBuffer` is retained as a tested building block for
/// future retrying-stream support.
#[derive(Debug, Clone)]
pub struct BoundedDeltaBuffer {
    capacity: usize,
    queue: VecDeque<MetricsDeltaMsg>,
    dropped_count: u64,
}

impl Default for BoundedDeltaBuffer {
    fn default() -> Self {
        Self::new(DEFAULT_UNACKED_BUFFER_CAPACITY)
    }
}

impl BoundedDeltaBuffer {
    /// Create a bounded buffer holding at most `capacity.max(1)` unacked deltas.
    #[must_use]
    pub fn new(capacity: usize) -> Self {
        let cap = capacity.max(1);
        Self {
            capacity: cap,
            queue: VecDeque::with_capacity(cap),
            dropped_count: 0,
        }
    }

    /// Push an unacked delta into the buffer, evicting the oldest entry if full.
    pub fn push(&mut self, delta: MetricsDeltaMsg) -> BufferPushOutcome {
        let mut dropped_oldest = false;
        if self.queue.len() >= self.capacity {
            let _ = self.queue.pop_front();
            self.dropped_count = self.dropped_count.saturating_add(1);
            dropped_oldest = true;
        }
        self.queue.push_back(delta);
        BufferPushOutcome {
            buffered_len: self.queue.len(),
            dropped_oldest,
            total_dropped: self.dropped_count,
        }
    }

    /// Acknowledge and remove all buffered deltas with `bucket_seq <= last_bucket_seq`.
    pub fn ack_up_to(&mut self, last_bucket_seq: u64) -> usize {
        let before = self.queue.len();
        self.queue.retain(|msg| msg.bucket_seq > last_bucket_seq);
        before.saturating_sub(self.queue.len())
    }

    /// Iterate over currently buffered unacked deltas in FIFO order.
    #[must_use]
    pub const fn pending(&self) -> &VecDeque<MetricsDeltaMsg> {
        &self.queue
    }

    #[must_use]
    pub fn len(&self) -> usize {
        self.queue.len()
    }

    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.queue.is_empty()
    }

    #[must_use]
    pub const fn capacity(&self) -> usize {
        self.capacity
    }

    #[must_use]
    pub const fn dropped_count(&self) -> u64 {
        self.dropped_count
    }
}

/// Worker-side incremental delta extractor reading non-destructively from
/// [`ScenarioRunner::histogram_aggregator`] via `Histogram::subtract`.
#[derive(Debug)]
pub struct WorkerMetricsDeltaExtractor {
    prev_by_key: HashMap<MetricKey, Histogram<u64>>,
    prev_http_reqs: u64,
    prev_http_req_failed: u64,
    prev_retries: u64,
    prev_policy_throttled: u64,
    prev_overflow: u64,
    prev_interrupted: u64,
    prev_llm_cost_nano_usd: u64,
    llm_budget_exhausted_sent: bool,
    prev_errors_recorded: u64,
    last_gauges: (u64, u64),
    next_bucket_seq: u64,
}

impl Default for WorkerMetricsDeltaExtractor {
    fn default() -> Self {
        Self::new()
    }
}

impl WorkerMetricsDeltaExtractor {
    #[must_use]
    pub fn new() -> Self {
        Self {
            prev_by_key: HashMap::new(),
            prev_http_reqs: 0,
            prev_http_req_failed: 0,
            prev_retries: 0,
            prev_policy_throttled: 0,
            prev_overflow: 0,
            prev_interrupted: 0,
            prev_llm_cost_nano_usd: 0,
            llm_budget_exhausted_sent: false,
            prev_errors_recorded: 0,
            last_gauges: (0, 0),
            next_bucket_seq: 1,
        }
    }

    /// Extract incremental series and counter deltas from `runner` without mutating
    /// `runner`'s internal `HistogramAggregator`.
    ///
    /// Returns `Ok(None)` when `!is_final` and nothing has changed since the last extraction.
    pub fn extract_from_runner(
        &mut self,
        runner: &ScenarioRunner,
        worker_id: &str,
        run_id: &str,
        elapsed_ms: u64,
        is_final: bool,
    ) -> Result<Option<MetricsDeltaMsg>, MergeError> {
        let live = runner.live_metrics();
        let active_vus = if is_final { 0 } else { runner.active_vus() };
        let in_flight_requests = if is_final { 0 } else { live.in_flight_requests };
        let interrupted_total = runner.interrupted_iterations_total();
        // #181: settled LLM spend of this worker's local (sharded) cost ledger.
        let (llm_cost_total, llm_budget_exhausted) = runner.llm_cost().map_or((0, false), |c| {
            (c.estimated_cost_nano_usd, c.budget_exhausted)
        });

        let (recorded, overflow_total, series_deltas) = {
            let agg = runner
                .histogram_aggregator()
                .lock()
                .unwrap_or_else(|p| p.into_inner());
            let recorded = agg.recorded_counters();
            let overflow_total = agg.overflow_count();

            let mut series_deltas = Vec::new();
            for (key, current) in agg.iter_by_key() {
                if let Some(prev) = self.prev_by_key.get_mut(key) {
                    if current.len() > prev.len() {
                        let mut delta = current.clone();
                        delta
                            .subtract(&*prev)
                            .map_err(|e| MergeError::Subtraction(format!("{e:?}")))?;
                        let encoded = encode_histogram_v2_deflate(&delta)?;
                        prev.add(&delta)?;
                        series_deltas.push(SeriesMetricsDelta {
                            scenario: key.scenario.clone(),
                            step: key.step.clone(),
                            status_class: key.status_class.as_str().to_string(),
                            hdr_histogram_v2_deflate: encoded,
                            overflow_count: 0,
                        });
                    }
                } else if !current.is_empty() {
                    let encoded = encode_histogram_v2_deflate(current)?;
                    self.prev_by_key.insert(key.clone(), current.clone());
                    series_deltas.push(SeriesMetricsDelta {
                        scenario: key.scenario.clone(),
                        step: key.step.clone(),
                        status_class: key.status_class.as_str().to_string(),
                        hdr_histogram_v2_deflate: encoded,
                        overflow_count: 0,
                    });
                }
            }
            (recorded, overflow_total, series_deltas)
        };

        let delta_reqs = recorded.http_reqs_total.saturating_sub(self.prev_http_reqs);
        let delta_failed = recorded
            .http_req_failed
            .saturating_sub(self.prev_http_req_failed);
        let delta_retries = recorded.retries_total.saturating_sub(self.prev_retries);
        let delta_throttled = recorded
            .policy_throttled_total
            .saturating_sub(self.prev_policy_throttled);
        let delta_overflow = overflow_total.saturating_sub(self.prev_overflow);
        let delta_interrupted = interrupted_total.saturating_sub(self.prev_interrupted);
        let delta_llm_cost = llm_cost_total.saturating_sub(self.prev_llm_cost_nano_usd);
        let report_exhausted = llm_budget_exhausted && !self.llm_budget_exhausted_sent;

        let (total_errors_recorded, error_tail) =
            runner.error_tail_since(self.prev_errors_recorded);
        let runner_redactor = runner.redactor();
        let recent_errors: Vec<ErrorTailEntry> = error_tail
            .into_iter()
            .map(|e| ErrorTailEntry {
                timestamp_unix_ms: e.timestamp_ms,
                scenario: runner_redactor.scrub_str(&e.scenario),
                step: runner_redactor.scrub_url(&e.step),
                status: e.status.map(u32::from),
                error: truncate_error_message(&runner_redactor.scrub_str(&e.error)),
                worker_id: worker_id.to_string(),
            })
            .collect();

        let gauges = (active_vus, in_flight_requests);
        let has_changes = delta_reqs > 0
            || delta_failed > 0
            || delta_retries > 0
            || delta_throttled > 0
            || delta_overflow > 0
            || delta_interrupted > 0
            || delta_llm_cost > 0
            || report_exhausted
            || !series_deltas.is_empty()
            || !recent_errors.is_empty()
            || gauges != self.last_gauges;

        if !is_final && !has_changes {
            return Ok(None);
        }

        self.prev_http_reqs = recorded.http_reqs_total;
        self.prev_http_req_failed = recorded.http_req_failed;
        self.prev_retries = recorded.retries_total;
        self.prev_policy_throttled = recorded.policy_throttled_total;
        self.prev_overflow = overflow_total;
        self.prev_interrupted = interrupted_total;
        self.prev_llm_cost_nano_usd = llm_cost_total;
        self.llm_budget_exhausted_sent |= llm_budget_exhausted;
        self.prev_errors_recorded = total_errors_recorded;
        self.last_gauges = gauges;

        let bucket_seq = self.next_bucket_seq;
        self.next_bucket_seq = self.next_bucket_seq.saturating_add(1);

        Ok(Some(MetricsDeltaMsg {
            worker_id: worker_id.to_string(),
            run_id: run_id.to_string(),
            bucket_seq,
            elapsed_ms,
            http_reqs: delta_reqs,
            http_req_failed: delta_failed,
            policy_throttled_total: delta_throttled,
            bytes_in: 0,
            bytes_out: 0,
            hdr_histogram_v2_deflate: Vec::new(),
            series_deltas,
            active_vus,
            in_flight_requests,
            retries_total: delta_retries,
            histogram_overflow_total: delta_overflow,
            interrupted_iterations_total: delta_interrupted,
            is_final,
            llm_cost_nano_usd: delta_llm_cost,
            llm_budget_exhausted,
            recent_errors,
        }))
    }
}

#[cfg(test)]
mod tests {
    use loadbench_core::metrics::histogram::new_u32_shard;

    use super::*;

    #[test]
    fn lossless_v2_deflate_merge_and_idempotent_dedup() {
        let mut h1 = new_u32_shard().unwrap();
        h1.record(1_000).unwrap();
        h1.record(2_000).unwrap();
        let bytes1 = encode_histogram_v2_deflate(&h1).unwrap();

        let mut h2 = new_u32_shard().unwrap();
        h2.record(5_000).unwrap();
        let bytes2 = encode_histogram_v2_deflate(&h2).unwrap();

        let mut merger = ClusterMetricsMerger::new().unwrap();
        let msg1 = MetricsDeltaMsg {
            worker_id: "worker-1".to_string(),
            run_id: "run-1".to_string(),
            bucket_seq: 1,
            elapsed_ms: 1000,
            http_reqs: 2,
            http_req_failed: 0,
            policy_throttled_total: 0,
            bytes_in: 200,
            bytes_out: 100,
            hdr_histogram_v2_deflate: bytes1,
            series_deltas: Vec::new(),
            active_vus: 0,
            in_flight_requests: 0,
            retries_total: 0,
            histogram_overflow_total: 0,
            interrupted_iterations_total: 0,
            is_final: false,
            llm_cost_nano_usd: 0,
            llm_budget_exhausted: false,
            recent_errors: Vec::new(),
        };
        let msg2 = MetricsDeltaMsg {
            worker_id: "worker-2".to_string(),
            run_id: "run-1".to_string(),
            bucket_seq: 1,
            elapsed_ms: 1000,
            http_reqs: 1,
            http_req_failed: 1,
            policy_throttled_total: 0,
            bytes_in: 100,
            bytes_out: 50,
            hdr_histogram_v2_deflate: bytes2,
            series_deltas: Vec::new(),
            active_vus: 0,
            in_flight_requests: 0,
            retries_total: 0,
            histogram_overflow_total: 0,
            interrupted_iterations_total: 0,
            is_final: false,
            llm_cost_nano_usd: 0,
            llm_budget_exhausted: false,
            recent_errors: Vec::new(),
        };

        assert_eq!(merger.merge_delta(&msg1).unwrap(), MergeOutcome::Merged);
        assert_eq!(merger.merge_delta(&msg2).unwrap(), MergeOutcome::Merged);
        // Duplicate (worker-1, 1) must be ignored idempotently.
        assert_eq!(
            merger.merge_delta(&msg1).unwrap(),
            MergeOutcome::DuplicateIgnored
        );

        assert_eq!(merger.total_http_reqs(), 3);
        assert_eq!(merger.total_http_req_failed(), 1);
        assert_eq!(merger.merged_bucket_count(), 2);
        assert_eq!(merger.duplicate_bucket_count(), 1);
        assert_eq!(merger.histogram().len(), 3);
        assert!(merger.histogram().max() >= 5_000);
    }

    #[test]
    fn bounded_delta_buffer_evicts_oldest_under_backpressure() {
        let mut buf = BoundedDeltaBuffer::new(3);
        for seq in 1..=5 {
            let outcome = buf.push(MetricsDeltaMsg {
                worker_id: "w1".to_string(),
                run_id: "run-1".to_string(),
                bucket_seq: seq,
                elapsed_ms: seq * 1000,
                http_reqs: 10,
                http_req_failed: 0,
                policy_throttled_total: 0,
                bytes_in: 0,
                bytes_out: 0,
                hdr_histogram_v2_deflate: Vec::new(),
                series_deltas: Vec::new(),
                active_vus: 0,
                in_flight_requests: 0,
                retries_total: 0,
                histogram_overflow_total: 0,
                interrupted_iterations_total: 0,
                is_final: false,
                llm_cost_nano_usd: 0,
                llm_budget_exhausted: false,
                recent_errors: Vec::new(),
            });
            assert!(outcome.buffered_len <= 3);
        }
        assert_eq!(buf.len(), 3);
        assert_eq!(buf.dropped_count(), 2);
        let seqs: Vec<u64> = buf.pending().iter().map(|m| m.bucket_seq).collect();
        assert_eq!(seqs, vec![3, 4, 5]);

        let acked = buf.ack_up_to(4);
        assert_eq!(acked, 2);
        assert_eq!(buf.len(), 1);
        assert_eq!(buf.pending().front().unwrap().bucket_seq, 5);
    }

    #[test]
    fn series_deltas_merge_without_double_counting_run_total() {
        let mut h_2xx = new_u32_shard().unwrap();
        h_2xx.record(1_000).unwrap();
        h_2xx.record(2_000).unwrap();
        let enc_2xx = encode_histogram_v2_deflate(&h_2xx).unwrap();

        let mut h_5xx = new_u32_shard().unwrap();
        h_5xx.record(8_000).unwrap();
        let enc_5xx = encode_histogram_v2_deflate(&h_5xx).unwrap();

        let mut merger = ClusterMetricsMerger::new().unwrap();

        // Case 1: series_deltas only (hdr_histogram_v2_deflate empty) -> adds to run_total + by_key.
        let msg_series_only = MetricsDeltaMsg {
            worker_id: "w1".to_string(),
            run_id: "r1".to_string(),
            bucket_seq: 1,
            elapsed_ms: 500,
            http_reqs: 3,
            http_req_failed: 1,
            policy_throttled_total: 0,
            bytes_in: 0,
            bytes_out: 0,
            hdr_histogram_v2_deflate: Vec::new(),
            series_deltas: vec![
                SeriesMetricsDelta {
                    scenario: "checkout".to_string(),
                    step: "pay".to_string(),
                    status_class: "2xx".to_string(),
                    hdr_histogram_v2_deflate: enc_2xx.clone(),
                    overflow_count: 0,
                },
                SeriesMetricsDelta {
                    scenario: "checkout".to_string(),
                    step: "pay".to_string(),
                    status_class: "5xx".to_string(),
                    hdr_histogram_v2_deflate: enc_5xx,
                    overflow_count: 1,
                },
            ],
            active_vus: 4,
            in_flight_requests: 2,
            retries_total: 1,
            histogram_overflow_total: 1,
            interrupted_iterations_total: 0,
            is_final: false,
            llm_cost_nano_usd: 0,
            llm_budget_exhausted: false,
            recent_errors: Vec::new(),
        };
        assert_eq!(
            merger.merge_delta(&msg_series_only).unwrap(),
            MergeOutcome::Merged
        );
        assert_eq!(merger.histogram().len(), 3);
        assert_eq!(merger.histogram_aggregator().run_total().len(), 3);
        assert_eq!(merger.active_vus(), 4);
        assert_eq!(merger.in_flight_requests(), 2);

        // Case 2: Both flat histogram and series_deltas present -> must NOT double-count run_total.
        let mut h_flat = new_u32_shard().unwrap();
        h_flat.record(3_000).unwrap();
        let enc_flat = encode_histogram_v2_deflate(&h_flat).unwrap();

        let msg_both = MetricsDeltaMsg {
            worker_id: "w2".to_string(),
            run_id: "r1".to_string(),
            bucket_seq: 1,
            elapsed_ms: 500,
            http_reqs: 1,
            http_req_failed: 0,
            policy_throttled_total: 0,
            bytes_in: 0,
            bytes_out: 0,
            hdr_histogram_v2_deflate: enc_flat.clone(),
            series_deltas: vec![SeriesMetricsDelta {
                scenario: "checkout".to_string(),
                step: "pay".to_string(),
                status_class: "2xx".to_string(),
                hdr_histogram_v2_deflate: enc_flat,
                overflow_count: 0,
            }],
            active_vus: 2,
            in_flight_requests: 1,
            retries_total: 0,
            histogram_overflow_total: 0,
            interrupted_iterations_total: 0,
            is_final: false,
            llm_cost_nano_usd: 0,
            llm_budget_exhausted: false,
            recent_errors: Vec::new(),
        };
        assert_eq!(merger.merge_delta(&msg_both).unwrap(), MergeOutcome::Merged);
        assert_eq!(merger.histogram().len(), 4);
        assert_eq!(merger.histogram_aggregator().run_total().len(), 4);
        assert_eq!(
            merger
                .histogram_aggregator()
                .by_key(&MetricKey {
                    scenario: "checkout".to_string(),
                    step: "pay".to_string(),
                    status_class: StatusClass::Success2xx,
                    phase_id: None,
                })
                .unwrap()
                .len(),
            3
        );
        assert_eq!(merger.active_vus(), 6);

        // Corrupt status_class must fail atomically without mutating seen_buckets or counters.
        let msg_bad = MetricsDeltaMsg {
            worker_id: "w3".to_string(),
            run_id: "r1".to_string(),
            bucket_seq: 1,
            elapsed_ms: 500,
            http_reqs: 100,
            http_req_failed: 0,
            policy_throttled_total: 0,
            bytes_in: 0,
            bytes_out: 0,
            hdr_histogram_v2_deflate: Vec::new(),
            series_deltas: vec![SeriesMetricsDelta {
                scenario: "s".to_string(),
                step: "st".to_string(),
                status_class: "bogus".to_string(),
                hdr_histogram_v2_deflate: enc_2xx,
                overflow_count: 0,
            }],
            active_vus: 99,
            in_flight_requests: 0,
            retries_total: 0,
            histogram_overflow_total: 0,
            interrupted_iterations_total: 0,
            is_final: false,
            llm_cost_nano_usd: 0,
            llm_budget_exhausted: false,
            recent_errors: Vec::new(),
        };
        assert!(matches!(
            merger.merge_delta(&msg_bad).unwrap_err(),
            MergeError::InvalidStatusClass(_)
        ));
        assert_eq!(merger.total_http_reqs(), 4);
        assert_eq!(merger.active_vus(), 6);

        // Removing w1 clears w1's gauges.
        merger.remove_worker("w1");
        assert_eq!(merger.active_vus(), 2);
        assert_eq!(merger.in_flight_requests(), 1);
    }

    #[tokio::test]
    async fn worker_metrics_delta_extractor_subtracts_incrementally_without_mutating_runner() {
        use loadbench_core::config::{EnvOptions, ProcessEnv, validate_str_with_env};
        use loadbench_core::engine::ScenarioRunner;
        use loadbench_core::metrics::DEFAULT_ERROR_RING_CAPACITY;
        use loadbench_core::safety::{OperatorPolicy, Redactor};
        use loadbench_core::transport::{DnsMode, DnsResolver, TransportConfig};
        use std::sync::Arc;

        let yaml = r#"
version: "1"
kind: "http"
target: "https://api.example.com"
phases:
  - name: "p1"
    executor: "constant-vus"
    vus: 1
    duration: "1s"
scenarios:
  - name: "s1"
    steps:
      - name: "get_root"
        get: "/"
"#;
        let spec = validate_str_with_env(
            yaml,
            &ProcessEnv,
            EnvOptions {
                allow_unresolved_env: false,
            },
        )
        .unwrap()
        .spec
        .unwrap();
        let effective = OperatorPolicy::default().intersect(&spec.safety);
        let dns = Arc::new(DnsResolver::new(DnsMode::Cache).unwrap());
        let runner = ScenarioRunner::new(
            spec,
            effective,
            None,
            Redactor::new(),
            TransportConfig::default(),
            dns,
            DEFAULT_ERROR_RING_CAPACITY,
        )
        .await
        .unwrap();

        let stamp = PhaseStamp {
            phase_id: 0,
            record_metrics: true,
        };
        let key = MetricKey {
            scenario: "s1".to_string(),
            step: "get_root".to_string(),
            status_class: StatusClass::Success2xx,
            phase_id: None,
        };
        {
            let mut agg = runner.histogram_aggregator().lock().unwrap();
            agg.record_sample(stamp, key.clone(), 1_200).unwrap();
            agg.record_counters(
                stamp,
                CounterDelta {
                    http_reqs_total: 1,
                    ..Default::default()
                },
            );
        }

        let mut extractor = WorkerMetricsDeltaExtractor::new();
        let d1 = extractor
            .extract_from_runner(&runner, "w1", "r1", 100, false)
            .unwrap()
            .expect("first delta");
        assert_eq!(d1.bucket_seq, 1);
        assert_eq!(d1.http_reqs, 1);
        assert_eq!(d1.series_deltas.len(), 1);
        assert!(!d1.is_final);

        // Record a second sample and extract final delta.
        {
            let mut agg = runner.histogram_aggregator().lock().unwrap();
            agg.record_sample(stamp, key.clone(), 4_500).unwrap();
            agg.record_counters(
                stamp,
                CounterDelta {
                    http_reqs_total: 1,
                    ..Default::default()
                },
            );
        }
        let d2 = extractor
            .extract_from_runner(&runner, "w1", "r1", 200, true)
            .unwrap()
            .expect("final delta");
        assert_eq!(d2.bucket_seq, 2);
        assert_eq!(d2.http_reqs, 1);
        assert!(d2.is_final);

        // Runner's internal aggregator must remain untouched (still 2 samples).
        assert_eq!(
            runner
                .histogram_aggregator()
                .lock()
                .unwrap()
                .by_key(&key)
                .unwrap()
                .len(),
            2
        );

        let mut merger = ClusterMetricsMerger::new().unwrap();
        merger.merge_delta(&d1).unwrap();
        merger.merge_delta(&d2).unwrap();
        assert_eq!(merger.total_http_reqs(), 2);
        assert_eq!(merger.histogram().len(), 2);
        assert_eq!(merger.finished_worker_count(), 1);
    }

    #[test]
    fn recent_errors_merge_idempotently_scrub_secrets_and_enforce_bounds() {
        let redactor = Redactor::new();
        redactor.add_global_secret("super_secret_token_999");

        let mut merger = ClusterMetricsMerger::new().unwrap();
        assert!(merger.recent_errors().is_empty());

        let long_err = format!("{} super_secret_token_999", "x".repeat(600));
        let msg_w1 = MetricsDeltaMsg {
            worker_id: "w1".to_string(),
            run_id: "r1".to_string(),
            bucket_seq: 1,
            elapsed_ms: 100,
            recent_errors: vec![ErrorTailEntry {
                timestamp_unix_ms: 10,
                scenario: "scn super_secret_token_999".to_string(),
                step: "/items?token=secret123&ok=1".to_string(),
                status: Some(502),
                error: long_err,
                worker_id: String::new(),
            }],
            ..Default::default()
        };
        assert_eq!(
            merger
                .merge_delta_with_redactor(&msg_w1, Some(&redactor))
                .unwrap(),
            MergeOutcome::Merged
        );
        // Duplicate bucket must not duplicate recent_errors.
        assert_eq!(
            merger
                .merge_delta_with_redactor(&msg_w1, Some(&redactor))
                .unwrap(),
            MergeOutcome::DuplicateIgnored
        );
        let tail = merger.recent_errors();
        assert_eq!(tail.len(), 1);
        assert_eq!(tail[0].worker_id, "w1");
        assert!(!tail[0].scenario.contains("super_secret_token_999"));
        assert!(tail[0].scenario.contains("[REDACTED]"));
        assert!(!tail[0].step.contains("secret123"));
        assert!(tail[0].step.contains("[REDACTED]"));
        assert_eq!(tail[0].error.chars().count(), LIVE_ERROR_MESSAGE_MAX_CHARS);
        assert!(!tail[0].error.contains("super_secret_token_999"));

        // Push 25 more entries across w2 to verify 20-entry FIFO bound retaining newest 20.
        let batch: Vec<ErrorTailEntry> = (1..=25)
            .map(|i| ErrorTailEntry {
                timestamp_unix_ms: 100 + i,
                scenario: "s".to_string(),
                step: format!("step-{i}"),
                status: Some(500),
                error: format!("err-{i}"),
                worker_id: "w2".to_string(),
            })
            .collect();
        let msg_w2 = MetricsDeltaMsg {
            worker_id: "w2".to_string(),
            run_id: "r1".to_string(),
            bucket_seq: 1,
            elapsed_ms: 200,
            recent_errors: batch,
            ..Default::default()
        };
        assert_eq!(
            merger
                .merge_delta_with_redactor(&msg_w2, Some(&redactor))
                .unwrap(),
            MergeOutcome::Merged
        );
        let bounded = merger.recent_errors();
        assert_eq!(bounded.len(), LIVE_ERROR_TAIL_CAP);
        assert_eq!(bounded[0].step, "step-6");
        assert_eq!(bounded[19].step, "step-25");
        assert_eq!(bounded[19].worker_id, "w2");
    }
}

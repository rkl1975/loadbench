//! Lazy per-thread `Histogram<u32>` shards and `Histogram<u64>` run-total aggregates.

use std::cell::RefCell;
use std::collections::HashMap;
use std::io::Cursor;

use hdrhistogram::Histogram;
use hdrhistogram::serialization::{
    DeserializeError, Deserializer, Serializer, V2DeflateSerializeError, V2DeflateSerializer,
};
use thiserror::Error;
use tokio::sync::mpsc;

use super::{CounterDelta, MetricKey, PhaseStamp};

/// Minimum trackable latency in microseconds (1 µs).
pub const HISTOGRAM_MIN_US: u64 = 1;

/// Maximum trackable latency in microseconds (1 hour = 3,600,000,000 µs).
pub const HISTOGRAM_MAX_US: u64 = 3_600_000_000;

/// Significant figures for fixed-bound HDRHistograms.
pub const HISTOGRAM_SIGFIG: u8 = 3;

/// Errors raised during histogram shard creation, serialization, or aggregation.
#[derive(Debug, Error)]
pub enum HistogramError {
    #[error("failed to construct HDRHistogram: {0}")]
    Creation(#[from] hdrhistogram::CreationError),
    #[error("failed to serialize HDRHistogram shard: {0}")]
    Serialize(#[from] V2DeflateSerializeError),
    #[error("failed to deserialize HDRHistogram delta: {0}")]
    Deserialize(String),
    #[error("failed to merge HDRHistogram delta: {0}")]
    Addition(#[from] hdrhistogram::AdditionError),
    #[error("failed to record sample into HDRHistogram: {0}")]
    Record(#[from] hdrhistogram::RecordError),
    #[error("metrics flush channel closed")]
    ChannelClosed,
    #[error("metrics flush channel full")]
    ChannelFull,
}

impl From<DeserializeError> for HistogramError {
    fn from(err: DeserializeError) -> Self {
        Self::Deserialize(err.to_string())
    }
}

/// Construct a fixed-bound `Histogram<u32>` shard (`1µs..=3_600_000_000µs`, sigfig `3`).
pub fn new_u32_shard() -> Result<Histogram<u32>, HistogramError> {
    Ok(Histogram::<u32>::new_with_bounds(
        HISTOGRAM_MIN_US,
        HISTOGRAM_MAX_US,
        HISTOGRAM_SIGFIG,
    )?)
}

/// Construct a fixed-bound `Histogram<u64>` aggregate (`1µs..=3_600_000_000µs`, sigfig `3`).
pub fn new_u64_aggregate() -> Result<Histogram<u64>, HistogramError> {
    Ok(Histogram::<u64>::new_with_bounds(
        HISTOGRAM_MIN_US,
        HISTOGRAM_MAX_US,
        HISTOGRAM_SIGFIG,
    )?)
}

/// Per-thread lazily allocated `Histogram<u32>` shard with clamping & overflow tracking.
#[derive(Debug, Clone)]
pub struct LatencyShard {
    hist: Histogram<u32>,
    overflow_count: u64,
}

impl LatencyShard {
    /// Allocate a new fixed-bound `Histogram<u32>` shard.
    pub fn new() -> Result<Self, HistogramError> {
        Ok(Self {
            hist: new_u32_shard()?,
            overflow_count: 0,
        })
    }

    /// Record a latency sample in microseconds, clamping outliers to `1µs..=1h`.
    ///
    /// Samples above `HISTOGRAM_MAX_US` (or saturating a `u32` bucket) increment `overflow_count`.
    pub fn record_us(&mut self, latency_us: u64) {
        let clamped = if latency_us > HISTOGRAM_MAX_US {
            self.overflow_count = self.overflow_count.saturating_add(1);
            HISTOGRAM_MAX_US
        } else if latency_us < HISTOGRAM_MIN_US {
            HISTOGRAM_MIN_US
        } else {
            latency_us
        };

        if self.hist.record(clamped).is_err() {
            self.overflow_count = self.overflow_count.saturating_add(1);
        }
    }

    /// Number of samples currently buffered in this shard.
    #[must_use]
    pub fn len(&self) -> u64 {
        self.hist.len()
    }

    /// Whether this shard has no buffered samples and no overflow count.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.hist.is_empty() && self.overflow_count == 0
    }

    /// Number of clamped/overflowed samples since last flush.
    #[must_use]
    pub const fn overflow_count(&self) -> u64 {
        self.overflow_count
    }

    /// Access the underlying `Histogram<u32>`.
    #[must_use]
    pub const fn histogram(&self) -> &Histogram<u32> {
        &self.hist
    }

    /// Reset buffered samples and overflow count for reuse across pooled steps.
    #[cfg_attr(not(feature = "protocols"), allow(dead_code))]
    pub(crate) fn reset(&mut self) {
        self.hist.reset();
        self.overflow_count = 0;
    }

    /// Serialize this shard using `V2DeflateSerializer` and reset it for reuse.
    pub fn serialize_and_reset(&mut self) -> Result<(Vec<u8>, u64), HistogramError> {
        let mut buf = Vec::new();
        let mut serializer = V2DeflateSerializer::new();
        serializer.serialize(&self.hist, &mut buf)?;
        let overflow = self.overflow_count;
        self.overflow_count = 0;
        self.hist.reset();
        Ok((buf, overflow))
    }
}

/// Serialized `Histogram<u32>` delta flushed from a runtime worker thread.
#[derive(Debug, Clone)]
pub struct HistogramDelta {
    pub stamp: PhaseStamp,
    pub key: MetricKey,
    pub encoded_v2_deflate: Vec<u8>,
    pub overflow_count: u64,
}

/// Batch of histogram deltas and counter deltas sent over a bounded channel.
#[derive(Debug, Clone, Default)]
pub struct MetricsFlushPayload {
    pub histograms: Vec<HistogramDelta>,
    pub counters: Vec<(PhaseStamp, CounterDelta)>,
}

impl MetricsFlushPayload {
    /// Returns `true` if there are no histogram or counter deltas in this payload.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.histograms.is_empty() && self.counters.is_empty()
    }
}

/// Per-runtime-worker-thread metrics buffer with lazy shard allocation.
#[derive(Debug, Default)]
pub struct WorkerMetricsBuffer {
    shards: HashMap<(PhaseStamp, MetricKey), LatencyShard>,
    counters: HashMap<PhaseStamp, CounterDelta>,
}

impl WorkerMetricsBuffer {
    /// Create an empty worker metrics buffer (no histograms allocated yet).
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Number of lazily allocated shards currently held by this worker thread.
    #[must_use]
    pub fn allocated_shard_count(&self) -> usize {
        self.shards.len()
    }

    /// Record a latency sample into the lazily allocated shard for `(stamp, key)`.
    pub fn record_latency(
        &mut self,
        stamp: PhaseStamp,
        key: MetricKey,
        latency_us: u64,
    ) -> Result<(), HistogramError> {
        let map_key = (stamp, key);
        if let Some(shard) = self.shards.get_mut(&map_key) {
            shard.record_us(latency_us);
            return Ok(());
        }
        let mut shard = LatencyShard::new()?;
        shard.record_us(latency_us);
        self.shards.insert(map_key, shard);
        Ok(())
    }

    /// Record counter deltas attributed to `stamp`.
    pub fn record_counters(&mut self, stamp: PhaseStamp, delta: CounterDelta) {
        self.counters.entry(stamp).or_default().add_assign(delta);
    }

    /// Serialize and reset all non-empty shards and drain counter deltas.
    pub fn drain_payload(&mut self) -> Result<MetricsFlushPayload, HistogramError> {
        let mut histograms = Vec::new();
        for ((stamp, key), shard) in &mut self.shards {
            if shard.is_empty() {
                continue;
            }
            let (encoded_v2_deflate, overflow_count) = shard.serialize_and_reset()?;
            histograms.push(HistogramDelta {
                stamp: *stamp,
                key: key.clone(),
                encoded_v2_deflate,
                overflow_count,
            });
        }

        let counters: Vec<(PhaseStamp, CounterDelta)> = self.counters.drain().collect();
        Ok(MetricsFlushPayload {
            histograms,
            counters,
        })
    }

    /// Non-blocking flush over a bounded `mpsc::Sender<MetricsFlushPayload>`.
    pub fn try_flush_to(
        &mut self,
        tx: &mpsc::Sender<MetricsFlushPayload>,
    ) -> Result<bool, HistogramError> {
        let payload = self.drain_payload()?;
        if payload.is_empty() {
            return Ok(false);
        }
        tx.try_send(payload).map_err(|err| match err {
            mpsc::error::TrySendError::Full(_) => HistogramError::ChannelFull,
            mpsc::error::TrySendError::Closed(_) => HistogramError::ChannelClosed,
        })?;
        Ok(true)
    }

    /// Async flush over a bounded `mpsc::Sender<MetricsFlushPayload>`.
    pub async fn flush_to(
        &mut self,
        tx: &mpsc::Sender<MetricsFlushPayload>,
    ) -> Result<bool, HistogramError> {
        let payload = self.drain_payload()?;
        if payload.is_empty() {
            return Ok(false);
        }
        tx.send(payload)
            .await
            .map_err(|_| HistogramError::ChannelClosed)?;
        Ok(true)
    }
}

thread_local! {
    static WORKER_METRICS_BUFFER: RefCell<WorkerMetricsBuffer> = RefCell::new(WorkerMetricsBuffer::new());
}

/// Access the current runtime worker thread's lazily allocated [`WorkerMetricsBuffer`].
pub fn with_worker_metrics<F, R>(f: F) -> R
where
    F: FnOnce(&mut WorkerMetricsBuffer) -> R,
{
    WORKER_METRICS_BUFFER.with(|cell| f(&mut cell.borrow_mut()))
}

/// Merge an in-memory `Histogram<u32>` shard directly into a `Histogram<u64>` aggregate.
pub fn merge_u32_into_u64(
    target: &mut Histogram<u64>,
    shard: &Histogram<u32>,
) -> Result<(), HistogramError> {
    for iter_val in shard.iter_recorded() {
        let count = u64::from(iter_val.count_at_value());
        if count > 0 {
            target.record_n(iter_val.value_iterated_to(), count)?;
        }
    }
    Ok(())
}

/// Run-total and coordinator-level `Histogram<u64>` aggregator.
///
/// Only samples stamped with `record_metrics: true` at dispatch time are merged into
/// `run_total` and `by_key` measurement histograms.
#[derive(Debug)]
pub struct HistogramAggregator {
    run_total: Histogram<u64>,
    by_key: HashMap<MetricKey, Histogram<u64>>,
    overflow_count: u64,
    warmup_excluded_samples: u64,
    counters_by_phase: HashMap<PhaseStamp, CounterDelta>,
    recorded_counters: CounterDelta,
}

impl HistogramAggregator {
    /// Create a new `Histogram<u64>` run-total aggregator.
    pub fn new() -> Result<Self, HistogramError> {
        Ok(Self {
            run_total: new_u64_aggregate()?,
            by_key: HashMap::new(),
            overflow_count: 0,
            warmup_excluded_samples: 0,
            counters_by_phase: HashMap::new(),
            recorded_counters: CounterDelta::default(),
        })
    }

    /// Ingest a flushed batch of `V2Deflate`-encoded `Histogram<u32>` deltas and counters.
    pub fn ingest_payload(&mut self, payload: MetricsFlushPayload) -> Result<(), HistogramError> {
        let mut deserializer = Deserializer::new();
        for delta in payload.histograms {
            let mut cursor = Cursor::new(&delta.encoded_v2_deflate);
            let hist_u64: Histogram<u64> = deserializer.deserialize(&mut cursor)?;

            if delta.stamp.record_metrics {
                self.run_total.add(&hist_u64)?;
                let entry = match self.by_key.get_mut(&delta.key) {
                    Some(existing) => existing,
                    None => {
                        self.by_key.insert(delta.key.clone(), new_u64_aggregate()?);
                        self.by_key
                            .get_mut(&delta.key)
                            .expect("inserted histogram must exist")
                    }
                };
                entry.add(&hist_u64)?;
                self.overflow_count = self.overflow_count.saturating_add(delta.overflow_count);
            } else {
                self.warmup_excluded_samples = self
                    .warmup_excluded_samples
                    .saturating_add(hist_u64.len())
                    .saturating_add(delta.overflow_count);
            }
        }

        for (stamp, delta) in payload.counters {
            self.record_counters(stamp, delta);
        }

        Ok(())
    }

    /// Record a single latency sample in microseconds directly into the aggregator.
    ///
    /// Samples stamped `record_metrics: false` are excluded from `run_total` and `by_key`
    /// and counted in `warmup_excluded_samples`.
    pub fn record_sample(
        &mut self,
        stamp: PhaseStamp,
        key: MetricKey,
        latency_us: u64,
    ) -> Result<(), HistogramError> {
        if !stamp.record_metrics {
            self.warmup_excluded_samples = self.warmup_excluded_samples.saturating_add(1);
            return Ok(());
        }

        let clamped = if latency_us > HISTOGRAM_MAX_US {
            self.overflow_count = self.overflow_count.saturating_add(1);
            HISTOGRAM_MAX_US
        } else if latency_us < HISTOGRAM_MIN_US {
            HISTOGRAM_MIN_US
        } else {
            latency_us
        };

        if self.run_total.record(clamped).is_err() {
            self.overflow_count = self.overflow_count.saturating_add(1);
        }

        let entry = match self.by_key.get_mut(&key) {
            Some(existing) => existing,
            None => {
                self.by_key.insert(key.clone(), new_u64_aggregate()?);
                self.by_key
                    .get_mut(&key)
                    .expect("inserted histogram must exist")
            }
        };
        if entry.record(clamped).is_err() {
            self.overflow_count = self.overflow_count.saturating_add(1);
        }

        Ok(())
    }

    /// Record counter deltas attributed to `stamp`.
    pub fn record_counters(&mut self, stamp: PhaseStamp, delta: CounterDelta) {
        self.counters_by_phase
            .entry(stamp)
            .or_default()
            .add_assign(delta);
        if stamp.record_metrics {
            self.recorded_counters.add_assign(delta);
        }
    }

    /// Merge an already-decoded `Histogram<u64>` delta for `(stamp, key)` into this aggregator.
    ///
    /// When `include_in_run_total` is `true` and `stamp.record_metrics` is `true`, also adds
    /// `hist` to `run_total` and `overflow_count` to `self.overflow_count`.
    pub fn merge_histogram_delta(
        &mut self,
        stamp: PhaseStamp,
        key: MetricKey,
        hist: &Histogram<u64>,
        overflow_count: u64,
        include_in_run_total: bool,
    ) -> Result<(), HistogramError> {
        if stamp.record_metrics {
            if include_in_run_total {
                self.run_total.add(hist)?;
                self.overflow_count = self.overflow_count.saturating_add(overflow_count);
            }
            let entry = match self.by_key.get_mut(&key) {
                Some(existing) => existing,
                None => {
                    self.by_key.insert(key.clone(), new_u64_aggregate()?);
                    self.by_key
                        .get_mut(&key)
                        .expect("inserted histogram must exist")
                }
            };
            entry.add(hist)?;
        } else {
            self.warmup_excluded_samples = self
                .warmup_excluded_samples
                .saturating_add(hist.len())
                .saturating_add(overflow_count);
        }
        Ok(())
    }

    /// Add a pre-decoded `Histogram<u64>` delta directly into `run_total` and `overflow_count`.
    pub fn add_run_total_histogram(
        &mut self,
        hist: &Histogram<u64>,
        overflow_count: u64,
    ) -> Result<(), HistogramError> {
        self.run_total.add(hist)?;
        self.overflow_count = self.overflow_count.saturating_add(overflow_count);
        Ok(())
    }

    /// Run-total `Histogram<u64>` across all `record_metrics: true` requests.
    #[must_use]
    pub const fn run_total(&self) -> &Histogram<u64> {
        &self.run_total
    }

    /// Per-label `Histogram<u64>` across all `record_metrics: true` requests.
    #[must_use]
    pub fn by_key(&self, key: &MetricKey) -> Option<&Histogram<u64>> {
        self.by_key.get(key)
    }

    /// Iterate over all per-label `Histogram<u64>` entries.
    pub fn iter_by_key(&self) -> impl Iterator<Item = (&MetricKey, &Histogram<u64>)> {
        self.by_key.iter()
    }

    /// Total clamped/overflowed samples for `record_metrics: true` requests.
    #[must_use]
    pub const fn overflow_count(&self) -> u64 {
        self.overflow_count
    }

    /// Total samples excluded because they were stamped `record_metrics: false` at dispatch.
    #[must_use]
    pub const fn warmup_excluded_samples(&self) -> u64 {
        self.warmup_excluded_samples
    }

    /// Aggregated counters for `record_metrics: true` phases.
    #[must_use]
    pub const fn recorded_counters(&self) -> CounterDelta {
        self.recorded_counters
    }

    /// Aggregated counters for a specific [`PhaseStamp`].
    #[must_use]
    pub fn phase_counters(&self, stamp: PhaseStamp) -> CounterDelta {
        self.counters_by_phase
            .get(&stamp)
            .copied()
            .unwrap_or_default()
    }
}

/// Drain a bounded [`mpsc::Receiver<MetricsFlushPayload>`] into a [`HistogramAggregator`].
pub async fn collect_from_channel(
    mut rx: mpsc::Receiver<MetricsFlushPayload>,
) -> Result<HistogramAggregator, HistogramError> {
    let mut agg = HistogramAggregator::new()?;
    while let Some(payload) = rx.recv().await {
        agg.ingest_payload(payload)?;
    }
    Ok(agg)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::metrics::StatusClass;

    fn sample_key(step: &str) -> MetricKey {
        MetricKey {
            scenario: "checkout".to_string(),
            step: step.to_string(),
            status_class: StatusClass::Success2xx,
            phase_id: None,
        }
    }

    #[tokio::test]
    async fn lazy_shards_flush_over_bounded_channel_and_reset() {
        let mut worker = WorkerMetricsBuffer::new();
        assert_eq!(worker.allocated_shard_count(), 0);

        let peak = PhaseStamp {
            phase_id: 1,
            record_metrics: true,
        };
        worker
            .record_latency(peak, sample_key("login"), 1_500)
            .expect("record should succeed");
        assert_eq!(worker.allocated_shard_count(), 1);

        let (tx, rx) = mpsc::channel(8);
        let flushed = worker.flush_to(&tx).await.expect("flush should succeed");
        assert!(flushed);
        // Second flush without new samples should be a no-op because shard was reset.
        let flushed_again = worker.flush_to(&tx).await.expect("flush should succeed");
        assert!(!flushed_again);
        drop(tx);

        let agg = collect_from_channel(rx)
            .await
            .expect("collect must succeed");
        assert_eq!(agg.run_total().len(), 1);
        assert!(agg.run_total().value_at_quantile(0.99) >= 1_490);
    }

    #[tokio::test]
    async fn dispatch_phase_stamp_excludes_warmup_even_if_finished_late() {
        let warmup = PhaseStamp {
            phase_id: 0,
            record_metrics: false,
        };
        let measurement = PhaseStamp {
            phase_id: 1,
            record_metrics: true,
        };

        let mut worker = WorkerMetricsBuffer::new();
        // Simulated: request dispatched during warmup, finishes after boundary, still carries `warmup`.
        worker
            .record_latency(warmup, sample_key("0:GET:/healthz"), 250_000)
            .expect("record warmup");
        worker.record_counters(
            warmup,
            CounterDelta {
                http_reqs_total: 1,
                retries_total: 0,
                http_req_failed: 0,
                policy_throttled_total: 0,
            },
        );

        // Request dispatched during measurement phase.
        worker
            .record_latency(measurement, sample_key("0:GET:/healthz"), 10_000)
            .expect("record measurement");
        worker.record_counters(
            measurement,
            CounterDelta {
                http_reqs_total: 1,
                retries_total: 0,
                http_req_failed: 0,
                policy_throttled_total: 0,
            },
        );

        let (tx, rx) = mpsc::channel(4);
        worker.flush_to(&tx).await.expect("flush");
        drop(tx);

        let agg = collect_from_channel(rx).await.expect("collect");
        assert_eq!(agg.run_total().len(), 1);
        assert_eq!(agg.warmup_excluded_samples(), 1);
        // Measurement max must be ~10_000µs, never polluted by the 250_000µs warmup sample.
        assert!(agg.run_total().max() < 20_000);
        assert_eq!(agg.recorded_counters().http_reqs_total, 1);
        assert_eq!(agg.phase_counters(warmup).http_reqs_total, 1);
    }

    #[test]
    fn u32_shards_merge_into_u64_aggregate_without_overflow_past_u32_max() {
        let mut shard1 = new_u32_shard().expect("shard1");
        shard1
            .record_n(5_000, u32::MAX)
            .expect("record u32::MAX samples");

        let mut shard2 = new_u32_shard().expect("shard2");
        shard2
            .record_n(5_000, 1_000_000)
            .expect("record 1M more samples");

        let mut agg = new_u64_aggregate().expect("u64 aggregate");
        merge_u32_into_u64(&mut agg, &shard1).expect("merge shard1");
        merge_u32_into_u64(&mut agg, &shard2).expect("merge shard2");

        let expected_total = u64::from(u32::MAX) + 1_000_000;
        assert_eq!(agg.len(), expected_total);
        assert!(agg.len() > u64::from(u32::MAX));
        assert_eq!(agg.count_at(5_000), expected_total);
    }

    #[test]
    fn overflow_counter_tracks_samples_above_one_hour() {
        let mut shard = LatencyShard::new().expect("shard");
        shard.record_us(HISTOGRAM_MAX_US + 500);
        assert_eq!(shard.overflow_count(), 1);
        assert_eq!(shard.len(), 1);

        let (bytes, overflow) = shard.serialize_and_reset().expect("serialize");
        assert_eq!(overflow, 1);
        assert!(!bytes.is_empty());
        assert!(shard.is_empty());
    }

    #[test]
    fn aggregator_record_sample_and_record_counters_respect_phase_stamp() {
        let mut agg = HistogramAggregator::new().expect("agg");
        let warmup = PhaseStamp {
            phase_id: 0,
            record_metrics: false,
        };
        let steady = PhaseStamp {
            phase_id: 1,
            record_metrics: true,
        };

        agg.record_sample(warmup, sample_key("step_a"), 500)
            .expect("warmup sample");
        agg.record_counters(
            warmup,
            CounterDelta {
                http_reqs_total: 1,
                ..Default::default()
            },
        );

        agg.record_sample(steady, sample_key("step_a"), 2_000)
            .expect("steady sample");
        agg.record_sample(steady, sample_key("step_a"), HISTOGRAM_MAX_US + 10)
            .expect("overflow sample");
        agg.record_counters(
            steady,
            CounterDelta {
                http_reqs_total: 2,
                http_req_failed: 1,
                ..Default::default()
            },
        );

        assert_eq!(agg.warmup_excluded_samples(), 1);
        assert_eq!(agg.overflow_count(), 1);
        assert_eq!(agg.run_total().len(), 2);
        assert_eq!(agg.by_key(&sample_key("step_a")).unwrap().len(), 2);
        assert_eq!(agg.recorded_counters().http_reqs_total, 2);
        assert_eq!(agg.recorded_counters().http_req_failed, 1);
        assert_eq!(agg.phase_counters(warmup).http_reqs_total, 1);
    }
}

//! Run-total and coordinator-level `Histogram<u64>` aggregator.

use std::collections::HashMap;
use std::io::Cursor;

use hdrhistogram::Histogram;
use hdrhistogram::serialization::Deserializer;
use tokio::sync::mpsc;

use crate::metrics::{CounterDelta, MetricKey, PhaseStamp};

use super::shard::{
    HISTOGRAM_MAX_US, HISTOGRAM_MIN_US, HistogramError, MetricsFlushPayload, new_u64_aggregate,
};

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
    #[cfg(test)]
    #[must_use]
    pub(crate) fn phase_counters(&self, stamp: PhaseStamp) -> CounterDelta {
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

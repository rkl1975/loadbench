//! Lazy per-thread `Histogram<u32>` shards, flush payloads, and worker buffers.

use std::collections::HashMap;

use hdrhistogram::Histogram;
use hdrhistogram::serialization::{
    DeserializeError, Serializer, V2DeflateSerializeError, V2DeflateSerializer,
};
use thiserror::Error;
use tokio::sync::mpsc;

use crate::metrics::{CounterDelta, MetricKey, PhaseStamp};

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
    #[cfg(test)]
    #[must_use]
    pub(crate) fn allocated_shard_count(&self) -> usize {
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

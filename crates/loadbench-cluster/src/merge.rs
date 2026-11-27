//! Lossless `(worker_id, bucket_seq)` deduplicated `HdrHistogram` delta merging
//! and bounded worker-side unacked delta buffering.

use std::collections::{HashSet, VecDeque};
use std::io::Cursor;

use hdrhistogram::Histogram;
use hdrhistogram::serialization::{
    Deserializer, Serializer, V2DeflateSerializeError, V2DeflateSerializer,
};
use loadbench_core::metrics::histogram::{HistogramError, new_u64_aggregate};
use thiserror::Error;

use crate::pb::MetricsDeltaMsg;

/// Default capacity of the worker-side unacked `MetricsDeltaMsg` ring buffer.
pub const DEFAULT_UNACKED_BUFFER_CAPACITY: usize = 256;

/// Errors raised while encoding, decoding, or merging cluster histogram deltas.
#[derive(Debug, Error)]
pub enum MergeError {
    #[error("worker_id must not be empty")]
    EmptyWorkerId,

    #[error("histogram construction error: {0}")]
    Histogram(#[from] HistogramError),

    #[error("failed to serialize HdrHistogram delta: {0}")]
    Serialize(#[from] V2DeflateSerializeError),

    #[error("failed to deserialize HdrHistogram delta: {0}")]
    Deserialize(String),

    #[error("failed to merge HdrHistogram delta: {0}")]
    Addition(#[from] hdrhistogram::AdditionError),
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
    total_http_reqs: u64,
    total_http_req_failed: u64,
    total_policy_throttled: u64,
    total_bytes_in: u64,
    total_bytes_out: u64,
    merged_bucket_count: u64,
    duplicate_bucket_count: u64,
}

impl ClusterMetricsMerger {
    /// Construct a new [`ClusterMetricsMerger`] with a fixed-bound `Histogram<u64>` aggregate.
    pub fn new() -> Result<Self, MergeError> {
        Ok(Self {
            seen_buckets: HashSet::new(),
            run_total_histogram: new_u64_aggregate()?,
            total_http_reqs: 0,
            total_http_req_failed: 0,
            total_policy_throttled: 0,
            total_bytes_in: 0,
            total_bytes_out: 0,
            merged_bucket_count: 0,
            duplicate_bucket_count: 0,
        })
    }

    /// Merge a worker [`MetricsDeltaMsg`] idempotently keyed by `(worker_id, bucket_seq)`.
    ///
    /// Deserializes the `V2DeflateSerializer` payload before mutating any state so a corrupt
    /// payload cannot poison deduplication or counter totals.
    pub fn merge_delta(&mut self, msg: &MetricsDeltaMsg) -> Result<MergeOutcome, MergeError> {
        if msg.worker_id.trim().is_empty() {
            return Err(MergeError::EmptyWorkerId);
        }

        let key = (msg.worker_id.clone(), msg.bucket_seq);
        if self.seen_buckets.contains(&key) {
            self.duplicate_bucket_count = self.duplicate_bucket_count.saturating_add(1);
            return Ok(MergeOutcome::DuplicateIgnored);
        }

        if !msg.hdr_histogram_v2_deflate.is_empty() {
            let decoded = decode_histogram_v2_deflate(&msg.hdr_histogram_v2_deflate)?;
            self.run_total_histogram.add(&decoded)?;
        }

        self.seen_buckets.insert(key);
        self.total_http_reqs = self.total_http_reqs.saturating_add(msg.http_reqs);
        self.total_http_req_failed = self
            .total_http_req_failed
            .saturating_add(msg.http_req_failed);
        self.total_policy_throttled = self
            .total_policy_throttled
            .saturating_add(msg.policy_throttled_total);
        self.total_bytes_in = self.total_bytes_in.saturating_add(msg.bytes_in);
        self.total_bytes_out = self.total_bytes_out.saturating_add(msg.bytes_out);
        self.merged_bucket_count = self.merged_bucket_count.saturating_add(1);

        Ok(MergeOutcome::Merged)
    }

    /// Reference to the merged `Histogram<u64>` run-total aggregate.
    #[must_use]
    pub const fn histogram(&self) -> &Histogram<u64> {
        &self.run_total_histogram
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
}

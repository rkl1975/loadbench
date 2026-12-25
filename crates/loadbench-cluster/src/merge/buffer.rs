use std::collections::VecDeque;

use crate::pb::MetricsDeltaMsg;

/// Default capacity of the worker-side unacked `MetricsDeltaMsg` ring buffer.
pub const DEFAULT_UNACKED_BUFFER_CAPACITY: usize = 256;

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
    #[cfg(test)]
    pub(crate) fn ack_up_to(&mut self, last_bucket_seq: u64) -> usize {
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

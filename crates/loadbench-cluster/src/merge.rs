//! Lossless `(worker_id, bucket_seq)` deduplicated `HdrHistogram` delta merging
//! and bounded worker-side unacked delta buffering.

mod buffer;
mod codec;
mod extractor;
mod merger;

pub use buffer::{BoundedDeltaBuffer, BufferPushOutcome, DEFAULT_UNACKED_BUFFER_CAPACITY};
pub(crate) use codec::sanitize_error_tail_entry;
pub use codec::{MergeError, decode_histogram_v2_deflate, encode_histogram_v2_deflate};
pub use extractor::WorkerMetricsDeltaExtractor;
pub use merger::{ClusterMetricsMerger, LIVE_RPS_WINDOW, MergeOutcome};

#[cfg(test)]
#[path = "merge_tests.rs"]
mod tests;

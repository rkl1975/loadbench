use std::io::Cursor;

use hdrhistogram::Histogram;
use hdrhistogram::serialization::{
    Deserializer, Serializer, V2DeflateSerializeError, V2DeflateSerializer,
};
use loadbench_core::engine::runner::LIVE_ERROR_MESSAGE_MAX_CHARS;
use loadbench_core::metrics::histogram::HistogramError;
use loadbench_core::safety::Redactor;
use thiserror::Error;

use crate::pb::ErrorTailEntry;

pub(super) fn us_to_ms(us: u64) -> f64 {
    us as f64 / 1000.0
}

pub(super) fn truncate_error_message(s: &str) -> String {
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

/// Encode a `Histogram<T>` into `V2DeflateSerializer` bytes for transport in
/// [`MetricsDeltaMsg`](crate::pb::MetricsDeltaMsg).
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

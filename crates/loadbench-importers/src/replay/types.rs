use std::time::Duration;

use loadbench_core::config::ReplayFormat;
use thiserror::Error;

/// Default total input ceiling (256 MiB).
pub const DEFAULT_MAX_INPUT_BYTES: u64 = 256 * 1024 * 1024;
/// Default record ceiling (1,000,000 records).
pub const DEFAULT_MAX_RECORDS: u64 = 1_000_000;
/// Default NDJSON line ceiling (1 MiB).
pub const DEFAULT_MAX_LINE_BYTES: usize = 1024 * 1024;
/// Default per-request body ceiling (1 MiB).
pub const DEFAULT_MAX_BODY_BYTES: usize = 1024 * 1024;

pub(super) const MAX_URL_BYTES: usize = 8 * 1024;

/// Hostile-input guards for the replay readers.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ReplayLimits {
    /// Maximum total bytes read from the source; exceeding it is an error.
    pub max_input_bytes: u64,
    /// Maximum records read (valid or not); reading stops there and the run is `truncated`.
    pub max_records: u64,
    /// Maximum NDJSON line length; longer lines are skipped and counted.
    pub max_line_bytes: usize,
    /// Maximum request body kept per event; larger bodies are dropped and counted.
    pub max_body_bytes: usize,
}

impl Default for ReplayLimits {
    fn default() -> Self {
        Self {
            max_input_bytes: DEFAULT_MAX_INPUT_BYTES,
            max_records: DEFAULT_MAX_RECORDS,
            max_line_bytes: DEFAULT_MAX_LINE_BYTES,
            max_body_bytes: DEFAULT_MAX_BODY_BYTES,
        }
    }
}

/// One recorded request, normalized across HAR, NDJSON, and OTLP.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ReplayEvent {
    /// `t_i - t_0`: time since the first valid record (monotonic non-decreasing).
    pub offset: Duration,
    /// Upper-case HTTP method.
    pub method: String,
    /// Recorded URL: absolute (`https://host/p?q`) or origin-form (`/p?q`).
    pub url: String,
    /// Recorded request headers in source order (unsanitized).
    pub headers: Vec<(String, String)>,
    /// Recorded request body, when present and within [`ReplayLimits::max_body_bytes`].
    pub body: Option<Vec<u8>>,
}

/// Counters describing one read pass.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ReaderStats {
    /// Records seen, valid or not (blank NDJSON lines excluded).
    pub records_read: u64,
    /// Events yielded to the sink.
    pub events_emitted: u64,
    /// Records missing a timestamp, method, or URL, or malformed (including oversized lines).
    pub skipped_invalid: u64,
    /// OTLP spans that are not HTTP server spans.
    pub filtered: u64,
    /// Events whose timestamp preceded their predecessor and were clamped.
    pub out_of_order: u64,
    /// Bodies dropped for exceeding [`ReplayLimits::max_body_bytes`].
    pub bodies_dropped: u64,
    /// `true` when reading stopped at [`ReplayLimits::max_records`].
    pub truncated: bool,
    /// Bytes consumed from the source.
    pub bytes_read: u64,
}

/// Errors returned by the replay readers.
#[derive(Debug, Error)]
pub enum ReplayReadError {
    #[error("replay input I/O error: {0}")]
    Io(#[from] std::io::Error),
    #[error("invalid {format} input: {detail}")]
    Parse {
        format: &'static str,
        detail: String,
    },
    #[error("replay input exceeds the {max_bytes}-byte limit")]
    InputTooLarge { max_bytes: u64 },
}

/// Detect the trace format from the leading bytes of a source.
///
/// `{"log": ...}` is HAR, `{"resourceSpans": ...}` is OTLP, anything else is NDJSON.
#[must_use]
pub fn detect_format(prefix: &[u8]) -> ReplayFormat {
    let text = prefix.strip_prefix(&[0xEF, 0xBB, 0xBF]).unwrap_or(prefix);
    let trimmed = text.trim_ascii_start();
    let Some(rest) = trimmed.strip_prefix(b"{") else {
        return ReplayFormat::Ndjson;
    };
    let rest = rest.trim_ascii_start();
    let Some(rest) = rest.strip_prefix(b"\"") else {
        return ReplayFormat::Ndjson;
    };
    let key_end = rest.iter().position(|b| *b == b'"').unwrap_or(rest.len());
    match &rest[..key_end] {
        b"log" => ReplayFormat::Har,
        b"resourceSpans" | b"resource_spans" => ReplayFormat::Otlp,
        _ => ReplayFormat::Ndjson,
    }
}

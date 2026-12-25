//! Bounded, redacted failed-request/response error ring buffer.
//!
//! All captured URLs, headers, error messages, and request/response body snippets are
//! scrubbed through [`Redactor`] / [`EphemeralTaintGuard`] **before** entering the ring,
//! ensuring sensitive tokens, cookies, and feeder columns are never retained or serialized.

use std::collections::VecDeque;
use std::sync::Mutex;
use std::time::{SystemTime, UNIX_EPOCH};

use serde::{Deserialize, Serialize};

use crate::safety::taint::{EphemeralTaintGuard, Redactor};
use crate::util::text::truncate_utf8_with_ellipsis;

/// Default maximum number of error records retained in the ring buffer.
pub const DEFAULT_ERROR_RING_CAPACITY: usize = 64;

/// Default maximum byte length of captured request/response body snippets before truncation.
pub const DEFAULT_SNIPPET_MAX_BYTES: usize = 1024;

/// Borrowed raw error sample captured from a failed HTTP request or check.
#[derive(Debug, Clone, Copy)]
pub struct RawErrorSample<'a> {
    pub scenario: &'a str,
    pub step: &'a str,
    pub method: &'a str,
    pub url: &'a str,
    pub status: Option<u16>,
    pub error: &'a str,
    pub request_headers: &'a [(String, String)],
    pub request_body: Option<&'a [u8]>,
    pub response_headers: &'a [(String, String)],
    pub response_body: Option<&'a [u8]>,
    /// True when `response_body` was already truncated upstream (e.g., 4096-byte WS upgrade
    /// or SSE error body cap), so scrubbing must use `scrub_truncated_str` to discard any
    /// unredacted tail that could contain a sliced secret prefix.
    pub response_body_truncated: bool,
}

/// Redacted error record stored in [`ErrorRingBuffer`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ErrorRecord {
    pub timestamp_ms: u64,
    pub scenario: String,
    pub step: String,
    pub method: String,
    pub url: String,
    pub status: Option<u16>,
    pub error: String,
    pub request_headers: Vec<(String, String)>,
    pub request_body_snippet: Option<String>,
    pub response_headers: Vec<(String, String)>,
    pub response_body_snippet: Option<String>,
}

#[derive(Debug, Default)]
struct RingState {
    entries: VecDeque<ErrorRecord>,
    total_recorded: u64,
    total_dropped: u64,
}

/// Thread-safe, strictly bounded ring buffer of redacted HTTP/check error records.
#[derive(Debug)]
pub struct ErrorRingBuffer {
    capacity: usize,
    max_snippet_bytes: usize,
    state: Mutex<RingState>,
}

impl Default for ErrorRingBuffer {
    fn default() -> Self {
        Self::new(DEFAULT_ERROR_RING_CAPACITY)
    }
}

impl ErrorRingBuffer {
    /// Create a new bounded ring buffer with `capacity` slots and default snippet limit.
    #[must_use]
    pub fn new(capacity: usize) -> Self {
        Self::with_snippet_limit(capacity, DEFAULT_SNIPPET_MAX_BYTES)
    }

    /// Create a new bounded ring buffer with explicit `capacity` and `max_snippet_bytes`.
    #[must_use]
    pub fn with_snippet_limit(capacity: usize, max_snippet_bytes: usize) -> Self {
        Self {
            capacity,
            max_snippet_bytes,
            state: Mutex::new(RingState {
                entries: VecDeque::with_capacity(capacity.min(1024)),
                total_recorded: 0,
                total_dropped: 0,
            }),
        }
    }

    /// Configured maximum number of records retained.
    #[must_use]
    pub const fn capacity(&self) -> usize {
        self.capacity
    }

    /// Configured maximum body snippet size in bytes.
    #[must_use]
    pub const fn max_snippet_bytes(&self) -> usize {
        self.max_snippet_bytes
    }

    /// Number of records currently stored in the ring.
    #[must_use]
    pub fn len(&self) -> usize {
        self.state
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .entries
            .len()
    }

    /// Returns `true` if no error records are currently stored.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }

    /// Total number of error samples recorded (including evicted ones).
    #[must_use]
    pub fn total_recorded(&self) -> u64 {
        self.state
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .total_recorded
    }

    /// Total number of older error records evicted due to bounded capacity.
    #[must_use]
    pub fn total_dropped(&self) -> u64 {
        self.state
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .total_dropped
    }

    /// Scrub `sample` using `redactor` (global taints, sensitive headers, query params)
    /// and push the redacted [`ErrorRecord`] into the bounded ring buffer.
    pub fn record(&self, sample: RawErrorSample<'_>, redactor: &Redactor) {
        let req_snippet = sample.request_body.filter(|b| !b.is_empty()).map(|b| {
            scrub_and_truncate_utf8_snippet(b, self.max_snippet_bytes, |raw| {
                redactor.scrub_str(raw)
            })
        });
        let resp_snippet = sample.response_body.filter(|b| !b.is_empty()).map(|b| {
            scrub_and_truncate_utf8_snippet(b, self.max_snippet_bytes, |raw| {
                if sample.response_body_truncated {
                    redactor.scrub_truncated_str(raw)
                } else {
                    redactor.scrub_str(raw)
                }
            })
        });

        let record = ErrorRecord {
            timestamp_ms: now_epoch_ms(),
            scenario: sample.scenario.to_string(),
            step: redactor.scrub_url(sample.step),
            method: sample.method.to_string(),
            url: redactor.scrub_url(sample.url),
            status: sample.status,
            error: redactor.scrub_str(sample.error),
            request_headers: redactor.scrub_headers(sample.request_headers),
            request_body_snippet: req_snippet,
            response_headers: redactor.scrub_headers(sample.response_headers),
            response_body_snippet: resp_snippet,
        };

        self.push_redacted(record);
    }

    /// Scrub `sample` using an [`EphemeralTaintGuard`] (both global and per-iteration
    /// ephemeral taints) and push the redacted [`ErrorRecord`] into the bounded ring buffer.
    pub fn record_with_guard(&self, sample: RawErrorSample<'_>, guard: &EphemeralTaintGuard<'_>) {
        let req_snippet = sample.request_body.filter(|b| !b.is_empty()).map(|b| {
            scrub_and_truncate_utf8_snippet(b, self.max_snippet_bytes, |raw| guard.scrub_str(raw))
        });
        let resp_snippet = sample.response_body.filter(|b| !b.is_empty()).map(|b| {
            scrub_and_truncate_utf8_snippet(b, self.max_snippet_bytes, |raw| {
                if sample.response_body_truncated {
                    guard.scrub_truncated_str(raw)
                } else {
                    guard.scrub_str(raw)
                }
            })
        });

        let record = ErrorRecord {
            timestamp_ms: now_epoch_ms(),
            scenario: sample.scenario.to_string(),
            step: guard.scrub_url(sample.step),
            method: sample.method.to_string(),
            url: guard.scrub_url(sample.url),
            status: sample.status,
            error: guard.scrub_str(sample.error),
            request_headers: guard.scrub_headers(sample.request_headers),
            request_body_snippet: req_snippet,
            response_headers: guard.scrub_headers(sample.response_headers),
            response_body_snippet: resp_snippet,
        };

        self.push_redacted(record);
    }

    fn push_redacted(&self, record: ErrorRecord) {
        let mut state = self.state.lock().unwrap_or_else(|p| p.into_inner());
        state.total_recorded = state.total_recorded.saturating_add(1);
        if self.capacity == 0 {
            state.total_dropped = state.total_dropped.saturating_add(1);
            return;
        }
        if state.entries.len() >= self.capacity {
            state.entries.pop_front();
            state.total_dropped = state.total_dropped.saturating_add(1);
        }
        state.entries.push_back(record);
    }

    /// Return a cloned snapshot of the currently retained redacted error records (oldest first).
    #[must_use]
    pub fn snapshot(&self) -> Vec<ErrorRecord> {
        self.state
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .entries
            .iter()
            .cloned()
            .collect()
    }

    /// Atomically return `(total_recorded, records)` containing up to `limit` newest redacted
    /// records added since `prev_total` (oldest first), bounded by the currently retained ring.
    #[must_use]
    pub fn snapshot_since(&self, prev_total: u64, limit: usize) -> (u64, Vec<ErrorRecord>) {
        let state = self.state.lock().unwrap_or_else(|p| p.into_inner());
        let new_count = state.total_recorded.saturating_sub(prev_total);
        let take = usize::try_from(new_count)
            .unwrap_or(usize::MAX)
            .min(state.entries.len())
            .min(limit);
        let skip = state.entries.len().saturating_sub(take);
        let entries = state.entries.iter().skip(skip).cloned().collect();
        (state.total_recorded, entries)
    }
}

fn now_epoch_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_millis()
        .try_into()
        .unwrap_or(u64::MAX)
}

fn scrub_and_truncate_utf8_snippet(
    bytes: &[u8],
    max_bytes: usize,
    scrub: impl FnOnce(&str) -> String,
) -> String {
    if max_bytes == 0 || bytes.is_empty() {
        return String::new();
    }
    let raw = String::from_utf8_lossy(bytes);
    let scrubbed = scrub(&raw);
    truncate_utf8_with_ellipsis(&scrubbed, max_bytes, false)
}

#[cfg(test)]
#[path = "error_ring_tests.rs"]
mod tests;

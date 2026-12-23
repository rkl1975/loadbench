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
                redactor.scrub_str(raw)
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
            scrub_and_truncate_utf8_snippet(b, self.max_snippet_bytes, |raw| guard.scrub_str(raw))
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
    truncate_utf8_snippet(scrubbed.as_bytes(), max_bytes)
}

fn truncate_utf8_snippet(bytes: &[u8], max_bytes: usize) -> String {
    if max_bytes == 0 || bytes.is_empty() {
        return String::new();
    }
    if bytes.len() <= max_bytes {
        return String::from_utf8_lossy(bytes).into_owned();
    }
    let slice = &bytes[..max_bytes];
    let mut text = String::from_utf8_lossy(slice).into_owned();
    text.push_str("...");
    text
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::safety::taint::REDACTED;

    #[test]
    fn ring_buffer_strictly_bounded_evicts_oldest() {
        let ring = ErrorRingBuffer::new(3);
        let redactor = Redactor::new();

        for i in 0..5 {
            let url = format!("https://api.example.com/items/{i}");
            ring.record(
                RawErrorSample {
                    scenario: "checkout",
                    step: "fetch",
                    method: "GET",
                    url: &url,
                    status: Some(500),
                    error: "internal server error",
                    request_headers: &[],
                    request_body: None,
                    response_headers: &[],
                    response_body: None,
                },
                &redactor,
            );
        }

        assert_eq!(ring.len(), 3);
        assert_eq!(ring.total_recorded(), 5);
        assert_eq!(ring.total_dropped(), 2);

        let snap = ring.snapshot();
        assert_eq!(snap[0].url, "https://api.example.com/items/2");
        assert_eq!(snap[1].url, "https://api.example.com/items/3");
        assert_eq!(snap[2].url, "https://api.example.com/items/4");
    }

    #[test]
    fn ring_buffer_redacts_headers_tokens_query_params_and_bodies_before_serialization() {
        let ring = ErrorRingBuffer::with_snippet_limit(4, 256);
        let redactor = Redactor::new();
        redactor.add_global_secret("super_global_secret_token_999");

        let mut guard = redactor.ephemeral_guard();
        guard.taint_extract("session_token", "ephemeral_jwt_xyz_123456", false);

        let req_headers = vec![
            (
                "Authorization".to_string(),
                "Bearer abcdef123456".to_string(),
            ),
            (
                "X-Custom".to_string(),
                "ephemeral_jwt_xyz_123456".to_string(),
            ),
        ];
        let resp_headers = vec![
            (
                "Set-Cookie".to_string(),
                "sid=secret_cookie_val".to_string(),
            ),
            ("Content-Type".to_string(), "application/json".to_string()),
        ];
        let req_body = br#"{"token":"ephemeral_jwt_xyz_123456","ok":true}"#;
        let resp_body = br#"{"error":"bad super_global_secret_token_999"}"#;

        ring.record_with_guard(
            RawErrorSample {
                scenario: "auth_flow",
                step: "profile",
                method: "POST",
                url: "https://api.example.com/profile?api_key=my_secret_api_key&page=1",
                status: Some(401),
                error: "status 401 with ephemeral_jwt_xyz_123456",
                request_headers: &req_headers,
                request_body: Some(req_body),
                response_headers: &resp_headers,
                response_body: Some(resp_body),
            },
            &guard,
        );

        let snap = ring.snapshot();
        assert_eq!(snap.len(), 1);
        let json = serde_json::to_string(&snap).expect("serialize error ring");

        assert!(!json.contains("abcdef123456"));
        assert!(!json.contains("ephemeral_jwt_xyz_123456"));
        assert!(!json.contains("super_global_secret_token_999"));
        assert!(!json.contains("secret_cookie_val"));
        assert!(!json.contains("my_secret_api_key"));
        assert!(json.contains(REDACTED));
        assert!(json.contains("page=1"));
    }

    #[test]
    fn ring_buffer_redacts_llm_provider_credential_headers() {
        let ring = ErrorRingBuffer::with_snippet_limit(4, 512);
        let redactor = Redactor::new();
        let llm_headers = [
            ("x-api-key", "test-key-not-real-anthropic"),
            ("anthropic-api-key", "test-key-not-real-legacy"),
            ("x-goog-api-key", "test-key-not-real-gemini"),
            ("OpenAI-Organization", "org-test-not-real"),
        ];
        let mut guard = redactor.ephemeral_guard();
        for (name, value) in llm_headers {
            assert!(guard.taint_header_secret(name, value), "{name}");
        }
        let req_headers: Vec<(String, String)> = llm_headers
            .iter()
            .map(|(n, v)| ((*n).to_string(), (*v).to_string()))
            .chain(std::iter::once((
                "content-type".to_string(),
                "application/json".to_string(),
            )))
            .collect();
        let resp_headers = vec![(
            "openai-organization".to_string(),
            "org-test-not-real".to_string(),
        )];
        let resp_body =
            br#"{"error":{"message":"bad key test-key-not-real-gemini for org-test-not-real"}}"#;
        ring.record_with_guard(
            RawErrorSample {
                scenario: "llm",
                step: "chat",
                method: "POST",
                url: "http://127.0.0.1:11434/v1/chat/completions?key=test-key-not-real-gemini",
                status: Some(401),
                error: "401 from provider; x-api-key: test-key-not-real-anthropic",
                request_headers: &req_headers,
                request_body: Some(br#"{"model":"m"}"#),
                response_headers: &resp_headers,
                response_body: Some(resp_body),
            },
            &guard,
        );

        let snap = ring.snapshot();
        assert_eq!(snap.len(), 1);
        for (name, value) in &snap[0].request_headers {
            if name == "content-type" {
                assert_eq!(value, "application/json");
            } else {
                assert_eq!(value, REDACTED, "{name}");
            }
        }
        assert_eq!(snap[0].response_headers[0].1, REDACTED);
        let json = serde_json::to_string(&snap).expect("serialize error ring");
        for (name, value) in llm_headers {
            assert!(!json.contains(value), "{name} leaked: {json}");
        }
        assert!(json.contains("application/json"));
    }

    #[test]
    fn zero_capacity_ring_stores_nothing() {
        let ring = ErrorRingBuffer::new(0);
        let redactor = Redactor::new();
        ring.record(
            RawErrorSample {
                scenario: "s",
                step: "st",
                method: "GET",
                url: "https://example.com/",
                status: Some(502),
                error: "bad gateway",
                request_headers: &[],
                request_body: None,
                response_headers: &[],
                response_body: None,
            },
            &redactor,
        );
        assert!(ring.is_empty());
        assert_eq!(ring.total_recorded(), 1);
        assert_eq!(ring.total_dropped(), 1);
    }

    #[test]
    fn snippet_cap_cannot_leak_secret_prefix_sliced_by_truncation() {
        let ring = ErrorRingBuffer::with_snippet_limit(1, 32);
        let redactor = Redactor::new();
        let mut guard = redactor.ephemeral_guard();
        let secret = format!("proveit_secret_{}", "x".repeat(64));
        assert!(guard.add_ephemeral_secret(&secret));
        let body = format!(r#"{{"cause":"{secret}","detail":"upstream echo"}}"#);

        ring.record_with_guard(
            RawErrorSample {
                scenario: "s",
                step: "st",
                method: "GET",
                url: "https://example.com/",
                status: Some(500),
                error: "internal server error",
                request_headers: &[],
                request_body: Some(body.as_bytes()),
                response_headers: &[],
                response_body: Some(body.as_bytes()),
            },
            &guard,
        );

        let snap = ring.snapshot();
        for snippet in [
            snap[0]
                .request_body_snippet
                .as_deref()
                .expect("request snippet"),
            snap[0]
                .response_body_snippet
                .as_deref()
                .expect("response snippet"),
        ] {
            assert!(
                !snippet.contains(&secret[..16]),
                "truncated snippet leaked sliced secret prefix: {snippet}"
            );
        }
    }

    #[test]
    fn snapshot_since_tracks_cursor_bursts_and_wraparound() {
        let ring = ErrorRingBuffer::new(4);
        let redactor = Redactor::new();

        assert_eq!(ring.snapshot_since(0, 20), (0, Vec::new()));

        let push = |label: &str| {
            ring.record(
                RawErrorSample {
                    scenario: "s",
                    step: label,
                    method: "GET",
                    url: "https://example.com/",
                    status: Some(500),
                    error: label,
                    request_headers: &[],
                    request_body: None,
                    response_headers: &[],
                    response_body: None,
                },
                &redactor,
            );
        };

        push("e1");
        push("e2");
        let (cursor, batch1) = ring.snapshot_since(0, 20);
        assert_eq!(cursor, 2);
        let steps1: Vec<&str> = batch1.iter().map(|r| r.step.as_str()).collect();
        assert_eq!(steps1, vec!["e1", "e2"]);

        // Re-reading at the returned cursor yields empty.
        assert_eq!(ring.snapshot_since(cursor, 20), (2, Vec::new()));

        // Burst of 5 entries overflows capacity=4; snapshot_since returns at most min(new, len, limit).
        for label in ["e3", "e4", "e5", "e6", "e7"] {
            push(label);
        }
        let (cursor2, batch2) = ring.snapshot_since(cursor, 20);
        assert_eq!(cursor2, 7);
        let steps2: Vec<&str> = batch2.iter().map(|r| r.step.as_str()).collect();
        assert_eq!(steps2, vec!["e4", "e5", "e6", "e7"]);

        // Limit smaller than available returns the newest `limit` entries oldest-first.
        let (cursor3, capped) = ring.snapshot_since(0, 2);
        assert_eq!(cursor3, 7);
        let steps3: Vec<&str> = capped.iter().map(|r| r.step.as_str()).collect();
        assert_eq!(steps3, vec!["e6", "e7"]);
    }
}

//! Streaming HAR 1.2, NDJSON access-log, and OTLP/HTTP trace JSON readers for
//! `loadbench replay` (ADR-0013, #131). Pure Rust: `BufReader` + `serde_json`, no `libpcap`, no
//! new dependencies, and no whole-document `serde_json::Value`.
//!
//! # Normalized events
//!
//! Every format yields [`ReplayEvent`]s in input order with a relative `offset = t_i - t_0`
//! (`t_0` is the timestamp of the first valid record), an upper-case `method`, the recorded
//! `url` (absolute, or origin-form `/path?query` for access logs without a host), recorded
//! `headers`, and an optional `body`. Readers never sanitize; credential stripping, the mutation
//! gate, and host rebasing live in [`crate::replay_runner`].
//!
//! # Formats
//!
//! * **HAR 1.2**: `log.entries[]` is deserialized element by element with a `serde` sequence
//!   visitor; only `startedDateTime` and `request.{method,url,headers,postData}` are materialized
//!   (responses, timings, and `pages` are skipped without allocation). Pseudo-headers (`:path`)
//!   are dropped.
//! * **NDJSON access logs** (one JSON object per line, blank lines ignored). Field names
//!   understood, first match wins:
//!   * timestamp: `start_time` (Envoy `%START_TIME%`), `time_iso8601` (Nginx), `@timestamp`,
//!     `timestamp`, `time`, `ts`, `msec` (Nginx, epoch seconds with fraction), `time_local`
//!     (Nginx `10/Oct/2000:13:55:36 -0700`). Numbers are epoch seconds / ms / us / ns, picked by
//!     magnitude; strings may be RFC 3339 / ISO 8601 or numeric.
//!   * method: `method` (Envoy), `request_method` (Nginx), else the first token of `request`
//!     (Nginx `"GET /x HTTP/1.1"`) or `req`.
//!   * URL: an absolute `url` / `request_url` / `full_url`; otherwise the path from
//!     `request_uri` (Nginx), `path` / `x_envoy_original_path` (Envoy), `uri`, `request_path`, or
//!     the second token of `request`, joined with the host from `authority` / `:authority` /
//!     `host` / `http_host` / `server_name` and the scheme from `scheme` / `x_forwarded_proto`
//!     (default `http`). Without a host the URL stays origin-form. `args` / `query_string` is
//!     appended when the path has no query.
//!   * headers: a `headers` / `request_headers` object, Nginx `http_<name>` fields
//!     (`http_authorization` becomes `authorization`), and the flat `authorization`, `cookie`,
//!     `user_agent`, `referer`, `x_forwarded_for`, `x_api_key`, `content_type` fields.
//!   * body: `request_body` / `body` (string).
//! * **OTLP/HTTP trace JSON** (`resourceSpans -> scopeSpans -> spans`, also the legacy
//!   `instrumentationLibrarySpans`; camelCase or snake_case; several concatenated documents such as
//!   the OpenTelemetry Collector file exporter writes are read in sequence). Offsets come from
//!   `startTimeUnixNano`. Only `SERVER` (kind 2) and unspecified-kind spans that carry an HTTP
//!   method are replayed; client, internal, producer, and consumer spans are filtered out. Method:
//!   `http.request.method` or `http.method`. URL: `url.full` / `http.url`, else scheme
//!   (`url.scheme` / `http.scheme`) + host (`server.address` [+ `server.port`] / `http.host` /
//!   `net.host.name` / `http.server_name`) + `url.path` / `http.target` (+ `url.query`). Headers
//!   come from `http.request.header.<name>` attributes.
//!
//! # Ordering
//!
//! Input is never buffered for sorting. A record that is earlier than its predecessor is
//! **clamped** to the predecessor's offset (offsets are monotonic non-decreasing, file order is
//! preserved) and counted in [`ReaderStats::out_of_order`]. A record before `t_0` clamps to `0`.
//!
//! # Guards
//!
//! [`ReplayLimits`] bounds total input bytes (hard error), NDJSON line length (oversized lines
//! are skipped and counted), record count (reading stops and [`ReaderStats::truncated`] is set),
//! and per-request body size (larger bodies are dropped and counted). `serde_json`'s own
//! recursion limit bounds nesting depth.

use std::collections::BTreeMap;
use std::fmt;
use std::io::{BufRead, BufReader, Read};
use std::ops::ControlFlow;
use std::path::Path;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::time::Duration;

use serde::Deserialize;
use serde::de::{DeserializeSeed, Error as _, IgnoredAny, MapAccess, SeqAccess, Visitor};
use serde_json::Value;
use thiserror::Error;

pub use loadbench_core::config::ReplayFormat;

/// Default total input ceiling (256 MiB).
pub const DEFAULT_MAX_INPUT_BYTES: u64 = 256 * 1024 * 1024;
/// Default record ceiling (1,000,000 records).
pub const DEFAULT_MAX_RECORDS: u64 = 1_000_000;
/// Default NDJSON line ceiling (1 MiB).
pub const DEFAULT_MAX_LINE_BYTES: usize = 1024 * 1024;
/// Default per-request body ceiling (1 MiB).
pub const DEFAULT_MAX_BODY_BYTES: usize = 1024 * 1024;

const MAX_URL_BYTES: usize = 8 * 1024;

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

/// Stream every [`ReplayEvent`] of the file at `path` into `sink`.
///
/// Rejects files larger than `limits.max_input_bytes` before reading. `sink` may return
/// [`ControlFlow::Break`] to stop early.
pub fn read_events_from_path(
    path: &Path,
    format: ReplayFormat,
    limits: &ReplayLimits,
    sink: &mut dyn FnMut(ReplayEvent) -> ControlFlow<()>,
) -> Result<ReaderStats, ReplayReadError> {
    let file = std::fs::File::open(path)?;
    read_events_from_file(file, format, limits, sink)
}

/// Stream every [`ReplayEvent`] from an already-open `file` into `sink`.
///
/// Sandboxed callers (the MCP `replay` tool) open the trace through a `cap-std` workspace
/// jail and pass the handle here, so the jailed file is never re-opened by path (no
/// check-then-open race on symlink swaps).
pub fn read_events_from_file(
    file: std::fs::File,
    format: ReplayFormat,
    limits: &ReplayLimits,
    sink: &mut dyn FnMut(ReplayEvent) -> ControlFlow<()>,
) -> Result<ReaderStats, ReplayReadError> {
    if let Ok(meta) = file.metadata()
        && meta.len() > limits.max_input_bytes
    {
        return Err(ReplayReadError::InputTooLarge {
            max_bytes: limits.max_input_bytes,
        });
    }
    read_events(file, format, limits, sink)
}

/// Stream every [`ReplayEvent`] from `reader` into `sink`.
///
/// `format == Auto` is resolved with [`detect_format`] on the first buffered bytes.
pub fn read_events<R: Read>(
    reader: R,
    format: ReplayFormat,
    limits: &ReplayLimits,
    sink: &mut dyn FnMut(ReplayEvent) -> ControlFlow<()>,
) -> Result<ReaderStats, ReplayReadError> {
    let counter = Arc::new(AtomicU64::new(0));
    let exceeded = Arc::new(AtomicBool::new(false));
    let guarded = GuardedRead {
        inner: reader,
        max: limits.max_input_bytes,
        read: Arc::clone(&counter),
        exceeded: Arc::clone(&exceeded),
    };
    let mut buffered = BufReader::with_capacity(64 * 1024, guarded);

    let format = if format == ReplayFormat::Auto {
        detect_format(buffered.fill_buf()?)
    } else {
        format
    };

    let mut collector = Collector::new(limits, sink);
    let result = match format {
        ReplayFormat::Har => read_har(&mut buffered, &mut collector),
        ReplayFormat::Otlp => read_otlp(&mut buffered, &mut collector),
        ReplayFormat::Ndjson | ReplayFormat::Auto => read_ndjson(&mut buffered, &mut collector),
    };

    let mut stats = collector.stats;
    stats.bytes_read = counter.load(Ordering::Relaxed);
    if exceeded.load(Ordering::Relaxed) {
        return Err(ReplayReadError::InputTooLarge {
            max_bytes: limits.max_input_bytes,
        });
    }
    match result {
        Ok(()) => Ok(stats),
        // The sink asked to stop or the record cap was hit: not a parse failure.
        Err(_) if collector.halted => Ok(stats),
        Err(err) => Err(err),
    }
}

/// Reader wrapper that fails once more than `max` bytes are requested from the inner source.
struct GuardedRead<R> {
    inner: R,
    max: u64,
    read: Arc<AtomicU64>,
    exceeded: Arc<AtomicBool>,
}

impl<R: Read> Read for GuardedRead<R> {
    fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
        let so_far = self.read.load(Ordering::Relaxed);
        let allowed = self.max.saturating_sub(so_far).saturating_add(1);
        let take = usize::try_from(allowed)
            .unwrap_or(usize::MAX)
            .min(buf.len());
        let n = self.inner.read(&mut buf[..take])?;
        let total = so_far + n as u64;
        self.read.store(total, Ordering::Relaxed);
        if total > self.max {
            self.exceeded.store(true, Ordering::Relaxed);
            return Err(std::io::Error::other("replay input size limit exceeded"));
        }
        Ok(n)
    }
}

/// One record before normalization.
#[derive(Debug, Default)]
struct RawRecord {
    ts_nanos: Option<i128>,
    method: Option<String>,
    url: Option<String>,
    headers: Vec<(String, String)>,
    body: Option<Vec<u8>>,
}

/// Normalizes raw records into events (offsets, validation, limits) and feeds the sink.
struct Collector<'a> {
    limits: &'a ReplayLimits,
    sink: &'a mut dyn FnMut(ReplayEvent) -> ControlFlow<()>,
    stats: ReaderStats,
    t0: Option<i128>,
    last_offset: Duration,
    /// Set when reading stopped on purpose (sink break or record cap).
    halted: bool,
}

impl<'a> Collector<'a> {
    fn new(
        limits: &'a ReplayLimits,
        sink: &'a mut dyn FnMut(ReplayEvent) -> ControlFlow<()>,
    ) -> Self {
        Self {
            limits,
            sink,
            stats: ReaderStats::default(),
            t0: None,
            last_offset: Duration::ZERO,
            halted: false,
        }
    }

    /// Count a record that failed to parse at all.
    fn invalid(&mut self) -> ControlFlow<()> {
        if self.stats.records_read >= self.limits.max_records {
            self.stats.truncated = true;
            self.halted = true;
            return ControlFlow::Break(());
        }
        self.stats.records_read += 1;
        self.stats.skipped_invalid += 1;
        ControlFlow::Continue(())
    }

    /// Count a record that is valid but not replayable (for example a non-HTTP span).
    fn filtered(&mut self) -> ControlFlow<()> {
        if self.stats.records_read >= self.limits.max_records {
            self.stats.truncated = true;
            self.halted = true;
            return ControlFlow::Break(());
        }
        self.stats.records_read += 1;
        self.stats.filtered += 1;
        ControlFlow::Continue(())
    }

    fn push(&mut self, raw: RawRecord) -> ControlFlow<()> {
        if self.stats.records_read >= self.limits.max_records {
            self.stats.truncated = true;
            self.halted = true;
            return ControlFlow::Break(());
        }
        self.stats.records_read += 1;

        let (Some(ts), Some(method), Some(url)) = (raw.ts_nanos, raw.method, raw.url) else {
            self.stats.skipped_invalid += 1;
            return ControlFlow::Continue(());
        };
        let method = method.trim().to_ascii_uppercase();
        let url = url.trim().to_string();
        let method_ok = !method.is_empty()
            && method.len() <= 32
            && method
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b == b'-');
        if !method_ok || url.is_empty() || url.len() > MAX_URL_BYTES {
            self.stats.skipped_invalid += 1;
            return ControlFlow::Continue(());
        }

        let t0 = *self.t0.get_or_insert(ts);
        let raw_offset = ts.saturating_sub(t0).max(0);
        let mut offset = Duration::from_nanos(u64::try_from(raw_offset).unwrap_or(u64::MAX));
        if offset < self.last_offset {
            self.stats.out_of_order += 1;
            offset = self.last_offset;
        }
        self.last_offset = offset;

        let body = match raw.body {
            Some(b) if b.len() > self.limits.max_body_bytes => {
                self.stats.bodies_dropped += 1;
                None
            }
            Some(b) if b.is_empty() => None,
            other => other,
        };

        self.stats.events_emitted += 1;
        let flow = (self.sink)(ReplayEvent {
            offset,
            method,
            url,
            headers: raw.headers,
            body,
        });
        if flow.is_break() {
            self.halted = true;
        }
        flow
    }
}

fn parse_err(format: &'static str, err: impl fmt::Display) -> ReplayReadError {
    ReplayReadError::Parse {
        format,
        detail: err.to_string(),
    }
}

/// Map a `serde_json` error from a streaming pass to a [`ReplayReadError`].
fn map_json_err(format: &'static str, err: serde_json::Error) -> ReplayReadError {
    if err.is_io() {
        ReplayReadError::Io(std::io::Error::other(err.to_string()))
    } else {
        parse_err(format, err)
    }
}

const STOP: &str = "replay reader stopped";

// ---------------------------------------------------------------------------------------------
// HAR 1.2
// ---------------------------------------------------------------------------------------------

#[derive(Debug, Deserialize)]
struct HarEntry {
    #[serde(rename = "startedDateTime", default)]
    started: Option<String>,
    #[serde(default)]
    request: Option<HarRequest>,
}

#[derive(Debug, Deserialize)]
struct HarRequest {
    #[serde(default)]
    method: Option<String>,
    #[serde(default)]
    url: Option<String>,
    #[serde(default)]
    headers: Vec<HarHeader>,
    #[serde(rename = "postData", default)]
    post_data: Option<HarPostData>,
}

#[derive(Debug, Deserialize)]
struct HarHeader {
    name: String,
    #[serde(default)]
    value: String,
}

#[derive(Debug, Deserialize)]
struct HarPostData {
    #[serde(rename = "mimeType", default)]
    mime_type: Option<String>,
    #[serde(default)]
    text: Option<String>,
}

fn read_har<R: Read>(reader: R, collector: &mut Collector<'_>) -> Result<(), ReplayReadError> {
    let mut de = serde_json::Deserializer::from_reader(reader);
    let result = HarRootSeed(collector).deserialize(&mut de);
    match result {
        Ok(()) => Ok(()),
        Err(err) => Err(map_json_err("HAR", err)),
    }
}

struct HarRootSeed<'a, 'b>(&'a mut Collector<'b>);
struct HarLogSeed<'a, 'b>(&'a mut Collector<'b>);
struct HarEntriesSeed<'a, 'b>(&'a mut Collector<'b>);

macro_rules! seed_impl {
    ($seed:ident, $method:ident) => {
        impl<'de> DeserializeSeed<'de> for $seed<'_, '_> {
            type Value = ();
            fn deserialize<D: serde::Deserializer<'de>>(self, d: D) -> Result<(), D::Error> {
                d.$method(self)
            }
        }
    };
}
seed_impl!(HarRootSeed, deserialize_map);
seed_impl!(HarLogSeed, deserialize_map);
seed_impl!(HarEntriesSeed, deserialize_seq);

impl<'de> Visitor<'de> for HarRootSeed<'_, '_> {
    type Value = ();
    fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("a HAR document object")
    }
    fn visit_map<A: MapAccess<'de>>(self, mut map: A) -> Result<(), A::Error> {
        while let Some(key) = map.next_key::<String>()? {
            if key == "log" {
                map.next_value_seed(HarLogSeed(&mut *self.0))?;
            } else {
                map.next_value::<IgnoredAny>()?;
            }
        }
        Ok(())
    }
}

impl<'de> Visitor<'de> for HarLogSeed<'_, '_> {
    type Value = ();
    fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("a HAR `log` object")
    }
    fn visit_map<A: MapAccess<'de>>(self, mut map: A) -> Result<(), A::Error> {
        while let Some(key) = map.next_key::<String>()? {
            if key == "entries" {
                map.next_value_seed(HarEntriesSeed(&mut *self.0))?;
            } else {
                map.next_value::<IgnoredAny>()?;
            }
        }
        Ok(())
    }
}

impl<'de> Visitor<'de> for HarEntriesSeed<'_, '_> {
    type Value = ();
    fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("an array of HAR entries")
    }
    fn visit_seq<A: SeqAccess<'de>>(self, mut seq: A) -> Result<(), A::Error> {
        while let Some(entry) = seq.next_element::<HarEntry>()? {
            let flow = match har_entry_to_raw(entry) {
                Some(raw) => self.0.push(raw),
                None => self.0.invalid(),
            };
            if flow.is_break() {
                return Err(A::Error::custom(STOP));
            }
        }
        Ok(())
    }
}

fn har_entry_to_raw(entry: HarEntry) -> Option<RawRecord> {
    let request = entry.request?;
    let mut headers: Vec<(String, String)> = request
        .headers
        .into_iter()
        .filter(|h| !h.name.starts_with(':') && !h.name.is_empty())
        .map(|h| (h.name, h.value))
        .collect();
    let mut body = None;
    if let Some(post) = request.post_data {
        if let Some(mime) = post.mime_type.filter(|m| !m.is_empty())
            && !headers
                .iter()
                .any(|(n, _)| n.eq_ignore_ascii_case("content-type"))
        {
            headers.push(("content-type".to_string(), mime));
        }
        body = post.text.map(String::into_bytes);
    }
    Some(RawRecord {
        ts_nanos: entry.started.as_deref().and_then(parse_timestamp_str),
        method: request.method,
        url: request.url,
        headers,
        body,
    })
}

// ---------------------------------------------------------------------------------------------
// NDJSON access logs
// ---------------------------------------------------------------------------------------------

fn read_ndjson<R: BufRead>(
    mut reader: R,
    collector: &mut Collector<'_>,
) -> Result<(), ReplayReadError> {
    let max = collector.limits.max_line_bytes;
    let mut line: Vec<u8> = Vec::new();
    loop {
        line.clear();
        let n = (&mut reader)
            .take(max as u64 + 1)
            .read_until(b'\n', &mut line)?;
        if n == 0 {
            return Ok(());
        }
        if line.len() > max && !line.ends_with(b"\n") {
            // Oversized line: discard the rest of it without buffering.
            let mut scratch: Vec<u8> = Vec::new();
            loop {
                scratch.clear();
                let m = (&mut reader)
                    .take(64 * 1024)
                    .read_until(b'\n', &mut scratch)?;
                if m == 0 || scratch.ends_with(b"\n") {
                    break;
                }
            }
            if collector.invalid().is_break() {
                return Ok(());
            }
            continue;
        }
        let text = line.trim_ascii();
        if text.is_empty() {
            continue;
        }
        let flow = match serde_json::from_slice::<Value>(text) {
            Ok(Value::Object(obj)) => match ndjson_to_raw(&obj) {
                Some(raw) => collector.push(raw),
                None => collector.invalid(),
            },
            _ => collector.invalid(),
        };
        if flow.is_break() {
            return Ok(());
        }
    }
}

fn first_str<'a>(obj: &'a serde_json::Map<String, Value>, keys: &[&str]) -> Option<&'a str> {
    keys.iter().find_map(|k| {
        obj.get(*k)
            .and_then(Value::as_str)
            .map(str::trim)
            .filter(|s| !s.is_empty() && *s != "-")
    })
}

const TS_KEYS: &[&str] = &[
    "start_time",
    "time_iso8601",
    "@timestamp",
    "timestamp",
    "time",
    "ts",
    "msec",
    "time_local",
];

fn ndjson_to_raw(obj: &serde_json::Map<String, Value>) -> Option<RawRecord> {
    let ts_nanos = TS_KEYS
        .iter()
        .find_map(|k| obj.get(*k).and_then(parse_timestamp_value));

    let request_line = first_str(obj, &["request", "req"]);
    let mut tokens = request_line.into_iter().flat_map(str::split_whitespace);
    let line_method = tokens.next();
    let line_target = tokens.next();
    let method = first_str(obj, &["method", "request_method"])
        .or(line_method)
        .map(str::to_string);

    let full = first_str(obj, &["url", "request_url", "full_url"]).filter(|u| u.contains("://"));
    let url = if let Some(full) = full {
        Some(full.to_string())
    } else {
        let mut path = first_str(
            obj,
            &[
                "request_uri",
                "path",
                "x_envoy_original_path",
                "uri",
                "request_path",
            ],
        )
        .or(line_target)
        .map(str::to_string)?;
        if !path.contains('?')
            && let Some(q) = first_str(obj, &["args", "query_string"])
        {
            path.push('?');
            path.push_str(q.trim_start_matches('?'));
        }
        if path.contains("://") {
            Some(path)
        } else {
            let host = first_str(
                obj,
                &[
                    "authority",
                    ":authority",
                    "host",
                    "http_host",
                    "server_name",
                ],
            );
            match host {
                Some(host) => {
                    let scheme = first_str(obj, &["scheme", "x_forwarded_proto"]).unwrap_or("http");
                    let sep = if path.starts_with('/') { "" } else { "/" };
                    Some(format!("{scheme}://{host}{sep}{path}"))
                }
                None => Some(path),
            }
        }
    };

    let mut headers = Vec::new();
    for key in ["headers", "request_headers"] {
        if let Some(Value::Object(map)) = obj.get(key) {
            for (name, value) in map {
                match value {
                    Value::String(s) => headers.push((name.clone(), s.clone())),
                    Value::Array(items) => {
                        let joined: Vec<&str> = items.iter().filter_map(Value::as_str).collect();
                        if !joined.is_empty() {
                            headers.push((name.clone(), joined.join(", ")));
                        }
                    }
                    _ => {}
                }
            }
        }
    }
    for (key, value) in obj {
        let Some(text) = value.as_str() else { continue };
        let name = match key.as_str() {
            "http_host" | "http_content_length" => continue,
            "authorization" | "cookie" | "referer" | "x_forwarded_for" | "x_api_key"
            | "user_agent" | "content_type" => key.replace('_', "-"),
            "request_id" => "x-request-id".to_string(),
            k => match k.strip_prefix("http_") {
                Some(rest) if !rest.is_empty() => rest.replace('_', "-"),
                _ => continue,
            },
        };
        if text != "-" && !headers.iter().any(|(n, _)| n.eq_ignore_ascii_case(&name)) {
            headers.push((name, text.to_string()));
        }
    }

    let body = first_str(obj, &["request_body", "body"]).map(|b| b.as_bytes().to_vec());
    Some(RawRecord {
        ts_nanos,
        method,
        url,
        headers,
        body,
    })
}

// ---------------------------------------------------------------------------------------------
// OTLP/HTTP trace JSON
// ---------------------------------------------------------------------------------------------

#[derive(Debug, Deserialize)]
struct OtlpSpan {
    #[serde(rename = "startTimeUnixNano", alias = "start_time_unix_nano", default)]
    start: Option<Value>,
    #[serde(default)]
    kind: Option<Value>,
    #[serde(default)]
    attributes: Vec<OtlpKeyValue>,
}

#[derive(Debug, Deserialize)]
struct OtlpKeyValue {
    key: String,
    #[serde(default)]
    value: Value,
}

fn read_otlp<R: BufRead>(
    mut reader: R,
    collector: &mut Collector<'_>,
) -> Result<(), ReplayReadError> {
    loop {
        // Skip whitespace between concatenated documents; stop cleanly at EOF.
        loop {
            let buf = reader.fill_buf()?;
            if buf.is_empty() {
                return Ok(());
            }
            let skip = buf.iter().take_while(|b| b.is_ascii_whitespace()).count();
            let all = skip == buf.len();
            reader.consume(skip);
            if !all {
                break;
            }
        }
        let mut de = serde_json::Deserializer::from_reader(&mut reader);
        OtlpRootSeed(collector)
            .deserialize(&mut de)
            .map_err(|e| map_json_err("OTLP JSON", e))?;
    }
}

struct OtlpRootSeed<'a, 'b>(&'a mut Collector<'b>);
struct OtlpResourceListSeed<'a, 'b>(&'a mut Collector<'b>);
struct OtlpResourceSeed<'a, 'b>(&'a mut Collector<'b>);
struct OtlpScopeListSeed<'a, 'b>(&'a mut Collector<'b>);
struct OtlpScopeSeed<'a, 'b>(&'a mut Collector<'b>);
struct OtlpSpanListSeed<'a, 'b>(&'a mut Collector<'b>);

seed_impl!(OtlpRootSeed, deserialize_map);
seed_impl!(OtlpResourceListSeed, deserialize_seq);
seed_impl!(OtlpResourceSeed, deserialize_map);
seed_impl!(OtlpScopeListSeed, deserialize_seq);
seed_impl!(OtlpScopeSeed, deserialize_map);
seed_impl!(OtlpSpanListSeed, deserialize_seq);

macro_rules! map_visitor {
    ($seed:ident, $what:literal, [$($key:literal),+] => $child:ident) => {
        impl<'de> Visitor<'de> for $seed<'_, '_> {
            type Value = ();
            fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                f.write_str($what)
            }
            fn visit_map<A: MapAccess<'de>>(self, mut map: A) -> Result<(), A::Error> {
                while let Some(key) = map.next_key::<String>()? {
                    if matches!(key.as_str(), $($key)|+) {
                        map.next_value_seed($child(&mut *self.0))?;
                    } else {
                        map.next_value::<IgnoredAny>()?;
                    }
                }
                Ok(())
            }
        }
    };
}
macro_rules! seq_visitor {
    ($seed:ident, $what:literal => $child:ident) => {
        impl<'de> Visitor<'de> for $seed<'_, '_> {
            type Value = ();
            fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                f.write_str($what)
            }
            fn visit_seq<A: SeqAccess<'de>>(self, mut seq: A) -> Result<(), A::Error> {
                while seq.next_element_seed($child(&mut *self.0))?.is_some() {}
                Ok(())
            }
        }
    };
}

map_visitor!(OtlpRootSeed, "an OTLP trace document", ["resourceSpans", "resource_spans"] => OtlpResourceListSeed);
seq_visitor!(OtlpResourceListSeed, "an array of resourceSpans" => OtlpResourceSeed);
map_visitor!(OtlpResourceSeed, "a resourceSpans object", [
    "scopeSpans",
    "scope_spans",
    "instrumentationLibrarySpans",
    "instrumentation_library_spans"
] => OtlpScopeListSeed);
seq_visitor!(OtlpScopeListSeed, "an array of scopeSpans" => OtlpScopeSeed);
map_visitor!(OtlpScopeSeed, "a scopeSpans object", ["spans"] => OtlpSpanListSeed);

impl<'de> Visitor<'de> for OtlpSpanListSeed<'_, '_> {
    type Value = ();
    fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("an array of spans")
    }
    fn visit_seq<A: SeqAccess<'de>>(self, mut seq: A) -> Result<(), A::Error> {
        while let Some(span) = seq.next_element::<OtlpSpan>()? {
            let flow = match otlp_span_to_raw(span) {
                SpanOutcome::Record(raw) => self.0.push(raw),
                SpanOutcome::Filtered => self.0.filtered(),
            };
            if flow.is_break() {
                return Err(A::Error::custom(STOP));
            }
        }
        Ok(())
    }
}

enum SpanOutcome {
    Record(RawRecord),
    Filtered,
}

fn otlp_any_to_string(value: &Value) -> Option<String> {
    match value {
        Value::Object(obj) => {
            if let Some(s) = obj.get("stringValue").and_then(Value::as_str) {
                return Some(s.to_string());
            }
            for key in ["intValue", "doubleValue", "boolValue"] {
                match obj.get(key) {
                    Some(Value::String(s)) => return Some(s.clone()),
                    Some(Value::Null) | None => {}
                    Some(other) => return Some(other.to_string()),
                }
            }
            let items = obj.get("arrayValue")?.get("values")?.as_array()?;
            let parts: Vec<String> = items.iter().filter_map(otlp_any_to_string).collect();
            (!parts.is_empty()).then(|| parts.join(", "))
        }
        Value::String(s) => Some(s.clone()),
        _ => None,
    }
}

fn otlp_span_to_raw(span: OtlpSpan) -> SpanOutcome {
    let is_server = match &span.kind {
        None | Some(Value::Null) => true,
        Some(Value::Number(n)) => matches!(n.as_u64(), Some(0 | 2)),
        Some(Value::String(s)) => matches!(
            s.as_str(),
            "SPAN_KIND_UNSPECIFIED" | "SPAN_KIND_SERVER" | "SERVER"
        ),
        Some(_) => false,
    };
    if !is_server {
        return SpanOutcome::Filtered;
    }
    let attrs: BTreeMap<&str, String> = span
        .attributes
        .iter()
        .filter_map(|kv| otlp_any_to_string(&kv.value).map(|v| (kv.key.as_str(), v)))
        .collect();
    let get = |keys: &[&str]| keys.iter().find_map(|k| attrs.get(k).cloned());

    let Some(method) = get(&["http.request.method", "http.method"]) else {
        return SpanOutcome::Filtered;
    };

    let url = match get(&["url.full", "http.url"]) {
        Some(full) if full.contains("://") => Some(full),
        _ => {
            let mut path = get(&["url.path", "http.target"]).or_else(|| get(&["url.full"]));
            if let Some(p) = path.as_mut()
                && !p.contains('?')
                && let Some(q) = get(&["url.query"])
            {
                p.push('?');
                p.push_str(q.trim_start_matches('?'));
            }
            match (
                path,
                get(&[
                    "server.address",
                    "http.host",
                    "net.host.name",
                    "http.server_name",
                ]),
            ) {
                (Some(p), Some(host)) => {
                    let scheme =
                        get(&["url.scheme", "http.scheme"]).unwrap_or_else(|| "http".into());
                    let host = match get(&["server.port", "net.host.port"]) {
                        Some(port) if !host.contains(':') => format!("{host}:{port}"),
                        _ => host,
                    };
                    let sep = if p.starts_with('/') { "" } else { "/" };
                    Some(format!("{scheme}://{host}{sep}{p}"))
                }
                (path, _) => path,
            }
        }
    };

    let headers = attrs
        .iter()
        .filter_map(|(k, v)| {
            k.strip_prefix("http.request.header.")
                .map(|name| (name.replace('_', "-"), v.clone()))
        })
        .collect();

    let ts_nanos = match span.start.as_ref() {
        Some(Value::String(s)) => s.trim().parse::<i128>().ok(),
        Some(Value::Number(n)) => n
            .as_i64()
            .map(i128::from)
            .or_else(|| n.as_u64().map(i128::from)),
        _ => None,
    };
    SpanOutcome::Record(RawRecord {
        ts_nanos,
        method: Some(method),
        url,
        headers,
        body: None,
    })
}

// ---------------------------------------------------------------------------------------------
// Timestamps (no chrono/time dependency)
// ---------------------------------------------------------------------------------------------

/// Days since 1970-01-01 for a proleptic Gregorian date (Howard Hinnant's algorithm).
fn days_from_civil(y: i64, m: u32, d: u32) -> Option<i64> {
    let y = if m <= 2 { y.checked_sub(1)? } else { y };
    let era = y.div_euclid(400);
    let yoe = y.rem_euclid(400);
    let mp = i64::from((m + 9) % 12);
    let doy = (153 * mp + 2) / 5 + i64::from(d) - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    era.checked_mul(146_097)?
        .checked_add(doe)?
        .checked_sub(719_468)
}

fn civil_to_nanos(
    y: i64,
    mo: u32,
    d: u32,
    h: u32,
    mi: u32,
    s: u32,
    frac_nanos: u32,
) -> Option<i128> {
    if !(1..=12).contains(&mo) || !(1..=31).contains(&d) || h > 23 || mi > 59 || s > 60 {
        return None;
    }
    let days = i128::from(days_from_civil(y, mo, d)?);
    let secs = days * 86_400 + i128::from(h) * 3600 + i128::from(mi) * 60 + i128::from(s);
    Some(secs * 1_000_000_000 + i128::from(frac_nanos))
}

fn parse_offset_secs(s: &str) -> Option<i128> {
    let s = s.trim();
    if s.is_empty() || s.eq_ignore_ascii_case("z") {
        return Some(0);
    }
    let sign: i128 = match s.as_bytes().first()? {
        b'+' => 1,
        b'-' => -1,
        _ => return None,
    };
    let digits: String = s[1..].chars().filter(char::is_ascii_digit).collect();
    if digits.len() < 2 || digits.len() > 4 {
        return None;
    }
    let hours: i128 = digits[..2].parse().ok()?;
    let mins: i128 = if digits.len() == 4 {
        digits[2..].parse().ok()?
    } else {
        0
    };
    Some(sign * (hours * 3600 + mins * 60))
}

/// Parse an RFC 3339 / ISO 8601 timestamp (`T` or space separator, optional fraction, optional
/// offset, default UTC) into nanoseconds since the Unix epoch.
fn parse_iso8601_nanos(s: &str) -> Option<i128> {
    let s = s.trim();
    let b = s.as_bytes();
    if b.len() < 19 || b[4] != b'-' || b[7] != b'-' || !matches!(b[10], b'T' | b't' | b' ') {
        return None;
    }
    let num = |a: usize, z: usize| s.get(a..z)?.parse::<u32>().ok();
    let y = i64::from(num(0, 4)?);
    let (mo, d, h, mi, sec) = (
        num(5, 7)?,
        num(8, 10)?,
        num(11, 13)?,
        num(14, 16)?,
        num(17, 19)?,
    );
    let mut idx = 19;
    let mut frac = 0u32;
    if b.get(idx) == Some(&b'.') {
        let digits: String = s[idx + 1..]
            .chars()
            .take_while(char::is_ascii_digit)
            .collect();
        if digits.is_empty() {
            return None;
        }
        let mut padded = digits.chars().take(9).collect::<String>();
        while padded.len() < 9 {
            padded.push('0');
        }
        frac = padded.parse().ok()?;
        idx += 1 + digits.len();
    }
    let offset = parse_offset_secs(&s[idx..])?;
    Some(civil_to_nanos(y, mo, d, h, mi, sec, frac)? - offset * 1_000_000_000)
}

/// Parse Nginx `$time_local` (`10/Oct/2000:13:55:36 -0700`).
fn parse_nginx_local_nanos(s: &str) -> Option<i128> {
    let s = s.trim();
    let (date, zone) = s.split_once(' ').unwrap_or((s, "+0000"));
    let mut parts = date.splitn(4, [':', '/']);
    let day: u32 = parts.next()?.parse().ok()?;
    let month = match parts.next()?.to_ascii_lowercase().as_str() {
        "jan" => 1,
        "feb" => 2,
        "mar" => 3,
        "apr" => 4,
        "may" => 5,
        "jun" => 6,
        "jul" => 7,
        "aug" => 8,
        "sep" => 9,
        "oct" => 10,
        "nov" => 11,
        "dec" => 12,
        _ => return None,
    };
    let year: i64 = parts.next()?.parse().ok()?;
    if !(1900..=9999).contains(&year) {
        return None;
    }
    let mut clock = parts.next()?.split(':');
    let h: u32 = clock.next()?.parse().ok()?;
    let mi: u32 = clock.next()?.parse().ok()?;
    let sec: u32 = clock.next()?.parse().ok()?;
    let offset = parse_offset_secs(zone)?;
    Some(civil_to_nanos(year, month, day, h, mi, sec, 0)? - offset * 1_000_000_000)
}

/// Convert a bare epoch number to nanoseconds, choosing seconds / ms / us / ns by magnitude.
fn epoch_number_to_nanos(value: f64) -> Option<i128> {
    if !value.is_finite() || value < 0.0 {
        return None;
    }
    let scale: i128 = if value < 1e11 {
        1_000_000_000
    } else if value < 1e14 {
        1_000_000
    } else if value < 1e17 {
        1_000
    } else {
        1
    };
    // Split integer and fractional parts: `value * 1e9` would lose sub-microsecond precision.
    let whole = value.trunc();
    let frac = value - whole;
    Some(whole as i128 * scale + (frac * scale as f64).round() as i128)
}

fn parse_timestamp_str(s: &str) -> Option<i128> {
    let s = s.trim();
    if s.is_empty() || s == "-" {
        return None;
    }
    if let Some(n) = parse_iso8601_nanos(s) {
        return Some(n);
    }
    if let Ok(int) = s.parse::<i128>() {
        return epoch_number_to_nanos(int as f64).map(|approx| {
            // Keep exact integer precision for nanosecond epochs.
            if int >= 100_000_000_000_000_000 {
                int
            } else {
                approx
            }
        });
    }
    if let Ok(f) = s.parse::<f64>() {
        return epoch_number_to_nanos(f);
    }
    parse_nginx_local_nanos(s)
}

fn parse_timestamp_value(value: &Value) -> Option<i128> {
    match value {
        Value::String(s) => parse_timestamp_str(s),
        Value::Number(n) => {
            if let Some(i) = n.as_i64() {
                if i >= 100_000_000_000_000_000 {
                    return Some(i128::from(i));
                }
                return epoch_number_to_nanos(i as f64);
            }
            epoch_number_to_nanos(n.as_f64()?)
        }
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn collect(
        input: &str,
        format: ReplayFormat,
        limits: &ReplayLimits,
    ) -> (Vec<ReplayEvent>, ReaderStats) {
        let mut events = Vec::new();
        let stats = read_events(input.as_bytes(), format, limits, &mut |e| {
            events.push(e);
            ControlFlow::Continue(())
        })
        .expect("read");
        (events, stats)
    }

    fn collect_default(input: &str, format: ReplayFormat) -> (Vec<ReplayEvent>, ReaderStats) {
        collect(input, format, &ReplayLimits::default())
    }

    const HAR: &str = r#"{
      "log": {
        "version": "1.2",
        "creator": {"name": "t", "version": "1"},
        "pages": [{"id": "p"}],
        "entries": [
          {"startedDateTime": "2024-01-01T00:00:00.000Z", "time": 5,
           "request": {"method": "GET", "url": "https://api.example.com/a?x=1",
             "headers": [{"name": "Accept", "value": "*/*"}, {"name": ":authority", "value": "x"},
                         {"name": "Authorization", "value": "Bearer dummy-token-for-tests"}]},
           "response": {"status": 200, "content": {"text": "ignored body"}}},
          {"startedDateTime": "2024-01-01T00:00:00.500Z",
           "request": {"method": "POST", "url": "https://api.example.com/b", "headers": [],
             "postData": {"mimeType": "application/json", "text": "{\"k\":1}"}}},
          {"startedDateTime": "2024-01-01T00:00:00.250Z",
           "request": {"method": "GET", "url": "https://api.example.com/late"}},
          {"request": {"method": "GET", "url": "https://api.example.com/no-ts"}}
        ]
      }
    }"#;

    #[test]
    fn har_streams_entries_with_relative_offsets_and_clamps_out_of_order() {
        let (events, stats) = collect_default(HAR, ReplayFormat::Har);
        assert_eq!(events.len(), 3);
        assert_eq!(events[0].offset, Duration::ZERO);
        assert_eq!(events[0].method, "GET");
        assert_eq!(events[0].url, "https://api.example.com/a?x=1");
        assert_eq!(
            events[0].headers,
            vec![
                ("Accept".to_string(), "*/*".to_string()),
                (
                    "Authorization".to_string(),
                    "Bearer dummy-token-for-tests".to_string()
                )
            ]
        );
        assert_eq!(events[1].offset, Duration::from_millis(500));
        assert_eq!(events[1].body.as_deref(), Some(&b"{\"k\":1}"[..]));
        assert!(
            events[1]
                .headers
                .iter()
                .any(|(n, v)| n == "content-type" && v == "application/json")
        );
        // 250 ms entry follows the 500 ms entry: clamped, order preserved.
        assert_eq!(events[2].offset, Duration::from_millis(500));
        assert_eq!(events[2].url, "https://api.example.com/late");
        assert_eq!(stats.out_of_order, 1);
        assert_eq!(stats.skipped_invalid, 1);
        assert_eq!(stats.records_read, 4);
    }

    #[test]
    fn auto_detects_each_format() {
        assert_eq!(detect_format(HAR.as_bytes()), ReplayFormat::Har);
        assert_eq!(
            detect_format(b"  {\"resourceSpans\":[]}"),
            ReplayFormat::Otlp
        );
        assert_eq!(
            detect_format(b"{\"resource_spans\":[]}"),
            ReplayFormat::Otlp
        );
        assert_eq!(detect_format(b"{\"time\":1}\n"), ReplayFormat::Ndjson);
        assert_eq!(detect_format(b""), ReplayFormat::Ndjson);
        let (events, _) = collect_default(HAR, ReplayFormat::Auto);
        assert_eq!(events.len(), 3);
    }

    #[test]
    fn ndjson_reads_nginx_json_fields() {
        let log = concat!(
            "{\"time_iso8601\":\"2024-05-01T10:00:00+00:00\",\"request\":\"GET /v1/items?page=2 HTTP/1.1\",",
            "\"host\":\"shop.example.com\",\"http_authorization\":\"Bearer dummy-token-for-tests\",",
            "\"http_user_agent\":\"curl/8\",\"status\":\"200\"}\n",
            "\n",
            "{\"time_iso8601\":\"2024-05-01T10:00:01.500+00:00\",\"request_method\":\"POST\",",
            "\"request_uri\":\"/v1/orders\",\"http_host\":\"shop.example.com\",\"scheme\":\"https\",",
            "\"request_body\":\"{}\"}\n",
            "not json\n",
        );
        let (events, stats) = collect_default(log, ReplayFormat::Ndjson);
        assert_eq!(events.len(), 2);
        assert_eq!(events[0].url, "http://shop.example.com/v1/items?page=2");
        assert!(events[0].headers.contains(&(
            "authorization".to_string(),
            "Bearer dummy-token-for-tests".to_string()
        )));
        assert!(
            events[0]
                .headers
                .contains(&("user-agent".to_string(), "curl/8".to_string()))
        );
        assert_eq!(events[1].method, "POST");
        assert_eq!(events[1].url, "https://shop.example.com/v1/orders");
        assert_eq!(events[1].offset, Duration::from_millis(1500));
        assert_eq!(events[1].body.as_deref(), Some(&b"{}"[..]));
        assert_eq!(stats.skipped_invalid, 1);
    }

    #[test]
    fn ndjson_reads_envoy_json_fields_and_epoch_numbers() {
        let log = concat!(
            "{\"start_time\":\"2024-05-01T10:00:00.250Z\",\"method\":\"get\",",
            "\"path\":\"/healthz\",\"authority\":\"svc.internal\",\"x_forwarded_proto\":\"https\"}\n",
            "{\"start_time\":1714557601.75,\"method\":\"GET\",\"x_envoy_original_path\":\"/ready\"}\n",
            "{\"ts\":1714557602000,\"method\":\"DELETE\",\"path\":\"/x\"}\n",
        );
        let (events, _) = collect_default(log, ReplayFormat::Ndjson);
        assert_eq!(events.len(), 3);
        assert_eq!(events[0].method, "GET");
        assert_eq!(events[0].url, "https://svc.internal/healthz");
        // 2024-05-01T10:00:00.25Z == 1714557600.25
        assert_eq!(events[1].offset, Duration::from_millis(1500));
        assert_eq!(events[1].url, "/ready", "no host keeps origin form");
        assert_eq!(events[2].offset, Duration::from_millis(1750));
    }

    #[test]
    fn timestamp_parsers_agree() {
        let iso = parse_iso8601_nanos("2000-10-10T13:55:36-07:00").unwrap();
        let nginx = parse_nginx_local_nanos("10/Oct/2000:13:55:36 -0700").unwrap();
        assert_eq!(iso, nginx);
        assert_eq!(iso / 1_000_000_000, 971_211_336);
        assert_eq!(parse_timestamp_str("971211336").unwrap(), iso);
        assert_eq!(parse_timestamp_str("971211336000").unwrap(), iso);
        assert_eq!(parse_timestamp_str("2000-10-10 20:55:36").unwrap(), iso);
        assert!(parse_timestamp_str("garbage").is_none());
    }

    const OTLP: &str = r#"{"resourceSpans":[{"resource":{"attributes":[]},"scopeSpans":[{"spans":[
      {"name":"GET /a","kind":2,"startTimeUnixNano":"1714557600000000000","attributes":[
        {"key":"http.request.method","value":{"stringValue":"GET"}},
        {"key":"url.scheme","value":{"stringValue":"https"}},
        {"key":"server.address","value":{"stringValue":"api.example.com"}},
        {"key":"server.port","value":{"intValue":"8443"}},
        {"key":"url.path","value":{"stringValue":"/a"}},
        {"key":"url.query","value":{"stringValue":"q=1"}},
        {"key":"http.request.header.authorization","value":{"arrayValue":{"values":[{"stringValue":"Bearer dummy-token-for-tests"}]}}}]},
      {"name":"client call","kind":3,"startTimeUnixNano":"1714557600500000000","attributes":[
        {"key":"http.request.method","value":{"stringValue":"GET"}},
        {"key":"url.full","value":{"stringValue":"https://other.example.com/"}}]},
      {"name":"db","kind":2,"startTimeUnixNano":"1714557600600000000","attributes":[]},
      {"name":"legacy","startTimeUnixNano":1714557601250000000,"attributes":[
        {"key":"http.method","value":{"stringValue":"POST"}},
        {"key":"http.url","value":{"stringValue":"https://api.example.com/legacy"}}]}
    ]}]}]}
    {"resourceSpans":[{"scopeSpans":[{"spans":[
      {"kind":"SPAN_KIND_SERVER","startTimeUnixNano":"1714557602000000000","attributes":[
        {"key":"http.method","value":{"stringValue":"GET"}},
        {"key":"http.host","value":{"stringValue":"h.example.com"}},
        {"key":"http.target","value":{"stringValue":"/t?z=9"}}]}]}]}]}"#;

    #[test]
    fn otlp_reads_semantic_conventions_filters_non_server_spans_and_streams_documents() {
        let (events, stats) = collect_default(OTLP, ReplayFormat::Otlp);
        assert_eq!(events.len(), 3);
        assert_eq!(events[0].url, "https://api.example.com:8443/a?q=1");
        assert_eq!(
            events[0].headers,
            vec![(
                "authorization".to_string(),
                "Bearer dummy-token-for-tests".to_string()
            )]
        );
        assert_eq!(events[1].method, "POST");
        assert_eq!(events[1].url, "https://api.example.com/legacy");
        assert_eq!(events[1].offset, Duration::from_millis(1250));
        assert_eq!(events[2].url, "http://h.example.com/t?z=9");
        assert_eq!(events[2].offset, Duration::from_secs(2));
        assert_eq!(
            stats.filtered, 2,
            "client span and non-HTTP span are filtered"
        );
        assert_eq!(stats.skipped_invalid, 0);
    }

    #[test]
    fn record_cap_truncates_and_sink_break_stops_early() {
        let log: String = (0..10)
            .map(|i| format!("{{\"ts\":{i},\"method\":\"GET\",\"path\":\"/{i}\"}}\n"))
            .collect();
        let limits = ReplayLimits {
            max_records: 4,
            ..ReplayLimits::default()
        };
        let (events, stats) = collect(&log, ReplayFormat::Ndjson, &limits);
        assert_eq!(events.len(), 4);
        assert!(stats.truncated);

        let mut seen = 0;
        let stats = read_events(
            log.as_bytes(),
            ReplayFormat::Ndjson,
            &ReplayLimits::default(),
            &mut |_| {
                seen += 1;
                if seen == 2 {
                    ControlFlow::Break(())
                } else {
                    ControlFlow::Continue(())
                }
            },
        )
        .unwrap();
        assert_eq!(stats.events_emitted, 2);
    }

    #[test]
    fn oversized_input_lines_and_bodies_are_guarded() {
        let limits = ReplayLimits {
            max_line_bytes: 64,
            max_body_bytes: 4,
            ..ReplayLimits::default()
        };
        let long = "x".repeat(500);
        let log = format!(
            "{{\"ts\":1,\"method\":\"GET\",\"path\":\"/{long}\"}}\n{{\"ts\":2,\"method\":\"POST\",\"path\":\"/ok\",\"body\":\"0123456789\"}}\n"
        );
        let (events, stats) = collect(&log, ReplayFormat::Ndjson, &limits);
        assert_eq!(events.len(), 1);
        assert_eq!(events[0].url, "/ok");
        assert!(events[0].body.is_none());
        assert_eq!(stats.skipped_invalid, 1);
        assert_eq!(stats.bodies_dropped, 1);

        let tiny = ReplayLimits {
            max_input_bytes: 32,
            ..ReplayLimits::default()
        };
        let err = read_events(HAR.as_bytes(), ReplayFormat::Har, &tiny, &mut |_| {
            ControlFlow::Continue(())
        })
        .expect_err("must refuse");
        assert!(
            matches!(err, ReplayReadError::InputTooLarge { max_bytes: 32 }),
            "{err}"
        );
    }

    #[test]
    fn malformed_har_is_a_parse_error() {
        let err = read_events(
            &b"{\"log\": {\"entries\": [ {"[..],
            ReplayFormat::Har,
            &ReplayLimits::default(),
            &mut |_| ControlFlow::Continue(()),
        )
        .expect_err("truncated document");
        assert!(matches!(err, ReplayReadError::Parse { .. }), "{err}");
    }

    #[test]
    fn nginx_year_bounds_and_days_from_civil_guard_overflow() {
        assert_eq!(
            parse_nginx_local_nanos("10/Oct/99999999999999999:13:55:36 +0000"),
            None
        );
        assert_eq!(parse_nginx_local_nanos("10/Oct/1899:13:55:36 +0000"), None);
        assert_eq!(parse_nginx_local_nanos("10/Oct/10000:13:55:36 +0000"), None);
        assert!(parse_nginx_local_nanos("10/Oct/1900:13:55:36 +0000").is_some());
        assert!(parse_nginx_local_nanos("10/Oct/9999:13:55:36 +0000").is_some());
        assert_eq!(days_from_civil(i64::MAX, 1, 1), None);
        assert_eq!(days_from_civil(i64::MIN, 1, 1), None);
    }
}

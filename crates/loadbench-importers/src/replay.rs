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

mod parsers;
mod reader;
mod types;

pub use loadbench_core::config::ReplayFormat;
pub use reader::{read_events, read_events_from_file, read_events_from_path};
pub use types::{
    DEFAULT_MAX_BODY_BYTES, DEFAULT_MAX_INPUT_BYTES, DEFAULT_MAX_LINE_BYTES, DEFAULT_MAX_RECORDS,
    ReaderStats, ReplayEvent, ReplayLimits, ReplayReadError, detect_format,
};

#[cfg(test)]
use parsers::{days_from_civil, parse_iso8601_nanos, parse_nginx_local_nanos, parse_timestamp_str};

#[cfg(test)]
#[path = "replay_tests.rs"]
mod tests;

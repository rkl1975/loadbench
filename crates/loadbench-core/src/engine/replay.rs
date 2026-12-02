//! Timestamp-paced traffic replay engine for `loadbench replay` (ADR-0013, #132).
//!
//! [`run_replay`] streams a recorded trace through [`crate::importers::replay`], and fires event
//! `i` at `start + offset_i / speed` (open loop: a slow response never delays later events).
//!
//! # Safety defaults
//!
//! * **Credential stripping** (default): every header for which
//!   [`is_sensitive_header_name`] is true (`authorization`, `proxy-authorization`, `cookie`,
//!   `set-cookie`, `x-api-key`, `x-auth-token`, `x-otlp-key`, `anthropic-api-key`,
//!   `x-goog-api-key`, `private-token`, `x-csrf-token`, `x-xsrf-token`, and every `x-amz-*` /
//!   `x-ms-*` header) and every query parameter for which [`is_sensitive_query_param`] is true
//!   (`key`, `api_key`, `token`, `access_token`, `sig`, the SigV4 `X-Amz-*` presign parameters, …)
//!   is removed, as is any `user:password@` URL userinfo. [`ReplayOptions::preserve_auth`]
//!   disables credential stripping. Method-override headers (`x-http-method-override`,
//!   `x-http-method`, `x-method-override`) and the `_method` query parameter are always dropped.
//! * **Mutation gate** (default): every method other than `GET`, `HEAD`, and `OPTIONS` (so
//!   `POST`/`PUT`/`PATCH`/`DELETE` and any custom verb) is skipped and counted unless
//!   [`ReplayOptions::allow_mutations`] is set.
//! * **Host rebasing** (default): every URL is rebased onto [`ReplayOptions::target`] keeping only
//!   path and query (a path prefix on the target is kept in front). With
//!   [`ReplayOptions::replay_recorded_hosts`] the recorded absolute URL is used instead.
//! * **SSRF**: every final URL passes [`SsrfPolicy::validate_url_pre_dns`] (scheme, `allow_hosts`,
//!   IP-literal CIDR rules) before it is sent, and the pool re-validates resolved addresses.
//!   Blocked requests are counted and never sent.
//! * `max_rps`: the [`MaxRpsLimiter`] sheds over-ceiling events (counted as `policy_throttled`);
//!   [`ReplayOptions::max_in_flight`] bounds concurrent requests (dispatch waits for a slot, which
//!   shows up as dispatch lag).
//!
//! Hop-by-hop and framing headers (`host`, `content-length`, `connection`, `transfer-encoding`,
//! `accept-encoding`, ...) are never forwarded.

use std::collections::{BTreeMap, BTreeSet};
use std::ops::ControlFlow;
use std::path::{Path, PathBuf};
use std::str::FromStr;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use bytes::Bytes;
use http::{HeaderMap, HeaderName, HeaderValue, Method, Uri};
use thiserror::Error;
use tokio::sync::{Semaphore, mpsc};
use tokio::task::JoinSet;
use url::Url;

use crate::importers::replay::{
    ReaderStats, ReplayEvent, ReplayFormat, ReplayLimits, ReplayReadError, read_events_from_file,
    read_events_from_path,
};
use crate::safety::{
    MaxRpsLimiter, SsrfPolicy, is_sensitive_header_name, is_sensitive_query_param,
};
use crate::transport::{RequestBody, TransportError, TransportPool, TransportRequest};

/// Default concurrent in-flight request ceiling when none is configured.
pub const DEFAULT_MAX_IN_FLIGHT: usize = 256;

pub use crate::config::types::{MAX_REPLAY_SPEED, MIN_REPLAY_SPEED};

/// Headers that describe the original connection or framing and are never replayed.
const DROPPED_HEADERS: &[&str] = &[
    "host",
    "content-length",
    "connection",
    "keep-alive",
    "proxy-connection",
    "transfer-encoding",
    "te",
    "trailer",
    "upgrade",
    "expect",
    "accept-encoding",
    // Method-override headers could turn a replayed GET into a mutation server-side.
    "x-http-method-override",
    "x-http-method",
    "x-method-override",
];

/// Replay behaviour switches.
#[derive(Debug, Clone)]
pub struct ReplayOptions {
    /// Base URL every recorded URL is rebased onto (required unless `replay_recorded_hosts`).
    pub target: Option<Url>,
    /// Time-scale factor (`> 0`); `2.0` replays twice as fast.
    pub speed: f64,
    /// Send mutating methods instead of skipping them.
    pub allow_mutations: bool,
    /// Keep recorded credentials (sensitive headers and query parameters).
    pub preserve_auth: bool,
    /// Send to the recorded hosts instead of rebasing onto `target`.
    pub replay_recorded_hosts: bool,
    /// Maximum concurrent in-flight requests (`>= 1`).
    pub max_in_flight: usize,
    /// Reader guards.
    pub limits: ReplayLimits,
}

impl ReplayOptions {
    /// Options for the optional `target` base URL with every safety default on.
    pub fn new(target: Option<&str>) -> Result<Self, ReplayError> {
        let target = target
            .map(|raw| {
                Url::parse(raw).map_err(|e| {
                    ReplayError::InvalidOptions(format!("invalid target URL '{raw}': {e}"))
                })
            })
            .transpose()?;
        Ok(Self {
            target,
            speed: 1.0,
            allow_mutations: false,
            preserve_auth: false,
            replay_recorded_hosts: false,
            max_in_flight: DEFAULT_MAX_IN_FLIGHT,
            limits: ReplayLimits::default(),
        })
    }

    /// Validate option ranges.
    pub fn validate(&self) -> Result<(), ReplayError> {
        if !self.speed.is_finite() || !(MIN_REPLAY_SPEED..=MAX_REPLAY_SPEED).contains(&self.speed) {
            return Err(ReplayError::InvalidOptions(format!(
                "speed must be between {MIN_REPLAY_SPEED} and {MAX_REPLAY_SPEED}"
            )));
        }
        if self.max_in_flight == 0 {
            return Err(ReplayError::InvalidOptions(
                "max_in_flight must be at least 1".to_string(),
            ));
        }
        if self.target.is_none() && !self.replay_recorded_hosts {
            return Err(ReplayError::InvalidOptions(
                "a target base URL is required unless replaying recorded hosts".to_string(),
            ));
        }
        if let Some(target) = &self.target
            && !matches!(target.scheme(), "http" | "https")
        {
            return Err(ReplayError::InvalidOptions(format!(
                "target scheme '{}' is not http or https",
                target.scheme()
            )));
        }
        Ok(())
    }
}

/// Errors that prevent a replay from starting.
#[derive(Debug, Error)]
pub enum ReplayError {
    #[error("invalid replay options: {0}")]
    InvalidOptions(String),
    #[error("cannot read replay source '{path}': {source}")]
    Source {
        path: PathBuf,
        #[source]
        source: ReplayReadError,
    },
}

/// A sanitized, ready-to-send request.
#[derive(Debug, Clone)]
pub struct PreparedRequest {
    pub method: Method,
    pub url: Url,
    pub headers: HeaderMap,
    pub body: Option<Vec<u8>>,
}

/// Why an event was not turned into a request.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PrepareOutcome {
    /// Mutating method without `allow_mutations`.
    SkippedMutation,
    /// Unusable method or URL (reason attached).
    Invalid(String),
}

/// Sanitization counters accumulated by [`prepare_request`].
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct PrepareCounters {
    /// Headers removed as sensitive.
    pub stripped_headers: u64,
    /// Query parameters removed as sensitive.
    pub stripped_query_params: u64,
}

/// Returns `true` for methods the mutation gate lets through by default (`GET`, `HEAD`,
/// `OPTIONS`); everything else is treated as potentially state-changing.
#[must_use]
pub fn is_safe_method(method: &str) -> bool {
    matches!(
        method.trim().to_ascii_uppercase().as_str(),
        "GET" | "HEAD" | "OPTIONS"
    )
}

/// Rebase `recorded` onto `target`, keeping only path and query.
///
/// `recorded` may be absolute or origin-form (`/p?q`). A path prefix on `target` is kept in front
/// of the recorded path.
pub fn rebase_url(recorded: &str, target: &Url) -> Result<Url, String> {
    let (path, query) = if recorded.starts_with('/') {
        let parsed = Url::parse("http://rebase.invalid")
            .and_then(|base| base.join(recorded))
            .map_err(|e| format!("invalid recorded path '{recorded}': {e}"))?;
        (
            parsed.path().to_string(),
            parsed.query().map(str::to_string),
        )
    } else {
        let parsed =
            Url::parse(recorded).map_err(|e| format!("invalid recorded URL '{recorded}': {e}"))?;
        (
            parsed.path().to_string(),
            parsed.query().map(str::to_string),
        )
    };
    let mut out = target.clone();
    let prefix = target.path().trim_end_matches('/');
    out.set_path(&format!("{prefix}{path}"));
    out.set_query(query.as_deref());
    out.set_fragment(None);
    // Never inherit credentials from the target's userinfo for a replayed request.
    let _ = out.set_username("");
    let _ = out.set_password(None);
    Ok(out)
}

/// Remove sensitive query parameters from `url` (original encoding of the rest is preserved).
/// Returns the number removed.
pub fn strip_sensitive_query(url: &mut Url) -> usize {
    strip_query_params(url, true, true)
}

fn strip_query_params(url: &mut Url, strip_auth: bool, strip_method_override: bool) -> usize {
    let Some(query) = url.query().map(str::to_string) else {
        return 0;
    };
    let mut removed = 0usize;
    let kept: Vec<&str> = query
        .split('&')
        .filter(|segment| {
            if segment.is_empty() {
                return false;
            }
            let name = segment.split('=').next().unwrap_or("");
            let decoded = percent_encoding::percent_decode_str(&name.replace('+', " "))
                .decode_utf8_lossy()
                .into_owned();
            // `_method` is a method-override convention (Rails, Laravel): never replay it.
            let drop_auth = strip_auth && is_sensitive_query_param(&decoded);
            let drop_method =
                strip_method_override && decoded.trim().eq_ignore_ascii_case("_method");
            if drop_auth || drop_method {
                removed += 1;
                false
            } else {
                true
            }
        })
        .collect();
    if removed > 0 {
        if kept.is_empty() {
            url.set_query(None);
        } else {
            url.set_query(Some(&kept.join("&")));
        }
    }
    removed
}

/// Normalize one [`ReplayEvent`] into a sendable request, applying the mutation gate, host
/// rebasing, and credential stripping.
pub fn prepare_request(
    event: &ReplayEvent,
    options: &ReplayOptions,
    counters: &mut PrepareCounters,
) -> Result<PreparedRequest, PrepareOutcome> {
    let method = Method::from_bytes(event.method.as_bytes())
        .map_err(|e| PrepareOutcome::Invalid(format!("invalid method '{}': {e}", event.method)))?;
    if !options.allow_mutations && !is_safe_method(&event.method) {
        return Err(PrepareOutcome::SkippedMutation);
    }

    let mut url = if options.replay_recorded_hosts {
        let parsed = Url::parse(&event.url).map_err(|_| {
            PrepareOutcome::Invalid(format!(
                "recorded URL '{}' has no host to replay against",
                event.url
            ))
        })?;
        if !matches!(parsed.scheme(), "http" | "https") {
            return Err(PrepareOutcome::Invalid(format!(
                "unsupported scheme '{}'",
                parsed.scheme()
            )));
        }
        parsed
    } else {
        let target = options.target.as_ref().ok_or_else(|| {
            PrepareOutcome::Invalid("no target URL configured for rebasing".to_string())
        })?;
        rebase_url(&event.url, target).map_err(PrepareOutcome::Invalid)?
    };
    url.set_fragment(None);

    if !options.preserve_auth {
        counters.stripped_query_params += strip_sensitive_query(&mut url) as u64;
        let _ = url.set_username("");
        let _ = url.set_password(None);
    } else {
        let _ = strip_query_params(&mut url, false, true);
    }

    let mut headers = HeaderMap::new();
    for (name, value) in &event.headers {
        if !options.preserve_auth && is_sensitive_header_name(name) {
            counters.stripped_headers += 1;
            continue;
        }
        let lower = name.trim().to_ascii_lowercase();
        if lower.is_empty() || lower.starts_with(':') || DROPPED_HEADERS.contains(&lower.as_str()) {
            continue;
        }
        if let (Ok(n), Ok(v)) = (
            HeaderName::from_bytes(lower.as_bytes()),
            HeaderValue::from_str(value),
        ) {
            headers.append(n, v);
        }
    }

    let body = if is_safe_method(&event.method) {
        None
    } else {
        event.body.clone()
    };
    Ok(PreparedRequest {
        method,
        url,
        headers,
        body,
    })
}

/// Result of a replay run.
#[derive(Debug, Clone, Default, PartialEq)]
pub struct ReplaySummary {
    /// Events pulled from the reader.
    pub events_read: u64,
    /// Requests dispatched to the transport.
    pub requests_sent: u64,
    /// Responses with status `< 400`.
    pub succeeded: u64,
    /// Transport errors and responses with status `>= 400`.
    pub failed: u64,
    /// Mutating events skipped by the gate.
    pub skipped_mutations: u64,
    /// Events with an unusable method or URL.
    pub skipped_invalid: u64,
    /// Requests refused by the SSRF policy (never sent).
    pub ssrf_blocked: u64,
    /// Events shed by the `max_rps` ceiling.
    pub policy_throttled: u64,
    /// Sensitive headers removed.
    pub stripped_headers: u64,
    /// Sensitive query parameters removed.
    pub stripped_query_params: u64,
    /// Requests aborted by shutdown.
    pub interrupted: u64,
    /// Offset of the last event in the recording (`t_last - t_0`).
    pub trace_duration: Duration,
    /// Wall-clock time from the first dispatch deadline until every response completed.
    pub elapsed: Duration,
    /// Per-request latency in milliseconds.
    pub latencies_ms: Vec<f64>,
    /// Response counts by HTTP status.
    pub status_counts: BTreeMap<u16, u64>,
    /// Transport error counts by (truncated) message.
    pub error_counts: BTreeMap<String, u64>,
    /// 99th percentile of `actual dispatch - scheduled dispatch`, in milliseconds.
    pub dispatch_lag_p99_ms: f64,
    /// Largest dispatch lag in milliseconds.
    pub dispatch_lag_max_ms: f64,
    /// Hosts the SSRF policy refused (at most 20 kept).
    pub ssrf_blocked_hosts: BTreeSet<String>,
    /// Reader counters.
    pub reader: ReaderStats,
    /// Mid-stream reader failure (the run stops where it happened).
    pub read_error: Option<String>,
    /// `true` when shutdown cut the run short.
    pub shutdown: bool,
}

#[derive(Default)]
struct Accum {
    sent: u64,
    succeeded: u64,
    failed: u64,
    ssrf_blocked: u64,
    interrupted: u64,
    latencies_ms: Vec<f64>,
    status_counts: BTreeMap<u16, u64>,
    error_counts: BTreeMap<String, u64>,
    ssrf_hosts: BTreeSet<String>,
}

/// Nearest-rank percentile (`p` in `0..=100`) of an unsorted slice.
#[must_use]
pub fn percentile(values: &[f64], p: f64) -> f64 {
    if values.is_empty() {
        return 0.0;
    }
    let mut sorted = values.to_vec();
    sorted.sort_by(f64::total_cmp);
    let rank = ((p / 100.0) * sorted.len() as f64).ceil().max(1.0) as usize;
    sorted[rank.min(sorted.len()) - 1]
}

/// Replay the trace at `source` against the network through `pool`.
///
/// `pool` should be built with `.with_ssrf_policy(ssrf.clone())` so resolved addresses are checked
/// too. Call `pool.shutdown().trigger_shutdown()` (for example on Ctrl-C) to stop early; the
/// summary then has `shutdown == true`.
pub async fn run_replay(
    source: &Path,
    format: ReplayFormat,
    options: &ReplayOptions,
    pool: Arc<TransportPool>,
    ssrf: &SsrfPolicy,
    limiter: &MaxRpsLimiter,
) -> Result<ReplaySummary, ReplayError> {
    run_replay_input(
        ReplayInput::Path(source.to_path_buf()),
        format,
        options,
        pool,
        ssrf,
        limiter,
    )
    .await
}

/// Like [`run_replay`], but reads from an already-open `file` (for example one opened
/// through a `cap-std` workspace jail), so the trace is never re-opened by path.
pub async fn run_replay_file(
    file: std::fs::File,
    format: ReplayFormat,
    options: &ReplayOptions,
    pool: Arc<TransportPool>,
    ssrf: &SsrfPolicy,
    limiter: &MaxRpsLimiter,
) -> Result<ReplaySummary, ReplayError> {
    run_replay_input(
        ReplayInput::File(file),
        format,
        options,
        pool,
        ssrf,
        limiter,
    )
    .await
}

enum ReplayInput {
    Path(std::path::PathBuf),
    File(std::fs::File),
}

async fn run_replay_input(
    input: ReplayInput,
    format: ReplayFormat,
    options: &ReplayOptions,
    pool: Arc<TransportPool>,
    ssrf: &SsrfPolicy,
    limiter: &MaxRpsLimiter,
) -> Result<ReplaySummary, ReplayError> {
    options.validate()?;

    let (tx, mut rx) = mpsc::channel::<ReplayEvent>(1024);
    let limits = options.limits;
    let source_label = match &input {
        ReplayInput::Path(path) => path.clone(),
        ReplayInput::File(_) => std::path::PathBuf::from("<jailed trace file>"),
    };
    let reader = tokio::task::spawn_blocking(move || {
        let mut sink = |event| match tx.blocking_send(event) {
            Ok(()) => ControlFlow::Continue(()),
            Err(_) => ControlFlow::Break(()),
        };
        match input {
            ReplayInput::Path(path) => read_events_from_path(&path, format, &limits, &mut sink),
            ReplayInput::File(file) => read_events_from_file(file, format, &limits, &mut sink),
        }
    });

    let slot_count = options.max_in_flight;
    let permits = Arc::new(Semaphore::new(slot_count));
    let free_slots = Arc::new(Mutex::new((0..slot_count).rev().collect::<Vec<usize>>()));
    let accum = Arc::new(Mutex::new(Accum::default()));
    let mut tasks: JoinSet<()> = JoinSet::new();

    let mut summary = ReplaySummary::default();
    let mut counters = PrepareCounters::default();
    let mut lags_ms: Vec<f64> = Vec::new();
    let start = Instant::now();

    'events: while let Some(event) = rx.recv().await {
        if pool.shutdown().is_shutting_down() {
            summary.shutdown = true;
            break;
        }
        summary.events_read += 1;
        summary.trace_duration = event.offset;

        let request = match prepare_request(&event, options, &mut counters) {
            Ok(r) => r,
            Err(PrepareOutcome::SkippedMutation) => {
                summary.skipped_mutations += 1;
                continue;
            }
            Err(PrepareOutcome::Invalid(_)) => {
                summary.skipped_invalid += 1;
                continue;
            }
        };
        if ssrf.validate_url_pre_dns(&request.url).is_err() {
            summary.ssrf_blocked += 1;
            if summary.ssrf_blocked_hosts.len() < 20
                && let Some(host) = request.url.host_str()
            {
                summary.ssrf_blocked_hosts.insert(host.to_string());
            }
            continue;
        }

        let Ok(uri) = Uri::from_str(request.url.as_str()) else {
            summary.skipped_invalid += 1;
            continue;
        };

        // Pace: event i fires at start + offset_i / speed.
        // Checked arithmetic: a hostile trace offset must not panic the pacer.
        let Some(due) = Duration::try_from_secs_f64(event.offset.as_secs_f64() / options.speed)
            .ok()
            .and_then(|scaled| start.checked_add(scaled))
        else {
            summary.skipped_invalid += 1;
            continue;
        };
        loop {
            let now = Instant::now();
            if now >= due {
                break;
            }
            if pool.shutdown().is_shutting_down() {
                summary.shutdown = true;
                break 'events;
            }
            tokio::time::sleep((due - now).min(Duration::from_millis(50))).await;
        }

        if limiter.check().is_err() {
            summary.policy_throttled += 1;
            continue;
        }

        let Ok(permit) = Arc::clone(&permits).acquire_owned().await else {
            break;
        };
        lags_ms.push(Instant::now().saturating_duration_since(due).as_secs_f64() * 1000.0);
        let slot = free_slots
            .lock()
            .ok()
            .and_then(|mut s| s.pop())
            .unwrap_or(0);

        let host = request.url.host_str().unwrap_or_default().to_string();
        let transport_request = TransportRequest {
            method: request.method,
            uri,
            headers: request.headers,
            body: request
                .body
                .map_or(RequestBody::Empty, |b| RequestBody::Bytes(Bytes::from(b))),
        };
        let pool = Arc::clone(&pool);
        let accum = Arc::clone(&accum);
        let free_slots = Arc::clone(&free_slots);
        tasks.spawn(async move {
            let began = Instant::now();
            let result = pool
                .execute(slot as u64, slot, transport_request, None)
                .await;
            let latency_ms = began.elapsed().as_secs_f64() * 1000.0;
            let err_msg = match &result {
                Err(err)
                    if !matches!(err, TransportError::Ssrf(_) | TransportError::Interrupted) =>
                {
                    Some(truncate_utf8(&err.to_string(), 200).to_string())
                }
                _ => None,
            };
            if let Ok(mut a) = accum.lock() {
                match result {
                    Ok(resp) => {
                        a.sent += 1;
                        a.latencies_ms.push(latency_ms);
                        *a.status_counts.entry(resp.status.as_u16()).or_default() += 1;
                        if resp.status.as_u16() < 400 {
                            a.succeeded += 1;
                        } else {
                            a.failed += 1;
                        }
                    }
                    Err(TransportError::Ssrf(_)) => {
                        a.ssrf_blocked += 1;
                        if a.ssrf_hosts.len() < 20 {
                            a.ssrf_hosts.insert(host);
                        }
                    }
                    Err(TransportError::Interrupted) => a.interrupted += 1,
                    Err(_) => {
                        a.sent += 1;
                        a.failed += 1;
                        a.latencies_ms.push(latency_ms);
                        if let Some(msg) = err_msg {
                            *a.error_counts.entry(msg).or_default() += 1;
                        }
                    }
                }
            }
            if let Ok(mut s) = free_slots.lock() {
                s.push(slot);
            }
            drop(permit);
        });
    }

    drop(rx);
    while tasks.join_next().await.is_some() {}
    summary.elapsed = start.elapsed();

    match reader.await {
        Ok(Ok(stats)) => summary.reader = stats,
        Ok(Err(err)) => {
            if summary.events_read == 0 && summary.reader.records_read == 0 {
                return Err(ReplayError::Source {
                    path: source_label,
                    source: err,
                });
            }
            summary.read_error = Some(err.to_string());
        }
        Err(join) => summary.read_error = Some(format!("reader task failed: {join}")),
    }

    let acc = match accum.lock() {
        Ok(a) => a,
        Err(poisoned) => poisoned.into_inner(),
    };
    summary.requests_sent = acc.sent;
    summary.succeeded = acc.succeeded;
    summary.failed = acc.failed;
    summary.ssrf_blocked += acc.ssrf_blocked;
    summary.interrupted = acc.interrupted;
    summary.latencies_ms.clone_from(&acc.latencies_ms);
    summary.status_counts.clone_from(&acc.status_counts);
    summary.error_counts.clone_from(&acc.error_counts);
    summary
        .ssrf_blocked_hosts
        .extend(acc.ssrf_hosts.iter().cloned());
    summary.stripped_headers = counters.stripped_headers;
    summary.stripped_query_params = counters.stripped_query_params;
    summary.dispatch_lag_p99_ms = percentile(&lags_ms, 99.0);
    summary.dispatch_lag_max_ms = lags_ms.iter().copied().fold(0.0, f64::max);
    Ok(summary)
}

fn truncate_utf8(s: &str, max_bytes: usize) -> &str {
    if s.len() <= max_bytes {
        return s;
    }
    let mut end = max_bytes;
    while end > 0 && !s.is_char_boundary(end) {
        end -= 1;
    }
    &s[..end]
}

#[cfg(test)]
mod tests {
    use super::*;

    fn opts(target: &str) -> ReplayOptions {
        ReplayOptions::new(Some(target)).unwrap()
    }

    fn event(method: &str, url: &str, headers: &[(&str, &str)]) -> ReplayEvent {
        ReplayEvent {
            offset: Duration::ZERO,
            method: method.to_string(),
            url: url.to_string(),
            headers: headers
                .iter()
                .map(|(n, v)| ((*n).to_string(), (*v).to_string()))
                .collect(),
            body: Some(b"payload".to_vec()),
        }
    }

    #[test]
    fn rebase_keeps_path_and_query_and_target_prefix() {
        let t = Url::parse("http://127.0.0.1:9000").unwrap();
        assert_eq!(
            rebase_url("https://prod.example.com/a/b?x=1&y=2", &t)
                .unwrap()
                .as_str(),
            "http://127.0.0.1:9000/a/b?x=1&y=2"
        );
        assert_eq!(
            rebase_url("/only?q=1", &t).unwrap().as_str(),
            "http://127.0.0.1:9000/only?q=1"
        );
        let prefixed = Url::parse("https://stage.local:8443/api/").unwrap();
        assert_eq!(
            rebase_url("https://prod.example.com/v1/x", &prefixed)
                .unwrap()
                .as_str(),
            "https://stage.local:8443/api/v1/x"
        );
        assert_eq!(
            rebase_url("https://prod.example.com", &t).unwrap().path(),
            "/"
        );
        assert!(rebase_url("not a url", &t).is_err());
    }

    #[test]
    fn rebase_drops_recorded_userinfo_and_fragment() {
        let t = Url::parse("http://127.0.0.1:9000").unwrap();
        let got = rebase_url("https://user:pw@prod.example.com/p#frag", &t).unwrap();
        assert_eq!(got.as_str(), "http://127.0.0.1:9000/p");
    }

    #[test]
    fn default_strips_every_sensitive_header_family() {
        let mut o = opts("http://127.0.0.1:9000");
        o.allow_mutations = true;
        let sensitive = [
            "Authorization",
            "Proxy-Authorization",
            "Cookie",
            "Set-Cookie",
            "X-Api-Key",
            "X-Auth-Token",
            "x-otlp-key",
            "Anthropic-Api-Key",
            "X-Goog-Api-Key",
            "X-Amz-Security-Token",
            "X-Amz-Date",
            "x-ms-client-principal",
        ];
        let mut headers: Vec<(&str, &str)> = sensitive
            .iter()
            .map(|n| (*n, "dummy-token-for-tests"))
            .collect();
        headers.push(("Accept", "application/json"));
        headers.push(("X-Request-Id", "r-1"));
        headers.push(("Host", "prod.example.com"));
        headers.push(("Content-Length", "7"));
        let ev = event("POST", "https://prod.example.com/p", &headers);

        let mut counters = PrepareCounters::default();
        let req = prepare_request(&ev, &o, &mut counters).unwrap();
        assert_eq!(counters.stripped_headers, sensitive.len() as u64);
        assert_eq!(req.headers.len(), 2);
        assert!(req.headers.contains_key("accept"));
        assert!(req.headers.contains_key("x-request-id"));
        assert!(!req.headers.contains_key("host"), "host is never forwarded");
        assert_eq!(req.body.as_deref(), Some(&b"payload"[..]));

        o.preserve_auth = true;
        let mut kept = PrepareCounters::default();
        let req = prepare_request(&ev, &o, &mut kept).unwrap();
        assert_eq!(kept.stripped_headers, 0);
        for name in sensitive {
            assert!(req.headers.contains_key(name), "{name} must be preserved");
        }
        assert!(!req.headers.contains_key("host"));
    }

    #[test]
    fn default_strips_sensitive_query_params_only() {
        let o = opts("http://127.0.0.1:9000");
        let ev = event(
            "GET",
            "https://prod.example.com/p?page=2&API_KEY=dummy-token-for-tests&token=a&sig=b&key=c&q=x%20y",
            &[],
        );
        let mut counters = PrepareCounters::default();
        let req = prepare_request(&ev, &o, &mut counters).unwrap();
        assert_eq!(counters.stripped_query_params, 4);
        assert_eq!(req.url.query(), Some("page=2&q=x%20y"));

        let only = event("GET", "https://prod.example.com/p?token=a", &[]);
        let req = prepare_request(&only, &o, &mut counters).unwrap();
        assert_eq!(req.url.query(), None);

        let mut keep = opts("http://127.0.0.1:9000");
        keep.preserve_auth = true;
        let mut c2 = PrepareCounters::default();
        let req = prepare_request(&ev, &keep, &mut c2).unwrap();
        assert_eq!(c2.stripped_query_params, 0);
        assert!(req.url.query().unwrap().contains("token=a"));
    }

    #[test]
    fn default_strips_oauth_presign_and_method_override_credentials() {
        let o = opts("http://127.0.0.1:9000");
        let ev = event(
            "GET",
            "https://prod.example.com/p?page=1&access_token=dummy-token-for-tests&X-Amz-Signature=abc&X-Amz-Credential=def&X-Amz-Security-Token=ghi&_method=DELETE",
            &[
                ("Private-Token", "dummy-token-for-tests"),
                ("X-Csrf-Token", "dummy-token-for-tests"),
                ("X-HTTP-Method-Override", "DELETE"),
                ("x-method-override", "PUT"),
                ("Accept", "application/json"),
            ],
        );
        let mut c = PrepareCounters::default();
        let req = prepare_request(&ev, &o, &mut c).unwrap();
        assert_eq!(req.url.query(), Some("page=1"));
        assert_eq!(c.stripped_query_params, 5);
        assert_eq!(c.stripped_headers, 2);
        assert!(req.headers.get("private-token").is_none());
        assert!(req.headers.get("x-csrf-token").is_none());
        assert!(req.headers.get("x-http-method-override").is_none());
        assert!(req.headers.get("x-method-override").is_none());
        assert_eq!(req.headers.get("accept").unwrap(), "application/json");
    }

    #[test]
    fn preserve_auth_still_drops_method_override_headers_and_query_param() {
        let mut o = opts("http://127.0.0.1:9000");
        o.preserve_auth = true;
        let ev = event(
            "GET",
            "https://prod.example.com/items?page=1&token=keep&_method=DELETE&%5Fmethod=PATCH",
            &[
                ("Authorization", "Bearer keep"),
                ("X-HTTP-Method-Override", "DELETE"),
                ("X-HTTP-Method", "PUT"),
                ("X-Method-Override", "PATCH"),
            ],
        );
        let mut c = PrepareCounters::default();
        let req = prepare_request(&ev, &o, &mut c).unwrap();
        assert_eq!(req.url.query(), Some("page=1&token=keep"));
        assert_eq!(c.stripped_query_params, 0);
        assert_eq!(c.stripped_headers, 0);
        assert_eq!(req.headers.get("authorization").unwrap(), "Bearer keep");
        assert!(req.headers.get("x-http-method-override").is_none());
        assert!(req.headers.get("x-http-method").is_none());
        assert!(req.headers.get("x-method-override").is_none());
    }

    #[test]
    fn mutation_gate_blocks_everything_but_get_head_options() {
        let mut o = opts("http://127.0.0.1:9000");
        let mut c = PrepareCounters::default();
        for m in ["POST", "PUT", "PATCH", "DELETE", "PROPFIND"] {
            let ev = event(m, "/x", &[]);
            assert_eq!(
                prepare_request(&ev, &o, &mut c).unwrap_err(),
                PrepareOutcome::SkippedMutation,
                "{m}"
            );
        }
        for m in ["GET", "HEAD", "OPTIONS", "get"] {
            let ev = event(m, "/x", &[]);
            let req = prepare_request(&ev, &o, &mut c).unwrap();
            assert!(req.body.is_none(), "{m} never carries a body");
        }
        o.allow_mutations = true;
        let req = prepare_request(&event("PATCH", "/x", &[]), &o, &mut c).unwrap();
        assert_eq!(req.method, Method::PATCH);
        assert_eq!(req.body.as_deref(), Some(&b"payload"[..]));
    }

    #[test]
    fn recorded_hosts_mode_uses_recorded_authority_and_rejects_origin_form() {
        let mut o = opts("http://127.0.0.1:9000");
        o.replay_recorded_hosts = true;
        let mut c = PrepareCounters::default();
        let req = prepare_request(
            &event("GET", "https://prod.example.com:8443/a?x=1", &[]),
            &o,
            &mut c,
        )
        .unwrap();
        assert_eq!(req.url.as_str(), "https://prod.example.com:8443/a?x=1");
        assert!(matches!(
            prepare_request(&event("GET", "/a", &[]), &o, &mut c),
            Err(PrepareOutcome::Invalid(_))
        ));
    }

    #[test]
    fn options_validate_speed_target_and_in_flight() {
        let mut o = opts("http://127.0.0.1:9000");
        assert!(o.validate().is_ok());
        o.speed = 0.0;
        assert!(o.validate().is_err());
        o.speed = f64::NAN;
        assert!(o.validate().is_err());
        // Extreme speeds would overflow `Duration` arithmetic in the pacer.
        o.speed = 1e-300;
        assert!(o.validate().is_err());
        o.speed = 1e300;
        assert!(o.validate().is_err());
        o.speed = MIN_REPLAY_SPEED;
        assert!(o.validate().is_ok());
        o.speed = MAX_REPLAY_SPEED;
        assert!(o.validate().is_ok());
        o.speed = 2.0;
        o.max_in_flight = 0;
        assert!(o.validate().is_err());
        assert!(ReplayOptions::new(None).unwrap().validate().is_err());
        assert!(opts("ftp://x/").validate().is_err());
    }

    #[test]
    fn percentile_is_nearest_rank() {
        let v: Vec<f64> = (1..=100).map(f64::from).collect();
        assert_eq!(percentile(&v, 99.0), 99.0);
        assert_eq!(percentile(&v, 50.0), 50.0);
        assert_eq!(percentile(&[], 99.0), 0.0);
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn dispatch_lag_includes_max_in_flight_queue_wait() {
        use std::sync::atomic::{AtomicUsize, Ordering};
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        use tokio::net::TcpListener;

        use crate::transport::{
            DnsMode, DnsResolver, ShutdownController, TransportConfig, TransportPool,
        };

        struct TempTrace(PathBuf);
        impl Drop for TempTrace {
            fn drop(&mut self) {
                let _ = std::fs::remove_file(&self.0);
            }
        }
        static SEQ: AtomicUsize = AtomicUsize::new(0);
        let trace_path = std::env::temp_dir().join(format!(
            "loadbench-replay-m2-{}-{}.ndjson",
            std::process::id(),
            SEQ.fetch_add(1, Ordering::SeqCst)
        ));
        std::fs::write(
            &trace_path,
            "{\"time_iso8601\":\"2024-03-01T12:00:00+00:00\",\"request\":\"GET /one HTTP/1.1\"}\n\
             {\"time_iso8601\":\"2024-03-01T12:00:00+00:00\",\"request\":\"GET /two HTTP/1.1\"}\n",
        )
        .unwrap();
        let trace = TempTrace(trace_path);

        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let req_count = Arc::new(AtomicUsize::new(0));
        let server_reqs = Arc::clone(&req_count);
        let server = tokio::spawn(async move {
            while let Ok((mut sock, _)) = listener.accept().await {
                let server_reqs = Arc::clone(&server_reqs);
                tokio::spawn(async move {
                    let mut buf = vec![0u8; 4096];
                    let mut pending = Vec::new();
                    loop {
                        let n = match sock.read(&mut buf).await {
                            Ok(0) | Err(_) => break,
                            Ok(n) => n,
                        };
                        pending.extend_from_slice(&buf[..n]);
                        while let Some(end) = pending.windows(4).position(|w| w == b"\r\n\r\n") {
                            pending.drain(..end + 4);
                            if server_reqs.fetch_add(1, Ordering::SeqCst) == 0 {
                                tokio::time::sleep(Duration::from_millis(70)).await;
                            }
                            if sock
                                .write_all(b"HTTP/1.1 200 OK\r\ncontent-length: 2\r\n\r\nok")
                                .await
                                .is_err()
                            {
                                return;
                            }
                        }
                    }
                });
            }
        });

        let mut options = ReplayOptions::new(Some(&format!("http://{addr}"))).unwrap();
        options.max_in_flight = 1;
        let ssrf = SsrfPolicy {
            allow_loopback: Some(vec![]),
            ..SsrfPolicy::default()
        };
        let dns = Arc::new(DnsResolver::new(DnsMode::Cache).unwrap());
        let shutdown = ShutdownController::new();
        let pool = Arc::new(
            TransportPool::new(TransportConfig::default(), dns, shutdown)
                .unwrap()
                .with_ssrf_policy(ssrf.clone()),
        );
        let limiter = MaxRpsLimiter::new(None);

        let summary = run_replay(
            &trace.0,
            ReplayFormat::Ndjson,
            &options,
            pool,
            &ssrf,
            &limiter,
        )
        .await
        .unwrap();
        server.abort();

        assert_eq!(summary.requests_sent, 2);
        assert_eq!(summary.succeeded, 2);
        assert_eq!(summary.failed, 0);
        assert_eq!(summary.policy_throttled, 0);
        assert!(
            summary.dispatch_lag_max_ms >= 40.0,
            "expected max dispatch lag >= 40ms, got {}",
            summary.dispatch_lag_max_ms
        );
        assert!(
            summary.dispatch_lag_p99_ms >= 40.0,
            "expected p99 dispatch lag >= 40ms, got {}",
            summary.dispatch_lag_p99_ms
        );
    }

    #[test]
    fn truncate_utf8_respects_multibyte_char_boundaries_at_200_bytes() {
        // 2-byte UTF-8 character ("é") spanning bytes 199..201.
        let mut s_two = "a".repeat(199);
        s_two.push('é');
        s_two.push_str("tail");
        let t_two = truncate_utf8(&s_two, 200);
        assert!(t_two.len() <= 200);
        assert_eq!(t_two.len(), 199);
        assert_eq!(t_two, &"a".repeat(199));

        // 4-byte UTF-8 character ("🦀") spanning bytes 198..202.
        let mut s_four = "b".repeat(198);
        s_four.push('🦀');
        s_four.push_str("tail");
        let t_four = truncate_utf8(&s_four, 200);
        assert!(t_four.len() <= 200);
        assert_eq!(t_four.len(), 198);
        assert_eq!(t_four, &"b".repeat(198));

        // Multi-byte TransportError formatted string truncates cleanly without panic.
        let err = TransportError::Http(s_four);
        let formatted = err.to_string();
        let truncated = truncate_utf8(&formatted, 200);
        assert!(truncated.len() <= 200);
        assert!(truncated.is_char_boundary(truncated.len()));
    }
}

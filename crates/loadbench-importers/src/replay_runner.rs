//! Timestamp-paced traffic replay engine for `loadbench replay` (ADR-0013, #132).
//!
//! [`run_replay`] streams a recorded trace through [`crate::replay`], and fires event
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
use hdrhistogram::Histogram;
use http::{HeaderMap, HeaderName, HeaderValue, Method, Uri};
use thiserror::Error;
use tokio::sync::{OwnedSemaphorePermit, Semaphore, mpsc};
use tokio::task::JoinSet;
use url::Url;

use crate::replay::{
    ReaderStats, ReplayEvent, ReplayFormat, ReplayLimits, ReplayReadError, read_events_from_file,
    read_events_from_path,
};
use loadbench_core::engine::runner::{LatencyStatsMs, latency_stats_from_hist};
use loadbench_core::metrics::histogram::{HISTOGRAM_MAX_US, HISTOGRAM_MIN_US, new_u64_aggregate};
use loadbench_core::safety::{
    MaxRpsLimiter, Redactor, SsrfPolicy, is_sensitive_header_name, is_sensitive_query_param,
};
use loadbench_core::transport::{RequestBody, TransportError, TransportPool, TransportRequest};

/// Default concurrent in-flight request ceiling when none is configured.
pub const DEFAULT_MAX_IN_FLIGHT: usize = 256;

/// Maximum number of distinct transport error keys tracked in [`ReplaySummary::error_counts`].
pub const MAX_ERROR_COUNT_KEYS: usize = 20;

/// Overflow bucket key used when distinct transport errors exceed [`MAX_ERROR_COUNT_KEYS`].
pub const ERROR_OVERFLOW_KEY: &str = "<other errors (cardinality cap reached)>";

pub use loadbench_core::config::types::{MAX_REPLAY_SPEED, MIN_REPLAY_SPEED};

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
    #[error("replay internal error: {0}")]
    Internal(String),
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
    /// Streaming HDR histogram summary of per-request latencies in milliseconds.
    pub latency: LatencyStatsMs,
    /// Response counts by HTTP status.
    pub status_counts: BTreeMap<u16, u64>,
    /// Transport error counts by (truncated) message, capped at [`MAX_ERROR_COUNT_KEYS`] plus
    /// [`ERROR_OVERFLOW_KEY`].
    pub error_counts: BTreeMap<String, u64>,
    /// Number of spawned replay tasks that panicked.
    pub task_panics: u64,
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

struct Accum {
    sent: u64,
    succeeded: u64,
    failed: u64,
    ssrf_blocked: u64,
    interrupted: u64,
    latency_hist: Histogram<u64>,
    status_counts: BTreeMap<u16, u64>,
    error_counts: BTreeMap<String, u64>,
    ssrf_hosts: BTreeSet<String>,
}

impl Default for Accum {
    fn default() -> Self {
        Self {
            sent: 0,
            succeeded: 0,
            failed: 0,
            ssrf_blocked: 0,
            interrupted: 0,
            latency_hist: new_u64_aggregate().expect("fixed histogram bounds are valid"),
            status_counts: BTreeMap::new(),
            error_counts: BTreeMap::new(),
            ssrf_hosts: BTreeSet::new(),
        }
    }
}

impl Accum {
    fn record_latency(&mut self, d: Duration) {
        record_duration_into_hist(&mut self.latency_hist, d);
    }

    fn record_error(&mut self, msg: String) {
        if let Some(count) = self.error_counts.get_mut(&msg) {
            *count += 1;
        } else if self.error_counts.len() < MAX_ERROR_COUNT_KEYS {
            self.error_counts.insert(msg, 1);
        } else {
            *self
                .error_counts
                .entry(ERROR_OVERFLOW_KEY.to_string())
                .or_default() += 1;
        }
    }
}

fn record_duration_into_hist(hist: &mut Histogram<u64>, d: Duration) {
    let us = u64::try_from(d.as_micros())
        .unwrap_or(HISTOGRAM_MAX_US)
        .clamp(HISTOGRAM_MIN_US, HISTOGRAM_MAX_US);
    hist.saturating_record(us);
}

struct SlotGuard {
    slot: usize,
    free_slots: Arc<Mutex<Vec<usize>>>,
    // Released automatically after `Drop::drop` returns `slot` to `free_slots`.
    _permit: OwnedSemaphorePermit,
}

impl Drop for SlotGuard {
    fn drop(&mut self) {
        if let Ok(mut s) = self.free_slots.lock() {
            s.push(self.slot);
        }
    }
}

fn allocate_slot(free_slots: &Mutex<Vec<usize>>) -> Result<usize, ReplayError> {
    let mut guard = free_slots
        .lock()
        .map_err(|_| ReplayError::Internal("replay slot pool mutex poisoned".to_string()))?;
    guard.pop().ok_or_else(|| {
        ReplayError::Internal("replay slot pool exhausted while permit held".to_string())
    })
}

fn format_scrubbed_error(raw: &str, redactor: &Redactor) -> String {
    truncate_utf8(&redactor.scrub_str(raw), 200).to_string()
}

fn observe_replay_task_result(
    res: Result<Result<(), ReplayError>, tokio::task::JoinError>,
    accum: &Arc<Mutex<Accum>>,
    redactor: &Redactor,
    summary: &mut ReplaySummary,
    internal_error: &mut Option<ReplayError>,
) {
    match res {
        Ok(Ok(())) => {}
        Ok(Err(err)) => {
            internal_error.get_or_insert(err);
        }
        Err(join_err) => {
            if join_err.is_panic() {
                summary.task_panics += 1;
            }
            match accum.lock() {
                Ok(mut acc) => {
                    acc.failed += 1;
                    let msg = format!("replay task failed: {join_err}");
                    acc.record_error(format_scrubbed_error(&msg, redactor));
                }
                Err(_) => {
                    let scrubbed = format_scrubbed_error(&join_err.to_string(), redactor);
                    let msg =
                        format!("replay accumulator mutex poisoned after task failure: {scrubbed}");
                    internal_error.get_or_insert_with(|| ReplayError::Internal(msg));
                }
            }
        }
    }
}

async fn execute_replay_slot(
    pool: Arc<TransportPool>,
    slot: usize,
    _slot_guard: SlotGuard,
    host: String,
    req: TransportRequest,
    accum: Arc<Mutex<Accum>>,
    redactor: Redactor,
) -> Result<(), ReplayError> {
    let began = Instant::now();
    let result = pool.execute(slot as u64, slot, req, None).await;
    let elapsed = began.elapsed();
    let err_msg = match &result {
        Err(err) if !matches!(err, TransportError::Ssrf(_) | TransportError::Interrupted) => {
            Some(format_scrubbed_error(&err.to_string(), &redactor))
        }
        _ => None,
    };
    let mut a = accum
        .lock()
        .map_err(|_| ReplayError::Internal("replay accumulator mutex poisoned".to_string()))?;
    match result {
        Ok(resp) => {
            a.sent += 1;
            a.record_latency(elapsed);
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
            a.record_latency(elapsed);
            if let Some(msg) = err_msg {
                a.record_error(msg);
            }
        }
    }
    Ok(())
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
    redactor: &Redactor,
) -> Result<ReplaySummary, ReplayError> {
    run_replay_input(
        ReplayInput::Path(source.to_path_buf()),
        format,
        options,
        pool,
        ssrf,
        limiter,
        redactor,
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
    redactor: &Redactor,
) -> Result<ReplaySummary, ReplayError> {
    run_replay_input(
        ReplayInput::File(file),
        format,
        options,
        pool,
        ssrf,
        limiter,
        redactor,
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
    redactor: &Redactor,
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
    let mut tasks: JoinSet<Result<(), ReplayError>> = JoinSet::new();
    let mut internal_error: Option<ReplayError> = None;

    let mut summary = ReplaySummary::default();
    let mut counters = PrepareCounters::default();
    let mut lag_hist = new_u64_aggregate().expect("fixed histogram bounds are valid");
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

        let Ok(permit) = Arc::clone(&permits).acquire_owned().await else {
            break;
        };
        if pool.shutdown().is_shutting_down() {
            drop(permit);
            summary.shutdown = true;
            break 'events;
        }
        if limiter.check().is_err() {
            drop(permit);
            summary.policy_throttled += 1;
            continue;
        }
        record_duration_into_hist(&mut lag_hist, Instant::now().saturating_duration_since(due));
        let slot = match allocate_slot(&free_slots) {
            Ok(slot) => slot,
            Err(err) => {
                drop(permit);
                internal_error.get_or_insert(err);
                break 'events;
            }
        };

        let guard = SlotGuard {
            slot,
            free_slots: Arc::clone(&free_slots),
            _permit: permit,
        };
        let host = request.url.host_str().unwrap_or_default().to_string();
        let req = TransportRequest {
            method: request.method,
            uri,
            headers: request.headers,
            body: request
                .body
                .map_or(RequestBody::Empty, |b| RequestBody::Bytes(Bytes::from(b))),
        };
        tasks.spawn(execute_replay_slot(
            Arc::clone(&pool),
            slot,
            guard,
            host,
            req,
            Arc::clone(&accum),
            redactor.clone(),
        ));
        let ie = &mut internal_error;
        while let Some(res) = tasks.try_join_next() {
            observe_replay_task_result(res, &accum, redactor, &mut summary, ie);
        }
        if internal_error.is_some() {
            break 'events;
        }
    }

    drop(rx);
    let ie = &mut internal_error;
    while let Some(res) = tasks.join_next().await {
        observe_replay_task_result(res, &accum, redactor, &mut summary, ie);
    }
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
            summary.read_error = Some(redactor.scrub_str(&err.to_string()));
        }
        Err(join) => {
            summary.read_error = Some(redactor.scrub_str(&format!("reader task failed: {join}")));
        }
    }

    if let Some(err) = internal_error {
        return Err(err);
    }

    let acc = accum
        .lock()
        .map_err(|_| ReplayError::Internal("replay accumulator mutex poisoned".to_string()))?;
    summary.requests_sent = acc.sent;
    summary.succeeded = acc.succeeded;
    summary.failed = acc.failed;
    summary.ssrf_blocked += acc.ssrf_blocked;
    summary.interrupted = acc.interrupted;
    summary.latency = latency_stats_from_hist(&acc.latency_hist);
    summary.status_counts.clone_from(&acc.status_counts);
    summary.error_counts.clone_from(&acc.error_counts);
    summary
        .ssrf_blocked_hosts
        .extend(acc.ssrf_hosts.iter().cloned());
    summary.stripped_headers = counters.stripped_headers;
    summary.stripped_query_params = counters.stripped_query_params;
    let lag_stats = latency_stats_from_hist(&lag_hist);
    summary.dispatch_lag_p99_ms = lag_stats.p99_ms;
    summary.dispatch_lag_max_ms = lag_stats.max_ms;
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
#[path = "replay_runner_tests.rs"]
mod tests;

#[cfg(test)]
#[path = "replay_runner_hardening_tests.rs"]
mod hardening_tests;

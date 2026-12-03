//! Prometheus `/metrics` exposition, Prometheus Remote Write (`prost` + `snap`),
//! and OTLP/HTTP protobuf metric export over `loadbench-core`'s SSRF-pinned
//! `hyper` + `tokio-rustls` (`ring`) transport (zero `reqwest`).

use std::collections::BTreeMap;
use std::convert::Infallible;
use std::fmt::Write as _;
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use bytes::Bytes;
use hdrhistogram::Histogram;
use http::{HeaderMap, HeaderName, HeaderValue, Method, Request, Response, StatusCode};
use http_body_util::Full;
use hyper::body::Incoming;
use hyper::server::conn::http1;
use hyper::service::service_fn;
use prost::Message;
use thiserror::Error;
use tokio::net::TcpListener;
use tokio::sync::{RwLock, watch};
use tokio::task::JoinHandle;
use url::Url;

use crate::metrics::StatusClass;
use crate::metrics::histogram::HistogramAggregator;
pub use crate::safety::ssrf_policy_for_telemetry;
use crate::safety::{EffectivePolicy, Redactor, SsrfError, SsrfPolicy};
use crate::transport::pool::TokioIo;
use crate::transport::{
    DnsError, DnsMode, DnsResolver, PoolMode, RequestBody, SharedDnsResolver, ShutdownController,
    TlsOptions, TransportConfig, TransportError, TransportPool, TransportRequest,
    TransportTimeouts,
};

/// Default Prometheus/OTLP histogram latency bucket boundaries in seconds.
pub const DEFAULT_LATENCY_BUCKETS_SECS: &[f64] = &[
    0.001, 0.005, 0.01, 0.025, 0.05, 0.1, 0.25, 0.5, 1.0, 2.5, 5.0, 10.0,
];

/// Content-Type for Prometheus text exposition format 0.0.4.
pub const PROMETHEUS_TEXT_CONTENT_TYPE: &str = "text/plain; version=0.0.4; charset=utf-8";

/// Maximum byte length for scrubbed [`TelemetryError::CollectorHttpStatus`] error bodies.
pub const MAX_COLLECTOR_ERROR_BODY_BYTES: usize = 1024;

const MAX_COLLECTOR_SCRUB_INPUT_BYTES: usize = 64 * 1024;

/// Errors returned by telemetry exporters and the `/metrics` HTTP server.
#[derive(Debug, Error)]
pub enum TelemetryError {
    #[error("invalid collector URL '{url}': {reason}")]
    InvalidUrl { url: String, reason: String },
    #[error("SSRF policy blocked collector URL: {0}")]
    Ssrf(#[from] SsrfError),
    #[error("DNS error: {0}")]
    Dns(#[from] DnsError),
    #[error("transport error: {0}")]
    Transport(#[from] TransportError),
    #[error("invalid HTTP header '{name}': {reason}")]
    InvalidHeader { name: String, reason: String },
    #[error("protobuf encode error: {0}")]
    Encode(#[from] prost::EncodeError),
    #[error("snappy compression error: {0}")]
    Snappy(#[from] snap::Error),
    #[error("collector returned HTTP {status}: {body}")]
    CollectorHttpStatus { status: StatusCode, body: String },
    #[error("I/O error: {0}")]
    Io(#[from] std::io::Error),
}

/// Convert an [`EffectivePolicy`] (`operator_policy ∩ spec`) into an [`SsrfPolicy`].
#[deprecated(note = "use ssrf_policy_for_telemetry(&OperatorPolicy) instead (Swarm Note N1)")]
#[must_use]
pub fn ssrf_policy_from_effective(policy: &EffectivePolicy) -> SsrfPolicy {
    crate::safety::ssrf_policy_from_effective(policy)
}

/// Validate a telemetry collector URL against an [`SsrfPolicy`] before DNS/connect.
pub fn validate_collector_url(raw_url: &str, policy: &SsrfPolicy) -> Result<Url, TelemetryError> {
    let parsed = Url::parse(raw_url).map_err(|err| TelemetryError::InvalidUrl {
        url: raw_url.to_string(),
        reason: err.to_string(),
    })?;
    match parsed.scheme() {
        "http" | "https" => {}
        other => {
            return Err(TelemetryError::InvalidUrl {
                url: raw_url.to_string(),
                reason: format!("unsupported scheme '{other}' (expected http or https)"),
            });
        }
    }
    policy.validate_url_pre_dns(&parsed)?;
    Ok(parsed)
}

/// Generator health gauges and counters exported alongside request metrics.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct GeneratorHealth {
    pub active_vus: u64,
    pub in_flight_requests: u64,
    pub retries_total: u64,
    pub policy_throttled_total: u64,
    pub histogram_overflow_total: u64,
    pub interrupted_iterations_total: u64,
}

/// Aggregated latency histogram summary for a single `(scenario, step, status_class)` series.
#[derive(Debug, Clone, PartialEq)]
pub struct SeriesSnapshot {
    pub scenario: String,
    pub step: String,
    pub status_class: StatusClass,
    pub requests_total: u64,
    pub errors_total: u64,
    pub duration_sum_secs: f64,
    /// Cumulative bucket counts aligned with [`DEFAULT_LATENCY_BUCKETS_SECS`].
    pub cumulative_buckets: Vec<u64>,
}

/// Point-in-time telemetry snapshot used for `/metrics`, Remote Write, and OTLP export.
#[derive(Debug, Clone, PartialEq)]
pub struct TelemetrySnapshot {
    pub region: String,
    pub timestamp_ms: i64,
    pub series: Vec<SeriesSnapshot>,
    pub health: GeneratorHealth,
}

impl TelemetrySnapshot {
    /// Build a [`TelemetrySnapshot`] from a [`HistogramAggregator`] and generator health stats.
    #[must_use]
    pub fn from_aggregator(
        agg: &HistogramAggregator,
        region: impl Into<String>,
        health: GeneratorHealth,
    ) -> Self {
        Self::from_aggregator_at(agg, region, health, current_unix_ms())
    }

    /// Build a [`TelemetrySnapshot`] with an explicit Unix epoch millisecond timestamp.
    #[must_use]
    pub fn from_aggregator_at(
        agg: &HistogramAggregator,
        region: impl Into<String>,
        mut health: GeneratorHealth,
        timestamp_ms: i64,
    ) -> Self {
        let recorded = agg.recorded_counters();
        if health.retries_total == 0 {
            health.retries_total = recorded.retries_total;
        }
        if health.policy_throttled_total == 0 {
            health.policy_throttled_total = recorded.policy_throttled_total;
        }
        if health.histogram_overflow_total == 0 {
            health.histogram_overflow_total = agg.overflow_count();
        }

        type SeriesGroupKey = (String, String, &'static str);
        type SeriesGroupVal<'a> = (StatusClass, Vec<&'a Histogram<u64>>);

        // Collapse optional phase_id into `(scenario, step, status_class)` to keep exported
        // Prometheus/OTLP series cardinality bounded.
        let mut grouped: BTreeMap<SeriesGroupKey, SeriesGroupVal<'_>> = BTreeMap::new();
        for (key, hist) in agg.iter_by_key() {
            grouped
                .entry((
                    key.scenario.clone(),
                    key.step.clone(),
                    key.status_class.as_str(),
                ))
                .or_insert_with(|| (key.status_class, Vec::new()))
                .1
                .push(hist);
        }

        let series = grouped
            .into_iter()
            .map(|((scenario, step, _), (status_class, hists))| {
                let mut requests_total = 0u64;
                let mut duration_sum_secs = 0.0f64;
                let mut cumulative_buckets = vec![0u64; DEFAULT_LATENCY_BUCKETS_SECS.len()];

                for hist in hists {
                    requests_total = requests_total.saturating_add(hist.len());
                    for val in hist.iter_recorded() {
                        let count = val.count_at_value();
                        let us = val.value_iterated_to();
                        duration_sum_secs += (us as f64 / 1_000_000.0) * (count as f64);
                    }
                    for (idx, &bound_secs) in DEFAULT_LATENCY_BUCKETS_SECS.iter().enumerate() {
                        let bound_us = (bound_secs * 1_000_000.0).round() as u64;
                        let count = hist.count_between(0, bound_us);
                        cumulative_buckets[idx] = cumulative_buckets[idx].saturating_add(count);
                    }
                }

                let errors_total = if is_error_status_class(status_class) {
                    requests_total
                } else {
                    0
                };

                SeriesSnapshot {
                    scenario,
                    step,
                    status_class,
                    requests_total,
                    errors_total,
                    duration_sum_secs,
                    cumulative_buckets,
                }
            })
            .collect();

        Self {
            region: region.into(),
            timestamp_ms,
            series,
            health,
        }
    }

    /// Render this snapshot in Prometheus text exposition format (0.0.4).
    #[must_use]
    pub fn render_prometheus_text(&self) -> String {
        let mut out = String::with_capacity(2048);
        let region_esc = escape_prom_label(&self.region);

        // 1. loadbench_http_requests_total
        let _ = writeln!(
            out,
            "# HELP loadbench_http_requests_total Total HTTP/protocol requests by scenario, step, status_class, and region."
        );
        let _ = writeln!(out, "# TYPE loadbench_http_requests_total counter");
        for s in &self.series {
            let scenario_esc = escape_prom_label(&s.scenario);
            let step_esc = escape_prom_label(&s.step);
            let _ = writeln!(
                out,
                "loadbench_http_requests_total{{scenario=\"{scenario_esc}\",step=\"{step_esc}\",status_class=\"{}\",region=\"{region_esc}\"}} {}",
                s.status_class.as_str(),
                s.requests_total
            );
        }

        // 2. loadbench_http_request_errors_total
        let _ = writeln!(
            out,
            "# HELP loadbench_http_request_errors_total Total failed requests (4xx, 5xx, transport error)."
        );
        let _ = writeln!(out, "# TYPE loadbench_http_request_errors_total counter");
        for s in &self.series {
            let scenario_esc = escape_prom_label(&s.scenario);
            let step_esc = escape_prom_label(&s.step);
            let _ = writeln!(
                out,
                "loadbench_http_request_errors_total{{scenario=\"{scenario_esc}\",step=\"{step_esc}\",status_class=\"{}\",region=\"{region_esc}\"}} {}",
                s.status_class.as_str(),
                s.errors_total
            );
        }

        // 3. loadbench_http_request_duration_seconds
        let _ = writeln!(
            out,
            "# HELP loadbench_http_request_duration_seconds Request latency distribution in seconds."
        );
        let _ = writeln!(
            out,
            "# TYPE loadbench_http_request_duration_seconds histogram"
        );
        for s in &self.series {
            let scenario_esc = escape_prom_label(&s.scenario);
            let step_esc = escape_prom_label(&s.step);
            let status_str = s.status_class.as_str();
            for (idx, &bound) in DEFAULT_LATENCY_BUCKETS_SECS.iter().enumerate() {
                let count = s.cumulative_buckets.get(idx).copied().unwrap_or(0);
                let _ = writeln!(
                    out,
                    "loadbench_http_request_duration_seconds_bucket{{scenario=\"{scenario_esc}\",step=\"{step_esc}\",status_class=\"{status_str}\",region=\"{region_esc}\",le=\"{bound}\"}} {count}"
                );
            }
            let _ = writeln!(
                out,
                "loadbench_http_request_duration_seconds_bucket{{scenario=\"{scenario_esc}\",step=\"{step_esc}\",status_class=\"{status_str}\",region=\"{region_esc}\",le=\"+Inf\"}} {}",
                s.requests_total
            );
            let _ = writeln!(
                out,
                "loadbench_http_request_duration_seconds_sum{{scenario=\"{scenario_esc}\",step=\"{step_esc}\",status_class=\"{status_str}\",region=\"{region_esc}\"}} {:.6}",
                s.duration_sum_secs
            );
            let _ = writeln!(
                out,
                "loadbench_http_request_duration_seconds_count{{scenario=\"{scenario_esc}\",step=\"{step_esc}\",status_class=\"{status_str}\",region=\"{region_esc}\"}} {}",
                s.requests_total
            );
        }

        // 4. Generator health metrics
        let _ = writeln!(
            out,
            "# HELP loadbench_generator_active_vus Current number of active virtual users."
        );
        let _ = writeln!(out, "# TYPE loadbench_generator_active_vus gauge");
        let _ = writeln!(
            out,
            "loadbench_generator_active_vus{{region=\"{region_esc}\"}} {}",
            self.health.active_vus
        );

        let _ = writeln!(
            out,
            "# HELP loadbench_generator_in_flight_requests Current number of in-flight requests."
        );
        let _ = writeln!(out, "# TYPE loadbench_generator_in_flight_requests gauge");
        let _ = writeln!(
            out,
            "loadbench_generator_in_flight_requests{{region=\"{region_esc}\"}} {}",
            self.health.in_flight_requests
        );

        let _ = writeln!(
            out,
            "# HELP loadbench_generator_retries_total Total request retries performed by the generator."
        );
        let _ = writeln!(out, "# TYPE loadbench_generator_retries_total counter");
        let _ = writeln!(
            out,
            "loadbench_generator_retries_total{{region=\"{region_esc}\"}} {}",
            self.health.retries_total
        );

        let _ = writeln!(
            out,
            "# HELP loadbench_generator_policy_throttled_total Total requests throttled by operator safety policy."
        );
        let _ = writeln!(
            out,
            "# TYPE loadbench_generator_policy_throttled_total counter"
        );
        let _ = writeln!(
            out,
            "loadbench_generator_policy_throttled_total{{region=\"{region_esc}\"}} {}",
            self.health.policy_throttled_total
        );

        let _ = writeln!(
            out,
            "# HELP loadbench_generator_histogram_overflow_total Total latency samples clamped due to histogram bounds."
        );
        let _ = writeln!(
            out,
            "# TYPE loadbench_generator_histogram_overflow_total counter"
        );
        let _ = writeln!(
            out,
            "loadbench_generator_histogram_overflow_total{{region=\"{region_esc}\"}} {}",
            self.health.histogram_overflow_total
        );

        let _ = writeln!(
            out,
            "# HELP loadbench_generator_interrupted_iterations_total Total iterations interrupted by graceful shutdown."
        );
        let _ = writeln!(
            out,
            "# TYPE loadbench_generator_interrupted_iterations_total counter"
        );
        let _ = writeln!(
            out,
            "loadbench_generator_interrupted_iterations_total{{region=\"{region_esc}\"}} {}",
            self.health.interrupted_iterations_total
        );

        out
    }
}

const fn is_error_status_class(sc: StatusClass) -> bool {
    matches!(
        sc,
        StatusClass::ClientError4xx | StatusClass::ServerError5xx | StatusClass::TransportError
    )
}

fn current_unix_ms() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| i64::try_from(d.as_millis()).unwrap_or(i64::MAX))
}

fn escape_prom_label(raw: &str) -> String {
    let mut out = String::with_capacity(raw.len());
    for ch in raw.chars() {
        match ch {
            '\\' => out.push_str("\\\\"),
            '"' => out.push_str("\\\""),
            '\n' => out.push_str("\\n"),
            other => out.push(other),
        }
    }
    out
}

/// Handle to a running Prometheus `/metrics` HTTP scrape endpoint.
pub struct MetricsServer {
    local_addr: SocketAddr,
    shutdown_tx: watch::Sender<bool>,
    task: JoinHandle<()>,
}

impl MetricsServer {
    /// Bind and start serving `GET /metrics` on `addr` without authentication.
    pub async fn bind(
        addr: SocketAddr,
        snapshot: Arc<RwLock<TelemetrySnapshot>>,
    ) -> Result<Self, TelemetryError> {
        Self::bind_with_auth(addr, snapshot, None).await
    }

    /// Bind and start serving `GET /metrics` on `addr` with optional Bearer token authentication
    /// verified in constant time via `ring::constant_time::verify_slices_are_equal`.
    pub async fn bind_with_auth(
        addr: SocketAddr,
        snapshot: Arc<RwLock<TelemetrySnapshot>>,
        auth_token: Option<String>,
    ) -> Result<Self, TelemetryError> {
        let listener = TcpListener::bind(addr).await?;
        let local_addr = listener.local_addr()?;
        let (shutdown_tx, mut shutdown_rx) = watch::channel(false);
        let auth_token = auth_token.map(Arc::<str>::from);

        let task = tokio::spawn(async move {
            loop {
                tokio::select! {
                    biased;
                    changed = shutdown_rx.changed() => {
                        if changed.is_err() || *shutdown_rx.borrow() {
                            break;
                        }
                    }
                    accepted = listener.accept() => {
                        let Ok((stream, _peer)) = accepted else {
                            break;
                        };
                        let snap = Arc::clone(&snapshot);
                        let tok = auth_token.clone();
                        tokio::spawn(async move {
                            let svc = service_fn(move |req: Request<Incoming>| {
                                let snap = Arc::clone(&snap);
                                let tok = tok.clone();
                                async move {
                                    Ok::<_, Infallible>(
                                        handle_metrics_request(&req, &snap, tok.as_deref()).await,
                                    )
                                }
                            });
                            let _ = http1::Builder::new()
                                .serve_connection(TokioIo::new(stream), svc)
                                .await;
                        });
                    }
                }
            }
        });

        Ok(Self {
            local_addr,
            shutdown_tx,
            task,
        })
    }

    /// Return the local socket address the `/metrics` server is listening on.
    #[must_use]
    pub const fn local_addr(&self) -> SocketAddr {
        self.local_addr
    }

    /// Gracefully shut down the `/metrics` server and await task completion.
    pub async fn shutdown(self) {
        let _ = self.shutdown_tx.send(true);
        let _ = self.task.await;
    }
}

fn verify_bearer_auth(headers: &HeaderMap, expected: &str) -> bool {
    if expected.is_empty() {
        return false;
    }
    let Some(raw) = headers
        .get(http::header::AUTHORIZATION)
        .and_then(|v| v.to_str().ok())
    else {
        return false;
    };
    let trimmed = raw.trim();
    let Some(prefix) = trimmed.get(..6) else {
        return false;
    };
    if !prefix.eq_ignore_ascii_case("bearer") {
        return false;
    }
    let rest = &trimmed[6..];
    if !rest.starts_with(|c: char| c.is_ascii_whitespace()) {
        return false;
    }
    let provided = rest.trim();
    if provided.is_empty() {
        return false;
    }
    #[allow(deprecated)]
    ring::constant_time::verify_slices_are_equal(expected.as_bytes(), provided.as_bytes()).is_ok()
}

async fn handle_metrics_request(
    req: &Request<Incoming>,
    snapshot: &Arc<RwLock<TelemetrySnapshot>>,
    auth_token: Option<&str>,
) -> Response<Full<Bytes>> {
    if let Some(expected) = auth_token
        && !verify_bearer_auth(req.headers(), expected)
    {
        return Response::builder()
            .status(StatusCode::UNAUTHORIZED)
            .header(http::header::WWW_AUTHENTICATE, "Bearer")
            .header("content-type", "text/plain; charset=utf-8")
            .body(Full::new(Bytes::from_static(b"unauthorized\n")))
            .expect("static 401 response must build");
    }

    if req.uri().path() != "/metrics" {
        return Response::builder()
            .status(StatusCode::NOT_FOUND)
            .header("content-type", "text/plain; charset=utf-8")
            .body(Full::new(Bytes::from_static(b"not found\n")))
            .expect("static 404 response must build");
    }

    if req.method() != Method::GET && req.method() != Method::HEAD {
        return Response::builder()
            .status(StatusCode::METHOD_NOT_ALLOWED)
            .header("allow", "GET, HEAD")
            .body(Full::new(Bytes::new()))
            .expect("static 405 response must build");
    }

    let body = {
        let guard = snapshot.read().await;
        if req.method() == Method::HEAD {
            Bytes::new()
        } else {
            Bytes::from(guard.render_prometheus_text())
        }
    };

    Response::builder()
        .status(StatusCode::OK)
        .header("content-type", PROMETHEUS_TEXT_CONTENT_TYPE)
        .body(Full::new(body))
        .expect("200 metrics response must build")
}

// ============================================================================
// Prometheus Remote Write (prost + snap over SSRF-pinned TransportPool)
// ============================================================================

/// Prometheus Remote Write protobuf wire types (`prometheus.WriteRequest`).
pub mod prom_proto {
    use prost::Message;

    #[derive(Clone, PartialEq, Message)]
    pub struct WriteRequest {
        #[prost(message, repeated, tag = "1")]
        pub timeseries: Vec<TimeSeries>,
    }

    #[derive(Clone, PartialEq, Message)]
    pub struct TimeSeries {
        #[prost(message, repeated, tag = "1")]
        pub labels: Vec<Label>,
        #[prost(message, repeated, tag = "2")]
        pub samples: Vec<Sample>,
    }

    #[derive(Clone, PartialEq, Eq, Message)]
    pub struct Label {
        #[prost(string, tag = "1")]
        pub name: String,
        #[prost(string, tag = "2")]
        pub value: String,
    }

    #[derive(Clone, PartialEq, Message)]
    pub struct Sample {
        #[prost(double, tag = "1")]
        pub value: f64,
        #[prost(int64, tag = "2")]
        pub timestamp: i64,
    }
}

/// Configuration for Prometheus Remote Write export.
#[derive(Debug, Clone)]
pub struct RemoteWriteConfig {
    pub endpoint: String,
    pub headers: Vec<(String, String)>,
    pub timeout: Duration,
}

impl RemoteWriteConfig {
    /// Create a new Remote Write config with a 10-second default timeout.
    #[must_use]
    pub fn new(endpoint: impl Into<String>) -> Self {
        Self {
            endpoint: endpoint.into(),
            headers: Vec::new(),
            timeout: Duration::from_secs(10),
        }
    }
}

/// Encode a [`TelemetrySnapshot`] as a Snappy-compressed Prometheus `WriteRequest`.
pub fn encode_remote_write_snappy(snapshot: &TelemetrySnapshot) -> Result<Vec<u8>, TelemetryError> {
    let write_req = snapshot_to_write_request(snapshot);
    let encoded = write_req.encode_to_vec();
    let compressed = snap::raw::Encoder::new().compress_vec(&encoded)?;
    Ok(compressed)
}

fn build_prom_series<'a>(
    metric_name: &'a str,
    mut extra_labels: Vec<(&'a str, &'a str)>,
    value: f64,
    timestamp_ms: i64,
) -> prom_proto::TimeSeries {
    extra_labels.push(("__name__", metric_name));
    // Prometheus Remote Write requires labels to be sorted lexicographically by label name.
    extra_labels.sort_by(|a, b| a.0.cmp(b.0));

    let labels = extra_labels
        .into_iter()
        .map(|(name, value)| prom_proto::Label {
            name: name.to_string(),
            value: value.to_string(),
        })
        .collect();

    prom_proto::TimeSeries {
        labels,
        samples: vec![prom_proto::Sample {
            value,
            timestamp: timestamp_ms,
        }],
    }
}

fn snapshot_to_write_request(snapshot: &TelemetrySnapshot) -> prom_proto::WriteRequest {
    let mut timeseries = Vec::new();
    let ts = snapshot.timestamp_ms;
    let region = snapshot.region.as_str();

    for s in &snapshot.series {
        let status_str = s.status_class.as_str();
        timeseries.push(build_prom_series(
            "loadbench_http_requests_total",
            vec![
                ("scenario", &s.scenario),
                ("step", &s.step),
                ("status_class", status_str),
                ("region", region),
            ],
            s.requests_total as f64,
            ts,
        ));
        timeseries.push(build_prom_series(
            "loadbench_http_request_errors_total",
            vec![
                ("scenario", &s.scenario),
                ("step", &s.step),
                ("status_class", status_str),
                ("region", region),
            ],
            s.errors_total as f64,
            ts,
        ));
        for (idx, &bound) in DEFAULT_LATENCY_BUCKETS_SECS.iter().enumerate() {
            let le_str = bound.to_string();
            let count = s.cumulative_buckets.get(idx).copied().unwrap_or(0);
            timeseries.push(build_prom_series(
                "loadbench_http_request_duration_seconds_bucket",
                vec![
                    ("scenario", &s.scenario),
                    ("step", &s.step),
                    ("status_class", status_str),
                    ("region", region),
                    ("le", &le_str),
                ],
                count as f64,
                ts,
            ));
        }
        timeseries.push(build_prom_series(
            "loadbench_http_request_duration_seconds_bucket",
            vec![
                ("scenario", &s.scenario),
                ("step", &s.step),
                ("status_class", status_str),
                ("region", region),
                ("le", "+Inf"),
            ],
            s.requests_total as f64,
            ts,
        ));
        timeseries.push(build_prom_series(
            "loadbench_http_request_duration_seconds_sum",
            vec![
                ("scenario", &s.scenario),
                ("step", &s.step),
                ("status_class", status_str),
                ("region", region),
            ],
            s.duration_sum_secs,
            ts,
        ));
        timeseries.push(build_prom_series(
            "loadbench_http_request_duration_seconds_count",
            vec![
                ("scenario", &s.scenario),
                ("step", &s.step),
                ("status_class", status_str),
                ("region", region),
            ],
            s.requests_total as f64,
            ts,
        ));
    }

    let health_gauges = [
        (
            "loadbench_generator_active_vus",
            snapshot.health.active_vus as f64,
        ),
        (
            "loadbench_generator_in_flight_requests",
            snapshot.health.in_flight_requests as f64,
        ),
        (
            "loadbench_generator_retries_total",
            snapshot.health.retries_total as f64,
        ),
        (
            "loadbench_generator_policy_throttled_total",
            snapshot.health.policy_throttled_total as f64,
        ),
        (
            "loadbench_generator_histogram_overflow_total",
            snapshot.health.histogram_overflow_total as f64,
        ),
        (
            "loadbench_generator_interrupted_iterations_total",
            snapshot.health.interrupted_iterations_total as f64,
        ),
    ];

    for (name, val) in health_gauges {
        timeseries.push(build_prom_series(name, vec![("region", region)], val, ts));
    }

    prom_proto::WriteRequest { timeseries }
}

/// Prometheus Remote Write exporter routed through `loadbench-core`'s SSRF-pinned `TransportPool`.
pub struct RemoteWriteExporter {
    endpoint: http::Uri,
    headers: HeaderMap,
    pool: TransportPool,
    redactor: Redactor,
}

impl RemoteWriteExporter {
    /// Construct a new [`RemoteWriteExporter`] enforcing `ssrf_policy` with default DNS/TLS/redactor.
    pub fn new(config: RemoteWriteConfig, ssrf_policy: SsrfPolicy) -> Result<Self, TelemetryError> {
        let dns: SharedDnsResolver = Arc::new(DnsResolver::new(DnsMode::default())?);
        Self::new_with_transport(
            config,
            ssrf_policy,
            dns,
            TlsOptions::default(),
            Redactor::new(),
        )
    }

    /// Construct a new [`RemoteWriteExporter`] sharing the runner's DNS resolver, TLS options,
    /// and [`Redactor`].
    pub fn new_with_transport(
        config: RemoteWriteConfig,
        ssrf_policy: SsrfPolicy,
        dns: SharedDnsResolver,
        tls: TlsOptions,
        redactor: Redactor,
    ) -> Result<Self, TelemetryError> {
        for (_, val) in &config.headers {
            redactor.add_header_secret(val);
        }
        let parsed = validate_collector_url(&config.endpoint, &ssrf_policy)
            .map_err(|err| scrub_telemetry_error(err, &redactor))?;
        let endpoint: http::Uri =
            parsed
                .as_str()
                .parse()
                .map_err(|err: http::uri::InvalidUri| TelemetryError::InvalidUrl {
                    url: redactor.scrub_url(&config.endpoint),
                    reason: redactor.scrub_str(&err.to_string()),
                })?;

        let mut headers = build_custom_headers(&config.headers, &redactor)?;
        headers.insert(
            http::header::CONTENT_TYPE,
            HeaderValue::from_static("application/x-protobuf"),
        );
        headers.insert(
            http::header::CONTENT_ENCODING,
            HeaderValue::from_static("snappy"),
        );
        headers.insert(
            HeaderName::from_static("x-prometheus-remote-write-version"),
            HeaderValue::from_static("0.1.0"),
        );

        let pool = build_telemetry_pool_with_transport(config.timeout, ssrf_policy, dns, tls)?;
        Ok(Self {
            endpoint,
            headers,
            pool,
            redactor,
        })
    }

    /// Encode `snapshot` as Snappy-compressed `WriteRequest` and POST it to the collector.
    pub async fn export(&self, snapshot: &TelemetrySnapshot) -> Result<(), TelemetryError> {
        let payload = encode_remote_write_snappy(snapshot)?;
        let req = TransportRequest {
            method: Method::POST,
            uri: self.endpoint.clone(),
            headers: self.headers.clone(),
            body: RequestBody::Bytes(Bytes::from(payload)),
        };

        let resp = self.pool.execute(0, 0, req, None).await?;
        if !resp.status.is_success() {
            return Err(TelemetryError::CollectorHttpStatus {
                status: resp.status,
                body: format_collector_error_body(&resp.body, &self.redactor),
            });
        }
        Ok(())
    }
}

// ============================================================================
// OTLP/HTTP Protobuf Metric Export (prost over SSRF-pinned TransportPool)
// ============================================================================

/// OTLP metrics protobuf wire types (`opentelemetry.proto.collector.metrics.v1`).
pub mod otlp_proto {
    use prost::Message;

    #[derive(Clone, PartialEq, Message)]
    pub struct ExportMetricsServiceRequest {
        #[prost(message, repeated, tag = "1")]
        pub resource_metrics: Vec<ResourceMetrics>,
    }

    #[derive(Clone, PartialEq, Message)]
    pub struct ResourceMetrics {
        #[prost(message, optional, tag = "1")]
        pub resource: Option<Resource>,
        #[prost(message, repeated, tag = "2")]
        pub scope_metrics: Vec<ScopeMetrics>,
        #[prost(string, tag = "3")]
        pub schema_url: String,
    }

    #[derive(Clone, PartialEq, Message)]
    pub struct Resource {
        #[prost(message, repeated, tag = "1")]
        pub attributes: Vec<KeyValue>,
    }

    #[derive(Clone, PartialEq, Message)]
    pub struct ScopeMetrics {
        #[prost(message, optional, tag = "1")]
        pub scope: Option<InstrumentationScope>,
        #[prost(message, repeated, tag = "2")]
        pub metrics: Vec<Metric>,
        #[prost(string, tag = "3")]
        pub schema_url: String,
    }

    #[derive(Clone, PartialEq, Message)]
    pub struct InstrumentationScope {
        #[prost(string, tag = "1")]
        pub name: String,
        #[prost(string, tag = "2")]
        pub version: String,
    }

    #[derive(Clone, PartialEq, Message)]
    pub struct Metric {
        #[prost(string, tag = "1")]
        pub name: String,
        #[prost(string, tag = "2")]
        pub description: String,
        #[prost(string, tag = "3")]
        pub unit: String,
        #[prost(oneof = "metric::Data", tags = "5, 7, 9")]
        pub data: Option<metric::Data>,
    }

    pub mod metric {
        use super::{Gauge, Histogram, Sum};
        use prost::Oneof;

        #[derive(Clone, PartialEq, Oneof)]
        pub enum Data {
            #[prost(message, tag = "5")]
            Gauge(Gauge),
            #[prost(message, tag = "7")]
            Sum(Sum),
            #[prost(message, tag = "9")]
            Histogram(Histogram),
        }
    }

    #[derive(Clone, PartialEq, Message)]
    pub struct Gauge {
        #[prost(message, repeated, tag = "1")]
        pub data_points: Vec<NumberDataPoint>,
    }

    #[derive(Clone, PartialEq, Message)]
    pub struct Sum {
        #[prost(message, repeated, tag = "1")]
        pub data_points: Vec<NumberDataPoint>,
        #[prost(int32, tag = "2")]
        pub aggregation_temporality: i32,
        #[prost(bool, tag = "3")]
        pub is_monotonic: bool,
    }

    #[derive(Clone, PartialEq, Message)]
    pub struct Histogram {
        #[prost(message, repeated, tag = "1")]
        pub data_points: Vec<HistogramDataPoint>,
        #[prost(int32, tag = "2")]
        pub aggregation_temporality: i32,
    }

    #[derive(Clone, PartialEq, Message)]
    pub struct NumberDataPoint {
        #[prost(fixed64, tag = "2")]
        pub start_time_unix_nano: u64,
        #[prost(fixed64, tag = "3")]
        pub time_unix_nano: u64,
        #[prost(oneof = "number_data_point::Value", tags = "4, 6")]
        pub value: Option<number_data_point::Value>,
        #[prost(message, repeated, tag = "7")]
        pub attributes: Vec<KeyValue>,
    }

    pub mod number_data_point {
        use prost::Oneof;

        #[derive(Clone, PartialEq, Oneof)]
        pub enum Value {
            #[prost(double, tag = "4")]
            AsDouble(f64),
            #[prost(sfixed64, tag = "6")]
            AsInt(i64),
        }
    }

    #[derive(Clone, PartialEq, Message)]
    pub struct HistogramDataPoint {
        #[prost(fixed64, tag = "2")]
        pub start_time_unix_nano: u64,
        #[prost(fixed64, tag = "3")]
        pub time_unix_nano: u64,
        #[prost(fixed64, tag = "4")]
        pub count: u64,
        #[prost(double, optional, tag = "5")]
        pub sum: Option<f64>,
        #[prost(fixed64, repeated, tag = "6")]
        pub bucket_counts: Vec<u64>,
        #[prost(double, repeated, tag = "7")]
        pub explicit_bounds: Vec<f64>,
        #[prost(message, repeated, tag = "9")]
        pub attributes: Vec<KeyValue>,
    }

    #[derive(Clone, PartialEq, Message)]
    pub struct KeyValue {
        #[prost(string, tag = "1")]
        pub key: String,
        #[prost(message, optional, tag = "2")]
        pub value: Option<AnyValue>,
    }

    #[derive(Clone, PartialEq, Message)]
    pub struct AnyValue {
        #[prost(oneof = "any_value::Value", tags = "1")]
        pub value: Option<any_value::Value>,
    }

    pub mod any_value {
        use prost::Oneof;

        #[derive(Clone, PartialEq, Oneof)]
        pub enum Value {
            #[prost(string, tag = "1")]
            StringValue(String),
        }
    }
}

/// Configuration for OTLP/HTTP protobuf metric export.
#[derive(Debug, Clone)]
pub struct OtlpConfig {
    pub endpoint: String,
    pub headers: Vec<(String, String)>,
    pub timeout: Duration,
}

impl OtlpConfig {
    /// Create a new OTLP/HTTP config with a 10-second default timeout.
    #[must_use]
    pub fn new(endpoint: impl Into<String>) -> Self {
        Self {
            endpoint: endpoint.into(),
            headers: Vec::new(),
            timeout: Duration::from_secs(10),
        }
    }
}

fn otlp_kv(key: &str, value: &str) -> otlp_proto::KeyValue {
    otlp_proto::KeyValue {
        key: key.to_string(),
        value: Some(otlp_proto::AnyValue {
            value: Some(otlp_proto::any_value::Value::StringValue(value.to_string())),
        }),
    }
}

/// Encode a [`TelemetrySnapshot`] into an OTLP `ExportMetricsServiceRequest` protobuf payload.
#[must_use]
pub fn encode_otlp_metrics_protobuf(snapshot: &TelemetrySnapshot) -> Vec<u8> {
    let req = snapshot_to_otlp_request(snapshot);
    req.encode_to_vec()
}

fn snapshot_to_otlp_request(
    snapshot: &TelemetrySnapshot,
) -> otlp_proto::ExportMetricsServiceRequest {
    const CUMULATIVE: i32 = 2;
    let ts_ns = u64::try_from(snapshot.timestamp_ms.max(0))
        .unwrap_or(0)
        .saturating_mul(1_000_000);
    let region = snapshot.region.as_str();

    let mut req_points = Vec::with_capacity(snapshot.series.len());
    let mut err_points = Vec::with_capacity(snapshot.series.len());
    let mut hist_points = Vec::with_capacity(snapshot.series.len());

    for s in &snapshot.series {
        let attrs = vec![
            otlp_kv("scenario", &s.scenario),
            otlp_kv("step", &s.step),
            otlp_kv("status_class", s.status_class.as_str()),
            otlp_kv("region", region),
        ];

        req_points.push(otlp_proto::NumberDataPoint {
            start_time_unix_nano: 0,
            time_unix_nano: ts_ns,
            value: Some(otlp_proto::number_data_point::Value::AsInt(
                i64::try_from(s.requests_total).unwrap_or(i64::MAX),
            )),
            attributes: attrs.clone(),
        });

        err_points.push(otlp_proto::NumberDataPoint {
            start_time_unix_nano: 0,
            time_unix_nano: ts_ns,
            value: Some(otlp_proto::number_data_point::Value::AsInt(
                i64::try_from(s.errors_total).unwrap_or(i64::MAX),
            )),
            attributes: attrs.clone(),
        });

        let mut bucket_counts = Vec::with_capacity(DEFAULT_LATENCY_BUCKETS_SECS.len() + 1);
        let mut prev = 0u64;
        for &cum in &s.cumulative_buckets {
            bucket_counts.push(cum.saturating_sub(prev));
            prev = cum;
        }
        bucket_counts.push(s.requests_total.saturating_sub(prev));

        hist_points.push(otlp_proto::HistogramDataPoint {
            start_time_unix_nano: 0,
            time_unix_nano: ts_ns,
            count: s.requests_total,
            sum: Some(s.duration_sum_secs),
            bucket_counts,
            explicit_bounds: DEFAULT_LATENCY_BUCKETS_SECS.to_vec(),
            attributes: attrs,
        });
    }

    let mut metrics = vec![
        otlp_proto::Metric {
            name: "loadbench_http_requests_total".to_string(),
            description: "Total HTTP/protocol requests".to_string(),
            unit: "1".to_string(),
            data: Some(otlp_proto::metric::Data::Sum(otlp_proto::Sum {
                data_points: req_points,
                aggregation_temporality: CUMULATIVE,
                is_monotonic: true,
            })),
        },
        otlp_proto::Metric {
            name: "loadbench_http_request_errors_total".to_string(),
            description: "Total failed HTTP/protocol requests".to_string(),
            unit: "1".to_string(),
            data: Some(otlp_proto::metric::Data::Sum(otlp_proto::Sum {
                data_points: err_points,
                aggregation_temporality: CUMULATIVE,
                is_monotonic: true,
            })),
        },
        otlp_proto::Metric {
            name: "loadbench_http_request_duration_seconds".to_string(),
            description: "Request latency distribution in seconds".to_string(),
            unit: "s".to_string(),
            data: Some(otlp_proto::metric::Data::Histogram(otlp_proto::Histogram {
                data_points: hist_points,
                aggregation_temporality: CUMULATIVE,
            })),
        },
    ];

    let region_attrs = vec![otlp_kv("region", region)];
    let gauges = [
        ("loadbench_generator_active_vus", snapshot.health.active_vus),
        (
            "loadbench_generator_in_flight_requests",
            snapshot.health.in_flight_requests,
        ),
    ];
    for (name, val) in gauges {
        metrics.push(otlp_proto::Metric {
            name: name.to_string(),
            description: String::new(),
            unit: "1".to_string(),
            data: Some(otlp_proto::metric::Data::Gauge(otlp_proto::Gauge {
                data_points: vec![otlp_proto::NumberDataPoint {
                    start_time_unix_nano: 0,
                    time_unix_nano: ts_ns,
                    value: Some(otlp_proto::number_data_point::Value::AsInt(
                        i64::try_from(val).unwrap_or(i64::MAX),
                    )),
                    attributes: region_attrs.clone(),
                }],
            })),
        });
    }

    let counters = [
        (
            "loadbench_generator_retries_total",
            snapshot.health.retries_total,
        ),
        (
            "loadbench_generator_policy_throttled_total",
            snapshot.health.policy_throttled_total,
        ),
        (
            "loadbench_generator_histogram_overflow_total",
            snapshot.health.histogram_overflow_total,
        ),
        (
            "loadbench_generator_interrupted_iterations_total",
            snapshot.health.interrupted_iterations_total,
        ),
    ];
    for (name, val) in counters {
        metrics.push(otlp_proto::Metric {
            name: name.to_string(),
            description: String::new(),
            unit: "1".to_string(),
            data: Some(otlp_proto::metric::Data::Sum(otlp_proto::Sum {
                data_points: vec![otlp_proto::NumberDataPoint {
                    start_time_unix_nano: 0,
                    time_unix_nano: ts_ns,
                    value: Some(otlp_proto::number_data_point::Value::AsInt(
                        i64::try_from(val).unwrap_or(i64::MAX),
                    )),
                    attributes: region_attrs.clone(),
                }],
                aggregation_temporality: CUMULATIVE,
                is_monotonic: true,
            })),
        });
    }

    otlp_proto::ExportMetricsServiceRequest {
        resource_metrics: vec![otlp_proto::ResourceMetrics {
            resource: Some(otlp_proto::Resource {
                attributes: vec![
                    otlp_kv("service.name", "loadbench"),
                    otlp_kv("cloud.region", region),
                ],
            }),
            scope_metrics: vec![otlp_proto::ScopeMetrics {
                scope: Some(otlp_proto::InstrumentationScope {
                    name: "loadbench-core".to_string(),
                    version: env!("CARGO_PKG_VERSION").to_string(),
                }),
                metrics,
                schema_url: String::new(),
            }],
            schema_url: String::new(),
        }],
    }
}

/// OTLP/HTTP protobuf exporter routed through `loadbench-core`'s SSRF-pinned `TransportPool`
/// (`hyper` + `tokio-rustls` `ring`, zero `reqwest`).
pub struct OtlpExporter {
    endpoint: http::Uri,
    headers: HeaderMap,
    pool: TransportPool,
    redactor: Redactor,
}

impl OtlpExporter {
    /// Construct a new [`OtlpExporter`] enforcing `ssrf_policy` with default DNS/TLS/redactor.
    pub fn new(config: OtlpConfig, ssrf_policy: SsrfPolicy) -> Result<Self, TelemetryError> {
        let dns: SharedDnsResolver = Arc::new(DnsResolver::new(DnsMode::default())?);
        Self::new_with_transport(
            config,
            ssrf_policy,
            dns,
            TlsOptions::default(),
            Redactor::new(),
        )
    }

    /// Construct a new [`OtlpExporter`] sharing the runner's DNS resolver, TLS options,
    /// and [`Redactor`].
    pub fn new_with_transport(
        config: OtlpConfig,
        ssrf_policy: SsrfPolicy,
        dns: SharedDnsResolver,
        tls: TlsOptions,
        redactor: Redactor,
    ) -> Result<Self, TelemetryError> {
        for (_, val) in &config.headers {
            redactor.add_header_secret(val);
        }
        let parsed = validate_collector_url(&config.endpoint, &ssrf_policy)
            .map_err(|err| scrub_telemetry_error(err, &redactor))?;
        let endpoint: http::Uri =
            parsed
                .as_str()
                .parse()
                .map_err(|err: http::uri::InvalidUri| TelemetryError::InvalidUrl {
                    url: redactor.scrub_url(&config.endpoint),
                    reason: redactor.scrub_str(&err.to_string()),
                })?;

        let mut headers = build_custom_headers(&config.headers, &redactor)?;
        headers.insert(
            http::header::CONTENT_TYPE,
            HeaderValue::from_static("application/x-protobuf"),
        );

        let pool = build_telemetry_pool_with_transport(config.timeout, ssrf_policy, dns, tls)?;
        Ok(Self {
            endpoint,
            headers,
            pool,
            redactor,
        })
    }

    /// Encode `snapshot` as OTLP `ExportMetricsServiceRequest` protobuf and POST it.
    pub async fn export(&self, snapshot: &TelemetrySnapshot) -> Result<(), TelemetryError> {
        let payload = encode_otlp_metrics_protobuf(snapshot);
        let req = TransportRequest {
            method: Method::POST,
            uri: self.endpoint.clone(),
            headers: self.headers.clone(),
            body: RequestBody::Bytes(Bytes::from(payload)),
        };

        let resp = self.pool.execute(0, 0, req, None).await?;
        if !resp.status.is_success() {
            return Err(TelemetryError::CollectorHttpStatus {
                status: resp.status,
                body: format_collector_error_body(&resp.body, &self.redactor),
            });
        }
        Ok(())
    }
}

fn scrub_telemetry_error(err: TelemetryError, redactor: &Redactor) -> TelemetryError {
    match err {
        TelemetryError::InvalidUrl { url, reason } => TelemetryError::InvalidUrl {
            url: redactor.scrub_url(&url),
            reason: redactor.scrub_str(&reason),
        },
        other => other,
    }
}

fn format_collector_error_body(body: &[u8], redactor: &Redactor) -> String {
    if body.is_empty() {
        return String::new();
    }
    let slice = &body[..body.len().min(MAX_COLLECTOR_SCRUB_INPUT_BYTES)];
    let raw = String::from_utf8_lossy(slice);
    let scrubbed = redactor.scrub_str(&raw);
    let truncated = truncate_utf8_with_ellipsis(&scrubbed, MAX_COLLECTOR_ERROR_BODY_BYTES);
    if body.len() > MAX_COLLECTOR_SCRUB_INPUT_BYTES && !truncated.ends_with("...") {
        truncate_utf8_with_ellipsis(&format!("{truncated}..."), MAX_COLLECTOR_ERROR_BODY_BYTES)
    } else {
        truncated
    }
}

fn truncate_utf8_with_ellipsis(s: &str, max_bytes: usize) -> String {
    if max_bytes == 0 || s.is_empty() {
        return String::new();
    }
    if s.len() <= max_bytes {
        return s.to_string();
    }
    let mut end = max_bytes.saturating_sub(3);
    while end > 0 && !s.is_char_boundary(end) {
        end -= 1;
    }
    let mut out = String::with_capacity(end + 3);
    out.push_str(&s[..end]);
    out.push_str("...");
    out
}

fn build_custom_headers(
    pairs: &[(String, String)],
    redactor: &Redactor,
) -> Result<HeaderMap, TelemetryError> {
    let mut headers = HeaderMap::new();
    for (name, value) in pairs {
        let header_name = HeaderName::from_bytes(name.as_bytes()).map_err(|err| {
            TelemetryError::InvalidHeader {
                name: name.clone(),
                reason: redactor.scrub_str(&err.to_string()),
            }
        })?;
        let header_value =
            HeaderValue::from_str(value).map_err(|err| TelemetryError::InvalidHeader {
                name: name.clone(),
                reason: redactor.scrub_str(&err.to_string()),
            })?;
        headers.insert(header_name, header_value);
    }
    Ok(headers)
}

#[cfg(test)]
fn build_telemetry_pool(
    timeout: Duration,
    ssrf_policy: SsrfPolicy,
) -> Result<TransportPool, TelemetryError> {
    let dns: SharedDnsResolver = Arc::new(DnsResolver::new(DnsMode::default())?);
    build_telemetry_pool_with_transport(timeout, ssrf_policy, dns, TlsOptions::default())
}

fn build_telemetry_pool_with_transport(
    timeout: Duration,
    ssrf_policy: SsrfPolicy,
    dns: SharedDnsResolver,
    tls: TlsOptions,
) -> Result<TransportPool, TelemetryError> {
    let shutdown = ShutdownController::new();
    let config = TransportConfig {
        pool_mode: PoolMode::Pooled {
            h2_connections_per_host: 1,
        },
        tls,
        timeouts: TransportTimeouts {
            request: timeout,
            ..TransportTimeouts::default()
        },
        ..TransportConfig::default()
    };
    let pool = TransportPool::new(config, dns, shutdown)?.with_ssrf_policy(ssrf_policy);
    Ok(pool)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::metrics::histogram::WorkerMetricsBuffer;
    use crate::metrics::{CounterDelta, MetricKey, PhaseStamp};
    use tokio::sync::Mutex;

    #[test]
    fn collector_error_body_scrubs_llm_provider_credential_headers() {
        let redactor = Redactor::new();
        // Exporters taint every configured header value (see `OtlpExporter::new_with_transport`).
        for val in [
            "test-key-not-real-a",
            "test-key-not-real-b",
            "test-key-not-real-g",
            "org-test-not-real",
        ] {
            assert!(redactor.add_header_secret(val));
        }
        let body = b"denied\nx-api-key: test-key-not-real-a\nanthropic-api-key: test-key-not-real-b\nX-Goog-Api-Key: test-key-not-real-g\nopenai-organization: org-test-not-real\nechoed org-test-not-real";
        let out = format_collector_error_body(body, &redactor);
        for secret in [
            "test-key-not-real-a",
            "test-key-not-real-b",
            "test-key-not-real-g",
            "org-test-not-real",
        ] {
            assert!(!out.contains(secret), "{secret} leaked: {out}");
        }
        assert!(out.contains("openai-organization: [REDACTED]"), "{out}");

        let headers = build_custom_headers(
            &[(
                "OpenAI-Organization".to_string(),
                "org-test-not-real".to_string(),
            )],
            &redactor,
        )
        .unwrap();
        let mut scrubbed = headers.clone();
        redactor.scrub_http_headers(&mut scrubbed);
        assert_eq!(scrubbed.get("openai-organization").unwrap(), "[REDACTED]");
    }

    fn sample_snapshot() -> TelemetrySnapshot {
        let mut worker = WorkerMetricsBuffer::new();
        let stamp = PhaseStamp {
            phase_id: 1,
            record_metrics: true,
        };
        let key_ok = MetricKey {
            scenario: "checkout".to_string(),
            step: "post_order".to_string(),
            status_class: StatusClass::Success2xx,
            phase_id: None,
        };
        let key_err = MetricKey {
            scenario: "checkout".to_string(),
            step: "post_order".to_string(),
            status_class: StatusClass::ServerError5xx,
            phase_id: None,
        };

        worker
            .record_latency(stamp, key_ok.clone(), 12_000)
            .expect("record_latency");
        worker
            .record_latency(stamp, key_ok, 45_000)
            .expect("record_latency");
        worker
            .record_latency(stamp, key_err, 250_000)
            .expect("record_latency");
        worker.record_counters(
            stamp,
            CounterDelta {
                http_reqs_total: 3,
                retries_total: 1,
                http_req_failed: 1,
                policy_throttled_total: 0,
            },
        );

        let payload = worker.drain_payload().expect("drain must succeed");
        let mut agg = HistogramAggregator::new().expect("agg must init");
        agg.ingest_payload(payload).expect("ingest must succeed");

        TelemetrySnapshot::from_aggregator_at(
            &agg,
            "us-east-1",
            GeneratorHealth {
                active_vus: 32,
                in_flight_requests: 8,
                retries_total: 1,
                policy_throttled_total: 0,
                histogram_overflow_total: 0,
                interrupted_iterations_total: 0,
            },
            1_700_000_000_000,
        )
    }

    #[test]
    fn prometheus_text_format_contains_tags_and_metrics() {
        let snap = sample_snapshot();
        let text = snap.render_prometheus_text();

        assert!(text.contains("# TYPE loadbench_http_requests_total counter"));
        assert!(text.contains(
            "loadbench_http_requests_total{scenario=\"checkout\",step=\"post_order\",status_class=\"2xx\",region=\"us-east-1\"} 2"
        ));
        assert!(text.contains(
            "loadbench_http_requests_total{scenario=\"checkout\",step=\"post_order\",status_class=\"5xx\",region=\"us-east-1\"} 1"
        ));
        assert!(text.contains(
            "loadbench_http_request_errors_total{scenario=\"checkout\",step=\"post_order\",status_class=\"5xx\",region=\"us-east-1\"} 1"
        ));
        assert!(text.contains(
            "loadbench_http_request_duration_seconds_bucket{scenario=\"checkout\",step=\"post_order\",status_class=\"2xx\",region=\"us-east-1\",le=\"+Inf\"} 2"
        ));
        assert!(text.contains("loadbench_generator_active_vus{region=\"us-east-1\"} 32"));
        assert!(text.contains("loadbench_generator_in_flight_requests{region=\"us-east-1\"} 8"));
        assert!(text.contains("loadbench_generator_retries_total{region=\"us-east-1\"} 1"));
    }

    #[test]
    fn remote_write_snappy_protobuf_roundtrips() {
        let snap = sample_snapshot();
        let compressed = encode_remote_write_snappy(&snap).expect("encode must succeed");
        let decompressed = snap::raw::Decoder::new()
            .decompress_vec(&compressed)
            .expect("snappy decode must succeed");
        let decoded =
            prom_proto::WriteRequest::decode(decompressed.as_slice()).expect("prost decode");

        assert!(!decoded.timeseries.is_empty());
        for ts in &decoded.timeseries {
            // Labels must be sorted lexicographically by name per Remote Write spec.
            let names: Vec<&str> = ts.labels.iter().map(|l| l.name.as_str()).collect();
            let mut sorted = names.clone();
            sorted.sort_unstable();
            assert_eq!(names, sorted);
        }

        let req_2xx = decoded
            .timeseries
            .iter()
            .find(|ts| {
                ts.labels
                    .iter()
                    .any(|l| l.name == "__name__" && l.value == "loadbench_http_requests_total")
                    && ts
                        .labels
                        .iter()
                        .any(|l| l.name == "status_class" && l.value == "2xx")
            })
            .expect("2xx series must exist");
        assert!(
            req_2xx
                .labels
                .iter()
                .any(|l| l.name == "region" && l.value == "us-east-1")
        );
        assert_eq!(req_2xx.samples[0].value, 2.0);
        assert_eq!(req_2xx.samples[0].timestamp, 1_700_000_000_000);
    }

    #[test]
    fn otlp_protobuf_roundtrips_with_tags() {
        let snap = sample_snapshot();
        let bytes = encode_otlp_metrics_protobuf(&snap);
        let decoded =
            otlp_proto::ExportMetricsServiceRequest::decode(bytes.as_slice()).expect("otlp decode");

        assert_eq!(decoded.resource_metrics.len(), 1);
        let scope = &decoded.resource_metrics[0].scope_metrics[0];
        let req_metric = scope
            .metrics
            .iter()
            .find(|m| m.name == "loadbench_http_requests_total")
            .expect("requests metric must exist");
        match &req_metric.data {
            Some(otlp_proto::metric::Data::Sum(sum)) => {
                assert_eq!(sum.data_points.len(), 2);
                assert!(sum.is_monotonic);
            }
            other => panic!("unexpected metric data: {other:?}"),
        }
    }

    #[tokio::test]
    async fn metrics_http_server_serves_prometheus_text_and_404() {
        let snap = Arc::new(RwLock::new(sample_snapshot()));
        let server = MetricsServer::bind("127.0.0.1:0".parse().unwrap(), Arc::clone(&snap))
            .await
            .expect("metrics server must bind");
        let addr = server.local_addr();

        let policy = SsrfPolicy {
            allow_loopback: Some(vec![addr.port()]),
            ..SsrfPolicy::default()
        };
        let pool = build_telemetry_pool(Duration::from_secs(5), policy).expect("pool must build");

        let resp = pool
            .execute(
                0,
                0,
                TransportRequest {
                    method: Method::GET,
                    uri: format!("http://{addr}/metrics").parse().unwrap(),
                    headers: HeaderMap::new(),
                    body: RequestBody::Empty,
                },
                None,
            )
            .await
            .expect("GET /metrics must succeed");
        assert_eq!(resp.status, StatusCode::OK);
        let body = String::from_utf8(resp.body.to_vec()).expect("utf8");
        assert!(body.contains("loadbench_http_requests_total"));

        let not_found = pool
            .execute(
                0,
                0,
                TransportRequest {
                    method: Method::GET,
                    uri: format!("http://{addr}/other").parse().unwrap(),
                    headers: HeaderMap::new(),
                    body: RequestBody::Empty,
                },
                None,
            )
            .await
            .expect("GET /other must return 404");
        assert_eq!(not_found.status, StatusCode::NOT_FOUND);

        server.shutdown().await;
    }

    async fn spawn_mock_collector() -> (
        SocketAddr,
        Arc<Mutex<Vec<(HeaderMap, Bytes)>>>,
        watch::Sender<bool>,
        JoinHandle<()>,
    ) {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let received = Arc::new(Mutex::new(Vec::new()));
        let received_clone = Arc::clone(&received);
        let (tx, mut rx) = watch::channel(false);

        let handle = tokio::spawn(async move {
            use http_body_util::BodyExt;
            loop {
                tokio::select! {
                    biased;
                    changed = rx.changed() => {
                        if changed.is_err() || *rx.borrow() {
                            break;
                        }
                    }
                    accepted = listener.accept() => {
                        let Ok((stream, _)) = accepted else { break };
                        let rec = Arc::clone(&received_clone);
                        tokio::spawn(async move {
                            let svc = service_fn(move |req: Request<Incoming>| {
                                let rec = Arc::clone(&rec);
                                async move {
                                    let headers = req.headers().clone();
                                    let body = req.into_body().collect().await.unwrap().to_bytes();
                                    rec.lock().await.push((headers, body));
                                    Ok::<_, Infallible>(
                                        Response::builder()
                                            .status(StatusCode::NO_CONTENT)
                                            .body(Full::new(Bytes::new()))
                                            .unwrap(),
                                    )
                                }
                            });
                            let _ = http1::Builder::new()
                                .serve_connection(TokioIo::new(stream), svc)
                                .await;
                        });
                    }
                }
            }
        });

        (addr, received, tx, handle)
    }

    #[tokio::test]
    async fn remote_write_and_otlp_push_to_mock_collector_and_block_denied_cidrs() {
        let (addr, received, stop_tx, handle) = spawn_mock_collector().await;
        let snap = sample_snapshot();

        let allow_policy = SsrfPolicy {
            allow_loopback: Some(vec![addr.port()]),
            ..SsrfPolicy::default()
        };

        // 1. Remote Write push
        let rw = RemoteWriteExporter::new(
            RemoteWriteConfig::new(format!("http://{addr}/api/v1/write")),
            allow_policy.clone(),
        )
        .expect("remote write exporter must init");
        rw.export(&snap).await.expect("remote write push must pass");

        // 2. OTLP push
        let otlp = OtlpExporter::new(
            OtlpConfig::new(format!("http://{addr}/v1/metrics")),
            allow_policy,
        )
        .expect("otlp exporter must init");
        otlp.export(&snap).await.expect("otlp push must pass");

        let captured = received.lock().await;
        assert_eq!(captured.len(), 2);
        assert_eq!(
            captured[0].0.get(http::header::CONTENT_ENCODING).unwrap(),
            "snappy"
        );
        assert_eq!(
            captured[1].0.get(http::header::CONTENT_TYPE).unwrap(),
            "application/x-protobuf"
        );

        let _ = stop_tx.send(true);
        let _ = handle.await;

        // 3. Denied-CIDR collector URLs must be blocked by default SsrfPolicy
        let denied_rw = RemoteWriteExporter::new(
            RemoteWriteConfig::new("http://169.254.169.254/api/v1/write"),
            SsrfPolicy::default(),
        );
        assert!(matches!(denied_rw, Err(TelemetryError::Ssrf(_))));

        let denied_otlp = OtlpExporter::new(
            OtlpConfig::new("http://10.0.0.1:4318/v1/metrics"),
            SsrfPolicy::default(),
        );
        assert!(matches!(denied_otlp, Err(TelemetryError::Ssrf(_))));
    }

    #[test]
    fn grafana_dashboard_json_is_valid_and_references_exported_metrics() {
        let raw = include_str!("../../../../dashboards/loadbench-grafana.json");
        let parsed: serde_json::Value = serde_json::from_str(raw)
            .expect("dashboards/loadbench-grafana.json must be valid JSON");

        assert!(parsed.get("title").and_then(|v| v.as_str()).is_some());
        assert!(
            parsed
                .get("schemaVersion")
                .and_then(|v| v.as_u64())
                .is_some()
        );
        let panels = parsed
            .get("panels")
            .and_then(|v| v.as_array())
            .expect("panels array must exist");
        assert!(panels.len() >= 5);

        let serialized = parsed.to_string();
        for metric_name in [
            "loadbench_http_requests_total",
            "loadbench_http_request_duration_seconds_bucket",
            "loadbench_http_request_errors_total",
            "loadbench_generator_active_vus",
            "loadbench_generator_in_flight_requests",
            "loadbench_generator_retries_total",
            "loadbench_generator_policy_throttled_total",
            "loadbench_generator_histogram_overflow_total",
        ] {
            assert!(
                serialized.contains(metric_name),
                "Grafana dashboard must reference {metric_name}"
            );
        }
    }

    #[tokio::test]
    async fn metrics_server_bind_with_auth_enforces_constant_time_bearer_token() {
        let snap = Arc::new(RwLock::new(sample_snapshot()));
        let server = MetricsServer::bind_with_auth(
            "127.0.0.1:0".parse().unwrap(),
            Arc::clone(&snap),
            Some("secret_scrape_token_123".to_string()),
        )
        .await
        .expect("metrics server with auth must bind");
        let addr = server.local_addr();

        let policy = SsrfPolicy {
            allow_loopback: Some(vec![addr.port()]),
            ..SsrfPolicy::default()
        };
        let pool = build_telemetry_pool(Duration::from_secs(5), policy).expect("pool must build");

        // 1. Missing Authorization -> 401 + WWW-Authenticate: Bearer
        let resp_missing = pool
            .execute(
                0,
                0,
                TransportRequest {
                    method: Method::GET,
                    uri: format!("http://{addr}/metrics").parse().unwrap(),
                    headers: HeaderMap::new(),
                    body: RequestBody::Empty,
                },
                None,
            )
            .await
            .expect("request must succeed");
        assert_eq!(resp_missing.status, StatusCode::UNAUTHORIZED);
        assert_eq!(
            resp_missing
                .headers
                .get(http::header::WWW_AUTHENTICATE)
                .unwrap(),
            "Bearer"
        );

        // 2. Wrong scheme -> 401
        let mut wrong_scheme = HeaderMap::new();
        wrong_scheme.insert(
            http::header::AUTHORIZATION,
            HeaderValue::from_static("Basic secret_scrape_token_123"),
        );
        let resp_scheme = pool
            .execute(
                0,
                0,
                TransportRequest {
                    method: Method::GET,
                    uri: format!("http://{addr}/metrics").parse().unwrap(),
                    headers: wrong_scheme,
                    body: RequestBody::Empty,
                },
                None,
            )
            .await
            .unwrap();
        assert_eq!(resp_scheme.status, StatusCode::UNAUTHORIZED);

        // 3. Mismatched token -> 401
        let mut wrong_tok = HeaderMap::new();
        wrong_tok.insert(
            http::header::AUTHORIZATION,
            HeaderValue::from_static("Bearer wrong_token_999"),
        );
        let resp_wrong = pool
            .execute(
                0,
                0,
                TransportRequest {
                    method: Method::GET,
                    uri: format!("http://{addr}/metrics").parse().unwrap(),
                    headers: wrong_tok,
                    body: RequestBody::Empty,
                },
                None,
            )
            .await
            .unwrap();
        assert_eq!(resp_wrong.status, StatusCode::UNAUTHORIZED);

        // 4. Case-insensitive Bearer + matching token -> 200 OK
        let mut ok_hdrs = HeaderMap::new();
        ok_hdrs.insert(
            http::header::AUTHORIZATION,
            HeaderValue::from_static("bearer secret_scrape_token_123"),
        );
        let resp_ok = pool
            .execute(
                0,
                0,
                TransportRequest {
                    method: Method::GET,
                    uri: format!("http://{addr}/metrics").parse().unwrap(),
                    headers: ok_hdrs,
                    body: RequestBody::Empty,
                },
                None,
            )
            .await
            .unwrap();
        assert_eq!(resp_ok.status, StatusCode::OK);
        let body = String::from_utf8(resp_ok.body.to_vec()).unwrap();
        assert!(body.contains("loadbench_http_requests_total"));

        server.shutdown().await;

        // 5. Empty expected token must reject all requests with 401
        let empty_server = MetricsServer::bind_with_auth(
            "127.0.0.1:0".parse().unwrap(),
            Arc::clone(&snap),
            Some(String::new()),
        )
        .await
        .unwrap();
        let empty_addr = empty_server.local_addr();
        let empty_policy = SsrfPolicy {
            allow_loopback: Some(vec![empty_addr.port()]),
            ..SsrfPolicy::default()
        };
        let empty_pool = build_telemetry_pool(Duration::from_secs(5), empty_policy).unwrap();
        let mut empty_hdrs = HeaderMap::new();
        empty_hdrs.insert(
            http::header::AUTHORIZATION,
            HeaderValue::from_static("Bearer "),
        );
        let resp_empty = empty_pool
            .execute(
                0,
                0,
                TransportRequest {
                    method: Method::GET,
                    uri: format!("http://{empty_addr}/metrics").parse().unwrap(),
                    headers: empty_hdrs,
                    body: RequestBody::Empty,
                },
                None,
            )
            .await
            .unwrap();
        assert_eq!(resp_empty.status, StatusCode::UNAUTHORIZED);
        empty_server.shutdown().await;
    }

    #[tokio::test]
    async fn collector_http_status_body_is_bounded_and_scrubbed() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let (tx, mut rx) = watch::channel(false);

        let err_payload = format!(
            "rejected:\nAuthorization: Bearer raw_hdr_tok_987\nx-otlp-key: otlp_secret_456\nsecret=env_secret_val_321\n{}\nend_marker",
            "é".repeat(2500)
        );
        let payload_bytes = Bytes::from(err_payload);

        let handle = tokio::spawn(async move {
            loop {
                tokio::select! {
                    biased;
                    changed = rx.changed() => {
                        if changed.is_err() || *rx.borrow() {
                            break;
                        }
                    }
                    accepted = listener.accept() => {
                        let Ok((stream, _)) = accepted else { break };
                        let p = payload_bytes.clone();
                        tokio::spawn(async move {
                            let svc = service_fn(move |_req: Request<Incoming>| {
                                let p = p.clone();
                                async move {
                                    Ok::<_, Infallible>(
                                        Response::builder()
                                            .status(StatusCode::INTERNAL_SERVER_ERROR)
                                            .body(Full::new(p))
                                            .unwrap(),
                                    )
                                }
                            });
                            let _ = http1::Builder::new()
                                .serve_connection(TokioIo::new(stream), svc)
                                .await;
                        });
                    }
                }
            }
        });

        let allow_policy = SsrfPolicy {
            allow_loopback: Some(vec![addr.port()]),
            ..SsrfPolicy::default()
        };
        let redactor = Redactor::new();
        redactor.add_global_secret("env_secret_val_321");
        let dns: SharedDnsResolver = Arc::new(DnsResolver::new(DnsMode::default()).unwrap());

        let rw = RemoteWriteExporter::new_with_transport(
            RemoteWriteConfig {
                endpoint: format!("http://{addr}/api/v1/write"),
                headers: vec![(
                    "Authorization".to_string(),
                    "Bearer raw_hdr_tok_987".to_string(),
                )],
                timeout: Duration::from_secs(5),
            },
            allow_policy.clone(),
            Arc::clone(&dns),
            TlsOptions::default(),
            redactor.clone(),
        )
        .unwrap();

        let snap = sample_snapshot();
        let rw_err = rw.export(&snap).await.expect_err("500 must fail");
        match rw_err {
            TelemetryError::CollectorHttpStatus { status, body } => {
                assert_eq!(status, StatusCode::INTERNAL_SERVER_ERROR);
                assert!(body.len() <= MAX_COLLECTOR_ERROR_BODY_BYTES);
                assert!(body.ends_with("..."));
                assert!(!body.contains("raw_hdr_tok_987"));
                assert!(!body.contains("otlp_secret_456"));
                assert!(!body.contains("env_secret_val_321"));
                assert!(body.contains("[REDACTED]"));
            }
            other => panic!("unexpected error: {other:?}"),
        }

        let otlp = OtlpExporter::new_with_transport(
            OtlpConfig {
                endpoint: format!("http://{addr}/v1/metrics"),
                headers: vec![("x-otlp-key".to_string(), "otlp_secret_456".to_string())],
                timeout: Duration::from_secs(5),
            },
            allow_policy,
            dns,
            TlsOptions::default(),
            redactor,
        )
        .unwrap();
        let otlp_err = otlp.export(&snap).await.expect_err("500 must fail");
        match otlp_err {
            TelemetryError::CollectorHttpStatus { status, body } => {
                assert_eq!(status, StatusCode::INTERNAL_SERVER_ERROR);
                assert!(body.len() <= MAX_COLLECTOR_ERROR_BODY_BYTES);
                assert!(body.ends_with("..."));
                assert!(!body.contains("raw_hdr_tok_987"));
                assert!(!body.contains("otlp_secret_456"));
                assert!(!body.contains("env_secret_val_321"));
                assert!(body.contains("[REDACTED]"));
            }
            other => panic!("unexpected error: {other:?}"),
        }

        let _ = tx.send(true);
        let _ = handle.await;
    }
}

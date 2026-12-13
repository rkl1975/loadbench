//! Core telemetry types, Prometheus text exposition format (0.0.4), collector URL
//! validation, and shared exporter transport/redaction helpers.

use std::collections::BTreeMap;
use std::fmt::Write as _;
#[cfg(test)]
use std::sync::Arc;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use hdrhistogram::Histogram;
use http::{HeaderMap, HeaderName, HeaderValue, StatusCode};
use thiserror::Error;
use url::Url;

use crate::metrics::StatusClass;
use crate::metrics::histogram::HistogramAggregator;
use crate::safety::{EffectivePolicy, Redactor, SsrfError, SsrfPolicy};
use crate::transport::{
    DnsError, PoolMode, SharedDnsResolver, ShutdownController, TlsOptions, TransportConfig,
    TransportError, TransportPool, TransportTimeouts,
};
#[cfg(test)]
use crate::transport::{DnsMode, DnsResolver};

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

pub(crate) fn scrub_telemetry_error(err: TelemetryError, redactor: &Redactor) -> TelemetryError {
    match err {
        TelemetryError::InvalidUrl { url, reason } => TelemetryError::InvalidUrl {
            url: redactor.scrub_url(&url),
            reason: redactor.scrub_str(&reason),
        },
        other => other,
    }
}

pub(crate) fn format_collector_error_body(body: &[u8], redactor: &Redactor) -> String {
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

pub(crate) fn build_custom_headers(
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
pub(crate) fn build_telemetry_pool(
    timeout: Duration,
    ssrf_policy: SsrfPolicy,
) -> Result<TransportPool, TelemetryError> {
    let dns: SharedDnsResolver = Arc::new(DnsResolver::new(DnsMode::default())?);
    build_telemetry_pool_with_transport(timeout, ssrf_policy, dns, TlsOptions::default())
}

pub(crate) fn build_telemetry_pool_with_transport(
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

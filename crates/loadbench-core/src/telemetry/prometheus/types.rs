//! Core telemetry snapshot types, error enum, and histogram bucket constants.

use std::collections::BTreeMap;
use std::time::{SystemTime, UNIX_EPOCH};

use hdrhistogram::Histogram;
use http::StatusCode;
use thiserror::Error;

use crate::metrics::StatusClass;
use crate::metrics::histogram::HistogramAggregator;
use crate::safety::SsrfError;
use crate::transport::{DnsError, TransportError};

/// Default Prometheus/OTLP histogram latency bucket boundaries in seconds.
pub const DEFAULT_LATENCY_BUCKETS_SECS: &[f64] = &[
    0.001, 0.005, 0.01, 0.025, 0.05, 0.1, 0.25, 0.5, 1.0, 2.5, 5.0, 10.0,
];

/// Content-Type for Prometheus text exposition format 0.0.4.
pub const PROMETHEUS_TEXT_CONTENT_TYPE: &str = "text/plain; version=0.0.4; charset=utf-8";

/// Maximum byte length for scrubbed [`TelemetryError::CollectorHttpStatus`] error bodies.
pub const MAX_COLLECTOR_ERROR_BODY_BYTES: usize = 1024;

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

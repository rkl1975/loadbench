//! Prometheus Remote Write Snappy encoding, config, and SSRF-pinned exporter client.

use std::sync::Arc;
use std::time::Duration;

use bytes::Bytes;
use http::{HeaderMap, HeaderName, HeaderValue, Method};
use prost::Message;

use crate::safety::{Redactor, SsrfPolicy};
use crate::telemetry::prometheus::{
    DEFAULT_LATENCY_BUCKETS_SECS, TelemetryError, TelemetrySnapshot, build_custom_headers,
    build_telemetry_pool_with_transport, format_collector_error_body, scrub_telemetry_error,
    validate_collector_url,
};
use crate::transport::{
    DnsMode, DnsResolver, RequestBody, SharedDnsResolver, TlsOptions, TransportPool,
    TransportRequest,
};

use super::prom_proto;

/// Configuration for Prometheus Remote Write export.
#[derive(Clone)]
pub struct RemoteWriteConfig {
    pub endpoint: String,
    pub headers: Vec<(String, String)>,
    pub timeout: Duration,
}

impl std::fmt::Debug for RemoteWriteConfig {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        struct RedactedPairs<'a>(&'a [(String, String)]);
        impl std::fmt::Debug for RedactedPairs<'_> {
            fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
                f.debug_list()
                    .entries(self.0.iter().map(|(k, v)| {
                        let shown = if crate::safety::is_sensitive_header_name(k) {
                            "<redacted>"
                        } else {
                            v.as_str()
                        };
                        (k, shown)
                    }))
                    .finish()
            }
        }
        let endpoint = Redactor::new().scrub_url(&self.endpoint);
        f.debug_struct("RemoteWriteConfig")
            .field("endpoint", &endpoint)
            .field("headers", &RedactedPairs(&self.headers))
            .field("timeout", &self.timeout)
            .finish()
    }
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

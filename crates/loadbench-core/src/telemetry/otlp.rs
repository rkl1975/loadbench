//! OTLP/HTTP protobuf metric export (`prost`) over `loadbench-core`'s SSRF-pinned `TransportPool`.

use std::sync::Arc;
use std::time::Duration;

use bytes::Bytes;
use http::{HeaderMap, HeaderValue, Method};
use prost::Message;

use crate::safety::{Redactor, SsrfPolicy};
use crate::transport::{
    DnsMode, DnsResolver, RequestBody, SharedDnsResolver, TlsOptions, TransportPool,
    TransportRequest,
};

use super::prometheus::{
    DEFAULT_LATENCY_BUCKETS_SECS, TelemetryError, TelemetrySnapshot, build_custom_headers,
    build_telemetry_pool_with_transport, format_collector_error_body, scrub_telemetry_error,
    validate_collector_url,
};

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

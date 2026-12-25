//! Encoding of [`TelemetrySnapshot`] into OTLP `ExportMetricsServiceRequest` protobuf bytes.

use prost::Message;

use super::otlp_proto;
use crate::telemetry::prometheus::{DEFAULT_LATENCY_BUCKETS_SECS, TelemetrySnapshot};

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

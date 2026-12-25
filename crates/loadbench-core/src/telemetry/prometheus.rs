//! Core telemetry types, Prometheus text exposition format (0.0.4), collector URL
//! validation, and shared exporter transport/redaction helpers.

mod format;
mod http_client;
mod types;

pub use http_client::validate_collector_url;
pub(crate) use http_client::{
    build_custom_headers, build_telemetry_pool_with_transport, format_collector_error_body,
    scrub_telemetry_error,
};
pub use types::{
    DEFAULT_LATENCY_BUCKETS_SECS, GeneratorHealth, MAX_COLLECTOR_ERROR_BODY_BYTES,
    PROMETHEUS_TEXT_CONTENT_TYPE, SeriesSnapshot, TelemetryError, TelemetrySnapshot,
};

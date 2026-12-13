//! Prometheus `/metrics` exposition, Prometheus Remote Write (`prost` + `snap`),
//! and OTLP/HTTP protobuf metric export over `loadbench-core`'s SSRF-pinned
//! `hyper` + `tokio-rustls` (`ring`) transport (zero `reqwest`).

pub mod otlp;
pub mod prometheus;
pub mod remote_write;
pub mod server;
#[cfg(test)]
mod tests;

pub use crate::safety::ssrf_policy_for_telemetry;
pub use otlp::{OtlpConfig, OtlpExporter, encode_otlp_metrics_protobuf, otlp_proto};
#[allow(deprecated)]
pub use prometheus::ssrf_policy_from_effective;
pub use prometheus::{
    DEFAULT_LATENCY_BUCKETS_SECS, GeneratorHealth, MAX_COLLECTOR_ERROR_BODY_BYTES,
    PROMETHEUS_TEXT_CONTENT_TYPE, SeriesSnapshot, TelemetryError, TelemetrySnapshot,
    validate_collector_url,
};
pub use remote_write::{
    RemoteWriteConfig, RemoteWriteExporter, encode_remote_write_snappy, prom_proto,
};
pub use server::MetricsServer;

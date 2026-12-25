//! OTLP/HTTP protobuf metric export (`prost`) over `loadbench-core`'s SSRF-pinned `TransportPool`.

mod encode;
mod exporter;
/// OTLP metrics protobuf wire types (`opentelemetry.proto.collector.metrics.v1`).
#[path = "otlp/proto.rs"]
pub mod otlp_proto;

pub use encode::encode_otlp_metrics_protobuf;
pub use exporter::{OtlpConfig, OtlpExporter};

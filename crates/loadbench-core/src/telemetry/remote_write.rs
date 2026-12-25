//! Prometheus Remote Write (`prost` + `snap`) over `loadbench-core`'s SSRF-pinned `TransportPool`.

mod exporter;
/// Prometheus Remote Write protobuf wire types (`prometheus.WriteRequest`).
#[path = "remote_write/proto.rs"]
pub mod prom_proto;

pub use exporter::{RemoteWriteConfig, RemoteWriteExporter, encode_remote_write_snappy};

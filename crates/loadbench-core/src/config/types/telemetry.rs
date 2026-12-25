//! Telemetry exporter and metrics endpoint configuration types.

use std::collections::BTreeMap;

use serde::{Deserialize, Serialize};

/// Top-level telemetry export and scrape endpoint configuration.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TelemetryConfig {
    /// Region label passed to `TelemetrySnapshot::from_aggregator` (default `"local"`).
    #[serde(default = "default_telemetry_region")]
    pub region: String,
    #[serde(default)]
    pub prometheus_remote_write: Option<RemoteWriteSpecConfig>,
    #[serde(default)]
    pub otlp: Option<OtlpSpecConfig>,
    #[serde(default)]
    pub metrics_server: Option<MetricsServerSpecConfig>,
}

impl Default for TelemetryConfig {
    fn default() -> Self {
        Self {
            region: default_telemetry_region(),
            prometheus_remote_write: None,
            otlp: None,
            metrics_server: None,
        }
    }
}

/// Prometheus Remote Write push exporter settings.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RemoteWriteSpecConfig {
    pub endpoint: String,
    #[serde(default)]
    pub headers: BTreeMap<String, String>,
    #[serde(default = "default_telemetry_timeout")]
    pub timeout: String,
    #[serde(default = "default_telemetry_interval")]
    pub interval: String,
}

/// OTLP/HTTP protobuf metrics push exporter settings.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct OtlpSpecConfig {
    pub endpoint: String,
    #[serde(default)]
    pub headers: BTreeMap<String, String>,
    #[serde(default = "default_telemetry_timeout")]
    pub timeout: String,
    #[serde(default = "default_telemetry_interval")]
    pub interval: String,
}

/// Embedded `/metrics` Prometheus text exposition server settings.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MetricsServerSpecConfig {
    /// Loopback bind address by default (`"127.0.0.1:9090"`); non-loopback binds require `--allow-non-loopback-metrics`.
    #[serde(default = "default_loopback_bind")]
    pub bind: String,
    #[serde(default)]
    pub auth_token: Option<String>,
}

impl Default for MetricsServerSpecConfig {
    fn default() -> Self {
        Self {
            bind: default_loopback_bind(),
            auth_token: None,
        }
    }
}

fn default_telemetry_timeout() -> String {
    "10s".to_string()
}

fn default_telemetry_interval() -> String {
    "10s".to_string()
}

fn default_telemetry_region() -> String {
    "local".to_string()
}

fn default_loopback_bind() -> String {
    "127.0.0.1:9090".to_string()
}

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
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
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
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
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
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MetricsServerSpecConfig {
    /// Loopback bind address by default (`"127.0.0.1:9090"`); non-loopback binds require `--allow-non-loopback-metrics`.
    #[serde(default = "default_loopback_bind")]
    pub bind: String,
    #[serde(default)]
    pub auth_token: Option<String>,
}

struct RedactedBTreeHeaders<'a>(&'a BTreeMap<String, String>);

impl std::fmt::Debug for RedactedBTreeHeaders<'_> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_map()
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

impl std::fmt::Debug for RemoteWriteSpecConfig {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let endpoint = crate::safety::Redactor::new().scrub_url(&self.endpoint);
        f.debug_struct("RemoteWriteSpecConfig")
            .field("endpoint", &endpoint)
            .field("headers", &RedactedBTreeHeaders(&self.headers))
            .field("timeout", &self.timeout)
            .field("interval", &self.interval)
            .finish()
    }
}

impl std::fmt::Debug for OtlpSpecConfig {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let endpoint = crate::safety::Redactor::new().scrub_url(&self.endpoint);
        f.debug_struct("OtlpSpecConfig")
            .field("endpoint", &endpoint)
            .field("headers", &RedactedBTreeHeaders(&self.headers))
            .field("timeout", &self.timeout)
            .field("interval", &self.interval)
            .finish()
    }
}

impl std::fmt::Debug for MetricsServerSpecConfig {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("MetricsServerSpecConfig")
            .field("bind", &self.bind)
            .field(
                "auth_token",
                &self.auth_token.as_ref().map(|_| "<redacted>"),
            )
            .finish()
    }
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

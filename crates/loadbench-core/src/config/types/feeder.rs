//! Test-data feeder configuration types.

use serde::{Deserialize, Serialize};

use super::FeederObjectStoreConfig;

/// Virtual placeholder path for coordinator-streamed local feeder bytes on workers (ADR-0022).
pub const WORKER_PRELOADED_FEEDER_BYTES_PATH: &str = "<preloaded:feeder_bytes>";

/// Test-data feeder configuration.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FeederConfig {
    pub path: String,
    #[serde(default)]
    pub mode: FeederMode,
    #[serde(default)]
    pub on_exhausted: OnExhausted,
    #[serde(default)]
    pub sensitive_columns: Vec<String>,
    /// Authenticated object-store access for `s3://`, `gs://` and `az://` paths (ADR-0015).
    /// Absent = anonymous Range GETs (pre-M9 behaviour).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub object_store: Option<FeederObjectStoreConfig>,
}

/// Distribution mode for feeder rows across VUs and iterations.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum FeederMode {
    #[default]
    Shared,
    Unique,
    PerVu,
    Random,
    Zipf,
}

/// Action taken when a finite feeder runs out of rows.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum OnExhausted {
    #[default]
    Stop,
    Error,
    Wrap,
}

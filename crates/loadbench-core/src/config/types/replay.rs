//! Recorded-trace replay configuration types.

use serde::{Deserialize, Serialize};

use super::super::ConfigError;

/// Recorded-trace source format for `kind: replay`.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum ReplayFormat {
    /// Detect from the first non-whitespace bytes and the file extension.
    #[default]
    Auto,
    /// HAR 1.2 (`log.entries[]`).
    Har,
    /// Newline-delimited JSON access log (Nginx / Envoy JSON field names).
    Ndjson,
    /// OTLP/HTTP trace JSON (`resourceSpans`).
    Otlp,
}

/// Slowest allowed replay speed (1000x slower than recorded).
pub const MIN_REPLAY_SPEED: f64 = 0.001;
/// Fastest allowed replay speed (1000x faster than recorded).
pub const MAX_REPLAY_SPEED: f64 = 1000.0;

/// Top-level `replay:` block, required when `kind: replay` and rejected for every other kind.
///
/// The target host comes from the spec's `target`; rate and in-flight clamps from `safety`.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ReplayConfig {
    /// Path to the recorded trace file.
    pub source: String,
    /// Trace format; `auto` (default) detects it from the content.
    #[serde(default)]
    pub format: ReplayFormat,
    /// Time-scale factor applied to recorded inter-arrival offsets (`0.001..=1000.0`, default `1.0`).
    #[serde(default = "default_replay_speed")]
    pub speed: f64,
    /// Send `POST`/`PUT`/`PATCH`/`DELETE` entries (default `false`: they are skipped and counted).
    #[serde(default)]
    pub allow_mutations: bool,
    /// Keep recorded credentials (sensitive headers and query params). Default `false` strips them.
    #[serde(default)]
    pub preserve_auth: bool,
    /// Replay against recorded hosts instead of rebasing onto `target`; hosts must pass
    /// `safety.allow_hosts` and the SSRF policy.
    #[serde(default)]
    pub replay_recorded_hosts: bool,
}

impl ReplayConfig {
    /// Validate field ranges (`source` non-empty, `speed` finite and within
    /// `MIN_REPLAY_SPEED..=MAX_REPLAY_SPEED`).
    pub fn validate(&self) -> Result<(), ConfigError> {
        if self.source.trim().is_empty() {
            return Err(ConfigError::SemanticValidation {
                instance_path: "/replay/source".to_string(),
                message: "replay.source must not be empty".to_string(),
            });
        }
        if !self.speed.is_finite() || !(MIN_REPLAY_SPEED..=MAX_REPLAY_SPEED).contains(&self.speed) {
            return Err(ConfigError::SemanticValidation {
                instance_path: "/replay/speed".to_string(),
                message: format!(
                    "replay.speed must be a finite number between {MIN_REPLAY_SPEED} and {MAX_REPLAY_SPEED}"
                ),
            });
        }
        Ok(())
    }
}

fn default_replay_speed() -> f64 {
    1.0
}

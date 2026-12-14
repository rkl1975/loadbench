//! Telemetry exporters, hooks, traffic replay, and timeout configuration types.

use std::collections::BTreeMap;
use std::time::Duration;

use serde::{Deserialize, Deserializer, Serialize};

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

/// Sandboxed scripting hooks (spec-wide default or per-step override).
///
/// Each hook value is either a Rhai source (`scripting` feature) or a WASM module
/// (`wasm-hooks` feature); see [`RhaiScriptSource`].
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct HooksConfig {
    #[serde(default)]
    pub before_request: Option<RhaiScriptSource>,
    #[serde(default)]
    pub after_response: Option<RhaiScriptSource>,
    /// Per-invocation operation cap; clamped to `1..=10_000` (default `10_000`).
    /// For WASM hooks this is the per-invocation fuel budget (1:1).
    #[serde(default)]
    pub max_operations: Option<u64>,
}

impl HooksConfig {
    /// Iterate over the configured hook values as `(field_name, source)`.
    pub fn sources(&self) -> impl Iterator<Item = (&'static str, &RhaiScriptSource)> {
        self.before_request
            .as_ref()
            .map(|s| ("before_request", s))
            .into_iter()
            .chain(self.after_response.as_ref().map(|s| ("after_response", s)))
    }

    /// Whether any hook value is a WASM module (`wasm_path` / `wasm_inline`).
    #[must_use]
    pub fn has_wasm(&self) -> bool {
        self.sources().any(|(_, s)| s.is_wasm())
    }

    /// Whether this block needs the Rhai runtime: any Rhai hook value, or no WASM value at
    /// all (a bare `hooks:` block keeps its historical `scripting` requirement).
    #[must_use]
    pub fn needs_rhai(&self) -> bool {
        self.sources().any(|(_, s)| s.is_rhai()) || !self.has_wasm()
    }
}

/// Runtime selected by a single hook value.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum HookSourceKind {
    /// Rhai script (`script` / `path` / bare string).
    Rhai,
    /// WebAssembly module (`wasm_path` / `wasm_inline`).
    Wasm,
}

/// A single hook value: an inline Rhai script string, an external `.rhai` file, an
/// external `.wasm` module (`wasm_path`), or a base64-encoded inline `.wasm` module
/// (`wasm_inline`, at most 1 MiB decoded). Exactly one of the four fields is set; mixing
/// Rhai and WASM sources in one value is rejected.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize)]
pub struct RhaiScriptSource {
    #[serde(skip_serializing_if = "Option::is_none")]
    pub script: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub path: Option<String>,
    /// Path to a `.wasm` hook module (ABI v1, `wasm-hooks` feature).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub wasm_path: Option<String>,
    /// Standard-base64 `.wasm` hook module (<= 1 MiB decoded, `wasm-hooks` feature).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub wasm_inline: Option<String>,
}

/// Shorter alias for [`RhaiScriptSource`], which also covers WASM hook values.
pub type HookSource = RhaiScriptSource;

impl RhaiScriptSource {
    /// Inline Rhai script source.
    #[must_use]
    pub fn rhai_script(script: impl Into<String>) -> Self {
        Self {
            script: Some(script.into()),
            ..Self::default()
        }
    }

    /// Whether this value references a WASM module.
    #[must_use]
    pub fn is_wasm(&self) -> bool {
        self.wasm_path.is_some() || self.wasm_inline.is_some()
    }

    /// Whether this value is a Rhai script (`script` / `path`).
    #[must_use]
    pub fn is_rhai(&self) -> bool {
        self.script.is_some() || self.path.is_some()
    }

    /// Classify this value. Hybrids (Rhai + WASM) report [`HookSourceKind::Wasm`] here but are
    /// rejected by [`check_shape`](Self::check_shape).
    #[must_use]
    pub fn kind(&self) -> HookSourceKind {
        if self.is_wasm() {
            HookSourceKind::Wasm
        } else {
            HookSourceKind::Rhai
        }
    }

    /// Validate that exactly one non-empty source field is set. Returns the offending field
    /// suffix (e.g. `"/script"`, or `""` for the whole value) and a message on failure.
    ///
    /// # Errors
    ///
    /// `(suffix, message)` describing the shape violation.
    pub fn check_shape(&self) -> Result<HookSourceKind, (&'static str, &'static str)> {
        if self.is_rhai() && self.is_wasm() {
            return Err((
                "",
                "hook value cannot mix Rhai ('script'/'path') and WASM ('wasm_path'/'wasm_inline') sources",
            ));
        }
        let fields: [(&Option<String>, &'static str, &'static str); 4] = [
            (
                &self.script,
                "/script",
                "rhai script source 'script' cannot be empty",
            ),
            (
                &self.path,
                "/path",
                "rhai script source 'path' cannot be empty",
            ),
            (
                &self.wasm_path,
                "/wasm_path",
                "wasm hook source 'wasm_path' cannot be empty",
            ),
            (
                &self.wasm_inline,
                "/wasm_inline",
                "wasm hook source 'wasm_inline' cannot be empty",
            ),
        ];
        match fields.iter().filter(|(v, _, _)| v.is_some()).count() {
            0 => {
                return Err((
                    "",
                    "hook value must specify one of 'script', 'path', 'wasm_path' or 'wasm_inline'",
                ));
            }
            1 => {}
            _ if self.is_rhai() => {
                return Err((
                    "",
                    "rhai script source cannot specify both 'script' and 'path'",
                ));
            }
            _ => {
                return Err((
                    "",
                    "wasm hook source cannot specify both 'wasm_path' and 'wasm_inline'",
                ));
            }
        }
        for (value, suffix, message) in fields {
            if value.as_deref().is_some_and(|v| v.trim().is_empty()) {
                return Err((suffix, message));
            }
        }
        Ok(self.kind())
    }
}

impl<'de> Deserialize<'de> for RhaiScriptSource {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: Deserializer<'de>,
    {
        #[derive(Deserialize)]
        #[serde(untagged)]
        enum Helper {
            Shorthand(String),
            Detailed(DetailedHookSource),
        }

        #[derive(Deserialize)]
        #[serde(deny_unknown_fields)]
        struct DetailedHookSource {
            #[serde(default)]
            script: Option<String>,
            #[serde(default)]
            path: Option<String>,
            #[serde(default)]
            wasm_path: Option<String>,
            #[serde(default)]
            wasm_inline: Option<String>,
        }

        let source = match Helper::deserialize(deserializer)? {
            Helper::Shorthand(script) => {
                if script.is_empty() {
                    return Err(serde::de::Error::custom(
                        "rhai script source string cannot be empty",
                    ));
                }
                Self::rhai_script(script)
            }
            Helper::Detailed(DetailedHookSource {
                script,
                path,
                wasm_path,
                wasm_inline,
            }) => Self {
                script,
                path,
                wasm_path,
                wasm_inline,
            },
        };
        // Deserialization rejects only structurally empty strings; whitespace-only values are
        // reported with an instance path by `validate_hooks`.
        let empty = [
            &source.script,
            &source.path,
            &source.wasm_path,
            &source.wasm_inline,
        ]
        .into_iter()
        .any(|v| v.as_deref() == Some(""));
        match source.check_shape() {
            Ok(_) => Ok(source),
            Err((suffix, _)) if !suffix.is_empty() && !empty => Ok(source),
            Err((_, message)) => Err(serde::de::Error::custom(message)),
        }
    }
}

/// Mandatory transport and shutdown timeouts.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Timeouts {
    #[serde(default = "default_connect_timeout")]
    pub connect: String,
    #[serde(default = "default_tls_timeout")]
    pub tls: String,
    #[serde(default = "default_request_timeout")]
    pub request: String,
    #[serde(default = "default_graceful_stop_timeout")]
    pub graceful_stop: String,
}

impl Default for Timeouts {
    fn default() -> Self {
        Self {
            connect: default_connect_timeout(),
            tls: default_tls_timeout(),
            request: default_request_timeout(),
            graceful_stop: default_graceful_stop_timeout(),
        }
    }
}

impl Timeouts {
    /// Parse `connect` timeout as [`Duration`].
    pub fn connect_duration(&self) -> Result<Duration, ConfigError> {
        parse_duration(&self.connect, "/timeouts/connect")
    }

    /// Parse `tls` timeout as [`Duration`].
    pub fn tls_duration(&self) -> Result<Duration, ConfigError> {
        parse_duration(&self.tls, "/timeouts/tls")
    }

    /// Parse `request` timeout as [`Duration`].
    pub fn request_duration(&self) -> Result<Duration, ConfigError> {
        parse_duration(&self.request, "/timeouts/request")
    }

    /// Parse `graceful_stop` timeout as [`Duration`].
    pub fn graceful_stop_duration(&self) -> Result<Duration, ConfigError> {
        parse_duration(&self.graceful_stop, "/timeouts/graceful_stop")
    }

    /// Convert all four timeout fields into [`crate::transport::TransportTimeouts`].
    pub fn to_transport_timeouts(
        &self,
    ) -> Result<crate::transport::TransportTimeouts, ConfigError> {
        Ok(crate::transport::TransportTimeouts {
            connect: self.connect_duration()?,
            tls: self.tls_duration()?,
            request: self.request_duration()?,
            graceful_stop: self.graceful_stop_duration()?,
        })
    }
}

impl TryFrom<&Timeouts> for crate::transport::TransportTimeouts {
    type Error = ConfigError;

    fn try_from(timeouts: &Timeouts) -> Result<Self, Self::Error> {
        timeouts.to_transport_timeouts()
    }
}

fn default_connect_timeout() -> String {
    "5s".to_string()
}

fn default_tls_timeout() -> String {
    "5s".to_string()
}

fn default_request_timeout() -> String {
    "30s".to_string()
}

fn default_graceful_stop_timeout() -> String {
    "10s".to_string()
}

/// Parse a `loadbench` duration string (`<digits>(ms|s|m|h)`) into a [`Duration`].
pub fn parse_duration(raw: &str, instance_path: &str) -> Result<Duration, ConfigError> {
    let (digits, multiplier_ms) = if let Some(v) = raw.strip_suffix("ms") {
        (v, 1u64)
    } else if let Some(v) = raw.strip_suffix('s') {
        (v, 1_000u64)
    } else if let Some(v) = raw.strip_suffix('m') {
        (v, 60_000u64)
    } else if let Some(v) = raw.strip_suffix('h') {
        (v, 3_600_000u64)
    } else {
        return Err(ConfigError::SemanticValidation {
            instance_path: instance_path.to_string(),
            message: format!("invalid duration '{raw}'; expected <integer>(ms|s|m|h)"),
        });
    };

    if digits.is_empty() || !digits.bytes().all(|b| b.is_ascii_digit()) {
        return Err(ConfigError::SemanticValidation {
            instance_path: instance_path.to_string(),
            message: format!("invalid duration '{raw}'; expected <integer>(ms|s|m|h)"),
        });
    }

    let count: u64 = digits
        .parse()
        .map_err(|_| ConfigError::SemanticValidation {
            instance_path: instance_path.to_string(),
            message: format!("duration '{raw}' overflows 64-bit integer"),
        })?;
    let total_ms =
        count
            .checked_mul(multiplier_ms)
            .ok_or_else(|| ConfigError::SemanticValidation {
                instance_path: instance_path.to_string(),
                message: format!("duration '{raw}' overflows milliseconds"),
            })?;

    Ok(Duration::from_millis(total_ms))
}

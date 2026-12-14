use std::borrow::Cow;
use std::sync::Arc;

use loadbench_core::config::ReplayFormat;
use rmcp::model::{JsonObject, Tool};
use serde::Deserialize;

#[derive(Debug, Deserialize)]
pub(super) struct ValidateSpecParams {
    pub(super) spec_yaml: String,
    #[serde(default)]
    pub(super) allow_unresolved_env: bool,
}

#[derive(Debug, Deserialize)]
pub(super) struct RunTestParams {
    pub(super) spec_yaml: String,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct FindLimitParams {
    pub(super) spec_yaml: String,
    #[serde(default)]
    pub(super) start_rate: Option<u64>,
    #[serde(default)]
    pub(super) max_rate: Option<u64>,
    #[serde(default)]
    pub(super) step_duration: Option<String>,
    #[serde(default)]
    pub(super) warmup: Option<String>,
    #[serde(default)]
    pub(super) cooldown: Option<String>,
    #[serde(default)]
    pub(super) precision: Option<f64>,
    #[serde(default)]
    pub(super) max_probes: Option<usize>,
    #[serde(default)]
    pub(super) max_total_duration: Option<String>,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct ReplayParams {
    #[serde(alias = "path")]
    pub(super) log_path: String,
    pub(super) target: String,
    #[serde(default)]
    pub(super) format: ReplayFormat,
    #[serde(default)]
    pub(super) speed: Option<f64>,
    #[serde(default)]
    pub(super) allow_mutations: bool,
    #[serde(default)]
    pub(super) max_rps: Option<u64>,
    /// Accepted only so it can be rejected with a clear error.
    #[serde(default)]
    pub(super) preserve_auth: bool,
    /// Accepted only so it can be rejected with a clear error.
    #[serde(default)]
    pub(super) replay_recorded_hosts: bool,
}

#[derive(Debug, Deserialize)]
pub(super) struct RunIdParams {
    pub(super) run_id: String,
}

#[derive(Debug, Deserialize)]
pub(super) struct ScaleLoadParams {
    pub(super) run_id: String,
    #[serde(alias = "rps")]
    pub(super) rate: u64,
}

#[derive(Debug, Deserialize)]
pub(super) struct StopTestParams {
    pub(super) run_id: String,
    #[serde(default)]
    pub(super) hard: bool,
}

#[derive(Debug, Deserialize)]
pub(super) struct DiffBaselineParams {
    pub(super) baseline_path: String,
    #[serde(default)]
    pub(super) current_run_id: Option<String>,
    #[serde(default)]
    pub(super) current_path: Option<String>,
    #[serde(default)]
    pub(super) thresholds: Vec<String>,
    #[serde(default)]
    pub(super) min_samples: Option<u64>,
    #[serde(default)]
    pub(super) format: Option<String>,
}

fn schema_obj(value: serde_json::Value) -> Arc<JsonObject> {
    Arc::new(serde_json::from_value(value).expect("valid static JSON schema"))
}

/// Return all MCP tools exposed by `loadbench-mcp`.
#[must_use]
pub fn all_tools() -> Vec<Tool> {
    vec![
        Tool::new(
            Cow::Borrowed("validate_spec"),
            Cow::Borrowed(
                "Validate an inline loadbench.yaml string against the v1 schema, sandbox rules, and --workspace-root.",
            ),
            schema_obj(serde_json::json!({
                "type": "object",
                "properties": {
                    "spec_yaml": {
                        "type": "string",
                        "description": "YAML contents of a loadbench v1 scenario specification."
                    },
                    "allow_unresolved_env": {
                        "type": "boolean",
                        "description": "Allow unresolved ${ENV_VAR} placeholders without failing validation.",
                        "default": false
                    }
                },
                "required": ["spec_yaml"],
                "additionalProperties": false
            })),
        ),
        Tool::new(
            Cow::Borrowed("run_test"),
            Cow::Borrowed(
                "Validate and start an async load test under the MCP sandbox, returning a run_id immediately.",
            ),
            schema_obj(serde_json::json!({
                "type": "object",
                "properties": {
                    "spec_yaml": {
                        "type": "string",
                        "description": "YAML contents of a loadbench v1 scenario specification."
                    }
                },
                "required": ["spec_yaml"],
                "additionalProperties": false
            })),
        ),
        Tool::new(
            Cow::Borrowed("get_live_metrics"),
            Cow::Borrowed(
                "Poll live counters and latency percentiles for a running or completed run_id.",
            ),
            schema_obj(serde_json::json!({
                "type": "object",
                "properties": {
                    "run_id": { "type": "string", "description": "Run identifier returned by run_test." }
                },
                "required": ["run_id"],
                "additionalProperties": false
            })),
        ),
        Tool::new(
            Cow::Borrowed("get_results"),
            Cow::Borrowed(
                "Retrieve final run summary and untrusted-framed error response bodies for a completed run_id.",
            ),
            schema_obj(serde_json::json!({
                "type": "object",
                "properties": {
                    "run_id": { "type": "string", "description": "Run identifier returned by run_test." }
                },
                "required": ["run_id"],
                "additionalProperties": false
            })),
        ),
        Tool::new(
            Cow::Borrowed("scale_load"),
            Cow::Borrowed(
                "Adjust the target RPS ceiling of an active run_id, clamped to operator --policy max_rps.",
            ),
            schema_obj(serde_json::json!({
                "type": "object",
                "properties": {
                    "run_id": { "type": "string", "description": "Run identifier returned by run_test." },
                    "rate": { "type": "integer", "minimum": 0, "description": "Requested target RPS ceiling." }
                },
                "required": ["run_id", "rate"],
                "additionalProperties": false
            })),
        ),
        Tool::new(
            Cow::Borrowed("stop_test"),
            Cow::Borrowed("Gracefully (or hard) stop an active run_id."),
            schema_obj(serde_json::json!({
                "type": "object",
                "properties": {
                    "run_id": { "type": "string", "description": "Run identifier returned by run_test." },
                    "hard": {
                        "type": "boolean",
                        "description": "Trigger immediate hard abort instead of graceful drain.",
                        "default": false
                    }
                },
                "required": ["run_id"],
                "additionalProperties": false
            })),
        ),
        Tool::new(
            Cow::Borrowed("diff_baseline"),
            Cow::Borrowed(
                "Compare a workspace-jailed baseline JSON report against a current run_id or jailed report file.",
            ),
            schema_obj(serde_json::json!({
                "type": "object",
                "properties": {
                    "baseline_path": {
                        "type": "string",
                        "description": "Workspace-relative path to the baseline RunReport JSON file."
                    },
                    "current_run_id": {
                        "type": "string",
                        "description": "Completed run_id to compare against the baseline."
                    },
                    "current_path": {
                        "type": "string",
                        "description": "Workspace-relative path to the current RunReport JSON file."
                    },
                    "thresholds": {
                        "type": "array",
                        "items": { "type": "string" },
                        "description": "Optional baseline_diff threshold expressions."
                    },
                    "min_samples": {
                        "type": "integer",
                        "minimum": 1,
                        "description": "Minimum samples required before regression gates fail."
                    },
                    "format": {
                        "type": "string",
                        "enum": ["json", "markdown"],
                        "description": "Output format (default: json)."
                    }
                },
                "required": ["baseline_path"],
                "additionalProperties": false
            })),
        ),
        Tool::new(
            Cow::Borrowed("find_limit"),
            Cow::Borrowed(
                "Discover the maximum sustainable RPS and latency knee of a spec via bounded fixed-rate probes, clamped to operator --policy max_rps, max_duration and max_probes; returns a CapacityReport.",
            ),
            schema_obj(serde_json::json!({
                "type": "object",
                "properties": {
                    "spec_yaml": {
                        "type": "string",
                        "description": "YAML contents of a loadbench v1 scenario specification (its phases are replaced by probes)."
                    },
                    "start_rate": { "type": "integer", "minimum": 1, "default": 10, "description": "First probe arrival rate (iterations/s)." },
                    "max_rate": { "type": "integer", "minimum": 1, "default": 1000, "description": "Search ceiling; always clamped to the operator max_rps." },
                    "step_duration": { "type": "string", "default": "10s", "description": "Measured duration of each probe (e.g. 10s, 500ms)." },
                    "warmup": { "type": "string", "default": "2s", "description": "Unmeasured warm-up before each probe." },
                    "cooldown": { "type": "string", "default": "2s", "description": "Pause between probes." },
                    "precision": { "type": "number", "default": 0.05, "description": "Relative convergence width in (0, 1)." },
                    "max_probes": { "type": "integer", "minimum": 1, "default": 20, "description": "Maximum number of probes." },
                    "max_total_duration": { "type": "string", "default": "10m", "description": "Wall-clock budget; capped by the operator max_duration." }
                },
                "required": ["spec_yaml"],
                "additionalProperties": false
            })),
        ),
        Tool::new(
            Cow::Borrowed("replay"),
            Cow::Borrowed(
                "Replay a workspace-jailed HAR/NDJSON/OTLP trace against a target with credentials stripped and mutations skipped by default, under the operator SSRF policy and max_rps; returns ReplaySummary counters.",
            ),
            schema_obj(serde_json::json!({
                "type": "object",
                "properties": {
                    "log_path": {
                        "type": "string",
                        "description": "Workspace-relative path to the recorded trace (absolute paths and '..' are rejected)."
                    },
                    "target": {
                        "type": "string",
                        "description": "Base URL every recorded URL is rebased onto; must pass the operator SSRF policy."
                    },
                    "format": {
                        "type": "string",
                        "enum": ["auto", "har", "ndjson", "otlp"],
                        "default": "auto",
                        "description": "Trace format."
                    },
                    "speed": {
                        "type": "number",
                        "minimum": 0.001,
                        "maximum": 1000,
                        "default": 1.0,
                        "description": "Time-scale factor for recorded gaps in [0.001, 1000]."
                    },
                    "allow_mutations": { "type": "boolean", "default": false, "description": "Also send POST/PUT/PATCH/DELETE entries." },
                    "max_rps": { "type": "integer", "minimum": 1, "description": "Requested rate ceiling; clamped to the operator max_rps." },
                    "preserve_auth": { "type": "boolean", "default": false, "description": "Always rejected in MCP mode (credentials are always stripped)." },
                    "replay_recorded_hosts": { "type": "boolean", "default": false, "description": "Always rejected in MCP mode (URLs are always rebased onto target)." }
                },
                "required": ["log_path", "target"],
                "additionalProperties": false
            })),
        ),
    ]
}

/// Look up a single tool definition by name.
#[must_use]
pub fn get_tool_by_name(name: &str) -> Option<Tool> {
    all_tools().into_iter().find(|t| t.name == name)
}

macro_rules! tool_names {
    ($($variant:ident => $name:literal),+ $(,)?) => {
        #[derive(Clone, Copy)]
        pub(super) enum ToolName { $($variant),+ }
        impl ToolName {
            pub(super) const ALL: &'static [Self] = &[$(Self::$variant),+];
            pub(super) const fn as_str(self) -> &'static str { match self { $(Self::$variant => $name),+ } }
            pub(super) fn parse(name: &str) -> Option<Self> { Self::ALL.iter().copied().find(|t| t.as_str() == name) }
        }
    };
}
tool_names! {
    ValidateSpec => "validate_spec", RunTest => "run_test", GetLiveMetrics => "get_live_metrics",
    GetResults => "get_results", ScaleLoad => "scale_load", StopTest => "stop_test",
    DiffBaseline => "diff_baseline", FindLimit => "find_limit", Replay => "replay",
}

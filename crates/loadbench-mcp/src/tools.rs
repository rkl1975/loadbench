//! MCP tool definitions, async `run_id` registry, and sandboxed tool handlers.

use std::borrow::Cow;
use std::collections::{BTreeMap, HashMap};
use std::sync::Arc;
use std::time::{Duration, Instant, SystemTime};

use loadbench_core::config::{ConfigError, ReplayFormat, Spec, SpecKind, parse_duration};
use loadbench_core::engine::find_limit::{
    FindLimitConfig, FindLimitError, RunnerFuture, RunnerProbeExecutor, run_find_limit,
};
use loadbench_core::engine::replay::{
    DEFAULT_MAX_IN_FLIGHT, ReplayOptions, percentile as replay_percentile, run_replay_file,
};
use loadbench_core::engine::{
    DetailedRunSummary, LiveMetricsSnapshot, RunnerOptions, ScenarioRunner,
};
use loadbench_core::metrics::DEFAULT_ERROR_RING_CAPACITY;
use loadbench_core::safety::{Redactor, SsrfPolicy, ssrf_policy_for_telemetry};
use loadbench_core::transport::{
    DnsMode, DnsResolver, PoolMode, ShutdownController, TransportConfig, TransportPool,
    TransportTimeouts,
};
use loadbench_report::capacity::build_capacity_report;
use loadbench_report::{
    CapacityStopReason, DEFAULT_MIN_SAMPLES, DiffOptions, EnvironmentFingerprint, ErrorSample,
    GeneratorHealth, LatencyStats, RunReport, RunSummary as ReportRunSummary, SCHEMA_VERSION,
    ThresholdOutcome, diff_reports, format_utc_timestamp, render_diff_summary,
};
use rmcp::ErrorData as McpError;
use rmcp::model::{CallToolResult, ContentBlock, JsonObject, Tool};
use serde::{Deserialize, Serialize};
use tokio::sync::RwLock;
use uuid::Uuid;

use crate::sandbox::{McpRunBudget, McpSandbox, SandboxError, frame_error_records};

/// Lifecycle state of an async load test registered in [`RunRegistry`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RunStatus {
    Running,
    Stopping,
    Completed,
    Stopped,
    Failed,
}

#[derive(Clone)]
struct RunEntry {
    run_id: String,
    target: String,
    status: RunStatus,
    runner: Arc<ScenarioRunner>,
    effective_policy: loadbench_core::safety::EffectivePolicy,
    details: Option<DetailedRunSummary>,
    error: Option<String>,
    started_at: Instant,
    completed_at: Option<SystemTime>,
    duration_secs: Option<f64>,
}

/// Thread-safe async `run_id` registry for in-flight and completed MCP load tests.
#[derive(Clone, Default)]
pub struct RunRegistry {
    entries: Arc<RwLock<HashMap<String, RunEntry>>>,
}

impl RunRegistry {
    /// Create an empty [`RunRegistry`].
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }
}

#[derive(Debug, Deserialize)]
struct ValidateSpecParams {
    spec_yaml: String,
    #[serde(default)]
    allow_unresolved_env: bool,
}

#[derive(Debug, Deserialize)]
struct RunTestParams {
    spec_yaml: String,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct FindLimitParams {
    spec_yaml: String,
    #[serde(default)]
    start_rate: Option<u64>,
    #[serde(default)]
    max_rate: Option<u64>,
    #[serde(default)]
    step_duration: Option<String>,
    #[serde(default)]
    warmup: Option<String>,
    #[serde(default)]
    cooldown: Option<String>,
    #[serde(default)]
    precision: Option<f64>,
    #[serde(default)]
    max_probes: Option<usize>,
    #[serde(default)]
    max_total_duration: Option<String>,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct ReplayParams {
    #[serde(alias = "path")]
    log_path: String,
    target: String,
    #[serde(default)]
    format: ReplayFormat,
    #[serde(default)]
    speed: Option<f64>,
    #[serde(default)]
    allow_mutations: bool,
    #[serde(default)]
    max_rps: Option<u64>,
    /// Accepted only so it can be rejected with a clear error.
    #[serde(default)]
    preserve_auth: bool,
    /// Accepted only so it can be rejected with a clear error.
    #[serde(default)]
    replay_recorded_hosts: bool,
}

#[derive(Debug, Deserialize)]
struct RunIdParams {
    run_id: String,
}

#[derive(Debug, Deserialize)]
struct ScaleLoadParams {
    run_id: String,
    #[serde(alias = "rps")]
    rate: u64,
}

#[derive(Debug, Deserialize)]
struct StopTestParams {
    run_id: String,
    #[serde(default)]
    hard: bool,
}

#[derive(Debug, Deserialize)]
struct DiffBaselineParams {
    baseline_path: String,
    #[serde(default)]
    current_run_id: Option<String>,
    #[serde(default)]
    current_path: Option<String>,
    #[serde(default)]
    thresholds: Vec<String>,
    #[serde(default)]
    min_samples: Option<u64>,
    #[serde(default)]
    format: Option<String>,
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

/// Dispatch an MCP `call_tool` request against `sandbox` and `registry`.
pub async fn dispatch_tool(
    name: &str,
    arguments: Option<JsonObject>,
    sandbox: &McpSandbox,
    registry: &RunRegistry,
) -> Result<CallToolResult, McpError> {
    let args_value = serde_json::Value::Object(arguments.unwrap_or_default());
    match name {
        "validate_spec" => {
            let params: ValidateSpecParams = parse_params(args_value)?;
            Ok(handle_validate_spec(params, sandbox))
        }
        "run_test" => {
            let params: RunTestParams = parse_params(args_value)?;
            handle_run_test(params, sandbox, registry).await
        }
        "get_live_metrics" => {
            let params: RunIdParams = parse_params(args_value)?;
            handle_get_live_metrics(params, registry).await
        }
        "get_results" => {
            let params: RunIdParams = parse_params(args_value)?;
            handle_get_results(params, registry).await
        }
        "scale_load" => {
            let params: ScaleLoadParams = parse_params(args_value)?;
            handle_scale_load(params, sandbox, registry).await
        }
        "stop_test" => {
            let params: StopTestParams = parse_params(args_value)?;
            handle_stop_test(params, registry).await
        }
        "diff_baseline" => {
            let params: DiffBaselineParams = parse_params(args_value)?;
            handle_diff_baseline(params, sandbox, registry).await
        }
        "find_limit" => {
            let params: FindLimitParams = parse_params(args_value)?;
            handle_find_limit(params, sandbox).await
        }
        "replay" => {
            let params: ReplayParams = parse_params(args_value)?;
            handle_replay(params, sandbox).await
        }
        _ => Err(McpError::invalid_params(
            format!("unknown tool: {name}"),
            None,
        )),
    }
}

fn parse_params<T: for<'de> Deserialize<'de>>(value: serde_json::Value) -> Result<T, McpError> {
    serde_json::from_value(value)
        .map_err(|err| McpError::invalid_params(format!("invalid arguments: {err}"), None))
}

fn json_text_result(payload: serde_json::Value) -> CallToolResult {
    CallToolResult::success(vec![ContentBlock::text(payload.to_string())])
}

fn validate_error_to_payload(err: SandboxError, redactor: &Redactor) -> serde_json::Value {
    match err {
        SandboxError::Config(ConfigError::SchemaValidation(violations)) => {
            let items: Vec<_> = violations
                .into_iter()
                .map(|v| {
                    serde_json::json!({
                        "path": v.instance_path,
                        "message": redactor.scrub_str(&v.message),
                    })
                })
                .collect();
            serde_json::json!({ "valid": false, "violations": items })
        }
        SandboxError::Config(ConfigError::EnvResolution(violations)) => {
            let items: Vec<_> = violations
                .into_iter()
                .map(|v| {
                    serde_json::json!({
                        "path": v.instance_path,
                        "message": redactor.scrub_str(&v.message),
                    })
                })
                .collect();
            serde_json::json!({ "valid": false, "violations": items })
        }
        err @ SandboxError::WasmModuleRejected { .. } => serde_json::json!({
            "valid": false,
            "error": redactor.scrub_str(&err.to_string()),
        }),
        other => serde_json::json!({
            "valid": false,
            "error": redactor.scrub_str(&other.to_string()),
        }),
    }
}

fn handle_validate_spec(params: ValidateSpecParams, sandbox: &McpSandbox) -> CallToolResult {
    let redactor = sandbox.env().build_redactor();
    match sandbox.validate_spec_yaml(&params.spec_yaml, params.allow_unresolved_env) {
        Ok(res) => json_text_result(serde_json::json!({
            "valid": true,
            "violations": [],
            "effective_policy": {
                "allow_hosts": res.effective_policy.allow_hosts,
                "max_rps": res.effective_policy.max_rps,
                "max_in_flight": res.effective_policy.max_in_flight,
                "allow_loopback": res.effective_policy.cidrs.allow_loopback,
                "allow_private_cidrs": res.effective_policy.cidrs.allow_private_cidrs,
                "allow_metadata": res.effective_policy.cidrs.allow_metadata,
            }
        })),
        Err(err) => json_text_result(validate_error_to_payload(err, &redactor)),
    }
}

async fn handle_run_test(
    params: RunTestParams,
    sandbox: &McpSandbox,
    registry: &RunRegistry,
) -> Result<CallToolResult, McpError> {
    let redactor = sandbox.env().build_redactor();
    let validated = match sandbox.validate_spec_yaml(&params.spec_yaml, false) {
        Ok(v) => v,
        Err(err) => {
            return Err(McpError::invalid_params(
                redactor.scrub_str(&format!("spec rejected by MCP sandbox: {err}")),
                None,
            ));
        }
    };

    let Some(mut spec) = validated.validated.spec else {
        return Err(McpError::internal_error(
            "validated spec missing typed Spec",
            None,
        ));
    };
    let mut effective = validated.effective_policy;

    if spec.kind == SpecKind::Replay {
        return Err(McpError::invalid_params(
            "run_test cannot execute `kind: replay` specs; use the `replay` tool (workspace-relative log_path + target) instead",
            None,
        ));
    }

    // #181: reserve this run's slice of the session-wide LLM budget (`--max-cost-usd`).
    let llm_budget = sandbox
        .reserve_llm_run_budget(&spec, &mut effective)
        .map_err(|e| McpError::invalid_params(e.to_string(), None))?;

    if let Err(err) = sandbox.resolve_jailed_hooks(&mut spec) {
        return Err(McpError::invalid_params(
            redactor.scrub_str(&format!("hook script rejected by MCP sandbox: {err}")),
            None,
        ));
    }

    let ssrf_policy = build_ssrf_policy(&effective);
    let timeouts = transport_timeouts(&spec.timeouts, &redactor)?;

    let transport_config = TransportConfig {
        pool_mode: PoolMode::PerVu,
        timeouts,
        ..TransportConfig::default()
    };

    let dns = DnsResolver::new(DnsMode::Cache)
        .map(Arc::new)
        .map_err(|e| McpError::internal_error(format!("DNS resolver init failed: {e}"), None))?;

    let feeders = sandbox.open_jailed_feeders(&spec).await.map_err(|e| {
        McpError::invalid_params(
            redactor.scrub_str(&format!("feeder open failed: {e}")),
            None,
        )
    })?;

    let mut runner_options = RunnerOptions::default()
        .with_telemetry_ssrf_policy(ssrf_policy_for_telemetry(&sandbox.config().operator_policy))
        .with_allow_metrics_server(sandbox.config().allow_metrics_server)
        .with_allow_scripting(sandbox.config().allow_rhai)
        .with_aws_env(sandbox.env_lookup());
    if let Some(max_ops) = sandbox.config().operator_policy.max_hook_operations {
        runner_options = runner_options.with_max_hook_operations(max_ops);
    }
    #[cfg(feature = "llm")]
    if let Some(budget) = &llm_budget {
        runner_options = runner_options.with_cost_ledger(Arc::clone(budget.ledger()));
    }
    sandbox
        .attach_jailed_secret_files(&spec, &[], &mut runner_options)
        .map_err(|e| {
            McpError::invalid_params(
                redactor.scrub_str(&format!("auth secret file load failed: {e}")),
                None,
            )
        })?;
    sandbox
        .attach_jailed_wasm_modules(&spec, &mut runner_options)
        .map_err(|e| {
            McpError::invalid_params(
                redactor.scrub_str(&format!("wasm hook rejected by MCP sandbox: {e}")),
                None,
            )
        })?;
    #[cfg(feature = "protocols")]
    {
        sandbox
            .attach_jailed_grpc_descriptor_pool(&spec, &mut runner_options)
            .map_err(|e| {
                McpError::invalid_params(
                    redactor.scrub_str(&format!("gRPC descriptor load failed: {e}")),
                    None,
                )
            })?;
    }

    let target = redactor.scrub_url(&spec.target);
    let redactor_clone = redactor.clone();

    let runner = ScenarioRunner::new_with_feeders_and_options(
        spec,
        effective.clone(),
        Some(ssrf_policy),
        redactor,
        transport_config,
        dns,
        DEFAULT_ERROR_RING_CAPACITY,
        feeders,
        runner_options,
    )
    .await
    .map_err(|e| {
        McpError::invalid_params(
            redactor_clone.scrub_str(&format!("runner init failed: {e}")),
            None,
        )
    })?
    .with_allow_scripting(sandbox.config().allow_rhai);

    let runner = Arc::new(runner);
    let run_id = Uuid::new_v4().to_string();
    let started_at = Instant::now();

    {
        let mut guard = registry.entries.write().await;
        guard.insert(
            run_id.clone(),
            RunEntry {
                run_id: run_id.clone(),
                target: target.clone(),
                status: RunStatus::Running,
                runner: Arc::clone(&runner),
                effective_policy: effective.clone(),
                details: None,
                error: None,
                started_at,
                completed_at: None,
                duration_secs: None,
            },
        );
    }

    let reg_clone = registry.clone();
    let run_id_clone = run_id.clone();
    let runner_clone = Arc::clone(&runner);
    let llm_budget_nano_usd = llm_budget.as_ref().map(McpRunBudget::granted_nano_usd);
    tokio::spawn(async move {
        let outcome = runner_clone.run_with_details(false).await;
        // Settle the session LLM budget with this run's actual spend (refunding the rest).
        drop(llm_budget);
        let elapsed = started_at.elapsed().as_secs_f64();
        let completed_at = SystemTime::now();
        let mut guard = reg_clone.entries.write().await;
        if let Some(entry) = guard.get_mut(&run_id_clone) {
            entry.duration_secs = Some(elapsed);
            entry.completed_at = Some(completed_at);
            match outcome {
                Ok(detailed) => {
                    entry.status = if entry.status == RunStatus::Stopping
                        || detailed.summary.aborted_by_sigint
                    {
                        RunStatus::Stopped
                    } else {
                        RunStatus::Completed
                    };
                    entry.details = Some(detailed);
                }
                Err(err) => {
                    entry.status = RunStatus::Failed;
                    entry.error = Some(redactor_clone.scrub_str(&err.to_string()));
                }
            }
        }
    });

    Ok(json_text_result(serde_json::json!({
        "run_id": run_id,
        "status": RunStatus::Running,
        "target": target,
        "effective_policy": {
            "allow_hosts": effective.allow_hosts,
            "max_rps": effective.max_rps,
            "max_in_flight": effective.max_in_flight,
            "max_estimated_cost_nano_usd": effective.max_estimated_cost_usd,
        },
        "llm_budget_nano_usd": llm_budget_nano_usd,
    })))
}

async fn handle_get_live_metrics(
    params: RunIdParams,
    registry: &RunRegistry,
) -> Result<CallToolResult, McpError> {
    let (status, target, elapsed, snapshot) = {
        let guard = registry.entries.read().await;
        let entry = guard.get(&params.run_id).ok_or_else(|| {
            McpError::invalid_params(format!("unknown run_id: {}", params.run_id), None)
        })?;
        let snap: LiveMetricsSnapshot = entry.runner.live_metrics();
        let elapsed = entry
            .duration_secs
            .unwrap_or_else(|| entry.started_at.elapsed().as_secs_f64());
        (entry.status, entry.target.clone(), elapsed, snap)
    };

    Ok(json_text_result(serde_json::json!({
        "run_id": params.run_id,
        "target": target,
        "status": status,
        "elapsed_secs": elapsed,
        "metrics": snapshot,
    })))
}

async fn handle_get_results(
    params: RunIdParams,
    registry: &RunRegistry,
) -> Result<CallToolResult, McpError> {
    let guard = registry.entries.read().await;
    let entry = guard.get(&params.run_id).ok_or_else(|| {
        McpError::invalid_params(format!("unknown run_id: {}", params.run_id), None)
    })?;

    if let Some(err) = &entry.error {
        return Ok(json_text_result(serde_json::json!({
            "run_id": entry.run_id,
            "target": entry.target,
            "status": entry.status,
            "error": err,
        })));
    }

    let Some(mut summary) = entry.details.as_ref().map(|d| d.summary.clone()) else {
        return Ok(json_text_result(serde_json::json!({
            "run_id": entry.run_id,
            "target": entry.target,
            "status": entry.status,
            "message": "test is still running; poll get_live_metrics or wait for completion",
        })));
    };

    summary.errors = frame_error_records(summary.errors);

    Ok(json_text_result(serde_json::json!({
        "run_id": entry.run_id,
        "target": entry.target,
        "status": entry.status,
        "duration_secs": entry.duration_secs.unwrap_or(0.0),
        "summary": summary,
    })))
}

async fn handle_scale_load(
    params: ScaleLoadParams,
    sandbox: &McpSandbox,
    registry: &RunRegistry,
) -> Result<CallToolResult, McpError> {
    let (status, clamped, runner) = {
        let guard = registry.entries.read().await;
        let entry = guard.get(&params.run_id).ok_or_else(|| {
            McpError::invalid_params(format!("unknown run_id: {}", params.run_id), None)
        })?;
        let clamped = sandbox.clamp_rate(&entry.effective_policy, params.rate);
        (entry.status, clamped, Arc::clone(&entry.runner))
    };

    if matches!(
        status,
        RunStatus::Completed | RunStatus::Stopped | RunStatus::Failed
    ) {
        return Err(McpError::invalid_params(
            format!(
                "cannot scale_load on run_id '{}' in state {:?}",
                params.run_id, status
            ),
            None,
        ));
    }

    runner.set_max_rps(Some(clamped.applied_rate));

    Ok(json_text_result(serde_json::json!({
        "run_id": params.run_id,
        "status": status,
        "requested_rate": clamped.requested_rate,
        "applied_rate": clamped.applied_rate,
        "clamped": clamped.clamped,
        "policy_max_rps": clamped.policy_max_rps,
    })))
}

async fn handle_stop_test(
    params: StopTestParams,
    registry: &RunRegistry,
) -> Result<CallToolResult, McpError> {
    let (status, runner) = {
        let mut guard = registry.entries.write().await;
        let entry = guard.get_mut(&params.run_id).ok_or_else(|| {
            McpError::invalid_params(format!("unknown run_id: {}", params.run_id), None)
        })?;
        if entry.status == RunStatus::Running {
            entry.status = RunStatus::Stopping;
        }
        (entry.status, Arc::clone(&entry.runner))
    };

    if params.hard {
        runner.shutdown_signal().trigger_hard_stop();
    } else {
        runner.shutdown_signal().trigger_graceful_stop();
    }

    Ok(json_text_result(serde_json::json!({
        "run_id": params.run_id,
        "status": status,
        "hard": params.hard,
    })))
}

async fn handle_diff_baseline(
    params: DiffBaselineParams,
    sandbox: &McpSandbox,
    registry: &RunRegistry,
) -> Result<CallToolResult, McpError> {
    let baseline_json = sandbox
        .jail()
        .read_to_string(&params.baseline_path, sandbox.config().allow_object_store)
        .map_err(|e| McpError::invalid_params(format!("baseline_path rejected: {e}"), None))?;
    let baseline = RunReport::from_json_str(&baseline_json)
        .map_err(|e| McpError::invalid_params(format!("invalid baseline report: {e}"), None))?;

    let current = match (&params.current_run_id, &params.current_path) {
        (Some(run_id), None) => {
            let guard = registry.entries.read().await;
            let entry = guard.get(run_id).ok_or_else(|| {
                McpError::invalid_params(format!("unknown current_run_id: {run_id}"), None)
            })?;
            if let Some(err) = &entry.error {
                return Err(McpError::invalid_params(
                    format!("run_id '{run_id}' failed: {err}"),
                    None,
                ));
            }
            if entry.status == RunStatus::Failed {
                return Err(McpError::invalid_params(
                    format!("run_id '{run_id}' failed"),
                    None,
                ));
            }
            let detailed = entry.details.as_ref().ok_or_else(|| {
                McpError::invalid_params(format!("run_id '{run_id}' has not completed yet"), None)
            })?;
            run_entry_to_report(entry, detailed)
        }
        (None, Some(path)) => {
            let current_json = sandbox
                .jail()
                .read_to_string(path, sandbox.config().allow_object_store)
                .map_err(|e| {
                    McpError::invalid_params(format!("current_path rejected: {e}"), None)
                })?;
            RunReport::from_json_str(&current_json).map_err(|e| {
                McpError::invalid_params(format!("invalid current report: {e}"), None)
            })?
        }
        _ => {
            return Err(McpError::invalid_params(
                "diff_baseline requires exactly one of 'current_run_id' or 'current_path'",
                None,
            ));
        }
    };

    let options = DiffOptions {
        min_samples: params.min_samples.unwrap_or(DEFAULT_MIN_SAMPLES),
        thresholds: params.thresholds,
        ..Default::default()
    };

    let diff = diff_reports(&baseline, &current, &options)
        .map_err(|e| McpError::invalid_params(format!("diff failed: {e}"), None))?;
    let redactor = sandbox.env().build_redactor();

    match params.format.as_deref().unwrap_or("json") {
        "markdown" => {
            let md = render_diff_summary(&diff, &redactor);
            Ok(json_text_result(serde_json::json!({
                "passed": diff.passed,
                "exit_code": diff.exit_code(),
                "markdown": md,
            })))
        }
        "json" => {
            let json_str = diff
                .to_json_string(&redactor)
                .map_err(|e| McpError::internal_error(e.to_string(), None))?;
            let val: serde_json::Value = serde_json::from_str(&json_str)
                .map_err(|e| McpError::internal_error(e.to_string(), None))?;
            Ok(json_text_result(val))
        }
        other => Err(McpError::invalid_params(
            format!("unsupported format '{other}' (expected json or markdown)"),
            None,
        )),
    }
}

fn build_ssrf_policy(effective: &loadbench_core::safety::EffectivePolicy) -> SsrfPolicy {
    SsrfPolicy {
        allow_hosts: effective.allow_hosts.clone(),
        allow_loopback: if effective.cidrs.allow_loopback {
            Some(effective.cidrs.allow_loopback_ports.clone())
        } else {
            None
        },
        allow_private_cidrs: effective.cidrs.allow_private_cidrs,
        allow_metadata: effective.cidrs.allow_metadata,
        respect_proxy_env: effective.cidrs.allow_proxy_env,
        ..SsrfPolicy::default()
    }
}

fn transport_timeouts(
    timeouts: &loadbench_core::config::Timeouts,
    redactor: &Redactor,
) -> Result<TransportTimeouts, McpError> {
    match (
        timeouts.connect_duration(),
        timeouts.tls_duration(),
        timeouts.request_duration(),
        timeouts.graceful_stop_duration(),
    ) {
        (Ok(connect), Ok(tls), Ok(request), Ok(graceful_stop)) => Ok(TransportTimeouts {
            connect,
            tls,
            request,
            graceful_stop,
        }),
        (Err(e), _, _, _) | (_, Err(e), _, _) | (_, _, Err(e), _) | (_, _, _, Err(e)) => Err(
            McpError::invalid_params(redactor.scrub_str(&e.to_string()), None),
        ),
    }
}

fn opt_duration(raw: Option<&str>, field: &str, default: Duration) -> Result<Duration, McpError> {
    match raw {
        None => Ok(default),
        Some(raw) => parse_duration(raw.trim(), field)
            .map_err(|e| McpError::invalid_params(format!("invalid {field} '{raw}': {e}"), None)),
    }
}

fn stop_reason_name(reason: CapacityStopReason) -> String {
    serde_json::to_value(reason)
        .ok()
        .and_then(|v| v.as_str().map(str::to_string))
        .unwrap_or_default()
}

struct ProbeRunnerInputs {
    effective: loadbench_core::safety::EffectivePolicy,
    ssrf_policy: SsrfPolicy,
    redactor: Redactor,
    transport_config: TransportConfig,
    dns: Arc<DnsResolver>,
    feeders: Vec<(String, Arc<loadbench_core::feeders::Feeder>)>,
    runner_options: RunnerOptions,
    allow_scripting: bool,
}

/// Build the per-probe `ScenarioRunner` factory (a named fn keeps the returned future `Send`
/// without closure-lifetime inference trouble inside the async handler).
fn probe_runner_factory(inputs: ProbeRunnerInputs) -> impl FnMut(Spec) -> RunnerFuture + Send {
    move |probe_spec: Spec| -> RunnerFuture {
        let i = &inputs;
        let effective = i.effective.clone();
        let ssrf_policy = i.ssrf_policy.clone();
        let redactor = i.redactor.clone();
        let transport_config = i.transport_config.clone();
        let dns = Arc::clone(&i.dns);
        let feeders = i.feeders.clone();
        let runner_options = i.runner_options.clone();
        let allow_scripting = i.allow_scripting;
        Box::pin(async move {
            ScenarioRunner::new_with_feeders_and_options(
                probe_spec,
                effective,
                Some(ssrf_policy),
                redactor,
                transport_config,
                dns,
                DEFAULT_ERROR_RING_CAPACITY,
                feeders,
                runner_options,
            )
            .await
            .map(|r| r.with_allow_scripting(allow_scripting))
        })
    }
}

/// `find_limit` runs synchronously: the search is one bounded unit of work (wall-clock budget is
/// `min(max_total_duration, operator max_duration)`) whose only useful output is the final
/// `CapacityReport`; it has no live-metrics / `scale_load` surface in `RunRegistry`.
async fn handle_find_limit(
    params: FindLimitParams,
    sandbox: &McpSandbox,
) -> Result<CallToolResult, McpError> {
    let redactor = sandbox.env().build_redactor();
    let validated = sandbox
        .validate_spec_yaml(&params.spec_yaml, false)
        .map_err(|err| {
            McpError::invalid_params(
                redactor.scrub_str(&format!("spec rejected by MCP sandbox: {err}")),
                None,
            )
        })?;
    let Some(mut spec) = validated.validated.spec else {
        return Err(McpError::internal_error(
            "validated spec missing typed Spec",
            None,
        ));
    };
    if spec.kind == SpecKind::Replay {
        return Err(McpError::invalid_params(
            "find_limit cannot probe a `kind: replay` spec; use the `replay` tool",
            None,
        ));
    }
    let mut effective = validated.effective_policy;
    // #181: one slice of the session LLM budget shared by every probe of this search.
    let llm_budget = sandbox
        .reserve_llm_run_budget(&spec, &mut effective)
        .map_err(|e| McpError::invalid_params(e.to_string(), None))?;
    sandbox.resolve_jailed_hooks(&mut spec).map_err(|err| {
        McpError::invalid_params(
            redactor.scrub_str(&format!("hook script rejected by MCP sandbox: {err}")),
            None,
        )
    })?;

    let defaults = FindLimitConfig::default();
    let mut config = FindLimitConfig {
        start_rate: params.start_rate.unwrap_or(defaults.start_rate),
        max_rate: params.max_rate.unwrap_or(defaults.max_rate),
        step_duration: opt_duration(
            params.step_duration.as_deref(),
            "step_duration",
            defaults.step_duration,
        )?,
        warmup: opt_duration(params.warmup.as_deref(), "warmup", defaults.warmup)?,
        cooldown: opt_duration(params.cooldown.as_deref(), "cooldown", defaults.cooldown)?,
        precision: params.precision.unwrap_or(defaults.precision),
        max_probes: params.max_probes.unwrap_or(defaults.max_probes),
        max_total_duration: opt_duration(
            params.max_total_duration.as_deref(),
            "max_total_duration",
            defaults.max_total_duration,
        )?,
        ..defaults
    };
    // Operator ceilings: a caller can never widen these.
    config.policy_max_rps = sandbox.clamp_rate(&effective, u64::MAX).policy_max_rps;
    config.policy_max_duration = effective
        .max_duration
        .or(sandbox.config().operator_policy.max_duration)
        .map(Duration::from_secs);
    config
        .validate()
        .map_err(|msg| McpError::invalid_params(msg, None))?;

    let ssrf_policy = build_ssrf_policy(&effective);
    let transport_config = TransportConfig {
        pool_mode: PoolMode::PerVu,
        timeouts: transport_timeouts(&spec.timeouts, &redactor)?,
        ..TransportConfig::default()
    };
    let dns = DnsResolver::new(DnsMode::Cache)
        .map(Arc::new)
        .map_err(|e| McpError::internal_error(format!("DNS resolver init failed: {e}"), None))?;
    let feeders = sandbox.open_jailed_feeders(&spec).await.map_err(|e| {
        McpError::invalid_params(
            redactor.scrub_str(&format!("feeder open failed: {e}")),
            None,
        )
    })?;
    let mut runner_options = RunnerOptions::default()
        .with_telemetry_ssrf_policy(ssrf_policy_for_telemetry(&sandbox.config().operator_policy))
        .with_allow_metrics_server(sandbox.config().allow_metrics_server)
        .with_allow_scripting(sandbox.config().allow_rhai)
        .with_aws_env(sandbox.env_lookup());
    if let Some(max_ops) = sandbox.config().operator_policy.max_hook_operations {
        runner_options = runner_options.with_max_hook_operations(max_ops);
    }
    #[cfg(feature = "llm")]
    if let Some(budget) = &llm_budget {
        runner_options = runner_options.with_cost_ledger(Arc::clone(budget.ledger()));
    }
    sandbox
        .attach_jailed_secret_files(&spec, &[], &mut runner_options)
        .map_err(|e| {
            McpError::invalid_params(
                redactor.scrub_str(&format!("auth secret file load failed: {e}")),
                None,
            )
        })?;
    sandbox
        .attach_jailed_wasm_modules(&spec, &mut runner_options)
        .map_err(|e| {
            McpError::invalid_params(
                redactor.scrub_str(&format!("wasm hook rejected by MCP sandbox: {e}")),
                None,
            )
        })?;
    #[cfg(feature = "protocols")]
    {
        sandbox
            .attach_jailed_grpc_descriptor_pool(&spec, &mut runner_options)
            .map_err(|e| {
                McpError::invalid_params(
                    redactor.scrub_str(&format!("gRPC descriptor load failed: {e}")),
                    None,
                )
            })?;
    }

    let factory = probe_runner_factory(ProbeRunnerInputs {
        effective,
        ssrf_policy,
        redactor: redactor.clone(),
        transport_config,
        dns,
        feeders,
        runner_options,
        allow_scripting: sandbox.config().allow_rhai,
    });
    let mut executor = RunnerProbeExecutor::new(spec, factory, false);
    let outcome = match run_find_limit(&config, &mut executor).await {
        Ok(o) => o,
        Err(FindLimitError::Config(msg)) => {
            return Err(McpError::invalid_params(redactor.scrub_str(&msg), None));
        }
        Err(FindLimitError::Probe { error, probes }) => {
            return Err(McpError::invalid_params(
                redactor.scrub_str(&format!(
                    "find_limit probe {} failed: {error}",
                    probes.len()
                )),
                None,
            ));
        }
    };
    // Settle the session LLM budget with the search's actual spend (refunding the rest).
    drop(llm_budget);
    let capacity = build_capacity_report(&outcome);
    let (ceiling, _) = config.rate_ceiling();
    Ok(json_text_result(serde_json::json!({
        "stop_reason": stop_reason_name(capacity.stop_reason),
        "max_sustainable_rps": capacity.max_sustainable_rps,
        "capacity": capacity,
        "applied_limits": {
            "rate_ceiling": ceiling,
            "policy_max_rps": config.policy_max_rps,
            "max_probes": config.max_probes,
            "time_budget_secs": config.time_budget().as_secs_f64(),
        }
    })))
}

async fn handle_replay(
    params: ReplayParams,
    sandbox: &McpSandbox,
) -> Result<CallToolResult, McpError> {
    let redactor = sandbox.env().build_redactor();
    McpSandbox::reject_replay_unsafe_switches(params.preserve_auth, params.replay_recorded_hosts)
        .map_err(|e| McpError::invalid_params(e.to_string(), None))?;
    let source = sandbox.jail_replay_source(&params.log_path).map_err(|e| {
        McpError::invalid_params(
            redactor.scrub_str(&format!("replay log path rejected by MCP sandbox: {e}")),
            None,
        )
    })?;

    let mut effective = sandbox.operator_effective_policy();
    if let Some(requested) = params.max_rps {
        if requested == 0 {
            return Err(McpError::invalid_params("max_rps must be at least 1", None));
        }
        effective.max_rps = Some(sandbox.clamp_rate(&effective, requested).applied_rate);
    }
    let ssrf_policy = build_ssrf_policy(&effective);

    let mut options = ReplayOptions::new(Some(&params.target))
        .map_err(|e| McpError::invalid_params(redactor.scrub_str(&e.to_string()), None))?;
    options.speed = params.speed.unwrap_or(1.0);
    options.allow_mutations = params.allow_mutations;
    options.max_in_flight = effective.max_in_flight.map_or(DEFAULT_MAX_IN_FLIGHT, |n| {
        usize::try_from(n).unwrap_or(usize::MAX).clamp(1, 4096)
    });
    options
        .validate()
        .map_err(|e| McpError::invalid_params(redactor.scrub_str(&e.to_string()), None))?;
    if let Some(target) = &options.target
        && let Err(err) = ssrf_policy.validate_url_pre_dns(target)
    {
        return Err(McpError::invalid_params(
            redactor.scrub_str(&format!(
                "replay target rejected by operator SSRF policy: {err}"
            )),
            None,
        ));
    }

    let timeouts = transport_timeouts(&loadbench_core::config::Timeouts::default(), &redactor)?;
    let transport_config = TransportConfig {
        pool_mode: PoolMode::Pooled {
            h2_connections_per_host: options.max_in_flight,
        },
        timeouts,
        ..TransportConfig::default()
    };
    let dns = DnsResolver::new(DnsMode::Cache)
        .map(Arc::new)
        .map_err(|e| McpError::internal_error(format!("DNS resolver init failed: {e}"), None))?;
    let shutdown = ShutdownController::new();
    let pool = TransportPool::new(transport_config, dns, Arc::clone(&shutdown))
        .map(|p| Arc::new(p.with_ssrf_policy(ssrf_policy.clone())))
        .map_err(|e| McpError::internal_error(format!("transport init failed: {e}"), None))?;
    let limiter = effective.limiter();

    // Operator wall-clock cap: stop the replay early when it elapses.
    let deadline_task = effective.max_duration.map(|secs| {
        let shutdown = Arc::clone(&shutdown);
        tokio::spawn(async move {
            tokio::time::sleep(Duration::from_secs(secs)).await;
            shutdown.trigger_shutdown();
        })
    });
    let result = run_replay_file(
        source,
        params.format,
        &options,
        pool,
        &ssrf_policy,
        &limiter,
    )
    .await;
    if let Some(task) = deadline_task {
        task.abort();
    }
    let summary = result.map_err(|e| {
        McpError::invalid_params(redactor.scrub_str(&format!("replay failed: {e}")), None)
    })?;

    Ok(json_text_result(serde_json::json!({
        "events_read": summary.events_read,
        "requests_sent": summary.requests_sent,
        "succeeded": summary.succeeded,
        "failed": summary.failed,
        "skipped_mutations": summary.skipped_mutations,
        "skipped_invalid": summary.skipped_invalid,
        "ssrf_blocked": summary.ssrf_blocked,
        "ssrf_blocked_hosts": summary.ssrf_blocked_hosts,
        "policy_throttled": summary.policy_throttled,
        "stripped_headers": summary.stripped_headers,
        "stripped_query_params": summary.stripped_query_params,
        "interrupted": summary.interrupted,
        "trace_duration_secs": summary.trace_duration.as_secs_f64(),
        "elapsed_secs": summary.elapsed.as_secs_f64(),
        "latency_p50_ms": replay_percentile(&summary.latencies_ms, 50.0),
        "latency_p99_ms": replay_percentile(&summary.latencies_ms, 99.0),
        "status_counts": summary.status_counts,
        "error_counts": scrub_error_counts(&summary.error_counts, &redactor),
        "dispatch_lag_p99_ms": summary.dispatch_lag_p99_ms,
        "dispatch_lag_max_ms": summary.dispatch_lag_max_ms,
        "records_read": summary.reader.records_read,
        "truncated": summary.reader.truncated,
        "read_error": summary.read_error.as_deref().map(|e| redactor.scrub_str(e)),
        "shutdown": summary.shutdown,
        "applied_limits": {
            "max_rps": effective.max_rps,
            "max_in_flight": options.max_in_flight,
            "max_duration_secs": effective.max_duration,
            "allow_mutations": options.allow_mutations,
            "preserve_auth": false,
        }
    })))
}

fn scrub_error_counts(
    counts: &BTreeMap<String, u64>,
    redactor: &Redactor,
) -> BTreeMap<String, u64> {
    let mut scrubbed = BTreeMap::new();
    for (msg, &count) in counts {
        *scrubbed.entry(redactor.scrub_str(msg)).or_default() += count;
    }
    scrubbed
}

fn run_entry_to_report(entry: &RunEntry, detailed: &DetailedRunSummary) -> RunReport {
    let summary = &detailed.summary;
    let duration_secs = entry.duration_secs.unwrap_or(0.0).max(0.001);
    let timestamp = format_utc_timestamp(entry.completed_at.unwrap_or_else(SystemTime::now));
    let mut environment = EnvironmentFingerprint::capture();
    environment.target_host = Some(entry.target.clone());

    let thresholds = detailed
        .threshold_outcomes
        .iter()
        .map(|o| ThresholdOutcome {
            expression: o.expression.clone(),
            passed: o.passed,
            actual: o.actual.clone(),
            message: o.message.clone(),
        })
        .collect();

    let errors = summary
        .errors
        .iter()
        .map(|e| ErrorSample {
            scenario: e.scenario.clone(),
            step: e.step.clone(),
            status: e.status,
            count: 1,
            message: e.error.clone(),
        })
        .collect();

    RunReport {
        schema_version: SCHEMA_VERSION.to_string(),
        run_id: entry.run_id.clone(),
        timestamp,
        target: entry.target.clone(),
        duration_secs,
        environment,
        generator_health: GeneratorHealth {
            dropped_iterations: summary.dropped_iterations,
            policy_throttled_total: summary.policy_throttled_total,
            ..Default::default()
        },
        summary: ReportRunSummary {
            http_reqs_total: summary.http_reqs_total,
            http_req_failed: summary.http_req_failed,
            error_rate: summary.error_rate,
            rps: summary.http_reqs_total as f64 / duration_secs,
            iterations_total: summary
                .completed_iterations
                .saturating_add(summary.interrupted_iterations),
            retries_total: summary.retries_total,
            http_req_duration_ms: LatencyStats {
                samples: detailed.service_latency.samples,
                min: detailed.service_latency.min_ms,
                mean: detailed.service_latency.mean_ms,
                p50: detailed.service_latency.p50_ms,
                p90: detailed.service_latency.p90_ms,
                p95: detailed.service_latency.p95_ms,
                p99: detailed.service_latency.p99_ms,
                max: detailed.service_latency.max_ms,
            },
            metrics: {
                let mut metrics = BTreeMap::new();
                if let Some(llm) = &summary.llm {
                    metrics.extend(loadbench_report::llm_report_metrics(llm));
                }
                if let Some(agentic) = &summary.agentic {
                    metrics.extend(loadbench_report::agentic_report_metrics(agentic));
                }
                metrics
            },
            llm_cost: summary.llm_cost.clone(),
        },
        thresholds,
        errors,
        series: Vec::new(),
        repeat_runs: Vec::new(),
        capacity: None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use loadbench_core::config::{self, EnvOptions, ProcessEnv};
    use loadbench_core::engine::{LatencyStatsMs, RunSummary, RunThresholdOutcome};
    use loadbench_core::metrics::ErrorRecord;
    use loadbench_core::safety::{EffectivePolicy, OperatorPolicy, Redactor};
    use loadbench_core::transport::{DnsMode, DnsResolver, TransportConfig};
    use std::time::UNIX_EPOCH;

    #[tokio::test]
    async fn run_entry_to_report_populates_real_latency_utc_timestamp_env_health_and_thresholds() {
        let yaml = "version: \"1\"\nkind: \"http\"\ntarget: \"https://staging.example.com?token=secret_123\"\nphases:\n  - name: \"p1\"\n    executor: \"constant-arrival-rate\"\n    rate: 10\n    duration: \"1s\"\nscenarios:\n  - name: \"s1\"\n    steps:\n      - get: \"/\"\n";
        let spec = config::validate_str_with_env(
            yaml,
            &ProcessEnv,
            EnvOptions {
                allow_unresolved_env: false,
            },
        )
        .unwrap()
        .spec
        .unwrap();
        let effective = EffectivePolicy {
            allow_hosts: vec!["staging.example.com".to_string()],
            max_rps: Some(10),
            max_in_flight: Some(2),
            max_hook_operations: None,
            cidrs: Default::default(),
            abort_on: None,
            max_duration: None,
            ..Default::default()
        };
        let dns = Arc::new(DnsResolver::new(DnsMode::Cache).unwrap());
        let redactor = Redactor::new();
        let scrubbed_target = redactor.scrub_url(&spec.target);
        let runner = Arc::new(
            ScenarioRunner::new(
                spec,
                effective.clone(),
                None,
                redactor,
                TransportConfig::default(),
                dns,
                DEFAULT_ERROR_RING_CAPACITY,
            )
            .await
            .unwrap(),
        );

        let entry = RunEntry {
            run_id: "run-mcp-1".to_string(),
            target: scrubbed_target.clone(),
            status: RunStatus::Completed,
            runner,
            effective_policy: effective,
            details: None,
            error: None,
            started_at: Instant::now(),
            completed_at: Some(UNIX_EPOCH + std::time::Duration::from_secs(1_795_843_811)),
            duration_secs: Some(2.0),
        };

        let detailed = DetailedRunSummary {
            summary: RunSummary {
                http_reqs_total: 40,
                http_req_failed: 1,
                error_rate: 0.025,
                retries_total: 2,
                policy_throttled_total: 7,
                dropped_iterations: 3,
                interrupted_iterations: 4,
                completed_iterations: 36,
                p50_service_ms: 10.0,
                p95_service_ms: 25.0,
                p99_service_ms: 40.0,
                errors: vec![ErrorRecord {
                    timestamp_ms: 100,
                    scenario: "s1".to_string(),
                    step: "step0".to_string(),
                    method: "GET".to_string(),
                    url: "https://staging.example.com".to_string(),
                    status: Some(502),
                    error: "bad gateway".to_string(),
                    request_headers: Vec::new(),
                    request_body_snippet: None,
                    response_headers: Vec::new(),
                    response_body_snippet: None,
                }],
                // M6 integration: LLM telemetry, agentic and cost summaries all reach the MCP
                // `get_results` report, like the CLI report.
                llm: Some(loadbench_core::metrics::LlmTelemetrySummary {
                    calls: 6,
                    tool_calls_total: 4,
                    tool_calls_valid: 2,
                    ..Default::default()
                }),
                agentic: Some(loadbench_core::metrics::AgenticSummary {
                    tasks_started: 3,
                    tasks_finished: 3,
                    tasks_succeeded: 3,
                    turns_total: 6,
                    ..Default::default()
                }),
                llm_cost: Some(loadbench_core::safety::LlmCostSummary {
                    estimated_cost_nano_usd: 120_000,
                    calls_settled: 6,
                    ..Default::default()
                }),
                ..Default::default()
            },
            service_latency: LatencyStatsMs {
                samples: 40,
                min_ms: 1.5,
                mean_ms: 12.25,
                p50_ms: 10.0,
                p90_ms: 21.0,
                p95_ms: 25.0,
                p99_ms: 40.0,
                p999_ms: 45.0,
                max_ms: 52.0,
            },
            co_latency: LatencyStatsMs::default(),
            scenario_stats: BTreeMap::new(),
            thresholds_passed: true,
            threshold_outcomes: vec![RunThresholdOutcome {
                expression: "http_req_duration{quantile:p90} < 30ms".to_string(),
                passed: true,
                actual: Some("21.000ms".to_string()),
                message: None,
            }],
        };

        let report = run_entry_to_report(&entry, &detailed);
        assert_eq!(report.timestamp, "2026-11-28T05:30:11Z");
        assert!(!report.target.contains("secret_123"));
        assert!(!report.environment.os.is_empty());
        assert!(!report.environment.arch.is_empty());
        assert!(report.environment.cpu_cores > 0);
        assert_eq!(
            report.environment.target_host.as_deref(),
            Some(scrubbed_target.as_str())
        );
        assert_eq!(report.generator_health.dropped_iterations, 3);
        assert_eq!(report.generator_health.policy_throttled_total, 7);
        assert_eq!(report.summary.iterations_total, 40);
        assert_eq!(report.summary.http_req_duration_ms.samples, 40);
        assert!((report.summary.http_req_duration_ms.min - 1.5).abs() < f64::EPSILON);
        assert!((report.summary.http_req_duration_ms.mean - 12.25).abs() < f64::EPSILON);
        assert!((report.summary.http_req_duration_ms.p90 - 21.0).abs() < f64::EPSILON);
        assert!((report.summary.http_req_duration_ms.max - 52.0).abs() < f64::EPSILON);
        assert_eq!(report.thresholds.len(), 1);
        assert_eq!(
            report.thresholds[0].expression,
            "http_req_duration{quantile:p90} < 30ms"
        );
        assert_eq!(report.errors.len(), 1);
        assert_eq!(report.errors[0].message, "bad gateway");
        let metrics = &report.summary.metrics;
        assert_eq!(metrics["llm_requests"].stats.mean, 6.0);
        assert_eq!(metrics["llm_tool_call_valid_rate"].stats.mean, 0.5);
        assert!(metrics.contains_key("agent_turns"), "{metrics:?}");
        assert_eq!(metrics["agent_task_success_rate"].stats.mean, 1.0);
        assert_eq!(
            report
                .summary
                .llm_cost
                .as_ref()
                .map(|c| c.estimated_cost_nano_usd),
            Some(120_000)
        );
    }

    #[tokio::test]
    async fn handle_diff_baseline_distinguishes_failed_run_from_in_progress_run() {
        let dir = std::env::temp_dir().join(format!("lb_mcp_diff_fail_{}", Uuid::new_v4()));
        std::fs::create_dir_all(&dir).unwrap();
        let baseline = RunReport {
            schema_version: SCHEMA_VERSION.to_string(),
            run_id: "base-1".to_string(),
            timestamp: "2026-11-28T00:00:00Z".to_string(),
            target: "https://staging.example.com".to_string(),
            duration_secs: 1.0,
            environment: EnvironmentFingerprint::capture(),
            generator_health: GeneratorHealth::default(),
            summary: ReportRunSummary::default(),
            thresholds: vec![],
            errors: vec![],
            series: vec![],
            repeat_runs: vec![],
            capacity: None,
        };
        std::fs::write(
            dir.join("baseline.json"),
            serde_json::to_string_pretty(&baseline).unwrap(),
        )
        .unwrap();

        let sandbox = McpSandbox::new(crate::sandbox::McpSandboxConfig {
            workspace_root: dir.clone(),
            ..Default::default()
        })
        .unwrap();
        let registry = RunRegistry::new();

        let yaml = "version: \"1\"\nkind: \"http\"\ntarget: \"https://staging.example.com\"\nphases:\n  - name: \"p1\"\n    executor: \"constant-arrival-rate\"\n    rate: 10\n    duration: \"1s\"\nscenarios:\n  - name: \"s1\"\n    steps:\n      - get: \"/\"\n";
        let spec = config::validate_str_with_env(
            yaml,
            &ProcessEnv,
            EnvOptions {
                allow_unresolved_env: false,
            },
        )
        .unwrap()
        .spec
        .unwrap();
        let effective = OperatorPolicy::default().intersect(&spec.safety);
        let dns = Arc::new(DnsResolver::new(DnsMode::Cache).unwrap());
        let runner = Arc::new(
            ScenarioRunner::new(
                spec,
                effective.clone(),
                None,
                Redactor::new(),
                TransportConfig::default(),
                dns,
                DEFAULT_ERROR_RING_CAPACITY,
            )
            .await
            .unwrap(),
        );

        {
            let mut guard = registry.entries.write().await;
            guard.insert(
                "failed-1".to_string(),
                RunEntry {
                    run_id: "failed-1".to_string(),
                    target: "https://staging.example.com".to_string(),
                    status: RunStatus::Failed,
                    runner,
                    effective_policy: effective,
                    details: None,
                    error: Some("connection refused".to_string()),
                    started_at: Instant::now(),
                    completed_at: Some(SystemTime::now()),
                    duration_secs: Some(0.1),
                },
            );
        }

        let err = dispatch_tool(
            "diff_baseline",
            Some(
                serde_json::json!({
                    "baseline_path": "baseline.json",
                    "current_run_id": "failed-1"
                })
                .as_object()
                .unwrap()
                .clone(),
            ),
            &sandbox,
            &registry,
        )
        .await
        .unwrap_err();
        assert!(err.message.contains("failed: connection refused"));
        assert!(!err.message.contains("has not completed yet"));

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn scrub_error_counts_redacts_keys_and_sums_collisions() {
        let redactor = Redactor::new();
        redactor.add_global_secret("secret_alpha_111");
        redactor.add_global_secret("secret_bravo_222");

        let counts = BTreeMap::from([
            ("TCP connect error with secret_alpha_111".to_string(), 2),
            ("TCP connect error with secret_bravo_222".to_string(), 3),
            (
                "HTTP error on https://api.example.com?token=tok_xyz".to_string(),
                1,
            ),
        ]);

        let scrubbed = scrub_error_counts(&counts, &redactor);
        assert_eq!(scrubbed.get("TCP connect error with [REDACTED]"), Some(&5));
        assert_eq!(
            scrubbed.get("HTTP error on https://api.example.com?token=[REDACTED]"),
            Some(&1)
        );
        assert_eq!(scrubbed.len(), 2);
    }
}

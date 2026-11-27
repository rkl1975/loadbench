//! MCP tool definitions, async `run_id` registry, and sandboxed tool handlers.

use std::borrow::Cow;
use std::collections::{BTreeMap, HashMap};
use std::sync::Arc;
use std::time::{Instant, SystemTime, UNIX_EPOCH};

use loadbench_core::config::ConfigError;
use loadbench_core::engine::{LiveMetricsSnapshot, RunSummary, ScenarioRunner};
use loadbench_core::metrics::DEFAULT_ERROR_RING_CAPACITY;
use loadbench_core::safety::SsrfPolicy;
use loadbench_core::transport::{
    DnsMode, DnsResolver, PoolMode, TransportConfig, TransportTimeouts,
};
use loadbench_report::{
    DEFAULT_MIN_SAMPLES, DiffOptions, EnvironmentFingerprint, GeneratorHealth, LatencyStats,
    RunReport, RunSummary as ReportRunSummary, SCHEMA_VERSION, diff_reports, render_diff_summary,
};
use rmcp::ErrorData as McpError;
use rmcp::model::{CallToolResult, ContentBlock, JsonObject, Tool};
use serde::{Deserialize, Serialize};
use tokio::sync::RwLock;
use uuid::Uuid;

use crate::sandbox::{McpSandbox, SandboxError, frame_error_records};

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
    summary: Option<RunSummary>,
    error: Option<String>,
    started_at: Instant,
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

fn validate_error_to_payload(err: SandboxError) -> serde_json::Value {
    match err {
        SandboxError::Config(ConfigError::SchemaValidation(violations)) => {
            let items: Vec<_> = violations
                .into_iter()
                .map(|v| serde_json::json!({ "path": v.instance_path, "message": v.message }))
                .collect();
            serde_json::json!({ "valid": false, "violations": items })
        }
        SandboxError::Config(ConfigError::EnvResolution(violations)) => {
            let items: Vec<_> = violations
                .into_iter()
                .map(|v| serde_json::json!({ "path": v.instance_path, "message": v.message }))
                .collect();
            serde_json::json!({ "valid": false, "violations": items })
        }
        other => serde_json::json!({
            "valid": false,
            "error": other.to_string(),
        }),
    }
}

fn handle_validate_spec(params: ValidateSpecParams, sandbox: &McpSandbox) -> CallToolResult {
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
        Err(err) => json_text_result(validate_error_to_payload(err)),
    }
}

async fn handle_run_test(
    params: RunTestParams,
    sandbox: &McpSandbox,
    registry: &RunRegistry,
) -> Result<CallToolResult, McpError> {
    let validated = match sandbox.validate_spec_yaml(&params.spec_yaml, false) {
        Ok(v) => v,
        Err(err) => {
            return Err(McpError::invalid_params(
                format!("spec rejected by MCP sandbox: {err}"),
                None,
            ));
        }
    };

    let Some(spec) = validated.validated.spec else {
        return Err(McpError::internal_error(
            "validated spec missing typed Spec",
            None,
        ));
    };
    let effective = validated.effective_policy;

    let ssrf_policy = SsrfPolicy {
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
    };

    let timeouts = match (
        spec.timeouts.connect_duration(),
        spec.timeouts.tls_duration(),
        spec.timeouts.request_duration(),
        spec.timeouts.graceful_stop_duration(),
    ) {
        (Ok(connect), Ok(tls), Ok(request), Ok(graceful_stop)) => TransportTimeouts {
            connect,
            tls,
            request,
            graceful_stop,
        },
        (Err(e), _, _, _) | (_, Err(e), _, _) | (_, _, Err(e), _) | (_, _, _, Err(e)) => {
            return Err(McpError::invalid_params(e.to_string(), None));
        }
    };

    let transport_config = TransportConfig {
        pool_mode: PoolMode::PerVu,
        timeouts,
        ..TransportConfig::default()
    };

    let dns = DnsResolver::new(DnsMode::Cache)
        .map(Arc::new)
        .map_err(|e| McpError::internal_error(format!("DNS resolver init failed: {e}"), None))?;

    let feeders = sandbox
        .open_jailed_feeders(&spec)
        .await
        .map_err(|e| McpError::invalid_params(format!("feeder open failed: {e}"), None))?;

    let redactor = sandbox.env().build_redactor();
    let target = spec.target.clone();

    let runner = ScenarioRunner::new_with_feeders(
        spec,
        effective.clone(),
        Some(ssrf_policy),
        redactor,
        transport_config,
        dns,
        DEFAULT_ERROR_RING_CAPACITY,
        feeders,
    )
    .await
    .map_err(|e| McpError::invalid_params(format!("runner init failed: {e}"), None))?;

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
                summary: None,
                error: None,
                started_at,
                duration_secs: None,
            },
        );
    }

    let reg_clone = registry.clone();
    let run_id_clone = run_id.clone();
    let runner_clone = Arc::clone(&runner);
    tokio::spawn(async move {
        let outcome = runner_clone.run(false).await;
        let elapsed = started_at.elapsed().as_secs_f64();
        let mut guard = reg_clone.entries.write().await;
        if let Some(entry) = guard.get_mut(&run_id_clone) {
            entry.duration_secs = Some(elapsed);
            match outcome {
                Ok(summary) => {
                    entry.status =
                        if entry.status == RunStatus::Stopping || summary.aborted_by_sigint {
                            RunStatus::Stopped
                        } else {
                            RunStatus::Completed
                        };
                    entry.summary = Some(summary);
                }
                Err(err) => {
                    entry.status = RunStatus::Failed;
                    entry.error = Some(err.to_string());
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
        }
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

    let Some(mut summary) = entry.summary.clone() else {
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
            let summary = entry.summary.as_ref().ok_or_else(|| {
                McpError::invalid_params(format!("run_id '{run_id}' has not completed yet"), None)
            })?;
            run_entry_to_report(entry, summary)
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

fn run_entry_to_report(entry: &RunEntry, summary: &RunSummary) -> RunReport {
    let duration_secs = entry.duration_secs.unwrap_or(0.0).max(0.001);
    let ts = SystemTime::UNIX_EPOCH
        .elapsed()
        .map(|d| d.as_secs())
        .unwrap_or(0);
    let _ = UNIX_EPOCH;
    RunReport {
        schema_version: SCHEMA_VERSION.to_string(),
        run_id: entry.run_id.clone(),
        timestamp: ts.to_string(),
        target: entry.target.clone(),
        duration_secs,
        environment: EnvironmentFingerprint::default(),
        generator_health: GeneratorHealth {
            dropped_iterations: summary.dropped_iterations,
            ..Default::default()
        },
        summary: ReportRunSummary {
            http_reqs_total: summary.http_reqs_total,
            http_req_failed: summary.http_req_failed,
            error_rate: summary.error_rate,
            rps: summary.http_reqs_total as f64 / duration_secs,
            iterations_total: summary.completed_iterations,
            retries_total: summary.retries_total,
            http_req_duration_ms: LatencyStats {
                samples: summary.http_reqs_total,
                min: summary.p50_service_ms,
                mean: summary.p50_service_ms,
                p50: summary.p50_service_ms,
                p90: summary.p95_service_ms,
                p95: summary.p95_service_ms,
                p99: summary.p99_service_ms,
                max: summary.p99_service_ms,
            },
            metrics: BTreeMap::new(),
        },
        thresholds: Vec::new(),
        errors: Vec::new(),
        series: Vec::new(),
        repeat_runs: Vec::new(),
    }
}

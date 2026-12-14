use std::sync::Arc;
use std::time::Instant;

use loadbench_core::config::{ConfigError, SpecKind};
use loadbench_core::engine::{LiveMetricsSnapshot, RunnerOptions, ScenarioRunner};
use loadbench_core::metrics::DEFAULT_ERROR_RING_CAPACITY;
use loadbench_core::safety::{Redactor, ssrf_policy_for_telemetry, ssrf_policy_from_effective};
use loadbench_core::transport::{
    DnsMode, DnsResolver, PoolMode, TransportConfig, TransportTimeouts,
};
use rmcp::ErrorData as McpError;
use rmcp::model::{CallToolResult, ContentBlock, JsonObject};
use serde::Deserialize;
use uuid::Uuid;

use super::handlers_analysis::{handle_diff_baseline, handle_find_limit, handle_replay};
use super::registry::{RunEntry, RunRegistry, RunStatus, is_terminal_status, spawn_run_supervisor};
use super::schemas::{
    RunIdParams, RunTestParams, ScaleLoadParams, StopTestParams, ToolName, ValidateSpecParams,
};
use crate::sandbox::{McpRunBudget, McpSandbox, SandboxError, frame_error_records};

/// Dispatch an MCP `call_tool` request against `sandbox` and `registry`.
pub async fn dispatch_tool(
    name: &str,
    arguments: Option<JsonObject>,
    sandbox: &McpSandbox,
    registry: &RunRegistry,
) -> Result<CallToolResult, McpError> {
    let tool = ToolName::parse(name)
        .ok_or_else(|| McpError::invalid_params(format!("unknown tool: {name}"), None))?;
    let args = serde_json::Value::Object(arguments.unwrap_or_default());
    match tool {
        ToolName::ValidateSpec => Ok(handle_validate_spec(parse_params(args)?, sandbox)),
        ToolName::RunTest => handle_run_test(parse_params(args)?, sandbox, registry).await,
        ToolName::GetLiveMetrics => handle_get_live_metrics(parse_params(args)?, registry).await,
        ToolName::GetResults => handle_get_results(parse_params(args)?, registry).await,
        ToolName::ScaleLoad => handle_scale_load(parse_params(args)?, sandbox, registry).await,
        ToolName::StopTest => handle_stop_test(parse_params(args)?, registry).await,
        ToolName::DiffBaseline => {
            handle_diff_baseline(parse_params(args)?, sandbox, registry).await
        }
        ToolName::FindLimit => handle_find_limit(parse_params(args)?, sandbox).await,
        ToolName::Replay => handle_replay(parse_params(args)?, sandbox).await,
    }
}

fn parse_params<T: for<'de> Deserialize<'de>>(value: serde_json::Value) -> Result<T, McpError> {
    serde_json::from_value(value)
        .map_err(|err| McpError::invalid_params(format!("invalid arguments: {err}"), None))
}

pub(super) fn json_text_result(payload: serde_json::Value) -> CallToolResult {
    CallToolResult::success(vec![ContentBlock::text(payload.to_string())])
}

pub(super) fn transport_timeouts(
    timeouts: &loadbench_core::config::Timeouts,
    redactor: &Redactor,
) -> Result<TransportTimeouts, McpError> {
    TransportTimeouts::try_from(timeouts)
        .map_err(|e| McpError::invalid_params(redactor.scrub_str(&e.to_string()), None))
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

pub(super) fn handle_validate_spec(
    params: ValidateSpecParams,
    sandbox: &McpSandbox,
) -> CallToolResult {
    let redactor = sandbox.env().build_redactor();
    match sandbox.validate_spec_yaml(&params.spec_yaml, params.allow_unresolved_env) {
        Ok(res) => json_text_result(serde_json::json!({
            "valid": true,
            "violations": [],
            "effective_policy": {
                "allow_hosts": res.effective_policy.allow_hosts,
                "deny_all_hosts": res.effective_policy.deny_all_hosts,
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

pub(super) async fn handle_run_test(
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

    let ssrf_policy = ssrf_policy_from_effective(&effective);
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
                runner: Some(Arc::clone(&runner)),
                final_live_metrics: None,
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
    let runner_handle = tokio::spawn(async move {
        let outcome = runner_clone.run_with_details(false).await;
        // Settle the session LLM budget with this run's actual spend (refunding the rest).
        drop(llm_budget);
        outcome
    });
    spawn_run_supervisor(
        reg_clone,
        run_id_clone,
        runner,
        started_at,
        redactor_clone,
        runner_handle,
    );

    Ok(json_text_result(serde_json::json!({
        "run_id": run_id,
        "status": RunStatus::Running,
        "target": target,
        "effective_policy": {
            "allow_hosts": effective.allow_hosts,
            "deny_all_hosts": effective.deny_all_hosts,
            "max_rps": effective.max_rps,
            "max_in_flight": effective.max_in_flight,
            "max_estimated_cost_nano_usd": effective.max_estimated_cost_usd,
        },
        "llm_budget_nano_usd": llm_budget_nano_usd,
    })))
}

pub(super) async fn handle_get_live_metrics(
    params: RunIdParams,
    registry: &RunRegistry,
) -> Result<CallToolResult, McpError> {
    let (status, target, elapsed, snapshot) = {
        let guard = registry.entries.read().await;
        let entry = guard.get(&params.run_id).ok_or_else(|| {
            McpError::invalid_params(format!("unknown run_id: {}", params.run_id), None)
        })?;
        let snap: LiveMetricsSnapshot = if let Some(runner) = &entry.runner {
            runner.live_metrics()
        } else if let Some(snap) = &entry.final_live_metrics {
            snap.clone()
        } else {
            LiveMetricsSnapshot::default()
        };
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

pub(super) async fn handle_get_results(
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

pub(super) async fn handle_scale_load(
    params: ScaleLoadParams,
    sandbox: &McpSandbox,
    registry: &RunRegistry,
) -> Result<CallToolResult, McpError> {
    let (status, clamped, runner) = {
        let guard = registry.entries.read().await;
        let entry = guard.get(&params.run_id).ok_or_else(|| {
            McpError::invalid_params(format!("unknown run_id: {}", params.run_id), None)
        })?;
        if is_terminal_status(entry.status) {
            return Err(McpError::invalid_params(
                format!(
                    "cannot scale_load on run_id '{}' in state {:?}",
                    params.run_id, entry.status
                ),
                None,
            ));
        }
        let runner = entry.runner.as_ref().map(Arc::clone).ok_or_else(|| {
            McpError::invalid_params(
                format!("run_id '{}' has no active runner", params.run_id),
                None,
            )
        })?;
        let clamped = sandbox.clamp_rate(&entry.effective_policy, params.rate);
        (entry.status, clamped, runner)
    };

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

pub(super) async fn handle_stop_test(
    params: StopTestParams,
    registry: &RunRegistry,
) -> Result<CallToolResult, McpError> {
    let (status, runner) = {
        let mut guard = registry.entries.write().await;
        let entry = guard.get_mut(&params.run_id).ok_or_else(|| {
            McpError::invalid_params(format!("unknown run_id: {}", params.run_id), None)
        })?;
        if is_terminal_status(entry.status) {
            return Ok(json_text_result(serde_json::json!({
                "run_id": params.run_id,
                "status": entry.status,
                "hard": params.hard,
            })));
        }
        if entry.status == RunStatus::Running {
            entry.status = RunStatus::Stopping;
        }
        (entry.status, entry.runner.as_ref().map(Arc::clone))
    };

    if let Some(runner) = runner {
        if params.hard {
            runner.shutdown_signal().trigger_hard_stop();
        } else {
            runner.shutdown_signal().trigger_graceful_stop();
        }
    }

    Ok(json_text_result(serde_json::json!({
        "run_id": params.run_id,
        "status": status,
        "hard": params.hard,
    })))
}

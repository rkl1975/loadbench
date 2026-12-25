use std::sync::Arc;
use std::time::Instant;

use loadbench_core::config::SpecKind;
use loadbench_core::engine::{RunnerOptions, ScenarioRunner};
use loadbench_core::metrics::DEFAULT_ERROR_RING_CAPACITY;
use loadbench_core::safety::{ssrf_policy_for_telemetry, ssrf_policy_from_effective};
use loadbench_core::transport::{DnsMode, DnsResolver, PoolMode, TransportConfig};
use rmcp::ErrorData as McpError;
use rmcp::model::CallToolResult;
use uuid::Uuid;

use super::dispatch::{json_text_result, transport_timeouts};
use super::registry::{RunEntry, RunRegistry, RunStatus, spawn_run_supervisor};
use super::schemas::RunTestParams;
use crate::sandbox::{McpRunBudget, McpSandbox};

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

use std::sync::Arc;
use std::time::Duration;

use loadbench_core::config::{Spec, SpecKind, parse_duration};
use loadbench_core::engine::find_limit::{
    FindLimitConfig, FindLimitError, RunnerFuture, RunnerProbeExecutor, run_find_limit,
};
use loadbench_core::engine::{RunnerOptions, ScenarioRunner};
use loadbench_core::metrics::DEFAULT_ERROR_RING_CAPACITY;
use loadbench_core::safety::{
    Redactor, SsrfPolicy, ssrf_policy_for_telemetry, ssrf_policy_from_effective,
};
use loadbench_core::transport::{DnsMode, DnsResolver, PoolMode, TransportConfig};
use loadbench_report::CapacityStopReason;
use loadbench_report::capacity::build_capacity_report;
use rmcp::ErrorData as McpError;
use rmcp::model::CallToolResult;

use super::dispatch::{json_text_result, transport_timeouts};
use super::schemas::FindLimitParams;
use crate::sandbox::McpSandbox;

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
pub(super) async fn handle_find_limit(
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

    let ssrf_policy = ssrf_policy_from_effective(&effective);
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

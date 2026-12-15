use std::collections::BTreeMap;
use std::sync::Arc;
use std::time::{Duration, SystemTime};

use loadbench_core::config::{Spec, SpecKind, parse_duration};
use loadbench_core::engine::find_limit::{
    FindLimitConfig, FindLimitError, RunnerFuture, RunnerProbeExecutor, run_find_limit,
};
use loadbench_core::engine::{DetailedRunSummary, RunnerOptions, ScenarioRunner};
use loadbench_core::metrics::DEFAULT_ERROR_RING_CAPACITY;
use loadbench_core::safety::{
    Redactor, SsrfPolicy, ssrf_policy_for_telemetry, ssrf_policy_from_effective,
};
use loadbench_core::transport::{
    DnsMode, DnsResolver, PoolMode, ShutdownController, TransportConfig, TransportPool,
};
use loadbench_importers::replay_runner::{
    DEFAULT_MAX_IN_FLIGHT, ReplayError, ReplayOptions, run_replay_file,
};
use loadbench_report::capacity::build_capacity_report;
use loadbench_report::{
    CapacityStopReason, DEFAULT_MIN_SAMPLES, DiffOptions, RunReport, RunReportMetadata,
    build_run_report_from_details, diff_reports, format_utc_timestamp, render_diff_summary,
};
use rmcp::ErrorData as McpError;
use rmcp::model::CallToolResult;

use super::handlers_run::{json_text_result, transport_timeouts};
use super::registry::{RunEntry, RunRegistry, RunStatus};
use super::schemas::{DiffBaselineParams, FindLimitParams, ReplayParams};
use crate::sandbox::McpSandbox;

pub(super) async fn handle_diff_baseline(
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

pub(super) async fn handle_replay(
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
    let ssrf_policy = ssrf_policy_from_effective(&effective);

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
        &redactor,
    )
    .await;
    if let Some(task) = deadline_task {
        task.abort();
    }
    let summary = result.map_err(|e| {
        let msg = redactor.scrub_str(&format!("replay failed: {e}"));
        match e {
            ReplayError::Internal(_) => McpError::internal_error(msg, None),
            ReplayError::InvalidOptions(_) | ReplayError::Source { .. } => {
                McpError::invalid_params(msg, None)
            }
        }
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
        "latency_p50_ms": summary.latency.p50_ms,
        "latency_p99_ms": summary.latency.p99_ms,
        "task_panics": summary.task_panics,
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

pub(super) fn scrub_error_counts(
    counts: &BTreeMap<String, u64>,
    redactor: &Redactor,
) -> BTreeMap<String, u64> {
    let mut scrubbed = BTreeMap::new();
    for (msg, &count) in counts {
        *scrubbed.entry(redactor.scrub_str(msg)).or_default() += count;
    }
    scrubbed
}

pub(super) fn run_entry_to_report(entry: &RunEntry, detailed: &DetailedRunSummary) -> RunReport {
    let duration_secs = entry.duration_secs.unwrap_or(0.0).max(0.001);
    let timestamp = format_utc_timestamp(entry.completed_at.unwrap_or_else(SystemTime::now));
    build_run_report_from_details(
        RunReportMetadata {
            run_id: entry.run_id.clone(),
            timestamp,
            target: entry.target.clone(),
            duration_secs,
        },
        detailed,
    )
}

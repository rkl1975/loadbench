use std::collections::BTreeMap;
use std::sync::Arc;
use std::time::Duration;

use loadbench_core::safety::{Redactor, ssrf_policy_from_effective};
use loadbench_core::transport::{
    DnsMode, DnsResolver, PoolMode, ShutdownController, TransportConfig, TransportPool,
};
use loadbench_importers::replay_runner::{
    DEFAULT_MAX_IN_FLIGHT, ReplayError, ReplayOptions, run_replay_file,
};
use rmcp::ErrorData as McpError;
use rmcp::model::CallToolResult;

use super::dispatch::{json_text_result, transport_timeouts};
use super::schemas::ReplayParams;
use crate::sandbox::{McpSandbox, frame_untrusted_error};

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
        usize::try_from(n).unwrap_or(usize::MAX).min(4096)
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

    let safe_target = redactor.scrub_str(&redactor.scrub_url(&params.target));
    let framed_error_counts: BTreeMap<String, u64> =
        scrub_error_counts(&summary.error_counts, &redactor)
            .into_iter()
            .map(|(k, v)| {
                (
                    frame_untrusted_error(&k, "replay_transport_error", &safe_target),
                    v,
                )
            })
            .collect();
    let framed_read_error = summary
        .read_error
        .as_deref()
        .map(|e| frame_untrusted_error(&redactor.scrub_str(e), "replay_read_error", &safe_target));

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
        "error_counts": framed_error_counts,
        "dispatch_lag_p99_ms": summary.dispatch_lag_p99_ms,
        "dispatch_lag_max_ms": summary.dispatch_lag_max_ms,
        "records_read": summary.reader.records_read,
        "truncated": summary.reader.truncated,
        "read_error": framed_read_error,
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

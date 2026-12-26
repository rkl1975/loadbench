use std::sync::Arc;

use loadbench_core::engine::LiveMetricsSnapshot;
use rmcp::ErrorData as McpError;
use rmcp::model::CallToolResult;

use super::dispatch::json_text_result;
use super::registry::{RunRegistry, RunStatus, is_terminal_status};
use super::schemas::{RunIdParams, ScaleLoadParams, StopTestParams};
use crate::sandbox::{McpSandbox, frame_error_records, frame_untrusted_error};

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
        let safe_target = loadbench_core::safety::Redactor::new().scrub_url(&entry.target);
        let framed = frame_untrusted_error(err, "runner_error", &safe_target);
        return Ok(json_text_result(serde_json::json!({
            "run_id": entry.run_id,
            "target": entry.target,
            "status": entry.status,
            "error": framed,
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

use std::time::SystemTime;

use loadbench_core::engine::DetailedRunSummary;
use loadbench_report::{
    DEFAULT_MIN_SAMPLES, DiffOptions, RunReport, RunReportMetadata, build_run_report_from_details,
    diff_reports, format_utc_timestamp, render_diff_summary,
};
use rmcp::ErrorData as McpError;
use rmcp::model::CallToolResult;

use super::dispatch::json_text_result;
use super::registry::{RunEntry, RunRegistry, RunStatus};
use super::schemas::DiffBaselineParams;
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

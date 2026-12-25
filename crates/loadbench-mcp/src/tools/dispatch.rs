use loadbench_core::safety::Redactor;
use loadbench_core::transport::TransportTimeouts;
use rmcp::ErrorData as McpError;
use rmcp::model::{CallToolResult, ContentBlock, JsonObject};
use serde::Deserialize;

use super::control::{
    handle_get_live_metrics, handle_get_results, handle_scale_load, handle_stop_test,
};
use super::diff::handle_diff_baseline;
use super::find_limit::handle_find_limit;
use super::registry::RunRegistry;
use super::replay::handle_replay;
use super::run::handle_run_test;
use super::schemas::ToolName;
use super::validate::handle_validate_spec;
use crate::sandbox::McpSandbox;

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

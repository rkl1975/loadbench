//! Streamable-HTTP MCP `agentic_loop` tool handler over [`McpClient`].

use serde_json::Value;

use super::super::agentic::ToolOutput;
use super::dispatch::{check_payload_size, error_output, header_map, parse_arguments, timeout_of};
use crate::config::tool_handlers::{ToolJsonTemplate, ToolTemplateError};
use crate::config::{ConfigError, McpToolHandlerConfig};
use crate::protocols::ProtocolConnector;
use crate::protocols::mcp_client::McpClient;

#[derive(Debug)]
pub(super) struct McpHandler {
    /// MCP tool name; `None` calls the tool the model named.
    tool: Option<String>,
    json: Option<ToolJsonTemplate>,
    client: McpClient,
}

impl McpHandler {
    pub(super) fn compile(cfg: &McpToolHandlerConfig, path: &str) -> Result<Self, ConfigError> {
        let invalid = |suffix: &str, message: String| ConfigError::SemanticValidation {
            instance_path: format!("{path}{suffix}"),
            message,
        };
        // Re-checked here because `${ENV}` URLs are only validated once resolved.
        crate::config::tool_handlers::validate_static_mcp_url(&cfg.url)
            .map_err(|m| invalid("/url", m))?;
        let client = McpClient::new(
            &cfg.url,
            header_map(&cfg.headers, &format!("{path}/headers"))?,
            timeout_of(cfg.timeout.as_deref(), &format!("{path}/timeout"))?,
        )
        .map_err(|e| invalid("/url", e.to_string()))?;
        Ok(Self {
            tool: cfg.tool.clone(),
            json: cfg.json.as_ref().map(ToolJsonTemplate::compile),
            client,
        })
    }

    pub(super) async fn call(
        &self,
        connector: &ProtocolConnector,
        vu_id: u64,
        called: &str,
        arguments: &str,
        max_result_bytes: usize,
        redactor: Option<&crate::safety::Redactor>,
    ) -> ToolOutput {
        let args = match parse_arguments(arguments) {
            Ok(a) => a,
            Err(e) => return error_output(e),
        };
        let payload = match &self.json {
            Some(t) => match t.render(args.as_ref()) {
                Ok(v) => v,
                Err(e) => return error_output(e),
            },
            None => match args {
                Some(map) => Value::Object(map),
                None => return error_output(ToolTemplateError::ArgumentsNotObject),
            },
        };
        if let Err(out) = check_payload_size(&payload) {
            return out;
        }
        let name = self.tool.as_deref().unwrap_or(called);
        // A model-named tool (wildcard / no fixed `tool`) is forwarded to the MCP server only if
        // it is a well-formed MCP tool name; never echo arbitrary model output as the method.
        if self.tool.is_none() && !crate::config::tool_handlers::valid_mcp_tool_name(name) {
            return error_output(format!(
                "model-requested tool name is not a valid MCP tool name (^[A-Za-z0-9_.-]{{1,{}}}$)",
                crate::config::tool_handlers::MAX_MCP_TOOL_NAME_LEN
            ));
        }
        match self
            .client
            .call_tool_redacted(connector, vu_id, name, payload, max_result_bytes, redactor)
            .await
        {
            Ok(result) => ToolOutput {
                content: result.content,
                is_error: result.is_error,
            },
            Err(e) => error_output(format!("mcp tool call failed: {e}")),
        }
    }
}

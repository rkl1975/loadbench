//! Unary gRPC `agentic_loop` tool handler over [`DynamicGrpcClient`].

use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, OnceLock};
use std::time::Duration;

use http::{HeaderMap, Uri};
use prost_reflect::DescriptorPool;
use serde_json::{Value, json};

use super::super::agentic::ToolOutput;
use super::dispatch::{check_payload_size, error_output, header_map, parse_arguments, timeout_of};
use crate::config::tool_handlers::{ToolJsonTemplate, ToolTemplateError, parse_static_grpc_target};
use crate::config::{ConfigError, GrpcToolHandlerConfig};
use crate::protocols::{
    DynamicGrpcClient, ProtocolConnector, ProtocolError, resolve_method_in_pool,
};
use crate::util::text::truncate_string_in_place;

pub(super) struct GrpcHandler {
    target: Uri,
    pub(super) method: String,
    metadata: HeaderMap,
    json: Option<ToolJsonTemplate>,
    timeout: Option<Duration>,
    /// Descriptors from the spec-level `grpc` block (`proto_files` / `descriptor_set`).
    pub(super) pool: OnceLock<DescriptorPool>,
    /// Discover descriptors from the tool server via reflection when no pool is installed.
    pub(super) reflection: AtomicBool,
    client: tokio::sync::Mutex<Option<DynamicGrpcClient>>,
}

impl std::fmt::Debug for GrpcHandler {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("GrpcHandler")
            .field("target", &self.target)
            .field("method", &self.method)
            .field("timeout", &self.timeout)
            .field("reflection", &self.reflection)
            .finish_non_exhaustive()
    }
}

impl GrpcHandler {
    pub(super) fn compile(cfg: &GrpcToolHandlerConfig, path: &str) -> Result<Self, ConfigError> {
        let target = parse_static_grpc_target(&cfg.target).map_err(|message| {
            ConfigError::SemanticValidation {
                instance_path: format!("{path}/target"),
                message,
            }
        })?;
        Ok(Self {
            target,
            method: cfg.method.trim_start_matches('/').to_string(),
            metadata: header_map(&cfg.metadata, &format!("{path}/metadata"))?,
            json: cfg.json.as_ref().map(ToolJsonTemplate::compile),
            timeout: timeout_of(cfg.timeout.as_deref(), &format!("{path}/timeout"))?,
            pool: OnceLock::new(),
            reflection: AtomicBool::new(false),
            client: tokio::sync::Mutex::new(None),
        })
    }

    pub(super) fn check_unary(pool: &DescriptorPool, method: &str) -> Result<(), ProtocolError> {
        let desc = resolve_method_in_pool(pool, method)?;
        if desc.is_client_streaming() || desc.is_server_streaming() {
            return Err(ProtocolError::Proto(format!(
                "gRPC tool method '{method}' must be unary"
            )));
        }
        Ok(())
    }

    async fn client(
        &self,
        connector: &Arc<ProtocolConnector>,
        vu_id: u64,
    ) -> Result<DynamicGrpcClient, ProtocolError> {
        let mut guard = self.client.lock().await;
        if let Some(client) = guard.as_ref() {
            return Ok(client.clone());
        }
        let client = if let Some(pool) = self.pool.get() {
            DynamicGrpcClient::connect(Arc::clone(connector), &self.target, pool.clone(), vu_id)
                .await?
        } else if self.reflection.load(Ordering::Relaxed) {
            let client = DynamicGrpcClient::connect_with_reflection(
                Arc::clone(connector),
                &self.target,
                &[],
                vu_id,
            )
            .await?;
            Self::check_unary(client.descriptor_pool(), &self.method)?;
            client
        } else {
            return Err(ProtocolError::Proto(
                "gRPC tool descriptors are not loaded (set grpc.proto_files, grpc.descriptor_set or grpc.reflection)".to_string(),
            ));
        };
        *guard = Some(client.clone());
        Ok(client)
    }

    pub(super) async fn call(
        &self,
        connector: &Arc<ProtocolConnector>,
        vu_id: u64,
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
        let limit = self.timeout.unwrap_or_else(|| connector.timeouts().request);
        let call = async {
            let client = self.client(connector, vu_id).await?;
            client
                .unary_json_outcome(&self.method, &payload, Some(&self.metadata))
                .await
        };
        let outcome = match tokio::time::timeout(limit, call).await {
            Ok(Ok(o)) => o,
            Ok(Err(e)) => {
                // Reconnect on the next call (the channel may be broken).
                *self.client.lock().await = None;
                return error_output(format!("grpc tool call failed: {e}"));
            }
            Err(_) => {
                return error_output(format!(
                    "grpc tool call timed out after {}ms",
                    limit.as_millis()
                ));
            }
        };
        if outcome.status_code != 0 {
            let mut content = json!({
                "error": outcome.status_message,
                "grpc_status": outcome.status_code,
            })
            .to_string();
            if let Some(r) = redactor {
                content = r.scrub_str(&content);
            }
            return ToolOutput {
                content,
                is_error: true,
            };
        }
        let mut content = outcome
            .response_json
            .map_or_else(|| "{}".to_string(), |v| v.to_string());
        if let Some(r) = redactor {
            content = r.scrub_str(&content);
        }
        truncate_string_in_place(&mut content, max_result_bytes);
        ToolOutput {
            content,
            is_error: false,
        }
    }
}

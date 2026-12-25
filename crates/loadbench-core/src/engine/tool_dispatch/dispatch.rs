//! Compiled tool-handler registry, dispatcher, and shared argument/header/payload helpers.

use std::collections::BTreeMap;
use std::sync::Arc;
use std::sync::atomic::Ordering;
use std::time::Duration;

use http::{HeaderMap, HeaderName, HeaderValue};
use prost_reflect::DescriptorPool;
use serde_json::{Map, Value, json};

use super::super::agentic::{ToolExecutor, ToolFuture, ToolInvocation, ToolOutput};
use super::grpc::GrpcHandler;
use super::http::HttpHandler;
use super::mcp::McpHandler;
use super::mock::MockHandler;
use crate::config::tool_handlers::ToolTemplateError;
use crate::config::{
    AgenticLoopConfig, ConfigError, MAX_TOOL_PAYLOAD_BYTES, TOOL_HANDLER_WILDCARD,
    ToolHandlerConfig, parse_duration,
};
use crate::protocols::{ProtocolConnector, ProtocolError};

pub(super) fn error_output(message: impl std::fmt::Display) -> ToolOutput {
    ToolOutput {
        content: json!({ "error": message.to_string() }).to_string(),
        is_error: true,
    }
}

/// `Err` when `payload` serializes to more than [`MAX_TOOL_PAYLOAD_BYTES`] (review round 2: the
/// gRPC / MCP request payload gets the same cap as the HTTP body). Serialization stops as soon
/// as the cap is crossed, so an oversized payload is never fully materialized as text.
pub(super) fn check_payload_size(payload: &Value) -> Result<(), ToolOutput> {
    struct Counter {
        written: usize,
        limit: usize,
    }
    impl std::io::Write for Counter {
        fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
            self.written = self.written.saturating_add(buf.len());
            if self.written > self.limit {
                return Err(std::io::Error::other("tool payload too large"));
            }
            Ok(buf.len())
        }
        fn flush(&mut self) -> std::io::Result<()> {
            Ok(())
        }
    }
    let limit = MAX_TOOL_PAYLOAD_BYTES as usize;
    let mut counter = Counter { written: 0, limit };
    if serde_json::to_writer(&mut counter, payload).is_err() || counter.written > limit {
        return Err(error_output(ToolTemplateError::TooLarge {
            what: "request body",
            limit,
        }));
    }
    Ok(())
}

pub(super) fn result_text(value: &Value) -> String {
    match value {
        Value::String(s) => s.clone(),
        other => other.to_string(),
    }
}

/// Parse tool-call argument text (empty means `{}`); `None` when it is not a JSON object.
pub(super) fn parse_arguments(raw: &str) -> Result<Option<Map<String, Value>>, String> {
    if raw.trim().is_empty() {
        return Ok(Some(Map::new()));
    }
    match serde_json::from_str::<Value>(raw) {
        Ok(Value::Object(map)) => Ok(Some(map)),
        Ok(_) => Ok(None),
        Err(e) => Err(format!("tool arguments are not valid JSON: {e}")),
    }
}

pub(super) fn header_map(
    entries: &BTreeMap<String, String>,
    path: &str,
) -> Result<HeaderMap, ConfigError> {
    let mut out = HeaderMap::with_capacity(entries.len());
    for (k, v) in entries {
        let name = HeaderName::from_bytes(k.to_ascii_lowercase().as_bytes());
        let value = HeaderValue::from_str(v);
        match (name, value) {
            (Ok(name), Ok(value)) => {
                out.append(name, value);
            }
            _ => {
                return Err(ConfigError::SemanticValidation {
                    instance_path: format!("{path}/{k}"),
                    message: format!("invalid tool handler header '{k}'"),
                });
            }
        }
    }
    Ok(out)
}

pub(super) fn timeout_of(raw: Option<&str>, path: &str) -> Result<Option<Duration>, ConfigError> {
    raw.map(|r| parse_duration(r, path)).transpose()
}

#[derive(Debug)]
pub(super) enum CompiledToolHandler {
    Mock(MockHandler),
    Http(HttpHandler),
    Grpc(GrpcHandler),
    Mcp(McpHandler),
}

/// Compiled `sse.agentic_loop.tool_handlers` of one step (shared by every VU).
#[derive(Debug)]
pub struct CompiledToolHandlers {
    handlers: BTreeMap<String, CompiledToolHandler>,
    max_result_bytes: usize,
}

impl CompiledToolHandlers {
    /// Compile the handlers of a validated `agentic_loop` block; `None` when it has none (the
    /// loop then answers with deterministic placeholders).
    pub fn compile(cfg: &AgenticLoopConfig, base: &str) -> Result<Option<Self>, ConfigError> {
        if cfg.tool_handlers.is_empty() {
            return Ok(None);
        }
        let mut handlers = BTreeMap::new();
        for (name, handler) in &cfg.tool_handlers {
            let path = format!("{base}/tool_handlers/{name}");
            handlers.insert(name.clone(), Self::compile_one(name, handler, &path)?);
        }
        Ok(Some(Self {
            handlers,
            max_result_bytes: cfg.tool_result_bytes() as usize,
        }))
    }

    fn compile_one(
        name: &str,
        cfg: &ToolHandlerConfig,
        path: &str,
    ) -> Result<CompiledToolHandler, ConfigError> {
        if cfg.stdio.is_some() {
            return Err(ConfigError::SemanticValidation {
                instance_path: format!("{path}/stdio"),
                message: "stdio tool handlers are forbidden".to_string(),
            });
        }
        match (&cfg.mock, &cfg.http, &cfg.grpc, &cfg.mcp) {
            (Some(m), None, None, None) => Ok(CompiledToolHandler::Mock(MockHandler::compile(
                name,
                m,
                &format!("{path}/mock"),
            )?)),
            (None, Some(h), None, None) => Ok(CompiledToolHandler::Http(HttpHandler::compile(
                h,
                &format!("{path}/http"),
            )?)),
            (None, None, Some(g), None) => Ok(CompiledToolHandler::Grpc(GrpcHandler::compile(
                g,
                &format!("{path}/grpc"),
            )?)),
            (None, None, None, Some(m)) => Ok(CompiledToolHandler::Mcp(McpHandler::compile(
                m,
                &format!("{path}/mcp"),
            )?)),
            _ => Err(ConfigError::SemanticValidation {
                instance_path: path.to_string(),
                message: format!(
                    "tool handler '{name}' must set exactly one of mock, http, grpc or mcp"
                ),
            }),
        }
    }

    /// `true` when any handler is a gRPC tool.
    #[must_use]
    pub fn has_grpc(&self) -> bool {
        self.handlers
            .values()
            .any(|h| matches!(h, CompiledToolHandler::Grpc(_)))
    }

    /// Install the spec-level gRPC descriptors (`pool`) and/or enable server reflection for every
    /// gRPC tool, checking that each method exists and is unary when a pool is given.
    pub fn install_grpc_descriptors(
        &self,
        pool: Option<&DescriptorPool>,
        reflection: bool,
    ) -> Result<(), ProtocolError> {
        for handler in self.handlers.values() {
            let CompiledToolHandler::Grpc(g) = handler else {
                continue;
            };
            if let Some(pool) = pool {
                GrpcHandler::check_unary(pool, &g.method)?;
                let _ = g.pool.set(pool.clone());
            }
            g.reflection.store(reflection, Ordering::Relaxed);
        }
        Ok(())
    }

    pub(super) fn handler_for(&self, name: &str) -> Option<&CompiledToolHandler> {
        self.handlers
            .get(name)
            .or_else(|| self.handlers.get(TOOL_HANDLER_WILDCARD))
    }

    /// Effective result cap (`max_tool_result_bytes`).
    #[must_use]
    pub const fn max_result_bytes(&self) -> usize {
        self.max_result_bytes
    }
}

/// Per-task [`ToolExecutor`] routing every call to its configured handler.
pub struct ToolDispatcher<'a> {
    pub handlers: &'a CompiledToolHandlers,
    /// The run's SSRF-pinned connector (`EffectivePolicy`).
    pub connector: &'a Arc<ProtocolConnector>,
    pub vu_id: u64,
    /// Optional secret-value redactor applied to every `ToolOutput.content` before returning.
    pub redactor: Option<&'a crate::safety::Redactor>,
}

impl ToolDispatcher<'_> {
    async fn dispatch(&self, call: ToolInvocation<'_>) -> ToolOutput {
        let cap = self.handlers.max_result_bytes;
        let mut out = match self.handlers.handler_for(call.name) {
            None => error_output(format!("no tool_handlers entry for tool '{}'", call.name)),
            Some(CompiledToolHandler::Mock(m)) => m.call(self.vu_id).await,
            Some(CompiledToolHandler::Http(h)) => {
                h.call(self.connector, call.arguments, cap, self.redactor)
                    .await
            }
            Some(CompiledToolHandler::Grpc(g)) => {
                g.call(
                    self.connector,
                    self.vu_id,
                    call.arguments,
                    cap,
                    self.redactor,
                )
                .await
            }
            Some(CompiledToolHandler::Mcp(m)) => {
                m.call(
                    self.connector,
                    self.vu_id,
                    call.name,
                    call.arguments,
                    cap,
                    self.redactor,
                )
                .await
            }
        };
        if let Some(redactor) = self.redactor {
            out.content = redactor.scrub_str(&out.content);
        }
        out
    }
}

impl ToolExecutor for ToolDispatcher<'_> {
    fn execute<'a>(&'a self, call: ToolInvocation<'a>) -> ToolFuture<'a> {
        Box::pin(self.dispatch(call))
    }
}

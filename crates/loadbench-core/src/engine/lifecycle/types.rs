//! Core compiled step, check, extractor, and error types for workload lifecycle execution.

use std::sync::Arc;
use std::time::Duration;

use arc_swap::ArcSwap;
use bytes::Bytes;
use http::Method;
use serde_json::Value;
use serde_json_path::JsonPath;
use thiserror::Error;

use crate::config::checks::{CheckFailure, CompiledJsonPathCheck};
use crate::config::{ConfigError, GrpcMode, SpecKind};
use crate::feeders::template::{CompiledTemplate, TemplateContext, TemplateError};
use crate::transport::TransportError;

/// Shared lock-free variable map updated by `setup` and background `auth` refreshes.
pub type SharedVars = Arc<ArcSwap<TemplateContext>>;

/// Errors raised during `setup`, `auth`, or step compilation/execution.
#[derive(Debug, Error)]
pub enum LifecycleError {
    #[error("configuration error in lifecycle step: {0}")]
    Config(#[from] ConfigError),
    #[error("template error in '{field}': {source}")]
    Template {
        field: String,
        #[source]
        source: TemplateError,
    },
    #[error("invalid HTTP method '{method}': {detail}")]
    InvalidMethod { method: String, detail: String },
    #[error("invalid target URI '{uri}': {detail}")]
    InvalidUri { uri: String, detail: String },
    #[error("invalid HTTP header '{name}': {detail}")]
    InvalidHeader { name: String, detail: String },
    #[error("invalid rendered JSON payload in '{field}': {detail}")]
    InvalidJsonPayload { field: String, detail: String },
    #[error("invalid rendered base64 payload in '{field}': {detail}")]
    InvalidBase64 { field: String, detail: String },
    #[error("transport error in step '{step}': {source}")]
    Transport {
        step: String,
        #[source]
        source: TransportError,
    },
    #[error("step '{step}' failed HTTP status {status}")]
    HttpStatus { step: String, status: u16 },
    #[error("step '{step}' check failed: {source}")]
    Check {
        step: String,
        #[source]
        source: CheckFailure,
    },
    #[error("step '{step}' failed to extract '{var}': {reason}")]
    Extract {
        step: String,
        var: String,
        reason: String,
    },
    /// OAuth2 / JWT token acquisition failure (message never contains secrets).
    #[error("auth {strategy} failed: {detail}")]
    Auth { strategy: String, detail: String },
}

/// Pre-compiled extractor for a scenario/lifecycle step.
#[derive(Debug, Clone)]
pub struct CompiledExtractor {
    pub name: String,
    pub source: CompiledExtractSource,
    pub secret: bool,
}

/// Pre-compiled source of an extracted variable.
#[derive(Debug, Clone)]
pub enum CompiledExtractSource {
    JsonPath {
        expr: String,
        path: JsonPath,
    },
    /// Lower-cased HTTP response header or gRPC metadata key.
    Header(String),
}

/// Pre-compiled check for a scenario/lifecycle step.
#[derive(Debug, Clone)]
pub struct CompiledCheck {
    pub status: Option<u16>,
    pub grpc_status: Option<u16>,
    pub min_events: Option<usize>,
    pub max_events: Option<usize>,
    pub min_messages: Option<usize>,
    pub max_messages: Option<usize>,
    pub graphql_no_errors: bool,
    pub jsonpath: Option<CompiledJsonPathCheck>,
}

/// Rendered frame payload for a WebSocket step.
#[derive(Debug, Clone, PartialEq)]
pub enum WsFramePayload {
    Text(String),
    Binary(Bytes),
    /// One `graphql-transport-ws` subscription.
    GraphQl(Box<GraphQlSubscription>),
}

/// Rendered `graphql-transport-ws` subscription.
#[derive(Debug, Clone, PartialEq)]
pub struct GraphQlSubscription {
    pub init: Option<Value>,
    pub subscribe: Value,
    pub max_events: Option<usize>,
}

/// Pre-compiled `graphql-transport-ws` subscription.
#[derive(Debug, Clone)]
pub struct CompiledGraphQlWs {
    pub(super) init: Option<CompiledTemplate>,
    pub(super) subscribe: CompiledTemplate,
    pub(super) max_events: Option<usize>,
}

/// Protocol-specific compiled step payload ready for hot-path rendering and dispatch.
#[derive(Debug, Clone)]
pub enum CompiledStepKind {
    Http {
        method: Method,
        raw_path: String,
        path_template: CompiledTemplate,
        headers: Vec<(String, CompiledTemplate)>,
        body_template: Option<CompiledTemplate>,
        is_json_body: bool,
    },
    Grpc {
        method: String,
        #[cfg_attr(not(feature = "protocols"), allow(dead_code))]
        metadata: Vec<(String, CompiledTemplate)>,
        #[cfg_attr(not(feature = "protocols"), allow(dead_code))]
        payload_template: Option<CompiledTemplate>,
        #[cfg_attr(not(feature = "protocols"), allow(dead_code))]
        calls_per_connection: Option<usize>,
        mode: GrpcMode,
        #[cfg_attr(not(feature = "protocols"), allow(dead_code))]
        message_templates: Vec<CompiledTemplate>,
        #[cfg_attr(not(feature = "protocols"), allow(dead_code))]
        stream_feeder: Option<String>,
        #[cfg_attr(not(feature = "protocols"), allow(dead_code))]
        send_interval: Option<Duration>,
        #[cfg_attr(not(feature = "protocols"), allow(dead_code))]
        max_messages: Option<usize>,
    },
    Ws {
        raw_path: String,
        #[cfg_attr(not(feature = "protocols"), allow(dead_code))]
        path_template: CompiledTemplate,
        #[cfg_attr(not(feature = "protocols"), allow(dead_code))]
        headers: Vec<(String, CompiledTemplate)>,
        #[cfg_attr(not(feature = "protocols"), allow(dead_code))]
        send_text: Option<CompiledTemplate>,
        #[cfg_attr(not(feature = "protocols"), allow(dead_code))]
        send_binary_template: Option<CompiledTemplate>,
        #[cfg_attr(not(feature = "protocols"), allow(dead_code))]
        send_binary: Option<Bytes>,
        #[cfg_attr(not(feature = "protocols"), allow(dead_code))]
        frames: usize,
        #[cfg_attr(not(feature = "protocols"), allow(dead_code))]
        ping_interval: Option<Duration>,
        #[cfg_attr(not(feature = "protocols"), allow(dead_code))]
        send_interval: Option<Duration>,
        #[cfg_attr(not(feature = "protocols"), allow(dead_code))]
        graphql: Option<Box<CompiledGraphQlWs>>,
    },
    Sse {
        method: Method,
        raw_path: String,
        #[cfg_attr(not(feature = "protocols"), allow(dead_code))]
        path_template: CompiledTemplate,
        #[cfg_attr(not(feature = "protocols"), allow(dead_code))]
        headers: Vec<(String, CompiledTemplate)>,
        #[cfg_attr(not(feature = "protocols"), allow(dead_code))]
        body_template: Option<CompiledTemplate>,
        #[cfg_attr(not(feature = "protocols"), allow(dead_code))]
        is_json_body: bool,
        #[cfg_attr(not(feature = "protocols"), allow(dead_code))]
        max_events: Option<usize>,
        #[cfg_attr(not(feature = "protocols"), allow(dead_code))]
        collect_events: bool,
        #[cfg_attr(not(feature = "protocols"), allow(dead_code))]
        graphql: bool,
        /// LLM decoding recipe; `Some` for `kind: llm` steps and steps with `sse.profile`.
        #[cfg(feature = "llm")]
        llm: Option<crate::protocols::llm::LlmStreamSpec>,
        /// `sse.llm` request preset; when `Some` it renders the body instead of `body_template`.
        #[cfg(feature = "llm")]
        llm_request: Option<Box<crate::feeders::llm_prompt::CompiledLlmPrompt>>,
        /// `sse.agentic_loop` limits; when `Some` the step runs a multi-turn agent task.
        #[cfg(feature = "llm")]
        agentic: Option<crate::protocols::llm_conversation::ConversationLimits>,
        /// Compiled `sse.agentic_loop.tool_handlers` (shared by every VU); `None` answers tool
        /// calls with deterministic placeholders.
        #[cfg(feature = "llm")]
        tool_handlers: Option<std::sync::Arc<crate::engine::tool_dispatch::CompiledToolHandlers>>,
    },
}

/// Pre-compiled protocol step ready for zero-reparse hot-path rendering and evaluation.
#[derive(Debug, Clone)]
pub struct CompiledStep {
    pub label: String,
    pub kind: CompiledStepKind,
    /// Resolved concrete protocol (never [`SpecKind::Mixed`]).
    pub protocol: SpecKind,
    /// Base URL override; `None` means the spec-level target.
    pub target: Option<String>,
    pub extracts: Vec<CompiledExtractor>,
    pub checks: Vec<CompiledCheck>,
}

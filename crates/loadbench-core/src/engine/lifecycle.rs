//! Workload lifecycle execution: `setup`, periodic `auth.refresh_interval` via `arc-swap`,
//! and best-effort `teardown` bounded by `timeouts.graceful_stop` with two-stage `SIGINT`.
//!
//! Integration tests for this module live in
//! `crates/loadbench-core/tests/integration/runner_integration.rs` and
//! `crates/loadbench-core/tests/integration/auth_token_integration.rs`.

use std::collections::BTreeMap;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU8, Ordering};
use std::time::Duration;

use arc_swap::ArcSwap;
use base64::Engine as _;
use bytes::Bytes;
use http::{HeaderMap, HeaderName, HeaderValue, Method, Uri};
use serde_json::Value;
use serde_json_path::JsonPath;
use thiserror::Error;
use tokio::sync::watch;
use tokio::task::JoinHandle;
use zeroize::Zeroizing;

use crate::config::checks::{
    CheckFailure, CompiledJsonPathCheck, compile_jsonpath, evaluate_graphql_no_errors,
    evaluate_message_bounds,
};
use crate::config::{
    AuthConfig, CheckConfig, ConfigError, ExtractSource, GraphQlRequestConfig, GrpcMode,
    JwtAssertionConfig, OAuth2ClientAuthMethod, OAuth2ClientCredentialsConfig, SpecKind, SsePreset,
    StepConfig, WsSubprotocol, parse_duration,
};
use crate::engine::secret_files::SecretFileSource;
use crate::feeders::template::{CompiledTemplate, TemplateContext, TemplateError};
use crate::safety::jwt::{
    JwtAlg, JwtSigningKey, OAuthToken, build_assertion_claims, client_credentials_form,
    jwt_bearer_form, parse_token_response, sign_jwt,
};
use crate::safety::{Redactor, SsrfPolicy, is_sensitive_field_name};
use crate::transport::{
    RequestBody, ShutdownController, TransportError, TransportPool, TransportRequest,
    TransportResponse, VuCookieJar, execute_with_redirects,
};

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
    init: Option<CompiledTemplate>,
    subscribe: CompiledTemplate,
    max_events: Option<usize>,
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

impl CompiledStep {
    /// Compile an HTTP [`StepConfig`] into a [`CompiledStep`].
    pub fn compile(
        step: &StepConfig,
        step_idx: usize,
        instance_path: &str,
    ) -> Result<Self, LifecycleError> {
        Self::compile_for_kind(SpecKind::Http, step, step_idx, instance_path)
    }

    /// Compile a [`StepConfig`] for a specific [`SpecKind`] into a [`CompiledStep`].
    pub fn compile_for_kind(
        spec_kind: SpecKind,
        step: &StepConfig,
        step_idx: usize,
        instance_path: &str,
    ) -> Result<Self, LifecycleError> {
        let protocol = step.resolve_kind(spec_kind, instance_path)?;
        let (label, kind) = match protocol {
            SpecKind::Mixed => {
                return Err(ConfigError::SemanticValidation {
                    instance_path: instance_path.to_string(),
                    message: "mixed step protocol was not resolved".to_string(),
                }
                .into());
            }
            SpecKind::Replay => {
                return Err(ConfigError::SemanticValidation {
                    instance_path: instance_path.to_string(),
                    message:
                        "kind 'replay' does not compile scenario steps; use `loadbench replay`"
                            .to_string(),
                }
                .into());
            }
            SpecKind::Http | SpecKind::Http3 => {
                let (method_str, raw_path) = step.http_method_and_path(instance_path)?;
                let method = Method::from_bytes(method_str.as_bytes()).map_err(|e| {
                    LifecycleError::InvalidMethod {
                        method: method_str.to_string(),
                        detail: e.to_string(),
                    }
                })?;
                let label = crate::metrics::derive_step_label(
                    step.name.as_deref(),
                    step_idx,
                    method_str,
                    raw_path,
                );
                let path_template = CompiledTemplate::compile(raw_path).map_err(|source| {
                    LifecycleError::Template {
                        field: format!("{instance_path}/path"),
                        source,
                    }
                })?;

                let mut headers = Vec::with_capacity(step.headers.len());
                for (k, v) in &step.headers {
                    let tmpl = CompiledTemplate::compile(v).map_err(|source| {
                        LifecycleError::Template {
                            field: format!("{instance_path}/headers/{k}"),
                            source,
                        }
                    })?;
                    headers.push((k.clone(), tmpl));
                }

                let (body_template, is_json_body) = if let Some(json_val) = &step.json {
                    let serialized = serde_json::to_string(json_val).map_err(|e| {
                        ConfigError::SemanticValidation {
                            instance_path: format!("{instance_path}/json"),
                            message: format!("failed to serialize json body: {e}"),
                        }
                    })?;
                    let tmpl = CompiledTemplate::compile(&serialized).map_err(|source| {
                        LifecycleError::Template {
                            field: format!("{instance_path}/json"),
                            source,
                        }
                    })?;
                    (Some(tmpl), true)
                } else if let Some(raw_body) = &step.body {
                    let tmpl = CompiledTemplate::compile(raw_body).map_err(|source| {
                        LifecycleError::Template {
                            field: format!("{instance_path}/body"),
                            source,
                        }
                    })?;
                    (Some(tmpl), false)
                } else {
                    (None, false)
                };

                (
                    label,
                    CompiledStepKind::Http {
                        method,
                        raw_path: raw_path.to_string(),
                        path_template,
                        headers,
                        body_template,
                        is_json_body,
                    },
                )
            }
            SpecKind::Grpc => {
                let Some(grpc) = &step.grpc else {
                    return Err(ConfigError::SemanticValidation {
                        instance_path: instance_path.to_string(),
                        message: "step must define 'grpc' block when kind is 'grpc'".to_string(),
                    }
                    .into());
                };
                let label = crate::metrics::derive_step_label(
                    step.name.as_deref(),
                    step_idx,
                    "GRPC",
                    &grpc.method,
                );
                let mut metadata = Vec::with_capacity(grpc.metadata.len());
                for (k, v) in &grpc.metadata {
                    let tmpl = CompiledTemplate::compile(v).map_err(|source| {
                        LifecycleError::Template {
                            field: format!("{instance_path}/grpc/metadata/{k}"),
                            source,
                        }
                    })?;
                    metadata.push((k.clone(), tmpl));
                }
                let payload_template = grpc
                    .json
                    .as_ref()
                    .map(|value| compile_json_template(value, format!("{instance_path}/grpc/json")))
                    .transpose()?;
                let message_templates = grpc
                    .messages
                    .iter()
                    .enumerate()
                    .map(|(i, value)| {
                        compile_json_template(value, format!("{instance_path}/grpc/messages/{i}"))
                    })
                    .collect::<Result<Vec<_>, LifecycleError>>()?;
                let send_interval = grpc
                    .send_interval
                    .as_deref()
                    .map(|raw| parse_duration(raw, &format!("{instance_path}/grpc/send_interval")))
                    .transpose()?;
                (
                    label,
                    CompiledStepKind::Grpc {
                        method: grpc.method.clone(),
                        metadata,
                        payload_template,
                        calls_per_connection: grpc.calls_per_connection,
                        mode: grpc.mode,
                        message_templates,
                        stream_feeder: grpc.stream_feeder.clone(),
                        send_interval,
                        max_messages: grpc.max_messages,
                    },
                )
            }
            SpecKind::Ws => {
                let Some(ws) = &step.ws else {
                    return Err(ConfigError::SemanticValidation {
                        instance_path: instance_path.to_string(),
                        message: "step must define 'ws' block when kind is 'ws'".to_string(),
                    }
                    .into());
                };
                let raw_path = ws.path.as_deref().unwrap_or("/");
                let label = crate::metrics::derive_step_label(
                    step.name.as_deref(),
                    step_idx,
                    "WS",
                    raw_path,
                );
                let path_template = CompiledTemplate::compile(raw_path).map_err(|source| {
                    LifecycleError::Template {
                        field: format!("{instance_path}/ws/path"),
                        source,
                    }
                })?;
                let mut headers = Vec::with_capacity(ws.headers.len());
                for (k, v) in &ws.headers {
                    let tmpl = CompiledTemplate::compile(v).map_err(|source| {
                        LifecycleError::Template {
                            field: format!("{instance_path}/ws/headers/{k}"),
                            source,
                        }
                    })?;
                    headers.push((k.clone(), tmpl));
                }
                let send_text = ws
                    .send_text
                    .as_deref()
                    .map(|raw| {
                        CompiledTemplate::compile(raw).map_err(|source| LifecycleError::Template {
                            field: format!("{instance_path}/ws/send_text"),
                            source,
                        })
                    })
                    .transpose()?;
                let (send_binary_template, send_binary) = match ws.send_binary_base64.as_deref() {
                    Some(b64) if b64.contains("{{") => {
                        let tmpl = CompiledTemplate::compile(b64).map_err(|source| {
                            LifecycleError::Template {
                                field: format!("{instance_path}/ws/send_binary_base64"),
                                source,
                            }
                        })?;
                        (Some(tmpl), None)
                    }
                    Some(b64) => {
                        let decoded = base64::engine::general_purpose::STANDARD
                            .decode(b64)
                            .map_err(|e| ConfigError::SemanticValidation {
                                instance_path: format!("{instance_path}/ws/send_binary_base64"),
                                message: format!("ws.send_binary_base64 is not valid base64: {e}"),
                            })?;
                        (None, Some(Bytes::from(decoded)))
                    }
                    None => (None, None),
                };
                let ping_interval = ws
                    .ping_interval
                    .as_deref()
                    .map(|raw| parse_duration(raw, &format!("{instance_path}/ws/ping_interval")))
                    .transpose()?;
                let send_interval = ws
                    .send_interval
                    .as_deref()
                    .map(|raw| parse_duration(raw, &format!("{instance_path}/ws/send_interval")))
                    .transpose()?;
                let graphql = match (ws.subprotocol, &ws.graphql) {
                    (Some(WsSubprotocol::GraphQlTransportWs), Some(request)) => {
                        Some(Box::new(CompiledGraphQlWs {
                            init: ws
                                .connection_init
                                .as_ref()
                                .map(|v| {
                                    compile_json_template(
                                        v,
                                        format!("{instance_path}/ws/connection_init"),
                                    )
                                })
                                .transpose()?,
                            subscribe: compile_json_template(
                                &graphql_body(request),
                                format!("{instance_path}/ws/graphql"),
                            )?,
                            max_events: ws.max_events,
                        }))
                    }
                    _ => None,
                };
                (
                    label,
                    CompiledStepKind::Ws {
                        raw_path: raw_path.to_string(),
                        path_template,
                        headers,
                        send_text,
                        send_binary_template,
                        send_binary,
                        frames: ws.frames.unwrap_or(1),
                        ping_interval,
                        send_interval,
                        graphql,
                    },
                )
            }
            SpecKind::Sse | SpecKind::Llm => {
                let Some(sse) = &step.sse else {
                    return Err(ConfigError::SemanticValidation {
                        instance_path: instance_path.to_string(),
                        message: format!(
                            "step must define 'sse' block when kind is '{}'",
                            if protocol == SpecKind::Llm {
                                "llm"
                            } else {
                                "sse"
                            }
                        ),
                    }
                    .into());
                };
                #[cfg(feature = "llm")]
                let llm = match sse
                    .profile
                    .or((protocol == SpecKind::Llm)
                        .then_some(crate::config::LlmProfile::OpenaiChat))
                {
                    Some(profile) => {
                        let spec =
                            crate::protocols::llm::LlmStreamSpec::new(profile, sse.custom.as_ref())
                                .map_err(|e| ConfigError::SemanticValidation {
                                    instance_path: format!("{instance_path}/sse"),
                                    message: e.to_string(),
                                })?;
                        // Tool declarations drive `llm_tool_call_valid_rate` (#113, D10): the
                        // `sse.llm.tools[]` YAML (#116) when present, else the `tools` array of a
                        // static JSON request body.
                        let tools = match sse.llm.as_ref().filter(|l| !l.tools.is_empty()) {
                            Some(req) => {
                                let mut set = crate::protocols::llm_tools::ToolSchemaSet::new();
                                for tool in &req.tools {
                                    set.insert(&tool.name, &tool.parameters).map_err(|e| {
                                        ConfigError::SemanticValidation {
                                            instance_path: format!("{instance_path}/sse/llm/tools"),
                                            message: e.to_string(),
                                        }
                                    })?;
                                }
                                Some(set)
                            }
                            None => sse
                                .json
                                .clone()
                                .or_else(|| {
                                    sse.body
                                        .as_deref()
                                        .and_then(|b| serde_json::from_str(b).ok())
                                })
                                .as_ref()
                                .and_then(
                                    crate::protocols::llm_tools::ToolSchemaSet::from_request_tools,
                                ),
                        };
                        Some(match tools {
                            Some(tools) => spec.with_tools(tools),
                            None => spec,
                        })
                    }
                    None => None,
                };
                #[cfg(feature = "llm")]
                let llm_request = match (&llm, &sse.llm) {
                    (Some(stream), Some(cfg)) => Some(Box::new(
                        crate::feeders::llm_prompt::CompiledLlmPrompt::compile(stream.profile, cfg)
                            .map_err(|e| LifecycleError::Template {
                                field: format!("{instance_path}/sse/llm/{}", e.field),
                                source: e.source,
                            })?,
                    )),
                    (None, Some(_)) => {
                        return Err(ConfigError::SemanticValidation {
                            instance_path: format!("{instance_path}/sse/llm"),
                            message:
                                "sse.llm requires an LLM profile: set sse.profile or use kind 'llm'"
                                    .to_string(),
                        }
                        .into());
                    }
                    _ => None,
                };
                #[cfg(feature = "llm")]
                let agentic = match (&llm, &sse.agentic_loop) {
                    (Some(_), Some(cfg)) => Some(
                        crate::protocols::llm_conversation::ConversationLimits::from_config(cfg),
                    ),
                    (None, Some(_)) => {
                        return Err(ConfigError::SemanticValidation {
                            instance_path: format!("{instance_path}/sse/agentic_loop"),
                            message: "sse.agentic_loop requires an LLM profile: set sse.profile or use kind 'llm'"
                                .to_string(),
                        }
                        .into());
                    }
                    _ => None,
                };
                #[cfg(feature = "llm")]
                let tool_handlers = match (&agentic, &sse.agentic_loop) {
                    (Some(_), Some(cfg)) => {
                        crate::engine::tool_dispatch::CompiledToolHandlers::compile(
                            cfg,
                            &format!("{instance_path}/sse/agentic_loop"),
                        )?
                        .map(std::sync::Arc::new)
                    }
                    _ => None,
                };
                let is_graphql = sse.preset == Some(SsePreset::GraphQlSse);
                let default_method =
                    if is_graphql || protocol == SpecKind::Llm || sse.profile.is_some() {
                        "POST"
                    } else {
                        "GET"
                    };
                let method_str = sse.method.as_deref().unwrap_or(default_method);
                let graphql_json = sse
                    .graphql
                    .as_ref()
                    .filter(|_| is_graphql)
                    .map(graphql_body);
                let method = Method::from_bytes(method_str.as_bytes()).map_err(|e| {
                    LifecycleError::InvalidMethod {
                        method: method_str.to_string(),
                        detail: e.to_string(),
                    }
                })?;
                let label = crate::metrics::derive_step_label(
                    step.name.as_deref(),
                    step_idx,
                    method_str,
                    &sse.path,
                );
                let path_template = CompiledTemplate::compile(&sse.path).map_err(|source| {
                    LifecycleError::Template {
                        field: format!("{instance_path}/sse/path"),
                        source,
                    }
                })?;
                let mut headers = Vec::with_capacity(sse.headers.len());
                for (k, v) in &sse.headers {
                    let tmpl = CompiledTemplate::compile(v).map_err(|source| {
                        LifecycleError::Template {
                            field: format!("{instance_path}/sse/headers/{k}"),
                            source,
                        }
                    })?;
                    headers.push((k.clone(), tmpl));
                }
                let (body_template, is_json_body) =
                    if let Some(json_val) = sse.json.as_ref().or(graphql_json.as_ref()) {
                        let serialized = serde_json::to_string(json_val).map_err(|e| {
                            ConfigError::SemanticValidation {
                                instance_path: format!("{instance_path}/sse/json"),
                                message: format!("failed to serialize sse json body: {e}"),
                            }
                        })?;
                        let tmpl = CompiledTemplate::compile(&serialized).map_err(|source| {
                            LifecycleError::Template {
                                field: format!("{instance_path}/sse/json"),
                                source,
                            }
                        })?;
                        (Some(tmpl), true)
                    } else if let Some(raw_body) = &sse.body {
                        let tmpl = CompiledTemplate::compile(raw_body).map_err(|source| {
                            LifecycleError::Template {
                                field: format!("{instance_path}/sse/body"),
                                source,
                            }
                        })?;
                        (Some(tmpl), false)
                    } else {
                        (None, false)
                    };
                (
                    label,
                    CompiledStepKind::Sse {
                        method,
                        raw_path: sse.path.clone(),
                        path_template,
                        headers,
                        body_template,
                        is_json_body,
                        max_events: sse.max_events,
                        collect_events: sse.collect_events,
                        graphql: is_graphql,
                        #[cfg(feature = "llm")]
                        llm,
                        #[cfg(feature = "llm")]
                        llm_request,
                        #[cfg(feature = "llm")]
                        agentic,
                        #[cfg(feature = "llm")]
                        tool_handlers,
                    },
                )
            }
        };

        let mut extracts = Vec::with_capacity(step.extract.len());
        for (var_name, extract) in &step.extract {
            let source = match &extract.source {
                ExtractSource::JsonPath(path) => CompiledExtractSource::JsonPath {
                    expr: path.clone(),
                    path: compile_jsonpath(path, &format!("{instance_path}/extract/{var_name}"))?,
                },
                ExtractSource::Header(name) | ExtractSource::GrpcMetadata(name) => {
                    CompiledExtractSource::Header(name.to_ascii_lowercase())
                }
            };
            extracts.push(CompiledExtractor {
                name: var_name.clone(),
                source,
                secret: extract.is_secret(var_name),
            });
        }

        let mut checks = Vec::with_capacity(step.checks.len());
        for (idx, chk) in step.checks.iter().enumerate() {
            checks.push(compile_check(
                chk,
                &format!("{instance_path}/checks/{idx}"),
            )?);
        }

        Ok(Self {
            label,
            kind,
            protocol,
            target: step.target.clone(),
            extracts,
            checks,
        })
    }

    /// Base URL this step dials, given the spec-level target.
    #[must_use]
    pub fn target_base<'a>(&'a self, default_target: &'a str) -> &'a str {
        self.target.as_deref().unwrap_or(default_target)
    }

    /// LLM decoding recipe of this step, if it is an LLM request.
    #[cfg(feature = "llm")]
    #[must_use]
    pub fn llm_spec(&self) -> Option<&crate::protocols::llm::LlmStreamSpec> {
        match &self.kind {
            CompiledStepKind::Sse { llm, .. } => llm.as_ref(),
            _ => None,
        }
    }

    /// `sse.agentic_loop` limits of this step, if it runs a multi-turn agent task.
    #[cfg(feature = "llm")]
    #[must_use]
    pub fn agentic_limits(
        &self,
    ) -> Option<&crate::protocols::llm_conversation::ConversationLimits> {
        match &self.kind {
            CompiledStepKind::Sse { agentic, .. } => agentic.as_ref(),
            _ => None,
        }
    }

    /// Compiled `sse.agentic_loop.tool_handlers` of this step, if any.
    #[cfg(feature = "llm")]
    #[must_use]
    pub fn tool_handlers(&self) -> Option<&crate::engine::tool_dispatch::CompiledToolHandlers> {
        match &self.kind {
            CompiledStepKind::Sse { tool_handlers, .. } => tool_handlers.as_deref(),
            _ => None,
        }
    }

    /// `sse.llm` request preset of this step, if any (renders a provider body per iteration).
    #[cfg(feature = "llm")]
    #[must_use]
    pub fn llm_request(&self) -> Option<&crate::feeders::llm_prompt::CompiledLlmPrompt> {
        match &self.kind {
            CompiledStepKind::Sse { llm_request, .. } => llm_request.as_deref(),
            _ => None,
        }
    }

    /// Mutable LLM decoding recipe (used to attach the pre-flight cost rule, #120).
    #[cfg(feature = "llm")]
    pub fn llm_spec_mut(&mut self) -> Option<&mut crate::protocols::llm::LlmStreamSpec> {
        match &mut self.kind {
            CompiledStepKind::Sse { llm, .. } => llm.as_mut(),
            _ => None,
        }
    }

    /// Canonical method tag for traces and error records (`"GET"`, `"GRPC"`, `"WS"`, etc.).
    #[must_use]
    pub fn method_str(&self) -> &str {
        match &self.kind {
            CompiledStepKind::Http { method, .. } => method.as_str(),
            CompiledStepKind::Grpc { .. } => "GRPC",
            CompiledStepKind::Ws { .. } => "WS",
            CompiledStepKind::Sse { method, .. } => method.as_str(),
        }
    }

    /// Raw target path or gRPC method identifier for preview URLs and diagnostics.
    #[must_use]
    pub fn raw_target_path(&self) -> &str {
        match &self.kind {
            CompiledStepKind::Http { raw_path, .. } => raw_path,
            CompiledStepKind::Grpc { method, .. } => method,
            CompiledStepKind::Ws { raw_path, .. } => raw_path,
            CompiledStepKind::Sse { raw_path, .. } => raw_path,
        }
    }

    /// Render an HTTP step into a [`TransportRequest`] using `target_base` and `ctx`.
    pub fn render_request(
        &self,
        target_base: &str,
        ctx: &TemplateContext,
    ) -> Result<(TransportRequest, String), LifecycleError> {
        let CompiledStepKind::Http {
            method,
            path_template,
            headers: compiled_headers,
            body_template,
            is_json_body,
            ..
        } = &self.kind
        else {
            return Err(LifecycleError::InvalidMethod {
                method: self.method_str().to_string(),
                detail: "render_request is only supported for HTTP/HTTP3 steps".to_string(),
            });
        };

        let rendered_path =
            path_template
                .render(|k| ctx.get(k))
                .map_err(|source| LifecycleError::Template {
                    field: format!("{}/path", self.label),
                    source,
                })?;
        let full_url = join_target_and_path(target_base, &rendered_path);
        let uri: Uri = full_url.parse().map_err(|e| LifecycleError::InvalidUri {
            uri: full_url.clone(),
            detail: format!("{e}"),
        })?;

        let headers = render_header_map(&self.label, compiled_headers, ctx)?;

        let mut headers = headers;
        let body = if let Some(body_tmpl) = body_template {
            let rendered_body =
                body_tmpl
                    .render(|k| ctx.get(k))
                    .map_err(|source| LifecycleError::Template {
                        field: format!("{}/body", self.label),
                        source,
                    })?;
            if *is_json_body && !headers.contains_key(http::header::CONTENT_TYPE) {
                headers.insert(
                    http::header::CONTENT_TYPE,
                    HeaderValue::from_static("application/json"),
                );
            }
            RequestBody::Bytes(Bytes::from(rendered_body))
        } else {
            RequestBody::Empty
        };

        Ok((
            TransportRequest {
                method: method.clone(),
                uri,
                headers,
                body,
            },
            full_url,
        ))
    }

    /// Render a gRPC step's metadata headers and JSON request payload using `ctx`.
    ///
    /// Client/bidi streaming steps render a JSON array with one element per outbound message;
    /// `rows` supplies the `stream_feeder` rows.
    #[cfg_attr(not(feature = "protocols"), allow(dead_code))]
    pub fn render_grpc_request(
        &self,
        ctx: &TemplateContext,
        rows: &[BTreeMap<String, String>],
    ) -> Result<(HeaderMap, Value), LifecycleError> {
        let CompiledStepKind::Grpc {
            metadata,
            payload_template,
            mode,
            message_templates,
            stream_feeder,
            ..
        } = &self.kind
        else {
            return Err(LifecycleError::InvalidMethod {
                method: self.method_str().to_string(),
                detail: "render_grpc_request is only supported for gRPC steps".to_string(),
            });
        };

        let hdrs = render_header_map(&self.label, metadata, ctx)?;
        let render = |tmpl: &CompiledTemplate, ctx: &TemplateContext, field: &str| {
            render_json_template(tmpl, ctx, format!("{}/grpc/{field}", self.label))
        };
        let payload = if mode.streams_requests() {
            let mut messages = Vec::with_capacity(message_templates.len() + rows.len());
            for tmpl in message_templates {
                messages.push(render(tmpl, ctx, "messages")?);
            }
            if let (Some(feeder), Some(tmpl)) = (stream_feeder, payload_template) {
                let mut row_ctx = ctx.clone();
                for row in rows {
                    row_ctx.insert_feeder_row(feeder, row);
                    messages.push(render(tmpl, &row_ctx, "json")?);
                }
            }
            Value::Array(messages)
        } else if let Some(tmpl) = payload_template {
            render(tmpl, ctx, "json")?
        } else {
            serde_json::json!({})
        };

        Ok((hdrs, payload))
    }

    /// Render a WebSocket step into `(uri, headers, frame_payload, full_url)` using `target_base` and `ctx`.
    pub fn render_ws_request(
        &self,
        target_base: &str,
        ctx: &TemplateContext,
    ) -> Result<(Uri, HeaderMap, WsFramePayload, String), LifecycleError> {
        let CompiledStepKind::Ws {
            path_template,
            headers: compiled_headers,
            send_text,
            send_binary_template,
            send_binary,
            graphql,
            ..
        } = &self.kind
        else {
            return Err(LifecycleError::InvalidMethod {
                method: self.method_str().to_string(),
                detail: "render_ws_request is only supported for WebSocket steps".to_string(),
            });
        };

        let rendered_path =
            path_template
                .render(|k| ctx.get(k))
                .map_err(|source| LifecycleError::Template {
                    field: format!("{}/ws/path", self.label),
                    source,
                })?;
        let full_url = join_target_and_path(target_base, &rendered_path);
        let uri: Uri = full_url.parse().map_err(|e| LifecycleError::InvalidUri {
            uri: full_url.clone(),
            detail: format!("{e}"),
        })?;

        let headers = render_header_map(&self.label, compiled_headers, ctx)?;

        if let Some(graphql) = graphql {
            let mut headers = headers;
            headers.insert(
                http::header::SEC_WEBSOCKET_PROTOCOL,
                HeaderValue::from_static("graphql-transport-ws"),
            );
            let subscription = GraphQlSubscription {
                init: graphql
                    .init
                    .as_ref()
                    .map(|t| {
                        render_json_template(t, ctx, format!("{}/ws/connection_init", self.label))
                    })
                    .transpose()?,
                subscribe: render_json_template(
                    &graphql.subscribe,
                    ctx,
                    format!("{}/ws/graphql", self.label),
                )?,
                max_events: graphql.max_events,
            };
            let payload = WsFramePayload::GraphQl(Box::new(subscription));
            return Ok((uri, headers, payload, full_url));
        }

        let payload = if let Some(tmpl) = send_text {
            let text = tmpl
                .render(|k| ctx.get(k))
                .map_err(|source| LifecycleError::Template {
                    field: format!("{}/ws/send_text", self.label),
                    source,
                })?;
            WsFramePayload::Text(text)
        } else if let Some(tmpl) = send_binary_template {
            let rendered_b64 =
                tmpl.render(|k| ctx.get(k))
                    .map_err(|source| LifecycleError::Template {
                        field: format!("{}/ws/send_binary_base64", self.label),
                        source,
                    })?;
            let decoded = base64::engine::general_purpose::STANDARD
                .decode(&rendered_b64)
                .map_err(|e| LifecycleError::InvalidBase64 {
                    field: format!("{}/ws/send_binary_base64", self.label),
                    detail: e.to_string(),
                })?;
            WsFramePayload::Binary(Bytes::from(decoded))
        } else if let Some(bytes) = send_binary {
            WsFramePayload::Binary(bytes.clone())
        } else {
            WsFramePayload::Binary(Bytes::from_static(b"ping-frame"))
        };

        Ok((uri, headers, payload, full_url))
    }

    /// Render an SSE step into `(method, uri, headers, body, full_url)` using `target_base` and `ctx`.
    pub fn render_sse_request(
        &self,
        target_base: &str,
        ctx: &TemplateContext,
    ) -> Result<(Method, Uri, HeaderMap, Option<Bytes>, String), LifecycleError> {
        let CompiledStepKind::Sse {
            method,
            path_template,
            headers: compiled_headers,
            body_template,
            is_json_body,
            ..
        } = &self.kind
        else {
            return Err(LifecycleError::InvalidMethod {
                method: self.method_str().to_string(),
                detail: "render_sse_request is only supported for SSE steps".to_string(),
            });
        };

        let rendered_path =
            path_template
                .render(|k| ctx.get(k))
                .map_err(|source| LifecycleError::Template {
                    field: format!("{}/sse/path", self.label),
                    source,
                })?;
        let full_url = join_target_and_path(target_base, &rendered_path);
        let uri: Uri = full_url.parse().map_err(|e| LifecycleError::InvalidUri {
            uri: full_url.clone(),
            detail: format!("{e}"),
        })?;

        let mut headers = render_header_map(&self.label, compiled_headers, ctx)?;
        #[cfg(feature = "llm")]
        if let Some(preset) = self.llm_request() {
            let rendered = preset
                .render(ctx)
                .map_err(|source| LifecycleError::Template {
                    field: format!("{}/sse/llm", self.label),
                    source,
                })?;
            if !headers.contains_key(http::header::CONTENT_TYPE) {
                headers.insert(
                    http::header::CONTENT_TYPE,
                    HeaderValue::from_static("application/json"),
                );
            }
            return Ok((
                method.clone(),
                uri,
                headers,
                Some(rendered.body_bytes()),
                full_url,
            ));
        }
        let body = if let Some(body_tmpl) = body_template {
            let rendered_body =
                body_tmpl
                    .render(|k| ctx.get(k))
                    .map_err(|source| LifecycleError::Template {
                        field: format!("{}/sse/body", self.label),
                        source,
                    })?;
            if *is_json_body && !headers.contains_key(http::header::CONTENT_TYPE) {
                headers.insert(
                    http::header::CONTENT_TYPE,
                    HeaderValue::from_static("application/json"),
                );
            }
            Some(Bytes::from(rendered_body))
        } else {
            None
        };

        Ok((method.clone(), uri, headers, body, full_url))
    }
}

fn compile_json_template(value: &Value, field: String) -> Result<CompiledTemplate, LifecycleError> {
    let serialized = serde_json::to_string(value).map_err(|e| ConfigError::SemanticValidation {
        instance_path: field.clone(),
        message: format!("failed to serialize json payload: {e}"),
    })?;
    CompiledTemplate::compile(&serialized)
        .map_err(|source| LifecycleError::Template { field, source })
}

fn render_json_template(
    tmpl: &CompiledTemplate,
    ctx: &TemplateContext,
    field: String,
) -> Result<Value, LifecycleError> {
    let rendered = tmpl
        .render(|k| ctx.get(k))
        .map_err(|source| LifecycleError::Template {
            field: field.clone(),
            source,
        })?;
    serde_json::from_str(&rendered).map_err(|e| LifecycleError::InvalidJsonPayload {
        field,
        detail: e.to_string(),
    })
}

/// Standard GraphQL request body.
fn graphql_body(request: &GraphQlRequestConfig) -> Value {
    let mut body = serde_json::Map::new();
    body.insert("query".to_string(), Value::String(request.query.clone()));
    if let Some(variables) = &request.variables {
        body.insert("variables".to_string(), variables.clone());
    }
    if let Some(name) = &request.operation_name {
        body.insert("operationName".to_string(), Value::String(name.clone()));
    }
    Value::Object(body)
}

fn render_header_map(
    step_label: &str,
    compiled_headers: &[(String, CompiledTemplate)],
    ctx: &TemplateContext,
) -> Result<HeaderMap, LifecycleError> {
    let mut headers = HeaderMap::new();
    for (name, tmpl) in compiled_headers {
        let val_str = tmpl
            .render(|k| ctx.get(k))
            .map_err(|source| LifecycleError::Template {
                field: format!("{step_label}/headers/{name}"),
                source,
            })?;
        let hdr_name =
            HeaderName::from_bytes(name.as_bytes()).map_err(|e| LifecycleError::InvalidHeader {
                name: name.clone(),
                detail: e.to_string(),
            })?;
        let hdr_val =
            HeaderValue::from_str(&val_str).map_err(|e| LifecycleError::InvalidHeader {
                name: name.clone(),
                detail: e.to_string(),
            })?;
        headers.insert(hdr_name, hdr_val);
    }
    Ok(headers)
}

fn compile_check(check: &CheckConfig, instance_path: &str) -> Result<CompiledCheck, ConfigError> {
    let jsonpath = CompiledJsonPathCheck::compile(check, instance_path)?;
    Ok(CompiledCheck {
        status: check.status,
        grpc_status: check.grpc_status,
        min_events: check.min_events,
        max_events: check.max_events,
        min_messages: check.min_messages,
        max_messages: check.max_messages,
        graphql_no_errors: check.graphql_no_errors == Some(true),
        jsonpath,
    })
}

/// Returns `true` if `path_or_url` begins with an absolute HTTP(S) or WebSocket scheme.
#[must_use]
pub(crate) fn is_full_url(path_or_url: &str) -> bool {
    ["http://", "https://", "ws://", "wss://"]
        .iter()
        .any(|prefix| {
            path_or_url
                .get(..prefix.len())
                .is_some_and(|head| head.eq_ignore_ascii_case(prefix))
        })
}

/// Join `target_base` (e.g. `http://127.0.0.1:8080`) with a rendered `path_or_url`.
#[must_use]
pub fn join_target_and_path(target_base: &str, path_or_url: &str) -> String {
    if is_full_url(path_or_url) {
        return path_or_url.to_string();
    }
    let base = target_base.trim_end_matches('/');
    if path_or_url.is_empty() {
        return base.to_string();
    }
    if path_or_url.starts_with('/') {
        format!("{base}{path_or_url}")
    } else {
        format!("{base}/{path_or_url}")
    }
}

/// Evaluate pre-compiled checks against an HTTP status code and optional parsed JSON body.
pub fn evaluate_compiled_checks(
    checks: &[CompiledCheck],
    status: u16,
    json_body: Option<&Value>,
) -> Result<(), CheckFailure> {
    evaluate_compiled_checks_with_protocol(checks, Some(status), None, json_body)
}

/// Evaluate pre-compiled checks against a gRPC status code and optional parsed JSON body.
pub fn evaluate_compiled_grpc_checks(
    checks: &[CompiledCheck],
    grpc_status: i32,
    json_body: Option<&Value>,
) -> Result<(), CheckFailure> {
    evaluate_compiled_checks_with_protocol(checks, None, Some(grpc_status), json_body)
}

/// Evaluate pre-compiled checks against a WebSocket step; `events_total` is set for subscriptions.
pub fn evaluate_compiled_ws_checks(
    checks: &[CompiledCheck],
    events_total: Option<usize>,
    json_body: Option<&Value>,
) -> Result<(), CheckFailure> {
    evaluate_compiled_checks_inner(checks, None, None, events_total, json_body, None)
}

/// Evaluate pre-compiled checks against a `graphql-transport-ws` subscription outcome.
///
/// Fails `graphql_no_errors: true` whenever `errored` is true even if `json_body` (`events`)
/// contains only `next` payloads or hit its retention cap.
pub fn evaluate_compiled_ws_subscription_checks(
    checks: &[CompiledCheck],
    events_total: usize,
    errored: bool,
    error_payload: Option<&Value>,
    json_body: Option<&Value>,
) -> Result<(), CheckFailure> {
    let err_count = errored.then(|| {
        error_payload
            .and_then(|p| p.as_array().map(Vec::len))
            .unwrap_or(1)
            .max(1)
    });
    evaluate_compiled_checks_inner(checks, None, None, Some(events_total), json_body, err_count)
}

/// Evaluate pre-compiled checks against a streaming gRPC outcome.
pub fn evaluate_compiled_grpc_stream_checks(
    checks: &[CompiledCheck],
    grpc_status: i32,
    messages_total: usize,
    json_body: Option<&Value>,
) -> Result<(), CheckFailure> {
    for chk in checks {
        evaluate_message_bounds(chk.min_messages, chk.max_messages, Some(messages_total))?;
    }
    evaluate_compiled_grpc_checks(checks, grpc_status, json_body)
}

/// Evaluate pre-compiled checks against an SSE HTTP status code, event count, and optional parsed JSON body.
pub fn evaluate_compiled_sse_checks(
    checks: &[CompiledCheck],
    status: u16,
    events_total: usize,
    json_body: Option<&Value>,
) -> Result<(), CheckFailure> {
    evaluate_compiled_checks_inner(
        checks,
        Some(status),
        None,
        Some(events_total),
        json_body,
        None,
    )
}

/// Evaluate pre-compiled checks against HTTP/gRPC status codes and an optional parsed JSON body.
pub fn evaluate_compiled_checks_with_protocol(
    checks: &[CompiledCheck],
    http_status: Option<u16>,
    grpc_status: Option<i32>,
    json_body: Option<&Value>,
) -> Result<(), CheckFailure> {
    evaluate_compiled_checks_inner(checks, http_status, grpc_status, None, json_body, None)
}

fn evaluate_compiled_checks_inner(
    checks: &[CompiledCheck],
    http_status: Option<u16>,
    grpc_status: Option<i32>,
    events_total: Option<usize>,
    json_body: Option<&Value>,
    graphql_err_count: Option<usize>,
) -> Result<(), CheckFailure> {
    for chk in checks {
        if let Some(expected) = chk.status {
            match http_status {
                Some(actual) if actual == expected => {}
                Some(actual) => {
                    return Err(CheckFailure::StatusMismatch { expected, actual });
                }
                None => return Err(CheckFailure::MissingStatus),
            }
        }
        if let Some(expected_grpc) = chk.grpc_status {
            match grpc_status {
                Some(actual) if actual == i32::from(expected_grpc) => {}
                Some(actual) => {
                    return Err(CheckFailure::GrpcStatusMismatch {
                        expected: expected_grpc,
                        actual,
                    });
                }
                None => return Err(CheckFailure::MissingGrpcStatus),
            }
        }
        if chk.min_events.is_some() || chk.max_events.is_some() {
            let actual = events_total.ok_or(CheckFailure::MissingEventCount)?;
            if let Some(min) = chk.min_events
                && actual < min
            {
                return Err(CheckFailure::TooFewEvents { min, actual });
            }
            if let Some(max) = chk.max_events
                && actual > max
            {
                return Err(CheckFailure::TooManyEvents { max, actual });
            }
        }
        if chk.graphql_no_errors {
            if let Some(count) = graphql_err_count {
                return Err(CheckFailure::GraphQlErrors { count });
            }
            evaluate_graphql_no_errors(json_body)?;
        }
        if let Some(jp) = &chk.jsonpath {
            let body = json_body.ok_or_else(|| CheckFailure::MissingJsonBody {
                expr: jp.expr.clone(),
            })?;
            jp.evaluate(body)?;
        }
    }
    Ok(())
}

/// Extract variables from a response, returning `(name, value, is_secret)` triples.
pub fn extract_from_response(
    step_label: &str,
    extracts: &[CompiledExtractor],
    json_body: Option<&Value>,
    headers: &[(String, String)],
) -> Result<Vec<(String, String, bool)>, LifecycleError> {
    let (out, first_err) = extract_from_response_partial(step_label, extracts, json_body, headers);
    match first_err {
        Some(err) => Err(err),
        None => Ok(out),
    }
}

/// Extract variables from a JSON body and response headers/metadata, collecting all matched
/// `(name, value, is_secret)` entries along with the first [`LifecycleError`] if any extractor
/// failed.
///
/// Collecting partial matches allows callers to taint `secret: true` variables into
/// `EphemeralTaintGuard` even when another extractor on the same step fails.
pub fn extract_from_response_partial(
    step_label: &str,
    extracts: &[CompiledExtractor],
    json_body: Option<&Value>,
    headers: &[(String, String)],
) -> (Vec<(String, String, bool)>, Option<LifecycleError>) {
    let mut out = Vec::with_capacity(extracts.len());
    let mut first_err: Option<LifecycleError> = None;
    for ext in extracts {
        match extract_one(ext, json_body, headers) {
            Ok(value) => out.push((ext.name.clone(), value, ext.secret)),
            Err(reason) => {
                first_err.get_or_insert_with(|| LifecycleError::Extract {
                    step: step_label.to_string(),
                    var: ext.name.clone(),
                    reason,
                });
            }
        }
    }
    (out, first_err)
}

fn extract_one(
    ext: &CompiledExtractor,
    json_body: Option<&Value>,
    headers: &[(String, String)],
) -> Result<String, String> {
    match &ext.source {
        CompiledExtractSource::JsonPath { expr, path } => {
            let body = json_body.ok_or_else(|| "response body is not valid JSON".to_string())?;
            let nodes = path.query(body);
            match nodes.first() {
                None => Err(format!("jsonpath '{expr}' matched 0 nodes")),
                Some(Value::Null) => Err(format!("jsonpath '{expr}' matched null")),
                Some(Value::String(s)) => Ok(s.clone()),
                Some(Value::Number(n)) => Ok(n.to_string()),
                Some(Value::Bool(b)) => Ok(b.to_string()),
                Some(other) => Ok(serde_json::to_string(other).unwrap_or_default()),
            }
        }
        CompiledExtractSource::Header(name) => headers
            .iter()
            .find(|(k, _)| k.eq_ignore_ascii_case(name))
            .map(|(_, v)| v.clone())
            .ok_or_else(|| format!("response header/metadata '{name}' is missing")),
    }
}

/// Convert a response [`HeaderMap`] into `(name, value)` pairs.
pub(crate) fn header_map_to_pairs(headers: &HeaderMap) -> Vec<(String, String)> {
    headers
        .iter()
        .map(|(k, v)| (k.as_str().to_string(), v.to_str().unwrap_or("").to_string()))
        .collect()
}

/// Execute a single compiled HTTP step on `pool` (using `execute_with_redirects` when `ssrf_policy`
/// is present).
pub async fn execute_compiled_step(
    pool: &TransportPool,
    vu_id: u64,
    slot: usize,
    req: TransportRequest,
    cookies: Option<&VuCookieJar>,
    ssrf_policy: Option<&SsrfPolicy>,
) -> Result<TransportResponse, TransportError> {
    if let Some(policy) = ssrf_policy {
        execute_with_redirects(pool, vu_id, slot, req, cookies, policy).await
    } else {
        pool.execute(vu_id, slot, req, cookies).await
    }
}

/// Two-stage `SIGINT` / shutdown coordinator.
///
/// - State `0`: Running normally.
/// - State `1`: First `SIGINT` (or graceful stop) -> stops load traffic and allows `teardown`
///   to run best-effort up to `timeouts.graceful_stop`.
/// - State `2`: Second `SIGINT` -> forces immediate hard-stop, aborting `teardown` as well.
#[derive(Debug)]
pub struct ShutdownSignal {
    state: AtomicU8,
    sigint_received: AtomicBool,
    tx: watch::Sender<u8>,
    rx: watch::Receiver<u8>,
    workload_shutdown: Arc<ShutdownController>,
    teardown_shutdown: Arc<ShutdownController>,
}

impl ShutdownSignal {
    /// Create a new [`ShutdownSignal`] bound to the workload and teardown [`ShutdownController`]s.
    #[must_use]
    pub fn new(
        workload_shutdown: Arc<ShutdownController>,
        teardown_shutdown: Arc<ShutdownController>,
    ) -> Arc<Self> {
        let (tx, rx) = watch::channel(0u8);
        Arc::new(Self {
            state: AtomicU8::new(0),
            sigint_received: AtomicBool::new(false),
            tx,
            rx,
            workload_shutdown,
            teardown_shutdown,
        })
    }

    /// Current signal stage (`0` = running, `1` = graceful stop, `2` = hard abort).
    #[must_use]
    pub fn stage(&self) -> u8 {
        self.state.load(Ordering::SeqCst)
    }

    /// Whether an OS `SIGINT` (via [`handle_sigint`](Self::handle_sigint)) triggered shutdown.
    #[must_use]
    pub fn sigint_triggered(&self) -> bool {
        self.sigint_received.load(Ordering::SeqCst)
    }

    /// Subscribe to stage transitions (`0 -> 1 -> 2`).
    #[must_use]
    pub fn subscribe(&self) -> watch::Receiver<u8> {
        self.rx.clone()
    }

    /// Trigger graceful stop (first `SIGINT` or run completion / threshold fail / `abort_on`).
    pub fn trigger_graceful_stop(&self) {
        if self
            .state
            .compare_exchange(0, 1, Ordering::SeqCst, Ordering::SeqCst)
            .is_ok()
        {
            self.workload_shutdown.trigger_shutdown();
            let _ = self.tx.send(1);
        }
    }

    /// Trigger immediate hard-stop (second `SIGINT`), aborting any in-flight `teardown`.
    pub fn trigger_hard_stop(&self) {
        let prev = self.state.swap(2, Ordering::SeqCst);
        if prev < 2 {
            self.workload_shutdown.trigger_shutdown();
            self.teardown_shutdown.trigger_shutdown();
            let _ = self.tx.send(2);
        }
    }

    /// Record an incoming `SIGINT` (1st -> graceful stop, 2nd -> hard stop).
    pub fn handle_sigint(&self) -> u8 {
        self.sigint_received.store(true, Ordering::SeqCst);
        if self.stage() == 0 {
            self.trigger_graceful_stop();
            1
        } else {
            self.trigger_hard_stop();
            2
        }
    }

    /// Spawn a background task listening for OS `SIGINT` (`Ctrl-C`).
    pub fn spawn_ctrl_c_listener(self: &Arc<Self>) -> JoinHandle<()> {
        let signal = Arc::clone(self);
        tokio::spawn(async move {
            loop {
                if tokio::signal::ctrl_c().await.is_err() {
                    break;
                }
                let stage = signal.handle_sigint();
                if stage >= 2 {
                    break;
                }
            }
        })
    }
}

/// Execute `setup` steps sequentially before load phases begin.
///
/// Extracted variables are inserted into `shared_vars` (via `ArcSwap`), and any sensitive
/// extracted values (`extract.secret` or sensitive field name) are registered in `redactor`.
pub async fn run_setup(
    setup: &[StepConfig],
    target_base: &str,
    pool: &TransportPool,
    ssrf_policy: Option<&SsrfPolicy>,
    shared_vars: &SharedVars,
    redactor: &Redactor,
    cookies: Option<&VuCookieJar>,
) -> Result<(), LifecycleError> {
    if setup.is_empty() {
        return Ok(());
    }

    let mut ctx = (**shared_vars.load()).clone();
    for (idx, step) in setup.iter().enumerate() {
        let compiled = CompiledStep::compile(step, idx, &format!("/setup/{idx}"))?;
        let (req, _url) = compiled.render_request(target_base, &ctx)?;
        let resp = execute_compiled_step(pool, 0, 0, req, cookies, ssrf_policy)
            .await
            .map_err(|source| LifecycleError::Transport {
                step: compiled.label.clone(),
                source,
            })?;

        let status = resp.status.as_u16();
        let json_body: Option<Value> = serde_json::from_slice(&resp.body).ok();

        if compiled.checks.is_empty() {
            if status >= 400 {
                return Err(LifecycleError::HttpStatus {
                    step: compiled.label,
                    status,
                });
            }
        } else {
            evaluate_compiled_checks(&compiled.checks, status, json_body.as_ref()).map_err(
                |source| LifecycleError::Check {
                    step: compiled.label.clone(),
                    source,
                },
            )?;
        }

        let extracted = extract_from_response(
            &compiled.label,
            &compiled.extracts,
            json_body.as_ref(),
            &header_map_to_pairs(&resp.headers),
        )?;
        for (name, val, is_secret) in extracted {
            if is_secret || is_sensitive_field_name(&name) {
                redactor.add_header_secret(&val);
            }
            ctx.insert(name, val);
        }
    }

    shared_vars.store(Arc::new(ctx));
    Ok(())
}

/// Handle to the background `auth.refresh_interval` refresher task.
pub struct AuthRefresher {
    stop_tx: watch::Sender<bool>,
    handle: JoinHandle<()>,
}

impl AuthRefresher {
    /// Stop the background auth refresh task and await its completion.
    pub async fn stop(self) {
        let _ = self.stop_tx.send(true);
        let _ = self.handle.await;
    }
}

/// Execute the configured auth token strategy once immediately (so initial tokens are available
/// before traffic starts) and spawn a background refresher publishing new tokens into
/// `shared_vars` via `arc-swap`.
///
/// `auth.step` refreshes every `auth.refresh_interval`. `aws_sigv4` / `mtls_client_rotation`
/// are applied by the transport layer, so with no token strategy this returns an idle handle.
pub async fn start_auth_refresh(
    auth: &AuthConfig,
    target_base: &str,
    pool: Arc<TransportPool>,
    ssrf_policy: Option<SsrfPolicy>,
    shared_vars: SharedVars,
    redactor: Redactor,
    secret_files: &SecretFileSource,
) -> Result<AuthRefresher, LifecycleError> {
    let source = AuthTokenSource::from_config(auth, secret_files, &redactor)?;
    let (stop_tx, mut stop_rx) = watch::channel(false);
    let Some(source) = source else {
        let handle = tokio::spawn(async move {
            while stop_rx.changed().await.is_ok() {
                if *stop_rx.borrow() {
                    break;
                }
            }
        });
        return Ok(AuthRefresher { stop_tx, handle });
    };

    // Run the initial token acquisition synchronously before load phases begin.
    let mut next = source
        .run_once(
            target_base,
            &pool,
            ssrf_policy.as_ref(),
            &shared_vars,
            &redactor,
        )
        .await?;

    let target = target_base.to_string();
    let handle = tokio::spawn(async move {
        loop {
            tokio::select! {
                biased;
                changed = stop_rx.changed() => {
                    if changed.is_err() || *stop_rx.borrow() {
                        break;
                    }
                }
                () = tokio::time::sleep(next) => {
                    next = match source
                        .run_once(&target, &pool, ssrf_policy.as_ref(), &shared_vars, &redactor)
                        .await
                    {
                        Ok(d) => d,
                        // Best-effort: keep the previous token and retry on the base cadence.
                        Err(_) => source.retry_interval(),
                    };
                }
            }
        }
    });

    Ok(AuthRefresher { stop_tx, handle })
}

/// A compiled auth token strategy.
enum AuthTokenSource {
    Step {
        compiled: Arc<CompiledStep>,
        interval: Duration,
    },
    OAuth2 {
        cfg: OAuth2ClientCredentialsConfig,
        fallback: Duration,
    },
    Jwt {
        cfg: JwtAssertionConfig,
        key: Arc<JwtSigningKey>,
        ttl: Duration,
        fallback: Duration,
    },
}

/// Refresh cadence used when a token endpoint omits `expires_in` and no `refresh_interval` is set.
const DEFAULT_TOKEN_REFRESH: Duration = Duration::from_secs(300);

fn auth_error(strategy: &str, detail: impl Into<String>) -> LifecycleError {
    LifecycleError::Auth {
        strategy: strategy.to_string(),
        detail: detail.into(),
    }
}

impl AuthTokenSource {
    fn from_config(
        auth: &AuthConfig,
        secret_files: &SecretFileSource,
        redactor: &Redactor,
    ) -> Result<Option<Self>, LifecycleError> {
        let base_interval = auth.refresh_interval_duration()?;
        if let Some(step) = &auth.step {
            let interval = base_interval.ok_or_else(|| {
                LifecycleError::Config(ConfigError::SemanticValidation {
                    instance_path: "/auth/refresh_interval".to_string(),
                    message: "auth.refresh_interval is required when auth.step is set".to_string(),
                })
            })?;
            let compiled = Arc::new(CompiledStep::compile(step, 0, "/auth/step")?);
            return Ok(Some(Self::Step { compiled, interval }));
        }
        if let Some(cfg) = &auth.oauth2_client_credentials {
            redactor.add_global_secret(&cfg.client_secret);
            return Ok(Some(Self::OAuth2 {
                cfg: cfg.clone(),
                fallback: base_interval.unwrap_or(DEFAULT_TOKEN_REFRESH),
            }));
        }
        if let Some(cfg) = &auth.jwt_assertion {
            let alg =
                JwtAlg::parse(&cfg.alg).map_err(|e| auth_error("jwt_assertion", e.to_string()))?;
            let pem = secret_files
                .read(&cfg.private_key_path)
                .map_err(|e| auth_error("jwt_assertion", e.to_string()))?;
            let key = JwtSigningKey::from_pem(&pem, alg)
                .map_err(|e| auth_error("jwt_assertion", e.to_string()))?;
            let ttl = cfg.ttl_duration()?;
            return Ok(Some(Self::Jwt {
                cfg: cfg.clone(),
                key: Arc::new(key),
                ttl,
                fallback: base_interval.unwrap_or_else(|| refresh_fraction(ttl)),
            }));
        }
        Ok(None)
    }

    fn retry_interval(&self) -> Duration {
        match self {
            Self::Step { interval, .. } => *interval,
            Self::OAuth2 { fallback, .. } | Self::Jwt { fallback, .. } => {
                // Retry failed acquisitions sooner than the steady-state cadence.
                (*fallback / 4).max(Duration::from_secs(1))
            }
        }
    }

    /// Acquire a token once; returns the delay until the next refresh.
    async fn run_once(
        &self,
        target_base: &str,
        pool: &TransportPool,
        ssrf_policy: Option<&SsrfPolicy>,
        shared_vars: &SharedVars,
        redactor: &Redactor,
    ) -> Result<Duration, LifecycleError> {
        match self {
            Self::Step { compiled, interval } => {
                run_auth_once(
                    compiled,
                    target_base,
                    pool,
                    ssrf_policy,
                    shared_vars,
                    redactor,
                )
                .await?;
                Ok(*interval)
            }
            Self::OAuth2 { cfg, fallback } => {
                let (body, basic) = match cfg.auth_method.unwrap_or_default() {
                    OAuth2ClientAuthMethod::ClientSecretPost => (
                        Zeroizing::new(client_credentials_form(
                            &cfg.client_id,
                            &cfg.client_secret,
                            cfg.scope.as_deref(),
                            cfg.audience.as_deref(),
                        )),
                        None,
                    ),
                    OAuth2ClientAuthMethod::ClientSecretBasic => {
                        let mut ser = url::form_urlencoded::Serializer::new(String::new());
                        ser.append_pair("grant_type", "client_credentials");
                        if let Some(scope) = cfg.scope.as_deref() {
                            ser.append_pair("scope", scope);
                        }
                        if let Some(aud) = cfg.audience.as_deref() {
                            ser.append_pair("audience", aud);
                        }
                        let enc = |v: &str| {
                            url::form_urlencoded::byte_serialize(v.as_bytes()).collect::<String>()
                        };
                        let creds = Zeroizing::new(format!(
                            "{}:{}",
                            enc(&cfg.client_id),
                            enc(&cfg.client_secret)
                        ));
                        let basic = Zeroizing::new(format!(
                            "Basic {}",
                            base64::engine::general_purpose::STANDARD.encode(creds.as_bytes())
                        ));
                        (Zeroizing::new(ser.finish()), Some(basic))
                    }
                };
                let token = request_token(
                    "oauth2_client_credentials",
                    &cfg.token_url,
                    &body,
                    basic.as_deref().map(String::as_str),
                    pool,
                    ssrf_policy,
                    redactor,
                )
                .await?;
                publish_token(cfg.token_var(), &token.access_token, shared_vars, redactor);
                Ok(token.refresh_after(*fallback))
            }
            Self::Jwt {
                cfg,
                key,
                ttl,
                fallback,
            } => {
                let subject = cfg.subject.as_deref().unwrap_or(&cfg.issuer);
                let claims = build_assertion_claims(
                    &cfg.issuer,
                    subject,
                    &cfg.audience,
                    *ttl,
                    std::time::SystemTime::now(),
                    None,
                );
                let assertion = Zeroizing::new(
                    sign_jwt(cfg.kid.as_deref(), &claims, key)
                        .map_err(|e| auth_error("jwt_assertion", e.to_string()))?,
                );
                if let Some(token_url) = &cfg.token_url {
                    let body = Zeroizing::new(jwt_bearer_form(&assertion, cfg.scope.as_deref()));
                    let token = request_token(
                        "jwt_assertion",
                        token_url,
                        &body,
                        None,
                        pool,
                        ssrf_policy,
                        redactor,
                    )
                    .await?;
                    publish_token(cfg.token_var(), &token.access_token, shared_vars, redactor);
                    Ok(token.refresh_after(*fallback))
                } else {
                    publish_token(cfg.token_var(), &assertion, shared_vars, redactor);
                    Ok(*fallback)
                }
            }
        }
    }
}

/// 80% of `d`, at least one second.
fn refresh_fraction(d: Duration) -> Duration {
    d.mul_f64(0.8).max(Duration::from_secs(1))
}

/// Store `token` in `shared_vars[var]` and taint it in the [`Redactor`].
fn publish_token(var: &str, token: &str, shared_vars: &SharedVars, redactor: &Redactor) {
    redactor.add_header_secret(token);
    let mut next = (**shared_vars.load()).clone();
    next.insert(var.to_string(), token.to_string());
    shared_vars.store(Arc::new(next));
}

/// Maximum token endpoint response body accepted.
const MAX_TOKEN_RESPONSE_BYTES: usize = 256 * 1024;

/// POST a form to an OAuth2 token endpoint through the SSRF-checked [`TransportPool`].
async fn request_token(
    strategy: &str,
    token_url: &str,
    form: &str,
    authorization: Option<&str>,
    pool: &TransportPool,
    ssrf_policy: Option<&SsrfPolicy>,
    redactor: &Redactor,
) -> Result<OAuthToken, LifecycleError> {
    let uri: Uri = token_url.parse().map_err(|e| LifecycleError::InvalidUri {
        uri: token_url.to_string(),
        detail: format!("{e}"),
    })?;
    let mut headers = HeaderMap::new();
    headers.insert(
        http::header::CONTENT_TYPE,
        HeaderValue::from_static("application/x-www-form-urlencoded"),
    );
    headers.insert(
        http::header::ACCEPT,
        HeaderValue::from_static("application/json"),
    );
    if let Some(auth) = authorization {
        let mut v = HeaderValue::from_str(auth)
            .map_err(|_| auth_error(strategy, "invalid client credentials for Basic auth"))?;
        v.set_sensitive(true);
        headers.insert(http::header::AUTHORIZATION, v);
    }
    let req = TransportRequest {
        method: Method::POST,
        uri,
        headers,
        body: RequestBody::Bytes(Bytes::copy_from_slice(form.as_bytes())),
    };
    let step = || format!("auth/{strategy}");
    // Token endpoint calls are a single hop that is never SigV4-signed: the pool's request
    // signer (`auth.aws_sigv4`) targets the user's AWS service, and signing here would replace
    // Basic client auth and leak the AWS key id / session token to the IdP. Redirects are never
    // followed (a 307/308 would replay the secret form body to another origin); any 3xx fails
    // below. The SSRF policy still applies to the token URL.
    let policy = ssrf_policy.or_else(|| pool.ssrf_policy());
    if let Some(policy) = policy {
        let url = url::Url::parse(token_url).map_err(|e| LifecycleError::InvalidUri {
            uri: token_url.to_string(),
            detail: format!("{e}"),
        })?;
        policy
            .validate_url_pre_dns(&url)
            .map_err(|e| LifecycleError::Transport {
                step: step(),
                source: TransportError::from(e),
            })?;
    }
    let resp = pool
        .execute_hop(0, 0, req, None, policy, false)
        .await
        .map_err(|source| LifecycleError::Transport {
            step: step(),
            source,
        })?;
    let status = resp.status.as_u16();
    if status >= 300 {
        return Err(LifecycleError::HttpStatus {
            step: step(),
            status,
        });
    }
    if resp.body.len() > MAX_TOKEN_RESPONSE_BYTES {
        return Err(auth_error(strategy, "token response exceeds 256 KiB"));
    }
    parse_token_response(&resp.body)
        .map_err(|e| auth_error(strategy, redactor.scrub_str(&e.to_string())))
}

async fn run_auth_once(
    compiled: &CompiledStep,
    target_base: &str,
    pool: &TransportPool,
    ssrf_policy: Option<&SsrfPolicy>,
    shared_vars: &SharedVars,
    redactor: &Redactor,
) -> Result<(), LifecycleError> {
    let current = shared_vars.load();
    let (req, _url) = compiled.render_request(target_base, &current)?;
    let resp = execute_compiled_step(pool, 0, 0, req, None, ssrf_policy)
        .await
        .map_err(|source| LifecycleError::Transport {
            step: compiled.label.clone(),
            source,
        })?;

    let status = resp.status.as_u16();
    let json_body: Option<Value> = serde_json::from_slice(&resp.body).ok();

    if compiled.checks.is_empty() {
        if status >= 400 {
            return Err(LifecycleError::HttpStatus {
                step: compiled.label.clone(),
                status,
            });
        }
    } else {
        evaluate_compiled_checks(&compiled.checks, status, json_body.as_ref()).map_err(
            |source| LifecycleError::Check {
                step: compiled.label.clone(),
                source,
            },
        )?;
    }

    let extracted = extract_from_response(
        &compiled.label,
        &compiled.extracts,
        json_body.as_ref(),
        &header_map_to_pairs(&resp.headers),
    )?;
    let mut next_ctx = (**shared_vars.load()).clone();
    for (name, val, is_secret) in extracted {
        if is_secret || is_sensitive_field_name(&name) {
            redactor.add_header_secret(&val);
        }
        next_ctx.insert(name, val);
    }
    shared_vars.store(Arc::new(next_ctx));
    Ok(())
}

/// Summary of best-effort `teardown` execution.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct TeardownReport {
    pub attempted_steps: usize,
    pub succeeded_steps: usize,
    pub failed_steps: usize,
    pub timed_out: bool,
    pub hard_aborted: bool,
    pub errors: Vec<String>,
}

/// Execute `teardown` steps best-effort, bounded by `graceful_stop` and aborted immediately
/// if a second `SIGINT` (`signal.stage() >= 2`) arrives.
#[allow(clippy::too_many_arguments)]
pub async fn run_teardown(
    teardown: &[StepConfig],
    target_base: &str,
    pool: &TransportPool,
    ssrf_policy: Option<&SsrfPolicy>,
    shared_vars: &SharedVars,
    redactor: &Redactor,
    graceful_stop: Duration,
    signal: &ShutdownSignal,
) -> TeardownReport {
    if teardown.is_empty() || signal.stage() >= 2 {
        return TeardownReport {
            hard_aborted: signal.stage() >= 2,
            ..Default::default()
        };
    }

    let mut stage_rx = signal.subscribe();
    let exec_fut = execute_teardown_steps(
        teardown,
        target_base,
        pool,
        ssrf_policy,
        shared_vars,
        redactor,
    );

    tokio::select! {
        biased;
        _ = wait_for_hard_stop(&mut stage_rx) => {
            TeardownReport {
                hard_aborted: true,
                ..Default::default()
            }
        }
        _ = tokio::time::sleep(graceful_stop) => {
            TeardownReport {
                timed_out: true,
                ..Default::default()
            }
        }
        report = exec_fut => report,
    }
}

async fn wait_for_hard_stop(rx: &mut watch::Receiver<u8>) {
    while *rx.borrow() < 2 {
        if rx.changed().await.is_err() {
            std::future::pending::<()>().await;
        }
    }
}

async fn execute_teardown_steps(
    teardown: &[StepConfig],
    target_base: &str,
    pool: &TransportPool,
    ssrf_policy: Option<&SsrfPolicy>,
    shared_vars: &SharedVars,
    redactor: &Redactor,
) -> TeardownReport {
    let mut report = TeardownReport::default();
    let mut ctx = (**shared_vars.load()).clone();

    for (idx, step) in teardown.iter().enumerate() {
        report.attempted_steps += 1;
        let compiled = match CompiledStep::compile(step, idx, &format!("/teardown/{idx}")) {
            Ok(c) => c,
            Err(err) => {
                report.failed_steps += 1;
                report.errors.push(redactor.scrub_str(&err.to_string()));
                continue;
            }
        };

        let (req, _) = match compiled.render_request(target_base, &ctx) {
            Ok(r) => r,
            Err(err) => {
                report.failed_steps += 1;
                report.errors.push(redactor.scrub_str(&err.to_string()));
                continue;
            }
        };

        match execute_compiled_step(pool, 0, 0, req, None, ssrf_policy).await {
            Ok(resp) => {
                let status = resp.status.as_u16();
                let json_body: Option<Value> = serde_json::from_slice(&resp.body).ok();
                if let Err(err) =
                    evaluate_compiled_checks(&compiled.checks, status, json_body.as_ref())
                {
                    report.failed_steps += 1;
                    report.errors.push(redactor.scrub_str(&err.to_string()));
                } else if compiled.checks.is_empty() && status >= 400 {
                    report.failed_steps += 1;
                    report.errors.push(format!(
                        "teardown step '{}' returned HTTP {status}",
                        compiled.label
                    ));
                } else {
                    if let Ok(extracted) = extract_from_response(
                        &compiled.label,
                        &compiled.extracts,
                        json_body.as_ref(),
                        &header_map_to_pairs(&resp.headers),
                    ) {
                        for (name, val, is_secret) in extracted {
                            if is_secret || is_sensitive_field_name(&name) {
                                redactor.add_header_secret(&val);
                            }
                            ctx.insert(name, val);
                        }
                    }
                    report.succeeded_steps += 1;
                }
            }
            Err(err) => {
                report.failed_steps += 1;
                report.errors.push(redactor.scrub_str(&err.to_string()));
            }
        }
    }

    report
}

/// Create an initial [`SharedVars`] seeded with optional static key-value pairs.
#[must_use]
pub fn new_shared_vars(initial: BTreeMap<String, String>) -> SharedVars {
    let mut ctx = TemplateContext::new();
    for (k, v) in initial {
        ctx.insert(k, v);
    }
    Arc::new(ArcSwap::from_pointee(ctx))
}

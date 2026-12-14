//! Core step compilation (`CompiledStep::compile`, `compile_for_kind`) for HTTP, WebSocket,
//! SSE, and protocol dispatch.

use base64::Engine as _;
use bytes::Bytes;
use http::Method;
use serde_json::Value;

use crate::config::checks::{CompiledJsonPathCheck, compile_jsonpath};
use crate::config::{
    CheckConfig, ConfigError, ExtractSource, GraphQlRequestConfig, SpecKind, SsePreset, StepConfig,
    WsSubprotocol, parse_duration,
};
use crate::feeders::template::CompiledTemplate;

use super::compile_protocols::compile_grpc_step;
#[cfg(feature = "llm")]
use super::compile_protocols::{CompiledLlmSse, compile_llm_sse_fields};
use super::types::{
    CompiledCheck, CompiledExtractSource, CompiledExtractor, CompiledGraphQlWs, CompiledStep,
    CompiledStepKind, LifecycleError,
};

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
            SpecKind::Grpc => compile_grpc_step(step, step_idx, instance_path)?,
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
                let CompiledLlmSse {
                    llm,
                    llm_request,
                    agentic,
                    tool_handlers,
                } = compile_llm_sse_fields(protocol, sse, instance_path)?;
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
}

pub(super) fn compile_json_template(
    value: &Value,
    field: String,
) -> Result<CompiledTemplate, LifecycleError> {
    let serialized = serde_json::to_string(value).map_err(|e| ConfigError::SemanticValidation {
        instance_path: field.clone(),
        message: format!("failed to serialize json payload: {e}"),
    })?;
    CompiledTemplate::compile(&serialized)
        .map_err(|source| LifecycleError::Template { field, source })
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

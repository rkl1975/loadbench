//! Protocol-specific step compilation helpers for gRPC, LLM, and agentic SSE steps.

use crate::config::{ConfigError, StepConfig, parse_duration};
use crate::feeders::template::CompiledTemplate;

use super::compile::compile_json_template;
use super::types::{CompiledStepKind, LifecycleError};

#[cfg(feature = "llm")]
pub(super) struct CompiledLlmSse {
    pub(super) llm: Option<crate::protocols::llm::LlmStreamSpec>,
    pub(super) llm_request: Option<Box<crate::feeders::llm_prompt::CompiledLlmPrompt>>,
    pub(super) agentic: Option<crate::protocols::llm_conversation::ConversationLimits>,
    pub(super) tool_handlers:
        Option<std::sync::Arc<crate::engine::tool_dispatch::CompiledToolHandlers>>,
}

pub(super) fn compile_grpc_step(
    step: &StepConfig,
    step_idx: usize,
    instance_path: &str,
) -> Result<(String, CompiledStepKind), LifecycleError> {
    let Some(grpc) = &step.grpc else {
        return Err(ConfigError::SemanticValidation {
            instance_path: instance_path.to_string(),
            message: "step must define 'grpc' block when kind is 'grpc'".to_string(),
        }
        .into());
    };
    let label =
        crate::metrics::derive_step_label(step.name.as_deref(), step_idx, "GRPC", &grpc.method);
    let mut metadata = Vec::with_capacity(grpc.metadata.len());
    for (k, v) in &grpc.metadata {
        let tmpl = CompiledTemplate::compile(v).map_err(|source| LifecycleError::Template {
            field: format!("{instance_path}/grpc/metadata/{k}"),
            source,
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
    Ok((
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
    ))
}

#[cfg(feature = "llm")]
pub(super) fn compile_llm_sse_fields(
    protocol: crate::config::SpecKind,
    sse: &crate::config::SseStepConfig,
    instance_path: &str,
) -> Result<CompiledLlmSse, LifecycleError> {
    let llm =
        match sse.profile.or((protocol == crate::config::SpecKind::Llm)
            .then_some(crate::config::LlmProfile::OpenaiChat))
        {
            Some(profile) => {
                let spec = crate::protocols::llm::LlmStreamSpec::new(profile, sse.custom.as_ref())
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
                        .and_then(crate::protocols::llm_tools::ToolSchemaSet::from_request_tools),
                };
                Some(match tools {
                    Some(tools) => spec.with_tools(tools),
                    None => spec,
                })
            }
            None => None,
        };
    let llm_request = match (&llm, &sse.llm) {
        (Some(stream), Some(cfg)) => Some(Box::new(
            crate::feeders::llm_prompt::CompiledLlmPrompt::compile(stream.profile, cfg).map_err(
                |e| LifecycleError::Template {
                    field: format!("{instance_path}/sse/llm/{}", e.field),
                    source: e.source,
                },
            )?,
        )),
        (None, Some(_)) => {
            return Err(ConfigError::SemanticValidation {
                instance_path: format!("{instance_path}/sse/llm"),
                message: "sse.llm requires an LLM profile: set sse.profile or use kind 'llm'"
                    .to_string(),
            }
            .into());
        }
        _ => None,
    };
    let agentic = match (&llm, &sse.agentic_loop) {
        (Some(_), Some(cfg)) => {
            Some(crate::protocols::llm_conversation::ConversationLimits::from_config(cfg))
        }
        (None, Some(_)) => {
            return Err(ConfigError::SemanticValidation {
                instance_path: format!("{instance_path}/sse/agentic_loop"),
                message:
                    "sse.agentic_loop requires an LLM profile: set sse.profile or use kind 'llm'"
                        .to_string(),
            }
            .into());
        }
        _ => None,
    };
    let tool_handlers = match (&agentic, &sse.agentic_loop) {
        (Some(_), Some(cfg)) => crate::engine::tool_dispatch::CompiledToolHandlers::compile(
            cfg,
            &format!("{instance_path}/sse/agentic_loop"),
        )?
        .map(std::sync::Arc::new),
        _ => None,
    };

    Ok(CompiledLlmSse {
        llm,
        llm_request,
        agentic,
        tool_handlers,
    })
}

//! Semantic validation for LLM streaming profiles, request presets, and agentic loops.

use super::ConfigError;
use super::types::{
    AgenticLoopConfig, LlmProfile, LlmRequestConfig, MAX_AGENTIC_CONTEXT_TOKENS, MAX_AGENTIC_TURNS,
    MAX_LLM_TEMPERATURE, MAX_LLM_TOOLS, MAX_TOOL_CALLS_PER_TURN, MAX_TOOL_PAYLOAD_BYTES, SpecKind,
    SseStepConfig,
};

/// Validate `sse.profile` / `sse.custom` (LLM decoding options) for an SSE-shaped step.
pub(super) fn validate_llm_profile(
    kind: SpecKind,
    sse: &SseStepConfig,
    instance_path: &str,
) -> Result<(), ConfigError> {
    let err = |suffix: &str, message: String| ConfigError::SemanticValidation {
        instance_path: format!("{instance_path}{suffix}"),
        message,
    };
    let effective = sse
        .profile
        .or((kind == SpecKind::Llm).then_some(LlmProfile::OpenaiChat));
    if kind == SpecKind::Llm && sse.preset.is_some() {
        return Err(err(
            "/preset",
            "sse.preset is not valid when kind is 'llm'".to_string(),
        ));
    }
    validate_custom_paths(effective, sse, &err)?;
    if let Some(request) = &sse.llm {
        validate_llm_request(effective, sse, request, instance_path)?;
    }
    if let Some(agentic) = &sse.agentic_loop {
        validate_agentic_loop(effective, sse, agentic, instance_path)?;
    }
    Ok(())
}

/// Validate `sse.agentic_loop` (M6 #117).
///
/// Per maintainer decision D7, multi-turn tool-call round-tripping is supported for the
/// `openai_chat` and `anthropic_messages` profiles only; every other profile is rejected here
/// (exit `3`).
fn validate_agentic_loop(
    effective: Option<LlmProfile>,
    sse: &SseStepConfig,
    cfg: &AgenticLoopConfig,
    instance_path: &str,
) -> Result<(), ConfigError> {
    let base = format!("{instance_path}/agentic_loop");
    let err = |suffix: &str, message: String| ConfigError::SemanticValidation {
        instance_path: format!("{base}{suffix}"),
        message,
    };
    match effective {
        None => {
            return Err(err(
                "",
                "sse.agentic_loop requires an LLM profile: set sse.profile or use kind 'llm'"
                    .to_string(),
            ));
        }
        Some(LlmProfile::OpenaiChat | LlmProfile::AnthropicMessages) => {}
        Some(other) => {
            return Err(err(
                "",
                format!(
                    "sse.agentic_loop supports profiles 'openai_chat' and 'anthropic_messages' only (tool-call round-tripping for '{}' is not implemented)",
                    other.as_str()
                ),
            ));
        }
    }
    if sse.llm.is_none() && sse.json.is_none() && sse.body.is_none() {
        return Err(err(
            "",
            "sse.agentic_loop needs a first request to seed the conversation: set sse.llm (recommended) or a JSON sse.json / sse.body with a 'messages' array".to_string(),
        ));
    }
    for (field, set) in [
        ("preset", sse.preset.is_some()),
        ("graphql", sse.graphql.is_some()),
    ] {
        if set {
            return Err(ConfigError::SemanticValidation {
                instance_path: format!("{instance_path}/{field}"),
                message: format!("sse.{field} cannot be combined with sse.agentic_loop"),
            });
        }
    }
    if !(1..=MAX_AGENTIC_TURNS).contains(&cfg.max_turns) {
        return Err(err(
            "/max_turns",
            format!("sse.agentic_loop.max_turns must be between 1 and {MAX_AGENTIC_TURNS}"),
        ));
    }
    if !(1..=MAX_AGENTIC_CONTEXT_TOKENS).contains(&cfg.max_context_tokens) {
        return Err(err(
            "/max_context_tokens",
            format!(
                "sse.agentic_loop.max_context_tokens must be between 1 and {MAX_AGENTIC_CONTEXT_TOKENS}"
            ),
        ));
    }
    if let Some(n) = cfg.max_tool_calls_per_turn
        && !(1..=MAX_TOOL_CALLS_PER_TURN).contains(&n)
    {
        return Err(err(
            "/max_tool_calls_per_turn",
            format!(
                "sse.agentic_loop.max_tool_calls_per_turn must be between 1 and {MAX_TOOL_CALLS_PER_TURN}"
            ),
        ));
    }
    for (field, value) in [
        ("max_tool_argument_bytes", cfg.max_tool_argument_bytes),
        ("max_tool_result_bytes", cfg.max_tool_result_bytes),
    ] {
        if let Some(n) = value
            && !(1..=MAX_TOOL_PAYLOAD_BYTES).contains(&n)
        {
            return Err(err(
                &format!("/{field}"),
                format!(
                    "sse.agentic_loop.{field} must be between 1 and {MAX_TOOL_PAYLOAD_BYTES} (64 KiB)"
                ),
            ));
        }
    }
    super::tool_handlers::validate_tool_handlers(cfg, &base)
}

/// Validate the `sse.llm` request preset (prompt / dataset / sampling / tools).
///
/// Feeder existence for `prompt_dataset` is a spec-level check
/// (`config::validate_prompt_dataset_references`).
fn validate_llm_request(
    effective: Option<LlmProfile>,
    sse: &SseStepConfig,
    req: &LlmRequestConfig,
    instance_path: &str,
) -> Result<(), ConfigError> {
    let base = format!("{instance_path}/llm");
    let err = |suffix: &str, message: String| ConfigError::SemanticValidation {
        instance_path: format!("{base}{suffix}"),
        message,
    };
    let Some(profile) = effective else {
        return Err(err(
            "",
            "sse.llm requires an LLM profile: set sse.profile or use kind 'llm'".to_string(),
        ));
    };
    if profile == LlmProfile::CustomSse {
        return Err(err(
            "",
            "sse.llm cannot render a request body for profile 'custom_sse' (unknown wire format); use sse.json or sse.body".to_string(),
        ));
    }
    for (field, set) in [
        ("json", sse.json.is_some()),
        ("body", sse.body.is_some()),
        ("preset", sse.preset.is_some()),
        ("graphql", sse.graphql.is_some()),
    ] {
        if set {
            return Err(ConfigError::SemanticValidation {
                instance_path: format!("{instance_path}/{field}"),
                message: format!(
                    "sse.{field} cannot be combined with sse.llm (the request body is rendered from sse.llm)"
                ),
            });
        }
    }

    let blank = |v: &Option<String>| v.as_deref().is_some_and(|s| s.trim().is_empty());
    match (&req.prompt, &req.prompt_dataset) {
        (Some(_), Some(_)) => {
            return Err(err(
                "/prompt_dataset",
                "sse.llm.prompt and sse.llm.prompt_dataset are mutually exclusive".to_string(),
            ));
        }
        (None, None) => {
            return Err(err(
                "",
                "sse.llm requires either 'prompt' (template) or 'prompt_dataset' (feeder name)"
                    .to_string(),
            ));
        }
        _ => {}
    }
    for (field, value) in [
        ("prompt", &req.prompt),
        ("prompt_dataset", &req.prompt_dataset),
        ("prompt_column", &req.prompt_column),
        ("system_prompt", &req.system_prompt),
        ("model", &req.model),
    ] {
        if blank(value) {
            return Err(err(
                &format!("/{field}"),
                format!("sse.llm.{field} must not be empty"),
            ));
        }
    }
    if req.prompt_column.is_some() && req.prompt_dataset.is_none() {
        return Err(err(
            "/prompt_column",
            "sse.llm.prompt_column requires sse.llm.prompt_dataset".to_string(),
        ));
    }

    match profile {
        LlmProfile::GeminiSse if req.model.is_some() => {
            return Err(err(
                "/model",
                "profile 'gemini_sse' takes the model in sse.path (e.g. /v1beta/models/<model>:streamGenerateContent?alt=sse), not sse.llm.model".to_string(),
            ));
        }
        LlmProfile::OpenaiChat | LlmProfile::OpenaiResponses | LlmProfile::AnthropicMessages
            if req.model.is_none() =>
        {
            return Err(err(
                "/model",
                format!("profile '{}' requires sse.llm.model", profile.as_str()),
            ));
        }
        _ => {}
    }

    match req.max_tokens {
        Some(0) => {
            return Err(err(
                "/max_tokens",
                "sse.llm.max_tokens must be at least 1".to_string(),
            ));
        }
        Some(n) if n > u64::from(u32::MAX) => {
            return Err(err(
                "/max_tokens",
                format!("sse.llm.max_tokens must not exceed {}", u32::MAX),
            ));
        }
        None if profile == LlmProfile::AnthropicMessages => {
            return Err(err(
                "/max_tokens",
                "profile 'anthropic_messages' requires sse.llm.max_tokens (the Messages API rejects requests without it)".to_string(),
            ));
        }
        _ => {}
    }
    if let Some(t) = req.temperature
        && !(t.is_finite() && (0.0..=MAX_LLM_TEMPERATURE).contains(&t))
    {
        return Err(err(
            "/temperature",
            format!("sse.llm.temperature must be between 0.0 and {MAX_LLM_TEMPERATURE}"),
        ));
    }

    if req.tools.len() > MAX_LLM_TOOLS {
        return Err(err(
            "/tools",
            format!("sse.llm.tools must not have more than {MAX_LLM_TOOLS} entries"),
        ));
    }
    let mut seen = std::collections::BTreeSet::new();
    for (idx, tool) in req.tools.iter().enumerate() {
        let tool_err =
            |suffix: &str, message: String| err(&format!("/tools/{idx}{suffix}"), message);
        let valid_name = !tool.name.is_empty()
            && tool.name.len() <= 64
            && tool
                .name
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'-');
        if !valid_name {
            return Err(tool_err(
                "/name",
                format!(
                    "tool name '{}' must match ^[A-Za-z0-9_-]{{1,64}}$",
                    tool.name
                ),
            ));
        }
        if !seen.insert(tool.name.as_str()) {
            return Err(tool_err(
                "/name",
                format!("duplicate tool name '{}'", tool.name),
            ));
        }
        let Some(params) = tool.parameters.as_object() else {
            return Err(tool_err(
                "/parameters",
                "tool parameters must be a JSON Schema object".to_string(),
            ));
        };
        if params
            .get("type")
            .is_some_and(|t| t.as_str() != Some("object"))
        {
            return Err(tool_err(
                "/parameters/type",
                "tool parameters schema must describe an object (type: object)".to_string(),
            ));
        }
        jsonschema::validator_for(&tool.parameters).map_err(|e| {
            tool_err(
                "/parameters",
                format!("tool parameters is not a valid JSON Schema: {e}"),
            )
        })?;
    }

    if let Some(extra) = &req.extra_body {
        let reserved = profile.reserved_request_keys();
        if let Some(key) = extra.keys().find(|k| reserved.contains(&k.as_str())) {
            return Err(err(
                &format!("/extra_body/{key}"),
                format!(
                    "sse.llm.extra_body may not set '{key}'; it is rendered from sse.llm for profile '{}'",
                    profile.as_str()
                ),
            ));
        }
        for key in ["stream_options", "generationConfig"] {
            if extra.get(key).is_some_and(|v| !v.is_object()) {
                return Err(err(
                    &format!("/extra_body/{key}"),
                    format!("sse.llm.extra_body.{key} must be an object"),
                ));
            }
        }
    }
    Ok(())
}

fn validate_custom_paths(
    effective: Option<LlmProfile>,
    sse: &SseStepConfig,
    err: &dyn Fn(&str, String) -> ConfigError,
) -> Result<(), ConfigError> {
    match (effective, &sse.custom) {
        (Some(LlmProfile::CustomSse), None) => Err(err(
            "/custom",
            "sse.profile 'custom_sse' requires an 'sse.custom' block of JSONPath selectors"
                .to_string(),
        )),
        (Some(LlmProfile::CustomSse), Some(paths)) => {
            for (field, path) in [
                ("content", &paths.content),
                ("reasoning", &paths.reasoning),
                ("finish_reason", &paths.finish_reason),
                ("prompt_tokens", &paths.prompt_tokens),
                ("completion_tokens", &paths.completion_tokens),
                ("cached_tokens", &paths.cached_tokens),
                ("reasoning_tokens", &paths.reasoning_tokens),
            ] {
                if let Some(p) = path {
                    serde_json_path::JsonPath::parse(p).map_err(|e| {
                        err(
                            &format!("/custom/{field}"),
                            format!("invalid JSONPath '{p}': {e}"),
                        )
                    })?;
                }
            }
            Ok(())
        }
        (_, Some(_)) => Err(err(
            "/custom",
            "sse.custom is only valid with sse.profile 'custom_sse'".to_string(),
        )),
        (_, None) => Ok(()),
    }
}

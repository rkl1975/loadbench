//! Deterministic request-side token estimation and metadata extraction for LLM bodies.

use serde_json::Value;

use crate::config::LlmProfile;
use crate::protocols::llm::estimate_tokens_from_chars;

/// Request-side facts extracted from an LLM request body before it is sent.
///
/// Built by [`LlmRequestEstimate::from_body`] inside the LLM choke point for every call, so it
/// is available to telemetry (#113), the cost ledger (#120: pre-flight reservation uses
/// `estimated_prompt_tokens` and `max_tokens`) and the agentic loop (#117).
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct LlmRequestEstimate {
    /// Characters of prompt-bearing text (see [`LlmRequestEstimate::from_value`]).
    pub prompt_chars: u64,
    /// `ceil(prompt_chars / 4)`: the deterministic input-token fallback.
    pub estimated_prompt_tokens: u64,
    /// Requested output-token cap, if the body sets one.
    pub max_tokens: Option<u64>,
    /// Model named by the body (or, for `gemini_sse`, by the `/models/<model>:` URL segment).
    pub model: Option<String>,
}

impl LlmRequestEstimate {
    /// Estimate from a raw request body. Non-JSON bodies count every character of the
    /// (lossily decoded) body text; a missing body yields zero.
    #[must_use]
    pub fn from_body(profile: LlmProfile, uri_path: &str, body: Option<&[u8]>) -> Self {
        let mut est = match body {
            None => Self::default(),
            Some(bytes) => match serde_json::from_slice::<Value>(bytes) {
                Ok(v) => Self::from_value(profile, &v),
                Err(_) => {
                    let chars = String::from_utf8_lossy(bytes).chars().count() as u64;
                    Self {
                        prompt_chars: chars,
                        estimated_prompt_tokens: estimate_tokens_from_chars(chars),
                        ..Self::default()
                    }
                }
            },
        };
        if profile == LlmProfile::GeminiSse
            && let Some(model) = gemini_model_from_path(uri_path)
        {
            est.model = Some(model);
        }
        est
    }

    /// Estimate from a parsed JSON request body.
    ///
    /// Prompt-bearing fields per profile: `openai_chat`: `messages`, `tools`;
    /// `openai_responses`: `instructions`, `input`, `tools`; `anthropic_messages`: `system`,
    /// `messages`, `tools`; `gemini_sse`: `systemInstruction`, `contents`, `tools`;
    /// `custom_sse`: the whole body. Within message fields every string value counts except
    /// the values of `role` and `type` keys; `tools` count as their compact JSON text (the
    /// schemas are injected into the model's prompt).
    #[must_use]
    pub fn from_value(profile: LlmProfile, body: &Value) -> Self {
        let message_fields: &[&str] = match profile {
            LlmProfile::OpenaiChat => &["messages"],
            LlmProfile::OpenaiResponses => &["instructions", "input"],
            LlmProfile::AnthropicMessages => &["system", "messages"],
            LlmProfile::GeminiSse => &["systemInstruction", "system_instruction", "contents"],
            LlmProfile::CustomSse => &[],
        };
        let mut chars = 0u64;
        if profile == LlmProfile::CustomSse {
            chars += text_chars(body);
        } else {
            for field in message_fields {
                if let Some(v) = body.get(*field) {
                    chars += text_chars(v);
                }
            }
            if let Some(tools) = body.get("tools").filter(|t| !t.is_null()) {
                chars += tools.to_string().chars().count() as u64;
            }
        }
        let u = |v: Option<&Value>| v.and_then(Value::as_u64);
        let max_tokens = match profile {
            LlmProfile::OpenaiChat => {
                u(body.get("max_completion_tokens")).or_else(|| u(body.get("max_tokens")))
            }
            LlmProfile::OpenaiResponses => u(body.get("max_output_tokens")),
            LlmProfile::AnthropicMessages => u(body.get("max_tokens")),
            LlmProfile::GeminiSse => u(body
                .get("generationConfig")
                .and_then(|g| g.get("maxOutputTokens")))
            .or_else(|| {
                u(body
                    .get("generation_config")
                    .and_then(|g| g.get("max_output_tokens")))
            }),
            LlmProfile::CustomSse => u(body.get("max_tokens"))
                .or_else(|| u(body.get("max_new_tokens")))
                .or_else(|| u(body.get("parameters").and_then(|p| p.get("max_new_tokens")))),
        };
        Self {
            prompt_chars: chars,
            estimated_prompt_tokens: estimate_tokens_from_chars(chars),
            max_tokens,
            model: body
                .get("model")
                .and_then(Value::as_str)
                .map(str::to_string),
        }
    }
}

/// Characters of every string value under `v`, skipping `role` / `type` values.
///
/// Additive over arrays, so the agentic loop's `ConversationState` can keep a running per-message
/// total that always equals [`LlmRequestEstimate::from_value`] on the rendered body.
pub(crate) fn text_chars(v: &Value) -> u64 {
    match v {
        Value::String(s) => s.chars().count() as u64,
        Value::Array(items) => items.iter().map(text_chars).sum(),
        Value::Object(map) => map
            .iter()
            .filter(|(k, _)| !matches!(k.as_str(), "role" | "type"))
            .map(|(_, v)| text_chars(v))
            .sum(),
        Value::Null | Value::Bool(_) | Value::Number(_) => 0,
    }
}

/// `/v1beta/models/gemini-x:streamGenerateContent` -> `gemini-x`.
fn gemini_model_from_path(path: &str) -> Option<String> {
    let path = path.split('?').next().unwrap_or(path);
    let rest = if let Some(idx) = path.find("/models/") {
        &path[idx + "/models/".len()..]
    } else {
        path.strip_prefix("models/")?
    };
    let model = rest.split([':', '/']).next()?.trim();
    (!model.is_empty()).then(|| model.to_string())
}

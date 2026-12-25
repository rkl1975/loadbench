//! Provider-specific streaming LLM request body construction.

use serde_json::{Map, Number, Value, json};

use super::messages::{LlmMessage, render_messages};
use crate::config::{LlmProfile, LlmToolConfig};

/// Provider-neutral inputs of one LLM request.
#[derive(Debug, Clone, Copy, Default)]
pub struct LlmRequestParts<'a> {
    /// Model name (ignored by `gemini_sse`, which carries it in the URL path).
    pub model: Option<&'a str>,
    pub system: Option<&'a str>,
    pub messages: &'a [LlmMessage],
    pub max_tokens: Option<u64>,
    pub temperature: Option<f64>,
    pub tools: &'a [LlmToolConfig],
    /// Extra top-level body fields; rendered fields win on collision. `stream_options`
    /// (`openai_chat`) and `generationConfig` (`gemini_sse`) objects are merged key-by-key.
    pub extra_body: Option<&'a Map<String, Value>>,
}

/// Render a streaming request body for `profile`.
///
/// | profile | system | turns | output cap | tools |
/// |---|---|---|---|---|
/// | `openai_chat` (and `custom_sse`) | `messages[0]` role `system` | `messages[]` | `max_tokens` | `{type: function, function: {name, description, parameters}}` |
/// | `openai_responses` | `instructions` | `input[]` | `max_output_tokens` | `{type: function, name, description, parameters}` |
/// | `anthropic_messages` | `system` | `messages[]` | `max_tokens` | `{name, description, input_schema}` |
/// | `gemini_sse` | `systemInstruction.parts[0].text` | `contents[]` (`user` / `model`) | `generationConfig.maxOutputTokens` | `[{functionDeclarations: [...]}]` |
///
/// Every body except Gemini's (streamed via `?alt=sse`) sets `stream: true`; `openai_chat`
/// also asks for a final usage chunk (`stream_options.include_usage`) unless `extra_body`
/// overrides it.
#[must_use]
pub fn build_request_body(profile: LlmProfile, parts: &LlmRequestParts<'_>) -> Value {
    let mut body = parts.extra_body.cloned().unwrap_or_default();
    let temperature = parts
        .temperature
        .and_then(Number::from_f64)
        .map(Value::Number);
    match profile {
        LlmProfile::OpenaiChat | LlmProfile::CustomSse => {
            put_opt_str(&mut body, "model", parts.model);
            let mut messages = Vec::with_capacity(parts.messages.len() + 1);
            if let Some(system) = parts.system {
                messages.push(json!({ "role": "system", "content": system }));
            }
            messages.extend(render_messages(profile, parts.messages));
            body.insert("messages".into(), Value::Array(messages));
            body.insert("stream".into(), Value::Bool(true));
            let mut stream_options = body
                .remove("stream_options")
                .and_then(|v| match v {
                    Value::Object(m) => Some(m),
                    _ => None,
                })
                .unwrap_or_default();
            stream_options
                .entry("include_usage")
                .or_insert(Value::Bool(true));
            body.insert("stream_options".into(), Value::Object(stream_options));
            put_opt(&mut body, "max_tokens", parts.max_tokens.map(Value::from));
            put_opt(&mut body, "temperature", temperature);
            if !parts.tools.is_empty() {
                let tools = parts
                    .tools
                    .iter()
                    .map(|t| {
                        let mut f = Map::new();
                        f.insert("name".into(), Value::String(t.name.clone()));
                        put_opt_str(&mut f, "description", t.description.as_deref());
                        f.insert("parameters".into(), t.parameters.clone());
                        json!({ "type": "function", "function": f })
                    })
                    .collect();
                body.insert("tools".into(), Value::Array(tools));
            }
        }
        LlmProfile::OpenaiResponses => {
            put_opt_str(&mut body, "model", parts.model);
            put_opt_str(&mut body, "instructions", parts.system);
            body.insert(
                "input".into(),
                Value::Array(render_messages(profile, parts.messages)),
            );
            body.insert("stream".into(), Value::Bool(true));
            put_opt(
                &mut body,
                "max_output_tokens",
                parts.max_tokens.map(Value::from),
            );
            put_opt(&mut body, "temperature", temperature);
            if !parts.tools.is_empty() {
                let tools = parts
                    .tools
                    .iter()
                    .map(|t| {
                        let mut f = Map::new();
                        f.insert("type".into(), Value::String("function".into()));
                        f.insert("name".into(), Value::String(t.name.clone()));
                        put_opt_str(&mut f, "description", t.description.as_deref());
                        f.insert("parameters".into(), t.parameters.clone());
                        Value::Object(f)
                    })
                    .collect();
                body.insert("tools".into(), Value::Array(tools));
            }
        }
        LlmProfile::AnthropicMessages => {
            put_opt_str(&mut body, "model", parts.model);
            put_opt_str(&mut body, "system", parts.system);
            body.insert(
                "messages".into(),
                Value::Array(render_messages(profile, parts.messages)),
            );
            body.insert("stream".into(), Value::Bool(true));
            put_opt(&mut body, "max_tokens", parts.max_tokens.map(Value::from));
            put_opt(&mut body, "temperature", temperature);
            if !parts.tools.is_empty() {
                let tools = parts
                    .tools
                    .iter()
                    .map(|t| {
                        let mut f = Map::new();
                        f.insert("name".into(), Value::String(t.name.clone()));
                        put_opt_str(&mut f, "description", t.description.as_deref());
                        f.insert("input_schema".into(), t.parameters.clone());
                        Value::Object(f)
                    })
                    .collect();
                body.insert("tools".into(), Value::Array(tools));
            }
        }
        LlmProfile::GeminiSse => {
            // Gemini routes the model via the `/models/<name>:` URL path segment and ignores body
            // `model`, so strip any `extra_body.model` decoy.
            body.remove("model");
            if let Some(system) = parts.system {
                body.insert(
                    "systemInstruction".into(),
                    json!({ "parts": [{ "text": system }] }),
                );
            }
            body.insert(
                "contents".into(),
                Value::Array(render_messages(profile, parts.messages)),
            );
            let mut gen_cfg = body
                .remove("generationConfig")
                .and_then(|v| match v {
                    Value::Object(m) => Some(m),
                    _ => None,
                })
                .unwrap_or_default();
            put_opt(
                &mut gen_cfg,
                "maxOutputTokens",
                parts.max_tokens.map(Value::from),
            );
            put_opt(&mut gen_cfg, "temperature", temperature);
            if !gen_cfg.is_empty() {
                body.insert("generationConfig".into(), Value::Object(gen_cfg));
            }
            if !parts.tools.is_empty() {
                let decls: Vec<Value> = parts
                    .tools
                    .iter()
                    .map(|t| {
                        let mut f = Map::new();
                        f.insert("name".into(), Value::String(t.name.clone()));
                        put_opt_str(&mut f, "description", t.description.as_deref());
                        f.insert("parameters".into(), t.parameters.clone());
                        Value::Object(f)
                    })
                    .collect();
                body.insert("tools".into(), json!([{ "functionDeclarations": decls }]));
            }
        }
    }
    Value::Object(body)
}

fn put_opt(map: &mut Map<String, Value>, key: &str, value: Option<Value>) {
    if let Some(v) = value {
        map.insert(key.to_string(), v);
    }
}

fn put_opt_str(map: &mut Map<String, Value>, key: &str, value: Option<&str>) {
    put_opt(map, key, value.map(|s| Value::String(s.to_string())));
}

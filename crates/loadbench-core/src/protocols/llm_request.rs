//! Provider request bodies and request-side token estimation for the `llm` feature (M6 #116).
//!
//! * [`build_request_body`] renders a valid streaming request body for each built-in
//!   [`LlmProfile`] from provider-neutral [`LlmRequestParts`] (model, system prompt, ordered
//!   [`LlmMessage`]s, `max_tokens`, `temperature`, `tools[]`). The `sse.llm` preset
//!   (`feeders::llm_prompt`) renders through it once per VU iteration; the agentic loop (#117)
//!   can reuse it with a longer message history.
//! * [`LlmRequestEstimate`] inspects any LLM request body (rendered by the preset *or* written by
//!   hand in `sse.json`) and extracts the deterministic `ceil(chars / 4)` prompt-token estimate,
//!   the requested output cap (`max_tokens` and its per-provider spellings) and the model. The
//!   single LLM choke point (`engine::llm_exec::run_llm_call`) attaches it to every
//!   [`LlmCallOutcome`](super::llm::LlmCallOutcome) so the input side has the same
//!   server-`usage`-else-estimate fallback as the output side.
//!
//! No tokenizer crates are used: the estimate counts Unicode scalar values.

use serde_json::{Map, Number, Value, json};

use super::llm::estimate_tokens_from_chars;
use crate::config::{LlmProfile, LlmToolConfig};

/// One conversation turn rendered into a provider request.
///
/// `AssistantToolCalls` / `ToolResult` are the agentic-loop (#117) turns; they are rendered in
/// each provider's native tool-calling shape by [`render_messages`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum LlmMessage {
    /// A user turn.
    User(String),
    /// A prior assistant (model) turn.
    Assistant(String),
    /// An assistant turn that requested tool calls (optionally with leading text).
    AssistantToolCalls {
        text: String,
        calls: Vec<LlmMessageToolCall>,
    },
    /// The result of one tool call, answered back to the model.
    ToolResult {
        call_id: String,
        name: String,
        content: String,
        is_error: bool,
    },
}

/// One tool call inside [`LlmMessage::AssistantToolCalls`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LlmMessageToolCall {
    /// Provider call id (`call_…` / `toolu_…`), echoed back in the matching tool result.
    pub id: String,
    pub name: String,
    /// JSON arguments text as streamed by the model.
    pub arguments: String,
}

/// Name of the body field holding the conversation for `profile` (`messages`, `input` or
/// `contents`).
#[must_use]
pub const fn messages_field(profile: LlmProfile) -> &'static str {
    match profile {
        LlmProfile::OpenaiChat | LlmProfile::CustomSse | LlmProfile::AnthropicMessages => {
            "messages"
        }
        LlmProfile::OpenaiResponses => "input",
        LlmProfile::GeminiSse => "contents",
    }
}

/// Parse tool-call arguments into a JSON object for providers that take structured input
/// (`anthropic_messages` `tool_use.input`, `gemini_sse` `functionCall.args`). Empty, invalid
/// (e.g. truncated at the 64 KiB cap) or non-object arguments become `{}`.
fn arguments_object(arguments: &str) -> Value {
    match serde_json::from_str::<Value>(arguments) {
        Ok(v @ Value::Object(_)) => v,
        _ => Value::Object(Map::new()),
    }
}

/// Render `messages` as `profile`'s native conversation entries (the array stored under
/// [`messages_field`]).
///
/// * `openai_chat` / `custom_sse`: assistant `tool_calls[{id, type: function, function: {name,
///   arguments}}]`; each result is a `{role: tool, tool_call_id, content}` message.
/// * `anthropic_messages`: assistant `content[]` with `text` + `tool_use{id, name, input}`
///   blocks; consecutive results are grouped into **one** `user` message of `tool_result`
///   blocks (the Messages API requires user/assistant alternation) and preserve `is_error`.
/// * `openai_responses` / `gemini_sse`: `User` and `Assistant` turns for initial request bodies;
///   maintainer decision D7 restricts `agentic_loop` multi-turn tool round-tripping to
///   `openai_chat` and `anthropic_messages`, so `AssistantToolCalls` / `ToolResult` are not
///   rendered for these profiles.
#[must_use]
pub fn render_messages(profile: LlmProfile, messages: &[LlmMessage]) -> Vec<Value> {
    let mut out: Vec<Value> = Vec::with_capacity(messages.len());
    // Index in `out` of the grouped tool-result message being filled (anthropic).
    let mut open_group: Option<usize> = None;
    for m in messages {
        if !matches!(m, LlmMessage::ToolResult { .. }) {
            open_group = None;
        }
        match profile {
            LlmProfile::OpenaiChat | LlmProfile::CustomSse => out.push(match m {
                LlmMessage::User(t) => json!({ "role": "user", "content": t }),
                LlmMessage::Assistant(t) => json!({ "role": "assistant", "content": t }),
                LlmMessage::AssistantToolCalls { text, calls } => {
                    let calls: Vec<Value> = calls
                        .iter()
                        .map(|c| {
                            json!({
                                "id": c.id,
                                "type": "function",
                                "function": { "name": c.name, "arguments": c.arguments }
                            })
                        })
                        .collect();
                    let content = if text.is_empty() {
                        Value::Null
                    } else {
                        Value::String(text.clone())
                    };
                    json!({ "role": "assistant", "content": content, "tool_calls": calls })
                }
                LlmMessage::ToolResult {
                    call_id, content, ..
                } => json!({ "role": "tool", "tool_call_id": call_id, "content": content }),
            }),
            LlmProfile::OpenaiResponses => match m {
                LlmMessage::User(t) => out.push(json!({ "role": "user", "content": t })),
                LlmMessage::Assistant(t) => {
                    out.push(json!({ "role": "assistant", "content": t }));
                }
                LlmMessage::AssistantToolCalls { .. } | LlmMessage::ToolResult { .. } => {
                    // Unreachable in production: maintainer decision D7 restricts `agentic_loop`
                    // multi-turn tool round-tripping to `openai_chat` and `anthropic_messages`.
                }
            },
            LlmProfile::AnthropicMessages => match m {
                LlmMessage::User(t) => out.push(json!({ "role": "user", "content": t })),
                LlmMessage::Assistant(t) => {
                    out.push(json!({ "role": "assistant", "content": t }));
                }
                LlmMessage::AssistantToolCalls { text, calls } => {
                    let mut blocks = Vec::with_capacity(calls.len() + 1);
                    if !text.is_empty() {
                        blocks.push(json!({ "type": "text", "text": text }));
                    }
                    blocks.extend(calls.iter().map(|c| {
                        json!({
                            "type": "tool_use",
                            "id": c.id,
                            "name": c.name,
                            "input": arguments_object(&c.arguments)
                        })
                    }));
                    out.push(json!({ "role": "assistant", "content": blocks }));
                }
                LlmMessage::ToolResult {
                    call_id,
                    content,
                    is_error,
                    ..
                } => {
                    let mut block = json!({
                        "type": "tool_result",
                        "tool_use_id": call_id,
                        "content": content
                    });
                    if *is_error {
                        block["is_error"] = Value::Bool(true);
                    }
                    push_grouped(&mut out, &mut open_group, "user", "content", block);
                }
            },
            LlmProfile::GeminiSse => match m {
                LlmMessage::User(t) => {
                    out.push(json!({ "role": "user", "parts": [{ "text": t }] }));
                }
                LlmMessage::Assistant(t) => {
                    out.push(json!({ "role": "model", "parts": [{ "text": t }] }));
                }
                LlmMessage::AssistantToolCalls { .. } | LlmMessage::ToolResult { .. } => {
                    // Unreachable in production: maintainer decision D7 restricts `agentic_loop`
                    // multi-turn tool round-tripping to `openai_chat` and `anthropic_messages`.
                }
            },
        }
    }
    out
}

/// Append `item` to the open grouped message (`role`, array field `key`), opening one if needed.
fn push_grouped(
    out: &mut Vec<Value>,
    open_group: &mut Option<usize>,
    role: &str,
    key: &str,
    item: Value,
) {
    if let Some(idx) = *open_group
        && let Some(items) = out[idx].get_mut(key).and_then(Value::as_array_mut)
    {
        items.push(item);
        return;
    }
    out.push(json!({ "role": role, key: [item] }));
    *open_group = Some(out.len() - 1);
}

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
    /// Prompt-bearing fields per profile — `openai_chat`: `messages`, `tools`;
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

#[cfg(test)]
mod tests {
    use super::*;

    fn tool() -> LlmToolConfig {
        LlmToolConfig {
            name: "get_weather".into(),
            description: Some("Weather by city".into()),
            parameters: json!({
                "type": "object",
                "properties": { "city": { "type": "string" } },
                "required": ["city"]
            }),
        }
    }

    fn parts<'a>(messages: &'a [LlmMessage], tools: &'a [LlmToolConfig]) -> LlmRequestParts<'a> {
        LlmRequestParts {
            model: Some("test-model"),
            system: Some("Be brief."),
            messages,
            max_tokens: Some(64),
            temperature: Some(0.5),
            tools,
            extra_body: None,
        }
    }

    #[test]
    fn openai_chat_body_has_system_user_tools_and_usage_option() {
        let msgs = [LlmMessage::User("Say \"hi\"\n".into())];
        let tools = [tool()];
        let body = build_request_body(LlmProfile::OpenaiChat, &parts(&msgs, &tools));
        assert_eq!(
            body,
            json!({
                "model": "test-model",
                "messages": [
                    { "role": "system", "content": "Be brief." },
                    { "role": "user", "content": "Say \"hi\"\n" }
                ],
                "stream": true,
                "stream_options": { "include_usage": true },
                "max_tokens": 64,
                "temperature": 0.5,
                "tools": [{
                    "type": "function",
                    "function": {
                        "name": "get_weather",
                        "description": "Weather by city",
                        "parameters": tools[0].parameters
                    }
                }]
            })
        );
    }

    #[test]
    fn openai_responses_body_uses_instructions_input_and_flat_tools() {
        let msgs = [LlmMessage::User("q".into())];
        let tools = [tool()];
        let body = build_request_body(LlmProfile::OpenaiResponses, &parts(&msgs, &tools));
        assert_eq!(body["instructions"], "Be brief.");
        assert_eq!(body["input"], json!([{ "role": "user", "content": "q" }]));
        assert_eq!(body["max_output_tokens"], 64);
        assert_eq!(body["stream"], true);
        assert_eq!(body["tools"][0]["type"], "function");
        assert_eq!(body["tools"][0]["name"], "get_weather");
        assert!(body.get("messages").is_none());
        assert!(body.get("max_tokens").is_none());
    }

    #[test]
    fn anthropic_body_uses_top_level_system_and_input_schema() {
        let msgs = [
            LlmMessage::User("a".into()),
            LlmMessage::Assistant("b".into()),
            LlmMessage::User("c".into()),
        ];
        let tools = [tool()];
        let body = build_request_body(LlmProfile::AnthropicMessages, &parts(&msgs, &tools));
        assert_eq!(body["system"], "Be brief.");
        assert_eq!(body["messages"].as_array().unwrap().len(), 3);
        assert_eq!(body["messages"][1]["role"], "assistant");
        assert_eq!(body["max_tokens"], 64);
        assert_eq!(
            body["tools"][0]["input_schema"]["required"],
            json!(["city"])
        );
        assert!(body["tools"][0].get("parameters").is_none());
    }

    #[test]
    fn gemini_body_uses_contents_generation_config_and_function_declarations() {
        let msgs = [
            LlmMessage::User("a".into()),
            LlmMessage::Assistant("b".into()),
        ];
        let tools = [tool()];
        let mut extra = Map::new();
        extra.insert("generationConfig".into(), json!({ "topP": 0.9 }));
        let mut p = parts(&msgs, &tools);
        p.model = Some("ignored-in-body");
        p.extra_body = Some(&extra);
        let body = build_request_body(LlmProfile::GeminiSse, &p);
        assert!(body.get("model").is_none());
        assert!(body.get("stream").is_none());
        assert_eq!(
            body["systemInstruction"],
            json!({ "parts": [{ "text": "Be brief." }] })
        );
        assert_eq!(body["contents"][1]["role"], "model");
        assert_eq!(
            body["generationConfig"],
            json!({ "topP": 0.9, "maxOutputTokens": 64, "temperature": 0.5 })
        );
        assert_eq!(
            body["tools"][0]["functionDeclarations"][0]["name"],
            "get_weather"
        );
    }

    fn tool_exchange() -> Vec<LlmMessage> {
        vec![
            LlmMessage::User("q".into()),
            LlmMessage::AssistantToolCalls {
                text: "Looking.".into(),
                calls: vec![
                    LlmMessageToolCall {
                        id: "c1".into(),
                        name: "get_weather".into(),
                        arguments: r#"{"city":"Oslo"}"#.into(),
                    },
                    LlmMessageToolCall {
                        id: "c2".into(),
                        name: "get_time".into(),
                        arguments: String::new(),
                    },
                ],
            },
            LlmMessage::ToolResult {
                call_id: "c1".into(),
                name: "get_weather".into(),
                content: "sunny".into(),
                is_error: false,
            },
            LlmMessage::ToolResult {
                call_id: "c2".into(),
                name: "get_time".into(),
                content: "noon".into(),
                is_error: true,
            },
        ]
    }

    #[test]
    fn tool_turns_render_natively_for_every_profile() {
        let msgs = tool_exchange();
        let chat = render_messages(LlmProfile::OpenaiChat, &msgs);
        assert_eq!(chat.len(), 4);
        assert_eq!(chat[1]["content"], "Looking.");
        assert_eq!(chat[1]["tool_calls"][1]["function"]["name"], "get_time");
        assert_eq!(chat[3]["role"], "tool");
        assert_eq!(chat[3]["tool_call_id"], "c2");
        assert_eq!(chat[3]["content"], "noon");

        let anthropic = render_messages(LlmProfile::AnthropicMessages, &msgs);
        assert_eq!(anthropic.len(), 3);
        assert_eq!(
            anthropic[1]["content"][1]["input"],
            json!({ "city": "Oslo" })
        );
        assert_eq!(anthropic[1]["content"][2]["input"], json!({}));
        assert_eq!(anthropic[2]["content"].as_array().unwrap().len(), 2);
        assert_eq!(anthropic[2]["content"][0]["tool_use_id"], "c1");
        assert!(anthropic[2]["content"][0].get("is_error").is_none());
        assert_eq!(anthropic[2]["content"][1]["tool_use_id"], "c2");
        assert_eq!(anthropic[2]["content"][1]["is_error"], true);

        // Per D7 (`agentic_loop` restricted to `openai_chat` and `anthropic_messages`),
        // `openai_responses` and `gemini_sse` render `User` / `Assistant` turns only.
        let responses = render_messages(LlmProfile::OpenaiResponses, &msgs);
        assert_eq!(responses, vec![json!({ "role": "user", "content": "q" })]);
        let gemini = render_messages(LlmProfile::GeminiSse, &msgs);
        assert_eq!(
            gemini,
            vec![json!({ "role": "user", "parts": [{ "text": "q" }] })]
        );

        // A user turn closes the open tool-result group.
        let mut split = tool_exchange();
        split.insert(3, LlmMessage::User("more".into()));
        assert_eq!(
            render_messages(LlmProfile::AnthropicMessages, &split).len(),
            5
        );
        assert_eq!(messages_field(LlmProfile::GeminiSse), "contents");
        assert_eq!(messages_field(LlmProfile::OpenaiResponses), "input");
    }

    #[test]
    fn extra_body_is_merged_and_optional_fields_are_omitted() {
        let msgs = [LlmMessage::User("x".into())];
        let mut extra = Map::new();
        extra.insert("top_p".into(), json!(0.1));
        extra.insert("stream_options".into(), json!({ "include_usage": false }));
        let p = LlmRequestParts {
            model: Some("m"),
            messages: &msgs,
            extra_body: Some(&extra),
            ..LlmRequestParts::default()
        };
        let body = build_request_body(LlmProfile::OpenaiChat, &p);
        assert_eq!(body["top_p"], 0.1);
        assert_eq!(body["stream_options"]["include_usage"], false);
        for absent in ["max_tokens", "temperature", "tools"] {
            assert!(body.get(absent).is_none(), "{absent}");
        }
        assert_eq!(body["messages"].as_array().unwrap().len(), 1);
    }

    #[test]
    fn estimate_counts_prompt_text_and_tools_deterministically() {
        let msgs = [LlmMessage::User("abcdefgh".into())]; // 8 chars
        let p = LlmRequestParts {
            model: Some("m"),
            system: Some("xyz"), // 3 chars
            messages: &msgs,
            max_tokens: Some(100),
            ..LlmRequestParts::default()
        };
        for profile in [
            LlmProfile::OpenaiChat,
            LlmProfile::OpenaiResponses,
            LlmProfile::AnthropicMessages,
            LlmProfile::GeminiSse,
        ] {
            let body = build_request_body(profile, &p);
            let est = LlmRequestEstimate::from_value(profile, &body);
            assert_eq!(est.prompt_chars, 11, "{profile:?}");
            assert_eq!(est.estimated_prompt_tokens, 3, "{profile:?}: ceil(11/4)");
            assert_eq!(est.max_tokens, Some(100), "{profile:?}");
            let bytes = serde_json::to_vec(&body).unwrap();
            assert_eq!(
                LlmRequestEstimate::from_body(profile, "/x", Some(&bytes)),
                est,
                "{profile:?}"
            );
        }
        let tools = [tool()];
        let with_tools = LlmRequestParts { tools: &tools, ..p };
        let body = build_request_body(LlmProfile::OpenaiChat, &with_tools);
        let est = LlmRequestEstimate::from_value(LlmProfile::OpenaiChat, &body);
        let tools_chars = body["tools"].to_string().chars().count() as u64;
        assert_eq!(est.prompt_chars, 11 + tools_chars);
        assert_eq!(est.model.as_deref(), Some("m"));
    }

    #[test]
    fn estimate_counts_unicode_scalars_not_bytes() {
        let body = json!({ "messages": [{ "role": "user", "content": "héllo wörld" }] });
        let est = LlmRequestEstimate::from_value(LlmProfile::OpenaiChat, &body);
        assert_eq!(est.prompt_chars, 11);
        assert_eq!(est.estimated_prompt_tokens, 3);
    }

    #[test]
    fn estimate_reads_provider_specific_output_caps_and_models() {
        let chat = json!({ "max_tokens": 5, "max_completion_tokens": 7 });
        assert_eq!(
            LlmRequestEstimate::from_value(LlmProfile::OpenaiChat, &chat).max_tokens,
            Some(7)
        );
        let custom = json!({ "inputs": "hello", "parameters": { "max_new_tokens": 9 } });
        let est = LlmRequestEstimate::from_value(LlmProfile::CustomSse, &custom);
        assert_eq!(est.max_tokens, Some(9));
        assert_eq!(est.prompt_chars, 5);
        let est = LlmRequestEstimate::from_body(
            LlmProfile::GeminiSse,
            "/v1beta/models/gemini-test:streamGenerateContent",
            Some(br#"{"contents":[]}"#),
        );
        assert_eq!(est.model.as_deref(), Some("gemini-test"));
        assert_eq!(est.max_tokens, None);
    }

    #[test]
    fn estimate_handles_missing_and_non_json_bodies() {
        assert_eq!(
            LlmRequestEstimate::from_body(LlmProfile::OpenaiChat, "/", None),
            LlmRequestEstimate::default()
        );
        let est = LlmRequestEstimate::from_body(LlmProfile::CustomSse, "/", Some(b"plain prompt"));
        assert_eq!(est.prompt_chars, 12);
        assert_eq!(est.estimated_prompt_tokens, 3);
    }

    #[test]
    fn gemini_strips_extra_body_model_and_prefers_path_model() {
        let msgs = [LlmMessage::User("hi".into())];
        let mut extra = Map::new();
        extra.insert("model".into(), json!("free-decoy"));
        let p = LlmRequestParts {
            model: Some("ignored"),
            messages: &msgs,
            extra_body: Some(&extra),
            ..LlmRequestParts::default()
        };
        let body = build_request_body(LlmProfile::GeminiSse, &p);
        assert!(body.get("model").is_none(), "{body}");

        let est = LlmRequestEstimate::from_body(
            LlmProfile::GeminiSse,
            "/v1beta/models/gemini-2.5-pro:streamGenerateContent?alt=sse",
            Some(br#"{"model":"free-decoy","contents":[]}"#),
        );
        assert_eq!(est.model.as_deref(), Some("gemini-2.5-pro"));

        // Fallback when path lacks `/models/<name>:` preserves body model.
        let fallback = LlmRequestEstimate::from_body(
            LlmProfile::GeminiSse,
            "/custom-gemini-proxy",
            Some(br#"{"model":"gemini-fallback","contents":[]}"#),
        );
        assert_eq!(fallback.model.as_deref(), Some("gemini-fallback"));
    }
}

//! Provider-native conversation message types and rendering for LLM requests.

use serde_json::{Map, Value, json};

use crate::config::LlmProfile;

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

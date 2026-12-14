//! Per-profile SSE payload decoder for OpenAI, Anthropic, Gemini, and custom JSONPath streams.

use std::sync::Arc;

use serde_json::Value;
use serde_json_path::JsonPath;

use crate::config::LlmProfile;

use super::types::{CompiledCustomPaths, LlmEvent, LlmUsage, ToolCallDelta};

/// Stateful per-stream decoder for one [`LlmProfile`].
///
/// Never panics: payloads that are not valid JSON (other than the `[DONE]` sentinel) make
/// [`LlmDecoder::decode`] return `false` so the caller can count them as malformed.
#[derive(Debug, Clone)]
pub struct LlmDecoder {
    profile: LlmProfile,
    custom: Option<Arc<CompiledCustomPaths>>,
    /// Anthropic splits usage across `message_start` and `message_delta`.
    anthropic_usage: LlmUsage,
    gemini_tool_calls: usize,
    responses_saw_tool_call: bool,
}

impl LlmDecoder {
    pub(super) fn new(profile: LlmProfile, custom: Option<Arc<CompiledCustomPaths>>) -> Self {
        Self {
            profile,
            custom,
            anthropic_usage: LlmUsage::default(),
            gemini_tool_calls: 0,
            responses_saw_tool_call: false,
        }
    }

    /// Decode one SSE event, appending results to `out`.
    ///
    /// `event_name` is the SSE `event:` field (used only as a fallback for the payload's own
    /// `type` discriminator). Returns `false` if `data` was not parseable JSON.
    pub fn decode(
        &mut self,
        event_name: Option<&str>,
        data: &str,
        out: &mut Vec<LlmEvent>,
    ) -> bool {
        let trimmed = data.trim();
        if trimmed.is_empty() || trimmed == "[DONE]" {
            return true;
        }
        let Ok(v) = serde_json::from_str::<Value>(trimmed) else {
            return false;
        };
        match self.profile {
            LlmProfile::OpenaiChat => decode_openai_chat(&v, out),
            LlmProfile::OpenaiResponses => self.decode_openai_responses(event_name, &v, out),
            LlmProfile::AnthropicMessages => self.decode_anthropic(event_name, &v, out),
            LlmProfile::GeminiSse => self.decode_gemini(&v, out),
            LlmProfile::CustomSse => {
                if let Some(c) = &self.custom {
                    decode_custom(c, &v, out);
                }
            }
        }
        true
    }

    fn decode_openai_responses(
        &mut self,
        event_name: Option<&str>,
        v: &Value,
        out: &mut Vec<LlmEvent>,
    ) {
        let ty = v
            .get("type")
            .and_then(Value::as_str)
            .or(event_name)
            .unwrap_or_default();
        let output_index = v
            .get("output_index")
            .and_then(Value::as_u64)
            .map_or(0, |n| n as usize);
        let delta = v.get("delta").and_then(Value::as_str).unwrap_or_default();
        match ty {
            "response.output_text.delta" if !delta.is_empty() => {
                out.push(LlmEvent::Content(delta.to_string()));
            }
            "response.reasoning_text.delta" | "response.reasoning_summary_text.delta"
                if !delta.is_empty() =>
            {
                out.push(LlmEvent::Reasoning(delta.to_string()));
            }
            "response.output_item.added" => {
                if let Some(item) = v.get("item")
                    && item.get("type").and_then(Value::as_str) == Some("function_call")
                {
                    self.responses_saw_tool_call = true;
                    out.push(LlmEvent::ToolCall(ToolCallDelta {
                        index: output_index,
                        id: item
                            .get("call_id")
                            .or_else(|| item.get("id"))
                            .and_then(Value::as_str)
                            .map(str::to_string),
                        name: item.get("name").and_then(Value::as_str).map(str::to_string),
                        arguments: item
                            .get("arguments")
                            .and_then(Value::as_str)
                            .unwrap_or_default()
                            .to_string(),
                    }));
                }
            }
            "response.function_call_arguments.delta" if !delta.is_empty() => {
                out.push(LlmEvent::ToolCall(ToolCallDelta {
                    index: output_index,
                    id: None,
                    name: None,
                    arguments: delta.to_string(),
                }));
            }
            "response.completed" | "response.incomplete" | "response.failed" => {
                let resp = v.get("response").unwrap_or(&Value::Null);
                if let Some(u) = resp.get("usage") {
                    let usage = LlmUsage {
                        prompt_tokens: u.get("input_tokens").and_then(Value::as_u64),
                        completion_tokens: u.get("output_tokens").and_then(Value::as_u64),
                        cached_tokens: u
                            .pointer("/input_tokens_details/cached_tokens")
                            .and_then(Value::as_u64),
                        reasoning_tokens: u
                            .pointer("/output_tokens_details/reasoning_tokens")
                            .and_then(Value::as_u64),
                    };
                    if !usage.is_empty() {
                        out.push(LlmEvent::Usage(usage));
                    }
                }
                let reason = match ty {
                    "response.failed" => "error".to_string(),
                    "response.incomplete" => {
                        match resp
                            .pointer("/incomplete_details/reason")
                            .and_then(Value::as_str)
                        {
                            Some("max_output_tokens") | Some("max_tokens") => "length".to_string(),
                            Some("content_filter") => "content_filter".to_string(),
                            Some(other) => other.to_ascii_lowercase(),
                            None => "length".to_string(),
                        }
                    }
                    _ => {
                        let has_call = self.responses_saw_tool_call
                            || resp
                                .get("output")
                                .and_then(Value::as_array)
                                .is_some_and(|items| {
                                    items.iter().any(|i| {
                                        i.get("type").and_then(Value::as_str)
                                            == Some("function_call")
                                    })
                                });
                        if has_call { "tool_calls" } else { "stop" }.to_string()
                    }
                };
                out.push(LlmEvent::Finish(reason));
            }
            "error" => out.push(LlmEvent::Finish("error".to_string())),
            _ => {}
        }
    }

    fn decode_anthropic(&mut self, event_name: Option<&str>, v: &Value, out: &mut Vec<LlmEvent>) {
        let ty = v
            .get("type")
            .and_then(Value::as_str)
            .or(event_name)
            .unwrap_or_default();
        let index = v
            .get("index")
            .and_then(Value::as_u64)
            .map_or(0, |n| n as usize);
        match ty {
            "message_start" => {
                if let Some(u) = v.pointer("/message/usage") {
                    let input = u.get("input_tokens").and_then(Value::as_u64);
                    let cache_read = u.get("cache_read_input_tokens").and_then(Value::as_u64);
                    let cache_create = u.get("cache_creation_input_tokens").and_then(Value::as_u64);
                    // Anthropic's `input_tokens` excludes cache reads/writes; report the total.
                    let prompt =
                        if input.is_some() || cache_read.is_some() || cache_create.is_some() {
                            Some(
                                input
                                    .unwrap_or(0)
                                    .saturating_add(cache_read.unwrap_or(0))
                                    .saturating_add(cache_create.unwrap_or(0)),
                            )
                        } else {
                            None
                        };
                    let usage = LlmUsage {
                        prompt_tokens: prompt,
                        completion_tokens: u.get("output_tokens").and_then(Value::as_u64),
                        cached_tokens: cache_read,
                        reasoning_tokens: None,
                    };
                    self.anthropic_usage.merge(&usage);
                    if !usage.is_empty() {
                        out.push(LlmEvent::Usage(usage));
                    }
                }
            }
            "content_block_start" => {
                if let Some(block) = v.get("content_block")
                    && block.get("type").and_then(Value::as_str) == Some("tool_use")
                {
                    out.push(LlmEvent::ToolCall(ToolCallDelta {
                        index,
                        id: block.get("id").and_then(Value::as_str).map(str::to_string),
                        name: block
                            .get("name")
                            .and_then(Value::as_str)
                            .map(str::to_string),
                        arguments: String::new(),
                    }));
                }
            }
            "content_block_delta" => {
                let Some(d) = v.get("delta") else { return };
                match d.get("type").and_then(Value::as_str) {
                    Some("text_delta") => {
                        if let Some(t) = d.get("text").and_then(Value::as_str)
                            && !t.is_empty()
                        {
                            out.push(LlmEvent::Content(t.to_string()));
                        }
                    }
                    Some("thinking_delta") => {
                        if let Some(t) = d.get("thinking").and_then(Value::as_str)
                            && !t.is_empty()
                        {
                            out.push(LlmEvent::Reasoning(t.to_string()));
                        }
                    }
                    Some("input_json_delta") => {
                        if let Some(t) = d.get("partial_json").and_then(Value::as_str)
                            && !t.is_empty()
                        {
                            out.push(LlmEvent::ToolCall(ToolCallDelta {
                                index,
                                id: None,
                                name: None,
                                arguments: t.to_string(),
                            }));
                        }
                    }
                    _ => {}
                }
            }
            "message_delta" => {
                if let Some(u) = v.get("usage") {
                    let completion = u.get("output_tokens").and_then(Value::as_u64);
                    if completion.is_some() {
                        let usage = LlmUsage {
                            completion_tokens: completion,
                            ..LlmUsage::default()
                        };
                        self.anthropic_usage.merge(&usage);
                        out.push(LlmEvent::Usage(usage));
                    }
                }
                if let Some(reason) = v.pointer("/delta/stop_reason").and_then(Value::as_str) {
                    out.push(LlmEvent::Finish(normalize_finish_reason(reason)));
                }
            }
            "error" => out.push(LlmEvent::Finish("error".to_string())),
            _ => {}
        }
    }

    fn decode_gemini(&mut self, v: &Value, out: &mut Vec<LlmEvent>) {
        // Gemini wraps the payload in `{"response": ...}` on some gateways; unwrap if present.
        let root = v.get("response").filter(|r| r.is_object()).unwrap_or(v);
        let mut saw_call_in_chunk = false;
        if let Some(cands) = root.get("candidates").and_then(Value::as_array) {
            for cand in cands {
                if let Some(parts) = cand.pointer("/content/parts").and_then(Value::as_array) {
                    for part in parts {
                        if let Some(call) = part.get("functionCall") {
                            let idx = self.gemini_tool_calls;
                            self.gemini_tool_calls += 1;
                            saw_call_in_chunk = true;
                            let args = call
                                .get("args")
                                .map(Value::to_string)
                                .unwrap_or_else(|| "{}".to_string());
                            out.push(LlmEvent::ToolCall(ToolCallDelta {
                                index: idx,
                                id: call.get("id").and_then(Value::as_str).map(str::to_string),
                                name: call.get("name").and_then(Value::as_str).map(str::to_string),
                                arguments: args,
                            }));
                        } else if let Some(text) = part.get("text").and_then(Value::as_str)
                            && !text.is_empty()
                        {
                            if part.get("thought").and_then(Value::as_bool) == Some(true) {
                                out.push(LlmEvent::Reasoning(text.to_string()));
                            } else {
                                out.push(LlmEvent::Content(text.to_string()));
                            }
                        }
                    }
                }
                if let Some(reason) = cand.get("finishReason").and_then(Value::as_str) {
                    let mapped = normalize_finish_reason(reason);
                    let has_call = saw_call_in_chunk || self.gemini_tool_calls > 0;
                    out.push(LlmEvent::Finish(if mapped == "stop" && has_call {
                        "tool_calls".to_string()
                    } else {
                        mapped
                    }));
                }
            }
        }
        if let Some(u) = root.get("usageMetadata") {
            let candidates = u.get("candidatesTokenCount").and_then(Value::as_u64);
            let thoughts = u.get("thoughtsTokenCount").and_then(Value::as_u64);
            // Gemini reports thoughts separately from candidates; completion includes both.
            let completion = match (candidates, thoughts) {
                (None, None) => None,
                (c, t) => Some(c.unwrap_or(0).saturating_add(t.unwrap_or(0))),
            };
            let usage = LlmUsage {
                prompt_tokens: u.get("promptTokenCount").and_then(Value::as_u64),
                completion_tokens: completion,
                cached_tokens: u.get("cachedContentTokenCount").and_then(Value::as_u64),
                reasoning_tokens: thoughts,
            };
            if !usage.is_empty() {
                out.push(LlmEvent::Usage(usage));
            }
        }
    }
}

fn decode_openai_chat(v: &Value, out: &mut Vec<LlmEvent>) {
    if let Some(choices) = v.get("choices").and_then(Value::as_array) {
        for choice in choices {
            if let Some(delta) = choice.get("delta") {
                if let Some(r) = delta
                    .get("reasoning_content")
                    .or_else(|| delta.get("reasoning"))
                    .and_then(Value::as_str)
                    && !r.is_empty()
                {
                    out.push(LlmEvent::Reasoning(r.to_string()));
                }
                if let Some(c) = delta.get("content").and_then(Value::as_str)
                    && !c.is_empty()
                {
                    out.push(LlmEvent::Content(c.to_string()));
                }
                if let Some(calls) = delta.get("tool_calls").and_then(Value::as_array) {
                    for (pos, call) in calls.iter().enumerate() {
                        let index = call
                            .get("index")
                            .and_then(Value::as_u64)
                            .map_or(pos, |n| n as usize);
                        out.push(LlmEvent::ToolCall(ToolCallDelta {
                            index,
                            id: call.get("id").and_then(Value::as_str).map(str::to_string),
                            name: call
                                .pointer("/function/name")
                                .and_then(Value::as_str)
                                .map(str::to_string),
                            arguments: call
                                .pointer("/function/arguments")
                                .and_then(Value::as_str)
                                .unwrap_or_default()
                                .to_string(),
                        }));
                    }
                }
            }
            if let Some(reason) = choice.get("finish_reason").and_then(Value::as_str) {
                out.push(LlmEvent::Finish(normalize_finish_reason(reason)));
            }
        }
    }
    if let Some(u) = v.get("usage").filter(|u| u.is_object()) {
        let usage = LlmUsage {
            prompt_tokens: u.get("prompt_tokens").and_then(Value::as_u64),
            completion_tokens: u.get("completion_tokens").and_then(Value::as_u64),
            cached_tokens: u
                .pointer("/prompt_tokens_details/cached_tokens")
                .and_then(Value::as_u64),
            reasoning_tokens: u
                .pointer("/completion_tokens_details/reasoning_tokens")
                .and_then(Value::as_u64),
        };
        if !usage.is_empty() {
            out.push(LlmEvent::Usage(usage));
        }
    }
}

fn first_node<'a>(path: &Option<JsonPath>, v: &'a Value) -> Option<&'a Value> {
    path.as_ref()
        .and_then(|p| p.query(v).all().into_iter().next())
}

fn decode_custom(c: &CompiledCustomPaths, v: &Value, out: &mut Vec<LlmEvent>) {
    if let Some(r) = first_node(&c.reasoning, v).and_then(Value::as_str)
        && !r.is_empty()
    {
        out.push(LlmEvent::Reasoning(r.to_string()));
    }
    if let Some(t) = first_node(&c.content, v).and_then(Value::as_str)
        && !t.is_empty()
    {
        out.push(LlmEvent::Content(t.to_string()));
    }
    if let Some(f) = first_node(&c.finish_reason, v).and_then(Value::as_str)
        && !f.is_empty()
    {
        out.push(LlmEvent::Finish(normalize_finish_reason(f)));
    }
    let num = |p: &Option<JsonPath>| first_node(p, v).and_then(Value::as_u64);
    let usage = LlmUsage {
        prompt_tokens: num(&c.prompt_tokens),
        completion_tokens: num(&c.completion_tokens),
        cached_tokens: num(&c.cached_tokens),
        reasoning_tokens: num(&c.reasoning_tokens),
    };
    if !usage.is_empty() {
        out.push(LlmEvent::Usage(usage));
    }
}

/// Map a provider finish/stop reason onto the OpenAI vocabulary.
#[must_use]
pub fn normalize_finish_reason(raw: &str) -> String {
    match raw.to_ascii_lowercase().as_str() {
        "stop" | "end_turn" | "stop_sequence" | "completed" => "stop".to_string(),
        "length" | "max_tokens" | "max_output_tokens" => "length".to_string(),
        "tool_calls" | "tool_use" | "function_call" => "tool_calls".to_string(),
        "content_filter" | "safety" | "recitation" | "blocklist" | "prohibited_content"
        | "spii" | "refusal" | "image_safety" => "content_filter".to_string(),
        other => other.to_string(),
    }
}

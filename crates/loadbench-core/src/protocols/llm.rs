//! LLM streaming (SSE) decoding for the `llm` Cargo feature (M6, ADR-0012).
//!
//! Provides, with zero tokenizer or C dependencies:
//!
//! * [`LlmProfile`] (re-exported from the config layer): `openai_chat | openai_responses |
//!   anthropic_messages | gemini_sse | custom_sse`.
//! * [`LlmDecoder`]: a per-stream, per-profile decoder turning one SSE `data:` payload into
//!   [`LlmEvent`]s (content / reasoning / tool-call deltas, `finish_reason`, `usage`).
//! * [`LlmAccumulator`]: records the exact arrival [`Instant`] of every token-bearing event,
//!   assembles tool calls and usage, and keeps a bounded copy of the assistant text.
//! * [`estimate_tokens`]: the deterministic `ceil(chars / 4)` fallback used when the server
//!   omits `usage` (aborted streams, local servers without `stream_options.include_usage`).
//! * [`LlmObserver`]: an [`SseObserver`] that feeds the above from `run_sse_stream_observed`.
//! * [`LlmCallOutcome`]: the single result type every LLM request produces (see
//!   `engine::llm_exec::run_llm_call`, the one choke point all LLM traffic flows through).
//!
//! Finish reasons are normalised to the OpenAI vocabulary (`stop`, `length`, `tool_calls`,
//! `content_filter`) so distributions are comparable across providers; unknown provider values
//! are passed through lower-cased.

use std::collections::BTreeMap;
use std::time::{Duration, Instant};

use http::{HeaderMap, StatusCode};
use serde_json::Value;
use serde_json_path::JsonPath;

pub use crate::config::{LlmCustomPaths, LlmProfile};

use super::sse::{SseEvent, SseObserver};

/// Retained assistant text per call (bytes). Content beyond this is counted but not stored.
pub const MAX_RETAINED_CONTENT_BYTES: usize = 64 * 1024;
/// Retained bytes per accumulated tool-call argument string (ADR-0012: `<= 64 KiB`).
pub const MAX_TOOL_ARGUMENT_BYTES: usize = 64 * 1024;
/// Maximum token-event arrival instants retained per call.
pub const MAX_RETAINED_ARRIVALS: usize = 65_536;
/// Maximum distinct tool calls assembled per response.
pub const MAX_TOOL_CALLS: usize = 128;
/// Retained bytes per accumulated tool-call name. A longer (streamed) name is cut on a char
/// boundary and the call is marked truncated, which makes it invalid.
pub const MAX_TOOL_NAME_BYTES: usize = 256;
/// Cap on one framed SSE event of an LLM stream (review round 2): provider deltas are small, so
/// a larger (or never-terminated) event fails the call (aborted, settled from `char/4`) instead
/// of growing memory per VU.
pub const MAX_LLM_SSE_EVENT_BYTES: usize = 1024 * 1024;
/// Retained bytes of a tool-call `id` (review round 2). A longer id is cut on a char boundary
/// and the call is marked truncated (invalid).
pub const MAX_TOOL_CALL_ID_BYTES: usize = 256;

/// Deterministic token estimate: `ceil(chars / 4)`.
#[must_use]
pub const fn estimate_tokens_from_chars(chars: u64) -> u64 {
    chars.div_ceil(4)
}

/// Deterministic token estimate for `text` (`ceil(unicode scalar count / 4)`).
#[must_use]
pub fn estimate_tokens(text: &str) -> u64 {
    estimate_tokens_from_chars(text.chars().count() as u64)
}

/// Token usage reported by the server. `None` means "not reported".
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct LlmUsage {
    /// Total prompt (input) tokens, including cached tokens.
    pub prompt_tokens: Option<u64>,
    /// Total completion (output) tokens, including reasoning tokens.
    pub completion_tokens: Option<u64>,
    /// Prompt tokens served from the provider's prompt cache.
    pub cached_tokens: Option<u64>,
    /// Completion tokens spent on hidden reasoning.
    pub reasoning_tokens: Option<u64>,
}

impl LlmUsage {
    /// Overlay every field that is `Some` in `newer` onto `self`.
    pub fn merge(&mut self, newer: &LlmUsage) {
        if newer.prompt_tokens.is_some() {
            self.prompt_tokens = newer.prompt_tokens;
        }
        if newer.completion_tokens.is_some() {
            self.completion_tokens = newer.completion_tokens;
        }
        if newer.cached_tokens.is_some() {
            self.cached_tokens = newer.cached_tokens;
        }
        if newer.reasoning_tokens.is_some() {
            self.reasoning_tokens = newer.reasoning_tokens;
        }
    }

    /// `true` when no field is set.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        *self == Self::default()
    }
}

/// An incremental fragment of a tool/function call.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ToolCallDelta {
    /// Position of the call within the response (stable across fragments of the same call).
    pub index: usize,
    pub id: Option<String>,
    pub name: Option<String>,
    /// Fragment of the JSON arguments string (may be empty).
    pub arguments: String,
}

/// One decoded fact from an SSE `data:` payload.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum LlmEvent {
    Content(String),
    Reasoning(String),
    ToolCall(ToolCallDelta),
    /// Normalised finish reason (see module docs).
    Finish(String),
    Usage(LlmUsage),
}

/// A fully assembled tool call.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct LlmToolCall {
    pub index: usize,
    pub id: Option<String>,
    pub name: String,
    /// Concatenated JSON arguments text (capped at [`MAX_TOOL_ARGUMENT_BYTES`]).
    pub arguments: String,
    /// `true` when `arguments` (or `name`, at [`MAX_TOOL_NAME_BYTES`]) was truncated at its cap;
    /// such a call is never valid.
    pub arguments_truncated: bool,
}

/// Errors building a [`LlmDecoder`].
#[derive(Debug, thiserror::Error, PartialEq, Eq)]
pub enum LlmDecodeError {
    #[error("profile 'custom_sse' requires custom JSONPath selectors")]
    MissingCustomPaths,
    #[error("invalid JSONPath '{path}' for custom_sse.{field}: {message}")]
    InvalidJsonPath {
        field: &'static str,
        path: String,
        message: String,
    },
}

/// Pre-compiled `custom_sse` selectors.
#[derive(Debug, Clone, Default)]
pub struct CompiledCustomPaths {
    content: Option<JsonPath>,
    reasoning: Option<JsonPath>,
    finish_reason: Option<JsonPath>,
    prompt_tokens: Option<JsonPath>,
    completion_tokens: Option<JsonPath>,
    cached_tokens: Option<JsonPath>,
    reasoning_tokens: Option<JsonPath>,
}

impl CompiledCustomPaths {
    /// Compile every configured selector.
    pub fn compile(cfg: &LlmCustomPaths) -> Result<Self, LlmDecodeError> {
        let c = |field: &'static str, p: &Option<String>| -> Result<Option<JsonPath>, _> {
            p.as_deref()
                .map(|s| {
                    JsonPath::parse(s).map_err(|e| LlmDecodeError::InvalidJsonPath {
                        field,
                        path: s.to_string(),
                        message: e.to_string(),
                    })
                })
                .transpose()
        };
        Ok(Self {
            content: c("content", &cfg.content)?,
            reasoning: c("reasoning", &cfg.reasoning)?,
            finish_reason: c("finish_reason", &cfg.finish_reason)?,
            prompt_tokens: c("prompt_tokens", &cfg.prompt_tokens)?,
            completion_tokens: c("completion_tokens", &cfg.completion_tokens)?,
            cached_tokens: c("cached_tokens", &cfg.cached_tokens)?,
            reasoning_tokens: c("reasoning_tokens", &cfg.reasoning_tokens)?,
        })
    }
}

/// Immutable per-step decoding recipe (compiled once, cloned per request).
#[derive(Debug, Clone)]
pub struct LlmStreamSpec {
    pub profile: LlmProfile,
    custom: Option<std::sync::Arc<CompiledCustomPaths>>,
    /// Declared tool schemas used to validate assembled tool-call arguments (#113, D10).
    tools: Option<std::sync::Arc<super::llm_tools::ToolSchemaSet>>,
    /// Pricing / reservation recipe attached by the runner's cost pre-flight (#120). `None`
    /// means the call cannot be priced: under an active cost cap the choke point refuses it.
    cost: Option<std::sync::Arc<crate::safety::LlmCostRule>>,
}

impl LlmStreamSpec {
    /// Build a spec; `custom` is required for [`LlmProfile::CustomSse`].
    pub fn new(
        profile: LlmProfile,
        custom: Option<&LlmCustomPaths>,
    ) -> Result<Self, LlmDecodeError> {
        let custom = match (profile, custom) {
            (LlmProfile::CustomSse, None) => return Err(LlmDecodeError::MissingCustomPaths),
            (LlmProfile::CustomSse, Some(c)) => {
                Some(std::sync::Arc::new(CompiledCustomPaths::compile(c)?))
            }
            _ => None,
        };
        Ok(Self {
            profile,
            custom,
            tools: None,
            cost: None,
        })
    }

    /// Attach the declared tool schemas every tool call of this step is validated against
    /// (feeds `llm_tool_call_valid_rate`). An empty set is treated as "no tools declared".
    #[must_use]
    pub fn with_tools(mut self, tools: super::llm_tools::ToolSchemaSet) -> Self {
        self.tools = (!tools.is_empty()).then(|| std::sync::Arc::new(tools));
        self
    }

    /// Declared tool schemas, if any.
    #[must_use]
    pub fn tools(&self) -> Option<&super::llm_tools::ToolSchemaSet> {
        self.tools.as_deref()
    }

    /// Attach the step's pre-flight cost rule (see `safety::plan_llm_costs`).
    pub fn set_cost_rule(&mut self, rule: crate::safety::LlmCostRule) {
        self.cost = Some(std::sync::Arc::new(rule));
    }

    /// Pre-flight cost rule, if one was attached.
    #[must_use]
    pub fn cost_rule(&self) -> Option<&crate::safety::LlmCostRule> {
        self.cost.as_deref()
    }

    /// Fresh decoder for one response stream.
    #[must_use]
    pub fn decoder(&self) -> LlmDecoder {
        LlmDecoder {
            profile: self.profile,
            custom: self.custom.clone(),
            anthropic_usage: LlmUsage::default(),
            gemini_tool_calls: 0,
            responses_saw_tool_call: false,
        }
    }
}

/// Stateful per-stream decoder for one [`LlmProfile`].
///
/// Never panics: payloads that are not valid JSON (other than the `[DONE]` sentinel) make
/// [`LlmDecoder::decode`] return `false` so the caller can count them as malformed.
#[derive(Debug, Clone)]
pub struct LlmDecoder {
    profile: LlmProfile,
    custom: Option<std::sync::Arc<CompiledCustomPaths>>,
    /// Anthropic splits usage across `message_start` and `message_delta`.
    anthropic_usage: LlmUsage,
    gemini_tool_calls: usize,
    responses_saw_tool_call: bool,
}

impl LlmDecoder {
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

/// Which kind of token-bearing event arrived.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TokenEventKind {
    Content,
    Reasoning,
    ToolCall,
}

/// Arrival record of one token-bearing event.
#[derive(Debug, Clone, Copy)]
pub struct TokenArrival {
    pub at: Instant,
    pub kind: TokenEventKind,
}

#[derive(Debug, Default, Clone)]
struct ToolCallAcc {
    id: Option<String>,
    name: String,
    arguments: String,
    truncated: bool,
}

/// Where a token count came from.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TokenSource {
    /// Reported by the server in `usage`.
    Server,
    /// Estimated with [`estimate_tokens_from_chars`].
    Estimated,
}

/// Accumulates [`LlmEvent`]s for one response, timestamping each with its arrival `Instant`.
#[derive(Debug, Default)]
pub struct LlmAccumulator {
    arrivals: Vec<TokenArrival>,
    arrivals_dropped: u64,
    content: String,
    content_chars: u64,
    reasoning_chars: u64,
    tool_arg_chars: u64,
    tool_calls: BTreeMap<usize, ToolCallAcc>,
    finish_reason: Option<String>,
    usage: LlmUsage,
    events_decoded: u64,
    malformed_events: u64,
}

impl LlmAccumulator {
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Apply one decoded event that arrived at `at`.
    pub fn apply(&mut self, ev: LlmEvent, at: Instant) {
        match ev {
            LlmEvent::Content(t) => {
                self.push_arrival(at, TokenEventKind::Content);
                self.content_chars += t.chars().count() as u64;
                let room = MAX_RETAINED_CONTENT_BYTES.saturating_sub(self.content.len());
                if room > 0 {
                    self.content.push_str(truncate_to_boundary(&t, room));
                }
            }
            LlmEvent::Reasoning(t) => {
                self.push_arrival(at, TokenEventKind::Reasoning);
                self.reasoning_chars += t.chars().count() as u64;
            }
            LlmEvent::ToolCall(d) => {
                if !self.tool_calls.contains_key(&d.index)
                    && self.tool_calls.len() >= MAX_TOOL_CALLS
                {
                    return;
                }
                let has_payload =
                    !d.arguments.is_empty() || d.name.as_deref().is_some_and(|n| !n.is_empty());
                if has_payload {
                    self.push_arrival(at, TokenEventKind::ToolCall);
                }
                self.tool_arg_chars += d.arguments.chars().count() as u64;
                if let Some(n) = &d.name {
                    self.tool_arg_chars += n.chars().count() as u64;
                }
                let acc = self.tool_calls.entry(d.index).or_default();
                if let Some(id) = d.id {
                    if id.len() > MAX_TOOL_CALL_ID_BYTES {
                        acc.truncated = true;
                    }
                    acc.id = Some(truncate_to_boundary(&id, MAX_TOOL_CALL_ID_BYTES).to_string());
                }
                if let Some(n) = d.name {
                    let room = MAX_TOOL_NAME_BYTES.saturating_sub(acc.name.len());
                    if n.len() > room {
                        acc.truncated = true;
                    }
                    if room > 0 {
                        acc.name.push_str(truncate_to_boundary(&n, room));
                    }
                }
                let room = MAX_TOOL_ARGUMENT_BYTES.saturating_sub(acc.arguments.len());
                if d.arguments.len() > room {
                    acc.truncated = true;
                }
                if room > 0 {
                    acc.arguments
                        .push_str(truncate_to_boundary(&d.arguments, room));
                }
            }
            LlmEvent::Finish(r) => self.finish_reason = Some(r),
            LlmEvent::Usage(u) => self.usage.merge(&u),
        }
    }

    fn push_arrival(&mut self, at: Instant, kind: TokenEventKind) {
        if self.arrivals.len() < MAX_RETAINED_ARRIVALS {
            self.arrivals.push(TokenArrival { at, kind });
        } else {
            self.arrivals_dropped += 1;
        }
    }

    /// Record that one SSE event decoded (or failed to decode).
    pub fn note_event(&mut self, decoded_ok: bool) {
        if decoded_ok {
            self.events_decoded += 1;
        } else {
            self.malformed_events += 1;
        }
    }

    /// Arrival instants of every content/reasoning/tool-call event, in order.
    #[must_use]
    pub fn arrivals(&self) -> &[TokenArrival] {
        &self.arrivals
    }

    /// Token events whose arrival was not retained because the cap was hit.
    #[must_use]
    pub const fn arrivals_dropped(&self) -> u64 {
        self.arrivals_dropped
    }

    /// Bounded copy of the assistant text.
    #[must_use]
    pub fn content(&self) -> &str {
        &self.content
    }

    /// Characters emitted so far: content + reasoning + tool call names/arguments.
    #[must_use]
    pub const fn emitted_chars(&self) -> u64 {
        self.content_chars + self.reasoning_chars + self.tool_arg_chars
    }

    #[must_use]
    pub fn finish_reason(&self) -> Option<&str> {
        self.finish_reason.as_deref()
    }

    #[must_use]
    pub const fn usage(&self) -> &LlmUsage {
        &self.usage
    }

    #[must_use]
    pub const fn events_decoded(&self) -> u64 {
        self.events_decoded
    }

    #[must_use]
    pub const fn malformed_events(&self) -> u64 {
        self.malformed_events
    }

    /// Assembled tool calls ordered by index (calls without a name are dropped).
    #[must_use]
    pub fn tool_calls(&self) -> Vec<LlmToolCall> {
        self.tool_calls
            .iter()
            .filter(|(_, c)| !c.name.is_empty())
            .map(|(i, c)| LlmToolCall {
                index: *i,
                id: c.id.clone(),
                name: c.name.clone(),
                arguments: c.arguments.clone(),
                arguments_truncated: c.truncated,
            })
            .collect()
    }

    /// Output tokens: server `completion_tokens` when reported, else `ceil(emitted_chars / 4)`.
    #[must_use]
    pub fn output_tokens(&self) -> (u64, TokenSource) {
        self.usage.completion_tokens.map_or_else(
            || {
                (
                    estimate_tokens_from_chars(self.emitted_chars()),
                    TokenSource::Estimated,
                )
            },
            |n| (n, TokenSource::Server),
        )
    }
}

fn truncate_to_boundary(s: &str, max_bytes: usize) -> &str {
    if s.len() <= max_bytes {
        return s;
    }
    let mut end = max_bytes;
    while end > 0 && !s.is_char_boundary(end) {
        end -= 1;
    }
    &s[..end]
}

/// Everything known about one LLM request after it ended (cleanly or not).
///
/// Produced by `engine::llm_exec::run_llm_call`; consumed by telemetry (#113), the cost ledger
/// (#120) and the agentic loop (#117).
#[derive(Debug, Clone)]
pub struct LlmCallOutcome {
    pub profile: LlmProfile,
    /// HTTP status; `None` when no response headers arrived.
    pub status: Option<u16>,
    pub headers_received: bool,
    /// Instant response headers arrived is not tracked; `request_start` is the instant the
    /// request was handed to the transport after the dial (same origin as the SSE `ttfe`).
    pub request_start: Option<Instant>,
    /// Instant the response stream ended cleanly (right after the final `poll_frame()`);
    /// `None` when the stream failed, timed out or was cancelled.
    pub response_end: Option<Instant>,
    /// Arrival instants of content/reasoning/tool-call events (input to TTFT/ITL/TPOT).
    pub arrivals: Vec<TokenArrival>,
    pub arrivals_dropped: u64,
    /// Server-reported usage; `None` when the stream carried none.
    pub usage: Option<LlmUsage>,
    /// Characters of content + reasoning + tool call text emitted before the call ended.
    pub emitted_chars: u64,
    /// `ceil(emitted_chars / 4)`: the deterministic output-token fallback.
    pub estimated_output_tokens: u64,
    /// `ceil(request_body_chars / 4)`: the deterministic input-token fallback.
    pub estimated_input_tokens: u64,
    pub finish_reason: Option<String>,
    pub tool_calls: Vec<LlmToolCall>,
    /// How many of `tool_calls` passed argument validation against the spec's declared tool
    /// schemas (or, with none declared, parsed as a JSON object). See `protocols::llm_tools`.
    pub tool_calls_valid: u64,
    /// Bounded assistant text (for conversation history).
    pub content: String,
    /// Stream failed after headers arrived (transport error / cancelled mid-stream).
    pub aborted: bool,
    /// Request timeout elapsed (before or after headers).
    pub timed_out: bool,
    /// The call was dropped before it finished (run stop / graceful-stop deadline). When headers
    /// had arrived, `aborted` is also set.
    pub cancelled: bool,
    /// HTTP 429.
    pub rate_limited: bool,
    pub retry_after: Option<Duration>,
    pub events_decoded: u64,
    pub malformed_events: u64,
    /// Request-side facts (prompt `char/4` estimate, requested `max_tokens`, model), set by the
    /// LLM choke point from the outgoing body before dialing.
    pub request: super::llm_request::LlmRequestEstimate,
    /// Estimated cost settled against the cost ledger for this call, exact nano-USD (#120).
    pub cost_nano_usd: u64,
    /// The cost ledger refused the call before dialing (cap reached); nothing was sent.
    pub budget_refused: bool,
    /// A safety policy refused the call before dialing (a step priced as loopback whose rendered
    /// URI targets a non-loopback host); nothing was sent. Unlike `budget_refused` this is a
    /// failed request (transport-error class), not a cost-cap stop.
    pub policy_refused: bool,
}

impl LlmCallOutcome {
    /// Outcome for a call that never produced a response.
    #[must_use]
    pub fn empty(profile: LlmProfile) -> Self {
        Self {
            profile,
            status: None,
            headers_received: false,
            request_start: None,
            response_end: None,
            arrivals: Vec::new(),
            arrivals_dropped: 0,
            usage: None,
            emitted_chars: 0,
            estimated_output_tokens: 0,
            estimated_input_tokens: 0,
            finish_reason: None,
            tool_calls: Vec::new(),
            tool_calls_valid: 0,
            content: String::new(),
            aborted: false,
            timed_out: false,
            cancelled: false,
            rate_limited: false,
            retry_after: None,
            events_decoded: 0,
            malformed_events: 0,
            request: super::llm_request::LlmRequestEstimate::default(),
            cost_nano_usd: 0,
            budget_refused: false,
            policy_refused: false,
        }
    }

    /// Input tokens: server `usage.prompt_tokens` when reported, else the request body's
    /// deterministic `ceil(prompt_chars / 4)` estimate.
    #[must_use]
    pub fn prompt_tokens(&self) -> (u64, TokenSource) {
        self.usage.and_then(|u| u.prompt_tokens).map_or(
            (self.request.estimated_prompt_tokens, TokenSource::Estimated),
            |n| (n, TokenSource::Server),
        )
    }

    /// Output tokens (server value else char/4 estimate) and where they came from.
    #[must_use]
    pub fn output_tokens(&self) -> (u64, TokenSource) {
        self.usage.and_then(|u| u.completion_tokens).map_or(
            (self.estimated_output_tokens, TokenSource::Estimated),
            |n| (n, TokenSource::Server),
        )
    }

    /// Input tokens: server `prompt_tokens`, else the prompt-field `char/4` estimate
    /// ([`Self::prompt_tokens`], #116), else the whole-request-body `char/4` estimate (#113) when
    /// no prompt-bearing fields were recognised.
    #[must_use]
    pub fn input_tokens(&self) -> (u64, TokenSource) {
        match self.prompt_tokens() {
            (n, TokenSource::Server) => (n, TokenSource::Server),
            (n, TokenSource::Estimated) if n > 0 => (n, TokenSource::Estimated),
            _ => (self.estimated_input_tokens, TokenSource::Estimated),
        }
    }

    /// `true` when this call is charged `$0` and contributes no billable tokens: an HTTP `429`
    /// (decision D6) or a failure before response headers arrived (the server never accepted
    /// the request). Telemetry token totals and the cost ledger (#120) both key off this.
    #[must_use]
    pub fn is_unbilled(&self) -> bool {
        self.rate_limited || !self.headers_received
    }

    /// Input tokens that count towards token totals / cost: [`Self::input_tokens`], or `0` when
    /// [`Self::is_unbilled`].
    #[must_use]
    pub fn billable_input_tokens(&self) -> u64 {
        if self.is_unbilled() {
            0
        } else {
            self.input_tokens().0
        }
    }

    /// Time to first token: `request_start` to the first non-empty **content or reasoning**
    /// delta (tool-call deltas do not count; decoders never emit empty deltas).
    #[must_use]
    pub fn ttft(&self) -> Option<Duration> {
        let start = self.request_start?;
        self.arrivals
            .iter()
            .find(|a| matches!(a.kind, TokenEventKind::Content | TokenEventKind::Reasoning))
            .map(|a| a.at.saturating_duration_since(start))
    }

    /// End-to-end latency: `request_start` to the clean end of the response stream.
    #[must_use]
    pub fn e2e(&self) -> Option<Duration> {
        Some(
            self.response_end?
                .saturating_duration_since(self.request_start?),
        )
    }

    /// TTFT, ITL, TPOT and e2e for this call, all derived from `poll_frame()` arrival instants.
    ///
    /// * ITL: gaps between consecutive token-bearing arrivals (content, reasoning, tool call).
    /// * TPOT: `(e2e - ttft) / (output_tokens - 1)`, only for cleanly completed streams with a
    ///   TTFT and `output_tokens > 1` (`None` otherwise).
    #[must_use]
    pub fn timings(&self) -> crate::metrics::LlmCallTimings {
        let ttft = self.ttft();
        let e2e = self.e2e();
        let at: Vec<Instant> = self.arrivals.iter().map(|a| a.at).collect();
        let tpot = match (e2e, ttft) {
            (Some(e2e), Some(ttft)) => {
                crate::metrics::llm::time_per_output_token(e2e, ttft, self.output_tokens().0)
            }
            _ => None,
        };
        crate::metrics::LlmCallTimings {
            ttft,
            itl: crate::metrics::llm::inter_token_latencies(&at),
            tpot,
            e2e,
        }
    }
}

/// [`SseObserver`] that decodes every successful SSE event into an [`LlmAccumulator`].
pub struct LlmObserver {
    decoder: LlmDecoder,
    acc: LlmAccumulator,
    scratch: Vec<LlmEvent>,
    status: Option<StatusCode>,
    request_start: Option<Instant>,
    response_end: Option<Instant>,
    retry_after: Option<Duration>,
    tools: Option<std::sync::Arc<super::llm_tools::ToolSchemaSet>>,
    estimated_input_tokens: u64,
}

impl LlmObserver {
    #[must_use]
    pub fn new(spec: &LlmStreamSpec) -> Self {
        Self {
            decoder: spec.decoder(),
            acc: LlmAccumulator::new(),
            scratch: Vec::new(),
            status: None,
            request_start: None,
            response_end: None,
            retry_after: None,
            tools: spec.tools.clone(),
            estimated_input_tokens: 0,
        }
    }

    /// Set the char/4 input-token estimate of the request body (used when the server reports
    /// no `prompt_tokens`).
    pub fn set_request_body(&mut self, body: &[u8]) {
        self.estimated_input_tokens = std::str::from_utf8(body).map_or_else(
            |_| estimate_tokens_from_chars(body.len() as u64),
            estimate_tokens,
        );
    }

    /// Build the outcome once the stream ended.
    #[must_use]
    pub fn into_outcome(self, profile: LlmProfile, end: StreamEnd) -> LlmCallOutcome {
        self.outcome(profile, end)
    }

    /// Build the outcome from the state observed so far without consuming the observer.
    #[must_use]
    pub fn outcome(&self, profile: LlmProfile, end: StreamEnd) -> LlmCallOutcome {
        let headers_received = self.status.is_some();
        let status = self.status.map(|s| s.as_u16());
        let usage = (!self.acc.usage().is_empty()).then(|| *self.acc.usage());
        let emitted = self.acc.emitted_chars();
        let tool_calls = self.acc.tool_calls();
        let tool_calls_valid = tool_calls
            .iter()
            .filter(|c| super::llm_tools::tool_call_is_valid(self.tools.as_deref(), c))
            .count() as u64;
        LlmCallOutcome {
            profile,
            status,
            headers_received,
            request_start: self.request_start,
            response_end: matches!(end, StreamEnd::Completed)
                .then_some(self.response_end)
                .flatten(),
            arrivals: self.acc.arrivals().to_vec(),
            arrivals_dropped: self.acc.arrivals_dropped(),
            usage,
            emitted_chars: emitted,
            estimated_output_tokens: estimate_tokens_from_chars(emitted),
            estimated_input_tokens: self.estimated_input_tokens,
            finish_reason: self.acc.finish_reason().map(str::to_string),
            tool_calls,
            tool_calls_valid,
            content: self.acc.content().to_string(),
            aborted: matches!(end, StreamEnd::Failed | StreamEnd::Cancelled) && headers_received,
            timed_out: matches!(end, StreamEnd::TimedOut),
            cancelled: matches!(end, StreamEnd::Cancelled),
            rate_limited: status == Some(429),
            retry_after: self.retry_after,
            events_decoded: self.acc.events_decoded(),
            malformed_events: self.acc.malformed_events(),
            request: super::llm_request::LlmRequestEstimate::default(),
            cost_nano_usd: 0,
            budget_refused: false,
            policy_refused: false,
        }
    }
}

/// How the underlying SSE stream ended.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum StreamEnd {
    /// The stream ended normally.
    Completed,
    /// `timeouts.request` elapsed.
    TimedOut,
    /// Any other transport or protocol error.
    Failed,
    /// The call future was dropped before it finished.
    Cancelled,
}

impl SseObserver for LlmObserver {
    fn max_event_bytes(&self) -> usize {
        MAX_LLM_SSE_EVENT_BYTES
    }

    fn on_headers(&mut self, status: StatusCode, headers: &HeaderMap, request_start: Instant) {
        self.status = Some(status);
        self.request_start = Some(request_start);
        self.retry_after = headers
            .get(http::header::RETRY_AFTER)
            .and_then(|v| v.to_str().ok())
            .and_then(crate::engine::retry::parse_retry_after_seconds);
    }

    fn on_event(&mut self, event: &SseEvent) {
        // Error bodies (non-2xx) are not token streams.
        if !self.status.is_some_and(|s| s.is_success()) {
            return;
        }
        let ok = match std::str::from_utf8(&event.data) {
            Ok(data) => {
                let name = event
                    .event
                    .as_deref()
                    .and_then(|b| std::str::from_utf8(b).ok());
                self.scratch.clear();
                let ok = self.decoder.decode(name, data, &mut self.scratch);
                for ev in self.scratch.drain(..) {
                    self.acc.apply(ev, event.arrival);
                }
                ok
            }
            Err(_) => false,
        };
        self.acc.note_event(ok);
    }

    fn on_stream_end(&mut self, at: Instant) {
        self.response_end = Some(at);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn run(
        profile: LlmProfile,
        custom: Option<&LlmCustomPaths>,
        frames: &[(&str, &str)],
    ) -> LlmAccumulator {
        let spec = LlmStreamSpec::new(profile, custom).unwrap();
        let mut dec = spec.decoder();
        let mut acc = LlmAccumulator::new();
        let t0 = Instant::now();
        for (i, (name, data)) in frames.iter().enumerate() {
            let mut out = Vec::new();
            let ok = dec.decode((!name.is_empty()).then_some(*name), data, &mut out);
            acc.note_event(ok);
            for ev in out {
                acc.apply(ev, t0 + Duration::from_millis(i as u64));
            }
        }
        acc
    }

    #[test]
    fn estimator_is_ceil_chars_over_four() {
        assert_eq!(estimate_tokens(""), 0);
        assert_eq!(estimate_tokens("a"), 1);
        assert_eq!(estimate_tokens("abcd"), 1);
        assert_eq!(estimate_tokens("abcde"), 2);
        // Counts unicode scalar values, not bytes.
        assert_eq!(estimate_tokens("\u{1F600}\u{1F600}\u{1F600}\u{1F600}"), 1);
        assert_eq!(estimate_tokens_from_chars(0), 0);
        assert_eq!(estimate_tokens_from_chars(9), 3);
    }

    #[test]
    fn openai_chat_content_reasoning_tools_usage() {
        let frames = [
            (
                "",
                r#"{"choices":[{"index":0,"delta":{"role":"assistant","content":""},"finish_reason":null}]}"#,
            ),
            (
                "",
                r#"{"choices":[{"index":0,"delta":{"reasoning_content":"Let me think."},"finish_reason":null}]}"#,
            ),
            (
                "",
                r#"{"choices":[{"index":0,"delta":{"content":"Hel"},"finish_reason":null}]}"#,
            ),
            (
                "",
                r#"{"choices":[{"index":0,"delta":{"content":"lo"},"finish_reason":null}]}"#,
            ),
            (
                "",
                r#"{"choices":[{"index":0,"delta":{"tool_calls":[{"index":0,"id":"call_a","type":"function","function":{"name":"get_weather","arguments":""}}]},"finish_reason":null}]}"#,
            ),
            (
                "",
                r#"{"choices":[{"index":0,"delta":{"tool_calls":[{"index":0,"function":{"arguments":"{\"city\":"}}]},"finish_reason":null}]}"#,
            ),
            (
                "",
                r#"{"choices":[{"index":0,"delta":{"tool_calls":[{"index":0,"function":{"arguments":"\"Paris\"}"}}]},"finish_reason":null}]}"#,
            ),
            (
                "",
                r#"{"choices":[{"index":0,"delta":{},"finish_reason":"tool_calls"}]}"#,
            ),
            (
                "",
                r#"{"choices":[],"usage":{"prompt_tokens":20,"completion_tokens":12,"total_tokens":32,"prompt_tokens_details":{"cached_tokens":8},"completion_tokens_details":{"reasoning_tokens":5}}}"#,
            ),
            ("", "[DONE]"),
        ];
        let acc = run(LlmProfile::OpenaiChat, None, &frames);
        assert_eq!(acc.content(), "Hello");
        assert_eq!(acc.finish_reason(), Some("tool_calls"));
        let calls = acc.tool_calls();
        assert_eq!(calls.len(), 1);
        assert_eq!(calls[0].id.as_deref(), Some("call_a"));
        assert_eq!(calls[0].name, "get_weather");
        assert_eq!(calls[0].arguments, r#"{"city":"Paris"}"#);
        let u = acc.usage();
        assert_eq!(u.prompt_tokens, Some(20));
        assert_eq!(u.completion_tokens, Some(12));
        assert_eq!(u.cached_tokens, Some(8));
        assert_eq!(u.reasoning_tokens, Some(5));
        assert_eq!(acc.output_tokens(), (12, TokenSource::Server));
        assert_eq!(acc.malformed_events(), 0);
        // reasoning + 2 content + 3 tool call fragments with payload (name, 2 args).
        assert_eq!(acc.arrivals().len(), 1 + 2 + 3);
        assert_eq!(acc.arrivals()[0].kind, TokenEventKind::Reasoning);
    }

    #[test]
    fn openai_chat_alt_reasoning_field_and_no_usage_falls_back_to_estimate() {
        let frames = [
            ("", r#"{"choices":[{"delta":{"reasoning":"abcd"}}]}"#),
            (
                "",
                r#"{"choices":[{"delta":{"content":"efgh"},"finish_reason":"length"}]}"#,
            ),
        ];
        let acc = run(LlmProfile::OpenaiChat, None, &frames);
        assert_eq!(acc.finish_reason(), Some("length"));
        assert_eq!(acc.emitted_chars(), 8);
        assert_eq!(acc.output_tokens(), (2, TokenSource::Estimated));
    }

    #[test]
    fn malformed_json_is_counted_not_fatal() {
        let acc = run(
            LlmProfile::OpenaiChat,
            None,
            &[
                ("", "{not json"),
                ("", r#"{"choices":[{"delta":{"content":"x"}}]}"#),
            ],
        );
        assert_eq!(acc.malformed_events(), 1);
        assert_eq!(acc.events_decoded(), 1);
        assert_eq!(acc.content(), "x");
    }

    #[test]
    fn openai_responses_events() {
        let frames = [
            (
                "response.created",
                r#"{"type":"response.created","response":{"id":"resp_1"}}"#,
            ),
            (
                "response.reasoning_summary_text.delta",
                r#"{"type":"response.reasoning_summary_text.delta","output_index":0,"delta":"Thinking"}"#,
            ),
            (
                "response.output_text.delta",
                r#"{"type":"response.output_text.delta","output_index":1,"delta":"Hi "}"#,
            ),
            (
                "response.output_text.delta",
                r#"{"type":"response.output_text.delta","output_index":1,"delta":"there"}"#,
            ),
            (
                "response.output_item.added",
                r#"{"type":"response.output_item.added","output_index":2,"item":{"type":"function_call","id":"fc_1","call_id":"call_z","name":"lookup","arguments":""}}"#,
            ),
            (
                "response.function_call_arguments.delta",
                r#"{"type":"response.function_call_arguments.delta","output_index":2,"delta":"{\"q\":1}"}"#,
            ),
            (
                "response.completed",
                r#"{"type":"response.completed","response":{"status":"completed","output":[{"type":"function_call"}],"usage":{"input_tokens":30,"output_tokens":14,"input_tokens_details":{"cached_tokens":10},"output_tokens_details":{"reasoning_tokens":6}}}}"#,
            ),
        ];
        let acc = run(LlmProfile::OpenaiResponses, None, &frames);
        assert_eq!(acc.content(), "Hi there");
        assert_eq!(acc.finish_reason(), Some("tool_calls"));
        let calls = acc.tool_calls();
        assert_eq!(calls.len(), 1);
        assert_eq!(calls[0].id.as_deref(), Some("call_z"));
        assert_eq!(calls[0].name, "lookup");
        assert_eq!(calls[0].arguments, r#"{"q":1}"#);
        assert_eq!(
            *acc.usage(),
            LlmUsage {
                prompt_tokens: Some(30),
                completion_tokens: Some(14),
                cached_tokens: Some(10),
                reasoning_tokens: Some(6)
            }
        );
        assert!(
            acc.arrivals()
                .iter()
                .any(|a| a.kind == TokenEventKind::Reasoning)
        );
    }

    #[test]
    fn openai_responses_incomplete_maps_to_length() {
        let acc = run(
            LlmProfile::OpenaiResponses,
            None,
            &[(
                "",
                r#"{"type":"response.incomplete","response":{"incomplete_details":{"reason":"max_output_tokens"},"usage":{"input_tokens":3,"output_tokens":9}}}"#,
            )],
        );
        assert_eq!(acc.finish_reason(), Some("length"));
        assert_eq!(acc.usage().completion_tokens, Some(9));
    }

    #[test]
    fn anthropic_messages_events() {
        let frames = [
            (
                "message_start",
                r#"{"type":"message_start","message":{"id":"msg_1","usage":{"input_tokens":25,"cache_read_input_tokens":100,"cache_creation_input_tokens":5,"output_tokens":1}}}"#,
            ),
            (
                "content_block_start",
                r#"{"type":"content_block_start","index":0,"content_block":{"type":"thinking","thinking":""}}"#,
            ),
            (
                "content_block_delta",
                r#"{"type":"content_block_delta","index":0,"delta":{"type":"thinking_delta","thinking":"Hmm."}}"#,
            ),
            (
                "content_block_delta",
                r#"{"type":"content_block_delta","index":0,"delta":{"type":"signature_delta","signature":"sig"}}"#,
            ),
            (
                "content_block_start",
                r#"{"type":"content_block_start","index":1,"content_block":{"type":"text","text":""}}"#,
            ),
            (
                "content_block_delta",
                r#"{"type":"content_block_delta","index":1,"delta":{"type":"text_delta","text":"Sure"}}"#,
            ),
            (
                "content_block_start",
                r#"{"type":"content_block_start","index":2,"content_block":{"type":"tool_use","id":"toolu_1","name":"calc","input":{}}}"#,
            ),
            (
                "content_block_delta",
                r#"{"type":"content_block_delta","index":2,"delta":{"type":"input_json_delta","partial_json":"{\"x\":"}}"#,
            ),
            (
                "content_block_delta",
                r#"{"type":"content_block_delta","index":2,"delta":{"type":"input_json_delta","partial_json":"2}"}}"#,
            ),
            (
                "message_delta",
                r#"{"type":"message_delta","delta":{"stop_reason":"tool_use"},"usage":{"output_tokens":42}}"#,
            ),
            ("message_stop", r#"{"type":"message_stop"}"#),
            ("ping", r#"{"type":"ping"}"#),
        ];
        let acc = run(LlmProfile::AnthropicMessages, None, &frames);
        assert_eq!(acc.content(), "Sure");
        assert_eq!(acc.finish_reason(), Some("tool_calls"));
        let calls = acc.tool_calls();
        assert_eq!(calls.len(), 1);
        assert_eq!(calls[0].index, 2);
        assert_eq!(calls[0].id.as_deref(), Some("toolu_1"));
        assert_eq!(calls[0].name, "calc");
        assert_eq!(calls[0].arguments, r#"{"x":2}"#);
        let u = acc.usage();
        assert_eq!(u.prompt_tokens, Some(130));
        assert_eq!(u.cached_tokens, Some(100));
        assert_eq!(u.completion_tokens, Some(42));
        assert_eq!(u.reasoning_tokens, None);
    }

    #[test]
    fn anthropic_end_turn_and_max_tokens_normalise() {
        for (raw, want) in [
            ("end_turn", "stop"),
            ("max_tokens", "length"),
            ("stop_sequence", "stop"),
        ] {
            let acc = run(
                LlmProfile::AnthropicMessages,
                None,
                &[(
                    "",
                    &format!(
                        r#"{{"type":"message_delta","delta":{{"stop_reason":"{raw}"}},"usage":{{"output_tokens":1}}}}"#
                    ),
                )],
            );
            assert_eq!(acc.finish_reason(), Some(want));
        }
    }

    #[test]
    fn gemini_sse_events() {
        let frames = [
            (
                "",
                r#"{"candidates":[{"content":{"role":"model","parts":[{"text":"Pondering","thought":true}]},"index":0}]}"#,
            ),
            (
                "",
                r#"{"candidates":[{"content":{"role":"model","parts":[{"text":"Answer "}]},"index":0}]}"#,
            ),
            (
                "",
                r#"{"candidates":[{"content":{"role":"model","parts":[{"text":"here"},{"functionCall":{"name":"search","args":{"q":"rust"}}}]},"finishReason":"STOP","index":0}],"usageMetadata":{"promptTokenCount":50,"candidatesTokenCount":10,"cachedContentTokenCount":20,"thoughtsTokenCount":7,"totalTokenCount":67}}"#,
            ),
        ];
        let acc = run(LlmProfile::GeminiSse, None, &frames);
        assert_eq!(acc.content(), "Answer here");
        let calls = acc.tool_calls();
        assert_eq!(calls.len(), 1);
        assert_eq!(calls[0].name, "search");
        assert_eq!(calls[0].arguments, r#"{"q":"rust"}"#);
        assert_eq!(acc.finish_reason(), Some("tool_calls"));
        let u = acc.usage();
        assert_eq!(u.prompt_tokens, Some(50));
        assert_eq!(u.completion_tokens, Some(17));
        assert_eq!(u.cached_tokens, Some(20));
        assert_eq!(u.reasoning_tokens, Some(7));
    }

    #[test]
    fn gemini_plain_stop_and_safety() {
        let acc = run(
            LlmProfile::GeminiSse,
            None,
            &[(
                "",
                r#"{"candidates":[{"content":{"parts":[{"text":"ok"}]},"finishReason":"STOP"}]}"#,
            )],
        );
        assert_eq!(acc.finish_reason(), Some("stop"));
        let acc = run(
            LlmProfile::GeminiSse,
            None,
            &[("", r#"{"candidates":[{"finishReason":"SAFETY"}]}"#)],
        );
        assert_eq!(acc.finish_reason(), Some("content_filter"));
        let acc = run(
            LlmProfile::GeminiSse,
            None,
            &[("", r#"{"candidates":[{"finishReason":"MAX_TOKENS"}]}"#)],
        );
        assert_eq!(acc.finish_reason(), Some("length"));
    }

    #[test]
    fn custom_sse_jsonpath() {
        let cfg = LlmCustomPaths {
            content: Some("$.token.text".into()),
            reasoning: Some("$.thought".into()),
            finish_reason: Some("$.done_reason".into()),
            prompt_tokens: Some("$.stats.in".into()),
            completion_tokens: Some("$.stats.out".into()),
            cached_tokens: Some("$.stats.cached".into()),
            reasoning_tokens: Some("$.stats.think".into()),
        };
        let frames = [
            ("", r#"{"thought":"hm"}"#),
            ("", r#"{"token":{"text":"abc"}}"#),
            ("", r#"{"token":{"text":"def"}}"#),
            (
                "",
                r#"{"done_reason":"end_turn","stats":{"in":7,"out":6,"cached":2,"think":1}}"#,
            ),
        ];
        let acc = run(LlmProfile::CustomSse, Some(&cfg), &frames);
        assert_eq!(acc.content(), "abcdef");
        assert_eq!(acc.finish_reason(), Some("stop"));
        assert_eq!(
            *acc.usage(),
            LlmUsage {
                prompt_tokens: Some(7),
                completion_tokens: Some(6),
                cached_tokens: Some(2),
                reasoning_tokens: Some(1)
            }
        );
    }

    #[test]
    fn custom_sse_requires_valid_paths() {
        assert_eq!(
            LlmStreamSpec::new(LlmProfile::CustomSse, None).unwrap_err(),
            LlmDecodeError::MissingCustomPaths
        );
        let bad = LlmCustomPaths {
            content: Some("not a path".into()),
            ..LlmCustomPaths::default()
        };
        assert!(matches!(
            LlmStreamSpec::new(LlmProfile::CustomSse, Some(&bad)),
            Err(LlmDecodeError::InvalidJsonPath {
                field: "content",
                ..
            })
        ));
    }

    /// Review round 2, finding 7: the server-controlled tool-call `id` is capped too.
    #[test]
    fn tool_call_id_is_capped_and_marks_the_call_invalid() {
        let mut acc = LlmAccumulator::new();
        acc.apply(
            LlmEvent::ToolCall(ToolCallDelta {
                index: 0,
                id: Some("\u{00e9}".repeat(MAX_TOOL_CALL_ID_BYTES)),
                name: Some("get_weather".into()),
                arguments: "{}".into(),
            }),
            Instant::now(),
        );
        let calls = acc.tool_calls();
        let id = calls[0].id.as_deref().unwrap();
        assert!(id.len() <= MAX_TOOL_CALL_ID_BYTES && id.len() > MAX_TOOL_CALL_ID_BYTES - 2);
        assert!(calls[0].arguments_truncated);
        let mut ok = LlmAccumulator::new();
        ok.apply(
            LlmEvent::ToolCall(ToolCallDelta {
                index: 0,
                id: Some("call_1".into()),
                name: Some("get_weather".into()),
                arguments: "{}".into(),
            }),
            Instant::now(),
        );
        let calls = ok.tool_calls();
        assert_eq!(calls[0].id.as_deref(), Some("call_1"));
        assert!(!calls[0].arguments_truncated);
    }

    /// Review round 1, finding 9: streamed name deltas are capped like arguments.
    #[test]
    fn tool_name_is_capped_and_marks_the_call_invalid() {
        let mut acc = LlmAccumulator::new();
        let t = Instant::now();
        for _ in 0..1_000 {
            acc.apply(
                LlmEvent::ToolCall(ToolCallDelta {
                    index: 0,
                    id: None,
                    name: Some("\u{00e9}abc".into()), // 5 bytes per delta
                    arguments: String::new(),
                }),
                t,
            );
        }
        let calls = acc.tool_calls();
        assert_eq!(calls.len(), 1);
        assert!(calls[0].name.len() <= MAX_TOOL_NAME_BYTES);
        assert!(calls[0].name.len() > MAX_TOOL_NAME_BYTES - 5);
        assert!(
            calls[0].arguments_truncated,
            "oversized name marks the call"
        );
        assert!(!crate::protocols::llm_tools::tool_call_is_valid(
            None, &calls[0]
        ));
        // A normal name is untouched.
        let mut ok = LlmAccumulator::new();
        ok.apply(
            LlmEvent::ToolCall(ToolCallDelta {
                index: 0,
                id: None,
                name: Some("get_weather".into()),
                arguments: "{}".into(),
            }),
            t,
        );
        let calls = ok.tool_calls();
        assert_eq!(calls[0].name, "get_weather");
        assert!(!calls[0].arguments_truncated);
    }

    #[test]
    fn tool_argument_cap_truncates_on_char_boundary() {
        let mut acc = LlmAccumulator::new();
        let t = Instant::now();
        let big = "\u{00e9}".repeat(MAX_TOOL_ARGUMENT_BYTES); // 2 bytes each
        acc.apply(
            LlmEvent::ToolCall(ToolCallDelta {
                index: 0,
                id: None,
                name: Some("f".into()),
                arguments: big,
            }),
            t,
        );
        let calls = acc.tool_calls();
        assert!(calls[0].arguments_truncated);
        assert!(calls[0].arguments.len() <= MAX_TOOL_ARGUMENT_BYTES);
    }

    #[test]
    fn outcome_ttft_uses_first_arrival() {
        let spec = LlmStreamSpec::new(LlmProfile::OpenaiChat, None).unwrap();
        let mut obs = LlmObserver::new(&spec);
        let t0 = Instant::now();
        obs.on_headers(StatusCode::OK, &HeaderMap::new(), t0);
        obs.on_event(&SseEvent {
            event: None,
            data: bytes::Bytes::from_static(br#"{"choices":[{"delta":{"content":"hi"}}]}"#),
            id: None,
            retry_ms: None,
            arrival: t0 + Duration::from_millis(40),
        });
        let out = obs.into_outcome(LlmProfile::OpenaiChat, StreamEnd::Completed);
        assert_eq!(out.ttft(), Some(Duration::from_millis(40)));
        assert_eq!(out.status, Some(200));
        assert!(out.headers_received && !out.aborted && !out.timed_out && !out.rate_limited);
        assert_eq!(out.estimated_output_tokens, 1);
    }

    #[test]
    fn non_success_status_events_are_not_decoded_and_429_flagged() {
        let spec = LlmStreamSpec::new(LlmProfile::OpenaiChat, None).unwrap();
        let mut obs = LlmObserver::new(&spec);
        let t0 = Instant::now();
        let mut h = HeaderMap::new();
        h.insert(http::header::RETRY_AFTER, "2".parse().unwrap());
        obs.on_headers(StatusCode::TOO_MANY_REQUESTS, &h, t0);
        obs.on_event(&SseEvent {
            event: None,
            data: bytes::Bytes::from_static(br#"{"choices":[{"delta":{"content":"hi"}}]}"#),
            id: None,
            retry_ms: None,
            arrival: t0,
        });
        let out = obs.into_outcome(LlmProfile::OpenaiChat, StreamEnd::Completed);
        assert!(out.rate_limited);
        assert_eq!(out.retry_after, Some(Duration::from_secs(2)));
        assert_eq!(out.emitted_chars, 0);
    }

    #[test]
    fn aborted_and_timed_out_flags() {
        let spec = LlmStreamSpec::new(LlmProfile::OpenaiChat, None).unwrap();
        let mut obs = LlmObserver::new(&spec);
        obs.on_headers(StatusCode::OK, &HeaderMap::new(), Instant::now());
        let out = obs.into_outcome(LlmProfile::OpenaiChat, StreamEnd::Failed);
        assert!(out.aborted && !out.timed_out);
        let obs = LlmObserver::new(&spec);
        let out = obs.into_outcome(LlmProfile::OpenaiChat, StreamEnd::Failed);
        assert!(!out.aborted && !out.headers_received);
        let obs = LlmObserver::new(&spec);
        let out = obs.into_outcome(LlmProfile::OpenaiChat, StreamEnd::TimedOut);
        assert!(out.timed_out && !out.cancelled);
        let mut obs = LlmObserver::new(&spec);
        obs.on_headers(StatusCode::OK, &HeaderMap::new(), Instant::now());
        let out = obs.into_outcome(LlmProfile::OpenaiChat, StreamEnd::Cancelled);
        assert!(out.cancelled && out.aborted && !out.timed_out);
    }

    fn ev(data: &'static [u8], at: Instant) -> SseEvent {
        SseEvent {
            event: None,
            data: bytes::Bytes::from_static(data),
            id: None,
            retry_ms: None,
            arrival: at,
        }
    }

    #[test]
    fn outcome_timings_ttft_itl_tpot_from_arrivals() {
        let spec = LlmStreamSpec::new(LlmProfile::OpenaiChat, None).unwrap();
        let mut obs = LlmObserver::new(&spec);
        let t0 = Instant::now();
        let ms = Duration::from_millis;
        obs.on_headers(StatusCode::OK, &HeaderMap::new(), t0);
        // A tool-call delta first: it is a token arrival (ITL) but not the TTFT event.
        obs.on_event(&ev(
            br#"{"choices":[{"delta":{"tool_calls":[{"index":0,"id":"c1","function":{"name":"f","arguments":"{}"}}]}}]}"#,
            t0 + ms(30),
        ));
        obs.on_event(&ev(
            br#"{"choices":[{"delta":{"content":"ab"}}]}"#,
            t0 + ms(50),
        ));
        obs.on_event(&ev(
            br#"{"choices":[{"delta":{"content":"cd"}}]}"#,
            t0 + ms(70),
        ));
        obs.on_event(&ev(
            br#"{"choices":[{"delta":{"content":"ef"},"finish_reason":"stop"}]}"#,
            t0 + ms(100),
        ));
        obs.on_event(&ev(
            br#"{"choices":[],"usage":{"prompt_tokens":7,"completion_tokens":6}}"#,
            t0 + ms(105),
        ));
        obs.on_stream_end(t0 + ms(110));
        let out = obs.outcome(LlmProfile::OpenaiChat, StreamEnd::Completed);
        let t = out.timings();
        assert_eq!(t.ttft, Some(ms(50)));
        assert_eq!(t.itl, vec![ms(20), ms(20), ms(30)]);
        assert_eq!(t.e2e, Some(ms(110)));
        // (110 - 50) / (6 - 1) = 12 ms
        assert_eq!(t.tpot, Some(ms(12)));
        assert_eq!(out.input_tokens(), (7, TokenSource::Server));
        assert_eq!((out.tool_calls.len(), out.tool_calls_valid), (1, 1));

        // The same stream ending in failure has no e2e and therefore no TPOT.
        let failed = obs.outcome(LlmProfile::OpenaiChat, StreamEnd::Failed);
        assert_eq!(failed.response_end, None);
        assert_eq!(failed.timings().tpot, None);
        assert_eq!(failed.timings().ttft, Some(ms(50)));
    }

    #[test]
    fn tpot_is_omitted_for_single_output_token_and_input_estimate_falls_back() {
        let spec = LlmStreamSpec::new(LlmProfile::OpenaiChat, None).unwrap();
        let mut obs = LlmObserver::new(&spec);
        obs.set_request_body(br#"{"model":"m"}"#); // 13 chars -> ceil(13/4) = 4
        let t0 = Instant::now();
        obs.on_headers(StatusCode::OK, &HeaderMap::new(), t0);
        obs.on_event(&ev(
            br#"{"choices":[{"delta":{"content":"hi"}}]}"#,
            t0 + Duration::from_millis(5),
        ));
        obs.on_stream_end(t0 + Duration::from_millis(9));
        let out = obs.outcome(LlmProfile::OpenaiChat, StreamEnd::Completed);
        assert_eq!(out.output_tokens(), (1, TokenSource::Estimated));
        let t = out.timings();
        assert_eq!(t.tpot, None, "output_tokens <= 1 has no TPOT");
        assert_eq!(t.e2e, Some(Duration::from_millis(9)));
        assert!(t.itl.is_empty());
        assert_eq!(out.input_tokens(), (4, TokenSource::Estimated));
    }

    #[test]
    fn tool_calls_are_validated_against_spec_tool_schemas() {
        let tools =
            super::super::llm_tools::ToolSchemaSet::from_request_tools(&serde_json::json!({
                "tools": [{"type": "function", "function": {"name": "get_weather", "parameters": {
                    "type": "object", "required": ["city"],
                    "properties": {"city": {"type": "string"}}}}}]
            }))
            .unwrap();
        let spec = LlmStreamSpec::new(LlmProfile::OpenaiChat, None)
            .unwrap()
            .with_tools(tools);
        assert!(spec.tools().is_some());
        let mut obs = LlmObserver::new(&spec);
        let t0 = Instant::now();
        obs.on_headers(StatusCode::OK, &HeaderMap::new(), t0);
        obs.on_event(&ev(
            br#"{"choices":[{"delta":{"tool_calls":[{"index":0,"id":"a","function":{"name":"get_weather","arguments":"{\"city\":\"Oslo\"}"}},{"index":1,"id":"b","function":{"name":"get_weather","arguments":"{\"town\":1}"}}]}}]}"#,
            t0,
        ));
        let out = obs.outcome(LlmProfile::OpenaiChat, StreamEnd::Completed);
        assert_eq!((out.tool_calls.len(), out.tool_calls_valid), (2, 1));
        assert!(
            LlmStreamSpec::new(LlmProfile::OpenaiChat, None)
                .unwrap()
                .with_tools(super::super::llm_tools::ToolSchemaSet::new())
                .tools()
                .is_none()
        );
    }
}

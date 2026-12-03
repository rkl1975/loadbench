//! Bounded per-VU `ConversationState` for the `agentic_loop` (M6 #117, `llm` feature).
//!
//! A [`ConversationState`] is seeded from the first request body of an agentic step (rendered
//! by the `sse.llm` preset or hand-written in `sse.json`). It keeps:
//!
//! * the **base** body (every field except the conversation array: model, system prompt,
//!   tools, sampling options), sent unchanged on every turn;
//! * the **pinned** seed messages (system / first user prompt), never trimmed;
//! * a FIFO of **exchanges** appended by the loop: one assistant turn plus the results of the
//!   tool calls it requested (rendered together so a trim never orphans a tool result).
//!
//! The estimated prompt size uses exactly the same deterministic `ceil(chars / 4)` rule as
//! [`LlmRequestEstimate::from_value`], kept as running character totals so that bounding the
//! context is O(1) per exchange. When an exchange pushes the estimate above
//! `max_context_tokens`, the oldest exchanges are dropped (deterministically, oldest first) but
//! the newest one is always kept; if the conversation still does not fit, the loop must stop
//! before sending the next request.
//!
//! Heap use per VU is bounded by `max_turns` exchanges of at most `max_tool_calls_per_turn`
//! calls, each with arguments/results capped at `<= 64 KiB`.

use std::collections::VecDeque;

use serde_json::{Map, Value};

use super::llm::{LlmToolCall, estimate_tokens_from_chars};
use super::llm_request::{
    LlmMessage, LlmMessageToolCall, LlmRequestEstimate, messages_field, render_messages, text_chars,
};
use crate::config::{AgenticLoopConfig, LlmProfile};

/// Effective limits of one `sse.agentic_loop`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ConversationLimits {
    /// Maximum LLM requests per agent task.
    pub max_turns: u32,
    /// Upper bound on the estimated prompt tokens of every request.
    pub max_context_tokens: u64,
    /// Tool calls executed per assistant turn; extra calls are dropped.
    pub max_tool_calls_per_turn: usize,
    /// Cap (bytes) on each tool call's argument text kept in the conversation.
    pub max_tool_argument_bytes: usize,
    /// Cap (bytes) on each tool result appended to the conversation.
    pub max_tool_result_bytes: usize,
}

impl ConversationLimits {
    /// Limits from a validated `sse.agentic_loop` block.
    #[must_use]
    pub fn from_config(cfg: &AgenticLoopConfig) -> Self {
        Self {
            max_turns: cfg.max_turns,
            max_context_tokens: cfg.max_context_tokens,
            max_tool_calls_per_turn: cfg.tool_calls_per_turn() as usize,
            max_tool_argument_bytes: cfg.tool_argument_bytes() as usize,
            max_tool_result_bytes: cfg.tool_result_bytes() as usize,
        }
    }
}

/// Why a conversation could not be seeded from the first request body.
#[derive(Debug, Clone, thiserror::Error, PartialEq, Eq)]
pub enum ConversationError {
    #[error("agentic_loop: the first request body is not a JSON object")]
    NotJsonObject,
    #[error("agentic_loop: the first request body has no '{field}' array")]
    MissingMessages { field: &'static str },
}

/// One appended assistant turn plus the tool results answering it.
#[derive(Debug, Clone)]
struct Exchange {
    messages: Vec<LlmMessage>,
    rendered: Vec<Value>,
    chars: u64,
}

/// Bounded multi-turn conversation of one VU's agent task.
#[derive(Debug, Clone)]
pub struct ConversationState {
    profile: LlmProfile,
    limits: ConversationLimits,
    base: Map<String, Value>,
    base_chars: u64,
    pinned: Vec<Value>,
    pinned_chars: u64,
    exchanges: VecDeque<Exchange>,
    exchange_chars: u64,
    trimmed_exchanges: u64,
}

impl ConversationState {
    /// Seed from a raw first-request body.
    pub fn seed(
        profile: LlmProfile,
        limits: ConversationLimits,
        body: &[u8],
    ) -> Result<Self, ConversationError> {
        let value: Value =
            serde_json::from_slice(body).map_err(|_| ConversationError::NotJsonObject)?;
        Self::seed_value(profile, limits, value)
    }

    /// Seed from a parsed first-request body. The conversation array
    /// ([`messages_field`]) becomes the pinned prefix.
    pub fn seed_value(
        profile: LlmProfile,
        limits: ConversationLimits,
        body: Value,
    ) -> Result<Self, ConversationError> {
        let Value::Object(mut base) = body else {
            return Err(ConversationError::NotJsonObject);
        };
        let field = messages_field(profile);
        let pinned = match base.remove(field) {
            Some(Value::Array(items)) => items,
            _ => return Err(ConversationError::MissingMessages { field }),
        };
        // Base chars = estimate of the body with an empty conversation array (system prompt,
        // tools, ...). `text_chars` is additive over arrays, so the running total below always
        // equals `LlmRequestEstimate::from_value` on the rendered body.
        base.insert(field.to_string(), Value::Array(Vec::new()));
        let base_chars =
            LlmRequestEstimate::from_value(profile, &Value::Object(base.clone())).prompt_chars;
        base.remove(field);
        let pinned_chars = pinned.iter().map(text_chars).sum();
        Ok(Self {
            profile,
            limits,
            base,
            base_chars,
            pinned,
            pinned_chars,
            exchanges: VecDeque::new(),
            exchange_chars: 0,
            trimmed_exchanges: 0,
        })
    }

    #[must_use]
    pub const fn profile(&self) -> LlmProfile {
        self.profile
    }

    #[must_use]
    pub const fn limits(&self) -> &ConversationLimits {
        &self.limits
    }

    /// Prompt characters of the next request (same rule as [`LlmRequestEstimate`]).
    #[must_use]
    pub const fn prompt_chars(&self) -> u64 {
        self.base_chars + self.pinned_chars + self.exchange_chars
    }

    /// Estimated prompt tokens of the next request: `ceil(prompt_chars / 4)`.
    #[must_use]
    pub const fn context_tokens(&self) -> u64 {
        estimate_tokens_from_chars(self.prompt_chars())
    }

    /// `true` when the next request stays within `max_context_tokens`.
    #[must_use]
    pub const fn fits(&self) -> bool {
        self.context_tokens() <= self.limits.max_context_tokens
    }

    /// Provider-native conversation entries of the next request (`messages[]`): the pinned seed
    /// messages followed by every retained exchange.
    pub fn messages(&self) -> impl Iterator<Item = &Value> {
        self.pinned
            .iter()
            .chain(self.exchanges.iter().flat_map(|e| e.rendered.iter()))
    }

    /// Number of entries in [`Self::messages`].
    #[must_use]
    pub fn messages_len(&self) -> usize {
        self.pinned.len()
            + self
                .exchanges
                .iter()
                .map(|e| e.rendered.len())
                .sum::<usize>()
    }

    /// Typed assistant/tool turns appended by the loop and still retained (oldest first).
    pub fn history(&self) -> impl Iterator<Item = &LlmMessage> {
        self.exchanges.iter().flat_map(|e| e.messages.iter())
    }

    /// Retained exchanges (assistant turn + its tool results).
    #[must_use]
    pub fn exchanges_len(&self) -> usize {
        self.exchanges.len()
    }

    /// Exchanges dropped so far to stay within `max_context_tokens`.
    #[must_use]
    pub const fn trimmed_exchanges(&self) -> u64 {
        self.trimmed_exchanges
    }

    /// The request body of the next turn: the base fields plus [`Self::messages`].
    #[must_use]
    pub fn request_body(&self) -> Value {
        let mut body = self.base.clone();
        body.insert(
            messages_field(self.profile).to_string(),
            Value::Array(self.messages().cloned().collect()),
        );
        Value::Object(body)
    }

    /// Serialized [`Self::request_body`].
    #[must_use]
    pub fn request_body_bytes(&self) -> bytes::Bytes {
        bytes::Bytes::from(serde_json::to_vec(&self.request_body()).unwrap_or_default())
    }

    /// Append one exchange, then drop the oldest exchanges (never the new one) while the
    /// estimate exceeds `max_context_tokens`. Returns [`Self::fits`] afterwards: `false` means
    /// even the pinned prefix plus this exchange is over budget and no further request may be
    /// sent.
    pub fn push_exchange(&mut self, messages: Vec<LlmMessage>) -> bool {
        let rendered = render_messages(self.profile, &messages);
        let chars = rendered.iter().map(text_chars).sum();
        self.exchange_chars += chars;
        self.exchanges.push_back(Exchange {
            messages,
            rendered,
            chars,
        });
        while !self.fits() && self.exchanges.len() > 1 {
            if let Some(old) = self.exchanges.pop_front() {
                self.exchange_chars -= old.chars;
                self.trimmed_exchanges += 1;
            }
        }
        self.fits()
    }
}

/// Truncate `s` to at most `max_bytes` bytes on a UTF-8 character boundary. Returns `true`
/// when anything was cut.
pub fn truncate_on_char_boundary(s: &mut String, max_bytes: usize) -> bool {
    if s.len() <= max_bytes {
        return false;
    }
    let mut cut = max_bytes;
    while cut > 0 && !s.is_char_boundary(cut) {
        cut -= 1;
    }
    s.truncate(cut);
    true
}

/// Assistant tool-call turn built from one LLM response, bounded by `limits`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AssistantToolTurn {
    /// [`LlmMessage::AssistantToolCalls`] to append to the conversation.
    pub message: LlmMessage,
    /// Calls beyond `max_tool_calls_per_turn` that were dropped (not executed, not echoed).
    pub dropped_calls: usize,
    /// Calls whose argument text was cut at `max_tool_argument_bytes` (or arrived already
    /// truncated at the decoder's 64 KiB cap).
    pub truncated_arguments: usize,
}

impl AssistantToolTurn {
    /// The kept tool calls, in the order the model emitted them.
    #[must_use]
    pub fn calls(&self) -> &[LlmMessageToolCall] {
        match &self.message {
            LlmMessage::AssistantToolCalls { calls, .. } => calls,
            _ => &[],
        }
    }
}

/// Build the bounded assistant turn for `calls` emitted on `turn` (1-based).
///
/// Only the first `max_tool_calls_per_turn` calls are kept (in decoder index order), each call's
/// arguments are capped at `max_tool_argument_bytes`, and calls without a provider id get the
/// deterministic id `call_<turn>_<index>`.
#[must_use]
pub fn assistant_tool_turn(
    content: &str,
    calls: &[LlmToolCall],
    limits: &ConversationLimits,
    turn: u32,
) -> AssistantToolTurn {
    let mut ordered: Vec<&LlmToolCall> = calls.iter().collect();
    ordered.sort_by_key(|c| c.index);
    let dropped_calls = ordered.len().saturating_sub(limits.max_tool_calls_per_turn);
    let mut truncated_arguments = 0;
    let kept = ordered
        .into_iter()
        .take(limits.max_tool_calls_per_turn)
        .map(|c| {
            let mut arguments = c.arguments.clone();
            if truncate_on_char_boundary(&mut arguments, limits.max_tool_argument_bytes)
                || c.arguments_truncated
            {
                truncated_arguments += 1;
            }
            LlmMessageToolCall {
                id: c
                    .id
                    .clone()
                    .filter(|id| !id.is_empty())
                    .unwrap_or_else(|| format!("call_{turn}_{}", c.index)),
                name: c.name.clone(),
                arguments,
            }
        })
        .collect();
    AssistantToolTurn {
        message: LlmMessage::AssistantToolCalls {
            text: content.to_string(),
            calls: kept,
        },
        dropped_calls,
        truncated_arguments,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn limits(max_context_tokens: u64) -> ConversationLimits {
        ConversationLimits {
            max_turns: 8,
            max_context_tokens,
            max_tool_calls_per_turn: 8,
            max_tool_argument_bytes: 64 * 1024,
            max_tool_result_bytes: 64 * 1024,
        }
    }

    fn chat_seed() -> Value {
        json!({
            "model": "m",
            "messages": [
                { "role": "system", "content": "sys" },
                { "role": "user", "content": "what is the weather?" }
            ],
            "stream": true,
            "tools": [{ "type": "function", "function": { "name": "get_weather", "parameters": { "type": "object" } } }]
        })
    }

    fn call(index: usize, id: Option<&str>, args: &str) -> LlmToolCall {
        LlmToolCall {
            index,
            id: id.map(str::to_string),
            name: "get_weather".into(),
            arguments: args.into(),
            arguments_truncated: false,
        }
    }

    fn exchange(turn: u32, l: &ConversationLimits, result: &str) -> Vec<LlmMessage> {
        let t = assistant_tool_turn("", &[call(0, None, r#"{"city":"Oslo"}"#)], l, turn);
        let id = t.calls()[0].id.clone();
        vec![
            t.message,
            LlmMessage::ToolResult {
                call_id: id,
                name: "get_weather".into(),
                content: result.into(),
                is_error: false,
            },
        ]
    }

    #[test]
    fn running_estimate_matches_request_estimate_for_both_profiles() {
        let l = limits(1_000_000);
        for (profile, seed) in [
            (LlmProfile::OpenaiChat, chat_seed()),
            (
                LlmProfile::AnthropicMessages,
                json!({
                    "model": "m", "system": "sys", "max_tokens": 64, "stream": true,
                    "messages": [{ "role": "user", "content": "what is the weather?" }],
                    "tools": [{ "name": "get_weather", "input_schema": { "type": "object" } }]
                }),
            ),
        ] {
            let mut st = ConversationState::seed_value(profile, l, seed).unwrap();
            for turn in 1..=3 {
                assert!(st.push_exchange(exchange(turn, &l, "{\"temp_c\":21}")));
                let body = st.request_body();
                let est = LlmRequestEstimate::from_value(profile, &body);
                assert_eq!(
                    est.prompt_chars,
                    st.prompt_chars(),
                    "{profile:?} turn {turn}"
                );
                assert_eq!(est.estimated_prompt_tokens, st.context_tokens());
                assert_eq!(
                    body[messages_field(profile)].as_array().unwrap().len(),
                    st.messages_len()
                );
            }
            assert_eq!(st.history().count(), 6);
        }
    }

    #[test]
    fn openai_chat_exchange_renders_tool_calls_and_tool_messages() {
        let l = limits(1_000_000);
        let mut st = ConversationState::seed_value(LlmProfile::OpenaiChat, l, chat_seed()).unwrap();
        st.push_exchange(exchange(1, &l, "sunny"));
        let body = st.request_body();
        let msgs = body["messages"].as_array().unwrap();
        assert_eq!(msgs.len(), 4);
        assert_eq!(msgs[2]["role"], "assistant");
        assert_eq!(msgs[2]["content"], Value::Null);
        assert_eq!(msgs[2]["tool_calls"][0]["id"], "call_1_0");
        assert_eq!(msgs[2]["tool_calls"][0]["type"], "function");
        assert_eq!(
            msgs[2]["tool_calls"][0]["function"]["arguments"],
            r#"{"city":"Oslo"}"#
        );
        assert_eq!(
            msgs[3],
            json!({ "role": "tool", "tool_call_id": "call_1_0", "content": "sunny" })
        );
        assert_eq!(body["model"], "m");
        assert_eq!(body["tools"], chat_seed()["tools"]);
    }

    #[test]
    fn anthropic_exchange_groups_tool_results_in_one_user_message() {
        let l = limits(1_000_000);
        let seed = json!({
            "model": "m", "max_tokens": 64,
            "messages": [{ "role": "user", "content": "q" }]
        });
        let mut st = ConversationState::seed_value(LlmProfile::AnthropicMessages, l, seed).unwrap();
        let t = assistant_tool_turn(
            "Checking.",
            &[
                call(1, Some("toolu_b"), r#"{"city":"Rome"}"#),
                call(0, Some("toolu_a"), "{not json"),
            ],
            &l,
            1,
        );
        let ids: Vec<String> = t.calls().iter().map(|c| c.id.clone()).collect();
        assert_eq!(ids, ["toolu_a", "toolu_b"], "ordered by decoder index");
        let mut ex = vec![t.message];
        for (i, id) in ids.iter().enumerate() {
            ex.push(LlmMessage::ToolResult {
                call_id: id.clone(),
                name: "get_weather".into(),
                content: format!("r{i}"),
                is_error: i == 1,
            });
        }
        st.push_exchange(ex);
        let body = st.request_body();
        let msgs = body["messages"].as_array().unwrap();
        assert_eq!(msgs.len(), 3, "user, assistant, one grouped user");
        assert_eq!(msgs[1]["role"], "assistant");
        assert_eq!(
            msgs[1]["content"][0],
            json!({ "type": "text", "text": "Checking." })
        );
        assert_eq!(msgs[1]["content"][1]["type"], "tool_use");
        assert_eq!(
            msgs[1]["content"][1]["input"],
            json!({}),
            "invalid args -> {{}}"
        );
        assert_eq!(msgs[1]["content"][2]["input"], json!({ "city": "Rome" }));
        assert_eq!(msgs[2]["role"], "user");
        let blocks = msgs[2]["content"].as_array().unwrap();
        assert_eq!(blocks.len(), 2);
        assert_eq!(blocks[0]["tool_use_id"], "toolu_a");
        assert!(blocks[0].get("is_error").is_none());
        assert_eq!(blocks[1]["is_error"], true);
    }

    #[test]
    fn oldest_exchanges_are_trimmed_and_the_newest_is_kept() {
        let probe =
            ConversationState::seed_value(LlmProfile::OpenaiChat, limits(u64::MAX), chat_seed())
                .unwrap();
        let base = probe.context_tokens();
        let big = "x".repeat(400); // ~100 tokens per result
        let l = limits(base + 250);
        let mut st = ConversationState::seed_value(LlmProfile::OpenaiChat, l, chat_seed()).unwrap();
        for turn in 1..=6 {
            assert!(st.push_exchange(exchange(turn, &l, &big)), "turn {turn}");
            assert!(st.context_tokens() <= l.max_context_tokens);
        }
        assert_eq!(st.exchanges_len(), 2);
        assert_eq!(st.trimmed_exchanges(), 4);
        // Pinned seed messages survive; the newest exchange is the last one.
        let msgs: Vec<&Value> = st.messages().collect();
        assert_eq!(msgs[0]["role"], "system");
        assert_eq!(msgs[1]["role"], "user");
        assert_eq!(msgs.last().unwrap()["tool_call_id"], "call_6_0");
        // Deterministic: replaying the same pushes yields the same body.
        let mut again =
            ConversationState::seed_value(LlmProfile::OpenaiChat, l, chat_seed()).unwrap();
        for turn in 1..=6 {
            again.push_exchange(exchange(turn, &l, &big));
        }
        assert_eq!(again.request_body(), st.request_body());
    }

    #[test]
    fn exchange_larger_than_budget_reports_overflow() {
        let probe =
            ConversationState::seed_value(LlmProfile::OpenaiChat, limits(u64::MAX), chat_seed())
                .unwrap();
        let l = limits(probe.context_tokens() + 10);
        let mut st = ConversationState::seed_value(LlmProfile::OpenaiChat, l, chat_seed()).unwrap();
        assert!(st.fits());
        assert!(!st.push_exchange(exchange(1, &l, &"y".repeat(1000))));
        assert_eq!(
            st.exchanges_len(),
            1,
            "the newest exchange is never dropped"
        );
    }

    #[test]
    fn tool_turn_caps_call_count_and_argument_bytes() {
        let mut l = limits(1_000);
        l.max_tool_calls_per_turn = 2;
        l.max_tool_argument_bytes = 5;
        let mut truncated = call(2, None, "{}");
        truncated.arguments_truncated = true;
        let calls = [
            call(0, Some(""), "\u{e9}\u{e9}\u{e9}"), // 6 bytes -> cut to 4 (char boundary)
            call(1, Some("c1"), "{}"),
            truncated,
        ];
        let t = assistant_tool_turn("", &calls, &l, 3);
        assert_eq!(t.dropped_calls, 1);
        assert_eq!(t.truncated_arguments, 1);
        assert_eq!(t.calls().len(), 2);
        assert_eq!(t.calls()[0].id, "call_3_0", "empty id is replaced");
        assert_eq!(t.calls()[0].arguments, "\u{e9}\u{e9}");
        assert_eq!(t.calls()[1].id, "c1");
    }

    #[test]
    fn truncate_respects_char_boundaries() {
        let mut s = "a\u{1F600}b".to_string(); // 1 + 4 + 1 bytes
        assert!(truncate_on_char_boundary(&mut s, 3));
        assert_eq!(s, "a");
        let mut short = "abc".to_string();
        assert!(!truncate_on_char_boundary(&mut short, 3));
    }

    #[test]
    fn seeding_requires_a_json_object_with_the_profile_conversation_array() {
        let l = limits(10);
        assert_eq!(
            ConversationState::seed(LlmProfile::OpenaiChat, l, b"not json").unwrap_err(),
            ConversationError::NotJsonObject
        );
        assert_eq!(
            ConversationState::seed_value(LlmProfile::AnthropicMessages, l, json!({ "input": [] }))
                .unwrap_err(),
            ConversationError::MissingMessages { field: "messages" }
        );
        let st = ConversationState::seed(
            LlmProfile::OpenaiChat,
            l,
            br#"{"model":"m","messages":[{"role":"user","content":"abcd"}]}"#,
        )
        .unwrap();
        assert_eq!(st.prompt_chars(), 4);
        assert_eq!(st.context_tokens(), 1);
        assert_eq!(st.request_body()["model"], "m");
    }
}

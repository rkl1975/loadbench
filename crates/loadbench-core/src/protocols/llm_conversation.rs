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
#[path = "llm_conversation_tests.rs"]
mod tests;

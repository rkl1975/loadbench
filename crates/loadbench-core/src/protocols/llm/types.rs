//! Core data types, limits, and compiled specs for LLM streaming (SSE) decoding.

use std::sync::Arc;

use serde_json_path::JsonPath;

use crate::config::{LlmCustomPaths, LlmProfile};
use crate::protocols::llm_tools::ToolSchemaSet;
use crate::safety::LlmCostRule;

use super::decoder::LlmDecoder;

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
    pub(super) content: Option<JsonPath>,
    pub(super) reasoning: Option<JsonPath>,
    pub(super) finish_reason: Option<JsonPath>,
    pub(super) prompt_tokens: Option<JsonPath>,
    pub(super) completion_tokens: Option<JsonPath>,
    pub(super) cached_tokens: Option<JsonPath>,
    pub(super) reasoning_tokens: Option<JsonPath>,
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
    custom: Option<Arc<CompiledCustomPaths>>,
    /// Declared tool schemas used to validate assembled tool-call arguments (#113, D10).
    pub(super) tools: Option<Arc<ToolSchemaSet>>,
    /// Pricing / reservation recipe attached by the runner's cost pre-flight (#120). `None`
    /// means the call cannot be priced: under an active cost cap the choke point refuses it.
    cost: Option<Arc<LlmCostRule>>,
}

impl LlmStreamSpec {
    /// Build a spec; `custom` is required for [`LlmProfile::CustomSse`].
    pub fn new(
        profile: LlmProfile,
        custom: Option<&LlmCustomPaths>,
    ) -> Result<Self, LlmDecodeError> {
        let custom = match (profile, custom) {
            (LlmProfile::CustomSse, None) => return Err(LlmDecodeError::MissingCustomPaths),
            (LlmProfile::CustomSse, Some(c)) => Some(Arc::new(CompiledCustomPaths::compile(c)?)),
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
    pub fn with_tools(mut self, tools: ToolSchemaSet) -> Self {
        self.tools = (!tools.is_empty()).then(|| Arc::new(tools));
        self
    }

    /// Declared tool schemas, if any.
    #[must_use]
    pub fn tools(&self) -> Option<&ToolSchemaSet> {
        self.tools.as_deref()
    }

    /// Attach the step's pre-flight cost rule (see `safety::plan_llm_costs`).
    pub fn set_cost_rule(&mut self, rule: LlmCostRule) {
        self.cost = Some(Arc::new(rule));
    }

    /// Pre-flight cost rule, if one was attached.
    #[must_use]
    pub fn cost_rule(&self) -> Option<&LlmCostRule> {
        self.cost.as_deref()
    }

    /// Fresh decoder for one response stream.
    #[must_use]
    pub fn decoder(&self) -> LlmDecoder {
        LlmDecoder::new(self.profile, self.custom.clone())
    }
}

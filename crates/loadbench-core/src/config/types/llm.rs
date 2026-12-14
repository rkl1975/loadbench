//! LLM streaming profiles, request presets, and agentic tool-calling loop config types.

use std::collections::BTreeMap;

use serde::{Deserialize, Serialize};
use serde_json::Value;

/// Provider wire format used to decode an LLM streaming (SSE) response.
///
/// Set per step with `sse.profile` (works under `kind: mixed`); `kind: llm` steps default to
/// [`LlmProfile::OpenaiChat`] when `profile` is omitted.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum LlmProfile {
    /// OpenAI-compatible `chat/completions` (also vLLM, Ollama, Azure, most gateways).
    #[default]
    OpenaiChat,
    /// OpenAI `responses` API typed events.
    OpenaiResponses,
    /// Anthropic `messages` typed events.
    AnthropicMessages,
    /// Google Gemini `streamGenerateContent?alt=sse`.
    GeminiSse,
    /// Provider-neutral JSON `data:` payloads decoded with user-supplied JSONPaths (`sse.custom`).
    CustomSse,
}

impl LlmProfile {
    /// Stable snake_case name (matches the YAML value).
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::OpenaiChat => "openai_chat",
            Self::OpenaiResponses => "openai_responses",
            Self::AnthropicMessages => "anthropic_messages",
            Self::GeminiSse => "gemini_sse",
            Self::CustomSse => "custom_sse",
        }
    }

    /// Top-level request-body keys rendered by the `sse.llm` preset for this profile; they may
    /// not be supplied through `sse.llm.extra_body`. (`stream_options` for `openai_chat` and
    /// `generationConfig` for `gemini_sse` are deliberately merge-able.)
    #[must_use]
    pub const fn reserved_request_keys(self) -> &'static [&'static str] {
        match self {
            Self::OpenaiChat => &[
                "model",
                "messages",
                "stream",
                "max_tokens",
                "max_completion_tokens",
                "temperature",
                "tools",
            ],
            Self::OpenaiResponses => &[
                "model",
                "input",
                "instructions",
                "stream",
                "max_output_tokens",
                "temperature",
                "tools",
            ],
            Self::AnthropicMessages => &[
                "model",
                "system",
                "messages",
                "stream",
                "max_tokens",
                "temperature",
                "tools",
            ],
            Self::GeminiSse => &[
                "contents",
                "systemInstruction",
                "system_instruction",
                "generation_config",
                "tools",
            ],
            Self::CustomSse => &[],
        }
    }
}

/// JSONPath selectors for `profile: custom_sse`, applied to each JSON `data:` payload.
///
/// Every path is optional; unset fields are simply never extracted. Paths use RFC 9535 syntax
/// (`$.choices[0].delta.content`). Token-count paths must select a JSON number.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct LlmCustomPaths {
    #[serde(default)]
    pub content: Option<String>,
    #[serde(default)]
    pub reasoning: Option<String>,
    #[serde(default)]
    pub finish_reason: Option<String>,
    #[serde(default)]
    pub prompt_tokens: Option<String>,
    #[serde(default)]
    pub completion_tokens: Option<String>,
    #[serde(default)]
    pub cached_tokens: Option<String>,
    #[serde(default)]
    pub reasoning_tokens: Option<String>,
}

/// Default feeder column read by `sse.llm.prompt_dataset`.
pub const DEFAULT_PROMPT_COLUMN: &str = "prompt";
/// Upper bound on `sse.llm.tools[]` entries.
pub const MAX_LLM_TOOLS: usize = 128;
/// Upper bound on `sse.llm.temperature`.
pub const MAX_LLM_TEMPERATURE: f64 = 2.0;

/// Default `sse.agentic_loop.max_tool_calls_per_turn`.
pub const DEFAULT_MAX_TOOL_CALLS_PER_TURN: u32 = 8;
/// Upper bound on `sse.agentic_loop.max_tool_calls_per_turn`.
pub const MAX_TOOL_CALLS_PER_TURN: u32 = 64;
/// Upper bound on `sse.agentic_loop.max_turns`.
pub const MAX_AGENTIC_TURNS: u32 = 256;
/// Upper bound on `sse.agentic_loop.max_context_tokens`.
pub const MAX_AGENTIC_CONTEXT_TOKENS: u64 = 10_000_000;
/// Hard cap (and default) for tool-call argument and tool-result bodies kept in the
/// conversation: 64 KiB.
pub const MAX_TOOL_PAYLOAD_BYTES: u32 = 64 * 1024;

/// Native multi-turn tool-calling loop for an LLM step (`sse.agentic_loop`, M6 #117, `llm`
/// feature).
///
/// Each VU keeps a bounded `ConversationState` seeded from the step's first rendered request.
/// Every turn is one LLM request; assistant tool calls are executed, their results appended,
/// and the conversation is sent again until the model finishes with `finish_reason: stop` or
/// `max_turns` requests were made. The estimated prompt (`ceil(chars / 4)`) of every request is
/// kept within `max_context_tokens` by dropping the oldest assistant/tool exchanges.
/// Supported for the `openai_chat` and `anthropic_messages` profiles.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AgenticLoopConfig {
    /// Maximum LLM requests (turns) per agent task, `1..=256`.
    pub max_turns: u32,
    /// Upper bound on the estimated prompt tokens of every request, `1..=10_000_000`.
    pub max_context_tokens: u64,
    /// Tool calls executed per assistant turn (extra calls are dropped), `1..=64`, default `8`.
    #[serde(default)]
    pub max_tool_calls_per_turn: Option<u32>,
    /// Cap on each tool call's argument text kept in the conversation, `1..=65536` bytes.
    #[serde(default)]
    pub max_tool_argument_bytes: Option<u32>,
    /// Cap on each tool result appended to the conversation, `1..=65536` bytes.
    #[serde(default)]
    pub max_tool_result_bytes: Option<u32>,
    /// How tool calls are answered, keyed by tool name (`"*"` matches any other tool). Without
    /// this map every call gets a deterministic `{"tool": <name>, "status": "ok"}` placeholder.
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub tool_handlers: BTreeMap<String, ToolHandlerConfig>,
}

/// `tool_handlers` key that answers every tool without its own entry.
pub const TOOL_HANDLER_WILDCARD: &str = "*";
/// Upper bound on `sse.agentic_loop.tool_handlers` entries.
pub const MAX_TOOL_HANDLERS: usize = 128;

/// How one tool is executed inside an `agentic_loop` (M6 #118, #179). Exactly one of `mock`,
/// `http`, `grpc` or `mcp` must be set. `stdio` (spawning a local tool process) is always
/// rejected.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ToolHandlerConfig {
    /// Answer locally after a seeded latency sample (no network I/O).
    #[serde(default)]
    pub mock: Option<MockToolHandlerConfig>,
    /// Call a live HTTP(S) endpoint whose origin is fixed in YAML.
    #[serde(default)]
    pub http: Option<HttpToolHandlerConfig>,
    /// Call a live unary gRPC method, using the spec-level `grpc` descriptor configuration.
    #[serde(default)]
    pub grpc: Option<GrpcToolHandlerConfig>,
    /// Call a tool on a live MCP server over Streamable HTTP (JSON-RPC 2.0 `tools/call`).
    #[serde(default)]
    pub mcp: Option<McpToolHandlerConfig>,
    /// Never allowed: present only so validation can explain why (no process spawning).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub stdio: Option<Value>,
}

impl ToolHandlerConfig {
    /// Name of the configured handler kind (`mock`, `http`, `grpc`, `mcp`), `None` when not
    /// exactly one.
    #[must_use]
    pub fn kind(&self) -> Option<&'static str> {
        match (
            self.mock.is_some(),
            self.http.is_some(),
            self.grpc.is_some(),
            self.mcp.is_some(),
            self.stdio.is_some(),
        ) {
            (true, false, false, false, false) => Some("mock"),
            (false, true, false, false, false) => Some("http"),
            (false, false, true, false, false) => Some("grpc"),
            (false, false, false, true, false) => Some("mcp"),
            _ => None,
        }
    }
}

/// Local mock tool: sleeps for a latency sampled from a per-VU seeded `StdRng`, then returns
/// `result` (strings verbatim, anything else as compact JSON).
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct MockToolHandlerConfig {
    /// Latency distribution, same syntax as `think_time`: `20ms`, `uniform(5ms, 50ms)`,
    /// `normal(20ms, 5ms)` or `exponential(20ms)`. Default: no delay.
    #[serde(default)]
    pub latency: Option<String>,
    /// Static tool result. Default: `{"tool": <name>, "status": "ok"}`.
    #[serde(default)]
    pub result: Option<Value>,
    /// Report the result as a tool error (`is_error` / error tool message).
    #[serde(default)]
    pub is_error: bool,
    /// Seed of the latency `StdRng` (mixed with the VU id). Default `0`.
    #[serde(default)]
    pub seed: Option<u64>,
}

/// Live HTTP tool. `url` is a static `http(s)://host[:port]` origin followed by a path / query
/// template whose `{arg}` placeholders are replaced with top-level tool arguments, encoded with
/// `percent_encoding::NON_ALPHANUMERIC`. Placeholders are not allowed in the origin.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct HttpToolHandlerConfig {
    /// `GET`, `POST` (default), `PUT`, `PATCH` or `DELETE`.
    #[serde(default)]
    pub method: Option<String>,
    pub url: String,
    /// Static request headers.
    #[serde(default)]
    pub headers: BTreeMap<String, String>,
    /// JSON body template. A string that is exactly `"{arg}"` becomes the argument's JSON value;
    /// `{arg}` inside a longer string is replaced by the scalar's text (JSON-escaped). Default
    /// for `POST` / `PUT` / `PATCH`: the tool arguments object; `GET` / `DELETE`: no body.
    #[serde(default)]
    pub json: Option<Value>,
    /// Per-call timeout (default: the spec request timeout).
    #[serde(default)]
    pub timeout: Option<String>,
}

/// Live unary gRPC tool. Descriptors come from the spec-level `grpc` block (`proto_files`,
/// `descriptor_set` or `reflection: true`).
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct GrpcToolHandlerConfig {
    /// Static `http(s)://host[:port]` origin of the gRPC server.
    pub target: String,
    /// Full method name (`package.Service/Method`).
    pub method: String,
    /// Static request metadata.
    #[serde(default)]
    pub metadata: BTreeMap<String, String>,
    /// Request message template (same placeholder rules as `http.json`). Default: the tool
    /// arguments object.
    #[serde(default)]
    pub json: Option<Value>,
    /// Per-call timeout (default: the spec request timeout).
    #[serde(default)]
    pub timeout: Option<String>,
}

/// Live MCP tool (M6 #179): a pure-Rust Streamable-HTTP JSON-RPC 2.0 client calls `tools/call`
/// on a static endpoint (no placeholders), through the run's SSRF-pinned connector. The session
/// (`initialize`) is shared by every VU of the handler. There is no `stdio` transport.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct McpToolHandlerConfig {
    /// Static `http(s)://host[:port]/path` MCP endpoint.
    pub url: String,
    /// MCP tool name to call. Default: the name the model used (useful with `"*"`).
    #[serde(default)]
    pub tool: Option<String>,
    /// Static request headers (for example `Authorization`). `Accept`, `Content-Type`,
    /// `Mcp-Session-Id` and `MCP-Protocol-Version` are set by loadbench.
    #[serde(default)]
    pub headers: BTreeMap<String, String>,
    /// `arguments` template (same placeholder rules as `http.json`). Default: the tool-call
    /// arguments object.
    #[serde(default)]
    pub json: Option<Value>,
    /// Per-call timeout including a first `initialize` (default: the spec request timeout).
    #[serde(default)]
    pub timeout: Option<String>,
}

impl AgenticLoopConfig {
    /// Effective `max_tool_calls_per_turn`.
    #[must_use]
    pub fn tool_calls_per_turn(&self) -> u32 {
        self.max_tool_calls_per_turn
            .unwrap_or(DEFAULT_MAX_TOOL_CALLS_PER_TURN)
    }

    /// Effective `max_tool_argument_bytes`.
    #[must_use]
    pub fn tool_argument_bytes(&self) -> u32 {
        self.max_tool_argument_bytes
            .unwrap_or(MAX_TOOL_PAYLOAD_BYTES)
    }

    /// Effective `max_tool_result_bytes`.
    #[must_use]
    pub fn tool_result_bytes(&self) -> u32 {
        self.max_tool_result_bytes.unwrap_or(MAX_TOOL_PAYLOAD_BYTES)
    }
}

/// Provider request preset for an LLM step (`sse.llm`, M6 `llm` feature).
///
/// Instead of a hand-written `sse.json` body, loadbench renders a valid request body for the
/// step's [`LlmProfile`] on every VU iteration from these fields. `model`, `system_prompt` and
/// `prompt` are `{{var}}` templates; `prompt_dataset` names a `feeders:` entry (CSV / JSONL /
/// NDJSON) whose `prompt_column` supplies the user prompt for the iteration.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct LlmRequestConfig {
    /// Model name sent in the body (`openai_*`, `anthropic_messages`). `gemini_sse` carries the
    /// model in `sse.path` instead.
    #[serde(default)]
    pub model: Option<String>,
    /// System prompt template.
    #[serde(default)]
    pub system_prompt: Option<String>,
    /// User prompt template (exclusive with `prompt_dataset`).
    #[serde(default)]
    pub prompt: Option<String>,
    /// Name of a `feeders:` entry that supplies one user prompt per iteration.
    #[serde(default)]
    pub prompt_dataset: Option<String>,
    /// Column of `prompt_dataset` holding the prompt (default `prompt`).
    #[serde(default)]
    pub prompt_column: Option<String>,
    /// Maximum output tokens (provider field name chosen per profile).
    #[serde(default)]
    pub max_tokens: Option<u64>,
    /// Sampling temperature, `0.0..=2.0`.
    #[serde(default)]
    pub temperature: Option<f64>,
    /// Function tools offered to the model; each `parameters` is a JSON Schema object.
    #[serde(default)]
    pub tools: Vec<LlmToolConfig>,
    /// Extra top-level body fields (e.g. `top_p`), merged without overriding rendered fields.
    #[serde(default)]
    pub extra_body: Option<serde_json::Map<String, Value>>,
}

impl LlmRequestConfig {
    /// Effective `prompt_dataset` column.
    #[must_use]
    pub fn prompt_column(&self) -> &str {
        self.prompt_column
            .as_deref()
            .unwrap_or(DEFAULT_PROMPT_COLUMN)
    }
}

/// One function tool offered to the model (`sse.llm.tools[]`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct LlmToolConfig {
    /// Function name, `^[A-Za-z0-9_-]{1,64}$`, unique per step.
    pub name: String,
    #[serde(default)]
    pub description: Option<String>,
    /// JSON Schema of the arguments object (default: an empty object schema).
    #[serde(default = "default_tool_parameters")]
    pub parameters: Value,
}

fn default_tool_parameters() -> Value {
    serde_json::json!({ "type": "object", "properties": {} })
}

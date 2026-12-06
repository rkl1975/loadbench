//! Typed configuration structs for `loadbench.yaml` (v1).

use std::collections::BTreeMap;
use std::time::Duration;

use serde::{Deserialize, Deserializer, Serialize};
use serde_json::Value;

use super::ConfigError;
use super::lifecycle::{AuthConfig, Setup, Teardown};

/// Top-level `loadbench.yaml` specification.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Spec {
    pub version: String,
    pub kind: SpecKind,
    pub target: String,
    #[serde(default)]
    pub timeouts: Timeouts,
    #[serde(default)]
    pub safety: SafetyConfig,
    #[serde(default)]
    pub setup: Setup,
    #[serde(default)]
    pub teardown: Teardown,
    #[serde(default)]
    pub auth: Option<AuthConfig>,
    #[serde(default)]
    pub grpc: Option<GrpcSpecConfig>,
    #[serde(default)]
    pub telemetry: Option<TelemetryConfig>,
    #[serde(default)]
    pub hooks: Option<HooksConfig>,
    #[serde(default)]
    pub feeders: BTreeMap<String, FeederConfig>,
    /// Load phases; required (non-empty) for every kind except `replay`, where pacing is taken
    /// from the recorded trace.
    #[serde(default)]
    pub phases: Vec<PhaseConfig>,
    #[serde(default)]
    pub thresholds: Vec<String>,
    /// Scenarios; required (non-empty) for every kind except `replay`.
    #[serde(default)]
    pub scenarios: Vec<ScenarioConfig>,
    /// LLM token pricing by model name (`"*"` matches any model), USD per 1M tokens in YAML,
    /// stored as nano-USD. Required for non-loopback LLM targets (the built-in table is empty).
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub pricing: crate::safety::PricingTable,
}

/// Supported workload protocol kinds in v1.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum SpecKind {
    Http,
    Grpc,
    Ws,
    Sse,
    Http3,
    /// Heterogeneous journey whose steps each select their own protocol.
    Mixed,
    /// Timestamp-paced replay of a recorded HAR / NDJSON / OTLP trace (`loadbench replay`).
    ///
    /// Local-only in M7: `loadbench run` and `loadbench coordinator` reject it.
    Replay,
    /// LLM streaming workload (M6, `llm` feature): every step is an SSE request decoded with a
    /// provider [`LlmProfile`] (default `openai_chat`).
    Llm,
}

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

/// Recorded-trace source format for `kind: replay`.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum ReplayFormat {
    /// Detect from the first non-whitespace bytes and the file extension.
    #[default]
    Auto,
    /// HAR 1.2 (`log.entries[]`).
    Har,
    /// Newline-delimited JSON access log (Nginx / Envoy JSON field names).
    Ndjson,
    /// OTLP/HTTP trace JSON (`resourceSpans`).
    Otlp,
}

/// Slowest allowed replay speed (1000x slower than recorded).
pub const MIN_REPLAY_SPEED: f64 = 0.001;
/// Fastest allowed replay speed (1000x faster than recorded).
pub const MAX_REPLAY_SPEED: f64 = 1000.0;

/// Top-level `replay:` block, required when `kind: replay` and rejected for every other kind.
///
/// The target host comes from the spec's `target`; rate and in-flight clamps from `safety`.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ReplayConfig {
    /// Path to the recorded trace file.
    pub source: String,
    /// Trace format; `auto` (default) detects it from the content.
    #[serde(default)]
    pub format: ReplayFormat,
    /// Time-scale factor applied to recorded inter-arrival offsets (`0.001..=1000.0`, default `1.0`).
    #[serde(default = "default_replay_speed")]
    pub speed: f64,
    /// Send `POST`/`PUT`/`PATCH`/`DELETE` entries (default `false`: they are skipped and counted).
    #[serde(default)]
    pub allow_mutations: bool,
    /// Keep recorded credentials (sensitive headers and query params). Default `false` strips them.
    #[serde(default)]
    pub preserve_auth: bool,
    /// Replay against recorded hosts instead of rebasing onto `target`; hosts must pass
    /// `safety.allow_hosts` and the SSRF policy.
    #[serde(default)]
    pub replay_recorded_hosts: bool,
}

impl ReplayConfig {
    /// Validate field ranges (`source` non-empty, `speed` finite and within
    /// `MIN_REPLAY_SPEED..=MAX_REPLAY_SPEED`).
    pub fn validate(&self) -> Result<(), ConfigError> {
        if self.source.trim().is_empty() {
            return Err(ConfigError::SemanticValidation {
                instance_path: "/replay/source".to_string(),
                message: "replay.source must not be empty".to_string(),
            });
        }
        if !self.speed.is_finite() || !(MIN_REPLAY_SPEED..=MAX_REPLAY_SPEED).contains(&self.speed) {
            return Err(ConfigError::SemanticValidation {
                instance_path: "/replay/speed".to_string(),
                message: format!(
                    "replay.speed must be a finite number between {MIN_REPLAY_SPEED} and {MAX_REPLAY_SPEED}"
                ),
            });
        }
        Ok(())
    }
}

fn default_replay_speed() -> f64 {
    1.0
}

/// HTTP transport selected by a step in a `kind: mixed` spec.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum StepProtocol {
    Http,
    Http3,
}

/// Top-level gRPC descriptor/reflection configuration (required when `kind: grpc`).
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct GrpcSpecConfig {
    /// Paths to `.proto` source files compiled at startup via `protox` (zero `protoc` binary).
    #[serde(default)]
    pub proto_files: Vec<String>,
    /// Include search directories passed to `protox::Compiler::new`.
    #[serde(default)]
    pub include_paths: Vec<String>,
    /// Optional pre-compiled `FileDescriptorSet` binary file path (`.binpb`).
    #[serde(default)]
    pub descriptor_set: Option<String>,
    /// Discover service/method descriptors at startup via `tonic-reflection` (v1 / v1alpha).
    #[serde(default)]
    pub reflection: bool,
}

/// Top-level telemetry export and scrape endpoint configuration.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TelemetryConfig {
    /// Region label passed to `TelemetrySnapshot::from_aggregator` (default `"local"`).
    #[serde(default = "default_telemetry_region")]
    pub region: String,
    #[serde(default)]
    pub prometheus_remote_write: Option<RemoteWriteSpecConfig>,
    #[serde(default)]
    pub otlp: Option<OtlpSpecConfig>,
    #[serde(default)]
    pub metrics_server: Option<MetricsServerSpecConfig>,
}

impl Default for TelemetryConfig {
    fn default() -> Self {
        Self {
            region: default_telemetry_region(),
            prometheus_remote_write: None,
            otlp: None,
            metrics_server: None,
        }
    }
}

/// Prometheus Remote Write push exporter settings.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RemoteWriteSpecConfig {
    pub endpoint: String,
    #[serde(default)]
    pub headers: BTreeMap<String, String>,
    #[serde(default = "default_telemetry_timeout")]
    pub timeout: String,
    #[serde(default = "default_telemetry_interval")]
    pub interval: String,
}

/// OTLP/HTTP protobuf metrics push exporter settings.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct OtlpSpecConfig {
    pub endpoint: String,
    #[serde(default)]
    pub headers: BTreeMap<String, String>,
    #[serde(default = "default_telemetry_timeout")]
    pub timeout: String,
    #[serde(default = "default_telemetry_interval")]
    pub interval: String,
}

/// Embedded `/metrics` Prometheus text exposition server settings.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MetricsServerSpecConfig {
    /// Loopback bind address by default (`"127.0.0.1:9090"`); non-loopback binds require `--allow-non-loopback-metrics`.
    #[serde(default = "default_loopback_bind")]
    pub bind: String,
    #[serde(default)]
    pub auth_token: Option<String>,
}

impl Default for MetricsServerSpecConfig {
    fn default() -> Self {
        Self {
            bind: default_loopback_bind(),
            auth_token: None,
        }
    }
}

fn default_telemetry_timeout() -> String {
    "10s".to_string()
}

fn default_telemetry_interval() -> String {
    "10s".to_string()
}

fn default_telemetry_region() -> String {
    "local".to_string()
}

fn default_loopback_bind() -> String {
    "127.0.0.1:9090".to_string()
}

/// Sandboxed scripting hooks (spec-wide default or per-step override).
///
/// Each hook value is either a Rhai source (`scripting` feature) or a WASM module
/// (`wasm-hooks` feature); see [`RhaiScriptSource`].
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct HooksConfig {
    #[serde(default)]
    pub before_request: Option<RhaiScriptSource>,
    #[serde(default)]
    pub after_response: Option<RhaiScriptSource>,
    /// Per-invocation operation cap; clamped to `1..=10_000` (default `10_000`).
    /// For WASM hooks this is the per-invocation fuel budget (1:1).
    #[serde(default)]
    pub max_operations: Option<u64>,
}

impl HooksConfig {
    /// Iterate over the configured hook values as `(field_name, source)`.
    pub fn sources(&self) -> impl Iterator<Item = (&'static str, &RhaiScriptSource)> {
        self.before_request
            .as_ref()
            .map(|s| ("before_request", s))
            .into_iter()
            .chain(self.after_response.as_ref().map(|s| ("after_response", s)))
    }

    /// Whether any hook value is a WASM module (`wasm_path` / `wasm_inline`).
    #[must_use]
    pub fn has_wasm(&self) -> bool {
        self.sources().any(|(_, s)| s.is_wasm())
    }

    /// Whether this block needs the Rhai runtime: any Rhai hook value, or no WASM value at
    /// all (a bare `hooks:` block keeps its historical `scripting` requirement).
    #[must_use]
    pub fn needs_rhai(&self) -> bool {
        self.sources().any(|(_, s)| s.is_rhai()) || !self.has_wasm()
    }
}

/// Runtime selected by a single hook value.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum HookSourceKind {
    /// Rhai script (`script` / `path` / bare string).
    Rhai,
    /// WebAssembly module (`wasm_path` / `wasm_inline`).
    Wasm,
}

/// A single hook value: an inline Rhai script string, an external `.rhai` file, an
/// external `.wasm` module (`wasm_path`), or a base64-encoded inline `.wasm` module
/// (`wasm_inline`, at most 1 MiB decoded). Exactly one of the four fields is set; mixing
/// Rhai and WASM sources in one value is rejected.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize)]
pub struct RhaiScriptSource {
    #[serde(skip_serializing_if = "Option::is_none")]
    pub script: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub path: Option<String>,
    /// Path to a `.wasm` hook module (ABI v1, `wasm-hooks` feature).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub wasm_path: Option<String>,
    /// Standard-base64 `.wasm` hook module (<= 1 MiB decoded, `wasm-hooks` feature).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub wasm_inline: Option<String>,
}

/// Shorter alias for [`RhaiScriptSource`], which also covers WASM hook values.
pub type HookSource = RhaiScriptSource;

impl RhaiScriptSource {
    /// Inline Rhai script source.
    #[must_use]
    pub fn rhai_script(script: impl Into<String>) -> Self {
        Self {
            script: Some(script.into()),
            ..Self::default()
        }
    }

    /// Whether this value references a WASM module.
    #[must_use]
    pub fn is_wasm(&self) -> bool {
        self.wasm_path.is_some() || self.wasm_inline.is_some()
    }

    /// Whether this value is a Rhai script (`script` / `path`).
    #[must_use]
    pub fn is_rhai(&self) -> bool {
        self.script.is_some() || self.path.is_some()
    }

    /// Classify this value. Hybrids (Rhai + WASM) report [`HookSourceKind::Wasm`] here but are
    /// rejected by [`check_shape`](Self::check_shape).
    #[must_use]
    pub fn kind(&self) -> HookSourceKind {
        if self.is_wasm() {
            HookSourceKind::Wasm
        } else {
            HookSourceKind::Rhai
        }
    }

    /// Validate that exactly one non-empty source field is set. Returns the offending field
    /// suffix (e.g. `"/script"`, or `""` for the whole value) and a message on failure.
    ///
    /// # Errors
    ///
    /// `(suffix, message)` describing the shape violation.
    pub fn check_shape(&self) -> Result<HookSourceKind, (&'static str, &'static str)> {
        if self.is_rhai() && self.is_wasm() {
            return Err((
                "",
                "hook value cannot mix Rhai ('script'/'path') and WASM ('wasm_path'/'wasm_inline') sources",
            ));
        }
        let fields: [(&Option<String>, &'static str, &'static str); 4] = [
            (
                &self.script,
                "/script",
                "rhai script source 'script' cannot be empty",
            ),
            (
                &self.path,
                "/path",
                "rhai script source 'path' cannot be empty",
            ),
            (
                &self.wasm_path,
                "/wasm_path",
                "wasm hook source 'wasm_path' cannot be empty",
            ),
            (
                &self.wasm_inline,
                "/wasm_inline",
                "wasm hook source 'wasm_inline' cannot be empty",
            ),
        ];
        match fields.iter().filter(|(v, _, _)| v.is_some()).count() {
            0 => {
                return Err((
                    "",
                    "hook value must specify one of 'script', 'path', 'wasm_path' or 'wasm_inline'",
                ));
            }
            1 => {}
            _ if self.is_rhai() => {
                return Err((
                    "",
                    "rhai script source cannot specify both 'script' and 'path'",
                ));
            }
            _ => {
                return Err((
                    "",
                    "wasm hook source cannot specify both 'wasm_path' and 'wasm_inline'",
                ));
            }
        }
        for (value, suffix, message) in fields {
            if value.as_deref().is_some_and(|v| v.trim().is_empty()) {
                return Err((suffix, message));
            }
        }
        Ok(self.kind())
    }
}

impl<'de> Deserialize<'de> for RhaiScriptSource {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: Deserializer<'de>,
    {
        #[derive(Deserialize)]
        #[serde(untagged)]
        enum Helper {
            Shorthand(String),
            Detailed(DetailedHookSource),
        }

        #[derive(Deserialize)]
        #[serde(deny_unknown_fields)]
        struct DetailedHookSource {
            #[serde(default)]
            script: Option<String>,
            #[serde(default)]
            path: Option<String>,
            #[serde(default)]
            wasm_path: Option<String>,
            #[serde(default)]
            wasm_inline: Option<String>,
        }

        let source = match Helper::deserialize(deserializer)? {
            Helper::Shorthand(script) => {
                if script.is_empty() {
                    return Err(serde::de::Error::custom(
                        "rhai script source string cannot be empty",
                    ));
                }
                Self::rhai_script(script)
            }
            Helper::Detailed(DetailedHookSource {
                script,
                path,
                wasm_path,
                wasm_inline,
            }) => Self {
                script,
                path,
                wasm_path,
                wasm_inline,
            },
        };
        // Deserialization rejects only structurally empty strings; whitespace-only values are
        // reported with an instance path by `validate_hooks`.
        let empty = [
            &source.script,
            &source.path,
            &source.wasm_path,
            &source.wasm_inline,
        ]
        .into_iter()
        .any(|v| v.as_deref() == Some(""));
        match source.check_shape() {
            Ok(_) => Ok(source),
            Err((suffix, _)) if !suffix.is_empty() && !empty => Ok(source),
            Err((_, message)) => Err(serde::de::Error::custom(message)),
        }
    }
}

/// Mandatory transport and shutdown timeouts.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Timeouts {
    #[serde(default = "default_connect_timeout")]
    pub connect: String,
    #[serde(default = "default_tls_timeout")]
    pub tls: String,
    #[serde(default = "default_request_timeout")]
    pub request: String,
    #[serde(default = "default_graceful_stop_timeout")]
    pub graceful_stop: String,
}

impl Default for Timeouts {
    fn default() -> Self {
        Self {
            connect: default_connect_timeout(),
            tls: default_tls_timeout(),
            request: default_request_timeout(),
            graceful_stop: default_graceful_stop_timeout(),
        }
    }
}

impl Timeouts {
    /// Parse `connect` timeout as [`Duration`].
    pub fn connect_duration(&self) -> Result<Duration, ConfigError> {
        parse_duration(&self.connect, "/timeouts/connect")
    }

    /// Parse `tls` timeout as [`Duration`].
    pub fn tls_duration(&self) -> Result<Duration, ConfigError> {
        parse_duration(&self.tls, "/timeouts/tls")
    }

    /// Parse `request` timeout as [`Duration`].
    pub fn request_duration(&self) -> Result<Duration, ConfigError> {
        parse_duration(&self.request, "/timeouts/request")
    }

    /// Parse `graceful_stop` timeout as [`Duration`].
    pub fn graceful_stop_duration(&self) -> Result<Duration, ConfigError> {
        parse_duration(&self.graceful_stop, "/timeouts/graceful_stop")
    }

    /// Convert all four timeout fields into [`crate::transport::TransportTimeouts`].
    pub fn to_transport_timeouts(
        &self,
    ) -> Result<crate::transport::TransportTimeouts, ConfigError> {
        Ok(crate::transport::TransportTimeouts {
            connect: self.connect_duration()?,
            tls: self.tls_duration()?,
            request: self.request_duration()?,
            graceful_stop: self.graceful_stop_duration()?,
        })
    }
}

impl TryFrom<&Timeouts> for crate::transport::TransportTimeouts {
    type Error = ConfigError;

    fn try_from(timeouts: &Timeouts) -> Result<Self, Self::Error> {
        timeouts.to_transport_timeouts()
    }
}

fn default_connect_timeout() -> String {
    "5s".to_string()
}

fn default_tls_timeout() -> String {
    "5s".to_string()
}

fn default_request_timeout() -> String {
    "30s".to_string()
}

fn default_graceful_stop_timeout() -> String {
    "10s".to_string()
}

/// Spec-level safety ceilings and circuit breaker configuration.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
pub struct SafetyConfig {
    #[serde(default)]
    pub allow_hosts: Vec<String>,
    #[serde(default)]
    pub max_rps: Option<u64>,
    #[serde(default)]
    pub max_in_flight: Option<u64>,
    #[serde(default)]
    pub abort_on: Option<AbortOnConfig>,
    /// LLM spend cap, stored as exact nano-USD (YAML value is USD, e.g. `5.0`). Intersected with
    /// the operator policy / `--max-cost-usd` via `min`; `NaN`/`Inf`/`<= 0` are rejected at parse.
    #[serde(
        default,
        with = "crate::safety::cost::serde_budget_usd",
        skip_serializing_if = "Option::is_none"
    )]
    pub max_estimated_cost_usd: Option<u64>,
}

/// Circuit-breaker threshold that aborts a run with exit code `2`.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct AbortOnConfig {
    pub error_rate: f64,
    pub window: String,
    #[serde(default)]
    pub min_samples: Option<u64>,
}

/// Test-data feeder configuration.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FeederConfig {
    pub path: String,
    #[serde(default)]
    pub mode: FeederMode,
    #[serde(default)]
    pub on_exhausted: OnExhausted,
    #[serde(default)]
    pub sensitive_columns: Vec<String>,
    /// Authenticated object-store access for `s3://`, `gs://` and `az://` paths (ADR-0015).
    /// Absent = anonymous Range GETs (pre-M9 behaviour).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub object_store: Option<FeederObjectStoreConfig>,
}

/// Credential keys accepted under `feeders.<name>.object_store.credentials` whose values
/// must be `${ENV}` placeholders in the raw spec (literal secrets are rejected).
pub const OBJECT_STORE_SECRET_CREDENTIAL_KEYS: &[&str] = &[
    "access_key_id",
    "secret_access_key",
    "session_token",
    "access_token",
    "account_key",
    "sas_token",
];

/// Object-store scheme of a feeder `path`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ObjectStoreScheme {
    /// `s3://bucket/key` (AWS SigV4).
    S3,
    /// `gs://bucket/object` (GCP service-account OAuth2 bearer token).
    Gs,
    /// `az://account/container/blob` (Azure SharedKey or SAS).
    Az,
}

impl ObjectStoreScheme {
    /// Detect the scheme of `path` (case-insensitive), or `None` for any other path.
    #[must_use]
    pub fn from_path(path: &str) -> Option<Self> {
        let lower = path.trim().to_ascii_lowercase();
        if lower.starts_with("s3://") {
            Some(Self::S3)
        } else if lower.starts_with("gs://") {
            Some(Self::Gs)
        } else if lower.starts_with("az://") {
            Some(Self::Az)
        } else {
            None
        }
    }

    /// Scheme name used in error messages (`s3`, `gs`, `az`).
    #[must_use]
    pub fn as_str(self) -> &'static str {
        match self {
            Self::S3 => "s3",
            Self::Gs => "gs",
            Self::Az => "az",
        }
    }
}

/// Per-feeder `object_store` block: endpoint override and credentials for authenticated
/// `s3://` / `gs://` / `az://` Range GETs.
///
/// `Debug` never prints credential values; secret fields are zeroized on drop.
#[derive(
    Clone, Default, PartialEq, Eq, Serialize, Deserialize, zeroize::Zeroize, zeroize::ZeroizeOnDrop,
)]
#[serde(deny_unknown_fields)]
pub struct FeederObjectStoreConfig {
    /// Custom endpoint (`http(s)://host[:port][/base]`), e.g. MinIO, Azurite or a GCS emulator.
    /// Validated against the SSRF policy at open time.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[zeroize(skip)]
    pub endpoint_url: Option<String>,
    /// AWS region for SigV4 (`s3://` only; default `us-east-1`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[zeroize(skip)]
    pub region: Option<String>,
    /// Path-style (`<endpoint>/<bucket>/<key>`) vs virtual-hosted (`<bucket>.<endpoint>`)
    /// S3 addressing. Default: `true` when `endpoint_url` is set, else virtual-hosted.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[zeroize(skip)]
    pub path_style: Option<bool>,
    /// Credential file path: GCP service-account JSON for `gs://`, or the web-identity token
    /// file for `s3://` with `credentials.source: web_identity`. Read through
    /// `SecretFileSource` (jailed + pre-loaded in MCP mode).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[zeroize(skip)]
    pub credentials_file: Option<String>,
    /// Credential values (only via `${ENV}` interpolation).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub credentials: Option<ObjectStoreCredentials>,
}

impl std::fmt::Debug for FeederObjectStoreConfig {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("FeederObjectStoreConfig")
            .field("endpoint_url", &self.endpoint_url)
            .field("region", &self.region)
            .field("path_style", &self.path_style)
            .field("credentials_file", &self.credentials_file)
            .field("credentials", &self.credentials)
            .finish()
    }
}

/// Credentials under `feeders.<name>.object_store.credentials`.
///
/// Every value except `source` must be an exact `${ENV_VAR}` placeholder in the raw spec.
#[derive(
    Clone, Default, PartialEq, Eq, Serialize, Deserialize, zeroize::Zeroize, zeroize::ZeroizeOnDrop,
)]
#[serde(deny_unknown_fields)]
pub struct ObjectStoreCredentials {
    /// `s3://` credential source (default `static` when `access_key_id` is set, else `env`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[zeroize(skip)]
    pub source: Option<super::lifecycle::AwsCredentialSource>,
    /// `s3://` static access key id.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub access_key_id: Option<String>,
    /// `s3://` static secret access key.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub secret_access_key: Option<String>,
    /// `s3://` static session token.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub session_token: Option<String>,
    /// `gs://` pre-minted OAuth2 access token (alternative to a service-account file).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub access_token: Option<String>,
    /// `az://` base64 storage account key (SharedKey).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub account_key: Option<String>,
    /// `az://` SAS token (`sv=...&sig=...`, with or without a leading `?`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sas_token: Option<String>,
}

impl std::fmt::Debug for ObjectStoreCredentials {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let redact = |v: &Option<String>| v.as_ref().map(|_| "[REDACTED]");
        f.debug_struct("ObjectStoreCredentials")
            .field("source", &self.source)
            .field("access_key_id", &redact(&self.access_key_id))
            .field("secret_access_key", &redact(&self.secret_access_key))
            .field("session_token", &redact(&self.session_token))
            .field("access_token", &redact(&self.access_token))
            .field("account_key", &redact(&self.account_key))
            .field("sas_token", &redact(&self.sas_token))
            .finish()
    }
}

impl FeederObjectStoreConfig {
    /// Validate this block for feeder `path`, returning `(json pointer suffix, message)` on
    /// failure. `allow_unresolved` skips checks on values still holding `${...}` placeholders.
    ///
    /// # Errors
    /// A `(field, message)` pair; messages never contain credential values.
    pub fn validate_for_path(
        &self,
        path: &str,
        allow_unresolved: bool,
    ) -> Result<(), (String, String)> {
        let unresolved = |v: &str| allow_unresolved && v.contains("${");
        let Some(scheme) = ObjectStoreScheme::from_path(path) else {
            if unresolved(path) {
                return Ok(());
            }
            return Err((
                String::new(),
                "object_store is only valid for s3://, gs:// and az:// feeder paths".to_string(),
            ));
        };
        if let Some(endpoint) = self.endpoint_url.as_deref()
            && !unresolved(endpoint)
        {
            let url = url::Url::parse(endpoint).map_err(|_| {
                (
                    "/endpoint_url".to_string(),
                    "endpoint_url must be an absolute http:// or https:// URL".to_string(),
                )
            })?;
            if !matches!(url.scheme(), "http" | "https")
                || url.host_str().is_none_or(str::is_empty)
                || !url.username().is_empty()
                || url.password().is_some()
                || url.query().is_some()
                || url.fragment().is_some()
            {
                return Err((
                    "/endpoint_url".to_string(),
                    "endpoint_url must be an http(s) URL without userinfo, query or fragment"
                        .to_string(),
                ));
            }
        }
        if let Some(region) = self.region.as_deref()
            && !unresolved(region)
            && (region.is_empty()
                || !region
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b == b'-'))
        {
            return Err((
                "/region".to_string(),
                "region must be a non-empty [A-Za-z0-9-] string".to_string(),
            ));
        }
        let creds = self.credentials.clone().unwrap_or_default();
        let reject = |field: &str, allowed: &str| {
            Err((
                format!("/credentials/{field}"),
                format!(
                    "credentials.{field} is not valid for {}:// feeders ({allowed})",
                    scheme.as_str()
                ),
            ))
        };
        match scheme {
            ObjectStoreScheme::S3 => {
                const ALLOWED: &str =
                    "allowed: source, access_key_id, secret_access_key, session_token";
                if creds.access_token.is_some() {
                    return reject("access_token", ALLOWED);
                }
                if creds.account_key.is_some() {
                    return reject("account_key", ALLOWED);
                }
                if creds.sas_token.is_some() {
                    return reject("sas_token", ALLOWED);
                }
                use super::lifecycle::AwsCredentialSource as Src;
                let source = creds.source.unwrap_or(if creds.access_key_id.is_some() {
                    Src::Static
                } else {
                    Src::Env
                });
                let has_static = creds.access_key_id.is_some()
                    || creds.secret_access_key.is_some()
                    || creds.session_token.is_some();
                if source == Src::Static
                    && (creds.access_key_id.is_none() || creds.secret_access_key.is_none())
                {
                    return Err((
                        "/credentials".to_string(),
                        "credentials.source static requires access_key_id and secret_access_key"
                            .to_string(),
                    ));
                }
                if source != Src::Static && has_static {
                    return Err((
                        "/credentials".to_string(),
                        "access_key_id / secret_access_key / session_token require credentials.source static"
                            .to_string(),
                    ));
                }
                if self.credentials_file.is_some() && source != Src::WebIdentity {
                    return Err((
                        "/credentials_file".to_string(),
                        "credentials_file for s3:// feeders is the web-identity token file and requires credentials.source web_identity"
                            .to_string(),
                    ));
                }
            }
            ObjectStoreScheme::Gs => {
                const ALLOWED: &str = "allowed: access_token, or credentials_file";
                for (field, set) in [
                    ("source", creds.source.is_some()),
                    ("access_key_id", creds.access_key_id.is_some()),
                    ("secret_access_key", creds.secret_access_key.is_some()),
                    ("session_token", creds.session_token.is_some()),
                    ("account_key", creds.account_key.is_some()),
                    ("sas_token", creds.sas_token.is_some()),
                ] {
                    if set {
                        return reject(field, ALLOWED);
                    }
                }
                if creds.access_token.is_some() && self.credentials_file.is_some() {
                    return Err((
                        "/credentials".to_string(),
                        "gs:// feeders take either credentials_file (service account) or credentials.access_token, not both"
                            .to_string(),
                    ));
                }
                if self.path_style == Some(false) {
                    return Err((
                        "/path_style".to_string(),
                        "path_style: false is only supported for s3:// feeders".to_string(),
                    ));
                }
            }
            ObjectStoreScheme::Az => {
                const ALLOWED: &str = "allowed: account_key or sas_token";
                for (field, set) in [
                    ("source", creds.source.is_some()),
                    ("access_key_id", creds.access_key_id.is_some()),
                    ("secret_access_key", creds.secret_access_key.is_some()),
                    ("session_token", creds.session_token.is_some()),
                    ("access_token", creds.access_token.is_some()),
                ] {
                    if set {
                        return reject(field, ALLOWED);
                    }
                }
                if creds.account_key.is_some() && creds.sas_token.is_some() {
                    return Err((
                        "/credentials".to_string(),
                        "az:// feeders take either credentials.account_key or credentials.sas_token, not both"
                            .to_string(),
                    ));
                }
                if self.credentials_file.is_some() {
                    return Err((
                        "/credentials_file".to_string(),
                        "credentials_file is not supported for az:// feeders (Azure AD / managed identity are out of scope)"
                            .to_string(),
                    ));
                }
                if self.path_style == Some(false) {
                    return Err((
                        "/path_style".to_string(),
                        "path_style: false is only supported for s3:// feeders".to_string(),
                    ));
                }
            }
        }
        Ok(())
    }
}

/// Raw-spec check (before `${ENV}` interpolation): every secret value under
/// `feeders.<name>.object_store.credentials` must be an exact `${ENV_VAR}` placeholder.
///
/// Returns the offending JSON pointer and a message that never echoes the value.
#[must_use]
pub fn find_literal_object_store_secret(raw_spec: &Value) -> Option<(String, String)> {
    let feeders = raw_spec.get("feeders")?.as_object()?;
    for (name, feeder) in feeders {
        let Some(creds) = feeder
            .get("object_store")
            .and_then(|o| o.get("credentials"))
            .and_then(Value::as_object)
        else {
            continue;
        };
        for key in OBJECT_STORE_SECRET_CREDENTIAL_KEYS {
            let Some(value) = creds.get(*key) else {
                continue;
            };
            let is_placeholder = value.as_str().is_some_and(is_exact_env_placeholder);
            if !is_placeholder {
                let escaped = name.replace('~', "~0").replace('/', "~1");
                return Some((
                    format!("/feeders/{escaped}/object_store/credentials/{key}"),
                    format!(
                        "object_store credentials.{key} must be an exact ${{ENV_VAR}} placeholder; literal secrets are not allowed in specs"
                    ),
                ));
            }
        }
    }
    None
}

fn is_exact_env_placeholder(raw: &str) -> bool {
    // Mirrors `config::env` exact-placeholder syntax: `${[A-Z_][A-Z0-9_]*}`.
    let Some(inner) = raw.strip_prefix("${").and_then(|r| r.strip_suffix('}')) else {
        return false;
    };
    let mut bytes = inner.bytes();
    matches!(bytes.next(), Some(b) if b.is_ascii_uppercase() || b == b'_')
        && bytes.all(|b| b.is_ascii_uppercase() || b.is_ascii_digit() || b == b'_')
}

/// Distribution mode for feeder rows across VUs and iterations.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum FeederMode {
    #[default]
    Shared,
    Unique,
    PerVu,
    Random,
    Zipf,
}

/// Action taken when a finite feeder runs out of rows.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum OnExhausted {
    #[default]
    Stop,
    Error,
    Wrap,
}

/// Execution phase configuration (open-loop or closed-loop).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PhaseConfig {
    pub name: String,
    pub executor: ExecutorKind,
    #[serde(default)]
    pub rate: Option<u64>,
    #[serde(default)]
    pub start_rate: Option<u64>,
    #[serde(default)]
    pub end_rate: Option<u64>,
    #[serde(default)]
    pub vus: Option<u64>,
    #[serde(default)]
    pub start_vus: Option<u64>,
    #[serde(default)]
    pub end_vus: Option<u64>,
    pub duration: String,
    #[serde(default)]
    pub max_in_flight: Option<u64>,
    #[serde(default = "default_true")]
    pub record_metrics: bool,
}

fn default_true() -> bool {
    true
}

/// Supported workload executor types.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum ExecutorKind {
    ConstantArrivalRate,
    RampingArrivalRate,
    ConstantVus,
    RampingVus,
}

/// A named sequence of HTTP steps with selection weight and retry policy.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ScenarioConfig {
    pub name: String,
    #[serde(default)]
    pub weight: Option<u64>,
    #[serde(default)]
    pub on_extract_failure: ExtractFailurePolicy,
    #[serde(default)]
    pub retry_on: Option<RetryConfig>,
    pub steps: Vec<StepConfig>,
}

/// Behavior when variable extraction fails in a scenario step.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ExtractFailurePolicy {
    #[default]
    AbortIteration,
    Continue,
}

/// Per-scenario HTTP retry configuration.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RetryConfig {
    #[serde(default)]
    pub statuses: Vec<u16>,
    #[serde(default)]
    pub max_retries: Option<u64>,
    #[serde(default)]
    pub backoff: BackoffStrategy,
}

/// Retry backoff strategy.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum BackoffStrategy {
    #[default]
    Exponential,
    Fixed,
}

/// A single HTTP request step used in `scenarios`, `setup`, `teardown`, and `auth.step`.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
pub struct StepConfig {
    #[serde(default)]
    pub name: Option<String>,
    /// Base URL override for this step (`kind: mixed` scenario steps only).
    #[serde(default)]
    pub target: Option<String>,
    /// HTTP transport for this step (`kind: mixed` scenario steps only, default `http`).
    #[serde(default)]
    pub protocol: Option<StepProtocol>,
    #[serde(default)]
    pub get: Option<String>,
    #[serde(default)]
    pub post: Option<String>,
    #[serde(default)]
    pub put: Option<String>,
    #[serde(default)]
    pub patch: Option<String>,
    #[serde(default)]
    pub delete: Option<String>,
    #[serde(default)]
    pub head: Option<String>,
    #[serde(default)]
    pub headers: BTreeMap<String, String>,
    #[serde(default)]
    pub json: Option<Value>,
    #[serde(default)]
    pub body: Option<String>,
    #[serde(default)]
    pub grpc: Option<GrpcStepConfig>,
    #[serde(default)]
    pub ws: Option<WsStepConfig>,
    #[serde(default)]
    pub sse: Option<SseStepConfig>,
    #[serde(default)]
    pub hooks: Option<HooksConfig>,
    #[serde(default)]
    pub think_time: Option<String>,
    #[serde(default)]
    pub extract: BTreeMap<String, ExtractConfig>,
    #[serde(default)]
    pub checks: Vec<CheckConfig>,
}

/// gRPC call shape of a step.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum GrpcMode {
    #[default]
    Unary,
    ServerStreaming,
    ClientStreaming,
    BidiStreaming,
}

impl GrpcMode {
    /// Returns `true` for every mode except unary.
    #[must_use]
    pub const fn is_streaming(self) -> bool {
        !matches!(self, Self::Unary)
    }

    /// Returns `true` when the client sends a stream of messages.
    #[must_use]
    pub const fn streams_requests(self) -> bool {
        matches!(self, Self::ClientStreaming | Self::BidiStreaming)
    }

    /// Returns `true` when the server sends a stream of messages.
    #[must_use]
    pub const fn streams_responses(self) -> bool {
        matches!(self, Self::ServerStreaming | Self::BidiStreaming)
    }
}

/// Upper bound on `max_messages` when rows are drawn from a `stream_feeder`.
pub const MAX_STREAM_FEEDER_MESSAGES: usize = 10_000;

/// Per-step dynamic gRPC invocation.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
pub struct GrpcStepConfig {
    /// Full gRPC method name (`"package.Service/Method"` or `"/package.Service/Method"`).
    pub method: String,
    #[serde(default)]
    pub metadata: BTreeMap<String, String>,
    #[serde(default)]
    pub json: Option<Value>,
    #[serde(default)]
    pub calls_per_connection: Option<usize>,
    #[serde(default)]
    pub mode: GrpcMode,
    /// Outbound messages for client/bidi streaming.
    #[serde(default)]
    pub messages: Vec<Value>,
    /// Feeder whose rows each render `json` into one outbound client/bidi message.
    #[serde(default)]
    pub stream_feeder: Option<String>,
    /// Delay between consecutive outbound messages.
    #[serde(default)]
    pub send_interval: Option<String>,
    /// Cap on received (server/bidi) messages, and on rows drawn from `stream_feeder`.
    #[serde(default)]
    pub max_messages: Option<usize>,
}

/// GraphQL operation executed by a subscription preset.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
pub struct GraphQlRequestConfig {
    pub query: String,
    #[serde(default)]
    pub variables: Option<Value>,
    #[serde(default)]
    pub operation_name: Option<String>,
}

/// WebSocket subprotocols with built-in framing.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum WsSubprotocol {
    #[serde(rename = "graphql-transport-ws")]
    GraphQlTransportWs,
}

/// SSE request presets.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum SsePreset {
    #[serde(rename = "graphql-sse")]
    GraphQlSse,
}

/// Per-step WebSocket frame/keepalive workload.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
pub struct WsStepConfig {
    /// Upgrade path appended to `target` (defaults to `"/"`).
    #[serde(default)]
    pub path: Option<String>,
    #[serde(default)]
    pub headers: BTreeMap<String, String>,
    #[serde(default)]
    pub send_text: Option<String>,
    #[serde(default)]
    pub send_binary_base64: Option<String>,
    /// Number of frames sent per step execution (default `1`).
    #[serde(default)]
    pub frames: Option<usize>,
    #[serde(default)]
    pub ping_interval: Option<String>,
    #[serde(default)]
    pub send_interval: Option<String>,
    /// Run the step as a framed subscription instead of raw frames.
    #[serde(default)]
    pub subprotocol: Option<WsSubprotocol>,
    /// `connection_init` payload (string values under sensitive keys are redacted).
    #[serde(default)]
    pub connection_init: Option<Value>,
    #[serde(default)]
    pub graphql: Option<GraphQlRequestConfig>,
    /// Complete the subscription after this many `next` messages.
    #[serde(default)]
    pub max_events: Option<usize>,
}

/// Per-step General SSE stream workload.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct SseStepConfig {
    /// HTTP method (`"GET"` or `"POST"`, default `"GET"`).
    #[serde(default)]
    pub method: Option<String>,
    pub path: String,
    #[serde(default)]
    pub headers: BTreeMap<String, String>,
    #[serde(default)]
    pub json: Option<Value>,
    #[serde(default)]
    pub body: Option<String>,
    #[serde(default)]
    pub max_events: Option<usize>,
    #[serde(default = "default_true")]
    pub collect_events: bool,
    #[serde(default)]
    pub preset: Option<SsePreset>,
    /// GraphQL operation sent by `preset: graphql-sse`.
    #[serde(default)]
    pub graphql: Option<GraphQlRequestConfig>,
    /// LLM provider wire format (requires the `llm` feature). Required for `custom_sse`.
    #[serde(default)]
    pub profile: Option<LlmProfile>,
    /// JSONPath selectors, required when and only when `profile: custom_sse`.
    #[serde(default)]
    pub custom: Option<LlmCustomPaths>,
    /// Provider request preset rendered per iteration (requires an LLM profile; exclusive with
    /// `json` / `body` / `preset`).
    #[serde(default)]
    pub llm: Option<LlmRequestConfig>,
    /// Multi-turn tool-calling loop (requires the `llm` feature and an `openai_chat` or
    /// `anthropic_messages` profile).
    #[serde(default)]
    pub agentic_loop: Option<AgenticLoopConfig>,
}

impl Default for SseStepConfig {
    fn default() -> Self {
        Self {
            method: None,
            path: String::new(),
            headers: BTreeMap::new(),
            json: None,
            body: None,
            max_events: None,
            collect_events: default_true(),
            preset: None,
            graphql: None,
            profile: None,
            custom: None,
            llm: None,
            agentic_loop: None,
        }
    }
}

impl StepConfig {
    /// Resolve the concrete protocol of this scenario step.
    ///
    /// Single-protocol specs return `spec_kind` unchanged. `kind: mixed` steps must define exactly
    /// one HTTP method, `grpc`, `ws`, or `sse` block; the result is never [`SpecKind::Mixed`].
    pub fn resolve_kind(
        &self,
        spec_kind: SpecKind,
        instance_path: &str,
    ) -> Result<SpecKind, ConfigError> {
        if spec_kind != SpecKind::Mixed {
            return Ok(spec_kind);
        }
        let has_http = [
            &self.get,
            &self.post,
            &self.put,
            &self.patch,
            &self.delete,
            &self.head,
        ]
        .into_iter()
        .any(Option::is_some);
        let kind = match (
            has_http,
            self.grpc.is_some(),
            self.ws.is_some(),
            self.sse.is_some(),
        ) {
            (true, false, false, false) => match self.protocol {
                Some(StepProtocol::Http3) => SpecKind::Http3,
                Some(StepProtocol::Http) | None => SpecKind::Http,
            },
            (false, true, false, false) => SpecKind::Grpc,
            (false, false, true, false) => SpecKind::Ws,
            (false, false, false, true) => SpecKind::Sse,
            _ => {
                return Err(ConfigError::SemanticValidation {
                    instance_path: instance_path.to_string(),
                    message: "step in a 'mixed' spec must define exactly one of an HTTP method, 'grpc', 'ws', or 'sse'".to_string(),
                });
            }
        };
        if self.protocol.is_some() && !has_http {
            return Err(ConfigError::SemanticValidation {
                instance_path: format!("{instance_path}/protocol"),
                message: "'protocol' is only valid on HTTP method steps".to_string(),
            });
        }
        Ok(kind)
    }

    /// Base URL this step dials: its own `target`, else `default_target`.
    ///
    /// In a `kind: mixed` spec the default target is HTTP(S), so WebSocket steps that inherit it
    /// use the matching `ws`/`wss` scheme.
    #[must_use]
    pub fn effective_target(
        &self,
        spec_kind: SpecKind,
        step_kind: SpecKind,
        default_target: &str,
    ) -> String {
        if let Some(target) = &self.target {
            return target.clone();
        }
        if spec_kind == SpecKind::Mixed && step_kind == SpecKind::Ws {
            // URL schemes are case-insensitive; `Url::parse` accepts `HTTPS://`.
            let lower = default_target.to_ascii_lowercase();
            for (http, ws) in [("https://", "wss://"), ("http://", "ws://")] {
                if lower.starts_with(http) {
                    return format!("{ws}{}", &default_target[http.len()..]);
                }
            }
        }
        default_target.to_string()
    }

    /// Return the single configured `(METHOD, path_template)` for this step.
    pub fn http_method_and_path(
        &self,
        instance_path: &str,
    ) -> Result<(&'static str, &str), ConfigError> {
        let candidates = [
            ("GET", self.get.as_deref()),
            ("POST", self.post.as_deref()),
            ("PUT", self.put.as_deref()),
            ("PATCH", self.patch.as_deref()),
            ("DELETE", self.delete.as_deref()),
            ("HEAD", self.head.as_deref()),
        ];

        let mut found: Option<(&'static str, &str)> = None;
        let mut count = 0usize;
        for (method, value) in candidates {
            if let Some(path) = value {
                found = Some((method, path));
                count += 1;
            }
        }

        match (count, found) {
            (1, Some(pair)) => Ok(pair),
            (0, _) => Err(ConfigError::SemanticValidation {
                instance_path: instance_path.to_string(),
                message: "step must define exactly one HTTP method (get, post, put, patch, delete, or head)".to_string(),
            }),
            _ => Err(ConfigError::SemanticValidation {
                instance_path: instance_path.to_string(),
                message: "step must define only one HTTP method (found multiple)".to_string(),
            }),
        }
    }
}

/// Where an extracted variable is read from.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ExtractSource {
    /// RFC 9535 JSONPath over the JSON response body.
    JsonPath(String),
    /// HTTP response header (case-insensitive).
    Header(String),
    /// gRPC response metadata or trailer key (case-insensitive).
    GrpcMetadata(String),
}

/// Variable extraction specification.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ExtractConfig {
    pub source: ExtractSource,
    pub secret: bool,
}

impl ExtractConfig {
    /// Extract via RFC 9535 JSONPath.
    #[must_use]
    pub fn json_path(path: impl Into<String>, secret: bool) -> Self {
        Self {
            source: ExtractSource::JsonPath(path.into()),
            secret,
        }
    }

    /// Returns `true` if the extracted value must be tainted: explicitly marked `secret`, or the
    /// variable name or header/metadata key looks sensitive.
    #[must_use]
    pub fn is_secret(&self, var_name: &str) -> bool {
        use crate::safety::{is_sensitive_field_name, is_sensitive_header_name};
        let sensitive =
            |name: &str| is_sensitive_header_name(name) || is_sensitive_field_name(name);
        self.secret
            || is_sensitive_field_name(var_name)
            || match &self.source {
                ExtractSource::JsonPath(_) => false,
                ExtractSource::Header(name) | ExtractSource::GrpcMetadata(name) => sensitive(name),
            }
    }
}

impl Serialize for ExtractConfig {
    fn serialize<S>(&self, serializer: S) -> Result<S::Ok, S::Error>
    where
        S: serde::Serializer,
    {
        use serde::ser::SerializeStruct as _;
        let (key, value) = match &self.source {
            ExtractSource::JsonPath(v) => ("path", v),
            ExtractSource::Header(v) => ("header", v),
            ExtractSource::GrpcMetadata(v) => ("grpc_metadata", v),
        };
        let mut out = serializer.serialize_struct("ExtractConfig", 2)?;
        out.serialize_field(key, value)?;
        out.serialize_field("secret", &self.secret)?;
        out.end()
    }
}

impl<'de> Deserialize<'de> for ExtractConfig {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: Deserializer<'de>,
    {
        #[derive(Deserialize)]
        #[serde(untagged)]
        enum Helper {
            Shorthand(String),
            Detailed(Detailed),
        }

        #[derive(Deserialize)]
        #[serde(deny_unknown_fields)]
        struct Detailed {
            #[serde(default)]
            path: Option<String>,
            #[serde(default)]
            header: Option<String>,
            #[serde(default)]
            grpc_metadata: Option<String>,
            #[serde(default)]
            secret: bool,
        }

        match Helper::deserialize(deserializer)? {
            Helper::Shorthand(path) => Ok(Self::json_path(path, false)),
            Helper::Detailed(d) => {
                let source = match (d.path, d.header, d.grpc_metadata) {
                    (Some(v), None, None) => ExtractSource::JsonPath(v),
                    (None, Some(v), None) => ExtractSource::Header(v),
                    (None, None, Some(v)) => ExtractSource::GrpcMetadata(v),
                    _ => {
                        return Err(serde::de::Error::custom(
                            "extract must specify exactly one of 'path', 'header', or 'grpc_metadata'",
                        ));
                    }
                };
                Ok(Self {
                    source,
                    secret: d.secret,
                })
            }
        }
    }
}

/// Typed response assertion (HTTP status, gRPC status, SSE event count, and/or RFC 9535 JSONPath check).
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct CheckConfig {
    #[serde(default)]
    pub status: Option<u16>,
    #[serde(default)]
    pub grpc_status: Option<u16>,
    #[serde(default)]
    pub min_events: Option<usize>,
    #[serde(default)]
    pub max_events: Option<usize>,
    #[serde(default)]
    pub min_messages: Option<usize>,
    #[serde(default)]
    pub max_messages: Option<usize>,
    /// Fail when a GraphQL response carries application errors.
    #[serde(default)]
    pub graphql_no_errors: Option<bool>,
    #[serde(default)]
    pub jsonpath: Option<String>,
    #[serde(default)]
    pub min_len: Option<usize>,
    #[serde(default)]
    pub max_len: Option<usize>,
    #[serde(default)]
    pub min_matches: Option<usize>,
    #[serde(default)]
    pub max_matches: Option<usize>,
}

/// Parse a `loadbench` duration string (`<digits>(ms|s|m|h)`) into a [`Duration`].
pub fn parse_duration(raw: &str, instance_path: &str) -> Result<Duration, ConfigError> {
    let (digits, multiplier_ms) = if let Some(v) = raw.strip_suffix("ms") {
        (v, 1u64)
    } else if let Some(v) = raw.strip_suffix('s') {
        (v, 1_000u64)
    } else if let Some(v) = raw.strip_suffix('m') {
        (v, 60_000u64)
    } else if let Some(v) = raw.strip_suffix('h') {
        (v, 3_600_000u64)
    } else {
        return Err(ConfigError::SemanticValidation {
            instance_path: instance_path.to_string(),
            message: format!("invalid duration '{raw}'; expected <integer>(ms|s|m|h)"),
        });
    };

    if digits.is_empty() || !digits.bytes().all(|b| b.is_ascii_digit()) {
        return Err(ConfigError::SemanticValidation {
            instance_path: instance_path.to_string(),
            message: format!("invalid duration '{raw}'; expected <integer>(ms|s|m|h)"),
        });
    }

    let count: u64 = digits
        .parse()
        .map_err(|_| ConfigError::SemanticValidation {
            instance_path: instance_path.to_string(),
            message: format!("duration '{raw}' overflows 64-bit integer"),
        })?;
    let total_ms =
        count
            .checked_mul(multiplier_ms)
            .ok_or_else(|| ConfigError::SemanticValidation {
                instance_path: instance_path.to_string(),
                message: format!("duration '{raw}' overflows milliseconds"),
            })?;

    Ok(Duration::from_millis(total_ms))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn replay_cfg(source: &str, speed: f64) -> ReplayConfig {
        ReplayConfig {
            source: source.to_string(),
            format: ReplayFormat::Auto,
            speed,
            allow_mutations: false,
            preserve_auth: false,
            replay_recorded_hosts: false,
        }
    }

    #[test]
    fn replay_config_validate_enforces_speed_bounds_and_non_empty_source() {
        assert!(
            replay_cfg("./trace.har", MIN_REPLAY_SPEED)
                .validate()
                .is_ok()
        );
        assert!(replay_cfg("./trace.har", 1.0).validate().is_ok());
        assert!(
            replay_cfg("./trace.har", MAX_REPLAY_SPEED)
                .validate()
                .is_ok()
        );

        for bad_speed in [0.0005, 1000.1, 0.0, -1.0, f64::NAN, f64::INFINITY] {
            let err = replay_cfg("./trace.har", bad_speed)
                .validate()
                .expect_err("out-of-range or non-finite replay.speed must fail");
            assert!(
                matches!(
                    err,
                    ConfigError::SemanticValidation { ref instance_path, .. } if instance_path == "/replay/speed"
                ),
                "unexpected error for {bad_speed}: {err:?}"
            );
        }

        let err = replay_cfg("   ", 1.0)
            .validate()
            .expect_err("whitespace-only replay.source must fail");
        assert!(matches!(
            err,
            ConfigError::SemanticValidation { ref instance_path, .. } if instance_path == "/replay/source"
        ));
    }

    #[test]
    fn timeouts_to_transport_timeouts_valid_and_invalid_fields() {
        let valid = Timeouts {
            connect: "2s".to_string(),
            tls: "3s".to_string(),
            request: "15s".to_string(),
            graceful_stop: "7s".to_string(),
        };
        let converted = crate::transport::TransportTimeouts::try_from(&valid)
            .expect("valid timeouts should convert");
        assert_eq!(converted.connect, Duration::from_secs(2));
        assert_eq!(converted.tls, Duration::from_secs(3));
        assert_eq!(converted.request, Duration::from_secs(15));
        assert_eq!(converted.graceful_stop, Duration::from_secs(7));
        assert_eq!(valid.to_transport_timeouts().unwrap(), converted);

        let cases = [
            (
                Timeouts {
                    connect: "not-a-duration".to_string(),
                    ..Timeouts::default()
                },
                "/timeouts/connect",
            ),
            (
                Timeouts {
                    tls: "invalid-tls".to_string(),
                    ..Timeouts::default()
                },
                "/timeouts/tls",
            ),
            (
                Timeouts {
                    request: "-5s".to_string(),
                    ..Timeouts::default()
                },
                "/timeouts/request",
            ),
            (
                Timeouts {
                    graceful_stop: "abc".to_string(),
                    ..Timeouts::default()
                },
                "/timeouts/graceful_stop",
            ),
        ];

        for (bad, expected_path) in cases {
            let err = crate::transport::TransportTimeouts::try_from(&bad)
                .expect_err("invalid timeout field must fail");
            assert!(
                matches!(
                    err,
                    ConfigError::SemanticValidation { ref instance_path, .. } if instance_path == expected_path
                ),
                "expected {expected_path}, got {err:?}"
            );
        }
    }
}

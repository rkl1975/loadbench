//! Typed configuration structs for `loadbench.yaml` (v1).

mod feeder;
mod llm;
mod spec;
mod step;
mod telemetry;

pub use feeder::{
    FeederConfig, FeederMode, FeederObjectStoreConfig, OBJECT_STORE_SECRET_CREDENTIAL_KEYS,
    ObjectStoreCredentials, ObjectStoreScheme, OnExhausted, find_literal_object_store_secret,
};
pub use llm::{
    AgenticLoopConfig, DEFAULT_MAX_TOOL_CALLS_PER_TURN, DEFAULT_PROMPT_COLUMN,
    GrpcToolHandlerConfig, HttpToolHandlerConfig, LlmCustomPaths, LlmProfile, LlmRequestConfig,
    LlmToolConfig, MAX_AGENTIC_CONTEXT_TOKENS, MAX_AGENTIC_TURNS, MAX_LLM_TEMPERATURE,
    MAX_LLM_TOOLS, MAX_TOOL_CALLS_PER_TURN, MAX_TOOL_HANDLERS, MAX_TOOL_PAYLOAD_BYTES,
    McpToolHandlerConfig, MockToolHandlerConfig, TOOL_HANDLER_WILDCARD, ToolHandlerConfig,
};
pub use spec::{
    AbortOnConfig, BackoffStrategy, ExecutorKind, ExtractFailurePolicy, GrpcSpecConfig,
    PhaseConfig, RetryConfig, SafetyConfig, ScenarioConfig, Spec, SpecKind,
};
pub use step::{
    CheckConfig, ExtractConfig, ExtractSource, GraphQlRequestConfig, GrpcMode, GrpcStepConfig,
    MAX_STREAM_FEEDER_MESSAGES, SsePreset, SseStepConfig, StepConfig, StepProtocol, WsStepConfig,
    WsSubprotocol,
};
pub use telemetry::{
    HookSource, HookSourceKind, HooksConfig, MAX_REPLAY_SPEED, MIN_REPLAY_SPEED,
    MetricsServerSpecConfig, OtlpSpecConfig, RemoteWriteSpecConfig, ReplayConfig, ReplayFormat,
    RhaiScriptSource, TelemetryConfig, Timeouts, parse_duration,
};

#[cfg(test)]
#[path = "types_tests.rs"]
mod tests;

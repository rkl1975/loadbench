//! Typed configuration structs for `loadbench.yaml` (v1).

mod extract_check;
mod feeder;
mod hooks;
mod llm;
mod object_store;
mod replay;
mod spec;
mod step;
mod telemetry;
mod timeouts;

pub use extract_check::{CheckConfig, ExtractConfig, ExtractSource};
pub use feeder::{FeederConfig, FeederMode, OnExhausted, WORKER_PRELOADED_FEEDER_BYTES_PATH};
pub use hooks::{HookSource, HookSourceKind, HooksConfig, RhaiScriptSource};
pub use llm::{
    AgenticLoopConfig, DEFAULT_MAX_TOOL_CALLS_PER_TURN, DEFAULT_PROMPT_COLUMN,
    GrpcToolHandlerConfig, HttpToolHandlerConfig, LlmCustomPaths, LlmProfile, LlmRequestConfig,
    LlmToolConfig, MAX_AGENTIC_CONTEXT_TOKENS, MAX_AGENTIC_TURNS, MAX_LLM_TEMPERATURE,
    MAX_LLM_TOOLS, MAX_TOOL_CALLS_PER_TURN, MAX_TOOL_HANDLERS, MAX_TOOL_PAYLOAD_BYTES,
    McpToolHandlerConfig, MockToolHandlerConfig, TOOL_HANDLER_WILDCARD, ToolHandlerConfig,
};
pub use object_store::{
    FeederObjectStoreConfig, OBJECT_STORE_SECRET_CREDENTIAL_KEYS, ObjectStoreCredentials,
    ObjectStoreScheme, find_literal_object_store_secret,
};
pub use replay::{MAX_REPLAY_SPEED, MIN_REPLAY_SPEED, ReplayConfig, ReplayFormat};
pub use spec::{
    AbortOnConfig, BackoffStrategy, ExecutorKind, ExtractFailurePolicy, GrpcSpecConfig,
    PhaseConfig, RetryConfig, SafetyConfig, ScenarioConfig, Spec, SpecKind,
    WORKER_PRELOADED_GRPC_DESCRIPTOR_PATH,
};
pub use step::{
    GraphQlRequestConfig, GrpcMode, GrpcStepConfig, MAX_STREAM_FEEDER_MESSAGES, SsePreset,
    SseStepConfig, StepConfig, StepProtocol, WsStepConfig, WsSubprotocol,
};
pub use telemetry::{
    MetricsServerSpecConfig, OtlpSpecConfig, RemoteWriteSpecConfig, TelemetryConfig,
};
pub use timeouts::{Timeouts, parse_duration};

#[cfg(test)]
#[path = "types_tests.rs"]
mod tests;

//! Single-pass YAML 1.2 specification loader, embedded JSON Schema validator,
//! post-parse `${ENV_VAR}` coercion, typed config structs, and RFC 9535 JSONPath checks.

pub mod auth;
pub mod checks;
pub mod env;
pub mod features;
pub mod lifecycle;
mod llm_validation;
pub mod loader;
pub mod semantics;
pub mod step_validation;
pub mod strict;
pub mod tool_handlers;
pub mod types;

pub use auth::{
    AuthConfig, AwsCredentialSource, AwsSigV4Config, DEFAULT_TOKEN_VAR, JwtAssertionConfig,
    MtlsClientRotationConfig, OAuth2ClientAuthMethod, OAuth2ClientCredentialsConfig,
    WORKER_PRELOADED_MTLS_CERT_PATH, WORKER_PRELOADED_MTLS_KEY_PATH,
    WORKER_PRELOADED_WEB_IDENTITY_TOKEN_PATH,
};
pub use checks::{
    CheckFailure, CompiledJsonPathCheck, compile_jsonpath, evaluate_check, validate_check,
};
pub use env::{EnvLookup, EnvOptions, EnvViolation, ProcessEnv, resolve_and_coerce};
pub use features::{
    CompiledFeatures, check_policy_features, check_policy_features_against, check_spec_features,
    check_spec_features_against, check_value_features, check_value_features_against,
    required_policy_features, required_run_features, required_spec_features, spec_has_wasm_hooks,
    spec_hooks_blocks,
};
pub use lifecycle::{Setup, Teardown, validate_hooks, validate_lifecycle};
pub use loader::{
    ConfigError, MAX_YAML_BYTES, MAX_YAML_DEPTH, MAX_YAML_NODES, SPEC_V1_SCHEMA_JSON,
    SchemaViolation, SourceSpan, ValidatedDocument, ValidatedSpec, replay_config_from_value,
    validate_file, validate_file_with_env, validate_str, validate_str_with_env,
    validate_str_with_options,
};
pub use semantics::{
    grpc_step_targets, scenario_targets, spec_has_grpc_steps, spec_has_grpc_tool_handlers,
    spec_has_ws_steps, spec_requires_grpc, spec_requires_ws, validate_spec,
    validate_spec_semantics, validate_step_targets,
};
pub use step_validation::{validate_step, validate_step_for_kind};
pub use types::{
    AbortOnConfig, AgenticLoopConfig, BackoffStrategy, CheckConfig,
    DEFAULT_MAX_TOOL_CALLS_PER_TURN, DEFAULT_PROMPT_COLUMN, ExecutorKind, ExtractConfig,
    ExtractFailurePolicy, ExtractSource, FeederConfig, FeederMode, FeederObjectStoreConfig,
    GraphQlRequestConfig, GrpcMode, GrpcSpecConfig, GrpcStepConfig, GrpcToolHandlerConfig,
    HookSource, HookSourceKind, HooksConfig, HttpToolHandlerConfig, LlmCustomPaths, LlmProfile,
    LlmRequestConfig, LlmToolConfig, MAX_AGENTIC_CONTEXT_TOKENS, MAX_AGENTIC_TURNS,
    MAX_LLM_TEMPERATURE, MAX_LLM_TOOLS, MAX_REPLAY_SPEED, MAX_TOOL_CALLS_PER_TURN,
    MAX_TOOL_HANDLERS, MAX_TOOL_PAYLOAD_BYTES, MIN_REPLAY_SPEED, McpToolHandlerConfig,
    MetricsServerSpecConfig, MockToolHandlerConfig, OBJECT_STORE_SECRET_CREDENTIAL_KEYS,
    ObjectStoreCredentials, ObjectStoreScheme, OnExhausted, OtlpSpecConfig, PhaseConfig,
    RemoteWriteSpecConfig, ReplayConfig, ReplayFormat, RetryConfig, RhaiScriptSource, SafetyConfig,
    ScenarioConfig, Spec, SpecKind, SsePreset, SseStepConfig, StepConfig, StepProtocol,
    TOOL_HANDLER_WILDCARD, TelemetryConfig, Timeouts, ToolHandlerConfig, WsStepConfig,
    WsSubprotocol, parse_duration,
};

use loader::escape_json_pointer;
#[cfg(test)]
use loader::{normalize_unresolved_placeholders_for_semantics, validate_against_schema};
pub(crate) use semantics::all_spec_steps;
#[cfg(test)]
use semantics::validate_spec_semantics_inner;

#[cfg(test)]
mod agentic_loop_tests;
#[cfg(test)]
mod auth_tests;
#[cfg(test)]
mod grpc_streaming_tests;
#[cfg(test)]
mod llm_request_tests;
#[cfg(test)]
mod llm_tests;
#[cfg(test)]
mod mixed_tests;
#[cfg(test)]
mod tests;
#[cfg(test)]
mod tool_handler_tests;

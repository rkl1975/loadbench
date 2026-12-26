//! Top-level `loadbench.yaml` specification, safety ceilings, phases, and scenario types.

use std::collections::BTreeMap;

use serde::{Deserialize, Serialize};

use super::super::lifecycle::{AuthConfig, Setup, Teardown};
use super::{FeederConfig, HooksConfig, StepConfig, TelemetryConfig, Timeouts};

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
    /// provider [`LlmProfile`](super::LlmProfile) (default `openai_chat`).
    Llm,
}

/// Virtual placeholder path for coordinator-streamed gRPC `FileDescriptorSet` bytes on workers (ADR-0022).
pub const WORKER_PRELOADED_GRPC_DESCRIPTOR_PATH: &str = "<preloaded:grpc_descriptor>";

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

pub(super) fn default_true() -> bool {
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

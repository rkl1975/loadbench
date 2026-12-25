//! Per-thread sharded metrics, dispatch-time phase stamping, and label cardinality validation.

pub mod agentic;
pub mod bench;
mod cardinality;
pub mod error_ring;
pub mod histogram;
pub mod llm;
mod types;

pub use agentic::{
    AGENT_TASK_SUCCESS_RATE_METRIC, AGENT_TURNS_METRIC, AgentTurnStats, AgenticSummary,
};
pub use bench::{
    BenchError, BenchmarkConfig, BenchmarkResult, BinarySizeBudget, BinarySizeCheck,
    DEFAULT_FULL_BINARY_BUDGET_BYTES, DEFAULT_SLIM_BINARY_BUDGET_BYTES, check_binary_size_budget,
    enforce_binary_size_budget, read_process_rss_bytes, run_loopback_benchmark,
};
pub use cardinality::{
    CardinalityError, DEFAULT_MAX_LABEL_CARDINALITY, LLM_STEP_SERIES,
    estimate_label_cardinality_for_kind, protocol_series_multiplier, step_json_series_multiplier,
    validate_label_cardinality, validate_label_cardinality_for_kind,
    validate_spec_json_cardinality,
};
pub use error_ring::{
    DEFAULT_ERROR_RING_CAPACITY, DEFAULT_SNIPPET_MAX_BYTES, ErrorRecord, ErrorRingBuffer,
    RawErrorSample,
};
pub use llm::{LlmCallTimings, LlmTelemetry, LlmTelemetrySummary};
pub use types::{
    CounterDelta, MetricKey, PhaseStamp, STATUS_CLASS_COUNT, StatusClass, derive_step_label,
};

#[cfg(test)]
mod tests;

//! Per-thread sharded metrics, dispatch-time phase stamping, and label cardinality validation.

pub mod agentic;
pub mod bench;
pub mod error_ring;
pub mod histogram;
pub mod llm;

pub use agentic::{
    AGENT_TASK_SUCCESS_RATE_METRIC, AGENT_TURNS_METRIC, AgentTurnStats, AgenticSummary,
};
pub use bench::{
    BenchError, BenchmarkConfig, BenchmarkResult, BinarySizeBudget, BinarySizeCheck,
    DEFAULT_FULL_BINARY_BUDGET_BYTES, DEFAULT_SLIM_BINARY_BUDGET_BYTES, check_binary_size_budget,
    enforce_binary_size_budget, read_process_rss_bytes, run_loopback_benchmark,
};
pub use error_ring::{
    DEFAULT_ERROR_RING_CAPACITY, DEFAULT_SNIPPET_MAX_BYTES, ErrorRecord, ErrorRingBuffer,
    RawErrorSample,
};
pub use llm::{LlmCallTimings, LlmTelemetry, LlmTelemetrySummary};

use serde_json::Value;
use thiserror::Error;

/// Default maximum allowed `(scenario × step × status_class [× phase])` label cardinality.
pub const DEFAULT_MAX_LABEL_CARDINALITY: usize = 4_096;

/// Number of HTTP/transport status classes used in label cardinality estimation.
pub const STATUS_CLASS_COUNT: usize = 6;

/// Phase attribution stamped onto a request/iteration at **dispatch** time.
///
/// Stamping at dispatch guarantees that warmup requests (`record_metrics: false`)
/// finishing after a phase boundary never pollute subsequent measurement phases.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct PhaseStamp {
    pub phase_id: u32,
    pub record_metrics: bool,
}

/// Bounded HTTP/transport outcome class for metric labels.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum StatusClass {
    Info1xx,
    Success2xx,
    Redirect3xx,
    ClientError4xx,
    ServerError5xx,
    TransportError,
}

impl StatusClass {
    /// Classify an optional HTTP status code into a bounded status class.
    #[must_use]
    pub const fn from_status(status: Option<u16>) -> Self {
        match status {
            Some(100..=199) => Self::Info1xx,
            Some(200..=299) => Self::Success2xx,
            Some(300..=399) => Self::Redirect3xx,
            Some(400..=499) => Self::ClientError4xx,
            Some(500..=599) => Self::ServerError5xx,
            _ => Self::TransportError,
        }
    }

    /// Return the canonical label value for this status class.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Info1xx => "1xx",
            Self::Success2xx => "2xx",
            Self::Redirect3xx => "3xx",
            Self::ClientError4xx => "4xx",
            Self::ServerError5xx => "5xx",
            Self::TransportError => "error",
        }
    }

    /// Parse a canonical status class label (`"1xx"`, `"2xx"`, `"3xx"`, `"4xx"`, `"5xx"`, `"error"`).
    #[must_use]
    pub fn from_label(s: &str) -> Option<Self> {
        match s.trim() {
            "1xx" => Some(Self::Info1xx),
            "2xx" => Some(Self::Success2xx),
            "3xx" => Some(Self::Redirect3xx),
            "4xx" => Some(Self::ClientError4xx),
            "5xx" => Some(Self::ServerError5xx),
            "error" => Some(Self::TransportError),
            _ => None,
        }
    }
}

/// Bounded metric series key (`scenario × step × status_class`, plus optional `phase_id`).
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct MetricKey {
    pub scenario: String,
    pub step: String,
    pub status_class: StatusClass,
    /// Populated only when `--phase-timings` is enabled.
    pub phase_id: Option<u32>,
}

/// Per-flush counter deltas attributed to a dispatch-time [`PhaseStamp`].
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct CounterDelta {
    pub http_reqs_total: u64,
    pub retries_total: u64,
    pub http_req_failed: u64,
    pub policy_throttled_total: u64,
}

impl CounterDelta {
    /// Accumulate another delta into `self`.
    pub fn add_assign(&mut self, other: Self) {
        self.http_reqs_total = self.http_reqs_total.saturating_add(other.http_reqs_total);
        self.retries_total = self.retries_total.saturating_add(other.retries_total);
        self.http_req_failed = self.http_req_failed.saturating_add(other.http_req_failed);
        self.policy_throttled_total = self
            .policy_throttled_total
            .saturating_add(other.policy_throttled_total);
    }
}

/// Derive a step's metric label.
///
/// Named steps use their explicit non-empty name; unnamed steps derive labels
/// strictly from `(step_idx, method, raw_template_path)` so dynamic path
/// parameters never cause label cardinality explosions.
#[must_use]
pub fn derive_step_label(
    explicit_name: Option<&str>,
    step_idx: usize,
    method: &str,
    raw_template_path: &str,
) -> String {
    if let Some(name) = explicit_name.map(str::trim).filter(|s| !s.is_empty()) {
        return name.to_string();
    }
    format!(
        "{step_idx}:{}:{raw_template_path}",
        method.to_ascii_uppercase()
    )
}

/// Error returned when estimated metric label cardinality exceeds the configured cap.
#[derive(Debug, Clone, PartialEq, Eq, Error)]
#[error(
    "metric label cardinality {estimated} exceeds maximum allowed cap of {max} \
     (reduce scenarios/steps or disable --phase-timings)"
)]
pub struct CardinalityError {
    pub estimated: usize,
    pub max: usize,
}

/// Return the histogram series multiplier per step for a given [`SpecKind`](crate::config::SpecKind).
///
/// - `Http` / `Grpc`: `1` (`<step>`)
/// - `Ws`: `2` (`<step>` + `<step>:ping`)
/// - `Sse`: `3` (`<step>` + `<step>:ttfe` + `<step>:inter_event`)
/// - `Llm`: `6` (the SSE series + [`LLM_STEP_SERIES`] `<step>:llm_ttft`, `<step>:llm_itl`,
///   `<step>:llm_tpot`)
/// - `Http3`: `2` (`<step>` + `<step>:quic_handshake`)
/// - `Replay`: `1`; replay emits one aggregate series (it has no scenario steps).
/// - `Mixed`: `6`, the upper bound of any single step (an `sse.profile` step); use
///   [`step_json_series_multiplier`] for the exact per-step value.
#[must_use]
pub const fn protocol_series_multiplier(kind: crate::config::SpecKind) -> usize {
    match kind {
        crate::config::SpecKind::Http
        | crate::config::SpecKind::Grpc
        | crate::config::SpecKind::Replay => 1,
        crate::config::SpecKind::Ws | crate::config::SpecKind::Http3 => 2,
        crate::config::SpecKind::Sse => 3,
        crate::config::SpecKind::Llm | crate::config::SpecKind::Mixed => 3 + LLM_STEP_SERIES.len(),
    }
}

/// Per-step LLM telemetry series suffixes recorded (in addition to the SSE series) for every
/// step that goes through the LLM choke point (`kind: llm` or an `sse.profile` step).
pub const LLM_STEP_SERIES: [&str; 3] = ["llm_ttft", "llm_itl", "llm_tpot"];

/// Return the exact histogram series multiplier of one raw JSON scenario step.
#[must_use]
pub fn step_json_series_multiplier(kind: crate::config::SpecKind, step: &Value) -> usize {
    use crate::config::SpecKind;
    let has = |key: &str| step.get(key).is_some_and(|v| !v.is_null());
    let step_kind = match kind {
        SpecKind::Mixed if has("grpc") => SpecKind::Grpc,
        SpecKind::Mixed if has("ws") => SpecKind::Ws,
        SpecKind::Mixed if has("sse") => SpecKind::Sse,
        SpecKind::Mixed if step.get("protocol").and_then(Value::as_str) == Some("http3") => {
            SpecKind::Http3
        }
        SpecKind::Mixed => SpecKind::Http,
        single => single,
    };
    let grpc_mode = step
        .get("grpc")
        .and_then(|g| g.get("mode"))
        .and_then(Value::as_str);
    // Server and bidirectional streaming gRPC record `<step>`, `<step>:ttfm`, and
    // `<step>:inter_msg`; client streaming only receives one reply (`<step>` and `<step>:ttfm`).
    if step_kind == SpecKind::Grpc && grpc_mode.is_some_and(|mode| mode != "unary") {
        return if grpc_mode == Some("client_streaming") {
            2
        } else {
            3
        };
    }
    // `sse.profile` steps (any kind) also record the LLM telemetry series.
    let has_llm_profile = step
        .get("sse")
        .and_then(|s| s.get("profile"))
        .is_some_and(|v| !v.is_null());
    if matches!(step_kind, SpecKind::Sse | SpecKind::Llm) && has_llm_profile {
        return protocol_series_multiplier(SpecKind::Llm);
    }
    // Framed subscriptions record `<step>`, `<step>:ttfe`, and `<step>:inter_event`.
    let has_subprotocol = step
        .get("ws")
        .and_then(|w| w.get("subprotocol"))
        .is_some_and(|v| !v.is_null());
    if step_kind == SpecKind::Ws && has_subprotocol {
        return 3;
    }
    protocol_series_multiplier(step_kind)
}

/// Estimate total metric label series (`sum(steps_per_scenario) × status_class [× phases]`).
#[must_use]
pub fn estimate_label_cardinality(
    steps_per_scenario: &[usize],
    phase_count: usize,
    include_phase_timings: bool,
) -> usize {
    estimate_label_cardinality_for_kind(
        crate::config::SpecKind::Http,
        steps_per_scenario,
        phase_count,
        include_phase_timings,
    )
}

/// Estimate total metric label series accounting for protocol sub-series multipliers
/// (`sum(steps_per_scenario) × protocol_multiplier × status_class [× phases]`).
#[must_use]
pub fn estimate_label_cardinality_for_kind(
    kind: crate::config::SpecKind,
    steps_per_scenario: &[usize],
    phase_count: usize,
    include_phase_timings: bool,
) -> usize {
    let total_steps: usize = steps_per_scenario
        .iter()
        .copied()
        .fold(0usize, usize::saturating_add);
    let series_steps = total_steps.saturating_mul(protocol_series_multiplier(kind));
    let base = series_steps.saturating_mul(STATUS_CLASS_COUNT);
    if include_phase_timings {
        base.saturating_mul(phase_count.max(1))
    } else {
        base
    }
}

/// Validate that estimated label cardinality is within `max_cardinality`.
pub fn validate_label_cardinality(
    steps_per_scenario: &[usize],
    phase_count: usize,
    include_phase_timings: bool,
    max_cardinality: usize,
) -> Result<usize, CardinalityError> {
    validate_label_cardinality_for_kind(
        crate::config::SpecKind::Http,
        steps_per_scenario,
        phase_count,
        include_phase_timings,
        max_cardinality,
    )
}

/// Validate that estimated label cardinality for `kind` is within `max_cardinality`.
pub fn validate_label_cardinality_for_kind(
    kind: crate::config::SpecKind,
    steps_per_scenario: &[usize],
    phase_count: usize,
    include_phase_timings: bool,
    max_cardinality: usize,
) -> Result<usize, CardinalityError> {
    let estimated = estimate_label_cardinality_for_kind(
        kind,
        steps_per_scenario,
        phase_count,
        include_phase_timings,
    );
    if estimated > max_cardinality {
        return Err(CardinalityError {
            estimated,
            max: max_cardinality,
        });
    }
    Ok(estimated)
}

/// Validate label cardinality directly from a parsed `loadbench.yaml` JSON value.
pub fn validate_spec_json_cardinality(
    spec: &Value,
    include_phase_timings: bool,
    max_cardinality: usize,
) -> Result<usize, CardinalityError> {
    let kind = match spec.get("kind").and_then(Value::as_str).map(str::trim) {
        Some(s) if s.eq_ignore_ascii_case("grpc") => crate::config::SpecKind::Grpc,
        Some(s) if s.eq_ignore_ascii_case("ws") => crate::config::SpecKind::Ws,
        Some(s) if s.eq_ignore_ascii_case("sse") => crate::config::SpecKind::Sse,
        Some(s) if s.eq_ignore_ascii_case("http3") => crate::config::SpecKind::Http3,
        Some(s) if s.eq_ignore_ascii_case("mixed") => crate::config::SpecKind::Mixed,
        Some(s) if s.eq_ignore_ascii_case("replay") => crate::config::SpecKind::Replay,
        Some(s) if s.eq_ignore_ascii_case("llm") => crate::config::SpecKind::Llm,
        _ => crate::config::SpecKind::Http,
    };
    // Each step is weighted by its own series multiplier, so the estimate below uses a base of 1.
    let series_per_scenario: Vec<usize> = spec
        .get("scenarios")
        .and_then(Value::as_array)
        .map(|scenarios| {
            scenarios
                .iter()
                .map(|s| {
                    s.get("steps")
                        .and_then(Value::as_array)
                        .into_iter()
                        .flatten()
                        .map(|step| step_json_series_multiplier(kind, step))
                        .fold(0usize, usize::saturating_add)
                })
                .collect()
        })
        .unwrap_or_default();
    let phase_count = spec
        .get("phases")
        .and_then(Value::as_array)
        .map_or(1, Vec::len);

    validate_label_cardinality(
        &series_per_scenario,
        phase_count,
        include_phase_timings,
        max_cardinality,
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn unnamed_step_label_uses_idx_method_and_raw_template_path() {
        assert_eq!(
            derive_step_label(None, 0, "get", "/v1/users/{{users.id}}"),
            "0:GET:/v1/users/{{users.id}}"
        );
        assert_eq!(
            derive_step_label(Some("  "), 2, "post", "/v1/orders/{{order_id}}/pay"),
            "2:POST:/v1/orders/{{order_id}}/pay"
        );
        assert_eq!(
            derive_step_label(Some("login"), 0, "post", "/v1/auth/login"),
            "login"
        );
    }

    #[test]
    fn cardinality_cap_accounts_for_scenarios_steps_and_phase_timings() {
        // 2 scenarios with 3 and 2 steps => 5 * 6 = 30
        assert_eq!(validate_label_cardinality(&[3, 2], 4, false, 30), Ok(30));
        // With --phase-timings and 4 phases => 30 * 4 = 120 > 100
        let err = validate_label_cardinality(&[3, 2], 4, true, 100)
            .expect_err("over-cap cardinality must fail");
        assert_eq!(err.estimated, 120);
        assert_eq!(err.max, 100);
    }

    #[test]
    fn protocol_multipliers_and_spec_json_cardinality_enforce_ws_sse_http3() {
        use crate::config::SpecKind;
        use serde_json::json;

        assert_eq!(protocol_series_multiplier(SpecKind::Http), 1);
        assert_eq!(protocol_series_multiplier(SpecKind::Grpc), 1);
        assert_eq!(protocol_series_multiplier(SpecKind::Ws), 2);
        assert_eq!(protocol_series_multiplier(SpecKind::Sse), 3);
        assert_eq!(protocol_series_multiplier(SpecKind::Http3), 2);

        // 1 scenario with 2 steps: base = 2 * 6 = 12.
        // http / grpc => 12; ws / http3 => 24; sse => 36.
        for (kind, expected) in [
            ("http", 12usize),
            ("grpc", 12usize),
            ("ws", 24usize),
            ("http3", 24usize),
            ("sse", 36usize),
        ] {
            let spec = json!({
                "kind": kind,
                "phases": [{ "name": "p1" }],
                "scenarios": [{ "name": "s1", "steps": [{}, {}] }],
            });
            assert_eq!(
                validate_spec_json_cardinality(&spec, false, expected),
                Ok(expected),
                "kind={kind} exact cap"
            );
            let err = validate_spec_json_cardinality(&spec, false, expected - 1)
                .expect_err("over-cap must fail");
            assert_eq!(err.estimated, expected, "kind={kind} estimated");

            // With include_phase_timings = true and 2 phases => expected * 2.
            let spec_2phases = json!({
                "kind": kind,
                "phases": [{ "name": "p1" }, { "name": "p2" }],
                "scenarios": [{ "name": "s1", "steps": [{}, {}] }],
            });
            assert_eq!(
                validate_spec_json_cardinality(&spec_2phases, true, expected * 2),
                Ok(expected * 2)
            );
        }
    }
}

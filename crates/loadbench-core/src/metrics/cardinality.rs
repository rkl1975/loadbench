//! Metric label cardinality estimation and pre-flight cap validation.

use serde_json::Value;
use thiserror::Error;

use super::types::STATUS_CLASS_COUNT;

/// Default maximum allowed `(scenario × step × status_class [× phase])` label cardinality.
pub const DEFAULT_MAX_LABEL_CARDINALITY: usize = 4_096;

/// Per-step LLM telemetry series suffixes recorded (in addition to the SSE series) for every
/// step that goes through the LLM choke point (`kind: llm` or an `sse.profile` step).
pub const LLM_STEP_SERIES: [&str; 3] = ["llm_ttft", "llm_itl", "llm_tpot"];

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

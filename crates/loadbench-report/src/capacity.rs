//! Capacity-curve analysis (knee-of-curve detection) and [`CapacityReport`] construction for
//! `loadbench find-limit` (ADR-0013, #124).
//!
//! # Knee detection
//!
//! [`detect_knee`] is a Kneedle-style maximum-curvature estimate over the `(rate, p99)` probe
//! curve: points are sorted by rate (duplicate rates averaged), both axes are min-max normalized
//! to `[0, 1]`, and the knee is the point maximizing `x_norm - y_norm`, i.e. the point farthest
//! below the chord of a convex, increasing latency curve, which is where the curvature peaks.
//!
//! **±15% convergence band (ADR-0013).** We read the band as a noise floor: a curve whose p99
//! never rises more than 15% above its minimum ([`KNEE_BAND`]) is treated as flat, so no knee is
//! reported. The same ±15% is the accuracy band the `Semaphore(N)` E2E test checks
//! `knee_rps` and `max_sustainable_rps` against.

use loadbench_core::engine::find_limit::{
    FailureClass, FindLimitOutcome, FindLimitStopReason, ProbeRecord,
};

use crate::json::{CapacityBottleneck, CapacityProbe, CapacityReport, CapacityStopReason};

/// ADR-0013 ±15% band: minimum relative p99 rise for a curve to have a knee.
pub const KNEE_BAND: f64 = 0.15;

/// Kneedle-style knee of a `(rate, p99_ms)` curve. Returns `(knee_rate, p99_at_knee)`, or `None`
/// when there are fewer than three distinct rates, the curve stays within [`KNEE_BAND`] of its
/// minimum p99, or the curve has no convex bend. Non-finite points are ignored.
#[must_use]
pub fn detect_knee(points: &[(f64, f64)]) -> Option<(f64, f64)> {
    let mut pts: Vec<(f64, f64)> = points
        .iter()
        .copied()
        .filter(|(x, y)| x.is_finite() && y.is_finite() && *y >= 0.0)
        .collect();
    pts.sort_by(|a, b| a.0.total_cmp(&b.0));

    // Average p99 over duplicate rates.
    let mut curve: Vec<(f64, f64)> = Vec::with_capacity(pts.len());
    let mut i = 0;
    while i < pts.len() {
        let x = pts[i].0;
        let mut sum = 0.0;
        let mut n = 0.0;
        while i < pts.len() && pts[i].0 == x {
            sum += pts[i].1;
            n += 1.0;
            i += 1;
        }
        curve.push((x, sum / n));
    }
    if curve.len() < 3 {
        return None;
    }

    let x_min = curve[0].0;
    let x_max = curve[curve.len() - 1].0;
    let y_min = curve.iter().map(|p| p.1).fold(f64::INFINITY, f64::min);
    let y_max = curve.iter().map(|p| p.1).fold(f64::NEG_INFINITY, f64::max);
    if x_max <= x_min || y_max <= y_min * (1.0 + KNEE_BAND) || y_max <= y_min {
        return None;
    }

    let mut best: Option<(f64, f64, f64)> = None;
    for &(x, y) in &curve {
        let xn = (x - x_min) / (x_max - x_min);
        let yn = (y - y_min) / (y_max - y_min);
        let d = xn - yn;
        if best.is_none_or(|(bd, _, _)| d > bd) {
            best = Some((d, x, y));
        }
    }
    match best {
        Some((d, x, y)) if d > 0.0 => Some((x, y)),
        _ => None,
    }
}

/// Map a core stop reason to the report enum.
#[must_use]
pub fn stop_reason(reason: FindLimitStopReason) -> CapacityStopReason {
    match reason {
        FindLimitStopReason::Converged => CapacityStopReason::Converged,
        FindLimitStopReason::MaxProbes => CapacityStopReason::MaxProbes,
        FindLimitStopReason::MaxDuration => CapacityStopReason::MaxDuration,
        FindLimitStopReason::PolicyCeiling => CapacityStopReason::PolicyCeiling,
        FindLimitStopReason::SearchCeiling => CapacityStopReason::SearchCeiling,
        FindLimitStopReason::FailedAtStart => CapacityStopReason::FailedAtStart,
        FindLimitStopReason::Aborted => CapacityStopReason::Aborted,
    }
}

/// Map the first failing probe's class to the ADR bottleneck classification.
#[must_use]
pub fn bottleneck(class: Option<FailureClass>) -> CapacityBottleneck {
    match class {
        Some(FailureClass::TargetSlo) => CapacityBottleneck::TargetSlo,
        Some(FailureClass::GeneratorSaturation) => CapacityBottleneck::GeneratorSaturation,
        None => CapacityBottleneck::Unknown,
    }
}

/// Convert one probe record to its report form.
#[must_use]
pub fn capacity_probe(record: &ProbeRecord) -> CapacityProbe {
    let obs = &record.observation;
    CapacityProbe {
        index: record.index,
        target_rps: record.target_rps as f64,
        achieved_rps: obs.achieved_rps,
        p99_ms: obs.p99_ms,
        error_rate: obs.error_rate,
        dropped_iterations: obs.dropped_iterations,
        dispatch_lag_p99_ms: obs.dispatch_lag_p99_ms,
        duration_secs: obs.elapsed.as_secs_f64(),
        passed: record.verdict.passed,
        failure_reasons: record.verdict.reasons.clone(),
    }
}

/// Build the [`CapacityReport`] for a finished search. The knee is computed over every
/// non-truncated, non-aborted probe.
#[must_use]
pub fn build_capacity_report(outcome: &FindLimitOutcome) -> CapacityReport {
    let points: Vec<(f64, f64)> = outcome
        .probes
        .iter()
        .filter(|p| !p.truncated && !p.observation.aborted)
        .map(|p| (p.target_rps as f64, p.observation.p99_ms))
        .collect();
    let knee = detect_knee(&points);
    CapacityReport {
        max_sustainable_rps: outcome.max_sustainable_rps.map_or(0.0, |r| r as f64),
        knee_rps: knee.map(|k| k.0),
        knee_p99_ms: knee.map(|k| k.1),
        stop_reason: stop_reason(outcome.stop_reason),
        bottleneck: bottleneck(outcome.bottleneck),
        policy_max_rps: outcome.policy_max_rps,
        probes: outcome.probes.iter().map(capacity_probe).collect(),
    }
}

#[cfg(test)]
#[path = "capacity_tests.rs"]
mod tests;

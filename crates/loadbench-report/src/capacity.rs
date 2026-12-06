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
mod tests {
    use std::time::Duration;

    use loadbench_core::engine::find_limit::{ProbeObservation, ProbeVerdict};

    use super::*;

    #[test]
    fn knee_of_hockey_stick_is_last_flat_point() {
        let pts = [
            (50.0, 21.0),
            (100.0, 21.0),
            (200.0, 30.0),
            (206.0, 40.0),
            (212.0, 90.0),
            (225.0, 200.0),
            (250.0, 300.0),
            (400.0, 1_000.0),
        ];
        // Normalized x - y: 200 → 0.4194, 206 → 0.4263, 212 → 0.3539: the bend is at 206,
        // the last point before p99 leaves the flat region.
        let (x, y) = detect_knee(&pts).unwrap();
        assert_eq!(x, 206.0);
        assert_eq!(y, 40.0);
    }

    #[test]
    fn knee_is_order_independent_and_averages_duplicates() {
        let pts = [
            (400.0, 1_000.0),
            (100.0, 20.0),
            (200.0, 28.0),
            (200.0, 32.0),
            (300.0, 500.0),
            (50.0, 20.0),
        ];
        let (x, y) = detect_knee(&pts).unwrap();
        assert_eq!(x, 200.0);
        assert_eq!(y, 30.0);
    }

    #[test]
    fn knee_of_analytic_curve_matches_max_curvature_region() {
        // p99 = 10 + 1000 / (capacity - x) for x < capacity: a queueing curve with capacity 1000.
        let pts: Vec<(f64, f64)> = (1..=19)
            .map(|i| {
                let x = f64::from(i) * 50.0;
                (x, 10.0 + 1_000.0 / (1_000.0 - x))
            })
            .collect();
        let (x, _) = detect_knee(&pts).unwrap();
        assert!((800.0..=900.0).contains(&x), "knee={x}");
    }

    #[test]
    fn no_knee_for_flat_short_or_concave_curves() {
        // Fewer than three distinct rates.
        assert_eq!(detect_knee(&[(1.0, 1.0), (2.0, 100.0)]), None);
        assert_eq!(detect_knee(&[(1.0, 1.0), (1.0, 5.0), (2.0, 100.0)]), None);
        // Flat within the ±15% band.
        assert_eq!(
            detect_knee(&[(10.0, 20.0), (20.0, 21.0), (40.0, 22.9)]),
            None
        );
        // Concave (latency drops / saturates early): no point below the chord.
        assert_eq!(
            detect_knee(&[(10.0, 10.0), (20.0, 90.0), (40.0, 100.0)]),
            None
        );
        // Non-finite input is ignored.
        assert_eq!(detect_knee(&[(f64::NAN, 1.0), (1.0, f64::INFINITY)]), None);
    }

    fn record(index: usize, rate: u64, p99: f64, passed: bool) -> ProbeRecord {
        ProbeRecord {
            index,
            target_rps: rate,
            observation: ProbeObservation {
                achieved_rps: rate as f64,
                p99_ms: p99,
                error_rate: 0.0,
                scheduled_iterations: rate,
                dropped_iterations: 0,
                dispatch_lag_p99_ms: 1.5,
                elapsed: Duration::from_millis(1_500),
                measured_requests: rate,
                thresholds_passed: passed,
                threshold_failures: Vec::new(),
                aborted: false,
            },
            verdict: ProbeVerdict {
                passed,
                slo_failed: !passed,
                generator_failed: false,
                reasons: if passed {
                    Vec::new()
                } else {
                    vec!["threshold failed".into()]
                },
            },
            truncated: false,
        }
    }

    #[test]
    fn build_capacity_report_maps_outcome_and_round_trips_in_run_report_json() {
        let outcome = FindLimitOutcome {
            probes: vec![
                record(0, 50, 21.0, true),
                record(1, 100, 21.0, true),
                record(2, 200, 30.0, true),
                record(3, 400, 1_000.0, false),
                record(4, 300, 500.0, false),
                record(5, 250, 300.0, false),
                record(6, 225, 200.0, false),
                record(7, 212, 90.0, false),
            ],
            max_sustainable_rps: Some(200),
            best_probe: Some(2),
            first_failing_rps: Some(212),
            stop_reason: FindLimitStopReason::Converged,
            bottleneck: Some(FailureClass::TargetSlo),
            policy_max_rps: Some(500),
            rate_ceiling: 500,
            elapsed: Duration::from_secs(12),
        };
        let cap = build_capacity_report(&outcome);
        assert_eq!(cap.max_sustainable_rps, 200.0);
        assert_eq!(cap.knee_rps, Some(200.0));
        assert_eq!(cap.knee_p99_ms, Some(30.0));
        assert_eq!(cap.stop_reason, CapacityStopReason::Converged);
        assert_eq!(cap.bottleneck, CapacityBottleneck::TargetSlo);
        assert_eq!(cap.policy_max_rps, Some(500));
        assert_eq!(cap.probes.len(), 8);
        assert_eq!(cap.probes[3].target_rps, 400.0);
        assert!(!cap.probes[3].passed);
        assert_eq!(cap.probes[3].failure_reasons, vec!["threshold failed"]);
        assert_eq!(cap.probes[0].duration_secs, 1.5);
        assert_eq!(cap.probes[0].dispatch_lag_p99_ms, 1.5);

        let json = serde_json::to_value(&cap).unwrap();
        assert_eq!(json["stop_reason"], "converged");
        assert_eq!(json["bottleneck"], "target_slo");
        let back: CapacityReport = serde_json::from_value(json).unwrap();
        assert_eq!(back, cap);
    }

    #[test]
    fn stop_reason_and_bottleneck_mappings_are_total() {
        use FindLimitStopReason as S;
        let pairs = [
            (S::Converged, CapacityStopReason::Converged),
            (S::MaxProbes, CapacityStopReason::MaxProbes),
            (S::MaxDuration, CapacityStopReason::MaxDuration),
            (S::PolicyCeiling, CapacityStopReason::PolicyCeiling),
            (S::SearchCeiling, CapacityStopReason::SearchCeiling),
            (S::FailedAtStart, CapacityStopReason::FailedAtStart),
            (S::Aborted, CapacityStopReason::Aborted),
        ];
        for (core, report) in pairs {
            assert_eq!(stop_reason(core), report);
        }
        assert_eq!(bottleneck(None), CapacityBottleneck::Unknown);
        assert_eq!(
            bottleneck(Some(FailureClass::GeneratorSaturation)),
            CapacityBottleneck::GeneratorSaturation
        );
        assert_eq!(
            bottleneck(Some(FailureClass::TargetSlo)),
            CapacityBottleneck::TargetSlo
        );
    }

    #[test]
    fn empty_outcome_reports_zero_capacity_and_no_knee() {
        let outcome = FindLimitOutcome {
            probes: vec![record(0, 10, 500.0, false)],
            max_sustainable_rps: None,
            best_probe: None,
            first_failing_rps: Some(10),
            stop_reason: FindLimitStopReason::FailedAtStart,
            bottleneck: Some(FailureClass::TargetSlo),
            policy_max_rps: None,
            rate_ceiling: 100,
            elapsed: Duration::from_secs(2),
        };
        let cap = build_capacity_report(&outcome);
        assert_eq!(cap.max_sustainable_rps, 0.0);
        assert_eq!(cap.knee_rps, None);
        assert_eq!(cap.stop_reason, CapacityStopReason::FailedAtStart);
    }
}

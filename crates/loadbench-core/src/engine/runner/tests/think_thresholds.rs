use std::collections::BTreeMap;
use std::sync::Mutex;
use std::time::Duration;

use super::super::metrics_rec::{dispatch_lag_p99_ms, record_dispatch_lag};
use super::super::schedule_util::build_phase_schedule;
use super::super::*;
use crate::config::{ExecutorKind, PhaseConfig};
use crate::engine::pacer::PhaseSchedule;
use crate::metrics::histogram::new_u64_aggregate;

#[test]
fn think_time_parses_all_distributions_and_samples_non_negative() {
    let mut rng = rand::rng();

    let fixed = ThinkTime::parse("50ms", "/think_time").unwrap();
    assert_eq!(fixed.sample(&mut rng), Duration::from_millis(50));

    let uniform = ThinkTime::parse("uniform(10ms, 30ms)", "/think_time").unwrap();
    for _ in 0..20 {
        let d = uniform.sample(&mut rng);
        assert!(d >= Duration::from_millis(10) && d <= Duration::from_millis(30));
    }

    let normal = ThinkTime::parse("normal(20ms, 5ms)", "/think_time").unwrap();
    for _ in 0..20 {
        let _ = normal.sample(&mut rng);
    }

    let exp = ThinkTime::parse("exponential(15ms)", "/think_time").unwrap();
    for _ in 0..20 {
        let _ = exp.sample(&mut rng);
    }

    assert!(ThinkTime::parse("uniform(50ms, 10ms)", "/think_time").is_err());
}

#[test]
fn evaluate_thresholds_honors_quantiles_scenarios_units_and_fails_closed() {
    let summary = RunSummary {
        http_reqs_total: 100,
        http_req_failed: 2,
        error_rate: 0.02,
        dropped_iterations: 0,
        policy_throttled_total: 1,
        p50_service_ms: 15.0,
        p95_service_ms: 120.0,
        p99_service_ms: 250.0,
        p95_co_ms: 180.0,
        ..Default::default()
    };

    // Summary-only mode honors p50/p95/p99, skips baseline_diff, and handles != and units.
    let (passed, outcomes) = evaluate_run_thresholds_detailed(
        &[
            "http_req_duration{quantile:p50}<20ms".to_string(),
            "http_req_duration{quantile:p99} <= 0.3s".to_string(),
            "http_req_failed <= 2%".to_string(),
            "dropped_iterations != 5".to_string(),
            "policy_throttled_total == 1".to_string(),
            "baseline_diff{metric:http_req_duration,quantile:p95} < +15%".to_string(),
        ],
        &summary,
    );
    assert!(passed, "expected pass, got outcomes: {outcomes:?}");
    assert_eq!(outcomes.len(), 5, "baseline_diff must be skipped");

    // p99 check fails when violated (not hardcoded to p95!).
    assert!(!evaluate_run_thresholds(
        &["http_req_duration{quantile:p99} < 200ms".to_string()],
        &summary
    ));

    // Fail closed on invalid syntax, unparseable RHS, unknown metric/op/quantile/unit.
    for bad in [
        "http_req_duration < not_a_number",
        "http_req_duration < 100zz",
        "http_req_duration ~= 100ms",
        "unknown_metric < 10",
        "http_req_duration{quantile:p42} < 100ms",
        "http_req_duration < 15%",
        "http_req_failed < 10ms",
        "dropped_iterations < 5s",
        "just_one_token",
    ] {
        let (ok, res) = evaluate_run_thresholds_detailed(&[bad.to_string()], &summary);
        assert!(!ok, "invalid expression '{bad}' must fail closed");
        assert!(!res[0].passed);
        assert!(res[0].message.is_some());
    }

    // Full histogram stats + per-scenario evaluation.
    let service_stats = LatencyStatsMs {
        samples: 100,
        min_ms: 2.5,
        mean_ms: 35.0,
        p50_ms: 15.0,
        p90_ms: 90.0,
        p95_ms: 120.0,
        p99_ms: 250.0,
        p999_ms: 400.0,
        max_ms: 500.0,
    };
    let mut scenarios = BTreeMap::new();
    scenarios.insert(
        "checkout".to_string(),
        ScenarioRunStats {
            http_reqs_total: 40,
            http_req_failed: 1,
            error_rate: 0.025,
            service_latency: LatencyStatsMs {
                samples: 40,
                min_ms: 5.0,
                mean_ms: 42.0,
                p50_ms: 30.0,
                p90_ms: 85.0,
                p95_ms: 110.0,
                p99_ms: 190.0,
                p999_ms: 210.0,
                max_ms: 220.0,
            },
            co_latency: LatencyStatsMs::default(),
        },
    );

    let (ok, sc_outcomes) = evaluate_thresholds_with_stats(
        &[
            "http_req_duration{quantile:min} >= 2000us".to_string(),
            "http_req_duration{quantile:mean} < 40ms".to_string(),
            "http_req_duration{quantile:p90} <= 90ms".to_string(),
            "http_req_duration{quantile:max} <= 500ms".to_string(),
            "http_req_duration{scenario:checkout,quantile:p99} < 200ms".to_string(),
            "http_req_failed{scenario:checkout} <= 3%".to_string(),
        ],
        &summary,
        &service_stats,
        None,
        Some(&scenarios),
    );
    assert!(ok, "unexpected failure: {sc_outcomes:?}");

    // Unknown scenario must fail closed.
    let (unknown_ok, _) = evaluate_thresholds_with_stats(
        &["http_req_duration{scenario:missing,quantile:p95} < 200ms".to_string()],
        &summary,
        &service_stats,
        None,
        Some(&scenarios),
    );
    assert!(!unknown_ok);
}

#[test]
fn ramping_vus_preserves_zero_start_and_end_vus() {
    let phase_zero_start = PhaseConfig {
        name: "ramp_up".to_string(),
        executor: ExecutorKind::RampingVus,
        rate: None,
        start_rate: None,
        end_rate: None,
        vus: None,
        start_vus: Some(0),
        end_vus: Some(10),
        duration: "5s".to_string(),
        max_in_flight: None,
        record_metrics: true,
    };
    let sched = build_phase_schedule(&phase_zero_start, 0, Some(4)).expect("schedule");
    assert_eq!(
        sched,
        PhaseSchedule::RampingVus {
            start_vus: 0,
            end_vus: 4,
            duration: Duration::from_secs(5),
        }
    );

    let phase_zero_end = PhaseConfig {
        name: "ramp_down".to_string(),
        executor: ExecutorKind::RampingVus,
        rate: None,
        start_rate: None,
        end_rate: None,
        vus: None,
        start_vus: Some(6),
        end_vus: Some(0),
        duration: "5s".to_string(),
        max_in_flight: None,
        record_metrics: true,
    };
    let sched_down = build_phase_schedule(&phase_zero_end, 1, None).expect("schedule");
    assert_eq!(
        sched_down,
        PhaseSchedule::RampingVus {
            start_vus: 6,
            end_vus: 0,
            duration: Duration::from_secs(5),
        }
    );

    // ConstantVus still enforces minimum of 1 VU.
    let constant_zero = PhaseConfig {
        name: "const".to_string(),
        executor: ExecutorKind::ConstantVus,
        rate: None,
        start_rate: None,
        end_rate: None,
        vus: Some(0),
        start_vus: None,
        end_vus: None,
        duration: "5s".to_string(),
        max_in_flight: None,
        record_metrics: true,
    };
    let const_sched = build_phase_schedule(&constant_zero, 2, None).expect("schedule");
    assert_eq!(
        const_sched,
        PhaseSchedule::ConstantVus {
            vus: 1,
            duration: Duration::from_secs(5),
        }
    );
}

#[test]
fn dispatch_lag_p99_aggregates_open_loop_iterations_only() {
    use crate::engine::pacer::{IterationClock, IterationContext};

    let ctx = |scheduled_lag_ms: Option<u64>| {
        let iter_start = std::time::Instant::now();
        let scheduled_at = scheduled_lag_ms.map(|ms| iter_start - Duration::from_millis(ms));
        IterationContext {
            vu_id: 0,
            iter_index: 0,
            scheduled_at,
            iter_start,
            clock: IterationClock::new(scheduled_at, iter_start),
        }
    };

    let hist = Mutex::new(new_u64_aggregate().expect("hist"));
    assert_eq!(dispatch_lag_p99_ms(&hist), 0.0);

    // Closed-loop iterations (no schedule) never contribute: p99 stays 0.0.
    for _ in 0..50 {
        record_dispatch_lag(&hist, &ctx(None), true);
    }
    assert_eq!(dispatch_lag_p99_ms(&hist), 0.0);

    // Non-recording (warm-up) phases are skipped as well.
    record_dispatch_lag(&hist, &ctx(Some(500)), false);
    assert_eq!(dispatch_lag_p99_ms(&hist), 0.0);

    // 98 iterations at 1 ms lag + 2 at 80 ms: p99 lands on the slow tail.
    for _ in 0..98 {
        record_dispatch_lag(&hist, &ctx(Some(1)), true);
    }
    for _ in 0..2 {
        record_dispatch_lag(&hist, &ctx(Some(80)), true);
    }
    let p99 = dispatch_lag_p99_ms(&hist);
    assert!((79.0..=81.0).contains(&p99), "p99={p99}");
}

#[test]
fn latency_stats_from_hist_handles_empty_and_populated_histograms() {
    let empty = new_u64_aggregate().expect("hist");
    let empty_stats = latency_stats_from_hist(&empty);
    assert_eq!(empty_stats, LatencyStatsMs::default());

    let mut h = new_u64_aggregate().expect("hist");
    for ms in [10u64, 20, 30, 40, 50, 60, 70, 80, 90, 100] {
        h.record(ms * 1_000).expect("record");
    }
    let stats = latency_stats_from_hist(&h);
    assert_eq!(stats.samples, 10);
    assert!((stats.min_ms - 10.0).abs() <= 0.1);
    assert!((stats.mean_ms - 55.0).abs() <= 0.5);
    assert!((stats.p90_ms - 90.0).abs() <= 1.0);
    assert!((stats.max_ms - 100.0).abs() <= 1.0);
}

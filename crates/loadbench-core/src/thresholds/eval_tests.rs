use std::collections::BTreeMap;
use std::time::{Duration, Instant};

use super::*;
use crate::config::AbortOnConfig;
use crate::thresholds::ExitCode;

#[test]
fn parses_and_evaluates_all_supported_metrics() {
    let exprs = vec![
        ThresholdExpr::parse("http_req_duration{scenario:checkout,quantile:p99} < 250ms").unwrap(),
        ThresholdExpr::parse("http_req_service_duration{quantile:p95} <= 180ms").unwrap(),
        ThresholdExpr::parse("iteration_co_duration{quantile:p99} < 1s").unwrap(),
        ThresholdExpr::parse("http_req_failed < 0.01").unwrap(),
        ThresholdExpr::parse("dropped_iterations == 0").unwrap(),
        ThresholdExpr::parse("policy_throttled_total <= 2").unwrap(),
        ThresholdExpr::parse("baseline_diff{metric:http_req_duration,quantile:p95} < +15%")
            .unwrap(),
    ];

    let mut tags = BTreeMap::new();
    tags.insert("scenario".to_string(), "checkout".to_string());

    let baseline = MetricsSnapshot {
        http_req_duration: vec![MetricSeries {
            tags: tags.clone(),
            p95_us: 100_000.0,
            p99_us: 200_000.0,
            ..Default::default()
        }],
        ..Default::default()
    };

    let snapshot = MetricsSnapshot {
        http_req_duration: vec![MetricSeries {
            tags,
            p95_us: 110_000.0, // +10% vs baseline (< +15%)
            p99_us: 240_000.0, // 240ms < 250ms
            ..Default::default()
        }],
        http_req_service_duration: vec![MetricSeries {
            p95_us: 180_000.0, // 180ms <= 180ms
            ..Default::default()
        }],
        iteration_co_duration: vec![MetricSeries {
            p99_us: 500_000.0, // 500ms < 1s
            ..Default::default()
        }],
        http_reqs_total: 1000,
        http_req_failed_total: 5, // 0.005 < 0.01
        dropped_iterations: 0,
        policy_throttled_total: 2,
        llm: None,
        baseline: Some(Box::new(baseline)),
    };

    let report = evaluate_thresholds(&exprs, &snapshot).unwrap();
    assert!(report.passed);
    assert_eq!(report.exit_code(false, false), ExitCode::Pass);
}

#[test]
fn abort_on_min_samples_does_not_trip_below_20_and_overrides_exit_1() {
    let cfg = AbortOnConfig {
        error_rate: 0.10,
        window: "10s".to_string(),
        min_samples: None, // defaults to 20
    };
    let mut eval = AbortOnEvaluator::from_config(&cfg).unwrap();
    let t0 = Instant::now();

    // 5 consecutive 500 responses (< 20 min_samples): must NOT trip.
    for i in 0..5 {
        let decision = eval.record(t0 + Duration::from_millis(i * 10), true);
        assert!(!decision.tripped);
        assert_eq!(decision.sample_count, i + 1);
    }

    // Add 14 successes (19 total, 5/19 = 26.3% > 10%, still < 20 min_samples).
    for i in 5..19 {
        let decision = eval.record(t0 + Duration::from_millis(i * 10), false);
        assert!(!decision.tripped);
    }

    // 20th sample pushes sample_count >= 20 with error_rate = 5/20 = 0.25 > 0.10 -> trips!
    let decision = eval.record(t0 + Duration::from_millis(200), false);
    assert!(decision.tripped);
    assert_eq!(decision.sample_count, 20);
    assert!((decision.error_rate - 0.25).abs() < 1e-9);

    // Exit code 2 overrides threshold failure exit code 1.
    assert_eq!(
        ExitCode::from_run_outcome(true, false, false),
        ExitCode::AbortOn
    );
    assert_eq!(ExitCode::AbortOn.as_u8(), 2);
    assert_eq!(
        ExitCode::from_run_outcome(false, false, false),
        ExitCode::ThresholdFail
    );
    assert_eq!(ExitCode::ThresholdFail.as_u8(), 1);
    assert_eq!(ExitCode::ConfigOrPolicyError.as_u8(), 3);
    assert_eq!(ExitCode::InternalOrClusterError.as_u8(), 4);
}

#[test]
fn abort_on_sliding_window_expires_old_errors() {
    let mut eval = AbortOnEvaluator::new(0.10, Duration::from_secs(10), 20);
    let t0 = Instant::now();

    // 5 errors at t0
    for i in 0..5 {
        assert!(!eval.record(t0 + Duration::from_millis(i), true).tripped);
    }
    // Advance past 10s window, then record 20 successes -> old errors pruned, 0% error rate.
    let t1 = t0 + Duration::from_secs(11);
    for i in 0..20 {
        let d = eval.record(t1 + Duration::from_millis(i), false);
        assert!(!d.tripped);
    }
    assert!(!eval.is_tripped());
}

#[test]
fn baseline_diff_regression_fails_with_exit_code_1() {
    let expr = ThresholdExpr::parse("baseline_diff{metric:http_req_duration,quantile:p95} < +15%")
        .unwrap();
    let baseline = MetricsSnapshot {
        http_req_duration: vec![MetricSeries {
            p95_us: 100_000.0,
            ..Default::default()
        }],
        ..Default::default()
    };
    let current = MetricsSnapshot {
        http_req_duration: vec![MetricSeries {
            p95_us: 120_000.0, // +20% >= +15%
            ..Default::default()
        }],
        baseline: Some(Box::new(baseline)),
        ..Default::default()
    };

    let report = evaluate_thresholds(&[expr], &current).unwrap();
    assert!(!report.passed);
    assert_eq!(report.exit_code(false, false), ExitCode::ThresholdFail);
}

fn llm_summary() -> crate::metrics::LlmTelemetrySummary {
    let ms = |v: f64| crate::engine::LatencyStatsMs {
        samples: 10,
        min_ms: v / 2.0,
        mean_ms: v,
        p50_ms: v,
        p90_ms: v,
        p95_ms: v * 1.5,
        p99_ms: v * 2.0,
        p999_ms: v * 2.0,
        max_ms: v * 2.0,
    };
    crate::metrics::LlmTelemetrySummary {
        calls: 10,
        rate_limited: 1,
        ttft: ms(200.0),
        itl: ms(20.0),
        tpot: ms(25.0),
        output_tokens_per_sec: 120.0,
        input_tokens_per_sec: 400.0,
        cached_tokens_per_sec: 50.0,
        tool_calls_total: 4,
        tool_calls_valid: 3,
        ..Default::default()
    }
}

#[test]
fn llm_thresholds_parse_and_evaluate_against_telemetry() {
    let snapshot = MetricsSnapshot {
        llm: Some(llm_summary()),
        ..Default::default()
    };
    let cases = [
        ("llm_ttft < 400ms", true, 300_000.0),
        ("llm_ttft{quantile:p50} < 150ms", false, 200_000.0),
        ("llm_itl{quantile:p99} <= 40", true, 40_000.0),
        ("llm_tpot{quantile:mean} < 30ms", true, 25_000.0),
        ("llm_tokens_per_sec > 100", true, 120.0),
        ("llm_tokens_per_sec{type:input} >= 500", false, 400.0),
        ("llm_tokens_per_sec{type:cached} > 10", true, 50.0),
        ("llm_tool_call_valid_rate >= 0.75", true, 0.75),
        ("llm_tool_call_valid_rate > 90%", false, 75.0),
        ("llm_rate_limited == 0", false, 1.0),
    ];
    for (raw, passed, actual) in cases {
        let expr = ThresholdExpr::parse(raw).unwrap();
        assert!(expr.metric.is_llm(), "{raw}");
        let report = evaluate_thresholds(&[expr], &snapshot).unwrap();
        assert_eq!(report.passed, passed, "{raw}");
        assert!(
            (report.results[0].actual - actual).abs() < 1e-6,
            "{raw}: {}",
            report.results[0].actual
        );
    }
    assert!(ThresholdMetric::LlmTpot.is_duration());
    assert!(!ThresholdMetric::LlmTokensPerSec.is_duration());
    assert_eq!(
        ThresholdMetric::parse("llm_tool_call_valid_rate")
            .unwrap()
            .as_str(),
        "llm_tool_call_valid_rate"
    );
}

#[test]
fn llm_thresholds_fail_closed_on_missing_data_tags_and_units() {
    let empty = MetricsSnapshot::default();
    for raw in [
        "llm_ttft < 1s",
        "llm_tokens_per_sec > 1",
        "llm_tool_call_valid_rate > 0.9",
    ] {
        let expr = ThresholdExpr::parse(raw).unwrap();
        assert!(
            matches!(
                evaluate_thresholds(&[expr], &empty),
                Err(ThresholdEvalError::Llm(_))
            ),
            "{raw}"
        );
    }
    // A counter with no LLM calls is simply zero.
    let expr = ThresholdExpr::parse("llm_rate_limited == 0").unwrap();
    assert!(evaluate_thresholds(&[expr], &empty).unwrap().passed);

    let mut no_tpot = llm_summary();
    no_tpot.tpot = crate::engine::LatencyStatsMs::default();
    no_tpot.tool_calls_total = 0;
    no_tpot.tool_calls_valid = 0;
    let snap = MetricsSnapshot {
        llm: Some(no_tpot),
        ..Default::default()
    };
    for raw in [
        "llm_tpot < 1s",
        "llm_tool_call_valid_rate > 0.9",
        "llm_ttft{scenario:x} < 1s",
        "llm_ttft{quantile:p42} < 1s",
        "llm_ttft < 5%",
        "llm_tokens_per_sec{type:weird} > 1",
        "llm_tokens_per_sec > 10ms",
        "llm_rate_limited{type:x} == 0",
    ] {
        let expr = ThresholdExpr::parse(raw).unwrap();
        let err = evaluate_llm_threshold(&expr, snap.llm.as_ref()).unwrap_err();
        assert!(!err.is_empty(), "{raw}");
    }
}

#[test]
fn baseline_diff_supports_llm_metrics() {
    let mut base = llm_summary();
    base.ttft.p95_ms = 100.0;
    let mut curr = llm_summary();
    curr.ttft.p95_ms = 130.0;
    let current = MetricsSnapshot {
        llm: Some(curr),
        baseline: Some(Box::new(MetricsSnapshot {
            llm: Some(base),
            ..Default::default()
        })),
        ..Default::default()
    };
    let expr = ThresholdExpr::parse("baseline_diff{metric:llm_ttft,quantile:p95} < +15%").unwrap();
    let report = evaluate_thresholds(&[expr], &current).unwrap();
    assert!(!report.passed);
    assert!((report.results[0].actual - 30.0).abs() < 1e-6);
}

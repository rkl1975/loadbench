use std::collections::BTreeMap;

use super::*;
use crate::SCHEMA_VERSION;
use crate::json::{
    EnvironmentFingerprint, GeneratorHealth, LatencyStats, RepeatRunSample, RunSummary,
};

fn lat(p95: f64) -> LatencyStats {
    LatencyStats {
        samples: 100,
        p50: p95 * 0.5,
        p95,
        p99: p95 * 1.2,
        ..Default::default()
    }
}

fn report(id: &str, p95s: &[f64]) -> RunReport {
    RunReport {
        schema_version: SCHEMA_VERSION.to_string(),
        run_id: id.to_string(),
        timestamp: "2026-11-27T23:00:00Z".to_string(),
        target: "https://api.example.com".to_string(),
        duration_secs: 10.0,
        environment: EnvironmentFingerprint::default(),
        generator_health: GeneratorHealth::default(),
        summary: RunSummary {
            http_reqs_total: 100,
            http_req_failed: 0,
            error_rate: 0.0,
            rps: 10.0,
            iterations_total: 100,
            retries_total: 0,
            http_req_duration_ms: lat(p95s.first().copied().unwrap_or(0.0)),
            metrics: BTreeMap::new(),
            ..Default::default()
        },
        thresholds: vec![],
        errors: vec![],
        series: vec![],
        repeat_runs: if p95s.len() > 1 {
            p95s.iter()
                .enumerate()
                .map(|(i, v)| RepeatRunSample {
                    run_index: i,
                    http_req_duration_ms: lat(*v),
                    metrics: BTreeMap::new(),
                    error_rate: None,
                    http_reqs_total: None,
                })
                .collect()
        } else {
            vec![]
        },
        capacity: None,
    }
}

fn base_window() -> Vec<RunReport> {
    vec![
        report("b1", &[100.0, 102.0, 98.0, 101.0, 99.0]),
        report("b2", &[103.0, 97.0, 100.5, 99.5, 101.5]),
    ]
}

#[test]
fn clear_regression_exits_1() {
    let cur = vec![report("c1", &[130.0, 128.0, 133.0, 131.0, 129.0])];
    let r = compare_runs(&base_window(), &cur, &CompareOptions::default());
    assert_eq!(r.verdict, CompareVerdict::Regression, "{r:?}");
    assert_eq!(r.exit_code(), 1);
    assert_eq!(r.results[0].status, HypothesisStatus::Regression);
    assert!(r.results[0].effect_pct.unwrap() > 25.0);
    assert!(r.results[0].adjusted_p.unwrap() < 0.05);
}

fn with_error_rates(mut r: RunReport, rates: &[f64]) -> RunReport {
    r.repeat_runs = rates
        .iter()
        .enumerate()
        .map(|(i, e)| RepeatRunSample {
            run_index: i,
            http_req_duration_ms: lat(100.0),
            metrics: BTreeMap::new(),
            error_rate: Some(*e),
            http_reqs_total: None,
        })
        .collect();
    r
}

fn error_rate_options(test: CompareTest) -> CompareOptions {
    CompareOptions {
        metrics: vec!["error_rate".to_string()],
        test,
        ..Default::default()
    }
}

#[test]
fn error_rate_regression_from_repeat_runs_is_detected() {
    let base = vec![
        with_error_rates(report("b1", &[100.0]), &[0.0, 0.0, 0.0]),
        with_error_rates(report("b2", &[100.0]), &[0.0, 0.0, 0.0]),
    ];
    let cur = vec![with_error_rates(
        report("c1", &[100.0]),
        &[0.5, 0.5, 0.5, 0.5, 0.5],
    )];
    assert_eq!(run_samples(&cur[0], "error_rate", "value").len(), 5);
    for test in [CompareTest::MannWhitney, CompareTest::Welch] {
        let r = compare_runs(&base, &cur, &error_rate_options(test));
        assert_eq!(r.verdict, CompareVerdict::Regression, "{test:?}: {r:?}");
        assert_eq!(r.exit_code(), 1);
    }
}

#[test]
fn constant_equal_groups_pass_under_welch() {
    let base = vec![with_error_rates(report("b1", &[100.0]), &[0.0, 0.0, 0.0])];
    let cur = vec![with_error_rates(report("c1", &[100.0]), &[0.0, 0.0, 0.0])];
    let r = compare_runs(&base, &cur, &error_rate_options(CompareTest::Welch));
    assert_eq!(r.verdict, CompareVerdict::Pass, "{r:?}");
}

#[test]
fn pre_v07_reports_without_per_run_error_rate_use_summary() {
    let mut r = report("old", &[100.0, 101.0, 99.0]);
    r.summary.error_rate = 0.25;
    assert_eq!(run_samples(&r, "error_rate", "value"), vec![0.25]);
    let json = serde_json::to_string(&r).unwrap();
    assert!(!json.contains("\"error_rate\":null"));
    let back: RunReport = serde_json::from_str(&json).unwrap();
    assert!(back.repeat_runs.iter().all(|s| s.error_rate.is_none()));
}

#[test]
fn welch_regression_also_detected() {
    let cur = vec![report("c1", &[130.0, 128.0, 133.0, 131.0, 129.0])];
    let opts = CompareOptions {
        test: CompareTest::Welch,
        ..Default::default()
    };
    let r = compare_runs(&base_window(), &cur, &opts);
    assert_eq!(r.exit_code(), 1);
}

#[test]
fn no_regression_exits_0_pass() {
    let cur = vec![report("c1", &[100.5, 99.0, 101.0, 100.0, 102.0])];
    let r = compare_runs(&base_window(), &cur, &CompareOptions::default());
    assert_eq!(r.verdict, CompareVerdict::Pass, "{r:?}");
    assert_eq!(r.exit_code(), 0);
}

#[test]
fn significant_but_small_effect_is_not_a_regression() {
    let cur = vec![report("c1", &[102.5, 103.0, 102.0, 103.5, 102.8])];
    let r = compare_runs(&base_window(), &cur, &CompareOptions::default());
    assert_eq!(r.exit_code(), 0);
    assert_ne!(r.results[0].status, HypothesisStatus::Regression);
}

#[test]
fn improvement_is_not_a_regression() {
    let cur = vec![report("c1", &[70.0, 71.0, 69.0, 72.0, 70.5])];
    let r = compare_runs(&base_window(), &cur, &CompareOptions::default());
    assert_eq!(r.results[0].status, HypothesisStatus::Improvement);
    assert_eq!(r.exit_code(), 0);
}

#[test]
fn too_few_samples_is_inconclusive_exit_0() {
    let base = vec![report("b1", &[100.0]), report("b2", &[101.0])];
    let cur = vec![report("c1", &[200.0])];
    let r = compare_runs(&base, &cur, &CompareOptions::default());
    assert_eq!(r.verdict, CompareVerdict::Inconclusive);
    assert_eq!(r.exit_code(), 0);
    let w = r.inconclusive_warnings();
    assert_eq!(w.len(), 1);
    assert!(w[0].contains("inconclusive"));
}

#[test]
fn min_samples_three_vs_three_lacks_power_for_mann_whitney() {
    let base = vec![report("b", &[100.0, 101.0, 99.0])];
    let cur = vec![report("c", &[200.0, 201.0, 199.0])];
    let r = compare_runs(&base, &cur, &CompareOptions::default());
    assert_eq!(r.verdict, CompareVerdict::Inconclusive);
    assert!(r.results[0].reason.as_deref().unwrap().contains("power"));
}

#[test]
fn zero_variance_welch_is_decided_deterministically() {
    let opts = CompareOptions {
        test: CompareTest::Welch,
        ..Default::default()
    };
    let base = vec![report("b", &[100.0, 100.0, 100.0, 100.0])];
    let same = vec![report("c", &[100.0, 100.0, 100.0, 100.0])];
    let r = compare_runs(&base, &same, &opts);
    assert_eq!(r.verdict, CompareVerdict::Pass, "{r:?}");
    assert_eq!(r.results[0].raw_p, Some(1.0));

    let slower = vec![report("c", &[150.0, 150.0, 150.0, 150.0])];
    let r = compare_runs(&base, &slower, &opts);
    assert_eq!(r.verdict, CompareVerdict::Regression, "{r:?}");
    assert_eq!(r.results[0].raw_p, Some(0.0));
}

#[test]
fn holm_correction_applies_across_hypotheses() {
    // p50 and p95 and p99 are all regressed; with three hypotheses all still reject.
    let cur = vec![report("c1", &[130.0, 128.0, 133.0, 131.0, 129.0])];
    let opts = CompareOptions {
        quantiles: vec!["p50".into(), "p95".into(), "p99".into()],
        ..Default::default()
    };
    let r = compare_runs(&base_window(), &cur, &opts);
    assert_eq!(r.results.len(), 3);
    assert!(
        r.results
            .iter()
            .all(|h| h.adjusted_p.unwrap() >= h.raw_p.unwrap())
    );
    assert_eq!(r.exit_code(), 1);
}

#[test]
fn mad_trim_discards_outlier_samples() {
    let mut vals = vec![100.0, 101.0, 99.0, 100.5, 99.5, 100.2];
    vals.push(5000.0);
    let base = vec![report("b", &vals)];
    let cur = vec![report("c", &[100.0, 100.4, 99.8, 100.1, 99.9, 100.3])];
    let r = compare_runs(&base, &cur, &CompareOptions::default());
    assert_eq!(r.results[0].baseline_outliers_removed, 1);
    assert_eq!(r.exit_code(), 0);
}

#[test]
fn summary_value_used_when_no_repeat_runs_and_scrub_round_trips() {
    let a = report("only", &[50.0]);
    assert_eq!(run_samples(&a, "http_req_duration", "p95"), vec![50.0]);
    assert!(run_samples(&a, "nope", "p95").is_empty());
    let r = compare_runs(&[a], &[], &CompareOptions::default());
    let json = r.to_json_string(&Redactor::new()).unwrap();
    let back: CompareReport = serde_json::from_str(&json).unwrap();
    assert_eq!(back.verdict, CompareVerdict::Inconclusive);
}

#[test]
fn parse_test_names() {
    assert_eq!(CompareTest::parse("welch").unwrap(), CompareTest::Welch);
    assert_eq!(
        CompareTest::parse("Mann-Whitney").unwrap(),
        CompareTest::MannWhitney
    );
    assert!(CompareTest::parse("x").is_err());
}

#[test]
fn adjusted_p_equal_to_alpha_rejects_consistently_with_holm_bonferroni() {
    // 3 vs 4 separated samples produce exact two-sided Mann-Whitney p = 2 / C(7, 3) = 2 / 35.
    let alpha = 2.0 / 35.0;
    let base = vec![report("b", &[10.0, 11.0, 12.0])];
    let cur = vec![report("c", &[100.0, 101.0, 102.0, 103.0])];
    let opts = CompareOptions {
        alpha,
        min_samples: 3,
        ..Default::default()
    };
    let r = compare_runs(&base, &cur, &opts);
    assert_eq!(r.results[0].adjusted_p, Some(alpha));
    assert_eq!(r.results[0].status, HypothesisStatus::Regression);
    assert_eq!(r.verdict, CompareVerdict::Regression);
}

#[test]
fn zero_sample_repeats_return_empty_and_inconclusive_without_summary_fallback() {
    let mut r = report("empty-lat", &[55.0]);
    r.repeat_runs = (0..3)
        .map(|i| RepeatRunSample {
            run_index: i,
            http_req_duration_ms: LatencyStats::default(),
            metrics: BTreeMap::new(),
            error_rate: Some(0.0),
            http_reqs_total: Some(0),
        })
        .collect();
    assert!(run_samples(&r, "http_req_duration", "p95").is_empty());
    assert!(run_samples(&r, "error_rate", "value").is_empty());

    let mut empty_summary = report("empty-summary", &[]);
    empty_summary.summary.http_req_duration_ms = LatencyStats::default();
    assert!(run_samples(&empty_summary, "http_req_duration", "p95").is_empty());

    let cmp = compare_runs(&base_window(), &[r], &CompareOptions::default());
    assert_eq!(cmp.verdict, CompareVerdict::Inconclusive);
    assert!(
        cmp.results
            .iter()
            .all(|h| h.status == HypothesisStatus::Inconclusive)
    );
}

#[test]
fn positive_sample_zero_latency_is_preserved() {
    let mut r = report("zero-lat", &[0.0]);
    r.repeat_runs = (0..3)
        .map(|i| RepeatRunSample {
            run_index: i,
            http_req_duration_ms: LatencyStats {
                samples: 10,
                p95: 0.0,
                ..Default::default()
            },
            metrics: BTreeMap::new(),
            error_rate: Some(0.0),
            http_reqs_total: Some(10),
        })
        .collect();
    assert_eq!(
        run_samples(&r, "http_req_duration", "p95"),
        vec![0.0, 0.0, 0.0]
    );
}

#[test]
fn transport_error_repeat_keeps_error_rate_while_zero_request_repeat_excluded() {
    let mut r = report("transport-err", &[100.0]);
    r.repeat_runs = vec![
        RepeatRunSample {
            run_index: 0,
            http_req_duration_ms: LatencyStats::default(),
            metrics: BTreeMap::new(),
            error_rate: Some(1.0),
            http_reqs_total: Some(50),
        },
        RepeatRunSample {
            run_index: 1,
            http_req_duration_ms: LatencyStats::default(),
            metrics: BTreeMap::new(),
            error_rate: Some(0.0),
            http_reqs_total: Some(0),
        },
    ];
    assert_eq!(run_samples(&r, "error_rate", "value"), vec![1.0]);
    assert!(run_samples(&r, "http_req_duration", "p95").is_empty());

    // Legacy v1.0 JSON without http_reqs_total deserializes to None and keeps error_rate.
    let legacy_json = r#"{"run_index":0,"http_req_duration_ms":{"samples":0,"min":0.0,"mean":0.0,"p50":0.0,"p90":0.0,"p95":0.0,"p99":0.0,"max":0.0},"error_rate":0.75}"#;
    let legacy: RepeatRunSample = serde_json::from_str(legacy_json).unwrap();
    assert_eq!(legacy.http_reqs_total, None);
    r.repeat_runs = vec![legacy];
    assert_eq!(run_samples(&r, "error_rate", "value"), vec![0.75]);
}

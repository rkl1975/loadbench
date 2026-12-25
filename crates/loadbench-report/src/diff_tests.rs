use std::collections::BTreeMap;

use super::*;
use crate::SCHEMA_VERSION;
use crate::json::{GeneratorHealth, LatencyStats, RepeatRunSample, RunSummary};

fn make_report(run_id: &str, p95: f64, samples: u64, cpu_pct: f64, dropped: u64) -> RunReport {
    RunReport {
        schema_version: SCHEMA_VERSION.to_string(),
        run_id: run_id.to_string(),
        timestamp: "2026-11-27T23:00:00Z".to_string(),
        target: "https://api.example.com".to_string(),
        duration_secs: 60.0,
        environment: EnvironmentFingerprint {
            os: "linux".to_string(),
            arch: "x86_64".to_string(),
            cpu_cores: 8,
            loadbench_version: "0.1.0".to_string(),
            ..Default::default()
        },
        generator_health: GeneratorHealth {
            worker_cpu_pct: cpu_pct,
            dropped_iterations: dropped,
            ..Default::default()
        },
        summary: RunSummary {
            http_reqs_total: samples,
            http_req_failed: 0,
            error_rate: 0.0,
            rps: 100.0,
            iterations_total: samples,
            retries_total: 0,
            http_req_duration_ms: LatencyStats {
                samples,
                min: 5.0,
                mean: 25.0,
                p50: 20.0,
                p90: 40.0,
                p95,
                p99: p95 * 1.5,
                max: p95 * 2.0,
            },
            metrics: BTreeMap::new(),
            ..Default::default()
        },
        thresholds: vec![],
        errors: vec![],
        series: vec![],
        repeat_runs: vec![],
        capacity: None,
    }
}

#[test]
fn regression_over_threshold_with_sufficient_samples_fails_with_exit_1() {
    let baseline = make_report("base", 100.0, 200, 40.0, 0);
    let current = make_report("curr", 122.0, 250, 45.0, 0);

    let opts = DiffOptions {
        thresholds: vec!["baseline_diff{metric:http_req_duration,quantile:p95} < +15%".into()],
        ..Default::default()
    };

    let diff = diff_reports(&baseline, &current, &opts).unwrap();
    assert!(!diff.passed);
    assert_eq!(diff.exit_code(), 1);
    assert_eq!(diff.threshold_results.len(), 1);
    assert!(!diff.threshold_results[0].passed);
    assert!(!diff.threshold_results[0].skipped);
    assert!((diff.threshold_results[0].delta_pct - 22.0).abs() < 1e-6);
}

#[test]
fn min_samples_guard_skips_threshold_when_samples_below_100() {
    let baseline = make_report("base", 100.0, 150, 40.0, 0);
    let current = make_report("curr", 150.0, 50, 40.0, 0);

    let opts = DiffOptions {
        thresholds: vec!["baseline_diff{metric:http_req_duration,quantile:p95} < +15%".into()],
        ..Default::default()
    };

    let diff = diff_reports(&baseline, &current, &opts).unwrap();
    assert!(diff.passed);
    assert_eq!(diff.exit_code(), 0);
    assert!(diff.threshold_results[0].skipped);
}

#[test]
fn generator_health_and_env_mismatch_warnings_are_emitted() {
    let baseline = make_report("base", 100.0, 200, 40.0, 0);
    let mut current = make_report("curr", 105.0, 200, 91.5, 4);
    current.environment.cpu_cores = 16;

    let diff = diff_reports(&baseline, &current, &DiffOptions::default()).unwrap();
    assert_eq!(diff.env_mismatches.len(), 1);
    assert_eq!(diff.env_mismatches[0].field, "cpu_cores");
    assert_eq!(diff.health_warnings.len(), 2);
    assert!(diff.health_warnings[0].contains("91.5%"));
    assert!(diff.health_warnings[1].contains("dropped_iterations=4"));
}

#[test]
fn bootstrap_ci_computed_from_repeat_runs() {
    let mut baseline = make_report("base", 100.0, 200, 30.0, 0);
    let mut current = make_report("curr", 120.0, 200, 30.0, 0);

    baseline.repeat_runs = [98.0, 100.0, 102.0]
        .into_iter()
        .enumerate()
        .map(|(i, p95)| RepeatRunSample {
            run_index: i,
            http_req_duration_ms: LatencyStats {
                samples: 200,
                p95,
                ..Default::default()
            },
            metrics: BTreeMap::new(),
            error_rate: None,
            http_reqs_total: Some(200),
        })
        .collect();

    current.repeat_runs = [118.0, 120.0, 122.0]
        .into_iter()
        .enumerate()
        .map(|(i, p95)| RepeatRunSample {
            run_index: i,
            http_req_duration_ms: LatencyStats {
                samples: 200,
                p95,
                ..Default::default()
            },
            metrics: BTreeMap::new(),
            error_rate: None,
            http_reqs_total: Some(200),
        })
        .collect();

    let opts = DiffOptions {
        thresholds: vec!["baseline_diff{metric:http_req_duration,quantile:p95} < +15%".into()],
        ..Default::default()
    };

    let diff = diff_reports(&baseline, &current, &opts).unwrap();
    let ci = diff.comparisons[0].bootstrap_ci.as_ref().unwrap();
    assert!(ci.lower_pct > 10.0 && ci.upper_pct < 30.0);
    assert!(ci.lower_pct <= ci.upper_pct);
}

#[test]
fn repeat_values_for_excludes_zero_sample_entries() {
    let mut report = make_report("rep", 100.0, 200, 30.0, 0);
    report.repeat_runs = vec![
        RepeatRunSample {
            run_index: 0,
            http_req_duration_ms: LatencyStats::default(),
            metrics: BTreeMap::new(),
            error_rate: None,
            http_reqs_total: Some(0),
        },
        RepeatRunSample {
            run_index: 1,
            http_req_duration_ms: LatencyStats {
                samples: 50,
                p95: 99.0,
                ..Default::default()
            },
            metrics: BTreeMap::new(),
            error_rate: None,
            http_reqs_total: Some(50),
        },
        RepeatRunSample {
            run_index: 2,
            http_req_duration_ms: LatencyStats {
                samples: 50,
                p95: 0.0,
                ..Default::default()
            },
            metrics: BTreeMap::new(),
            error_rate: None,
            http_reqs_total: Some(50),
        },
    ];
    assert_eq!(
        repeat_values_for(&report, "http_req_duration", "p95"),
        vec![99.0, 0.0]
    );
}

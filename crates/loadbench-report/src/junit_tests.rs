use std::collections::BTreeMap;

use super::*;
use crate::SCHEMA_VERSION;
use crate::json::{
    EnvironmentFingerprint, GeneratorHealth, LatencyStats, RunSummary, ThresholdOutcome,
};

#[test]
fn junit_xml_escapes_and_scrubs_failures() {
    let redactor = Redactor::new();
    redactor.add_global_secret("top_secret_val");

    let report = RunReport {
        schema_version: SCHEMA_VERSION.to_string(),
        run_id: "run<1>&2".to_string(),
        timestamp: "2026-11-27T23:00:00Z".to_string(),
        target: "https://api.example.com".to_string(),
        duration_secs: 12.5,
        environment: EnvironmentFingerprint::default(),
        generator_health: GeneratorHealth {
            worker_cpu_pct: 91.0,
            dropped_iterations: 3,
            ..Default::default()
        },
        summary: RunSummary {
            http_reqs_total: 200,
            http_req_failed: 5,
            error_rate: 0.025,
            rps: 16.0,
            http_req_duration_ms: LatencyStats::default(),
            iterations_total: 200,
            retries_total: 0,
            metrics: BTreeMap::new(),
            ..Default::default()
        },
        thresholds: vec![ThresholdOutcome {
            expression: "http_req_duration{p95} < 50ms".to_string(),
            passed: false,
            actual: Some("75ms (secret=top_secret_val)".to_string()),
            message: Some("p95 exceeded 50ms".to_string()),
        }],
        errors: vec![],
        series: vec![],
        repeat_runs: vec![],
        capacity: None,
    };

    let xml = report_to_junit_xml(&report, &redactor);
    assert!(xml.contains("failures=\"1\""));
    assert!(xml.contains("run&lt;1&gt;&amp;2"));
    assert!(!xml.contains("top_secret_val"));
    assert!(xml.contains("[REDACTED]"));
    assert!(xml.contains("worker_cpu_pct=91.0%"));
    assert!(xml.contains("dropped_iterations=3"));
}

fn regression_report() -> crate::compare::CompareReport {
    use crate::compare::*;
    CompareReport {
        verdict: CompareVerdict::Regression,
        test: CompareTest::MannWhitney,
        alpha: 0.05,
        min_effect_pct: 5.0,
        min_samples: 3,
        mad_threshold: 3.5,
        baseline_run_ids: vec!["b1".into()],
        current_run_ids: vec!["c1".into()],
        results: vec![
            HypothesisResult {
                metric: "http_req_duration".into(),
                quantile: "p95".into(),
                status: HypothesisStatus::Regression,
                baseline_samples: 5,
                current_samples: 5,
                baseline_outliers_removed: 0,
                current_outliers_removed: 0,
                baseline_median: Some(100.0),
                current_median: Some(130.0),
                effect_pct: Some(30.0),
                raw_p: Some(0.008),
                adjusted_p: Some(0.008),
                reason: None,
            },
            HypothesisResult {
                metric: "http_req_duration".into(),
                quantile: "p99".into(),
                status: HypothesisStatus::Inconclusive,
                baseline_samples: 1,
                current_samples: 5,
                baseline_outliers_removed: 0,
                current_outliers_removed: 0,
                baseline_median: Some(1.0),
                current_median: Some(2.0),
                effect_pct: Some(100.0),
                raw_p: None,
                adjusted_p: None,
                reason: Some("not enough samples".into()),
            },
        ],
    }
}

#[test]
fn junit_compare_marks_regression_failure_and_inconclusive_skipped() {
    let xml = compare_to_junit_xml(&regression_report(), &Redactor::new());
    assert!(xml.contains("failures=\"1\""));
    assert!(xml.contains("<failure"));
    assert!(xml.contains("<skipped message=\"inconclusive:"));
}

use std::collections::BTreeMap;

use super::*;
use crate::SCHEMA_VERSION;
use crate::diff::{DiffOptions, diff_reports};
use crate::json::{EnvironmentFingerprint, GeneratorHealth, LatencyStats, RunSummary};

#[test]
fn markdown_diff_summary_highlights_22pct_regression_and_health_warning() {
    let redactor = Redactor::new();
    let make = |id: &str, p95: f64, cpu: f64| RunReport {
        schema_version: SCHEMA_VERSION.to_string(),
        run_id: id.to_string(),
        timestamp: "2026-11-27T23:00:00Z".to_string(),
        target: "https://api.example.com".to_string(),
        duration_secs: 60.0,
        environment: EnvironmentFingerprint::default(),
        generator_health: GeneratorHealth {
            worker_cpu_pct: cpu,
            dropped_iterations: 0,
            ..Default::default()
        },
        summary: RunSummary {
            http_reqs_total: 200,
            http_req_failed: 0,
            error_rate: 0.0,
            rps: 100.0,
            iterations_total: 200,
            retries_total: 0,
            http_req_duration_ms: LatencyStats {
                samples: 200,
                p95,
                ..Default::default()
            },
            metrics: BTreeMap::new(),
            ..Default::default()
        },
        thresholds: vec![],
        errors: vec![],
        series: vec![],
        repeat_runs: vec![],
        capacity: None,
    };

    let baseline = make("base", 100.0, 40.0);
    let current = make("curr", 122.0, 90.0);
    let opts = DiffOptions {
        thresholds: vec!["baseline_diff{metric:http_req_duration,quantile:p95} < +15%".into()],
        ..Default::default()
    };

    let diff = diff_reports(&baseline, &current, &opts).unwrap();
    let md = render_diff_summary(&diff, &redactor);
    assert!(md.contains("FAIL"));
    assert!(md.contains("+22.0%"));
    assert!(md.contains("worker_cpu_pct=90.0%"));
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
fn markdown_compare_summary_flags_regression_and_inconclusive() {
    let md = render_compare_summary(&regression_report(), &Redactor::new());
    assert!(md.contains("REGRESSION"));
    assert!(md.contains("**FAIL**"));
    assert!(md.contains("+30.0%"));
    assert!(md.contains("inconclusive: http_req_duration p99"));
}

fn base_run_report() -> RunReport {
    RunReport {
        schema_version: SCHEMA_VERSION.to_string(),
        run_id: "run-md-cost".to_string(),
        timestamp: "2026-12-04T00:00:00Z".to_string(),
        target: "https://api.example.com".to_string(),
        duration_secs: 10.0,
        environment: EnvironmentFingerprint::default(),
        generator_health: GeneratorHealth::default(),
        summary: RunSummary {
            http_reqs_total: 10,
            http_req_failed: 0,
            error_rate: 0.0,
            rps: 1.0,
            iterations_total: 10,
            retries_total: 0,
            http_req_duration_ms: LatencyStats {
                samples: 10,
                min: 5.0,
                mean: 10.0,
                p50: 10.0,
                p90: 15.0,
                p95: 18.0,
                p99: 20.0,
                max: 20.0,
            },
            metrics: BTreeMap::new(),
            llm_cost: None,
        },
        thresholds: vec![],
        errors: vec![],
        series: vec![],
        repeat_runs: vec![],
        capacity: None,
    }
}

#[test]
fn markdown_run_summary_omits_llm_cost_when_none() {
    let report = base_run_report();
    let md = render_run_summary(&report, &Redactor::new());
    assert!(!md.contains("### LLM Cost"));
    assert!(!md.contains("Estimated Spend"));
}

#[test]
fn markdown_run_summary_renders_llm_cost_capped_exhausted_and_uncapped() {
    use loadbench_core::safety::LlmCostSummary;

    let mut capped = base_run_report();
    capped.summary.llm_cost = Some(LlmCostSummary {
        estimated_cost_nano_usd: 123_456,
        estimated_cost_usd: 0.000_123_456,
        max_estimated_cost_nano_usd: Some(200_000),
        max_estimated_cost_usd: Some(0.000_200),
        reserved_nano_usd: 5_000,
        calls_settled: 4,
        reservations_denied: 2,
        budget_exhausted: true,
    });
    let md_capped = render_run_summary(&capped, &Redactor::new());
    assert!(md_capped.contains("### LLM Cost"));
    assert!(md_capped.contains("> [!WARNING]"));
    assert!(md_capped.contains("exhausted"));
    assert!(md_capped.contains("$0.000123 (123456 nano-USD)"));
    assert!(md_capped.contains("$0.000200 (200000 nano-USD)"));
    assert!(md_capped.contains("| Calls Settled | 4 |"));
    assert!(md_capped.contains("| Reservations Denied | 2 |"));
    assert!(md_capped.contains("| Outstanding Reserved | 5000 nano-USD |"));
    assert!(md_capped.contains("| Budget Exhausted | true |"));

    let mut uncapped = base_run_report();
    uncapped.summary.llm_cost = Some(LlmCostSummary {
        estimated_cost_nano_usd: 42_000,
        estimated_cost_usd: 0.000_042,
        max_estimated_cost_nano_usd: None,
        max_estimated_cost_usd: None,
        reserved_nano_usd: 0,
        calls_settled: 3,
        reservations_denied: 0,
        budget_exhausted: false,
    });
    let md_uncapped = render_run_summary(&uncapped, &Redactor::new());
    assert!(md_uncapped.contains("### LLM Cost"));
    assert!(!md_uncapped.contains("> [!WARNING]"));
    assert!(md_uncapped.contains("$0.000042 (42000 nano-USD)"));
    assert!(md_uncapped.contains("| Cost Cap | none |"));
    assert!(md_uncapped.contains("| Calls Settled | 3 |"));
    assert!(md_uncapped.contains("| Reservations Denied | 0 |"));
    assert!(md_uncapped.contains("| Outstanding Reserved | 0 nano-USD |"));
    assert!(md_uncapped.contains("| Budget Exhausted | false |"));
}

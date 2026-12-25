use std::collections::BTreeMap;

use loadbench_core::safety::Redactor;

use super::*;
use crate::diff::{DiffOptions, diff_reports};
use crate::json::{
    EnvironmentFingerprint, ErrorSample, GeneratorHealth, MetricSummary, RunSummary,
    ThresholdOutcome, TimeSeriesBucket,
};

fn sample_report() -> RunReport {
    RunReport {
        schema_version: crate::SCHEMA_VERSION.to_string(),
        run_id: "run-html-1".to_string(),
        timestamp: "2026-11-27T23:00:00Z".to_string(),
        target: "https://api.example.com/v1?token=secret_tok_999".to_string(),
        duration_secs: 30.0,
        environment: EnvironmentFingerprint::capture(),
        generator_health: GeneratorHealth {
            worker_cpu_pct: 91.5,
            dropped_iterations: 3,
            policy_throttled_total: 1,
            histogram_overflow_count: 0,
            dispatch_lag_p99_ms: 0.0,
        },
        summary: RunSummary {
            http_reqs_total: 500,
            http_req_failed: 5,
            error_rate: 0.01,
            rps: 16.67,
            iterations_total: 500,
            retries_total: 2,
            http_req_duration_ms: LatencyStats {
                samples: 500,
                min: 5.0,
                mean: 22.0,
                p50: 19.0,
                p90: 38.0,
                p95: 48.0,
                p99: 85.0,
                max: 130.0,
            },
            metrics: BTreeMap::from([(
                "step_checkout".to_string(),
                MetricSummary {
                    unit: "ms".to_string(),
                    stats: LatencyStats {
                        samples: 250,
                        min: 8.0,
                        mean: 28.0,
                        p50: 25.0,
                        p90: 44.0,
                        p95: 55.0,
                        p99: 90.0,
                        max: 130.0,
                    },
                },
            )]),
            ..Default::default()
        },
        thresholds: vec![ThresholdOutcome {
            expression: "http_req_duration{p95} < 100ms".to_string(),
            passed: true,
            actual: Some("48.0ms".to_string()),
            message: None,
        }],
        errors: vec![ErrorSample {
            scenario: "checkout".to_string(),
            step: "pay".to_string(),
            status: Some(500),
            count: 5,
            message: format!(
                "Authorization: {} super_secret_token_xyz\nCookie: sid=secret_cookie_123",
                "Bearer"
            ),
        }],
        series: vec![
            TimeSeriesBucket {
                timestamp_ms: 1000,
                timestamp: "2026-11-27T23:00:01Z".to_string(),
                http_reqs: 100,
                http_req_failed: 1,
                rps: 16.0,
                p50_ms: 18.0,
                p95_ms: 45.0,
                p99_ms: 80.0,
                active_vus: 10,
                dropped_iterations: 0,
                worker_cpu_pct: Some(80.0),
                error_snippet: Some("failed with token=secret_tok_999".to_string()),
            },
            TimeSeriesBucket {
                timestamp_ms: 2000,
                timestamp: "2026-11-27T23:00:02Z".to_string(),
                http_reqs: 120,
                http_req_failed: 2,
                rps: 17.5,
                p50_ms: 20.0,
                p95_ms: 50.0,
                p99_ms: 88.0,
                active_vus: 10,
                dropped_iterations: 3,
                worker_cpu_pct: Some(91.5),
                error_snippet: None,
            },
        ],
        repeat_runs: vec![],
        capacity: None,
    }
}

#[test]
fn html_report_is_offline_self_contained_and_scrubs_secrets() {
    let redactor = Redactor::new();
    redactor.add_global_secret("super_secret_token_xyz");
    redactor.add_global_secret("secret_cookie_123");

    let current = sample_report();
    let mut baseline = sample_report();
    baseline.run_id = "run-baseline-0".to_string();
    baseline.summary.http_req_duration_ms.p95 = 40.0;

    let diff = diff_reports(&baseline, &current, &DiffOptions::default()).unwrap();
    let html = render_html_report_with_baseline(&current, Some(&baseline), Some(&diff), &redactor)
        .unwrap();

    assert!(html.contains("<!DOCTYPE html>"));
    assert!(html.contains("<style>"));
    assert!(html.contains("<svg id=\"ts-chart\""));
    assert!(html.contains("step_checkout"));
    assert!(html.contains("Generator Self-Health Telemetry"));
    assert!(html.contains("Baseline Diff Overlay"));

    // Zero external CDN links.
    assert!(!html.contains("https://cdn"));
    assert!(!html.contains("unpkg.com"));
    assert!(!html.contains("jsdelivr.net"));
    assert!(!html.contains("<script src="));
    assert!(!html.contains("<link rel=\"stylesheet\" href="));

    // Secrets must be [REDACTED].
    assert!(!html.contains("super_secret_token_xyz"));
    assert!(!html.contains("secret_cookie_123"));
    assert!(!html.contains("secret_tok_999"));
    assert!(html.contains("[REDACTED]"));

    // Tooltip rendering must not interpolate untrusted timestamp via innerHTML.
    assert!(!html.contains("tooltip.innerHTML"));
    assert!(html.contains("tooltip.replaceChildren"));
    assert!(!html.contains("LLM Cost Summary"));
}

#[test]
fn html_report_renders_llm_cost_panel_when_present_and_omits_when_none() {
    use loadbench_core::safety::LlmCostSummary;

    let redactor = Redactor::new();

    let none_report = sample_report();
    let html_none = render_html_report(&none_report, None, &redactor).unwrap();
    assert!(!html_none.contains("LLM Cost Summary"));

    let mut capped = sample_report();
    capped.summary.llm_cost = Some(LlmCostSummary {
        estimated_cost_nano_usd: 150_000,
        estimated_cost_usd: 0.000_150,
        max_estimated_cost_nano_usd: Some(200_000),
        max_estimated_cost_usd: Some(0.000_200),
        reserved_nano_usd: 1_250,
        calls_settled: 6,
        reservations_denied: 2,
        budget_exhausted: true,
    });
    let html_capped = render_html_report(&capped, None, &redactor).unwrap();
    assert!(html_capped.contains("LLM Cost Summary"));
    assert!(html_capped.contains("$0.000150 (150000 nano-USD)"));
    assert!(html_capped.contains("$0.000200 (200000 nano-USD)"));
    assert!(html_capped.contains("Calls Settled:</span> <strong>6</strong>"));
    assert!(html_capped.contains("Reservations Denied:</span> <strong>2</strong>"));
    assert!(html_capped.contains("1250 nano-USD"));
    assert!(html_capped.contains("class=\"status-fail\">true</strong>"));
    assert!(html_capped.contains("LLM cost cap was exhausted"));

    let mut uncapped = sample_report();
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
    let html_uncapped = render_html_report(&uncapped, None, &redactor).unwrap();
    assert!(html_uncapped.contains("LLM Cost Summary"));
    assert!(html_uncapped.contains("$0.000042 (42000 nano-USD)"));
    assert!(html_uncapped.contains("Cost Cap:</span> <strong>none</strong>"));
    assert!(html_uncapped.contains("Budget Exhausted:</span> <strong>false</strong>"));
    assert!(!html_uncapped.contains("LLM cost cap was exhausted"));
}

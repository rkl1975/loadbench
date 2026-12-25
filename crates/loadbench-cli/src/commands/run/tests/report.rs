use std::sync::Arc;

use loadbench_core::config::{self, EnvOptions, ProcessEnv};
use loadbench_core::engine::{DetailedRunSummary, ScenarioRunner};
use loadbench_core::metrics::DEFAULT_ERROR_RING_CAPACITY;
use loadbench_core::safety::{OperatorCliOverrides, OperatorPolicy, Redactor};
use loadbench_core::transport::{DnsMode, DnsResolver, TransportConfig};

use super::super::repeat::{
    build_repeat_run_samples, cooldown_exceeds_repeat_ceiling, repeat_ceiling_reached,
};
use super::super::report::format_llm_summary_line;
use super::super::{build_run_report_with_details, evaluate_baseline_diff};
use super::{build_run_report, make_summary, minimal_spec};
use crate::commands::common::build_ssrf_policy;

#[test]
fn build_run_report_and_evaluate_baseline_diff_detects_regression() {
    let spec = minimal_spec(vec![
        "baseline_diff{metric:http_req_duration,quantile:p95} < +15%".to_string(),
    ]);

    let baseline_summary = make_summary(10.0, 20.0, 30.0);
    let current_summary = make_summary(12.0, 26.0, 35.0); // +30% p95 regression (> +15%)

    let redactor = Redactor::new();
    let baseline_report = build_run_report(&spec, &baseline_summary, 2.0);
    let current_report = build_run_report(&spec, &current_summary, 2.0);

    let dir = std::env::temp_dir();
    let baseline_path = dir.join("loadbench_run_baseline_test.json");
    let json = baseline_report.to_json_string(&redactor).unwrap();
    std::fs::write(&baseline_path, json).unwrap();

    let (rendered, regressed) = evaluate_baseline_diff(
        &baseline_path,
        &current_report,
        &spec.thresholds,
        100,
        crate::commands::diff::DiffFormat::Markdown,
        &redactor,
    )
    .expect("diff evaluation succeeds");

    let _ = std::fs::remove_file(&baseline_path);

    assert!(regressed, "expected +30% p95 regression to fail threshold");
    assert!(rendered.contains("+30.0%") || rendered.contains("FAIL"));
}

#[test]
fn build_run_report_with_details_emits_unique_ids_utc_timestamps_real_stats_and_thresholds() {
    let spec = minimal_spec(vec![
        "http_req_duration{quantile:p95} < 100ms".to_string(),
        "http_req_failed < 5%".to_string(),
    ]);
    let summary = make_summary(10.0, 20.0, 30.0);

    let r1 = build_run_report(&spec, &summary, 2.0);
    let r2 = build_run_report(&spec, &summary, 2.0);
    assert_ne!(r1.run_id, r2.run_id);
    assert!(r1.timestamp.ends_with('Z'));
    assert_eq!(r1.timestamp.len(), 20);
    assert_eq!(r1.thresholds.len(), 2);
    assert!(r1.thresholds.iter().all(|t| t.passed));

    let detailed = DetailedRunSummary {
        summary,
        service_latency: loadbench_core::engine::LatencyStatsMs {
            samples: 200,
            min_ms: 1.25,
            mean_ms: 11.5,
            p50_ms: 10.0,
            p90_ms: 17.5,
            p95_ms: 20.0,
            p99_ms: 30.0,
            p999_ms: 35.0,
            max_ms: 42.0,
        },
        co_latency: loadbench_core::engine::LatencyStatsMs::default(),
        scenario_stats: std::collections::BTreeMap::new(),
        thresholds_passed: true,
        threshold_outcomes: vec![
            loadbench_core::engine::RunThresholdOutcome {
                expression: "http_req_duration{quantile:p90} < 50ms".to_string(),
                passed: true,
                actual: Some("17.500ms".to_string()),
                message: None,
            },
            loadbench_core::engine::RunThresholdOutcome {
                expression: "http_req_failed < 5%".to_string(),
                passed: true,
                actual: Some("0.00%".to_string()),
                message: None,
            },
        ],
    };

    let report = build_run_report_with_details(&spec, &detailed, 2.0);
    assert_ne!(report.run_id, r1.run_id);
    assert!(report.timestamp.ends_with('Z'));
    let stats = &report.summary.http_req_duration_ms;
    assert_eq!(stats.samples, 200);
    assert!((stats.min - 1.25).abs() < f64::EPSILON);
    assert!((stats.mean - 11.5).abs() < f64::EPSILON);
    assert!((stats.p50 - 10.0).abs() < f64::EPSILON);
    assert!((stats.p90 - 17.5).abs() < f64::EPSILON);
    assert!((stats.p95 - 20.0).abs() < f64::EPSILON);
    assert!((stats.p99 - 30.0).abs() < f64::EPSILON);
    assert!((stats.max - 42.0).abs() < f64::EPSILON);
    assert_eq!(report.thresholds.len(), 2);
    assert_eq!(
        report.thresholds[0].expression,
        "http_req_duration{quantile:p90} < 50ms"
    );
}

#[tokio::test]
async fn runner_run_with_details_honors_p90_and_scenario_thresholds() {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let server = tokio::spawn(async move {
        loop {
            let Ok((mut stream, _)) = listener.accept().await else {
                break;
            };
            tokio::spawn(async move {
                let mut buf = [0u8; 1024];
                let _ = stream.read(&mut buf).await;
                tokio::time::sleep(std::time::Duration::from_millis(2)).await;
                let _ = stream
                    .write_all(
                        b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok",
                    )
                    .await;
            });
        }
    });

    let yaml = format!(
        "version: \"1\"\nkind: \"http\"\ntarget: \"http://{addr}\"\nphases:\n  - name: \"p1\"\n    executor: \"constant-arrival-rate\"\n    rate: 20\n    duration: \"250ms\"\nthresholds:\n  - \"http_req_duration{{quantile:p90}} < 5000ms\"\n  - \"http_req_failed{{scenario:s1}} < 5%\"\nscenarios:\n  - name: \"s1\"\n    steps:\n      - get: \"/\"\n"
    );
    let spec = config::validate_str_with_env(
        &yaml,
        &ProcessEnv,
        EnvOptions {
            allow_unresolved_env: false,
        },
    )
    .unwrap()
    .spec
    .unwrap();

    let cli_overrides = OperatorCliOverrides {
        allow_loopback: Some(true),
        allow_loopback_ports: Some(vec![addr.port()]),
        ..Default::default()
    };
    let op_policy = OperatorPolicy::from_cli(&cli_overrides);
    let effective = op_policy.intersect(&spec.safety);
    let ssrf_policy = build_ssrf_policy(&effective);
    let dns = Arc::new(DnsResolver::new(DnsMode::Cache).unwrap());
    let runner = ScenarioRunner::new(
        spec.clone(),
        effective,
        Some(ssrf_policy),
        Redactor::new(),
        TransportConfig::default(),
        dns,
        DEFAULT_ERROR_RING_CAPACITY,
    )
    .await
    .unwrap();

    let detailed = runner.run_with_details(false).await.unwrap();
    assert!(detailed.thresholds_passed);
    assert_eq!(detailed.threshold_outcomes.len(), 2);
    assert!(detailed.threshold_outcomes.iter().all(|o| o.passed));
    assert!(detailed.service_latency.samples > 0);
    assert!(detailed.service_latency.min_ms > 0.0);
    assert!(detailed.service_latency.max_ms >= detailed.service_latency.p90_ms);

    let report = build_run_report_with_details(&spec, &detailed, 0.25);
    assert_eq!(report.thresholds.len(), 2);
    assert!(report.summary.http_req_duration_ms.min > 0.0);
    assert!(report.summary.http_req_duration_ms.p90 > 0.0);
    assert!(report.timestamp.ends_with('Z'));

    server.abort();
}

#[test]
fn repeat_ceiling_only_applies_when_configured() {
    let now = std::time::Instant::now();
    assert!(!repeat_ceiling_reached(now, None));
    assert!(!repeat_ceiling_reached(now, Some(3600)));
    assert!(repeat_ceiling_reached(now, Some(0)));
    assert!(!cooldown_exceeds_repeat_ceiling(
        now,
        std::time::Duration::from_secs(10),
        None
    ));
    assert!(cooldown_exceeds_repeat_ceiling(
        now,
        std::time::Duration::from_secs(10),
        Some(1)
    ));
    assert!(!cooldown_exceeds_repeat_ceiling(
        now,
        std::time::Duration::from_millis(100),
        Some(3600)
    ));
}

#[test]
fn build_repeat_run_samples_preserves_run_summary_metrics_and_co_latency() {
    let spec = minimal_spec(Vec::new());
    let detailed = DetailedRunSummary {
        summary: make_summary(10.0, 20.0, 30.0),
        service_latency: loadbench_core::engine::LatencyStatsMs {
            samples: 200,
            min_ms: 1.0,
            mean_ms: 10.0,
            p50_ms: 10.0,
            p90_ms: 18.0,
            p95_ms: 20.0,
            p99_ms: 30.0,
            p999_ms: 35.0,
            max_ms: 40.0,
        },
        co_latency: loadbench_core::engine::LatencyStatsMs {
            samples: 200,
            min_ms: 1.5,
            mean_ms: 12.0,
            p50_ms: 11.0,
            p90_ms: 22.0,
            p95_ms: 25.0,
            p99_ms: 35.0,
            p999_ms: 40.0,
            max_ms: 45.0,
        },
        scenario_stats: std::collections::BTreeMap::new(),
        thresholds_passed: true,
        threshold_outcomes: Vec::new(),
    };

    let samples = build_repeat_run_samples(&spec, &[(detailed, 1.0)]);
    assert_eq!(samples.len(), 1);
    let co = samples[0]
        .metrics
        .get("iteration_co_duration")
        .expect("iteration_co_duration preserved in RepeatRunSample.metrics");
    assert_eq!(co.unit, "ms");
    assert_eq!(co.stats.samples, 200);
    assert!((co.stats.p95 - 25.0).abs() < f64::EPSILON);
}

#[test]
fn assemble_run_report_populates_llm_metrics_and_evaluates_llm_thresholds() {
    let stats = |v: f64| loadbench_core::engine::LatencyStatsMs {
        samples: 4,
        min_ms: v,
        mean_ms: v,
        p50_ms: v,
        p90_ms: v,
        p95_ms: v,
        p99_ms: v,
        p999_ms: v,
        max_ms: v,
    };
    let mut llm = loadbench_core::metrics::LlmTelemetrySummary {
        calls: 4,
        rate_limited: 1,
        input_tokens: 400,
        output_tokens: 80,
        ttft: stats(120.0),
        itl: stats(15.0),
        tpot: stats(18.0),
        e2e: stats(900.0),
        output_tokens_per_sec: 40.0,
        input_tokens_per_sec: 200.0,
        tool_calls_total: 2,
        tool_calls_valid: 1,
        ..Default::default()
    };
    llm.finish_reasons.insert("stop".into(), 2);
    llm.finish_reasons.insert("tool_calls".into(), 1);
    let mut summary = make_summary(10.0, 20.0, 30.0);
    summary.llm = Some(llm.clone());
    let spec = minimal_spec(vec![
        "llm_ttft{quantile:p95} < 200ms".into(),
        "llm_tpot < 10ms".into(),
        "llm_tokens_per_sec > 30".into(),
        "llm_tool_call_valid_rate >= 0.5".into(),
        "llm_rate_limited == 0".into(),
    ]);
    let report = build_run_report(&spec, &summary, 2.0);
    let m = &report.summary.metrics;
    assert_eq!(m["llm_ttft"].unit, "ms");
    assert!((m["llm_ttft"].stats.p95 - 120.0).abs() < f64::EPSILON);
    assert_eq!(m["llm_ttft"].stats.samples, 4);
    assert!((m["llm_tpot"].stats.p50 - 18.0).abs() < f64::EPSILON);
    assert!((m["llm_itl"].stats.p99 - 15.0).abs() < f64::EPSILON);
    assert_eq!(m["llm_tokens_per_sec"].unit, "tok/s");
    assert!((m["llm_tokens_per_sec"].stats.p95 - 40.0).abs() < f64::EPSILON);
    assert!((m["llm_input_tokens_per_sec"].stats.mean - 200.0).abs() < f64::EPSILON);
    assert!((m["llm_tool_call_valid_rate"].stats.p50 - 0.5).abs() < f64::EPSILON);
    assert!((m["llm_rate_limited"].stats.max - 1.0).abs() < f64::EPSILON);
    assert!((m["llm_finish_reason:stop"].stats.p50 - 2.0).abs() < f64::EPSILON);
    assert!((m["llm_output_tokens"].stats.p50 - 80.0).abs() < f64::EPSILON);
    // Compare / baseline_diff read the same entries.
    assert_eq!(
        report
            .metric_stats("llm_ttft")
            .and_then(|s| s.quantile("p95")),
        Some(120.0)
    );
    let passed: Vec<bool> = report.thresholds.iter().map(|t| t.passed).collect();
    assert_eq!(passed, vec![true, false, true, true, false]);
    assert_eq!(report.thresholds[0].actual.as_deref(), Some("120.000ms"));

    // Empty distributions are omitted; no tool calls means no valid-rate entry.
    let empty =
        loadbench_report::llm_report_metrics(&loadbench_core::metrics::LlmTelemetrySummary {
            calls: 1,
            ..Default::default()
        });
    assert!(!empty.contains_key("llm_ttft"));
    assert!(!empty.contains_key("llm_tool_call_valid_rate"));
    assert!(empty.contains_key("llm_requests"));
    let line = format_llm_summary_line(&llm);
    assert!(line.contains("ttft_p95=120.00ms") && line.contains("finish={stop:2,tool_calls:1}"));

    // Without LLM telemetry the report carries no llm_* metrics and llm thresholds fail closed.
    let report = build_run_report(&spec, &make_summary(10.0, 20.0, 30.0), 2.0);
    assert!(
        report
            .summary
            .metrics
            .keys()
            .all(|k| !k.starts_with("llm_"))
    );
    assert!(!report.thresholds[0].passed);
    assert!(
        report.thresholds[4].passed,
        "llm_rate_limited is 0 with no LLM calls"
    );
}

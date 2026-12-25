use std::path::PathBuf;
use std::process::ExitCode;
use std::sync::Arc;
use std::time::Instant;

use loadbench_core::config::{self, EnvOptions, ProcessEnv};
use loadbench_core::engine::DetailedRunSummary;
use loadbench_core::safety::{OperatorCliOverrides, OperatorPolicy, Redactor};
use loadbench_core::schedule::{AlertDispatcher, AlertFormat, CronExpr};
use loadbench_core::transport::{
    DnsMode, DnsResolver, ShutdownController, TransportConfig, TransportPool,
};

use super::super::ScheduleArgs;
use super::super::iteration::evaluate_iteration_outcome;
use super::super::loop_runner::{build_webhook_ssrf_policy, schedule_async, should_exit_cron_loop};
use super::{build_spec, spawn_mock_http_server, unique_temp_path};
use crate::commands::run::build_run_report_with_details;

#[tokio::test]
async fn schedule_cron_exits_immediately_on_invalid_baseline_with_exit_code_3() {
    use std::time::Duration;

    assert!(should_exit_cron_loop(ExitCode::from(3)));
    assert!(should_exit_cron_loop(ExitCode::from(2)));
    assert!(should_exit_cron_loop(ExitCode::from(130)));
    assert!(!should_exit_cron_loop(ExitCode::from(1)));
    assert!(!should_exit_cron_loop(ExitCode::from(4)));
    assert!(!should_exit_cron_loop(ExitCode::SUCCESS));
    assert!(!should_exit_cron_loop(ExitCode::SUCCESS));

    let (target_addr, target_reqs, target_handle) = spawn_mock_http_server("200 OK").await;
    let target_url = format!("http://127.0.0.1:{}", target_addr.port());
    let spec = build_spec(&target_url, "http_req_failed < 0.01");

    let missing_baseline = unique_temp_path("loadbench_missing_baseline", "json");

    let args = ScheduleArgs {
        max_cost_nano_usd: None,
        spec: PathBuf::from("loadbench.yaml"),
        cron: Some("0 0 1 1 *".to_string()),
        webhook: None,
        alert_format: "generic".to_string(),
        baseline: Some(missing_baseline),
        once: false,
        policy: None,
        allow_loopback: true,
        allow_private_cidrs: false,
        allow_hosts: None,
        min_samples: 100,
        tls_ca: None,
        allow_non_loopback_metrics: false,
    };

    let started = Instant::now();
    let code = schedule_async(
        &args,
        spec.clone(),
        Some(CronExpr::parse("0 0 1 1 *").unwrap()),
        AlertFormat::Generic,
        Redactor::new(),
    )
    .await;
    let elapsed = started.elapsed();

    assert_eq!(code, ExitCode::from(3));
    assert!(
        elapsed < Duration::from_millis(500),
        "expected immediate exit on invalid baseline, took {elapsed:?}"
    );
    assert!(
        target_reqs.lock().await.is_empty(),
        "expected zero target requests on invalid baseline"
    );

    // Also verify malformed JSON baseline fails upfront in cron mode.
    let malformed_baseline = unique_temp_path("loadbench_malformed_baseline", "json");
    std::fs::write(&malformed_baseline, "{ not valid json").unwrap();
    let bad_json_args = ScheduleArgs {
        baseline: Some(malformed_baseline.clone()),
        ..args
    };
    let started_bad = Instant::now();
    let bad_code = schedule_async(
        &bad_json_args,
        spec,
        Some(CronExpr::parse("0 0 1 1 *").unwrap()),
        AlertFormat::Generic,
        Redactor::new(),
    )
    .await;
    let _ = std::fs::remove_file(&malformed_baseline);
    assert_eq!(bad_code, ExitCode::from(3));
    assert!(started_bad.elapsed() < Duration::from_millis(500));
    assert!(target_reqs.lock().await.is_empty());

    target_handle.abort();
}

#[tokio::test]
async fn schedule_once_honors_p90_and_scenario_thresholds() {
    let (target_addr, _target_reqs, target_handle) = spawn_mock_http_server("200 OK").await;
    let target_url = format!("http://127.0.0.1:{}", target_addr.port());
    let yaml = format!(
        "version: \"1\"\nkind: \"http\"\ntarget: \"{target_url}\"\nphases:\n  - name: \"p1\"\n    executor: \"constant-arrival-rate\"\n    rate: 5\n    duration: \"1s\"\nscenarios:\n  - name: \"s1\"\n    steps:\n      - get: \"/\"\nthresholds:\n  - \"http_req_duration{{quantile:p90}} < 5000ms\"\n  - \"http_req_failed{{scenario:s1}} < 5%\"\n"
    );
    let spec = config::validate_str_with_env(
        &yaml,
        &ProcessEnv,
        EnvOptions {
            allow_unresolved_env: false,
        },
    )
    .expect("valid spec")
    .spec
    .expect("materialized spec");

    let args = ScheduleArgs {
        max_cost_nano_usd: None,
        spec: PathBuf::from("loadbench.yaml"),
        cron: None,
        webhook: None,
        alert_format: "generic".to_string(),
        baseline: None,
        once: true,
        policy: None,
        allow_loopback: true,
        allow_private_cidrs: false,
        allow_hosts: None,
        min_samples: 100,
        tls_ca: None,
        allow_non_loopback_metrics: false,
    };

    let code = schedule_async(&args, spec, None, AlertFormat::Generic, Redactor::new()).await;
    target_handle.abort();
    assert_eq!(code, ExitCode::SUCCESS);
}

#[tokio::test]
async fn evaluate_iteration_outcome_uses_real_p90_for_baseline_diff() {
    use std::collections::BTreeMap;

    let (hook_addr, hook_reqs, hook_handle) = spawn_mock_http_server("200 OK").await;
    let webhook_url = format!("http://127.0.0.1:{}/alert", hook_addr.port());

    let yaml = "version: \"1\"\nkind: \"http\"\ntarget: \"https://staging.example.com\"\nphases:\n  - name: \"p1\"\n    executor: \"constant-arrival-rate\"\n    rate: 10\n    duration: \"1s\"\nscenarios:\n  - name: \"s1\"\n    steps:\n      - get: \"/\"\nthresholds:\n  - \"baseline_diff{metric:http_req_duration,quantile:p90} < +15%\"\n";
    let spec = config::validate_str_with_env(
        yaml,
        &ProcessEnv,
        EnvOptions {
            allow_unresolved_env: false,
        },
    )
    .expect("valid spec")
    .spec
    .expect("materialized spec");

    let make_detailed = |p90_ms: f64, p95_ms: f64| DetailedRunSummary {
        summary: loadbench_core::engine::RunSummary {
            http_reqs_total: 200,
            http_req_failed: 0,
            error_rate: 0.0,
            retries_total: 0,
            check_failures_total: 0,
            extract_failures_total: 0,
            policy_throttled_total: 0,
            dropped_iterations: 0,
            interrupted_iterations: 0,
            completed_iterations: 200,
            p50_service_ms: 4.0,
            p95_service_ms: p95_ms,
            p99_service_ms: 60.0,
            p95_co_ms: p95_ms,
            aborted_by_circuit_breaker: false,
            aborted_by_sigint: false,
            feeder_exhausted_error: false,
            teardown: Default::default(),
            errors: Vec::new(),
            dispatch_lag_p99_ms: 0.0,
            ..Default::default()
        },
        service_latency: loadbench_core::engine::LatencyStatsMs {
            samples: 200,
            min_ms: 1.0,
            mean_ms: 5.0,
            p50_ms: 4.0,
            p90_ms,
            p95_ms,
            p99_ms: 60.0,
            p999_ms: 65.0,
            max_ms: 70.0,
        },
        co_latency: loadbench_core::engine::LatencyStatsMs::default(),
        scenario_stats: BTreeMap::new(),
        thresholds_passed: true,
        threshold_outcomes: Vec::new(),
    };

    let redactor = Redactor::new();
    let baseline_detailed = make_detailed(7.5, 20.0);
    let baseline_report = build_run_report_with_details(&spec, &baseline_detailed, 2.0);
    let baseline_path = unique_temp_path("loadbench_p90_baseline", "json");
    std::fs::write(
        &baseline_path,
        baseline_report.to_json_string(&redactor).unwrap(),
    )
    .unwrap();

    // Real p90 is 8.0ms (+6.67% vs 7.5ms, passing < +15%), while p95 is 50.0ms
    // (which would falsely fail if placeholder p90 == p95 were used).
    let current_detailed = make_detailed(8.0, 50.0);

    let op_policy = OperatorPolicy::from_cli(&OperatorCliOverrides {
        allow_loopback: Some(true),
        ..Default::default()
    });
    let dns = Arc::new(DnsResolver::new(DnsMode::Cache).unwrap());
    let alert_pool = TransportPool::new(TransportConfig::default(), dns, ShutdownController::new())
        .unwrap()
        .with_ssrf_policy(build_webhook_ssrf_policy(&op_policy));
    let dispatcher = AlertDispatcher::new(alert_pool, redactor.clone());

    let args = ScheduleArgs {
        max_cost_nano_usd: None,
        spec: PathBuf::from("loadbench.yaml"),
        cron: None,
        webhook: Some(webhook_url),
        alert_format: "generic".to_string(),
        baseline: Some(baseline_path.clone()),
        once: true,
        policy: None,
        allow_loopback: true,
        allow_private_cidrs: false,
        allow_hosts: None,
        min_samples: 100,
        tls_ca: None,
        allow_non_loopback_metrics: false,
    };

    let code = evaluate_iteration_outcome(
        &args,
        &spec,
        &current_detailed,
        false,
        2.0,
        &redactor,
        &dispatcher,
        AlertFormat::Generic,
    )
    .await;
    let _ = std::fs::remove_file(&baseline_path);

    assert_eq!(code, ExitCode::SUCCESS);
    assert!(
        hook_reqs.lock().await.is_empty(),
        "passing real p90 baseline diff must not dispatch webhook alerts"
    );

    hook_handle.abort();
}

use std::path::PathBuf;
use std::process::ExitCode;
use std::sync::Arc;

use loadbench_core::config::{self, EnvOptions, ProcessEnv};
use loadbench_core::engine::{DetailedRunSummary, ScenarioRunner};
use loadbench_core::metrics::DEFAULT_ERROR_RING_CAPACITY;
use loadbench_core::safety::{OperatorCliOverrides, OperatorPolicy, Redactor};
use loadbench_core::schedule::{AlertDispatcher, AlertFormat, CronExpr};
use loadbench_core::transport::{
    DnsMode, DnsResolver, PoolMode, ShutdownController, TransportConfig, TransportPool,
};

use super::super::ScheduleArgs;
use super::super::iteration::{
    evaluate_iteration_outcome, run_single_iteration, sigint_skips_alerts,
};
use super::super::loop_runner::{build_webhook_ssrf_policy, schedule_async, should_exit_cron_loop};
use super::{build_spec, spawn_mock_http_server};
use crate::commands::common::build_ssrf_policy;
use crate::exit_codes::SigintLatch;

#[tokio::test]
async fn schedule_once_fires_webhook_on_threshold_regression_and_blocks_metadata_ssrf() {
    let (target_addr, _target_reqs, target_handle) =
        spawn_mock_http_server("500 Internal Server Error").await;
    let (hook_addr, hook_reqs, hook_handle) = spawn_mock_http_server("200 OK").await;

    let target_url = format!("http://127.0.0.1:{}", target_addr.port());
    let webhook_url = format!("http://127.0.0.1:{}/alert", hook_addr.port());

    // Require http_req_failed < 1%, but target returns 500 -> threshold fails & fires alert.
    let spec = build_spec(&target_url, "http_req_failed < 0.01");

    let args = ScheduleArgs {
        max_cost_nano_usd: None,
        spec: PathBuf::from("loadbench.yaml"),
        cron: Some("*/5 * * * *".to_string()),
        webhook: Some(webhook_url),
        alert_format: "pagerduty".to_string(),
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

    let redactor = Redactor::new();
    let code = schedule_async(
        &args,
        spec.clone(),
        Some(CronExpr::parse("*/5 * * * *").unwrap()),
        AlertFormat::PagerDuty,
        redactor.clone(),
    )
    .await;
    assert_eq!(code, ExitCode::from(1));

    let captured = hook_reqs.lock().await;
    assert_eq!(captured.len(), 1, "expected 1 webhook alert");
    assert!(captured[0].contains("\"event_action\":\"trigger\""));
    assert!(captured[0].contains("threshold check failed"));
    drop(captured);

    // Now verify SSRF denial when webhook points to 169.254.169.254
    let ssrf_args = ScheduleArgs {
        webhook: Some("http://169.254.169.254/latest/meta-data/".to_string()),
        ..args
    };
    let ssrf_code = schedule_async(
        &ssrf_args,
        spec,
        Some(CronExpr::parse("*/5 * * * *").unwrap()),
        AlertFormat::Generic,
        redactor,
    )
    .await;
    assert_eq!(ssrf_code, ExitCode::from(4));

    target_handle.abort();
    hook_handle.abort();
}

#[tokio::test]
async fn webhook_allows_external_host_despite_spec_allow_hosts_and_blocks_ssrf() {
    use loadbench_core::safety::SsrfError;
    use std::collections::HashMap;
    use std::net::IpAddr;

    let (target_addr, _target_reqs, target_handle) =
        spawn_mock_http_server("500 Internal Server Error").await;
    let (hook_addr, hook_reqs, hook_handle) = spawn_mock_http_server("200 OK").await;

    let target_url = format!("http://127.0.0.1:{}", target_addr.port());
    let webhook_url = format!("http://hooks.example.test:{}/alert", hook_addr.port());

    // Target spec restricts safety.allow_hosts to 127.0.0.1 only.
    let yaml = format!(
        "version: \"1\"\nkind: \"http\"\ntarget: \"{target_url}\"\nsafety:\n  allow_hosts:\n    - \"127.0.0.1\"\nphases:\n  - name: \"p1\"\n    executor: \"constant-arrival-rate\"\n    rate: 5\n    duration: \"1s\"\nscenarios:\n  - name: \"s1\"\n    steps:\n      - get: \"/\"\nthresholds:\n  - \"http_req_failed < 0.01\"\n"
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

    let op_policy = OperatorPolicy::from_cli(&OperatorCliOverrides {
        allow_loopback: Some(true),
        allow_private_cidrs: Some(false),
        ..Default::default()
    });
    let effective = op_policy.intersect(&spec.safety);
    let target_ssrf_policy = build_ssrf_policy(&effective);
    let webhook_ssrf_policy = build_webhook_ssrf_policy(&op_policy);

    // Confirm target policy WOULD have blocked the external webhook host, while webhook policy allows it.
    assert!(matches!(
        target_ssrf_policy.validate_host("hooks.example.test"),
        Err(SsrfError::HostNotAllowed { .. })
    ));
    assert!(webhook_ssrf_policy.allow_hosts.is_empty());
    assert!(webhook_ssrf_policy.validate_host("hooks.slack.com").is_ok());
    assert!(matches!(
        webhook_ssrf_policy.validate_ip("169.254.169.254".parse::<IpAddr>().unwrap(), 80),
        Err(SsrfError::BlockedIp { .. })
    ));
    assert!(matches!(
        webhook_ssrf_policy.validate_ip("10.0.0.1".parse::<IpAddr>().unwrap(), 80),
        Err(SsrfError::BlockedIp { .. })
    ));

    // End-to-end run_single_iteration with static DNS mapping hooks.example.test -> 127.0.0.1.
    let dns = Arc::new(DnsResolver::with_static_records(
        DnsMode::Cache,
        HashMap::from([(
            "hooks.example.test".to_string(),
            vec!["127.0.0.1".parse::<IpAddr>().unwrap()],
        )]),
    ));
    let redactor = Redactor::new();
    let alert_pool = TransportPool::new(
        TransportConfig::default(),
        Arc::clone(&dns),
        ShutdownController::new(),
    )
    .expect("alert pool")
    .with_ssrf_policy(webhook_ssrf_policy.clone());
    let dispatcher = AlertDispatcher::new(alert_pool, redactor.clone());
    let transport_config = TransportConfig {
        pool_mode: PoolMode::PerVu,
        ..TransportConfig::default()
    };

    let args = ScheduleArgs {
        max_cost_nano_usd: None,
        spec: PathBuf::from("loadbench.yaml"),
        cron: None,
        webhook: Some(webhook_url),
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

    let code = run_single_iteration(
        &args,
        &spec,
        &effective,
        &target_ssrf_policy,
        &webhook_ssrf_policy,
        &transport_config,
        &dns,
        &redactor,
        &dispatcher,
        AlertFormat::Generic,
        None,
    )
    .await;
    assert_eq!(code, ExitCode::from(1));

    let captured = hook_reqs.lock().await;
    assert_eq!(
        captured.len(),
        1,
        "external webhook host should succeed despite spec.safety.allow_hosts"
    );
    assert!(captured[0].contains("threshold check failed"));

    target_handle.abort();
    hook_handle.abort();
}

#[tokio::test]
async fn pending_sigint_skips_the_next_iteration_and_exits_130() {
    let (target_addr, target_reqs, target_handle) = spawn_mock_http_server("200 OK").await;
    let spec = build_spec(
        &format!("http://127.0.0.1:{}", target_addr.port()),
        "http_req_failed < 0.5",
    );
    let op_policy = OperatorPolicy::from_cli(&OperatorCliOverrides {
        allow_loopback: Some(true),
        ..Default::default()
    });
    let effective = op_policy.intersect(&spec.safety);
    let ssrf_policy = build_ssrf_policy(&effective);
    let dns = Arc::new(DnsResolver::new(DnsMode::Cache).unwrap());
    let redactor = Redactor::new();
    let dispatcher = AlertDispatcher::new(
        TransportPool::new(
            TransportConfig::default(),
            Arc::clone(&dns),
            ShutdownController::new(),
        )
        .unwrap()
        .with_ssrf_policy(build_webhook_ssrf_policy(&op_policy)),
        redactor.clone(),
    );
    let args = ScheduleArgs {
        max_cost_nano_usd: None,
        spec: PathBuf::from("loadbench.yaml"),
        cron: Some("0 0 1 1 *".to_string()),
        webhook: None,
        alert_format: "generic".to_string(),
        baseline: None,
        once: false,
        policy: None,
        allow_loopback: true,
        allow_private_cidrs: false,
        allow_hosts: None,
        min_samples: 100,
        tls_ca: None,
        allow_non_loopback_metrics: false,
    };

    // A SIGINT that arrived between iterations (latched, no runner listening yet).
    let latch = SigintLatch::spawn();
    latch.signal().handle_sigint();
    let code = run_single_iteration(
        &args,
        &spec,
        &effective,
        &ssrf_policy,
        &ssrf_policy,
        &TransportConfig::default(),
        &dns,
        &redactor,
        &dispatcher,
        AlertFormat::Generic,
        Some(&latch),
    )
    .await;
    assert_eq!(code, ExitCode::from(130));
    assert!(should_exit_cron_loop(code));
    assert!(
        target_reqs.lock().await.is_empty(),
        "the interrupted iteration must not send any traffic"
    );
    target_handle.abort();
}

#[tokio::test]
async fn schedule_once_dispatches_webhook_and_exits_2_on_circuit_breaker_abort() {
    use std::time::Duration;

    let (target_addr, _target_reqs, target_handle) =
        spawn_mock_http_server("500 Internal Server Error").await;
    let (hook_addr, hook_reqs, hook_handle) = spawn_mock_http_server("200 OK").await;

    let target_url = format!("http://127.0.0.1:{}", target_addr.port());
    let webhook_url = format!("http://127.0.0.1:{}/alert", hook_addr.port());

    let yaml = format!(
        "version: \"1\"\nkind: \"http\"\ntarget: \"{target_url}\"\nsafety:\n  abort_on:\n    error_rate: 0.2\n    window: \"10s\"\n    min_samples: 3\nphases:\n  - name: \"p1\"\n    executor: \"constant-vus\"\n    vus: 1\n    duration: \"2s\"\nscenarios:\n  - name: \"s1\"\n    steps:\n      - get: \"/\"\n"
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
        webhook: Some(webhook_url.clone()),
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

    let redactor = Redactor::new();
    let code = schedule_async(&args, spec, None, AlertFormat::Generic, redactor.clone()).await;
    assert_eq!(code, ExitCode::from(2));

    let captured = hook_reqs.lock().await;
    assert_eq!(
        captured.len(),
        1,
        "circuit breaker abort must dispatch webhook alert before exiting 2"
    );
    assert!(captured[0].contains("circuit breaker tripped (abort_on)"));
    drop(captured);

    // Verify genuine SIGINT abort exits 130 WITHOUT dispatching a webhook alert.
    let (ok_addr, _ok_reqs, ok_handle) = spawn_mock_http_server("200 OK").await;
    let sigint_yaml = format!(
        "version: \"1\"\nkind: \"http\"\ntarget: \"http://127.0.0.1:{}\"\nphases:\n  - name: \"p1\"\n    executor: \"constant-vus\"\n    vus: 1\n    duration: \"5s\"\nscenarios:\n  - name: \"s1\"\n    steps:\n      - get: \"/\"\n",
        ok_addr.port()
    );
    let sigint_spec = config::validate_str_with_env(
        &sigint_yaml,
        &ProcessEnv,
        EnvOptions {
            allow_unresolved_env: false,
        },
    )
    .expect("valid sigint spec")
    .spec
    .expect("materialized sigint spec");

    let op_policy = OperatorPolicy::from_cli(&OperatorCliOverrides {
        allow_loopback: Some(true),
        ..Default::default()
    });
    let effective = op_policy.intersect(&sigint_spec.safety);
    let ssrf_policy = build_ssrf_policy(&effective);
    let dns = Arc::new(DnsResolver::new(DnsMode::Cache).unwrap());
    let runner = ScenarioRunner::new(
        sigint_spec.clone(),
        effective,
        Some(ssrf_policy),
        redactor.clone(),
        TransportConfig {
            pool_mode: PoolMode::PerVu,
            ..TransportConfig::default()
        },
        Arc::clone(&dns),
        DEFAULT_ERROR_RING_CAPACITY,
    )
    .await
    .expect("runner");

    let sig = Arc::clone(runner.shutdown_signal());
    tokio::spawn(async move {
        tokio::time::sleep(Duration::from_millis(60)).await;
        sig.handle_sigint();
    });
    let sig_detailed = runner.run_with_details(false).await.expect("sigint run");
    let sigint = runner.shutdown_signal().sigint_triggered();
    assert!(sigint);
    assert!(sig_detailed.summary.aborted_by_sigint);
    assert!(!sig_detailed.summary.aborted_by_circuit_breaker);
    assert!(!sig_detailed.summary.feeder_exhausted_error);

    let alert_pool = TransportPool::new(TransportConfig::default(), dns, ShutdownController::new())
        .unwrap()
        .with_ssrf_policy(build_webhook_ssrf_policy(&op_policy));
    let dispatcher = AlertDispatcher::new(alert_pool, redactor.clone());
    let sig_code = evaluate_iteration_outcome(
        &args,
        &sigint_spec,
        &sig_detailed,
        sigint,
        0.1,
        &redactor,
        &dispatcher,
        AlertFormat::Generic,
    )
    .await;
    assert_eq!(sig_code, ExitCode::from(130));
    assert_eq!(
        hook_reqs.lock().await.len(),
        1,
        "genuine SIGINT must NOT dispatch additional webhook alerts"
    );

    target_handle.abort();
    hook_handle.abort();
    ok_handle.abort();
}

#[tokio::test]
async fn failed_webhook_after_breaker_trip_exits_130_on_sigint_and_4_otherwise() {
    // A webhook endpoint that refuses connections: dispatch fails.
    let closed = std::net::TcpListener::bind("127.0.0.1:0").expect("bind");
    let closed_port = closed.local_addr().unwrap().port();
    drop(closed);
    let spec = build_spec("http://127.0.0.1:9", "http_req_failed < 0.5");
    let op_policy = OperatorPolicy::from_cli(&OperatorCliOverrides {
        allow_loopback: Some(true),
        ..Default::default()
    });
    let dns = Arc::new(DnsResolver::new(DnsMode::Cache).unwrap());
    let redactor = Redactor::new();
    let dispatcher = AlertDispatcher::new(
        TransportPool::new(TransportConfig::default(), dns, ShutdownController::new())
            .unwrap()
            .with_ssrf_policy(build_webhook_ssrf_policy(&op_policy)),
        redactor.clone(),
    );
    let args = ScheduleArgs {
        max_cost_nano_usd: None,
        spec: PathBuf::from("loadbench.yaml"),
        cron: None,
        webhook: Some(format!("http://127.0.0.1:{closed_port}/alert")),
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
    // The breaker tripped (so an alert is attempted even under SIGINT).
    let detailed = DetailedRunSummary {
        summary: loadbench_core::engine::RunSummary {
            aborted_by_circuit_breaker: true,
            ..Default::default()
        },
        service_latency: loadbench_core::engine::LatencyStatsMs::default(),
        co_latency: loadbench_core::engine::LatencyStatsMs::default(),
        scenario_stats: std::collections::BTreeMap::new(),
        thresholds_passed: true,
        threshold_outcomes: Vec::new(),
    };
    // SIGINT wins (130, with the D2 note on stderr) even when the alert dispatch fails.
    let code = evaluate_iteration_outcome(
        &args,
        &spec,
        &detailed,
        true,
        0.1,
        &redactor,
        &dispatcher,
        AlertFormat::Generic,
    )
    .await;
    assert_eq!(code, ExitCode::from(130));
    // Without SIGINT the failed dispatch is an internal error.
    let code = evaluate_iteration_outcome(
        &args,
        &spec,
        &detailed,
        false,
        0.1,
        &redactor,
        &dispatcher,
        AlertFormat::Generic,
    )
    .await;
    assert_eq!(code, ExitCode::from(4));
}

#[test]
fn sigint_skips_alerts_only_for_genuine_operator_sigint() {
    let base = loadbench_core::engine::RunSummary::default();
    assert!(!sigint_skips_alerts(false, &base));
    assert!(sigint_skips_alerts(true, &base));
    let breaker = loadbench_core::engine::RunSummary {
        aborted_by_circuit_breaker: true,
        ..Default::default()
    };
    assert!(!sigint_skips_alerts(true, &breaker));
    let exhausted = loadbench_core::engine::RunSummary {
        feeder_exhausted_error: true,
        ..Default::default()
    };
    assert!(!sigint_skips_alerts(true, &exhausted));
    // `aborted_by_sigint` alone (without the runner's sigint_triggered()) is never SIGINT.
    let flagged = loadbench_core::engine::RunSummary {
        aborted_by_sigint: true,
        ..Default::default()
    };
    assert!(!sigint_skips_alerts(false, &flagged));
}

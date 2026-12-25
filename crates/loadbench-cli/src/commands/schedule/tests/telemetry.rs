use std::path::PathBuf;
use std::process::ExitCode;
use std::time::Instant;

use loadbench_core::config::{self, EnvOptions, ProcessEnv};
use loadbench_core::safety::Redactor;
use loadbench_core::schedule::{AlertFormat, CronExpr};

use super::super::ScheduleArgs;
use super::super::loop_runner::schedule_async;
use super::spawn_mock_http_server;

#[cfg(feature = "telemetry")]
#[tokio::test]
async fn schedule_async_exits_3_for_non_loopback_metrics_and_telemetry_ssrf_before_cron_sleep() {
    // 1. Non-loopback metrics_server.bind exits 3 immediately in both --once and --cron.
    let non_loopback_yaml = "version: \"1\"\nkind: \"http\"\ntarget: \"https://api.example.com\"\ntelemetry:\n  metrics_server:\n    bind: \"0.0.0.0:9090\"\nphases:\n  - name: \"p\"\n    executor: \"constant-vus\"\n    vus: 1\n    duration: \"1s\"\nscenarios:\n  - name: \"s\"\n    steps:\n      - get: \"/\"\n";
    let non_loopback_spec = config::validate_str_with_env(
        non_loopback_yaml,
        &ProcessEnv,
        EnvOptions {
            allow_unresolved_env: false,
        },
    )
    .unwrap()
    .spec
    .unwrap();

    for once in [true, false] {
        let args = ScheduleArgs {
            max_cost_nano_usd: None,
            spec: PathBuf::from("tel.yaml"),
            cron: (!once).then(|| "0 0 1 1 *".to_string()),
            webhook: None,
            alert_format: "generic".to_string(),
            baseline: None,
            once,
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
            non_loopback_spec.clone(),
            (!once).then(|| CronExpr::parse("0 0 1 1 *").unwrap()),
            AlertFormat::Generic,
            Redactor::new(),
        )
        .await;
        assert_eq!(code, ExitCode::from(3), "once={once}");
        assert!(started.elapsed() < std::time::Duration::from_millis(500));
    }

    // 2. Telemetry SSRF (metadata IP) exits 3 immediately in both --once and --cron before sleeping.
    let ssrf_yaml = "version: \"1\"\nkind: \"http\"\ntarget: \"https://api.example.com\"\nsafety:\n  allow_hosts: [\"api.example.com\", \"169.254.169.254\"]\ntelemetry:\n  otlp:\n    endpoint: \"http://169.254.169.254/v1/metrics\"\nphases:\n  - name: \"p\"\n    executor: \"constant-vus\"\n    vus: 1\n    duration: \"1s\"\nscenarios:\n  - name: \"s\"\n    steps:\n      - get: \"/\"\n";
    let ssrf_spec = config::validate_str_with_env(
        ssrf_yaml,
        &ProcessEnv,
        EnvOptions {
            allow_unresolved_env: false,
        },
    )
    .unwrap()
    .spec
    .unwrap();

    for once in [true, false] {
        let args = ScheduleArgs {
            max_cost_nano_usd: None,
            spec: PathBuf::from("tel_ssrf.yaml"),
            cron: (!once).then(|| "0 0 1 1 *".to_string()),
            webhook: None,
            alert_format: "generic".to_string(),
            baseline: None,
            once,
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
            ssrf_spec.clone(),
            (!once).then(|| CronExpr::parse("0 0 1 1 *").unwrap()),
            AlertFormat::Generic,
            Redactor::new(),
        )
        .await;
        assert_eq!(code, ExitCode::from(3), "once={once}");
        assert!(started.elapsed() < std::time::Duration::from_millis(500));
    }
}

#[cfg(feature = "telemetry")]
#[tokio::test]
async fn schedule_async_once_exports_telemetry_and_allows_loopback_metrics_server() {
    let (target_addr, _target_reqs, target_handle) = spawn_mock_http_server("200 OK").await;
    let (collector_addr, collector_reqs, collector_handle) =
        spawn_mock_http_server("204 No Content").await;

    let yaml = format!(
        "version: \"1\"\nkind: \"http\"\ntarget: \"http://127.0.0.1:{}\"\nsafety:\n  allow_hosts: [\"127.0.0.1\"]\ntelemetry:\n  otlp:\n    endpoint: \"http://127.0.0.1:{}/v1/metrics\"\n    interval: \"5s\"\n  metrics_server:\n    bind: \"127.0.0.1:0\"\nphases:\n  - name: \"p1\"\n    executor: \"constant-vus\"\n    vus: 1\n    duration: \"100ms\"\nthresholds:\n  - \"http_req_failed == 0\"\nscenarios:\n  - name: \"s1\"\n    steps:\n      - get: \"/\"\n",
        target_addr.port(),
        collector_addr.port()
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

    let args = ScheduleArgs {
        max_cost_nano_usd: None,
        spec: PathBuf::from("tel_ok.yaml"),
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
    assert_eq!(code, ExitCode::SUCCESS);
    assert!(
        !collector_reqs.lock().await.is_empty(),
        "expected final OTLP flush from schedule --once"
    );

    target_handle.abort();
    collector_handle.abort();
}

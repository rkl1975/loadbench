use std::path::PathBuf;
use std::process::ExitCode;
use std::time::Instant;

use loadbench_core::safety::Redactor;
use loadbench_core::schedule::{AlertFormat, CronExpr};

use super::super::loop_runner::schedule_async;
use super::super::{ScheduleArgs, execute_schedule};
use super::{build_spec, spawn_mock_http_server, unique_temp_path};

#[test]
fn execute_schedule_exits_3_for_disabled_features() {
    let cases = [
        (
            "grpc",
            !cfg!(feature = "protocols"),
            "version: \"1\"\nkind: \"grpc\"\ntarget: \"https://grpc.example.com:443\"\ngrpc:\n  reflection: true\nphases:\n  - name: \"p\"\n    executor: \"constant-vus\"\n    vus: 1\n    duration: \"1s\"\nscenarios:\n  - name: \"s\"\n    steps:\n      - grpc:\n          method: \"orders.v1.OrderService/Create\"\n",
        ),
        (
            "http3",
            !cfg!(feature = "http3"),
            "version: \"1\"\nkind: \"http3\"\ntarget: \"https://quic.example.com\"\nphases:\n  - name: \"p\"\n    executor: \"constant-vus\"\n    vus: 1\n    duration: \"1s\"\nscenarios:\n  - name: \"s\"\n    steps:\n      - get: \"/healthz\"\n",
        ),
        (
            "telemetry",
            !cfg!(feature = "telemetry"),
            "version: \"1\"\nkind: \"http\"\ntarget: \"https://api.example.com\"\ntelemetry:\n  metrics_server:\n    bind: \"127.0.0.1:9090\"\nphases:\n  - name: \"p\"\n    executor: \"constant-vus\"\n    vus: 1\n    duration: \"1s\"\nscenarios:\n  - name: \"s\"\n    steps:\n      - get: \"/healthz\"\n",
        ),
        (
            "hooks",
            !cfg!(feature = "scripting"),
            "version: \"1\"\nkind: \"http\"\ntarget: \"https://api.example.com\"\nhooks:\n  after_response: \"fn after_response(res) {}\"\nphases:\n  - name: \"p\"\n    executor: \"constant-vus\"\n    vus: 1\n    duration: \"1s\"\nscenarios:\n  - name: \"s\"\n    steps:\n      - get: \"/healthz\"\n",
        ),
    ];

    for (label, should_be_disabled, yaml) in cases {
        if !should_be_disabled {
            continue;
        }
        let path = unique_temp_path(&format!("loadbench_schedule_gate_{label}"), "yaml");
        std::fs::write(&path, yaml).unwrap();
        let args = ScheduleArgs {
            max_cost_nano_usd: None,
            spec: path.clone(),
            cron: None,
            webhook: None,
            alert_format: "generic".to_string(),
            baseline: None,
            once: true,
            policy: None,
            allow_loopback: false,
            allow_private_cidrs: false,
            allow_hosts: None,
            min_samples: 100,
            tls_ca: None,
            allow_non_loopback_metrics: false,
        };
        let code = execute_schedule(&args);
        let _ = std::fs::remove_file(&path);
        assert_eq!(code, ExitCode::from(3), "{label} must exit 3");
    }
}

#[cfg(any(not(feature = "http3"), not(feature = "protocols")))]
#[tokio::test]
async fn schedule_async_once_exits_3_for_disabled_protocol_spec() {
    use loadbench_core::config::SpecKind;

    let args = ScheduleArgs {
        max_cost_nano_usd: None,
        spec: PathBuf::from("http3.yaml"),
        cron: None,
        webhook: None,
        alert_format: "generic".to_string(),
        baseline: None,
        once: true,
        policy: None,
        allow_loopback: false,
        allow_private_cidrs: false,
        allow_hosts: None,
        min_samples: 100,
        tls_ca: None,
        allow_non_loopback_metrics: false,
    };

    #[cfg(not(feature = "http3"))]
    {
        let mut h3_spec = build_spec("https://quic.example.com", "http_req_failed < 0.01");
        h3_spec.kind = SpecKind::Http3;
        assert_eq!(
            schedule_async(&args, h3_spec, None, AlertFormat::Generic, Redactor::new()).await,
            ExitCode::from(3)
        );
    }

    #[cfg(not(feature = "protocols"))]
    {
        use loadbench_core::config::{StepConfig, WsStepConfig};
        let mut ws_spec = build_spec("https://ws.example.com", "http_req_failed < 0.01");
        ws_spec.kind = SpecKind::Ws;
        ws_spec.target = "wss://ws.example.com".to_string();
        ws_spec.scenarios[0].steps[0] = StepConfig {
            ws: Some(WsStepConfig::default()),
            ..Default::default()
        };
        assert_eq!(
            schedule_async(&args, ws_spec, None, AlertFormat::Generic, Redactor::new()).await,
            ExitCode::from(3)
        );
    }
}

#[tokio::test]
async fn schedule_async_exits_3_immediately_for_unreadable_or_invalid_tls_ca() {
    let (target_addr, target_reqs, target_handle) = spawn_mock_http_server("200 OK").await;
    let target_url = format!("http://127.0.0.1:{}", target_addr.port());
    let spec = build_spec(&target_url, "http_req_failed < 0.01");

    let missing_ca = unique_temp_path("loadbench_sched_missing_ca", "pem");
    let _ = std::fs::remove_file(&missing_ca);
    let missing_args = ScheduleArgs {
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
        tls_ca: Some(missing_ca),
        allow_non_loopback_metrics: false,
    };
    let started = Instant::now();
    assert_eq!(
        schedule_async(
            &missing_args,
            spec.clone(),
            Some(CronExpr::parse("0 0 1 1 *").unwrap()),
            AlertFormat::Generic,
            Redactor::new(),
        )
        .await,
        ExitCode::from(3)
    );
    assert!(started.elapsed() < std::time::Duration::from_millis(500));
    assert!(target_reqs.lock().await.is_empty());

    let invalid_ca = unique_temp_path("loadbench_sched_invalid_ca", "pem");
    std::fs::write(&invalid_ca, "not valid pem").unwrap();
    let invalid_args = ScheduleArgs {
        tls_ca: Some(invalid_ca.clone()),
        ..missing_args
    };
    let code = schedule_async(
        &invalid_args,
        spec,
        Some(CronExpr::parse("0 0 1 1 *").unwrap()),
        AlertFormat::Generic,
        Redactor::new(),
    )
    .await;
    let _ = std::fs::remove_file(&invalid_ca);
    assert_eq!(code, ExitCode::from(3));
    assert!(target_reqs.lock().await.is_empty());

    target_handle.abort();
}

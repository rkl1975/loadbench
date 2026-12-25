use std::path::PathBuf;
use std::process::ExitCode;
use std::sync::Arc;

#[cfg(not(feature = "http3"))]
use h3_quinn as _;
use loadbench_core::config::{self, EnvOptions, ProcessEnv, Spec};
use loadbench_core::engine::{DetailedRunSummary, ScenarioRunner};
use loadbench_core::metrics::DEFAULT_ERROR_RING_CAPACITY;
use loadbench_core::safety::{OperatorCliOverrides, OperatorPolicy, Redactor};
use loadbench_core::transport::{DnsMode, DnsResolver, TransportConfig};
#[cfg(not(feature = "http3"))]
use rcgen as _;

use super::execute::run_async;
use super::repeat::{
    build_repeat_run_samples, cooldown_exceeds_repeat_ceiling, repeat_ceiling_reached,
};
use super::report::format_llm_summary_line;
use super::*;
use crate::commands::common::build_ssrf_policy;
use crate::exit_codes;

fn build_run_report(
    spec: &Spec,
    summary: &loadbench_core::engine::RunSummary,
    elapsed_secs: f64,
) -> loadbench_report::RunReport {
    let stats = loadbench_report::LatencyStats {
        samples: summary.http_reqs_total,
        min: 0.0,
        mean: summary.p50_service_ms,
        p50: summary.p50_service_ms,
        p90: summary.p95_service_ms,
        p95: summary.p95_service_ms,
        p99: summary.p99_service_ms,
        max: summary.p99_service_ms,
    };
    let (_, threshold_outcomes) =
        loadbench_core::engine::evaluate_run_thresholds_detailed(&spec.thresholds, summary);
    loadbench_report::assemble_run_report(
        loadbench_report::RunReportMetadata {
            run_id: loadbench_report::generate_run_id(),
            timestamp: loadbench_report::current_utc_timestamp(),
            target: spec.target.clone(),
            duration_secs: elapsed_secs,
        },
        summary,
        stats,
        &threshold_outcomes,
    )
}

fn minimal_spec(thresholds: Vec<String>) -> Spec {
    let mut yaml = String::from(
        "version: \"1\"\nkind: \"http\"\ntarget: \"https://staging.example.com\"\nphases:\n  - name: \"p1\"\n    executor: \"constant-arrival-rate\"\n    rate: 10\n    duration: \"1s\"\nscenarios:\n  - name: \"s1\"\n    steps:\n      - get: \"/\"\n",
    );
    if !thresholds.is_empty() {
        yaml.push_str("thresholds:\n");
        for t in thresholds {
            yaml.push_str(&format!("  - \"{t}\"\n"));
        }
    }
    config::validate_str_with_env(
        &yaml,
        &ProcessEnv,
        EnvOptions {
            allow_unresolved_env: false,
        },
    )
    .expect("valid spec")
    .spec
    .expect("materialized spec")
}

fn make_summary(p50_ms: f64, p95_ms: f64, p99_ms: f64) -> loadbench_core::engine::RunSummary {
    loadbench_core::engine::RunSummary {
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
        p50_service_ms: p50_ms,
        p95_service_ms: p95_ms,
        p99_service_ms: p99_ms,
        p95_co_ms: p95_ms,
        aborted_by_circuit_breaker: false,
        aborted_by_sigint: false,
        feeder_exhausted_error: false,
        teardown: Default::default(),
        errors: Vec::new(),
        dispatch_lag_p99_ms: 0.0,
        ..Default::default()
    }
}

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

fn default_run_args(spec: PathBuf) -> RunArgs {
    RunArgs {
        max_cost_nano_usd: None,
        spec,
        dry_run: false,
        smoke: false,
        policy: None,
        allow_loopback: false,
        allow_private_cidrs: false,
        allow_hosts: None,
        max_rps: None,
        max_in_flight: None,
        output_json: None,
        baseline: None,
        min_samples: 100,
        diff_format: "markdown".to_string(),
        tui: false,
        no_tui: true,
        tls_ca: None,
        allow_non_loopback_metrics: false,
        repeat: 1,
        cooldown: "0s".to_string(),
        runs_dir: None,
        tags: Vec::new(),
    }
}

#[test]
fn execute_run_exits_3_for_disabled_features_including_dry_run_and_smoke() {
    let dir = std::env::temp_dir();
    let pid = std::process::id();

    let cases = [
        (
            "grpc",
            "version: \"1\"\nkind: \"grpc\"\ntarget: \"https://grpc.example.com:443\"\ngrpc:\n  reflection: true\nphases:\n  - name: \"p\"\n    executor: \"constant-vus\"\n    vus: 1\n    duration: \"1s\"\nscenarios:\n  - name: \"s\"\n    steps:\n      - grpc:\n          method: \"orders.v1.OrderService/Create\"\n",
        ),
        (
            "ws",
            "version: \"1\"\nkind: \"ws\"\ntarget: \"wss://ws.example.com\"\nphases:\n  - name: \"p\"\n    executor: \"constant-vus\"\n    vus: 1\n    duration: \"1s\"\nscenarios:\n  - name: \"s\"\n    steps:\n      - ws:\n          send_text: \"ping\"\n",
        ),
        (
            "sse",
            "version: \"1\"\nkind: \"sse\"\ntarget: \"https://sse.example.com\"\nphases:\n  - name: \"p\"\n    executor: \"constant-vus\"\n    vus: 1\n    duration: \"1s\"\nscenarios:\n  - name: \"s\"\n    steps:\n      - sse:\n          path: \"/events\"\n",
        ),
        (
            "llm",
            "version: \"1\"\nkind: \"llm\"\ntarget: \"https://llm.example.com\"\nphases:\n  - name: \"p\"\n    executor: \"constant-vus\"\n    vus: 1\n    duration: \"1s\"\nscenarios:\n  - name: \"s\"\n    steps:\n      - sse:\n          path: \"/v1/chat/completions\"\n          json:\n            model: \"test-model\"\n            stream: true\n",
        ),
        (
            "http3",
            "version: \"1\"\nkind: \"http3\"\ntarget: \"https://quic.example.com\"\nphases:\n  - name: \"p\"\n    executor: \"constant-vus\"\n    vus: 1\n    duration: \"1s\"\nscenarios:\n  - name: \"s\"\n    steps:\n      - get: \"/healthz\"\n",
        ),
        (
            "telemetry",
            "version: \"1\"\nkind: \"http\"\ntarget: \"https://api.example.com\"\ntelemetry:\n  otlp:\n    endpoint: \"https://otel.example.com/v1/metrics\"\nphases:\n  - name: \"p\"\n    executor: \"constant-vus\"\n    vus: 1\n    duration: \"1s\"\nscenarios:\n  - name: \"s\"\n    steps:\n      - get: \"/healthz\"\n",
        ),
        (
            "hooks",
            "version: \"1\"\nkind: \"http\"\ntarget: \"https://api.example.com\"\nhooks:\n  before_request: \"fn before_request(req) {}\"\nphases:\n  - name: \"p\"\n    executor: \"constant-vus\"\n    vus: 1\n    duration: \"1s\"\nscenarios:\n  - name: \"s\"\n    steps:\n      - get: \"/healthz\"\n",
        ),
    ];

    for (label, yaml) in cases {
        let path = dir.join(format!("loadbench_run_gate_{pid}_{label}.yaml"));
        std::fs::write(&path, yaml).unwrap();

        for (dry_run, smoke) in [(false, false), (true, false), (false, true)] {
            let mut args = default_run_args(path.clone());
            args.dry_run = dry_run;
            args.smoke = smoke;
            // In both slim builds (UnsupportedFeature) and pre-Phase-2 protocol builds (guard),
            // non-ready specs fail cleanly with ExitCode::from(3).
            if matches!(label, "grpc" | "ws" | "sse") && !cfg!(feature = "protocols")
                || label == "llm" && !cfg!(feature = "llm")
                || label == "http3" && !cfg!(feature = "http3")
                || label == "telemetry" && !cfg!(feature = "telemetry")
                || label == "hooks" && !cfg!(feature = "scripting")
            {
                assert_eq!(
                    execute_run(&args),
                    ExitCode::from(3),
                    "{label} (dry_run={dry_run}, smoke={smoke}) must exit 3"
                );
            }
        }

        let _ = std::fs::remove_file(&path);
    }
}

#[cfg(any(not(feature = "http3"), not(feature = "protocols")))]
#[tokio::test]
async fn run_async_exits_3_for_ws_and_disabled_features() {
    use loadbench_core::config::SpecKind;

    #[cfg(not(feature = "http3"))]
    {
        let mut h3_spec = minimal_spec(Vec::new());
        h3_spec.kind = SpecKind::Http3;
        let args = default_run_args(PathBuf::from("http3.yaml"));
        assert_eq!(run_async(&args, h3_spec).await, ExitCode::from(3));
    }

    #[cfg(not(feature = "protocols"))]
    {
        use loadbench_core::config::{StepConfig, WsStepConfig};
        let mut ws_spec = minimal_spec(Vec::new());
        ws_spec.kind = SpecKind::Ws;
        ws_spec.target = "wss://ws.example.com".to_string();
        ws_spec.scenarios[0].steps[0] = StepConfig {
            ws: Some(WsStepConfig::default()),
            ..Default::default()
        };
        let ws_args = default_run_args(PathBuf::from("ws.yaml"));
        assert_eq!(run_async(&ws_args, ws_spec).await, ExitCode::from(3));
    }
}

#[tokio::test]
async fn run_async_exits_3_for_unreadable_or_invalid_tls_ca() {
    let dir = std::env::temp_dir();
    let pid = std::process::id();

    let missing_ca = dir.join(format!("loadbench_missing_ca_{pid}.pem"));
    let _ = std::fs::remove_file(&missing_ca);
    let mut missing_args = default_run_args(PathBuf::from("spec.yaml"));
    missing_args.tls_ca = Some(missing_ca);
    assert_eq!(
        run_async(&missing_args, minimal_spec(Vec::new())).await,
        ExitCode::from(3)
    );

    let invalid_ca = dir.join(format!("loadbench_invalid_ca_{pid}.pem"));
    std::fs::write(&invalid_ca, "not a pem certificate").unwrap();
    let mut invalid_args = default_run_args(PathBuf::from("spec.yaml"));
    invalid_args.tls_ca = Some(invalid_ca.clone());
    assert_eq!(
        run_async(&invalid_args, minimal_spec(Vec::new())).await,
        ExitCode::from(3)
    );
    let _ = std::fs::remove_file(&invalid_ca);
}

#[cfg(feature = "protocols")]
#[test]
fn cli_execute_run_supports_grpc_dry_run_smoke_and_output_json() {
    use std::sync::atomic::Ordering;

    let (tx, rx) = std::sync::mpsc::channel();
    let (stop_tx, stop_rx) = tokio::sync::oneshot::channel::<()>();
    let server_thread = std::thread::spawn(move || {
        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        rt.block_on(async move {
            let (addr, hits, handle) = crate::test_support::spawn_h2c_grpc_echo_server().await;
            let _ = tx.send((addr, hits));
            let _ = stop_rx.await;
            handle.abort();
        });
    });
    let (addr, hits) = rx.recv().unwrap();

    let dir = std::env::temp_dir();
    let pid = std::process::id();
    let proto_path = dir.join(format!("loadbench_cli_echo_{pid}.proto"));
    std::fs::write(
        &proto_path,
        "syntax = \"proto3\";\npackage test.echo.v1;\nmessage EchoRequest { string message = 1; }\nmessage EchoReply { string message = 1; }\nservice EchoService { rpc Echo (EchoRequest) returns (EchoReply); }\n",
    )
    .unwrap();

    // 1. --dry-run with reflection: true makes zero dials and exits 0.
    let refl_yaml_path = dir.join(format!("loadbench_cli_grpc_refl_{pid}.yaml"));
    std::fs::write(
        &refl_yaml_path,
        format!(
            "version: \"1\"\nkind: \"grpc\"\ntarget: \"http://{addr}\"\ngrpc:\n  reflection: true\nphases:\n  - name: \"p1\"\n    executor: \"constant-vus\"\n    vus: 1\n    duration: \"100ms\"\nscenarios:\n  - name: \"s1\"\n    steps:\n      - grpc:\n          method: \"test.echo.v1.EchoService/Echo\"\n          json:\n            message: \"hi\"\n"
        ),
    )
    .unwrap();
    let mut dry_args = default_run_args(refl_yaml_path.clone());
    dry_args.dry_run = true;
    assert_eq!(execute_run(&dry_args), ExitCode::SUCCESS);
    assert_eq!(hits.load(Ordering::SeqCst), 0);

    // 2. --smoke and full run with --output-json using .proto file.
    let yaml_path = dir.join(format!("loadbench_cli_grpc_{pid}.yaml"));
    let out_json_path = dir.join(format!("loadbench_cli_grpc_out_{pid}.json"));
    std::fs::write(
        &yaml_path,
        format!(
            "version: \"1\"\nkind: \"grpc\"\ntarget: \"http://{addr}\"\ngrpc:\n  proto_files: [\"{}\"]\nphases:\n  - name: \"p1\"\n    executor: \"constant-vus\"\n    vus: 1\n    duration: \"120ms\"\nthresholds:\n  - \"http_req_failed == 0\"\nscenarios:\n  - name: \"s1\"\n    steps:\n      - name: \"echo\"\n        grpc:\n          method: \"test.echo.v1.EchoService/Echo\"\n          metadata:\n            authorization: \"Bearer cli_secret_token_999\"\n          json:\n            message: \"hello\"\n        checks:\n          - grpc_status: 0\n          - jsonpath: \"$.message\"\n            min_len: 1\n",
            proto_path.display()
        ),
    )
    .unwrap();

    let mut smoke_args = default_run_args(yaml_path.clone());
    smoke_args.smoke = true;
    smoke_args.allow_loopback = true;
    assert_eq!(execute_run(&smoke_args), ExitCode::SUCCESS);
    assert_eq!(hits.load(Ordering::SeqCst), 1);

    let mut run_args = default_run_args(yaml_path.clone());
    run_args.allow_loopback = true;
    run_args.output_json = Some(out_json_path.clone());
    assert_eq!(execute_run(&run_args), ExitCode::SUCCESS);
    assert!(hits.load(Ordering::SeqCst) >= 2);

    let report_raw = std::fs::read_to_string(&out_json_path).unwrap();
    let report_val: serde_json::Value = serde_json::from_str(&report_raw).unwrap();
    assert!(report_val["summary"]["http_reqs_total"].as_u64().unwrap() >= 1);
    assert_eq!(
        report_val["summary"]["http_req_failed"].as_u64().unwrap(),
        0
    );

    let _ = std::fs::remove_file(&proto_path);
    let _ = std::fs::remove_file(&refl_yaml_path);
    let _ = std::fs::remove_file(&yaml_path);
    let _ = std::fs::remove_file(&out_json_path);
    let _ = stop_tx.send(());
    let _ = server_thread.join();
}

#[cfg(feature = "protocols")]
#[test]
fn cli_execute_run_supports_ws_and_sse_dry_run_smoke_and_output_json() {
    use std::sync::atomic::Ordering;

    let (tx, rx) = std::sync::mpsc::channel();
    let (stop_tx, stop_rx) = tokio::sync::oneshot::channel::<()>();
    let server_thread = std::thread::spawn(move || {
        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        rt.block_on(async move {
            let (ws_addr, ws_hits, ws_handle) = crate::test_support::spawn_ws_echo_server().await;
            let (sse_addr, sse_hits, sse_handle) = crate::test_support::spawn_sse_server().await;
            let _ = tx.send((ws_addr, ws_hits, sse_addr, sse_hits));
            let _ = stop_rx.await;
            ws_handle.abort();
            sse_handle.abort();
        });
    });
    let (ws_addr, ws_hits, sse_addr, sse_hits) = rx.recv().unwrap();

    let dir = std::env::temp_dir();
    let pid = std::process::id();

    let ws_yaml = dir.join(format!("loadbench_cli_ws_{pid}.yaml"));
    let ws_out = dir.join(format!("loadbench_cli_ws_out_{pid}.json"));
    std::fs::write(
        &ws_yaml,
        format!(
            "version: \"1\"\nkind: \"ws\"\ntarget: \"ws://{ws_addr}\"\nphases:\n  - name: \"p1\"\n    executor: \"constant-vus\"\n    vus: 1\n    duration: \"100ms\"\nthresholds:\n  - \"http_req_failed == 0\"\nscenarios:\n  - name: \"s1\"\n    steps:\n      - name: \"ws_echo\"\n        ws:\n          path: \"/chat\"\n          send_text: '{{\"msg\":\"hello\"}}'\n          frames: 1\n        checks:\n          - jsonpath: \"$.msg\"\n            min_len: 1\n"
        ),
    )
    .unwrap();

    let mut ws_dry = default_run_args(ws_yaml.clone());
    ws_dry.dry_run = true;
    assert_eq!(execute_run(&ws_dry), ExitCode::SUCCESS);
    assert_eq!(ws_hits.load(Ordering::SeqCst), 0);

    let mut ws_smoke = default_run_args(ws_yaml.clone());
    ws_smoke.smoke = true;
    ws_smoke.allow_loopback = true;
    assert_eq!(execute_run(&ws_smoke), ExitCode::SUCCESS);
    assert_eq!(ws_hits.load(Ordering::SeqCst), 1);

    let mut ws_run = default_run_args(ws_yaml.clone());
    ws_run.allow_loopback = true;
    ws_run.output_json = Some(ws_out.clone());
    assert_eq!(execute_run(&ws_run), ExitCode::SUCCESS);
    assert!(ws_hits.load(Ordering::SeqCst) >= 2);
    let ws_report: serde_json::Value =
        serde_json::from_str(&std::fs::read_to_string(&ws_out).unwrap()).unwrap();
    assert!(ws_report["summary"]["http_reqs_total"].as_u64().unwrap() >= 1);
    assert_eq!(ws_report["summary"]["http_req_failed"].as_u64().unwrap(), 0);

    let sse_yaml = dir.join(format!("loadbench_cli_sse_{pid}.yaml"));
    let sse_out = dir.join(format!("loadbench_cli_sse_out_{pid}.json"));
    std::fs::write(
        &sse_yaml,
        format!(
            "version: \"1\"\nkind: \"sse\"\ntarget: \"http://{sse_addr}\"\nphases:\n  - name: \"p1\"\n    executor: \"constant-vus\"\n    vus: 1\n    duration: \"100ms\"\nthresholds:\n  - \"http_req_failed == 0\"\nscenarios:\n  - name: \"s1\"\n    steps:\n      - name: \"events\"\n        sse:\n          method: \"POST\"\n          path: \"/events\"\n          json:\n            topic: \"updates\"\n        checks:\n          - status: 200\n          - min_events: 2\n          - max_events: 2\n          - jsonpath: \"$[-1].status\"\n            min_len: 1\n"
        ),
    )
    .unwrap();

    let mut sse_dry = default_run_args(sse_yaml.clone());
    sse_dry.dry_run = true;
    assert_eq!(execute_run(&sse_dry), ExitCode::SUCCESS);
    assert_eq!(sse_hits.load(Ordering::SeqCst), 0);

    let mut sse_smoke = default_run_args(sse_yaml.clone());
    sse_smoke.smoke = true;
    sse_smoke.allow_loopback = true;
    assert_eq!(execute_run(&sse_smoke), ExitCode::SUCCESS);
    assert_eq!(sse_hits.load(Ordering::SeqCst), 1);

    let mut sse_run = default_run_args(sse_yaml.clone());
    sse_run.allow_loopback = true;
    sse_run.output_json = Some(sse_out.clone());
    assert_eq!(execute_run(&sse_run), ExitCode::SUCCESS);
    assert!(sse_hits.load(Ordering::SeqCst) >= 2);
    let sse_report: serde_json::Value =
        serde_json::from_str(&std::fs::read_to_string(&sse_out).unwrap()).unwrap();
    assert!(sse_report["summary"]["http_reqs_total"].as_u64().unwrap() >= 1);
    assert_eq!(
        sse_report["summary"]["http_req_failed"].as_u64().unwrap(),
        0
    );

    let _ = std::fs::remove_file(&ws_yaml);
    let _ = std::fs::remove_file(&ws_out);
    let _ = std::fs::remove_file(&sse_yaml);
    let _ = std::fs::remove_file(&sse_out);
    let _ = stop_tx.send(());
    let _ = server_thread.join();
}

#[cfg(feature = "http3")]
#[test]
fn cli_execute_run_supports_http3_dry_run_smoke_tls_ca_and_output_json() {
    use std::sync::atomic::Ordering;

    let (tx, rx) = std::sync::mpsc::channel();
    let (stop_tx, stop_rx) = tokio::sync::oneshot::channel::<()>();
    let server_thread = std::thread::spawn(move || {
        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        rt.block_on(async move {
            let (addr, cert_pem, hits, handle) = crate::test_support::spawn_h3_echo_server();
            let _ = tx.send((addr, cert_pem, hits));
            let _ = stop_rx.await;
            handle.abort();
        });
    });
    let (addr, cert_pem, hits) = rx.recv().unwrap();

    let dir = std::env::temp_dir();
    let pid = std::process::id();
    let ca_path = dir.join(format!("loadbench_cli_h3_ca_{pid}.pem"));
    let yaml_path = dir.join(format!("loadbench_cli_h3_{pid}.yaml"));
    let out_json_path = dir.join(format!("loadbench_cli_h3_out_{pid}.json"));
    std::fs::write(&ca_path, &cert_pem).unwrap();
    std::fs::write(
        &yaml_path,
        format!(
            "version: \"1\"\nkind: \"http3\"\ntarget: \"https://{addr}\"\nphases:\n  - name: \"p1\"\n    executor: \"constant-vus\"\n    vus: 1\n    duration: \"120ms\"\nthresholds:\n  - \"http_req_failed == 0\"\nscenarios:\n  - name: \"s1\"\n    steps:\n      - name: \"health\"\n        get: \"/healthz\"\n        extract:\n          tok:\n            path: \"$.secret_token\"\n            secret: true\n        checks:\n          - status: 200\n          - jsonpath: \"$.path\"\n            min_len: 1\n"
        ),
    )
    .unwrap();

    // 1. --dry-run makes zero QUIC dials and exits 0.
    let mut dry_args = default_run_args(yaml_path.clone());
    dry_args.dry_run = true;
    dry_args.tls_ca = Some(ca_path.clone());
    assert_eq!(execute_run(&dry_args), ExitCode::SUCCESS);
    assert_eq!(hits.load(Ordering::SeqCst), 0);

    // 2. --smoke --allow-loopback --tls-ca executes 1 request and exits 0.
    let mut smoke_args = default_run_args(yaml_path.clone());
    smoke_args.smoke = true;
    smoke_args.allow_loopback = true;
    smoke_args.tls_ca = Some(ca_path.clone());
    assert_eq!(execute_run(&smoke_args), ExitCode::SUCCESS);
    assert_eq!(hits.load(Ordering::SeqCst), 1);

    // 3. Full run --allow-loopback --tls-ca --output-json succeeds and writes valid JSON report.
    let mut run_args = default_run_args(yaml_path.clone());
    run_args.allow_loopback = true;
    run_args.tls_ca = Some(ca_path.clone());
    run_args.output_json = Some(out_json_path.clone());
    assert_eq!(execute_run(&run_args), ExitCode::SUCCESS);
    assert!(hits.load(Ordering::SeqCst) >= 2);

    let report_raw = std::fs::read_to_string(&out_json_path).unwrap();
    let report_val: serde_json::Value = serde_json::from_str(&report_raw).unwrap();
    assert!(report_val["summary"]["http_reqs_total"].as_u64().unwrap() >= 1);
    assert_eq!(
        report_val["summary"]["http_req_failed"].as_u64().unwrap(),
        0
    );
    assert!(!report_raw.contains("h3_cli_secret_tok_999"));

    let _ = std::fs::remove_file(&ca_path);
    let _ = std::fs::remove_file(&yaml_path);
    let _ = std::fs::remove_file(&out_json_path);
    let _ = stop_tx.send(());
    let _ = server_thread.join();
}

#[test]
fn validate_metrics_server_bind_enforces_loopback_unless_flag_set() {
    let base_yaml = "version: \"1\"\nkind: \"http\"\ntarget: \"https://api.example.com\"\nphases:\n  - name: \"p\"\n    executor: \"constant-vus\"\n    vus: 1\n    duration: \"1s\"\nscenarios:\n  - name: \"s\"\n    steps:\n      - get: \"/\"\n";
    let base_spec = config::validate_str_with_env(
        base_yaml,
        &ProcessEnv,
        EnvOptions {
            allow_unresolved_env: false,
        },
    )
    .unwrap()
    .spec
    .unwrap();

    let make_spec = |bind: &str| {
        let mut spec = base_spec.clone();
        spec.telemetry = Some(config::TelemetryConfig {
            metrics_server: Some(config::MetricsServerSpecConfig {
                bind: bind.to_string(),
                auth_token: None,
            }),
            ..Default::default()
        });
        spec
    };

    assert!(validate_metrics_server_bind(&make_spec("127.0.0.1:9090"), false).is_ok());
    assert!(validate_metrics_server_bind(&make_spec("[::1]:9090"), false).is_ok());
    assert!(validate_metrics_server_bind(&make_spec("[::ffff:127.0.0.1]:9090"), false).is_ok());

    for non_loopback in ["0.0.0.0:9090", "[::]:9090", "192.168.1.10:9090"] {
        assert!(
            validate_metrics_server_bind(&make_spec(non_loopback), false).is_err(),
            "{non_loopback} must be rejected without flag"
        );
        assert!(
            validate_metrics_server_bind(&make_spec(non_loopback), true).is_ok(),
            "{non_loopback} must be permitted with flag"
        );
    }
}

#[cfg(feature = "telemetry")]
#[test]
fn execute_run_exits_3_for_non_loopback_metrics_and_telemetry_ssrf() {
    let dir = std::env::temp_dir();
    let pid = std::process::id();

    // 1. Non-loopback metrics_server.bind without --allow-non-loopback-metrics -> exit 3
    //    in normal run, --dry-run, and --smoke.
    for bind in ["0.0.0.0:9090", "[::]:9090"] {
        let path = dir.join(format!(
            "loadbench_run_non_loopback_{pid}_{}.yaml",
            bind.replace([':', '[', ']'], "_")
        ));
        let yaml = format!(
            "version: \"1\"\nkind: \"http\"\ntarget: \"https://api.example.com\"\ntelemetry:\n  metrics_server:\n    bind: \"{bind}\"\nphases:\n  - name: \"p\"\n    executor: \"constant-vus\"\n    vus: 1\n    duration: \"1s\"\nscenarios:\n  - name: \"s\"\n    steps:\n      - get: \"/healthz\"\n"
        );
        std::fs::write(&path, yaml).unwrap();

        for (dry, smoke) in [(false, false), (true, false), (false, true)] {
            let mut args = default_run_args(path.clone());
            args.dry_run = dry;
            args.smoke = smoke;
            assert_eq!(
                execute_run(&args),
                ExitCode::from(3),
                "bind={bind} dry={dry} smoke={smoke}"
            );
        }

        // With --allow-non-loopback-metrics, --dry-run passes validation (no bind in dry_run).
        let mut allowed_dry = default_run_args(path.clone());
        allowed_dry.dry_run = true;
        allowed_dry.allow_non_loopback_metrics = true;
        assert_eq!(execute_run(&allowed_dry), ExitCode::SUCCESS);

        let _ = std::fs::remove_file(&path);
    }

    // 2. Telemetry SSRF (metadata IP) fails run and --dry-run with exit code 3.
    let ssrf_path = dir.join(format!("loadbench_run_tel_ssrf_{pid}.yaml"));
    std::fs::write(
        &ssrf_path,
        "version: \"1\"\nkind: \"http\"\ntarget: \"https://api.example.com\"\nsafety:\n  allow_hosts: [\"api.example.com\", \"169.254.169.254\"]\ntelemetry:\n  otlp:\n    endpoint: \"http://169.254.169.254/v1/metrics\"\nphases:\n  - name: \"p\"\n    executor: \"constant-vus\"\n    vus: 1\n    duration: \"1s\"\nscenarios:\n  - name: \"s\"\n    steps:\n      - get: \"/healthz\"\n",
    )
    .unwrap();
    for dry in [false, true] {
        let mut args = default_run_args(ssrf_path.clone());
        args.dry_run = dry;
        assert_eq!(execute_run(&args), ExitCode::from(3));
    }
    let _ = std::fs::remove_file(&ssrf_path);

    // 3. Swarm Note N1: spec.safety.allow_hosts does NOT block external telemetry collector in --dry-run.
    let n1_path = dir.join(format!("loadbench_run_tel_n1_{pid}.yaml"));
    std::fs::write(
        &n1_path,
        "version: \"1\"\nkind: \"http\"\ntarget: \"https://api.example.com\"\nsafety:\n  allow_hosts: [\"api.example.com\"]\ntelemetry:\n  prometheus_remote_write:\n    endpoint: \"https://prom.collector.example.org/api/v1/write\"\n  otlp:\n    endpoint: \"https://otel.collector.example.org/v1/metrics\"\nphases:\n  - name: \"p\"\n    executor: \"constant-vus\"\n    vus: 1\n    duration: \"1s\"\nscenarios:\n  - name: \"s\"\n    steps:\n      - get: \"/healthz\"\n",
    )
    .unwrap();
    let mut n1_dry = default_run_args(n1_path.clone());
    n1_dry.dry_run = true;
    assert_eq!(execute_run(&n1_dry), ExitCode::SUCCESS);
    let _ = std::fs::remove_file(&n1_path);
}

#[cfg(feature = "scripting")]
#[test]
fn execute_run_exits_3_for_rhai_compile_missing_path_unknown_jump_and_zero_policy() {
    let dir = std::env::temp_dir();
    let pid = std::process::id();

    let compile_err_path = dir.join(format!("loadbench_run_rhai_compile_{pid}.yaml"));
    std::fs::write(
        &compile_err_path,
        "version: \"1\"\nkind: \"http\"\ntarget: \"https://api.example.com\"\nphases:\n  - name: \"p\"\n    executor: \"constant-vus\"\n    vus: 1\n    duration: \"1s\"\nscenarios:\n  - name: \"s\"\n    steps:\n      - name: \"s1\"\n        get: \"/healthz\"\n        hooks:\n          before_request:\n            script: \"let x = ???;\"\n",
    )
    .unwrap();

    let missing_rhai_path = dir.join(format!("loadbench_run_rhai_missing_{pid}.yaml"));
    std::fs::write(
        &missing_rhai_path,
        format!(
            "version: \"1\"\nkind: \"http\"\ntarget: \"https://api.example.com\"\nphases:\n  - name: \"p\"\n    executor: \"constant-vus\"\n    vus: 1\n    duration: \"1s\"\nscenarios:\n  - name: \"s\"\n    steps:\n      - name: \"s1\"\n        get: \"/healthz\"\n        hooks:\n          before_request:\n            path: \"{}\"\n",
            dir.join(format!("does_not_exist_{pid}.rhai")).display()
        ),
    )
    .unwrap();

    let unknown_jump_path = dir.join(format!("loadbench_run_rhai_jump_{pid}.yaml"));
    std::fs::write(
        &unknown_jump_path,
        "version: \"1\"\nkind: \"http\"\ntarget: \"https://api.example.com\"\nphases:\n  - name: \"p\"\n    executor: \"constant-vus\"\n    vus: 1\n    duration: \"1s\"\nscenarios:\n  - name: \"s\"\n    steps:\n      - name: \"s1\"\n        get: \"/healthz\"\n        hooks:\n          after_response:\n            script: \"resp.jump_to(\\\"nonexistent_step\\\");\"\n",
    )
    .unwrap();

    for path in [&compile_err_path, &missing_rhai_path, &unknown_jump_path] {
        for (dry_run, smoke) in [(true, false), (false, true), (false, false)] {
            let mut args = default_run_args(path.clone());
            args.dry_run = dry_run;
            args.smoke = smoke;
            assert_eq!(
                execute_run(&args),
                ExitCode::from(3),
                "expected exit 3 for {} (dry_run={dry_run}, smoke={smoke})",
                path.display()
            );
        }
    }

    // Valid hooked spec with --policy max_hook_operations: 0 exits 3; without it, --dry-run exits 0.
    let valid_hook_path = dir.join(format!("loadbench_run_rhai_valid_{pid}.yaml"));
    std::fs::write(
        &valid_hook_path,
        "version: \"1\"\nkind: \"http\"\ntarget: \"https://api.example.com\"\nphases:\n  - name: \"p\"\n    executor: \"constant-vus\"\n    vus: 1\n    duration: \"1s\"\nscenarios:\n  - name: \"s\"\n    steps:\n      - name: \"s1\"\n        get: \"/healthz\"\n        hooks:\n          before_request:\n            script: \"\\\"continue\\\"\"\n",
    )
    .unwrap();
    let zero_policy_path = dir.join(format!("loadbench_run_rhai_zero_policy_{pid}.yaml"));
    std::fs::write(&zero_policy_path, "max_hook_operations: 0\n").unwrap();

    let mut zero_args = default_run_args(valid_hook_path.clone());
    zero_args.dry_run = true;
    zero_args.policy = Some(zero_policy_path.clone());
    assert_eq!(execute_run(&zero_args), ExitCode::from(3));

    let mut ok_dry = default_run_args(valid_hook_path.clone());
    ok_dry.dry_run = true;
    assert_eq!(execute_run(&ok_dry), ExitCode::SUCCESS);

    for p in [
        &compile_err_path,
        &missing_rhai_path,
        &unknown_jump_path,
        &valid_hook_path,
        &zero_policy_path,
    ] {
        let _ = std::fs::remove_file(p);
    }
}

#[cfg(not(feature = "scripting"))]
#[test]
fn execute_run_exits_3_for_hooks_when_scripting_disabled() {
    let dir = std::env::temp_dir();
    let pid = std::process::id();
    let hooked_path = dir.join(format!("loadbench_run_rhai_disabled_{pid}.yaml"));
    std::fs::write(
        &hooked_path,
        "version: \"1\"\nkind: \"http\"\ntarget: \"https://api.example.com\"\nphases:\n  - name: \"p\"\n    executor: \"constant-vus\"\n    vus: 1\n    duration: \"1s\"\nscenarios:\n  - name: \"s\"\n    steps:\n      - name: \"s1\"\n        get: \"/healthz\"\n        hooks:\n          before_request:\n            script: \"\\\"continue\\\"\"\n",
    )
    .unwrap();

    for (dry_run, smoke) in [(true, false), (false, true), (false, false)] {
        let mut args = default_run_args(hooked_path.clone());
        args.dry_run = dry_run;
        args.smoke = smoke;
        assert_eq!(
            execute_run(&args),
            ExitCode::from(3),
            "expected exit 3 when scripting disabled (dry_run={dry_run}, smoke={smoke})"
        );
    }
    let _ = std::fs::remove_file(&hooked_path);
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

#[test]
fn run_args_accepts_output_alias_and_comma_delimited_tags() {
    use clap::Parser;

    #[derive(Parser)]
    struct Cli {
        #[command(flatten)]
        args: RunArgs,
    }

    let cli = Cli::try_parse_from([
        "run",
        "spec.yaml",
        "--output",
        "out.json",
        "--runs-dir",
        "runs",
        "--tag",
        "a,b",
    ])
    .unwrap();
    assert_eq!(cli.args.output_json, Some(PathBuf::from("out.json")));
    assert_eq!(cli.args.tags, vec!["a", "b"]);
}

#[test]
fn max_cost_usd_flag_parses_to_exact_nano_usd_and_rejects_invalid_values() {
    use clap::Parser;

    #[derive(Parser)]
    struct Cli {
        #[command(flatten)]
        args: RunArgs,
    }

    let cli = Cli::try_parse_from(["run", "spec.yaml", "--max-cost-usd", "2.5"]).unwrap();
    assert_eq!(cli.args.max_cost_nano_usd, Some(2_500_000_000));
    let cli = Cli::try_parse_from(["run", "spec.yaml"]).unwrap();
    assert_eq!(cli.args.max_cost_nano_usd, None);
    for bad in ["0", "-1", "NaN", "inf", "abc", "1e-12"] {
        assert!(
            Cli::try_parse_from(["run", "spec.yaml", "--max-cost-usd", bad]).is_err(),
            "--max-cost-usd {bad} must be rejected"
        );
    }
}

#[test]
fn max_cost_usd_flag_narrows_the_effective_policy() {
    let cli = OperatorCliOverrides {
        max_estimated_cost_usd: Some(3_000_000_000),
        ..Default::default()
    };
    let spec_safety = loadbench_core::config::SafetyConfig {
        max_estimated_cost_usd: Some(5_000_000_000),
        ..Default::default()
    };
    let eff = OperatorPolicy::from_cli(&cli).intersect(&spec_safety);
    assert_eq!(eff.max_estimated_cost_usd, Some(3_000_000_000));
    assert!(!eff.operator_managed, "CLI-only runs are standalone");
}

#[test]
fn post_run_error_exit_code_gives_sigint_precedence_over_3_and_4() {
    // Post-run report/history (4) and --baseline (3) errors return 130 after SIGINT.
    assert_eq!(post_run_error_exit_code(true, exit_codes::INTERNAL), 130);
    assert_eq!(post_run_error_exit_code(true, exit_codes::CONFIG), 130);
    // Without SIGINT, the underlying error code is preserved (never masked by ABORTED).
    assert_eq!(post_run_error_exit_code(false, exit_codes::INTERNAL), 4);
    assert_eq!(post_run_error_exit_code(false, exit_codes::CONFIG), 3);
    // Late errors after repeat iterations also yield 130 whenever SIGINT was observed.
    for any_aborted in [false, true] {
        for late_code in [exit_codes::CONFIG, exit_codes::INTERNAL] {
            assert_eq!(
                exit_codes::load_run_exit_code(true, any_aborted, Some(late_code), false),
                exit_codes::SIGINT
            );
        }
    }
    assert_eq!(
        exit_codes::sigint_supersedes_abort_note(true, true),
        Some(exit_codes::SIGINT_SUPERSEDES_ABORT_NOTE)
    );
}

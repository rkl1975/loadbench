use std::path::PathBuf;
use std::process::ExitCode;

use loadbench_core::config::{self, EnvOptions, ProcessEnv};
use loadbench_core::safety::Redactor;
use loadbench_core::schedule::AlertFormat;

use super::super::ScheduleArgs;
use super::super::loop_runner::schedule_async;
use super::unique_temp_path;

#[cfg(feature = "protocols")]
#[tokio::test]
async fn schedule_async_once_executes_grpc_spec_and_evaluates_thresholds() {
    let (addr, hits, handle) = crate::test_support::spawn_h2c_grpc_echo_server().await;
    let proto_path = unique_temp_path("loadbench_sched_echo", "proto");
    std::fs::write(
        &proto_path,
        "syntax = \"proto3\";\npackage test.echo.v1;\nmessage EchoRequest { string message = 1; }\nmessage EchoReply { string message = 1; }\nservice EchoService { rpc Echo (EchoRequest) returns (EchoReply); }\n",
    )
    .unwrap();

    let yaml = format!(
        "version: \"1\"\nkind: \"grpc\"\ntarget: \"http://{addr}\"\ngrpc:\n  proto_files: [\"{}\"]\nphases:\n  - name: \"p1\"\n    executor: \"constant-vus\"\n    vus: 1\n    duration: \"100ms\"\nthresholds:\n  - \"http_req_failed == 0\"\nscenarios:\n  - name: \"s1\"\n    steps:\n      - name: \"echo\"\n        grpc:\n          method: \"test.echo.v1.EchoService/Echo\"\n          json:\n            message: \"sched\"\n        checks:\n          - grpc_status: 0\n          - jsonpath: \"$.message\"\n            min_len: 1\n",
        proto_path.display()
    );
    let spec = config::validate_str_with_env(
        &yaml,
        &ProcessEnv,
        EnvOptions {
            allow_unresolved_env: false,
        },
    )
    .expect("valid grpc spec")
    .spec
    .expect("materialized grpc spec");

    let args = ScheduleArgs {
        max_cost_nano_usd: None,
        spec: PathBuf::from("grpc.yaml"),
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
    let _ = std::fs::remove_file(&proto_path);
    handle.abort();
    assert_eq!(code, ExitCode::SUCCESS);
    assert!(hits.load(std::sync::atomic::Ordering::SeqCst) >= 1);
}

#[cfg(feature = "protocols")]
#[tokio::test]
async fn schedule_async_once_executes_ws_and_sse_specs_and_evaluates_thresholds() {
    let (ws_addr, ws_hits, ws_handle) = crate::test_support::spawn_ws_echo_server().await;
    let (sse_addr, sse_hits, sse_handle) = crate::test_support::spawn_sse_server().await;

    let ws_yaml = format!(
        "version: \"1\"\nkind: \"ws\"\ntarget: \"ws://{ws_addr}\"\nphases:\n  - name: \"p1\"\n    executor: \"constant-vus\"\n    vus: 1\n    duration: \"100ms\"\nthresholds:\n  - \"http_req_failed == 0\"\nscenarios:\n  - name: \"s1\"\n    steps:\n      - name: \"echo\"\n        ws:\n          path: \"/stream\"\n          send_text: '{{\"ping\":true}}'\n        checks:\n          - jsonpath: \"$.ping\"\n"
    );
    let ws_spec = config::validate_str_with_env(
        &ws_yaml,
        &ProcessEnv,
        EnvOptions {
            allow_unresolved_env: false,
        },
    )
    .expect("valid ws spec")
    .spec
    .expect("materialized ws spec");

    let args = ScheduleArgs {
        max_cost_nano_usd: None,
        spec: PathBuf::from("ws.yaml"),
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
    let ws_code = schedule_async(&args, ws_spec, None, AlertFormat::Generic, Redactor::new()).await;
    ws_handle.abort();
    assert_eq!(ws_code, ExitCode::SUCCESS);
    assert!(ws_hits.load(std::sync::atomic::Ordering::SeqCst) >= 1);

    let sse_yaml = format!(
        "version: \"1\"\nkind: \"sse\"\ntarget: \"http://{sse_addr}\"\nphases:\n  - name: \"p1\"\n    executor: \"constant-vus\"\n    vus: 1\n    duration: \"100ms\"\nthresholds:\n  - \"http_req_failed == 0\"\nscenarios:\n  - name: \"s1\"\n    steps:\n      - name: \"events\"\n        sse:\n          path: \"/events\"\n        checks:\n          - status: 200\n          - min_events: 2\n"
    );
    let sse_spec = config::validate_str_with_env(
        &sse_yaml,
        &ProcessEnv,
        EnvOptions {
            allow_unresolved_env: false,
        },
    )
    .expect("valid sse spec")
    .spec
    .expect("materialized sse spec");

    let sse_code =
        schedule_async(&args, sse_spec, None, AlertFormat::Generic, Redactor::new()).await;
    sse_handle.abort();
    assert_eq!(sse_code, ExitCode::SUCCESS);
    assert!(sse_hits.load(std::sync::atomic::Ordering::SeqCst) >= 1);
}

#[cfg(feature = "http3")]
#[tokio::test]
async fn schedule_async_once_executes_http3_spec_with_tls_ca_and_evaluates_thresholds() {
    let (addr, cert_pem, hits, handle) = crate::test_support::spawn_h3_echo_server();
    let ca_path = unique_temp_path("loadbench_sched_h3_ca", "pem");
    std::fs::write(&ca_path, &cert_pem).unwrap();

    let yaml = format!(
        "version: \"1\"\nkind: \"http3\"\ntarget: \"https://{addr}\"\nphases:\n  - name: \"p1\"\n    executor: \"constant-vus\"\n    vus: 1\n    duration: \"120ms\"\nthresholds:\n  - \"http_req_failed == 0\"\nscenarios:\n  - name: \"s1\"\n    steps:\n      - name: \"health\"\n        get: \"/healthz\"\n        checks:\n          - status: 200\n          - jsonpath: \"$.path\"\n            min_len: 1\n"
    );
    let spec = config::validate_str_with_env(
        &yaml,
        &ProcessEnv,
        EnvOptions {
            allow_unresolved_env: false,
        },
    )
    .expect("valid http3 spec")
    .spec
    .expect("materialized http3 spec");

    let args = ScheduleArgs {
        max_cost_nano_usd: None,
        spec: PathBuf::from("http3.yaml"),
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
        tls_ca: Some(ca_path.clone()),
        allow_non_loopback_metrics: false,
    };
    let code = schedule_async(&args, spec, None, AlertFormat::Generic, Redactor::new()).await;
    let _ = std::fs::remove_file(&ca_path);
    handle.abort();
    assert_eq!(code, ExitCode::SUCCESS);
    assert!(hits.load(std::sync::atomic::Ordering::SeqCst) >= 1);
}

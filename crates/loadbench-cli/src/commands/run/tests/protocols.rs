use std::process::ExitCode;
use std::sync::atomic::Ordering;

use super::super::execute_run;
use super::default_run_args;

#[cfg(feature = "protocols")]
#[test]
fn cli_execute_run_supports_grpc_dry_run_smoke_and_output_json() {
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

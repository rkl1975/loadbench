use super::harness::*;

// ============================================================================
// Tier 5: White-Box Adversarial Coverage Hardening
// ============================================================================

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn t5_01_ssrf_nat64_and_ipv4_compatible_v6_blocked_e2e() {
    let tmp = TempDir::new("t5_01");

    for (idx, target) in [
        "http://[64:ff9b::169.254.169.254]",
        "http://[64:ff9b::127.0.0.1]",
        "http://[::127.0.0.1]",
        "http://[::169.254.169.254]",
        "http://[64:ff9b:1::169.254.169.254]",
        "http://[::ffff:0:169.254.169.254]",
        "http://[::ffff:0:127.0.0.1]",
        "http://[2002:a9fe:a9fe::1]",
        "http://[2001:0:4136:e378:8000:63bf:5601:5601]",
    ]
    .iter()
    .enumerate()
    {
        let rep = tmp.path().join(format!("http_{idx}.json"));
        let spec = tmp.write_file(
            &format!("http_ssrf_{idx}.yaml"),
            format!(
                r#"
version: "1"
kind: "http"
target: "{target}"
timeouts:
  connect: "100ms"
  request: "100ms"
phases:
  - name: "p1"
    executor: "constant-vus"
    vus: 1
    duration: "80ms"
scenarios:
  - name: "s1"
    steps:
      - get: "/"
thresholds:
  - "http_req_failed == 0"
"#
            ),
        );
        let res = run_cli_async(
            vec![
                "run".into(),
                "--output-json".into(),
                rep.to_str().unwrap().into(),
                spec.to_str().unwrap().into(),
            ],
            vec![],
            None,
        )
        .await;
        assert_eq!(
            res.code,
            Some(1),
            "HTTP NAT64/IPv4-compat SSRF {target} expected exit 1: stderr={}",
            res.stderr
        );
        let report: serde_json::Value =
            serde_json::from_str(&std::fs::read_to_string(&rep).unwrap()).unwrap();
        let failed = report["summary"]["http_req_failed"].as_u64().unwrap();
        let total = report["summary"]["http_reqs_total"].as_u64().unwrap();
        assert!(total > 0 && failed == total, "report={report}");
        let errs = report["errors"].to_string().to_ascii_lowercase();
        assert!(
            errs.contains("ssrf") || errs.contains("blocked"),
            "expected SSRF block in report[errors] for {target}: {errs}"
        );
    }

    #[cfg(feature = "protocols")]
    {
        let (proto_path, inc_dir, _) = write_orders_proto_tree(tmp.path());
        let grpc_rep = tmp.path().join("grpc_nat64.json");
        let grpc_spec = tmp.write_file(
            "grpc_nat64.yaml",
            format!(
                r#"
version: "1"
kind: "grpc"
target: "http://[64:ff9b::169.254.169.254]:443"
grpc:
  proto_files: ["{}"]
  include_paths: ["{}", "{}"]
timeouts:
  connect: "100ms"
  request: "100ms"
phases:
  - name: "p1"
    executor: "constant-vus"
    vus: 1
    duration: "80ms"
scenarios:
  - name: "s1"
    steps:
      - grpc:
          method: "orders.v1.OrderService/CreateOrder"
          json:
            account_id: "ssrf"
            amount: {{ currency: "USD", units: 1 }}
thresholds:
  - "http_req_failed == 0"
"#,
                proto_path.display(),
                inc_dir.display(),
                proto_path.parent().unwrap().display(),
            ),
        );
        let grpc_res = run_cli_async(
            vec![
                "run".into(),
                "--output-json".into(),
                grpc_rep.to_str().unwrap().into(),
                grpc_spec.to_str().unwrap().into(),
            ],
            vec![],
            None,
        )
        .await;
        assert_eq!(grpc_res.code, Some(1), "stderr={}", grpc_res.stderr);
        let report: serde_json::Value =
            serde_json::from_str(&std::fs::read_to_string(&grpc_rep).unwrap()).unwrap();
        assert!(
            report["errors"]
                .to_string()
                .to_ascii_lowercase()
                .contains("ssrf"),
            "report={report}"
        );

        for (ws_name, ws_target) in [
            ("ws_compat", "ws://[::127.0.0.1]:8080"),
            ("ws_rfc2765", "ws://[::ffff:0:127.0.0.1]:59998"),
            ("ws_6to4", "ws://[2002:a9fe:a9fe::1]:8080"),
        ] {
            let ws_rep = tmp.path().join(format!("{ws_name}.json"));
            let ws_spec = tmp.write_file(
                &format!("{ws_name}.yaml"),
                format!(
                    r#"
version: "1"
kind: "ws"
target: "{ws_target}"
timeouts:
  connect: "100ms"
  request: "100ms"
phases:
  - name: "p1"
    executor: "constant-vus"
    vus: 1
    duration: "80ms"
scenarios:
  - name: "s1"
    steps:
      - ws:
          path: "/ws"
          send_text: "hi"
thresholds:
  - "http_req_failed == 0"
"#
                ),
            );
            let ws_res = run_cli_async(
                vec![
                    "run".into(),
                    "--output-json".into(),
                    ws_rep.to_str().unwrap().into(),
                    ws_spec.to_str().unwrap().into(),
                ],
                vec![],
                None,
            )
            .await;
            assert_eq!(ws_res.code, Some(1), "{ws_target} stderr={}", ws_res.stderr);
            let ws_report: serde_json::Value =
                serde_json::from_str(&std::fs::read_to_string(&ws_rep).unwrap()).unwrap();
            let errs = ws_report["errors"].to_string().to_ascii_lowercase();
            assert!(
                errs.contains("ssrf") || errs.contains("blocked"),
                "expected SSRF block for {ws_target} before connect, got errors={errs}"
            );
        }

        let sse_rep = tmp.path().join("sse_nat64.json");
        let sse_spec = tmp.write_file(
            "sse_nat64.yaml",
            r#"
version: "1"
kind: "sse"
target: "http://[64:ff9b::127.0.0.1]:8080"
timeouts:
  connect: "100ms"
  request: "100ms"
phases:
  - name: "p1"
    executor: "constant-vus"
    vus: 1
    duration: "80ms"
scenarios:
  - name: "s1"
    steps:
      - sse:
          path: "/events"
thresholds:
  - "http_req_failed == 0"
"#,
        );
        let sse_res = run_cli_async(
            vec![
                "run".into(),
                "--output-json".into(),
                sse_rep.to_str().unwrap().into(),
                sse_spec.to_str().unwrap().into(),
            ],
            vec![],
            None,
        )
        .await;
        assert_eq!(sse_res.code, Some(1), "stderr={}", sse_res.stderr);
    }

    #[cfg(feature = "http3")]
    {
        let h3_rep = tmp.path().join("h3_nat64.json");
        let h3_spec = tmp.write_file(
            "h3_nat64.yaml",
            r#"
version: "1"
kind: "http3"
target: "https://[64:ff9b::169.254.169.254]:443"
timeouts:
  connect: "100ms"
  tls: "100ms"
  request: "100ms"
phases:
  - name: "p1"
    executor: "constant-vus"
    vus: 1
    duration: "80ms"
scenarios:
  - name: "s1"
    steps:
      - get: "/"
thresholds:
  - "http_req_failed == 0"
"#,
        );
        let h3_res = run_cli_async(
            vec![
                "run".into(),
                "--output-json".into(),
                h3_rep.to_str().unwrap().into(),
                h3_spec.to_str().unwrap().into(),
            ],
            vec![],
            None,
        )
        .await;
        assert_eq!(h3_res.code, Some(1), "stderr={}", h3_res.stderr);
    }

    #[cfg(feature = "telemetry")]
    {
        let tel_spec = tmp.write_file(
            "tel_nat64.yaml",
            r#"
version: "1"
kind: "http"
target: "https://api.example.com"
telemetry:
  otlp:
    endpoint: "http://[64:ff9b::169.254.169.254]/v1/metrics"
phases:
  - name: "p1"
    executor: "constant-vus"
    vus: 1
    duration: "100ms"
scenarios:
  - name: "s1"
    steps:
      - get: "/"
"#,
        );
        let tel_res = run_cli(&["run", "--dry-run", tel_spec.to_str().unwrap()], &[], None);
        assert_eq!(tel_res.code, Some(3), "stderr={}", tel_res.stderr);
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn t5_02_smoke_runtime_vs_config_exit_code_parity() {
    let tmp = TempDir::new("t5_02");
    let closed_port = reserve_ephemeral_port();

    // 1. HTTP setup transport failure under --smoke must exit 4 (matching `loadbench run`), not 3.
    let setup_fail = tmp.write_file(
        "setup_fail.yaml",
        format!(
            r#"
version: "1"
kind: "http"
target: "http://127.0.0.1:{closed_port}"
timeouts:
  connect: "200ms"
  request: "200ms"
setup:
  - get: "/init"
phases:
  - name: "p1"
    executor: "constant-vus"
    vus: 1
    duration: "100ms"
scenarios:
  - name: "s1"
    steps:
      - get: "/"
"#
        ),
    );
    let smoke_setup = run_cli_async(
        vec![
            "run".into(),
            "--allow-loopback".into(),
            "--smoke".into(),
            setup_fail.to_str().unwrap().into(),
        ],
        vec![],
        None,
    )
    .await;
    assert_eq!(
        smoke_setup.code,
        Some(4),
        "run --smoke setup transport failure must exit 4: stdout={} stderr={}",
        smoke_setup.stdout,
        smoke_setup.stderr
    );

    // 2. Config/template failure under --smoke still exits 3.
    let template_fail = tmp.write_file(
        "template_fail.yaml",
        format!(
            r#"
version: "1"
kind: "http"
target: "http://127.0.0.1:{closed_port}"
phases:
  - name: "p1"
    executor: "constant-vus"
    vus: 1
    duration: "100ms"
scenarios:
  - name: "s1"
    steps:
      - get: "/items/${{MISSING_ENV_T5}}"
"#
        ),
    );
    let smoke_cfg = run_cli_async(
        vec![
            "run".into(),
            "--allow-loopback".into(),
            "--smoke".into(),
            template_fail.to_str().unwrap().into(),
        ],
        vec![],
        None,
    )
    .await;
    assert_eq!(
        smoke_cfg.code,
        Some(3),
        "run --smoke unresolved env config failure must exit 3: stderr={}",
        smoke_cfg.stderr
    );

    // 3. gRPC reflection connection failure under --smoke must exit 4 (matching `loadbench run`).
    #[cfg(feature = "protocols")]
    {
        let grpc_refl_closed = tmp.write_file(
            "grpc_refl_closed.yaml",
            format!(
                r#"
version: "1"
kind: "grpc"
target: "http://127.0.0.1:{closed_port}"
grpc:
  reflection: true
timeouts:
  connect: "200ms"
  request: "200ms"
phases:
  - name: "p1"
    executor: "constant-vus"
    vus: 1
    duration: "100ms"
scenarios:
  - name: "s1"
    steps:
      - grpc:
          method: "orders.v1.OrderService/CreateOrder"
          json: {{}}
"#
            ),
        );
        let smoke_refl = run_cli_async(
            vec![
                "run".into(),
                "--allow-loopback".into(),
                "--smoke".into(),
                grpc_refl_closed.to_str().unwrap().into(),
            ],
            vec![],
            None,
        )
        .await;
        assert_eq!(
            smoke_refl.code,
            Some(4),
            "run --smoke reflection connection refused must exit 4: stderr={}",
            smoke_refl.stderr
        );
    }
}

#[cfg(feature = "mcp")]
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn t5_03_mcp_ephemeral_http_port_zero_host_allowlist() {
    use std::io::BufRead;
    use std::process::{Command, Stdio};

    let tmp = TempDir::new("t5_03");
    let mut cmd = Command::new(loadbench_bin());
    cmd.args([
        "mcp",
        "--http",
        "127.0.0.1:0",
        "--bearer-token",
        "t5-ephemeral-tok",
        "--workspace-root",
        tmp.path().to_str().unwrap(),
    ])
    .stdin(Stdio::null())
    .stdout(Stdio::null())
    .stderr(Stdio::piped());
    let mut child = cmd.spawn().expect("spawn loadbench mcp --http 127.0.0.1:0");
    let stderr = child.stderr.take().expect("mcp stderr");
    let (tx, rx) = std::sync::mpsc::channel();
    std::thread::spawn(move || {
        let reader = std::io::BufReader::new(stderr);
        for line in reader.lines().map_while(Result::ok) {
            let _ = tx.send(line);
        }
    });

    let deadline = tokio::time::Instant::now() + std::time::Duration::from_secs(10);
    let mut found_addr = None;
    while tokio::time::Instant::now() < deadline {
        while let Ok(line) = rx.try_recv() {
            if let Some(rest) = line.strip_prefix("loadbench mcp: listening on http://")
                && let Some(addr_str) = rest.strip_suffix("/mcp")
                && let Ok(addr) = addr_str.trim().parse::<std::net::SocketAddr>()
            {
                found_addr = Some(addr);
                break;
            }
        }
        if found_addr.is_some() {
            break;
        }
        if let Ok(Some(st)) = child.try_wait() {
            panic!("loadbench mcp --http 127.0.0.1:0 exited early: {st}");
        }
        tokio::time::sleep(std::time::Duration::from_millis(20)).await;
    }
    let bound_addr = found_addr.expect("timed out waiting for mcp --http 127.0.0.1:0 listen addr");
    assert_ne!(bound_addr.port(), 0);

    let init_payload = serde_json::json!({
        "jsonrpc": "2.0",
        "id": 1,
        "method": "initialize",
        "params": {
            "protocolVersion": "2025-03-26",
            "capabilities": {},
            "clientInfo": { "name": "t5-ephemeral", "version": "0.4.0" }
        }
    })
    .to_string();

    // Valid Host: 127.0.0.1:<actual_port> must succeed with 200 OK.
    let host_header = format!("127.0.0.1:{}", bound_addr.port());
    let (ok_status, _, ok_body) = send_raw_http_request(
        bound_addr,
        "POST",
        "/mcp",
        &[
            ("Host", host_header.as_str()),
            ("Authorization", "Bearer t5-ephemeral-tok"),
            ("Content-Type", "application/json"),
            ("Accept", "application/json, text/event-stream"),
        ],
        init_payload.as_bytes(),
    )
    .await;
    assert_eq!(
        ok_status, 200,
        "valid Host {host_header} rejected: {ok_body}"
    );

    // Disallowed Host: evil.test must still be rejected with 403 Forbidden.
    let (evil_status, _, evil_body) = send_raw_http_request(
        bound_addr,
        "POST",
        "/mcp",
        &[
            ("Host", "evil.test"),
            ("Authorization", "Bearer t5-ephemeral-tok"),
            ("Content-Type", "application/json"),
            ("Accept", "application/json, text/event-stream"),
        ],
        init_payload.as_bytes(),
    )
    .await;
    assert_eq!(evil_status, 403, "evil.test Host not rejected: {evil_body}");

    let _ = child.kill();
    let _ = child.wait();
}

#[cfg(all(feature = "mcp", feature = "protocols"))]
#[test]
fn t5_04_mcp_validate_spec_and_run_test_size_cap_parity_proto() {
    let tmp = TempDir::new("t5_04_proto");
    let over_16mib = vec![b'a'; 16 * 1024 * 1024 + 32];
    tmp.write_file("protos/big.proto", &over_16mib);
    tmp.write_file("protos/big.binpb", &over_16mib);

    let mut client = McpStdioClient::spawn(
        &["--workspace-root", tmp.path().to_str().unwrap()],
        &[],
        None,
    );

    for (field, expected_bytes) in [
        ("descriptor_set: \"protos/big.binpb\"", "16777216"),
        ("proto_files: [\"protos/big.proto\"]", "16777216"),
    ] {
        let spec = format!(
            r#"
version: "1"
kind: "grpc"
target: "https://api.example.com:443"
grpc:
  {field}
phases:
  - name: "p1"
    executor: "constant-vus"
    vus: 1
    duration: "1s"
scenarios:
  - name: "s1"
    steps:
      - grpc:
          method: "orders.v1.OrderService/CreateOrder"
          json: {{}}
"#
        );
        let val = client
            .call_tool("validate_spec", serde_json::json!({ "spec_yaml": spec }))
            .unwrap();
        assert_eq!(val["valid"], false, "val={val}");
        assert!(val.to_string().contains(expected_bytes), "val={val}");

        let err = client
            .call_tool("run_test", serde_json::json!({ "spec_yaml": spec }))
            .expect_err("run_test must reject oversized gRPC file");
        assert_eq!(err["code"].as_i64(), Some(-32602), "err={err}");
        assert!(err.to_string().contains(expected_bytes), "err={err}");
    }
}

#[cfg(all(feature = "mcp", feature = "scripting"))]
#[test]
fn t5_04_mcp_validate_spec_and_run_test_size_cap_parity_rhai() {
    let tmp = TempDir::new("t5_04_rhai");
    let over_1mib = vec![b'/'; 1024 * 1024 + 32];
    tmp.write_file("hooks/big.rhai", &over_1mib);

    let mut client = McpStdioClient::spawn(
        &[
            "--workspace-root",
            tmp.path().to_str().unwrap(),
            "--allow-rhai",
        ],
        &[],
        None,
    );

    let rhai_spec = r#"
version: "1"
kind: "http"
target: "https://api.example.com"
hooks:
  before_request:
    path: "hooks/big.rhai"
phases:
  - name: "p1"
    executor: "constant-vus"
    vus: 1
    duration: "1s"
scenarios:
  - name: "s1"
    steps:
      - get: "/"
"#;
    let val = client
        .call_tool(
            "validate_spec",
            serde_json::json!({ "spec_yaml": rhai_spec }),
        )
        .unwrap();
    assert_eq!(val["valid"], false, "val={val}");
    assert!(val.to_string().contains("1048576"), "val={val}");

    let err = client
        .call_tool("run_test", serde_json::json!({ "spec_yaml": rhai_spec }))
        .expect_err("run_test must reject >1MiB .rhai");
    assert_eq!(err["code"].as_i64(), Some(-32602), "err={err}");
    assert!(err.to_string().contains("1048576"), "err={err}");
}

#[cfg(feature = "scripting")]
#[test]
fn t5_05_cli_validate_rhai_compilation_and_jump_target_parity() {
    let tmp = TempDir::new("t5_05");

    let bad_syntax = tmp.write_file(
        "bad_syntax.yaml",
        r#"
version: "1"
kind: "http"
target: "https://api.example.com"
hooks:
  before_request:
    script: "fn before_request(req { broken"
phases:
  - name: "p1"
    executor: "constant-vus"
    vus: 1
    duration: "1s"
scenarios:
  - name: "s1"
    steps:
      - get: "/"
"#,
    );
    let r1 = run_cli(&["validate", bad_syntax.to_str().unwrap()], &[], None);
    assert_eq!(r1.code, Some(3), "stderr={}", r1.stderr);

    let missing_file = tmp.write_file(
        "missing_file.yaml",
        r#"
version: "1"
kind: "http"
target: "https://api.example.com"
hooks:
  before_request:
    path: "no_such_hook.rhai"
phases:
  - name: "p1"
    executor: "constant-vus"
    vus: 1
    duration: "1s"
scenarios:
  - name: "s1"
    steps:
      - get: "/"
"#,
    );
    let r2 = run_cli(&["validate", missing_file.to_str().unwrap()], &[], None);
    assert_eq!(r2.code, Some(3), "stderr={}", r2.stderr);

    let bad_jump = tmp.write_file(
        "bad_jump.yaml",
        r#"
version: "1"
kind: "http"
target: "https://api.example.com"
hooks:
  after_response:
    script: |
      fn after_response(resp) {
        resp.jump_to("missing_target")
      }
phases:
  - name: "p1"
    executor: "constant-vus"
    vus: 1
    duration: "1s"
scenarios:
  - name: "s1"
    steps:
      - name: "step_1"
        get: "/"
"#,
    );
    let r3 = run_cli(&["validate", bad_jump.to_str().unwrap()], &[], None);
    assert_eq!(r3.code, Some(3), "stderr={}", r3.stderr);
    assert!(
        r3.stderr.contains("missing_target"),
        "expected jump target name in validate stderr: {}",
        r3.stderr
    );

    let good_script = tmp.write_file(
        "good_hook.rhai",
        r#"
fn after_response(resp) {
  resp.jump_to("step_2")
}
"#,
    );
    let valid_spec = tmp.write_file(
        "valid_rhai.yaml",
        format!(
            r#"
version: "1"
kind: "http"
target: "https://api.example.com"
hooks:
  after_response:
    path: "{}"
phases:
  - name: "p1"
    executor: "constant-vus"
    vus: 1
    duration: "1s"
scenarios:
  - name: "s1"
    steps:
      - name: "step_1"
        get: "/"
      - name: "step_2"
        get: "/next"
"#,
            good_script.display()
        ),
    );
    let r4 = run_cli(&["validate", valid_spec.to_str().unwrap()], &[], None);
    assert_eq!(r4.code, Some(0), "stderr={}", r4.stderr);
}

#[cfg(feature = "cluster")]
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn t5_06_cluster_coordinator_connections_zero_and_missing_proto_exit_3() {
    let tmp = TempDir::new("t5_06");
    let http_spec = tmp.write_file(
        "http_ok.yaml",
        r#"
version: "1"
kind: "http"
target: "http://127.0.0.1:8080"
phases:
  - name: "p1"
    executor: "constant-vus"
    vus: 1
    duration: "1s"
scenarios:
  - name: "s1"
    steps:
      - get: "/"
"#,
    );
    let zero_conn_res = run_cli_async(
        vec![
            "coordinator".into(),
            "--listen".into(),
            "127.0.0.1:0".into(),
            "--allow-insecure-http".into(),
            "--token".into(),
            "t5-tok".into(),
            "--min-workers".into(),
            "1".into(),
            "--connections".into(),
            "0".into(),
            "--allow-loopback".into(),
            "--spec".into(),
            http_spec.to_str().unwrap().into(),
        ],
        vec![],
        None,
    )
    .await;
    assert!(
        zero_conn_res.code == Some(2) || zero_conn_res.code == Some(3),
        "coordinator --connections 0 must be rejected cleanly: {zero_conn_res:?}"
    );
    assert!(
        !zero_conn_res.stdout.contains("coordinator listening on"),
        "coordinator --connections 0 must not start listening: {}",
        zero_conn_res.stdout
    );

    #[cfg(feature = "protocols")]
    {
        let missing_proto = tmp.write_file(
            "missing_proto.yaml",
            r#"
version: "1"
kind: "grpc"
target: "http://127.0.0.1:50051"
grpc:
  proto_files: ["does_not_exist.proto"]
phases:
  - name: "p1"
    executor: "constant-vus"
    vus: 1
    duration: "1s"
scenarios:
  - name: "s1"
    steps:
      - grpc:
          method: "orders.v1.OrderService/CreateOrder"
          json: {}
"#,
        );
        let coord_res = run_cli_async(
            vec![
                "coordinator".into(),
                "--listen".into(),
                "127.0.0.1:0".into(),
                "--allow-insecure-http".into(),
                "--token".into(),
                "t5-tok".into(),
                "--min-workers".into(),
                "1".into(),
                "--allow-loopback".into(),
                "--spec".into(),
                missing_proto.to_str().unwrap().into(),
            ],
            vec![],
            None,
        )
        .await;
        assert_eq!(
            coord_res.code,
            Some(3),
            "coordinator missing .proto must exit 3: stdout={} stderr={}",
            coord_res.stdout,
            coord_res.stderr
        );
    }
}

#[cfg(feature = "mcp")]
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn t5_07_mcp_get_results_redacts_secret_in_run_entry_error() {
    let tmp = TempDir::new("t5_07");
    let (http_addr, _cap, http_srv) =
        spawn_mock_http_router(|_req| MockHttpReply::text(500, "internal failure")).await;

    let secret_val = "mcp_setup_err_secret_991";
    let spec_yaml = format!(
        r#"
version: "1"
kind: "http"
target: "http://{http_addr}"
setup:
  - get: "/auth?token=${{MCP_RUN_ERR_SECRET}}"
phases:
  - name: "p1"
    executor: "constant-vus"
    vus: 1
    duration: "200ms"
scenarios:
  - name: "s1"
    steps:
      - get: "/"
"#
    );

    let ws_str = tmp.path().to_string_lossy().to_string();
    let res = tokio::task::spawn_blocking(move || {
        let mut mcp = McpStdioClient::spawn(
            &[
                "--workspace-root",
                &ws_str,
                "--allow-setup-teardown",
                "--env-allow",
                "MCP_RUN_ERR_SECRET",
                "--allow-loopback",
            ],
            &[("MCP_RUN_ERR_SECRET", secret_val)],
            None,
        );
        let run = mcp
            .call_tool("run_test", serde_json::json!({ "spec_yaml": spec_yaml }))
            .expect("run_test");
        let run_id = run["run_id"].as_str().unwrap().to_string();

        let deadline = std::time::Instant::now() + std::time::Duration::from_secs(10);
        loop {
            let r = mcp
                .call_tool("get_results", serde_json::json!({ "run_id": run_id }))
                .expect("get_results");
            if r["status"] != "running" {
                return r;
            }
            assert!(
                std::time::Instant::now() < deadline,
                "timed out waiting for failing setup MCP run: last={r}"
            );
            std::thread::sleep(std::time::Duration::from_millis(50));
        }
    })
    .await
    .unwrap();

    assert_eq!(res["status"], "failed", "res={res}");
    let err_str = res["error"].as_str().unwrap_or("");
    assert!(
        !err_str.contains(secret_val) && !res.to_string().contains(secret_val),
        "secret leaked in MCP RunEntry.error: {res}"
    );
    assert!(
        err_str.contains("[REDACTED]"),
        "expected [REDACTED] in MCP RunEntry.error: {res}"
    );

    http_srv.abort();
}

#[cfg(all(unix, feature = "protocols"))]
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn t5_08_sse_graceful_sigint_runs_teardown_deterministically() {
    use std::process::{Command, Stdio};
    use std::sync::atomic::AtomicUsize;

    let tmp = TempDir::new("t5_08");
    let (sse_addr, sse_cap, sse_srv) = spawn_sse_mock_server(SseMockBehavior::Events {
        count: 5,
        ttfe_delay: std::time::Duration::from_millis(50),
        inter_delay: std::time::Duration::from_millis(200),
        payload_prefix: "chunk".into(),
    })
    .await;

    let teardown_hits = std::sync::Arc::new(AtomicUsize::new(0));
    let teardown_hits_ref = std::sync::Arc::clone(&teardown_hits);
    let (td_addr, _td_cap, td_srv) = spawn_mock_http_router(move |req| {
        if req.method == "DELETE" && req.path == "/teardown" {
            teardown_hits_ref.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
        }
        MockHttpReply::text(200, "cleaned")
    })
    .await;

    let spec_path = tmp.write_file(
        "sse_sigint.yaml",
        format!(
            r#"
version: "1"
kind: "sse"
target: "http://{sse_addr}"
timeouts:
  graceful_stop: "1s"
phases:
  - name: "p1"
    executor: "constant-vus"
    vus: 1
    duration: "10s"
scenarios:
  - name: "s1"
    steps:
      - sse:
          path: "/stream"
teardown:
  - delete: "http://{td_addr}/teardown"
"#
        ),
    );

    let child = isolated_loadbench_command()
        .args(["run", "--allow-loopback", spec_path.to_str().unwrap()])
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("spawn sse run");

    let hit_deadline = tokio::time::Instant::now() + std::time::Duration::from_secs(5);
    loop {
        if !sse_cap.lock().await.is_empty() {
            break;
        }
        assert!(
            tokio::time::Instant::now() < hit_deadline,
            "SSE server did not receive request before SIGINT"
        );
        tokio::time::sleep(std::time::Duration::from_millis(25)).await;
    }

    let pid = child.id().to_string();
    let kill_status = Command::new("kill")
        .args(["-INT", &pid])
        .status()
        .expect("send SIGINT");
    assert!(kill_status.success());

    let out = tokio::time::timeout(
        std::time::Duration::from_secs(5),
        tokio::task::spawn_blocking(move || child.wait_with_output().expect("wait sse child")),
    )
    .await
    .expect("SSE SIGINT teardown must exit promptly without hanging")
    .unwrap();

    assert_eq!(
        out.status.code(),
        Some(130),
        "expected SIGINT exit 130, stdout={} stderr={}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
    assert_eq!(
        teardown_hits.load(std::sync::atomic::Ordering::SeqCst),
        1,
        "teardown DELETE must run once on SSE SIGINT"
    );

    sse_srv.abort();
    td_srv.abort();
}

#[cfg(all(unix, feature = "http3"))]
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn t5_09_http3_graceful_sigint_runs_teardown_deterministically() {
    use std::process::{Command, Stdio};
    use std::sync::atomic::AtomicUsize;

    let tmp = TempDir::new("t5_09");
    let pki = generate_loopback_pki();
    let ca_file = tmp.write_file("ca.pem", &pki.ca_pem);
    let (h3_addr, h3_cnt, _h3_cap, h3_srv) = spawn_mock_h3_server(
        "127.0.0.1".parse().unwrap(),
        vec![b"h3".to_vec()],
        StatusCode::OK,
        &pki,
    );

    let teardown_hits = std::sync::Arc::new(AtomicUsize::new(0));
    let teardown_hits_ref = std::sync::Arc::clone(&teardown_hits);
    let (td_addr, _td_cap, td_srv) = spawn_mock_http_router(move |req| {
        if req.method == "DELETE" && req.path == "/teardown" {
            teardown_hits_ref.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
        }
        MockHttpReply::text(200, "cleaned")
    })
    .await;

    let spec_path = tmp.write_file(
        "h3_sigint.yaml",
        format!(
            r#"
version: "1"
kind: "http3"
target: "https://{h3_addr}"
timeouts:
  graceful_stop: "1s"
phases:
  - name: "p1"
    executor: "constant-vus"
    vus: 1
    duration: "10s"
scenarios:
  - name: "s1"
    steps:
      - get: "/h3-sigint"
        think_time: "50ms"
teardown:
  - delete: "http://{td_addr}/teardown"
"#
        ),
    );

    let child = isolated_loadbench_command()
        .args([
            "run",
            "--allow-loopback",
            "--tls-ca",
            ca_file.to_str().unwrap(),
            spec_path.to_str().unwrap(),
        ])
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("spawn h3 run");

    let hit_deadline = tokio::time::Instant::now() + std::time::Duration::from_secs(5);
    loop {
        if h3_cnt.load(std::sync::atomic::Ordering::SeqCst) > 0 {
            break;
        }
        assert!(
            tokio::time::Instant::now() < hit_deadline,
            "H3 server did not receive request before SIGINT"
        );
        tokio::time::sleep(std::time::Duration::from_millis(25)).await;
    }

    let pid = child.id().to_string();
    let kill_status = Command::new("kill")
        .args(["-INT", &pid])
        .status()
        .expect("send SIGINT");
    assert!(kill_status.success());

    let out = tokio::time::timeout(
        std::time::Duration::from_secs(5),
        tokio::task::spawn_blocking(move || child.wait_with_output().expect("wait h3 child")),
    )
    .await
    .expect("H3 SIGINT teardown must exit promptly without hanging")
    .unwrap();

    assert_eq!(
        out.status.code(),
        Some(130),
        "expected SIGINT exit 130, stdout={} stderr={}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
    assert_eq!(
        teardown_hits.load(std::sync::atomic::Ordering::SeqCst),
        1,
        "teardown DELETE must run once on H3 SIGINT"
    );

    h3_srv.abort();
    td_srv.abort();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn t5_10_http_ipv6_loopback_literal_succeeds_with_allow_loopback() {
    let tmp = TempDir::new("t5_10");
    let (v6_addr, v6_cap, v6_srv) =
        spawn_mock_http_router_ipv6(|_req| MockHttpReply::text(200, "v6-ok")).await;

    let rep_path = tmp.path().join("v6_rep.json");
    let spec_path = tmp.write_file(
        "v6_http.yaml",
        format!(
            r#"
version: "1"
kind: "http"
target: "http://{v6_addr}"
phases:
  - name: "p1"
    executor: "constant-vus"
    vus: 2
    duration: "250ms"
scenarios:
  - name: "s1"
    steps:
      - get: "/v6-check"
        checks:
          - status: 200
thresholds:
  - "http_req_failed == 0"
"#
        ),
    );

    let res = run_cli_async(
        vec![
            "run".into(),
            "--allow-loopback".into(),
            "--no-tui".into(),
            "--output-json".into(),
            rep_path.to_str().unwrap().into(),
            spec_path.to_str().unwrap().into(),
        ],
        vec![],
        None,
    )
    .await;
    assert_eq!(
        res.code,
        Some(0),
        "IPv6 http://[::1] run must exit 0: stdout={} stderr={}",
        res.stdout,
        res.stderr
    );
    let report: serde_json::Value =
        serde_json::from_str(&std::fs::read_to_string(&rep_path).unwrap()).unwrap();
    let total = report["summary"]["http_reqs_total"].as_u64().unwrap();
    let failed = report["summary"]["http_req_failed"].as_u64().unwrap();
    assert!(total > 0, "expected >0 requests, got {report}");
    assert_eq!(failed, 0, "expected 0 failed requests, got {report}");

    let captured = v6_cap.lock().await;
    assert!(!captured.is_empty());
    let expected_host = format!("[::1]:{}", v6_addr.port());
    assert!(
        captured
            .iter()
            .all(|r| r.headers.get("host").map(String::as_str) == Some(expected_host.as_str())),
        "expected bracketed Host header '{expected_host}', got {:?}",
        captured.iter().map(|r| &r.headers).collect::<Vec<_>>()
    );

    v6_srv.abort();
}

#[cfg(all(feature = "cluster", feature = "scripting"))]
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn t5_11_coordinator_rhai_preflight_exits_3_before_listening() {
    let tmp = TempDir::new("t5_11");
    let bad_rhai_spec = tmp.write_file(
        "coord_bad_rhai.yaml",
        r#"
version: "1"
kind: "http"
target: "http://127.0.0.1:8080"
hooks:
  before_request:
    script: "fn before_request(req { broken"
phases:
  - name: "p1"
    executor: "constant-vus"
    vus: 1
    duration: "500ms"
scenarios:
  - name: "s1"
    steps:
      - get: "/"
"#,
    );

    let res = tokio::time::timeout(
        std::time::Duration::from_secs(5),
        run_cli_async(
            vec![
                "coordinator".into(),
                "--listen".into(),
                "127.0.0.1:0".into(),
                "--allow-insecure-http".into(),
                "--token".into(),
                "t5-rhai-tok".into(),
                "--min-workers".into(),
                "1".into(),
                "--allow-loopback".into(),
                "--spec".into(),
                bad_rhai_spec.to_str().unwrap().into(),
            ],
            vec![],
            None,
        ),
    )
    .await
    .expect("coordinator with bad Rhai must exit immediately without waiting for workers");

    assert_eq!(
        res.code,
        Some(3),
        "coordinator bad Rhai must exit 3: stdout={} stderr={}",
        res.stdout,
        res.stderr
    );
    assert!(
        !res.stdout.contains("coordinator listening on"),
        "coordinator bad Rhai must fail before listening: {}",
        res.stdout
    );
}

#[cfg(feature = "cluster")]
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn t5_12_coordinator_worker_drop_abort_and_rebalance_e2e() {
    let tmp = TempDir::new("t5_12");
    let (http_addr, http_cap, http_srv) =
        spawn_mock_http_router(|_req| MockHttpReply::text(200, "ok")).await;

    let write_drop_spec = |name: &str, path: &str| {
        tmp.write_file(
            name,
            format!(
                r#"
version: "1"
kind: "http"
target: "http://{http_addr}"
phases:
  - name: "p1"
    executor: "constant-arrival-rate"
    rate: 10
    duration: "3s"
scenarios:
  - name: "s1"
    steps:
      - get: "{path}"
"#
            ),
        )
    };
    let abort_spec = write_drop_spec("coord_abort.yaml", "/abort-probe");
    #[cfg(unix)]
    let lease_spec = write_drop_spec("coord_lease.yaml", "/lease-probe");

    let rebal_spec = tmp.write_file(
        "coord_rebal.yaml",
        format!(
            r#"
version: "1"
kind: "http"
target: "http://{http_addr}"
phases:
  - name: "p1"
    executor: "constant-arrival-rate"
    rate: 20
    duration: "500ms"
scenarios:
  - name: "s1"
    steps:
      - get: "/rebal-probe"
        checks:
          - status: 200
thresholds:
  - "http_req_failed == 0"
"#
        ),
    );

    // 1. --on-worker-drop abort: kill worker mid-run -> coordinator aborts promptly (< 5s, not 30s+) with exit 2.
    let abort_probe = async {
        let mut coord_abort = ClusterProc::spawn(
            &[
                "coordinator",
                "--listen",
                "127.0.0.1:0",
                "--allow-insecure-http",
                "--token",
                "t5-drop-tok",
                "--min-workers",
                "1",
                "--on-worker-drop",
                "abort",
                "--heartbeat-interval",
                "100ms",
                "--allow-loopback",
                "--spec",
                abort_spec.to_str().unwrap(),
            ],
            &[],
            None,
        );
        let abort_addr = coord_abort.wait_for_listening_addr().await;
        let abort_connect = format!("http://{abort_addr}");

        let mut w_abort = ClusterProc::spawn(
            &[
                "worker",
                "--connect",
                &abort_connect,
                "--allow-insecure-http",
                "--token",
                "t5-drop-tok",
                "--worker-id",
                "w-abort-1",
                "--allow-loopback",
            ],
            &[],
            None,
        );

        // Wait until worker actually sends traffic (past T_lead >= 500ms).
        let hit_deadline = tokio::time::Instant::now() + std::time::Duration::from_secs(5);
        loop {
            if http_cap
                .lock()
                .await
                .iter()
                .any(|req| req.path == "/abort-probe")
            {
                break;
            }
            assert!(
                tokio::time::Instant::now() < hit_deadline,
                "worker never sent initial HTTP request before kill"
            );
            tokio::time::sleep(std::time::Duration::from_millis(10)).await;
        }

        let kill_started = std::time::Instant::now();
        w_abort.kill();

        let abort_out = coord_abort
            .wait_for_exit(std::time::Duration::from_secs(5))
            .await;
        let abort_elapsed = kill_started.elapsed();
        assert_ne!(
            abort_out.code,
            Some(0),
            "coordinator --on-worker-drop abort must exit non-zero: stdout={} stderr={}",
            abort_out.stdout,
            abort_out.stderr
        );
        assert_eq!(
            abort_out.code,
            Some(2),
            "coordinator --on-worker-drop abort expected exit 2: stderr={}",
            abort_out.stderr
        );
        assert!(
            abort_elapsed < std::time::Duration::from_secs(5),
            "coordinator abort took too long ({abort_elapsed:?})"
        );
        assert!(
            abort_out.stderr.contains("w-abort-1") && abort_out.stderr.contains("abort"),
            "expected worker drop abort message in stderr: {}",
            abort_out.stderr
        );
    };

    // 2. --on-worker-drop rebalance with 2 workers: kill w1 mid-run -> coordinator rebalances & w2 completes cleanly (exit 0).
    let rebal_probe = async {
        let mut coord_rebal = ClusterProc::spawn(
            &[
                "coordinator",
                "--listen",
                "127.0.0.1:0",
                "--allow-insecure-http",
                "--token",
                "t5-rebal-tok",
                "--min-workers",
                "2",
                "--on-worker-drop",
                "rebalance",
                "--heartbeat-interval",
                "100ms",
                "--allow-loopback",
                "--spec",
                rebal_spec.to_str().unwrap(),
            ],
            &[],
            None,
        );
        let rebal_addr = coord_rebal.wait_for_listening_addr().await;
        let rebal_connect = format!("http://{rebal_addr}");

        let mut w_rebal_1 = ClusterProc::spawn(
            &[
                "worker",
                "--connect",
                &rebal_connect,
                "--allow-insecure-http",
                "--token",
                "t5-rebal-tok",
                "--worker-id",
                "w-rebal-1",
                "--allow-loopback",
            ],
            &[],
            None,
        );
        let mut w_rebal_2 = ClusterProc::spawn(
            &[
                "worker",
                "--connect",
                &rebal_connect,
                "--allow-insecure-http",
                "--token",
                "t5-rebal-tok",
                "--worker-id",
                "w-rebal-2",
                "--allow-loopback",
            ],
            &[],
            None,
        );

        let rebal_hit_deadline = tokio::time::Instant::now() + std::time::Duration::from_secs(5);
        let hits_at_kill = loop {
            let hits = http_cap
                .lock()
                .await
                .iter()
                .filter(|req| req.path == "/rebal-probe")
                .count();
            if hits >= 1 {
                break hits;
            }
            assert!(
                tokio::time::Instant::now() < rebal_hit_deadline,
                "rebalance workers never sent initial requests"
            );
            tokio::time::sleep(std::time::Duration::from_millis(10)).await;
        };

        w_rebal_1.kill();

        let rebal_coord_out = coord_rebal
            .wait_for_exit(std::time::Duration::from_secs(10))
            .await;
        assert_eq!(
            rebal_coord_out.code,
            Some(0),
            "coordinator --on-worker-drop rebalance must exit 0 after remaining worker finishes: stdout={} stderr={}",
            rebal_coord_out.stdout,
            rebal_coord_out.stderr
        );
        assert!(
            rebal_coord_out.stderr.contains("w-rebal-1")
                && rebal_coord_out.stderr.contains("rebalanced"),
            "expected rebalance log in coordinator stderr: {}",
            rebal_coord_out.stderr
        );
        let w2_out = w_rebal_2
            .wait_for_exit(std::time::Duration::from_secs(5))
            .await;
        assert_eq!(
            w2_out.code,
            Some(0),
            "surviving worker must exit 0: stderr={}",
            w2_out.stderr
        );
        let hits_after = http_cap
            .lock()
            .await
            .iter()
            .filter(|req| req.path == "/rebal-probe")
            .count();
        assert!(
            hits_after > hits_at_kill,
            "surviving worker must continue sending requests after w1 dropped ({hits_at_kill} -> {hits_after})"
        );
    };

    // 3. --on-worker-drop abort via SIGSTOP (heartbeat 3x lease expiry while TCP/control_stream remains open).
    #[cfg(unix)]
    let lease_probe = async {
        let mut coord_lease = ClusterProc::spawn(
            &[
                "coordinator",
                "--listen",
                "127.0.0.1:0",
                "--allow-insecure-http",
                "--token",
                "t5-lease-tok",
                "--min-workers",
                "1",
                "--on-worker-drop",
                "abort",
                "--heartbeat-interval",
                "100ms",
                "--allow-loopback",
                "--spec",
                lease_spec.to_str().unwrap(),
            ],
            &[],
            None,
        );
        let lease_addr = coord_lease.wait_for_listening_addr().await;
        let lease_connect = format!("http://{lease_addr}");

        let mut w_lease = ClusterProc::spawn(
            &[
                "worker",
                "--connect",
                &lease_connect,
                "--allow-insecure-http",
                "--token",
                "t5-lease-tok",
                "--worker-id",
                "w-lease-1",
                "--allow-loopback",
            ],
            &[],
            None,
        );

        let lease_hit_deadline = tokio::time::Instant::now() + std::time::Duration::from_secs(5);
        loop {
            if http_cap
                .lock()
                .await
                .iter()
                .any(|req| req.path == "/lease-probe")
            {
                break;
            }
            assert!(
                tokio::time::Instant::now() < lease_hit_deadline,
                "lease worker never sent initial request before SIGSTOP"
            );
            tokio::time::sleep(std::time::Duration::from_millis(10)).await;
        }

        let stop_started = std::time::Instant::now();
        let sigstop = std::process::Command::new("kill")
            .args(["-STOP", &w_lease.pid().to_string()])
            .status()
            .expect("send SIGSTOP to worker");
        assert!(sigstop.success());

        // Once the lease-expired drop is observed, SIGKILL the frozen worker so its control
        // stream closes instead of leaving the coordinator in non-lease drain waits.
        let abort_seen_deadline = tokio::time::Instant::now() + std::time::Duration::from_secs(2);
        while !coord_lease.captured_stderr().contains("w-lease-1") {
            assert!(
                tokio::time::Instant::now() < abort_seen_deadline,
                "coordinator never observed lease-expired worker drop; stderr={}",
                coord_lease.captured_stderr()
            );
            tokio::time::sleep(std::time::Duration::from_millis(10)).await;
        }
        w_lease.kill();

        let lease_out = coord_lease
            .wait_for_exit(std::time::Duration::from_secs(5))
            .await;
        let stop_elapsed = stop_started.elapsed();

        assert_eq!(
            lease_out.code,
            Some(2),
            "coordinator --on-worker-drop abort on 3x heartbeat lease expiry expected exit 2: stderr={}",
            lease_out.stderr
        );
        assert!(
            stop_elapsed >= std::time::Duration::from_millis(150)
                && stop_elapsed < std::time::Duration::from_secs(5),
            "expected 3x heartbeat lease abort around 300ms (<5s), took {stop_elapsed:?}"
        );
        assert!(
            lease_out.stderr.contains("w-lease-1") && lease_out.stderr.contains("abort"),
            "expected lease-expired worker drop message in stderr: {}",
            lease_out.stderr
        );
    };

    #[cfg(unix)]
    tokio::join!(abort_probe, rebal_probe, lease_probe);
    #[cfg(not(unix))]
    tokio::join!(abort_probe, rebal_probe);

    http_srv.abort();
}

#[cfg(all(unix, feature = "cluster"))]
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn t5_13_coordinator_early_exit_bounded_shutdown_with_sigstop_worker() {
    let tmp = TempDir::new("t5_13");
    let (http_addr, _http_cap, http_srv) =
        spawn_mock_http_router(|_req| MockHttpReply::text(500, "setup boom")).await;

    let setup_fail_spec = tmp.write_file(
        "coord_setup_fail.yaml",
        format!(
            r#"
version: "1"
kind: "http"
target: "http://{http_addr}"
setup:
  - get: "/fail_setup"
phases:
  - name: "p1"
    executor: "constant-vus"
    vus: 1
    duration: "500ms"
scenarios:
  - name: "s1"
    steps:
      - get: "/"
"#
        ),
    );

    let mut coord = ClusterProc::spawn(
        &[
            "coordinator",
            "--listen",
            "127.0.0.1:0",
            "--allow-insecure-http",
            "--token",
            "t5-13-tok",
            "--min-workers",
            "2",
            "--on-worker-drop",
            "abort",
            "--heartbeat-interval",
            "5s",
            "--allow-loopback",
            "--spec",
            setup_fail_spec.to_str().unwrap(),
        ],
        &[],
        None,
    );
    let addr = coord.wait_for_listening_addr().await;
    let connect_url = format!("http://{addr}");

    let mut w1 = ClusterProc::spawn(
        &[
            "worker",
            "--connect",
            &connect_url,
            "--allow-insecure-http",
            "--token",
            "t5-13-tok",
            "--worker-id",
            "w1-stop",
            "--allow-loopback",
        ],
        &[],
        None,
    );
    tokio::time::sleep(std::time::Duration::from_millis(350)).await;

    let sigstop = std::process::Command::new("kill")
        .args(["-STOP", &w1.pid().to_string()])
        .status()
        .expect("send SIGSTOP to w1-stop");
    assert!(sigstop.success());

    let mut w2 = ClusterProc::spawn(
        &[
            "worker",
            "--connect",
            &connect_url,
            "--allow-insecure-http",
            "--token",
            "t5-13-tok",
            "--worker-id",
            "w2-ok",
            "--allow-loopback",
        ],
        &[],
        None,
    );

    let wait_started = std::time::Instant::now();
    let coord_out = coord.wait_for_exit(std::time::Duration::from_secs(4)).await;
    let elapsed = wait_started.elapsed();

    w1.kill();
    w2.kill();
    http_srv.abort();

    assert_ne!(
        coord_out.code,
        Some(0),
        "setup failure must exit non-zero: stdout={} stderr={}",
        coord_out.stdout,
        coord_out.stderr
    );
    assert_eq!(
        coord_out.code,
        Some(4),
        "setup HTTP 500 failure expected exit 4: stderr={}",
        coord_out.stderr
    );
    assert!(
        elapsed < std::time::Duration::from_secs(4),
        "coordinator shutdown with SIGSTOPed worker must finish in <4s, took {elapsed:?}"
    );
    assert!(
        coord_out.stderr.contains("coordinator setup failed"),
        "expected setup failure error in stderr: {}",
        coord_out.stderr
    );
}

#[cfg(feature = "cluster")]
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn t5_14_coordinator_prerun_worker_disconnect_pruned_before_start_run() {
    let tmp = TempDir::new("t5_14");
    let (http_addr, http_cap, http_srv) =
        spawn_mock_http_router(|_req| MockHttpReply::text(200, "ok")).await;

    let spec_path = tmp.write_file(
        "coord_prerun_prune.yaml",
        format!(
            r#"
version: "1"
kind: "http"
target: "http://{http_addr}"
phases:
  - name: "p1"
    executor: "constant-arrival-rate"
    rate: 20
    duration: "800ms"
scenarios:
  - name: "s1"
    steps:
      - get: "/prerun-ok"
        checks:
          - status: 200
thresholds:
  - "http_req_failed == 0"
"#
        ),
    );

    let mut coord = ClusterProc::spawn(
        &[
            "coordinator",
            "--listen",
            "127.0.0.1:0",
            "--allow-insecure-http",
            "--token",
            "t5-14-tok",
            "--min-workers",
            "2",
            "--on-worker-drop",
            "abort",
            "--heartbeat-interval",
            "200ms",
            "--connections",
            "2",
            "--allow-loopback",
            "--spec",
            spec_path.to_str().unwrap(),
        ],
        &[],
        None,
    );
    let addr = coord.wait_for_listening_addr().await;
    let connect_url = format!("http://{addr}");

    // Connect w1-prerun, then kill it BEFORE w2-ok and w3-ok join.
    let mut w1 = ClusterProc::spawn(
        &[
            "worker",
            "--connect",
            &connect_url,
            "--allow-insecure-http",
            "--token",
            "t5-14-tok",
            "--worker-id",
            "w1-prerun",
            "--allow-loopback",
        ],
        &[],
        None,
    );
    tokio::time::sleep(std::time::Duration::from_millis(300)).await;
    w1.kill();
    tokio::time::sleep(std::time::Duration::from_millis(250)).await;

    let mut w2 = ClusterProc::spawn(
        &[
            "worker",
            "--connect",
            &connect_url,
            "--allow-insecure-http",
            "--token",
            "t5-14-tok",
            "--worker-id",
            "w2-ok",
            "--allow-loopback",
        ],
        &[],
        None,
    );
    let mut w3 = ClusterProc::spawn(
        &[
            "worker",
            "--connect",
            &connect_url,
            "--allow-insecure-http",
            "--token",
            "t5-14-tok",
            "--worker-id",
            "w3-ok",
            "--allow-loopback",
        ],
        &[],
        None,
    );

    let coord_out = coord
        .wait_for_exit(std::time::Duration::from_secs(10))
        .await;
    assert_eq!(
        coord_out.code,
        Some(0),
        "coordinator must prune pre-run dropped worker and exit 0: stdout={} stderr={}",
        coord_out.stdout,
        coord_out.stderr
    );
    assert!(
        !coord_out.stderr.contains("w1-prerun"),
        "pre-run dropped worker must not trigger abort/drop warning: stderr={}",
        coord_out.stderr
    );

    let w2_out = w2.wait_for_exit(std::time::Duration::from_secs(5)).await;
    let w3_out = w3.wait_for_exit(std::time::Duration::from_secs(5)).await;
    assert_eq!(w2_out.code, Some(0), "w2-ok stderr={}", w2_out.stderr);
    assert_eq!(w3_out.code, Some(0), "w3-ok stderr={}", w3_out.stderr);

    let hits = http_cap.lock().await.len();
    assert!(hits > 0, "expected HTTP requests from w2-ok and w3-ok");
    http_srv.abort();
}

#[cfg(feature = "cluster")]
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn t5_15_half_registered_worker_without_control_stream_does_not_abort_or_starve_run() {
    use loadbench_cluster::pb::RegisterWorkerRequest;
    use loadbench_cluster::pb::cluster_service_client::ClusterServiceClient;

    let tmp = TempDir::new("t5_15");
    let (http_addr, http_cap, http_srv) =
        spawn_mock_http_router(|_req| MockHttpReply::text(200, "ok")).await;

    let spec_path = tmp.write_file(
        "coord_half_reg.yaml",
        format!(
            r#"
version: "1"
kind: "http"
target: "http://{http_addr}"
phases:
  - name: "p1"
    executor: "constant-vus"
    vus: 2
    duration: "500ms"
scenarios:
  - name: "s1"
    steps:
      - get: "/half-reg-ok"
        checks:
          - status: 200
thresholds:
  - "http_req_failed == 0"
"#
        ),
    );

    let mut coord = ClusterProc::spawn(
        &[
            "coordinator",
            "--listen",
            "127.0.0.1:0",
            "--allow-insecure-http",
            "--token",
            "t5-15-tok",
            "--min-workers",
            "1",
            "--on-worker-drop",
            "abort",
            "--heartbeat-interval",
            "200ms",
            "--connections",
            "2",
            "--allow-loopback",
            "--spec",
            spec_path.to_str().unwrap(),
        ],
        &[],
        None,
    );
    let addr = coord.wait_for_listening_addr().await;
    let connect_url = format!("http://{addr}");

    // Half-register w-half and disconnect without opening ControlStream.
    let mut client = ClusterServiceClient::connect(connect_url.clone())
        .await
        .expect("connect gRPC client");
    let reg_resp = client
        .register_worker(RegisterWorkerRequest {
            worker_id: "w-half".to_string(),
            join_token: "t5-15-tok".to_string(),
            max_rps_cap: 0,
            max_in_flight_cap: 0,
            client_time_unix_ms: 1,
            features: None,
        })
        .await
        .expect("register_worker")
        .into_inner();
    assert!(reg_resp.accepted, "expected accepted=true: {reg_resp:?}");
    drop(client);

    // Now start 1 healthy worker w-ok under --min-workers 1.
    let mut w_ok = ClusterProc::spawn(
        &[
            "worker",
            "--connect",
            &connect_url,
            "--allow-insecure-http",
            "--token",
            "t5-15-tok",
            "--worker-id",
            "w-ok",
            "--allow-loopback",
        ],
        &[],
        None,
    );

    let coord_out = coord
        .wait_for_exit(std::time::Duration::from_secs(10))
        .await;
    assert_eq!(
        coord_out.code,
        Some(0),
        "half-registered worker must not abort or stall coordinator: stdout={} stderr={}",
        coord_out.stdout,
        coord_out.stderr
    );
    assert!(
        !coord_out.stderr.contains("w-half"),
        "half-registered worker must not trigger drop/abort message: stderr={}",
        coord_out.stderr
    );

    let w_out = w_ok.wait_for_exit(std::time::Duration::from_secs(5)).await;
    assert_eq!(w_out.code, Some(0), "w-ok stderr={}", w_out.stderr);

    let hits = http_cap.lock().await.len();
    assert!(hits > 0, "expected HTTP requests from healthy worker w-ok");
    http_srv.abort();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn t5_16_dry_run_and_smoke_error_redact_target_url_secrets() {
    let tmp = TempDir::new("t5_16");
    let api_secret = "t5_16_super_secret_api_key_98765";
    let user_pass = "t5_16_userinfo_pass_54321";

    let spec_path = tmp.write_file(
        "secret_target.yaml",
        r#"
version: "1"
kind: "http"
target: "https://svc:${T5_16_USER_PASS}@127.0.0.1:1/v1?api_key=${T5_16_API_KEY}&ok=1"
phases:
  - name: "p1"
    executor: "constant-vus"
    vus: 1
    duration: "100ms"
scenarios:
  - name: "s1"
    steps:
      - get: "/items/{{missing_template_var}}"
"#,
    );

    let envs = [
        ("T5_16_API_KEY", api_secret),
        ("T5_16_USER_PASS", user_pass),
    ];

    // 1. --dry-run must exit 0 and redact secrets in both `target` and `rendered_preview_urls`.
    let dry_out = run_cli(
        &["run", "--dry-run", spec_path.to_str().unwrap()],
        &envs,
        None,
    );
    assert_eq!(
        dry_out.code,
        Some(0),
        "dry-run failed: stdout={} stderr={}",
        dry_out.stdout,
        dry_out.stderr
    );
    assert!(
        !dry_out.stdout.contains(api_secret) && !dry_out.stdout.contains(user_pass),
        "dry-run stdout leaked target secrets: {}",
        dry_out.stdout
    );
    let dry_json: serde_json::Value =
        serde_json::from_str(&dry_out.stdout).expect("DryRunSummary JSON");
    let dry_target = dry_json["target"].as_str().expect("target string");
    assert!(
        dry_target.contains("[REDACTED]")
            && dry_target.contains("api_key=[REDACTED]")
            && !dry_target.contains(api_secret)
            && !dry_target.contains(user_pass),
        "dry-run target was not properly redacted: {dry_target}"
    );
    let preview_0 = dry_json["rendered_preview_urls"][0]
        .as_str()
        .expect("rendered_preview_urls[0]");
    assert!(
        preview_0.contains("[REDACTED]")
            && !preview_0.contains(api_secret)
            && !preview_0.contains(user_pass),
        "dry-run rendered_preview_urls[0] leaked secret: {preview_0}"
    );

    // 2. Failing --smoke (template render error) must exit 1 and redact secrets in `steps[0].url`.
    let smoke_out = run_cli(
        &["run", "--smoke", spec_path.to_str().unwrap()],
        &envs,
        None,
    );
    assert_eq!(
        smoke_out.code,
        Some(1),
        "failing smoke expected exit 1: stdout={} stderr={}",
        smoke_out.stdout,
        smoke_out.stderr
    );
    assert!(
        !smoke_out.stdout.contains(api_secret) && !smoke_out.stdout.contains(user_pass),
        "smoke stdout leaked target secrets: {}",
        smoke_out.stdout
    );
    let smoke_json: serde_json::Value =
        serde_json::from_str(&smoke_out.stdout).expect("SmokeTrace JSON");
    assert_eq!(smoke_json["passed"], false);
    let step_url = smoke_json["steps"][0]["url"]
        .as_str()
        .expect("steps[0].url");
    assert!(
        step_url.contains("[REDACTED]")
            && step_url.contains("api_key=[REDACTED]")
            && !step_url.contains(api_secret)
            && !step_url.contains(user_pass),
        "smoke steps[0].url was not properly redacted: {step_url}"
    );
}

#[cfg(feature = "cluster")]
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn t5_17_post_start_run_late_workers_and_probes_do_not_stall_or_abort() {
    use loadbench_cluster::pb::cluster_service_client::ClusterServiceClient;
    use loadbench_cluster::pb::{ControlSubscribeRequest, RegisterWorkerRequest};

    let tmp = TempDir::new("t5_17");
    let (bin_http_addr, bin_http_cap, bin_http_srv) =
        spawn_mock_http_router(|_req| MockHttpReply::text(200, "ok")).await;
    let (ctrl_http_addr, ctrl_http_cap, ctrl_http_srv) =
        spawn_mock_http_router(|_req| MockHttpReply::text(200, "ok")).await;
    let (half_http_addr, half_http_cap, half_http_srv) =
        spawn_mock_http_router(|_req| MockHttpReply::text(200, "ok")).await;

    let write_spec = |name: &str, http_addr: std::net::SocketAddr| {
        tmp.write_file(
            name,
            format!(
                r#"
version: "1"
kind: "http"
target: "http://{http_addr}"
phases:
  - name: "p1"
    executor: "constant-vus"
    vus: 1
    duration: "100ms"
scenarios:
  - name: "s1"
    steps:
      - get: "/late-probe"
        checks:
          - status: 200
thresholds:
  - "http_req_failed == 0"
"#
            ),
        )
    };
    let bin_spec = write_spec("post_start_late_worker_bin.yaml", bin_http_addr);
    let ctrl_spec = write_spec("post_start_late_ctrl_drop.yaml", ctrl_http_addr);
    let half_spec = write_spec("post_start_late_half_reg.yaml", half_http_addr);

    // Run all 3 post-StartRun probes (`late_worker_bin`, `late_ctrl_drop`, `late_half_reg`):
    // with `--heartbeat-interval 1s` and `100ms` spec, healthy completion is well under 2.5s,
    // whereas pre-fix Probe 1a stalled >3.5s, Probe 1c aborted with exit 2, and Probe 1d stalled 30s+.
    let run_probe = |mode: &'static str,
                     spec_path: std::path::PathBuf,
                     http_cap: std::sync::Arc<tokio::sync::Mutex<Vec<CapturedHttpRequest>>>,
                     http_srv: tokio::task::JoinHandle<()>| async move {
        let mut coord = ClusterProc::spawn(
            &[
                "coordinator",
                "--listen",
                "127.0.0.1:0",
                "--allow-insecure-http",
                "--token",
                "t5-17-tok",
                "--min-workers",
                "1",
                "--on-worker-drop",
                "abort",
                "--heartbeat-interval",
                "1s",
                "--allow-loopback",
                "--spec",
                spec_path.to_str().unwrap(),
            ],
            &[],
            None,
        );
        let addr = coord.wait_for_listening_addr().await;
        let connect_url = format!("http://{addr}");

        let run_started = std::time::Instant::now();
        let mut w1 = ClusterProc::spawn(
            &[
                "worker",
                "--connect",
                &connect_url,
                "--allow-insecure-http",
                "--token",
                "t5-17-tok",
                "--worker-id",
                "w1",
                "--allow-loopback",
            ],
            &[],
            None,
        );

        // Wait until w1 hits the mock HTTP server, proving StartRun has already been dispatched.
        let hit_deadline = tokio::time::Instant::now() + std::time::Duration::from_secs(5);
        while http_cap.lock().await.is_empty() {
            assert!(
                tokio::time::Instant::now() < hit_deadline,
                "[{mode}] timed out waiting for w1 first HTTP hit"
            );
            tokio::time::sleep(std::time::Duration::from_millis(10)).await;
        }

        match mode {
            "late_worker_bin" => {
                // Probe 1d: spawn a second real `loadbench worker` after StartRun.
                let mut w2_late = ClusterProc::spawn(
                    &[
                        "worker",
                        "--connect",
                        &connect_url,
                        "--allow-insecure-http",
                        "--token",
                        "t5-17-tok",
                        "--worker-id",
                        "w2-late",
                        "--allow-loopback",
                    ],
                    &[],
                    None,
                );
                let w2_out = w2_late
                    .wait_for_exit(std::time::Duration::from_secs(3))
                    .await;
                assert_ne!(
                    w2_out.code,
                    Some(0),
                    "[{mode}] late worker must be rejected after StartRun: stdout={} stderr={}",
                    w2_out.stdout,
                    w2_out.stderr
                );
                assert!(
                    w2_out.stderr.contains("run already started"),
                    "[{mode}] expected 'run already started' in late worker stderr: {}",
                    w2_out.stderr
                );
            }
            "late_ctrl_drop" => {
                // Probe 1c: post-StartRun RegisterWorker + ControlStream followed by immediate drop.
                let mut client = ClusterServiceClient::connect(connect_url.clone())
                    .await
                    .expect("connect gRPC client");
                let reg = client
                    .register_worker(RegisterWorkerRequest {
                        worker_id: "w-late-ctrl".to_string(),
                        join_token: "t5-17-tok".to_string(),
                        max_rps_cap: 0,
                        max_in_flight_cap: 0,
                        client_time_unix_ms: 1,
                        features: None,
                    })
                    .await
                    .expect("register_worker")
                    .into_inner();
                assert!(!reg.accepted, "[{mode}] expected rejected registration");
                let ctrl_err = client
                    .control_stream(ControlSubscribeRequest {
                        worker_id: "w-late-ctrl".to_string(),
                        join_token: "t5-17-tok".to_string(),
                    })
                    .await
                    .expect_err("late control_stream must be rejected");
                assert_eq!(ctrl_err.code(), tonic::Code::FailedPrecondition);
                drop(client);
            }
            "late_half_reg" => {
                // Probe 1a: post-StartRun RegisterWorker without ControlStream.
                let mut client = ClusterServiceClient::connect(connect_url.clone())
                    .await
                    .expect("connect gRPC client");
                let reg = client
                    .register_worker(RegisterWorkerRequest {
                        worker_id: "w-late-half".to_string(),
                        join_token: "t5-17-tok".to_string(),
                        max_rps_cap: 0,
                        max_in_flight_cap: 0,
                        client_time_unix_ms: 1,
                        features: None,
                    })
                    .await
                    .expect("register_worker")
                    .into_inner();
                assert!(!reg.accepted, "[{mode}] expected rejected registration");
                drop(client);
            }
            _ => unreachable!(),
        }

        let coord_out = coord.wait_for_exit(std::time::Duration::from_secs(4)).await;
        let w1_out = w1.wait_for_exit(std::time::Duration::from_secs(2)).await;
        let elapsed = run_started.elapsed();

        assert_eq!(
            coord_out.code,
            Some(0),
            "[{mode}] coordinator must exit 0 (not abort/stall): stdout={} stderr={}",
            coord_out.stdout,
            coord_out.stderr
        );
        assert_eq!(
            w1_out.code,
            Some(0),
            "[{mode}] w1 must exit 0: stdout={} stderr={}",
            w1_out.stdout,
            w1_out.stderr
        );
        assert!(
            elapsed < std::time::Duration::from_millis(2500),
            "[{mode}] run stalled instead of finishing promptly (<2.5s): elapsed={elapsed:?}"
        );
        assert!(
            !http_cap.lock().await.is_empty(),
            "[{mode}] expected HTTP requests from w1"
        );
        http_srv.abort();
    };

    let _ = tokio::join!(
        run_probe("late_worker_bin", bin_spec, bin_http_cap, bin_http_srv),
        run_probe("late_ctrl_drop", ctrl_spec, ctrl_http_cap, ctrl_http_srv),
        run_probe("late_half_reg", half_spec, half_http_cap, half_http_srv),
    );
}

#[cfg(feature = "mcp")]
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn t5_18_mcp_http2_mtls_authority_and_desync_e2e() {
    use std::io::BufRead;
    use std::process::{Child, Command, Stdio};
    use std::sync::Arc;

    use bytes::Bytes;
    use http::{Request, StatusCode, header};
    use http_body_util::{BodyExt, Full};
    use rustls::pki_types::ServerName;
    use rustls::pki_types::pem::PemObject;
    use rustls::{ClientConfig, RootCertStore};
    use tokio::net::TcpStream;
    use tokio_rustls::TlsConnector;

    struct ChildGuard(Child);
    impl Drop for ChildGuard {
        fn drop(&mut self) {
            let _ = self.0.kill();
            let _ = self.0.wait();
        }
    }

    #[derive(Clone, Copy)]
    struct TokioH2Executor;
    impl<F> hyper::rt::Executor<F> for TokioH2Executor
    where
        F: std::future::Future + Send + 'static,
        F::Output: Send + 'static,
    {
        fn execute(&self, fut: F) {
            tokio::spawn(fut);
        }
    }

    loadbench_core::transport::install_rustls_ring_provider();
    let tmp = TempDir::new("t5_18");

    // Generate CA, server cert (loopback SANs), and distinct client cert for mTLS.
    let mut ca_params = rcgen::CertificateParams::default();
    ca_params.is_ca = rcgen::IsCa::Ca(rcgen::BasicConstraints::Unconstrained);
    let ca_key = rcgen::KeyPair::generate().expect("generate CA key");
    let ca_cert = ca_params.self_signed(&ca_key).expect("self-sign CA");
    let ca_issuer = rcgen::Issuer::new(ca_params, &ca_key);

    let srv_params = rcgen::CertificateParams::new(vec![
        "127.0.0.1".to_string(),
        "::1".to_string(),
        "localhost".to_string(),
    ])
    .expect("server cert params");
    let srv_key = rcgen::KeyPair::generate().expect("generate server key");
    let srv_cert = srv_params
        .signed_by(&srv_key, &ca_issuer)
        .expect("sign server cert");

    let cli_params = rcgen::CertificateParams::new(vec!["t5-18-client".to_string()])
        .expect("client cert params");
    let cli_key = rcgen::KeyPair::generate().expect("generate client key");
    let cli_cert = cli_params
        .signed_by(&cli_key, &ca_issuer)
        .expect("sign client cert");

    let ca_pem = ca_cert.pem();
    let ca_path = tmp.write_file("ca.pem", ca_pem.as_bytes());
    let srv_cert_path = tmp.write_file("srv.pem", srv_cert.pem().as_bytes());
    let srv_key_path = tmp.write_file("srv.key", srv_key.serialize_pem().as_bytes());

    let mut cmd = Command::new(loadbench_bin());
    cmd.args([
        "mcp",
        "--http",
        "127.0.0.1:0",
        "--tls-cert",
        srv_cert_path.to_str().unwrap(),
        "--tls-key",
        srv_key_path.to_str().unwrap(),
        "--tls-client-ca",
        ca_path.to_str().unwrap(),
        "--workspace-root",
        tmp.path().to_str().unwrap(),
    ])
    .stdin(Stdio::null())
    .stdout(Stdio::null())
    .stderr(Stdio::piped());

    let mut child = ChildGuard(cmd.spawn().expect("spawn loadbench mcp --http mTLS"));
    let stderr = child.0.stderr.take().expect("mcp stderr");
    let (tx, rx) = std::sync::mpsc::channel();
    std::thread::spawn(move || {
        let reader = std::io::BufReader::new(stderr);
        for line in reader.lines().map_while(Result::ok) {
            let _ = tx.send(line);
        }
    });

    let deadline = tokio::time::Instant::now() + std::time::Duration::from_secs(10);
    let mut found_addr = None;
    let mut seen_stderr = Vec::new();
    while tokio::time::Instant::now() < deadline {
        while let Ok(line) = rx.try_recv() {
            seen_stderr.push(line.clone());
            if let Some(rest) = line.strip_prefix("loadbench mcp: listening on https://")
                && let Some(addr_part) = rest.strip_suffix("/mcp (mTLS enabled)")
                && let Ok(addr) = addr_part.trim().parse::<std::net::SocketAddr>()
            {
                found_addr = Some(addr);
                break;
            }
        }
        if found_addr.is_some() {
            break;
        }
        if let Ok(Some(st)) = child.0.try_wait() {
            panic!(
                "loadbench mcp --http mTLS exited early ({st}): stderr={}",
                seen_stderr.join("\n")
            );
        }
        tokio::time::sleep(std::time::Duration::from_millis(20)).await;
    }
    let bound_addr = found_addr.unwrap_or_else(|| {
        panic!(
            "timed out waiting for mTLS mcp addr; stderr={}",
            seen_stderr.join("\n")
        )
    });
    assert_ne!(bound_addr.port(), 0);

    // Connect with HTTP/2 mTLS client (ALPN h2, no Host header).
    let mut roots = RootCertStore::empty();
    for cert in rustls::pki_types::CertificateDer::pem_slice_iter(ca_pem.as_bytes()) {
        roots.add(cert.unwrap()).unwrap();
    }
    let cli_cert_pem = cli_cert.pem();
    let cli_key_pem = cli_key.serialize_pem();
    let (cli_certs, cli_priv_key) = parse_rustls_cert_and_key(&cli_cert_pem, &cli_key_pem);

    let mut client_tls =
        ClientConfig::builder_with_provider(loadbench_core::transport::rustls_ring_provider())
            .with_safe_default_protocol_versions()
            .expect("tls protocol versions")
            .with_root_certificates(roots)
            .with_client_auth_cert(cli_certs, cli_priv_key)
            .expect("build mTLS client config");
    client_tls.alpn_protocols = vec![b"h2".to_vec(), b"http/1.1".to_vec()];
    let connector = TlsConnector::from(Arc::new(client_tls));

    let tcp = TcpStream::connect(bound_addr)
        .await
        .expect("connect to live mcp mTLS listener");
    let sni = ServerName::try_from("127.0.0.1".to_string()).unwrap();
    let tls_stream = connector.connect(sni, tcp).await.expect("mTLS handshake");
    assert_eq!(
        tls_stream.get_ref().1.alpn_protocol(),
        Some(b"h2".as_slice()),
        "server must negotiate HTTP/2 (h2) over ALPN"
    );

    let (mut sender, conn) =
        hyper::client::conn::http2::handshake(TokioH2Executor, TokioHyperIo(tls_stream))
            .await
            .expect("HTTP/2 client handshake");
    let conn_task = tokio::spawn(async move {
        let _ = conn.await;
    });

    let init_payload = Bytes::from(
        serde_json::json!({
            "jsonrpc": "2.0",
            "id": 1,
            "method": "initialize",
            "params": {
                "protocolVersion": "2025-03-26",
                "capabilities": {},
                "clientInfo": { "name": "t5-18-h2-mtls", "version": "0.4.0" }
            }
        })
        .to_string(),
    );

    // 1. Valid :authority = 127.0.0.1:<port> without Host header -> 200 OK
    let valid_uri = format!("https://127.0.0.1:{}/mcp", bound_addr.port());
    let req_ok = Request::builder()
        .method("POST")
        .uri(&valid_uri)
        .header(header::CONTENT_TYPE, "application/json")
        .header(header::ACCEPT, "application/json, text/event-stream")
        .body(Full::new(init_payload.clone()))
        .unwrap();
    let resp_ok = sender
        .send_request(req_ok)
        .await
        .expect("send valid h2 req");
    assert_eq!(resp_ok.status(), StatusCode::OK);
    let ok_bytes = resp_ok.into_body().collect().await.unwrap().to_bytes();
    let ok_text = String::from_utf8_lossy(&ok_bytes);
    assert!(
        ok_text.contains("loadbench-mcp"),
        "expected MCP initialize result in HTTP/2 response, got: {ok_text}"
    );

    // 2. Disallowed :authority = evil.example without Host header -> 403 Forbidden
    let req_evil = Request::builder()
        .method("POST")
        .uri("https://evil.example/mcp")
        .header(header::CONTENT_TYPE, "application/json")
        .header(header::ACCEPT, "application/json, text/event-stream")
        .body(Full::new(init_payload.clone()))
        .unwrap();
    let resp_evil = sender
        .send_request(req_evil)
        .await
        .expect("send evil :authority req");
    assert_eq!(resp_evil.status(), StatusCode::FORBIDDEN);

    // 3. Mismatched Host vs :authority -> 403 Forbidden
    let req_desync = Request::builder()
        .method("POST")
        .uri(&valid_uri)
        .header(header::HOST, format!("localhost:{}", bound_addr.port()))
        .header(header::CONTENT_TYPE, "application/json")
        .header(header::ACCEPT, "application/json, text/event-stream")
        .body(Full::new(init_payload))
        .unwrap();
    let resp_desync = sender
        .send_request(req_desync)
        .await
        .expect("send desync Host/:authority req");
    assert_eq!(resp_desync.status(), StatusCode::FORBIDDEN);

    conn_task.abort();
}

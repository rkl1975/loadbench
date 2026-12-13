use super::super::harness::*;

// ============================================================================
// Tier 2 — Area 9: MCP Sandbox Hardening (5 tests)
// ============================================================================

#[cfg(feature = "mcp")]
#[test]
fn t2_a9_01_mcp_pre_env_rhai_forbidden_keys_rejection() {
    let tmp = TempDir::new("t2_a9_01");
    let mut client = McpStdioClient::spawn(
        &["--workspace-root", tmp.path().to_str().unwrap()],
        &[],
        None,
    );

    let bad_specs = [
        r#"
version: "1"
kind: "http"
target: "https://api.example.com"
hooks:
  before_request:
    script: "${UNRESOLVED_SCRIPT}"
phases:
  - name: "p1"
    executor: "constant-arrival-rate"
    rate: 1
    duration: "1s"
scenarios:
  - name: "s1"
    steps:
      - get: "/"
"#,
        r#"
version: "1"
kind: "http"
target: "https://api.example.com"
phases:
  - name: "p1"
    executor: "constant-arrival-rate"
    rate: 1
    duration: "1s"
scenarios:
  - name: "s1"
    steps:
      - get: "/"
        before_request:
          script: "fn before_request(req) { req }"
"#,
        r#"
version: "1"
kind: "http"
target: "https://api.example.com"
phases:
  - name: "p1"
    executor: "constant-arrival-rate"
    rate: 1
    duration: "1s"
scenarios:
  - name: "s1"
    steps:
      - get: "/"
        after_response:
          script: "fn after_response(resp) { resp }"
"#,
        r#"
version: "1"
kind: "http"
target: "https://api.example.com"
rhai:
  enabled: true
phases:
  - name: "p1"
    executor: "constant-arrival-rate"
    rate: 1
    duration: "1s"
scenarios:
  - name: "s1"
    steps:
      - get: "/"
"#,
    ];

    for spec in bad_specs {
        let val = client
            .call_tool("validate_spec", serde_json::json!({ "spec_yaml": spec }))
            .expect("validate_spec response");
        assert_eq!(val["valid"], false, "expected valid: false for {spec}");

        let run_err = client
            .call_tool("run_test", serde_json::json!({ "spec_yaml": spec }))
            .expect_err("run_test must reject forbidden Rhai keys");
        assert!(
            run_err["code"].as_i64() == Some(-32602) || run_err.to_string().contains("Rhai"),
            "unexpected run_test error: {run_err}"
        );
    }
}

#[cfg(feature = "mcp")]
#[test]
fn t2_a9_02_mcp_path_traversal_nul_and_symlink_escape() {
    let tmp = TempDir::new("t2_a9_02");
    let ws = tmp.path().join("workspace");
    let outside = tmp.path().join("outside");
    std::fs::create_dir_all(ws.join("protos")).unwrap();
    std::fs::create_dir_all(&outside).unwrap();
    std::fs::write(outside.join("secret.proto"), "syntax = \"proto3\";\n").unwrap();

    #[cfg(unix)]
    std::os::unix::fs::symlink(outside.join("secret.proto"), ws.join("protos/link.proto")).unwrap();

    // Run MCP with CWD = outside (different from --workspace-root!) and env var escaping jail
    let mut client = McpStdioClient::spawn(
        &[
            "--workspace-root",
            ws.to_str().unwrap(),
            "--env-allow",
            "PROTO_PATH",
        ],
        &[("PROTO_PATH", "../outside/secret.proto")],
        Some(&outside),
    );

    let traversal_specs = [
        r#"
version: "1"
kind: "grpc"
target: "https://api.example.com:443"
grpc:
  proto_files: ["../outside/secret.proto"]
phases:
  - name: "p1"
    executor: "constant-arrival-rate"
    rate: 1
    duration: "1s"
scenarios:
  - name: "s1"
    steps:
      - grpc:
          method: "p.S/C"
          json: {}
"#,
        r#"
version: "1"
kind: "grpc"
target: "https://api.example.com:443"
grpc:
  descriptor_set: "/etc/passwd"
phases:
  - name: "p1"
    executor: "constant-arrival-rate"
    rate: 1
    duration: "1s"
scenarios:
  - name: "s1"
    steps:
      - grpc:
          method: "p.S/C"
          json: {}
"#,
        r#"
version: "1"
kind: "grpc"
target: "https://api.example.com:443"
grpc:
  proto_files: ["protos/a.proto"]
  include_paths: ["../outside"]
phases:
  - name: "p1"
    executor: "constant-arrival-rate"
    rate: 1
    duration: "1s"
scenarios:
  - name: "s1"
    steps:
      - grpc:
          method: "p.S/C"
          json: {}
"#,
        r#"
version: "1"
kind: "grpc"
target: "https://api.example.com:443"
grpc:
  proto_files: ["${PROTO_PATH}"]
phases:
  - name: "p1"
    executor: "constant-arrival-rate"
    rate: 1
    duration: "1s"
scenarios:
  - name: "s1"
    steps:
      - grpc:
          method: "p.S/C"
          json: {}
"#,
        "version: \"1\"\nkind: \"grpc\"\ntarget: \"https://api.example.com:443\"\ngrpc:\n  descriptor_set: \"protos/a\\0b.binpb\"\nphases:\n  - name: \"p1\"\n    executor: \"constant-arrival-rate\"\n    rate: 1\n    duration: \"1s\"\nscenarios:\n  - name: \"s1\"\n    steps:\n      - grpc:\n          method: \"p.S/C\"\n          json: {}\n",
    ];

    for spec in traversal_specs {
        let val = client
            .call_tool("validate_spec", serde_json::json!({ "spec_yaml": spec }))
            .expect("validate_spec response");
        assert_eq!(val["valid"], false, "expected valid: false for {spec}");

        let run_err = client
            .call_tool("run_test", serde_json::json!({ "spec_yaml": spec }))
            .expect_err("run_test must reject path escape");
        assert_eq!(run_err["code"].as_i64(), Some(-32602), "err={run_err}");
    }

    #[cfg(unix)]
    {
        let symlink_spec = r#"
version: "1"
kind: "grpc"
target: "https://api.example.com:443"
grpc:
  proto_files: ["protos/link.proto"]
phases:
  - name: "p1"
    executor: "constant-arrival-rate"
    rate: 1
    duration: "1s"
scenarios:
  - name: "s1"
    steps:
      - grpc:
          method: "p.S/C"
          json: {}
"#;
        let val = client
            .call_tool(
                "validate_spec",
                serde_json::json!({ "spec_yaml": symlink_spec }),
            )
            .unwrap();
        assert_eq!(
            val["valid"], false,
            "symlink escape was not rejected: {val}"
        );
    }

    // Even with --allow-rhai, hooks.before_request.path traversal must be blocked by WorkspaceJail!
    let mut rhai_client = McpStdioClient::spawn(
        &["--workspace-root", ws.to_str().unwrap(), "--allow-rhai"],
        &[],
        Some(&outside),
    );
    let rhai_escape = r#"
version: "1"
kind: "http"
target: "https://api.example.com"
hooks:
  before_request:
    path: "../outside/evil.rhai"
phases:
  - name: "p1"
    executor: "constant-arrival-rate"
    rate: 1
    duration: "1s"
scenarios:
  - name: "s1"
    steps:
      - get: "/"
"#;
    let val_rhai = rhai_client
        .call_tool(
            "validate_spec",
            serde_json::json!({ "spec_yaml": rhai_escape }),
        )
        .unwrap();
    assert_eq!(
        val_rhai["valid"], false,
        "rhai path traversal not rejected: {val_rhai}"
    );
    let run_rhai_err = rhai_client
        .call_tool("run_test", serde_json::json!({ "spec_yaml": rhai_escape }))
        .expect_err("run_test must reject rhai path traversal");
    assert_eq!(
        run_rhai_err["code"].as_i64(),
        Some(-32602),
        "err={run_rhai_err}"
    );
}

#[cfg(feature = "mcp")]
#[test]
fn t2_a9_03_mcp_metrics_server_rejected_by_default() {
    let tmp = TempDir::new("t2_a9_03");
    let mut client = McpStdioClient::spawn(
        &["--workspace-root", tmp.path().to_str().unwrap()],
        &[],
        None,
    );

    let spec = r#"
version: "1"
kind: "http"
target: "https://api.example.com"
telemetry:
  metrics_server:
    bind: "127.0.0.1:0"
phases:
  - name: "p1"
    executor: "constant-arrival-rate"
    rate: 1
    duration: "1s"
scenarios:
  - name: "s1"
    steps:
      - get: "/"
"#;

    let val = client
        .call_tool("validate_spec", serde_json::json!({ "spec_yaml": spec }))
        .unwrap();
    assert_eq!(
        val["valid"], false,
        "expected metrics_server rejected by default: {val}"
    );

    let err = client
        .call_tool("run_test", serde_json::json!({ "spec_yaml": spec }))
        .expect_err("run_test must reject metrics_server by default");
    assert_eq!(err["code"].as_i64(), Some(-32602), "err={err}");
}

#[cfg(all(feature = "mcp", feature = "telemetry"))]
#[test]
fn t2_a9_04_mcp_telemetry_ssrf_blocks_metadata_and_private_endpoints() {
    let tmp = TempDir::new("t2_a9_04");
    let mut client = McpStdioClient::spawn(
        &[
            "--workspace-root",
            tmp.path().to_str().unwrap(),
            "--allow-loopback",
        ],
        &[],
        None,
    );

    for endpoint in [
        "http://169.254.169.254/v1/metrics",
        "http://10.0.0.5:4318/v1/metrics",
    ] {
        let spec = format!(
            r#"
version: "1"
kind: "http"
target: "http://127.0.0.1:8080"
safety:
  allow_hosts: ["127.0.0.1", "169.254.169.254", "10.0.0.5"]
telemetry:
  otlp:
    endpoint: "{endpoint}"
phases:
  - name: "p1"
    executor: "constant-arrival-rate"
    rate: 1
    duration: "1s"
scenarios:
  - name: "s1"
    steps:
      - get: "/"
"#
        );

        let val = client
            .call_tool("validate_spec", serde_json::json!({ "spec_yaml": spec }))
            .unwrap();
        assert_eq!(val["valid"], false, "endpoint {endpoint} allowed: {val}");

        let err = client
            .call_tool("run_test", serde_json::json!({ "spec_yaml": spec }))
            .expect_err("MCP run_test must reject SSRF collector");
        assert_eq!(err["code"].as_i64(), Some(-32602), "err={err}");
    }
}

#[cfg(all(feature = "mcp", feature = "protocols"))]
#[test]
fn t2_a9_05_mcp_max_jailed_read_bytes_over_16mib() {
    let tmp = TempDir::new("t2_a9_05");
    let huge = vec![0u8; 16 * 1024 * 1024 + 64];
    tmp.write_file("protos/huge.binpb", huge);

    let mut client = McpStdioClient::spawn(
        &["--workspace-root", tmp.path().to_str().unwrap()],
        &[],
        None,
    );

    let spec = r#"
version: "1"
kind: "grpc"
target: "https://api.example.com:443"
grpc:
  descriptor_set: "protos/huge.binpb"
phases:
  - name: "p1"
    executor: "constant-arrival-rate"
    rate: 1
    duration: "1s"
scenarios:
  - name: "s1"
    steps:
      - grpc:
          method: "orders.v1.OrderService/CreateOrder"
          json: {}
"#;

    let val = client
        .call_tool("validate_spec", serde_json::json!({ "spec_yaml": spec }))
        .unwrap();
    assert_eq!(
        val["valid"], false,
        "validate_spec must enforce 16MiB cap matching run_test: {val}"
    );
    let val_str = val.to_string();
    assert!(
        val_str.contains("16777216") && val_str.contains("exceeds maximum allowed size"),
        "expected FileTooLarge violation in validate_spec: {val}"
    );

    let err = client
        .call_tool("run_test", serde_json::json!({ "spec_yaml": spec }))
        .expect_err("expected FileTooLarge rejection");
    assert_eq!(err["code"].as_i64(), Some(-32602), "err={err}");
    let err_msg = err["message"].as_str().unwrap_or("");
    assert!(
        err_msg.contains("16777216") && err_msg.contains("exceeds maximum allowed size"),
        "expected FileTooLarge message mentioning 16777216 and 'exceeds maximum allowed size', got: {err}"
    );
}

// ============================================================================
// Tier 2 — Area 10: Distributed Cluster Parity (5 tests)
// ============================================================================

#[cfg(all(
    feature = "cluster",
    feature = "protocols",
    feature = "http3",
    feature = "scripting"
))]
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn t2_a10_01_worker_missing_required_cargo_feature_rejected() {
    use loadbench_cluster::pb::cluster_service_client::ClusterServiceClient;
    use loadbench_cluster::pb::{
        CompiledFeatures as PbCompiledFeatures, ControlSubscribeRequest, RegisterWorkerRequest,
    };

    let tmp = TempDir::new("t2_a10_01");
    let _ = write_orders_proto_tree(tmp.path());

    let grpc_spec = tmp.write_file(
        "need_protocols.yaml",
        r#"
version: "1"
kind: "grpc"
target: "http://127.0.0.1:50051"
grpc:
  proto_files: ["protos/orders.proto"]
  include_paths: ["protos/inc", "protos"]
phases:
  - name: "p1"
    executor: "constant-arrival-rate"
    rate: 1
    duration: "500ms"
scenarios:
  - name: "s1"
    steps:
      - grpc:
          method: "orders.v1.OrderService/CreateOrder"
          json:
            account_id: "ord-1"
            amount:
              currency: "USD"
              units: 10
"#,
    );

    let h3_spec = tmp.write_file(
        "need_http3.yaml",
        r#"
version: "1"
kind: "http3"
target: "https://127.0.0.1:8443"
phases:
  - name: "p1"
    executor: "constant-arrival-rate"
    rate: 1
    duration: "500ms"
scenarios:
  - name: "s1"
    steps:
      - get: "/"
"#,
    );

    let hook_spec = tmp.write_file(
        "need_scripting.yaml",
        r#"
version: "1"
kind: "http"
target: "http://127.0.0.1:8080"
hooks:
  before_request:
    script: |
      fn before_request(req) {
        req.set_header("x-test", "1");
        req
      }
phases:
  - name: "p1"
    executor: "constant-arrival-rate"
    rate: 1
    duration: "500ms"
scenarios:
  - name: "s1"
    steps:
      - get: "/"
"#,
    );

    let required_by_kind = [
        ("grpc", "protocols", grpc_spec),
        ("http3", "http3", h3_spec),
        ("hooks", "scripting", hook_spec),
    ];

    for (workload_kind, missing_feat, spec_path) in required_by_kind {
        let mut coord = ClusterProc::spawn(
            &[
                "coordinator",
                "--listen",
                "127.0.0.1:0",
                "--allow-insecure-http",
                "--min-workers",
                "1",
                "--allow-loopback",
                "--spec",
                spec_path.to_str().unwrap(),
            ],
            &[],
            Some(tmp.path()),
        );
        let addr = coord.wait_for_listening_addr().await;

        let mut client = ClusterServiceClient::connect(format!("http://{addr}"))
            .await
            .unwrap();

        let worker_id = format!("slim-worker-{missing_feat}");
        // Slim worker advertises NO optional features over the real gRPC wire.
        let reg_res = client
            .register_worker(RegisterWorkerRequest {
                worker_id: worker_id.clone(),
                join_token: String::new(),
                max_rps_cap: 100,
                max_in_flight_cap: 100,
                client_time_unix_ms: 0,
                features: Some(PbCompiledFeatures {
                    protocols: false,
                    http3: false,
                    telemetry: false,
                    scripting: false,
                    object_store: false,
                    ..Default::default()
                }),
            })
            .await;

        match reg_res {
            Err(status) => {
                let msg = status.message();
                assert!(
                    msg.contains(&worker_id) && msg.contains(missing_feat),
                    "[{workload_kind}] gRPC rejection must name `{worker_id}` and `{missing_feat}`: {msg}"
                );
            }
            Ok(resp) => {
                let inner = resp.into_inner();
                if !inner.accepted {
                    assert!(
                        inner.reason.contains(&worker_id) && inner.reason.contains(missing_feat),
                        "[{workload_kind}] RegisterWorkerResponse rejection must name `{worker_id}` and `{missing_feat}`: {}",
                        inner.reason
                    );
                } else {
                    if let Ok(stream_resp) = client
                        .control_stream(ControlSubscribeRequest {
                            worker_id: worker_id.clone(),
                            join_token: String::new(),
                        })
                        .await
                    {
                        let mut ctrl = stream_resp.into_inner();
                        let _ =
                            tokio::time::timeout(std::time::Duration::from_secs(3), ctrl.message())
                                .await;
                    }
                    let exit = coord.wait_for_exit(std::time::Duration::from_secs(5)).await;
                    assert_ne!(
                        exit.code,
                        Some(0),
                        "[{workload_kind}] coordinator must fail when worker lacks `{missing_feat}`: stdout={}, stderr={}",
                        exit.stdout,
                        exit.stderr
                    );
                    let combined = format!("{}\n{}", exit.stdout, exit.stderr);
                    assert!(
                        combined.contains(&worker_id) && combined.contains(missing_feat),
                        "[{workload_kind}] coordinator output must name `{worker_id}` and `{missing_feat}`: {combined}"
                    );
                }
            }
        }
    }
}

#[cfg(all(feature = "cluster", feature = "protocols"))]
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn t2_a10_02_proto_bundle_missing_proto_on_coordinator_fails_preflight() {
    let tmp = TempDir::new("t2_a10_02");
    let certs = tmp.path().join("certs");
    let certs_out = run_cli_async(
        vec![
            "certs".into(),
            "--out-dir".into(),
            certs.to_string_lossy().into(),
            "--workers".into(),
            "w1".into(),
        ],
        vec![],
        None,
    )
    .await;
    assert_eq!(certs_out.code, Some(0));

    let bad_grpc_spec = tmp.write_file(
        "missing_proto_cluster.yaml",
        r#"
version: "1"
kind: "grpc"
target: "http://127.0.0.1:50051"
grpc:
  proto_files: ["missing.proto"]
phases:
  - name: "p1"
    executor: "constant-arrival-rate"
    rate: 1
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
            "--ca".into(),
            certs.join("ca.crt").to_string_lossy().into(),
            "--cert".into(),
            certs.join("coordinator.crt").to_string_lossy().into(),
            "--key".into(),
            certs.join("coordinator.key").to_string_lossy().into(),
            "--token".into(),
            "tok".into(),
            "--min-workers".into(),
            "1".into(),
            "--allow-loopback".into(),
            "--spec".into(),
            bad_grpc_spec.to_str().unwrap().into(),
        ],
        vec![],
        None,
    )
    .await;

    assert!(
        coord_res.code == Some(3) && coord_res.stderr.contains("missing.proto"),
        "expected coordinator preflight failure (exit 3) naming missing.proto: stdout={}, stderr={}",
        coord_res.stdout,
        coord_res.stderr
    );
}

#[cfg(all(feature = "cluster", feature = "protocols"))]
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn t2_a10_03_cluster_workload_connections_sharding_edge_cases() {
    let tmp = TempDir::new("t2_a10_03");
    let certs = tmp.path().join("certs");
    let certs_out = run_cli_async(
        vec![
            "certs".into(),
            "--out-dir".into(),
            certs.to_string_lossy().into(),
            "--workers".into(),
            "w-a,w-b,w-c".into(),
        ],
        vec![],
        None,
    )
    .await;
    assert_eq!(certs_out.code, Some(0));

    let (ws_addr, ws_cnt, ws_cap, ws_srv) = spawn_ws_echo_server(None).await;

    // 6 VUs + --connections 2 across 3 workers => uncapped VUs would be [2, 2, 2] (6 WS conns),
    // while --connections 2 caps to [1, 1, 0] connections across [3, 3, 0] VUs.
    let ws_spec = tmp.write_file(
        "ws_shard_edge.yaml",
        format!(
            r#"
version: "1"
kind: "ws"
target: "ws://{ws_addr}"
safety:
  max_in_flight: 10
  max_rps: 10
phases:
  - name: "p1"
    executor: "constant-vus"
    vus: 6
    duration: "500ms"
scenarios:
  - name: "s1"
    steps:
      - ws:
          path: "/ws"
          send_text: "edge-ping"
          frames: 1
"#
        ),
    );

    // Edge case 1: invalid --on-worker-drop policy must fail fast cleanly with exit 3 (or 2 for CLI validation).
    let invalid_policy_res = run_cli_async(
        vec![
            "coordinator".into(),
            "--listen".into(),
            "127.0.0.1:0".into(),
            "--ca".into(),
            certs.join("ca.crt").to_string_lossy().into(),
            "--cert".into(),
            certs.join("coordinator.crt").to_string_lossy().into(),
            "--key".into(),
            certs.join("coordinator.key").to_string_lossy().into(),
            "--token".into(),
            "shard-tok".into(),
            "--min-workers".into(),
            "1".into(),
            "--on-worker-drop".into(),
            "invalid".into(),
            "--allow-loopback".into(),
            "--spec".into(),
            ws_spec.to_str().unwrap().into(),
        ],
        vec![],
        None,
    )
    .await;
    assert!(
        invalid_policy_res.code == Some(2) || invalid_policy_res.code == Some(3),
        "expected clean non-zero failure for --on-worker-drop invalid: {:?}",
        invalid_policy_res
    );

    // Edge case 2: --connections 2 + 6 VUs across 3 workers => [1, 1, 0] conns ([3, 3, 0] VUs), run completes cleanly.
    let mut coord = ClusterProc::spawn(
        &[
            "coordinator",
            "--listen",
            "127.0.0.1:0",
            "--ca",
            certs.join("ca.crt").to_str().unwrap(),
            "--cert",
            certs.join("coordinator.crt").to_str().unwrap(),
            "--key",
            certs.join("coordinator.key").to_str().unwrap(),
            "--token",
            "shard-tok",
            "--min-workers",
            "3",
            "--connections",
            "2",
            "--allow-loopback",
            "--spec",
            ws_spec.to_str().unwrap(),
        ],
        &[],
        Some(tmp.path()),
    );
    let coord_addr = coord.wait_for_listening_addr().await;
    let connect_url = format!("https://{coord_addr}");

    let mut workers = Vec::new();
    for wid in ["w-a", "w-b", "w-c"] {
        let w = ClusterProc::spawn(
            &[
                "worker",
                "--connect",
                &connect_url,
                "--ca",
                certs.join("ca.crt").to_str().unwrap(),
                "--cert",
                certs.join(format!("{wid}.crt")).to_str().unwrap(),
                "--key",
                certs.join(format!("{wid}.key")).to_str().unwrap(),
                "--token",
                "shard-tok",
                "--worker-id",
                wid,
                "--allow-loopback",
            ],
            &[],
            None,
        );
        workers.push(w);
    }

    let coord_exit = coord
        .wait_for_exit(std::time::Duration::from_secs(10))
        .await;
    assert_eq!(
        coord_exit.code,
        Some(0),
        "2 VUs across 3 workers should succeed: stdout={}, stderr={}",
        coord_exit.stdout,
        coord_exit.stderr
    );
    for mut w in workers {
        let we = w.wait_for_exit(std::time::Duration::from_secs(5)).await;
        assert_eq!(we.code, Some(0), "worker stderr: {}", we.stderr);
    }

    let seen_ws_conns = ws_cnt.load(std::sync::atomic::Ordering::SeqCst);
    assert_eq!(
        seen_ws_conns, 2,
        "expected exact 2 WS server connections from --connections 2 across 3 workers (slices [1, 1, 0]), got {seen_ws_conns}"
    );
    assert!(!ws_cap.lock().await.is_empty());

    drop(ws_srv);
}

#[cfg(feature = "cluster")]
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn t2_a10_04_duplicate_worker_bucket_seq_series_deltas_deduplicated() {
    use loadbench_cluster::pb::cluster_service_client::ClusterServiceClient;
    use loadbench_cluster::pb::control_command::Payload;
    use loadbench_cluster::pb::{
        CompiledFeatures as PbCompiledFeatures, ControlSubscribeRequest, MetricsDeltaMsg,
        RegisterWorkerRequest, SeriesMetricsDelta,
    };
    use loadbench_core::metrics::histogram::LatencyShard;

    let tmp = TempDir::new("t2_a10_04");
    let (http_addr, _http_cap, http_srv) =
        spawn_mock_http_router(|_req| MockHttpReply::text(200, "ok")).await;
    #[cfg(feature = "telemetry")]
    let (rw_addr, rw_reqs, rw_stop, rw_srv) =
        spawn_mock_telemetry_collector(TelemetryMockResponse::default()).await;
    #[cfg(feature = "telemetry")]
    let telemetry_yaml = format!(
        "telemetry:\n  region: \"dedup\"\n  prometheus_remote_write:\n    endpoint: \"http://{rw_addr}/api/v1/write\"\n    interval: \"80ms\"\n"
    );
    #[cfg(not(feature = "telemetry"))]
    let telemetry_yaml = String::new();

    let spec_path = tmp.write_file(
        "dedup.yaml",
        format!(
            r#"
version: "1"
kind: "http"
target: "http://{http_addr}"
{telemetry_yaml}phases:
  - name: "p1"
    executor: "constant-arrival-rate"
    rate: 1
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
            "--min-workers",
            "1",
            "--allow-loopback",
            "--spec",
            spec_path.to_str().unwrap(),
        ],
        &[],
        Some(tmp.path()),
    );
    let addr = coord.wait_for_listening_addr().await;

    let mut client = ClusterServiceClient::connect(format!("http://{addr}"))
        .await
        .unwrap();

    let reg = client
        .register_worker(RegisterWorkerRequest {
            worker_id: "w-1".into(),
            join_token: String::new(),
            max_rps_cap: 100,
            max_in_flight_cap: 100,
            client_time_unix_ms: 0,
            features: Some(PbCompiledFeatures {
                protocols: false,
                http3: false,
                telemetry: cfg!(feature = "telemetry"),
                scripting: false,
                object_store: false,
                ceiling_presence: true,
                ..Default::default()
            }),
        })
        .await
        .unwrap()
        .into_inner();
    assert!(reg.accepted, "worker w-1 rejected: {}", reg.reason);

    let mut ctrl_stream = client
        .control_stream(ControlSubscribeRequest {
            worker_id: "w-1".into(),
            join_token: String::new(),
        })
        .await
        .unwrap()
        .into_inner();

    let start_run_id = loop {
        let cmd = tokio::time::timeout(std::time::Duration::from_secs(5), ctrl_stream.message())
            .await
            .expect("timed out waiting for StartRun")
            .unwrap()
            .expect("control stream closed before StartRun");
        if let Some(Payload::StartRun(sr)) = cmd.payload {
            break sr.run_id;
        }
    };

    let mut shard_2xx = LatencyShard::new().unwrap();
    for _ in 0..10 {
        shard_2xx.record_us(1_000);
    }
    let (bytes_2xx, _) = shard_2xx.serialize_and_reset().unwrap();

    let mut shard_5xx = LatencyShard::new().unwrap();
    for _ in 0..2 {
        shard_5xx.record_us(2_000);
    }
    let (bytes_5xx, _) = shard_5xx.serialize_and_reset().unwrap();

    let delta = MetricsDeltaMsg {
        worker_id: "w-1".into(),
        run_id: start_run_id.clone(),
        bucket_seq: 7,
        elapsed_ms: 100,
        http_reqs: 12,
        http_req_failed: 2,
        policy_throttled_total: 0,
        bytes_in: 512,
        bytes_out: 256,
        hdr_histogram_v2_deflate: Vec::new(),
        series_deltas: vec![
            SeriesMetricsDelta {
                scenario: "s1".into(),
                step: "root".into(),
                status_class: "2xx".into(),
                hdr_histogram_v2_deflate: bytes_2xx,
                overflow_count: 0,
            },
            SeriesMetricsDelta {
                scenario: "s1".into(),
                step: "root".into(),
                status_class: "5xx".into(),
                hdr_histogram_v2_deflate: bytes_5xx,
                overflow_count: 0,
            },
        ],
        is_final: true,
        ..Default::default()
    };

    // Replay identical (worker_id="w-1", bucket_seq=7) twice over gRPC StreamMetrics.
    let ack = client
        .stream_metrics(tokio_stream::iter(vec![delta.clone(), delta]))
        .await
        .unwrap()
        .into_inner();
    assert!(ack.accepted, "StreamMetrics ack failed: {ack:?}");

    // Wait for coordinator Stop command after is_final=true, then close control_stream so tonic server drains.
    let _ = tokio::time::timeout(std::time::Duration::from_secs(5), async {
        while let Ok(Some(cmd)) = ctrl_stream.message().await {
            if matches!(cmd.payload, Some(Payload::Stop(_))) {
                break;
            }
        }
    })
    .await;
    drop(ctrl_stream);
    drop(client);

    let coord_exit = coord
        .wait_for_exit(std::time::Duration::from_secs(15))
        .await;
    assert_eq!(
        coord_exit.code,
        Some(0),
        "unexpected coordinator exit: stdout={}, stderr={}",
        coord_exit.stdout,
        coord_exit.stderr
    );

    #[cfg(feature = "telemetry")]
    {
        let pushed = rw_reqs.lock().await;
        assert!(
            !pushed.is_empty(),
            "expected coordinator RemoteWrite export for dedup check"
        );
        let decompressed = snap::raw::Decoder::new()
            .decompress_vec(&pushed.last().unwrap().1)
            .unwrap();
        let decoded =
            <loadbench_core::telemetry::prom_proto::WriteRequest as prost::Message>::decode(
                decompressed.as_slice(),
            )
            .unwrap();
        let total_reqs: f64 = decoded
            .timeseries
            .iter()
            .filter(|ts| {
                ts.labels
                    .iter()
                    .any(|l| l.name == "__name__" && l.value == "loadbench_http_requests_total")
            })
            .map(|ts| ts.samples[0].value)
            .sum();
        let err_5xx: f64 = decoded
            .timeseries
            .iter()
            .filter(|ts| {
                ts.labels
                    .iter()
                    .any(|l| l.name == "__name__" && l.value == "loadbench_http_requests_total")
                    && ts
                        .labels
                        .iter()
                        .any(|l| l.name == "status_class" && l.value == "5xx")
            })
            .map(|ts| ts.samples[0].value)
            .sum();
        assert_eq!(
            total_reqs, 12.0,
            "duplicate (w-1, bucket_seq=7) must be deduplicated (expected 12.0, not 24.0)"
        );
        assert_eq!(
            err_5xx, 2.0,
            "duplicate 5xx count must be deduplicated (expected 2.0, not 4.0)"
        );
        let _ = rw_stop.send(true);
        let _ = rw_srv.await;
    }

    drop(http_srv);
}

#[cfg(all(feature = "cluster", feature = "telemetry"))]
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn t2_a10_05_coordinator_telemetry_collector_ssrf_blocked() {
    let tmp = TempDir::new("t2_a10_05");
    let certs = tmp.path().join("certs");
    let certs_out = run_cli_async(
        vec![
            "certs".into(),
            "--out-dir".into(),
            certs.to_string_lossy().into(),
            "--workers".into(),
            "w1".into(),
        ],
        vec![],
        None,
    )
    .await;
    assert_eq!(certs_out.code, Some(0));

    let ssrf_telem_spec = tmp.write_file(
        "cluster_otlp_ssrf.yaml",
        r#"
version: "1"
kind: "http"
target: "http://127.0.0.1:8080"
safety:
  allow_hosts: ["127.0.0.1", "169.254.169.254"]
telemetry:
  otlp:
    endpoint: "http://169.254.169.254/v1/metrics"
phases:
  - name: "p1"
    executor: "constant-arrival-rate"
    rate: 1
    duration: "1s"
scenarios:
  - name: "s1"
    steps:
      - get: "/"
"#,
    );

    let coord_res = run_cli_async(
        vec![
            "coordinator".into(),
            "--listen".into(),
            "127.0.0.1:0".into(),
            "--ca".into(),
            certs.join("ca.crt").to_string_lossy().into(),
            "--cert".into(),
            certs.join("coordinator.crt").to_string_lossy().into(),
            "--key".into(),
            certs.join("coordinator.key").to_string_lossy().into(),
            "--token".into(),
            "tok".into(),
            "--min-workers".into(),
            "1".into(),
            "--allow-loopback".into(),
            "--spec".into(),
            ssrf_telem_spec.to_str().unwrap().into(),
        ],
        vec![],
        None,
    )
    .await;

    assert_eq!(
        coord_res.code,
        Some(3),
        "expected coordinator exit 3 when collector hits metadata SSRF: stdout={}, stderr={}",
        coord_res.stdout,
        coord_res.stderr
    );
}

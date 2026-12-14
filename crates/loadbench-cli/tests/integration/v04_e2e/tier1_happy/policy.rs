use super::super::harness::*;

// ============================================================================
// Tier 1 — Area 9: MCP Sandbox Hardening (5 tests)
// ============================================================================

#[cfg(all(feature = "mcp", feature = "protocols"))]
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn t1_a9_01_mcp_validate_and_run_jailed_proto_and_include_paths() {
    let (grpc_addr, _pool, captured, grpc_srv) =
        spawn_mock_orders_grpc_server(ReflectionMode::None, None).await;

    let tmp = TempDir::new("t1_a9_01");
    let _ = write_orders_proto_tree(tmp.path());

    let spec_yaml = format!(
        r#"
version: "1"
kind: "grpc"
target: "http://{grpc_addr}"
grpc:
  proto_files: ["protos/orders.proto"]
  include_paths: ["protos/inc", "protos"]
phases:
  - name: "p1"
    executor: "constant-vus"
    vus: 1
    duration: "150ms"
scenarios:
  - name: "s1"
    steps:
      - grpc:
          method: "orders.v1.OrderService/CreateOrder"
          json: {{ account_id: "mcp-jailed" }}
        checks: [{{ grpc_status: 0 }}]
"#
    );

    let ws_str = tmp.path().to_string_lossy().to_string();
    let res = tokio::task::spawn_blocking(move || {
        let mut mcp = McpStdioClient::spawn(
            &["--workspace-root", &ws_str, "--allow-loopback"],
            &[],
            None,
        );
        let val = mcp
            .call_tool(
                "validate_spec",
                serde_json::json!({ "spec_yaml": spec_yaml }),
            )
            .expect("validate_spec");
        assert_eq!(val["valid"], true, "validate_spec={val}");

        let run = mcp
            .call_tool("run_test", serde_json::json!({ "spec_yaml": spec_yaml }))
            .expect("run_test");
        let run_id = run["run_id"].as_str().unwrap().to_string();

        let deadline = std::time::Instant::now() + std::time::Duration::from_secs(10);
        loop {
            let res = mcp
                .call_tool("get_results", serde_json::json!({ "run_id": run_id }))
                .expect("get_results");
            if res["status"] == "completed" {
                return res;
            }
            assert!(
                std::time::Instant::now() < deadline,
                "MCP grpc run did not complete in time: last={res}"
            );
            std::thread::sleep(std::time::Duration::from_millis(50));
        }
    })
    .await
    .unwrap();

    assert_eq!(res["status"], "completed");
    assert!(res["summary"]["http_reqs_total"].as_u64().unwrap() > 0);
    assert!(!captured.lock().await.is_empty());

    grpc_srv.abort();
}

#[cfg(all(feature = "mcp", feature = "protocols"))]
#[test]
fn t1_a9_02_mcp_post_env_path_resolution_for_proto_path() {
    let tmp = TempDir::new("t1_a9_02");
    let _ = write_orders_proto_tree(tmp.path());

    let spec_yaml = r#"
version: "1"
kind: "grpc"
target: "https://grpc.example.com:443"
grpc:
  proto_files: ["${PROTO_PATH}"]
  include_paths: ["protos/inc", "protos"]
phases:
  - name: "p1"
    executor: "constant-arrival-rate"
    rate: 5
    duration: "1s"
scenarios:
  - name: "s1"
    steps:
      - grpc:
          method: "orders.v1.OrderService/CreateOrder"
"#;

    let mut mcp = McpStdioClient::spawn(
        &[
            "--workspace-root",
            tmp.path().to_str().unwrap(),
            "--env-allow",
            "PROTO_PATH",
        ],
        &[("PROTO_PATH", "protos/orders.proto")],
        None,
    );
    let val = mcp
        .call_tool(
            "validate_spec",
            serde_json::json!({ "spec_yaml": spec_yaml }),
        )
        .expect("validate_spec");
    assert_eq!(
        val["valid"], true,
        "expected post-env jailed proto path to pass: {val}"
    );
}

#[cfg(all(feature = "mcp", feature = "protocols"))]
#[test]
fn t1_a9_03_mcp_ws_path_and_sse_path_allowed_note_n2() {
    let tmp = TempDir::new("t1_a9_03");
    let mut mcp = McpStdioClient::spawn(
        &["--workspace-root", tmp.path().to_str().unwrap()],
        &[],
        None,
    );

    let ws_yaml = r#"
version: "1"
kind: "ws"
target: "wss://ws.example.com"
phases: [{ name: "p1", executor: "constant-vus", vus: 1, duration: "1s" }]
scenarios:
  - name: "s1"
    steps:
      - ws:
          path: "/v1/stream"
          send_text: "hi"
"#;
    let sse_yaml = r#"
version: "1"
kind: "sse"
target: "https://sse.example.com"
phases: [{ name: "p1", executor: "constant-arrival-rate", rate: 5, duration: "1s" }]
scenarios:
  - name: "s1"
    steps:
      - sse:
          path: "/v1/events"
"#;

    let ws_res = mcp
        .call_tool("validate_spec", serde_json::json!({ "spec_yaml": ws_yaml }))
        .unwrap();
    assert_eq!(
        ws_res["valid"], true,
        "Swarm Note N2: ws.path must be allowed: {ws_res}"
    );

    let sse_res = mcp
        .call_tool(
            "validate_spec",
            serde_json::json!({ "spec_yaml": sse_yaml }),
        )
        .unwrap();
    assert_eq!(
        sse_res["valid"], true,
        "Swarm Note N2: sse.path must be allowed: {sse_res}"
    );
}

#[cfg(all(feature = "mcp", feature = "scripting"))]
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn t1_a9_04_mcp_allow_rhai_true_with_jailed_hooks_path() {
    let (http_addr, captured, http_srv) =
        spawn_mock_http_router(|_| MockHttpReply::json(200, serde_json::json!({"ok": true}))).await;

    let tmp = TempDir::new("t1_a9_04");
    tmp.write_file(
        "scripts/sign.rhai",
        r#"fn before_request(req) { req.set_header("X-Jailed-Hook", "active"); }"#,
    );

    let spec_yaml = format!(
        r#"
version: "1"
kind: "http"
target: "http://{http_addr}"
hooks:
  before_request:
    path: "scripts/sign.rhai"
phases:
  - name: "p1"
    executor: "constant-vus"
    vus: 1
    duration: "150ms"
scenarios:
  - name: "s1"
    steps:
      - get: "/hooked"
"#
    );

    let ws_str = tmp.path().to_string_lossy().to_string();
    let res = tokio::task::spawn_blocking(move || {
        let mut mcp = McpStdioClient::spawn(
            &[
                "--workspace-root",
                &ws_str,
                "--allow-rhai",
                "--allow-loopback",
            ],
            &[],
            None,
        );
        let val = mcp
            .call_tool(
                "validate_spec",
                serde_json::json!({ "spec_yaml": spec_yaml }),
            )
            .unwrap();
        assert_eq!(val["valid"], true, "val={val}");

        let run = mcp
            .call_tool("run_test", serde_json::json!({ "spec_yaml": spec_yaml }))
            .unwrap();
        let run_id = run["run_id"].as_str().unwrap().to_string();
        let deadline = std::time::Instant::now() + std::time::Duration::from_secs(10);
        loop {
            let r = mcp
                .call_tool("get_results", serde_json::json!({ "run_id": run_id }))
                .unwrap();
            if r["status"] == "completed" {
                return r;
            }
            assert!(
                std::time::Instant::now() < deadline,
                "timeout waiting for MCP rhai run: last={r}"
            );
            std::thread::sleep(std::time::Duration::from_millis(50));
        }
    })
    .await
    .unwrap();

    assert_eq!(res["status"], "completed");
    let reqs = captured.lock().await;
    assert!(
        reqs.iter()
            .any(|r| r.headers.get("x-jailed-hook").map(String::as_str) == Some("active"))
    );

    http_srv.abort();
}

#[cfg(all(feature = "mcp", feature = "telemetry"))]
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn t1_a9_05_mcp_telemetry_collector_allowed_when_operator_permits_note_n1() {
    let (http_addr, _cap, http_srv) =
        spawn_mock_http_router(|_| MockHttpReply::json(200, serde_json::json!({"ok": true}))).await;
    let (otlp_addr, otlp_reqs, otlp_stop, otlp_srv) =
        spawn_mock_telemetry_collector(TelemetryMockResponse::default()).await;

    let tmp = TempDir::new("t1_a9_05");
    let spec_yaml = format!(
        r#"
version: "1"
kind: "http"
target: "http://{http_addr}"
safety:
  allow_hosts: ["127.0.0.1"]
telemetry:
  region: "local"
  otlp:
    endpoint: "http://{otlp_addr}/v1/metrics"
    interval: "80ms"
phases:
  - name: "p1"
    executor: "constant-vus"
    vus: 1
    duration: "200ms"
scenarios:
  - name: "s1"
    steps:
      - get: "/ok"
"#
    );

    let ws_str = tmp.path().to_string_lossy().to_string();
    let res = tokio::task::spawn_blocking(move || {
        let mut mcp = McpStdioClient::spawn(
            &["--workspace-root", &ws_str, "--allow-loopback"],
            &[],
            None,
        );
        let val = mcp
            .call_tool(
                "validate_spec",
                serde_json::json!({ "spec_yaml": spec_yaml }),
            )
            .unwrap();
        assert_eq!(val["valid"], true, "val={val}");
        let run = mcp
            .call_tool("run_test", serde_json::json!({ "spec_yaml": spec_yaml }))
            .unwrap();
        let run_id = run["run_id"].as_str().unwrap().to_string();
        let deadline = std::time::Instant::now() + std::time::Duration::from_secs(10);
        loop {
            let r = mcp
                .call_tool("get_results", serde_json::json!({ "run_id": run_id }))
                .unwrap();
            if r["status"] == "completed" {
                return r;
            }
            assert!(
                std::time::Instant::now() < deadline,
                "timeout waiting for MCP OTLP run: last={r}"
            );
            std::thread::sleep(std::time::Duration::from_millis(50));
        }
    })
    .await
    .unwrap();

    assert_eq!(res["status"], "completed");
    assert!(!otlp_reqs.lock().await.is_empty());

    let _ = otlp_stop.send(true);
    let _ = otlp_srv.await;
    http_srv.abort();
}

// ============================================================================
// Tier 1 — Area 10: Distributed Cluster Parity (5 tests)
// ============================================================================

#[cfg(all(feature = "cluster", feature = "protocols"))]
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn t1_a10_01_cluster_grpc_run_with_proto_bundle_no_worker_proto() {
    let (grpc_addr, _pool, grpc_calls, grpc_srv) =
        spawn_mock_orders_grpc_server(ReflectionMode::None, None).await;
    let tmp = TempDir::new("t1_a10_01");
    let coord_ws = tmp.path().join("coord_ws");
    let w1_dir = tmp.path().join("w1_empty");
    let w2_dir = tmp.path().join("w2_empty");
    std::fs::create_dir_all(&coord_ws).unwrap();
    std::fs::create_dir_all(&w1_dir).unwrap();
    std::fs::create_dir_all(&w2_dir).unwrap();

    // Write .proto files ONLY in coordinator's workspace; worker dirs have zero .proto files.
    let _ = write_orders_proto_tree(&coord_ws);

    let certs_dir = tmp.path().join("certs");
    let certs_out = run_cli_async(
        vec![
            "certs".into(),
            "--out-dir".into(),
            certs_dir.to_string_lossy().into(),
            "--workers".into(),
            "w1,w2".into(),
        ],
        vec![],
        None,
    )
    .await;
    assert_eq!(certs_out.code, Some(0), "stderr={}", certs_out.stderr);

    let spec_path = coord_ws.join("grpc_cluster.yaml");
    std::fs::write(
        &spec_path,
        format!(
            r#"
version: "1"
kind: "grpc"
target: "http://{grpc_addr}"
grpc:
  proto_files: ["protos/orders.proto"]
  include_paths: ["protos/inc", "protos"]
phases:
  - name: "p1"
    executor: "constant-arrival-rate"
    rate: 10
    duration: "300ms"
scenarios:
  - name: "s1"
    steps:
      - name: "create"
        grpc:
          method: "orders.v1.OrderService/CreateOrder"
          json:
            account_id: "cluster-bundle"
            amount: {{ currency: "USD", units: 42 }}
        checks:
          - grpc_status: 0
thresholds:
  - "http_req_failed == 0"
"#
        ),
    )
    .unwrap();

    let ca = certs_dir.join("ca.crt");
    let c_cert = certs_dir.join("coordinator.crt");
    let c_key = certs_dir.join("coordinator.key");
    let mut coord = ClusterProc::spawn(
        &[
            "coordinator",
            "--listen",
            "127.0.0.1:0",
            "--ca",
            ca.to_str().unwrap(),
            "--cert",
            c_cert.to_str().unwrap(),
            "--key",
            c_key.to_str().unwrap(),
            "--token",
            "tok-a10-01",
            "--min-workers",
            "2",
            "--allow-loopback",
            "--spec",
            spec_path.to_str().unwrap(),
        ],
        &[],
        Some(&coord_ws),
    );
    let coord_addr = coord.wait_for_listening_addr().await;
    let connect_url = format!("https://127.0.0.1:{}", coord_addr.port());

    let w1_cert = certs_dir.join("w1.crt");
    let w1_key = certs_dir.join("w1.key");
    let mut w1 = ClusterProc::spawn(
        &[
            "worker",
            "--connect",
            &connect_url,
            "--ca",
            ca.to_str().unwrap(),
            "--cert",
            w1_cert.to_str().unwrap(),
            "--key",
            w1_key.to_str().unwrap(),
            "--token",
            "tok-a10-01",
            "--worker-id",
            "w1",
            "--allow-loopback",
        ],
        &[],
        Some(&w1_dir),
    );

    let w2_cert = certs_dir.join("w2.crt");
    let w2_key = certs_dir.join("w2.key");
    let mut w2 = ClusterProc::spawn(
        &[
            "worker",
            "--connect",
            &connect_url,
            "--ca",
            ca.to_str().unwrap(),
            "--cert",
            w2_cert.to_str().unwrap(),
            "--key",
            w2_key.to_str().unwrap(),
            "--token",
            "tok-a10-01",
            "--worker-id",
            "w2",
            "--allow-loopback",
        ],
        &[],
        Some(&w2_dir),
    );

    let timeout = std::time::Duration::from_secs(15);
    let coord_out = coord.wait_for_exit(timeout).await;
    let w1_out = w1.wait_for_exit(timeout).await;
    let w2_out = w2.wait_for_exit(timeout).await;

    assert_eq!(coord_out.code, Some(0), "coord stderr={}", coord_out.stderr);
    assert_eq!(w1_out.code, Some(0), "w1 stderr={}", w1_out.stderr);
    assert_eq!(w2_out.code, Some(0), "w2 stderr={}", w2_out.stderr);

    let calls = grpc_calls.lock().await;
    assert!(
        !calls.is_empty()
            && calls
                .iter()
                .all(|c| c.payload["accountId"] == "cluster-bundle"),
        "expected workers to hit mock gRPC server via coordinator ProtoBundle: {:?}",
        *calls
    );

    grpc_srv.abort();
}

#[cfg(all(feature = "cluster", feature = "protocols"))]
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn t1_a10_02_cluster_ws_run_with_connections_sharding() {
    let (ws_addr, conn_count, ws_cap, ws_srv) = spawn_ws_echo_server(None).await;
    let tmp = TempDir::new("t1_a10_02");
    let certs_dir = tmp.path().join("certs");
    let certs_out = run_cli_async(
        vec![
            "certs".into(),
            "--out-dir".into(),
            certs_dir.to_string_lossy().into(),
            "--workers".into(),
            "w1,w2,w3".into(),
        ],
        vec![],
        None,
    )
    .await;
    assert_eq!(certs_out.code, Some(0), "stderr={}", certs_out.stderr);
    assert!(certs_out.stdout.contains("ca_pin_sha256:"));

    let spec_path = tmp.write_file(
        "ws_cluster.yaml",
        format!(
            r#"
version: "1"
kind: "ws"
target: "ws://{ws_addr}"
phases:
  - name: "p1"
    executor: "constant-vus"
    vus: 10
    duration: "350ms"
scenarios:
  - name: "s1"
    steps:
      - name: "echo"
        ws:
          path: "/ws"
          send_text: "cluster-ws"
          frames: 2
thresholds:
  - "http_req_failed == 0"
"#
        ),
    );

    let ca = certs_dir.join("ca.crt");
    let c_cert = certs_dir.join("coordinator.crt");
    let c_key = certs_dir.join("coordinator.key");
    let mut coord = ClusterProc::spawn(
        &[
            "coordinator",
            "--listen",
            "127.0.0.1:0",
            "--ca",
            ca.to_str().unwrap(),
            "--cert",
            c_cert.to_str().unwrap(),
            "--key",
            c_key.to_str().unwrap(),
            "--token",
            "tok-a10-02",
            "--min-workers",
            "3",
            "--allow-loopback",
            "--spec",
            spec_path.to_str().unwrap(),
        ],
        &[],
        None,
    );
    let coord_addr = coord.wait_for_listening_addr().await;
    let connect_url = format!("https://127.0.0.1:{}", coord_addr.port());

    let mut workers = Vec::new();
    for wid in ["w1", "w2", "w3"] {
        let w_cert = certs_dir.join(format!("{wid}.crt"));
        let w_key = certs_dir.join(format!("{wid}.key"));
        workers.push(ClusterProc::spawn(
            &[
                "worker",
                "--connect",
                &connect_url,
                "--ca",
                ca.to_str().unwrap(),
                "--cert",
                w_cert.to_str().unwrap(),
                "--key",
                w_key.to_str().unwrap(),
                "--token",
                "tok-a10-02",
                "--worker-id",
                wid,
                "--allow-loopback",
            ],
            &[],
            None,
        ));
    }

    let timeout = std::time::Duration::from_secs(15);
    let coord_out = coord.wait_for_exit(timeout).await;
    assert_eq!(coord_out.code, Some(0), "coord stderr={}", coord_out.stderr);
    for (idx, mut w) in workers.into_iter().enumerate() {
        let out = w.wait_for_exit(timeout).await;
        assert_eq!(out.code, Some(0), "worker {idx} stderr={}", out.stderr);
    }

    let total_conns = conn_count.load(std::sync::atomic::Ordering::SeqCst);
    assert!(
        total_conns >= 10,
        "expected >= 10 sharded WS connections across 3 workers, got {total_conns}"
    );
    let total_frames: usize = ws_cap
        .lock()
        .await
        .iter()
        .map(|c| c.text_frames.len())
        .sum();
    assert!(
        total_frames >= 20,
        "expected >= 20 WS frames, got {total_frames}"
    );

    ws_srv.abort();
}

#[cfg(all(feature = "cluster", feature = "protocols", feature = "http3"))]
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn t1_a10_03_cluster_sse_and_http3_distributed_runs() {
    let tmp = TempDir::new("t1_a10_03");
    let certs_dir = tmp.path().join("certs");
    let certs_out = run_cli_async(
        vec![
            "certs".into(),
            "--out-dir".into(),
            certs_dir.to_string_lossy().into(),
            "--workers".into(),
            "w1,w2".into(),
        ],
        vec![],
        None,
    )
    .await;
    assert_eq!(certs_out.code, Some(0), "stderr={}", certs_out.stderr);

    let ca = certs_dir.join("ca.crt");
    let c_cert = certs_dir.join("coordinator.crt");
    let c_key = certs_dir.join("coordinator.key");
    let w1_cert = certs_dir.join("w1.crt");
    let w1_key = certs_dir.join("w1.key");
    let w2_cert = certs_dir.join("w2.crt");
    let w2_key = certs_dir.join("w2.key");
    let timeout = std::time::Duration::from_secs(15);

    // Part A: Distributed SSE run across coordinator + 2 workers
    let (sse_addr, sse_cap, sse_srv) = spawn_sse_mock_server(SseMockBehavior::Events {
        count: 2,
        ttfe_delay: std::time::Duration::from_millis(5),
        inter_delay: std::time::Duration::from_millis(5),
        payload_prefix: "cl".into(),
    })
    .await;
    let sse_spec = tmp.write_file(
        "sse_cluster.yaml",
        format!(
            r#"
version: "1"
kind: "sse"
target: "http://{sse_addr}"
phases:
  - name: "p1"
    executor: "constant-arrival-rate"
    rate: 8
    duration: "300ms"
scenarios:
  - name: "s1"
    steps:
      - name: "events"
        sse:
          path: "/events"
        checks:
          - status: 200
            min_events: 2
thresholds:
  - "http_req_failed == 0"
"#
        ),
    );
    let mut sse_coord = ClusterProc::spawn(
        &[
            "coordinator",
            "--listen",
            "127.0.0.1:0",
            "--ca",
            ca.to_str().unwrap(),
            "--cert",
            c_cert.to_str().unwrap(),
            "--key",
            c_key.to_str().unwrap(),
            "--token",
            "tok-sse",
            "--min-workers",
            "2",
            "--allow-loopback",
            "--spec",
            sse_spec.to_str().unwrap(),
        ],
        &[],
        None,
    );
    let sse_coord_addr = sse_coord.wait_for_listening_addr().await;
    let sse_url = format!("https://127.0.0.1:{}", sse_coord_addr.port());
    let mut sse_w1 = ClusterProc::spawn(
        &[
            "worker",
            "--connect",
            &sse_url,
            "--ca",
            ca.to_str().unwrap(),
            "--cert",
            w1_cert.to_str().unwrap(),
            "--key",
            w1_key.to_str().unwrap(),
            "--token",
            "tok-sse",
            "--worker-id",
            "w1",
            "--allow-loopback",
        ],
        &[],
        None,
    );
    let mut sse_w2 = ClusterProc::spawn(
        &[
            "worker",
            "--connect",
            &sse_url,
            "--ca",
            ca.to_str().unwrap(),
            "--cert",
            w2_cert.to_str().unwrap(),
            "--key",
            w2_key.to_str().unwrap(),
            "--token",
            "tok-sse",
            "--worker-id",
            "w2",
            "--allow-loopback",
        ],
        &[],
        None,
    );
    let sc_out = sse_coord.wait_for_exit(timeout).await;
    let sw1_out = sse_w1.wait_for_exit(timeout).await;
    let sw2_out = sse_w2.wait_for_exit(timeout).await;
    assert_eq!(sc_out.code, Some(0), "sse coord stderr={}", sc_out.stderr);
    assert_eq!(sw1_out.code, Some(0), "sse w1 stderr={}", sw1_out.stderr);
    assert_eq!(sw2_out.code, Some(0), "sse w2 stderr={}", sw2_out.stderr);
    assert!(
        !sse_cap.lock().await.is_empty(),
        "expected SSE mock server to receive distributed worker requests"
    );
    sse_srv.abort();

    // Part B: Distributed HTTP/3 run across coordinator + 2 workers
    let pki = generate_loopback_pki();
    let h3_ca_file = tmp.write_file("h3_ca.pem", &pki.ca_pem);
    let h3_ca_s = h3_ca_file.to_str().unwrap();
    let (h3_addr, _h3_conns, h3_cap, h3_srv) = spawn_mock_h3_server(
        std::net::IpAddr::V4(std::net::Ipv4Addr::LOCALHOST),
        vec![b"h3".to_vec()],
        StatusCode::OK,
        &pki,
    );
    let h3_spec = tmp.write_file(
        "h3_cluster.yaml",
        format!(
            r#"
version: "1"
kind: "http3"
target: "https://{h3_addr}"
phases:
  - name: "p1"
    executor: "constant-arrival-rate"
    rate: 8
    duration: "300ms"
scenarios:
  - name: "s1"
    steps:
      - name: "edge"
        get: "/h3-cluster"
        checks:
          - status: 200
thresholds:
  - "http_req_failed == 0"
"#
        ),
    );
    let mut h3_coord = ClusterProc::spawn(
        &[
            "coordinator",
            "--listen",
            "127.0.0.1:0",
            "--ca",
            ca.to_str().unwrap(),
            "--cert",
            c_cert.to_str().unwrap(),
            "--key",
            c_key.to_str().unwrap(),
            "--token",
            "tok-h3",
            "--min-workers",
            "2",
            "--allow-loopback",
            "--tls-ca",
            h3_ca_s,
            "--spec",
            h3_spec.to_str().unwrap(),
        ],
        &[],
        None,
    );
    let h3_coord_addr = h3_coord.wait_for_listening_addr().await;
    let h3_url = format!("https://127.0.0.1:{}", h3_coord_addr.port());
    let mut h3_w1 = ClusterProc::spawn(
        &[
            "worker",
            "--connect",
            &h3_url,
            "--ca",
            ca.to_str().unwrap(),
            "--cert",
            w1_cert.to_str().unwrap(),
            "--key",
            w1_key.to_str().unwrap(),
            "--token",
            "tok-h3",
            "--worker-id",
            "w1",
            "--allow-loopback",
            "--tls-ca",
            h3_ca_s,
        ],
        &[],
        None,
    );
    let mut h3_w2 = ClusterProc::spawn(
        &[
            "worker",
            "--connect",
            &h3_url,
            "--ca",
            ca.to_str().unwrap(),
            "--cert",
            w2_cert.to_str().unwrap(),
            "--key",
            w2_key.to_str().unwrap(),
            "--token",
            "tok-h3",
            "--worker-id",
            "w2",
            "--allow-loopback",
            "--tls-ca",
            h3_ca_s,
        ],
        &[],
        None,
    );
    let hc_out = h3_coord.wait_for_exit(timeout).await;
    let hw1_out = h3_w1.wait_for_exit(timeout).await;
    let hw2_out = h3_w2.wait_for_exit(timeout).await;
    assert_eq!(hc_out.code, Some(0), "h3 coord stderr={}", hc_out.stderr);
    assert_eq!(hw1_out.code, Some(0), "h3 w1 stderr={}", hw1_out.stderr);
    assert_eq!(hw2_out.code, Some(0), "h3 w2 stderr={}", hw2_out.stderr);
    let h3_reqs = h3_cap.lock().await;
    assert!(
        !h3_reqs.is_empty() && h3_reqs.iter().all(|r| r.path == "/h3-cluster"),
        "expected HTTP/3 mock server to receive distributed worker requests: {:?}",
        *h3_reqs
    );
    h3_srv.abort();
}

#[cfg(all(feature = "cluster", feature = "telemetry"))]
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn t1_a10_04_coordinator_telemetry_export_single_stream_no_fanout() {
    let (http_addr, http_cap, http_srv) =
        spawn_mock_http_router(|_| MockHttpReply::text(200, "ok")).await;
    let (rw_addr, rw_reqs, rw_stop, rw_srv) =
        spawn_mock_telemetry_collector(TelemetryMockResponse::default()).await;

    let tmp = TempDir::new("t1_a10_04");
    let certs_dir = tmp.path().join("certs");
    let certs_out = run_cli_async(
        vec![
            "certs".into(),
            "--out-dir".into(),
            certs_dir.to_string_lossy().into(),
            "--workers".into(),
            "w1,w2".into(),
        ],
        vec![],
        None,
    )
    .await;
    assert_eq!(certs_out.code, Some(0), "stderr={}", certs_out.stderr);

    let spec_path = tmp.write_file(
        "cluster_rw.yaml",
        format!(
            r#"
version: "1"
kind: "http"
target: "http://{http_addr}"
telemetry:
  region: "cluster-coord"
  prometheus_remote_write:
    endpoint: "http://{rw_addr}/api/v1/write"
    interval: "100ms"
phases:
  - name: "p1"
    executor: "constant-arrival-rate"
    rate: 12
    duration: "400ms"
scenarios:
  - name: "cluster_sc"
    steps:
      - name: "step_a"
        get: "/ping"
thresholds:
  - "http_req_failed == 0"
"#
        ),
    );

    let ca = certs_dir.join("ca.crt");
    let c_cert = certs_dir.join("coordinator.crt");
    let c_key = certs_dir.join("coordinator.key");
    let mut coord = ClusterProc::spawn(
        &[
            "coordinator",
            "--listen",
            "127.0.0.1:0",
            "--ca",
            ca.to_str().unwrap(),
            "--cert",
            c_cert.to_str().unwrap(),
            "--key",
            c_key.to_str().unwrap(),
            "--token",
            "tok-a10-04",
            "--min-workers",
            "2",
            "--allow-loopback",
            "--spec",
            spec_path.to_str().unwrap(),
        ],
        &[],
        None,
    );
    let coord_addr = coord.wait_for_listening_addr().await;
    let connect_url = format!("https://127.0.0.1:{}", coord_addr.port());

    let w1_cert = certs_dir.join("w1.crt");
    let w1_key = certs_dir.join("w1.key");
    let mut w1 = ClusterProc::spawn(
        &[
            "worker",
            "--connect",
            &connect_url,
            "--ca",
            ca.to_str().unwrap(),
            "--cert",
            w1_cert.to_str().unwrap(),
            "--key",
            w1_key.to_str().unwrap(),
            "--token",
            "tok-a10-04",
            "--worker-id",
            "w1",
            "--allow-loopback",
        ],
        &[],
        None,
    );
    let w2_cert = certs_dir.join("w2.crt");
    let w2_key = certs_dir.join("w2.key");
    let mut w2 = ClusterProc::spawn(
        &[
            "worker",
            "--connect",
            &connect_url,
            "--ca",
            ca.to_str().unwrap(),
            "--cert",
            w2_cert.to_str().unwrap(),
            "--key",
            w2_key.to_str().unwrap(),
            "--token",
            "tok-a10-04",
            "--worker-id",
            "w2",
            "--allow-loopback",
        ],
        &[],
        None,
    );

    let timeout = std::time::Duration::from_secs(15);
    let coord_out = coord.wait_for_exit(timeout).await;
    let w1_out = w1.wait_for_exit(timeout).await;
    let w2_out = w2.wait_for_exit(timeout).await;
    assert_eq!(coord_out.code, Some(0), "coord stderr={}", coord_out.stderr);
    assert_eq!(w1_out.code, Some(0), "w1 stderr={}", w1_out.stderr);
    assert_eq!(w2_out.code, Some(0), "w2 stderr={}", w2_out.stderr);

    let target_hits = http_cap.lock().await.len();
    assert!(
        target_hits >= 2,
        "expected >= 2 target hits, got {target_hits}"
    );

    let captured = rw_reqs.lock().await;
    assert!(
        !captured.is_empty(),
        "expected coordinator to push Remote Write stream"
    );
    let last_body = &captured.last().unwrap().1;
    let decompressed = snap::raw::Decoder::new().decompress_vec(last_body).unwrap();
    let decoded = <loadbench_core::telemetry::prom_proto::WriteRequest as prost::Message>::decode(
        decompressed.as_slice(),
    )
    .unwrap();
    let exported_sum: f64 = decoded
        .timeseries
        .iter()
        .filter(|ts| {
            ts.labels
                .iter()
                .any(|l| l.name == "__name__" && l.value == "loadbench_http_requests_total")
                && ts
                    .labels
                    .iter()
                    .any(|l| l.name == "region" && l.value == "cluster-coord")
        })
        .map(|ts| ts.samples[0].value)
        .sum();
    assert_eq!(
        exported_sum as usize, target_hits,
        "coordinator RemoteWrite sum ({exported_sum}) must equal target mock count ({target_hits}) with zero worker fanout"
    );

    let _ = rw_stop.send(true);
    let _ = rw_srv.await;
    http_srv.abort();
}

#[cfg(all(feature = "cluster", feature = "protocols", feature = "scripting"))]
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn t1_a10_05_cluster_feature_parity_handshake_passes() {
    let (grpc_addr, _pool, grpc_calls, grpc_srv) =
        spawn_mock_orders_grpc_server(ReflectionMode::None, None).await;
    let tmp = TempDir::new("t1_a10_05");
    let (proto_path, inc_dir, _) = write_orders_proto_tree(tmp.path());

    let certs_dir = tmp.path().join("certs");
    let certs_out = run_cli_async(
        vec![
            "certs".into(),
            "--out-dir".into(),
            certs_dir.to_string_lossy().into(),
            "--workers".into(),
            "w1,w2".into(),
        ],
        vec![],
        None,
    )
    .await;
    assert_eq!(certs_out.code, Some(0), "stderr={}", certs_out.stderr);

    let spec_path = tmp.write_file(
        "parity_ok.yaml",
        format!(
            r#"
version: "1"
kind: "grpc"
target: "http://{grpc_addr}"
grpc:
  proto_files: ["{}"]
  include_paths: ["{}", "{}"]
hooks:
  before_request:
    script: |
      fn before_request(req) {{
        req.set_header("x-cluster-hook", "ok");
      }}
phases:
  - name: "p1"
    executor: "constant-arrival-rate"
    rate: 8
    duration: "250ms"
scenarios:
  - name: "s1"
    steps:
      - grpc:
          method: "orders.v1.OrderService/CreateOrder"
          json:
            account_id: "parity-ok"
            amount: {{ currency: "USD", units: 10 }}
        checks:
          - grpc_status: 0
thresholds:
  - "http_req_failed == 0"
"#,
            proto_path.display(),
            inc_dir.display(),
            proto_path.parent().unwrap().display(),
        ),
    );

    let ca = certs_dir.join("ca.crt");
    let c_cert = certs_dir.join("coordinator.crt");
    let c_key = certs_dir.join("coordinator.key");
    let mut coord = ClusterProc::spawn(
        &[
            "coordinator",
            "--listen",
            "127.0.0.1:0",
            "--ca",
            ca.to_str().unwrap(),
            "--cert",
            c_cert.to_str().unwrap(),
            "--key",
            c_key.to_str().unwrap(),
            "--token",
            "tok-a10-05",
            "--min-workers",
            "2",
            "--allow-loopback",
            "--spec",
            spec_path.to_str().unwrap(),
        ],
        &[],
        None,
    );
    let coord_addr = coord.wait_for_listening_addr().await;
    let connect_url = format!("https://127.0.0.1:{}", coord_addr.port());

    let w1_cert = certs_dir.join("w1.crt");
    let w1_key = certs_dir.join("w1.key");
    let mut w1 = ClusterProc::spawn(
        &[
            "worker",
            "--connect",
            &connect_url,
            "--ca",
            ca.to_str().unwrap(),
            "--cert",
            w1_cert.to_str().unwrap(),
            "--key",
            w1_key.to_str().unwrap(),
            "--token",
            "tok-a10-05",
            "--worker-id",
            "w1",
            "--allow-loopback",
        ],
        &[],
        None,
    );
    let w2_cert = certs_dir.join("w2.crt");
    let w2_key = certs_dir.join("w2.key");
    let mut w2 = ClusterProc::spawn(
        &[
            "worker",
            "--connect",
            &connect_url,
            "--ca",
            ca.to_str().unwrap(),
            "--cert",
            w2_cert.to_str().unwrap(),
            "--key",
            w2_key.to_str().unwrap(),
            "--token",
            "tok-a10-05",
            "--worker-id",
            "w2",
            "--allow-loopback",
        ],
        &[],
        None,
    );

    let timeout = std::time::Duration::from_secs(15);
    let coord_out = coord.wait_for_exit(timeout).await;
    let w1_out = w1.wait_for_exit(timeout).await;
    let w2_out = w2.wait_for_exit(timeout).await;
    assert_eq!(coord_out.code, Some(0), "coord stderr={}", coord_out.stderr);
    assert_eq!(w1_out.code, Some(0), "w1 stderr={}", w1_out.stderr);
    assert_eq!(w2_out.code, Some(0), "w2 stderr={}", w2_out.stderr);

    let calls = grpc_calls.lock().await;
    assert!(
        !calls.is_empty()
            && calls
                .iter()
                .all(|c| c.metadata.get("x-cluster-hook").map(String::as_str) == Some("ok")),
        "expected hook metadata on cluster gRPC calls: {:?}",
        *calls
    );

    grpc_srv.abort();
}

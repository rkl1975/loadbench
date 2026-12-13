use super::super::harness::*;

// ============================================================================
// Tier 1 — Area 3: gRPC Protocol Dispatch (5 tests)
// ============================================================================

#[cfg(feature = "protocols")]
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn t1_a3_01_grpc_via_proto_and_include_paths() {
    let (addr, _pool, captured, server) =
        spawn_mock_orders_grpc_server(ReflectionMode::None, None).await;

    let tmp = TempDir::new("t1_a3_01");
    let (proto_path, inc_dir, _) = write_orders_proto_tree(tmp.path());
    let out_json = tmp.path().join("grpc_out.json");
    let spec_path = tmp.write_file(
        "grpc_proto.yaml",
        format!(
            r#"
version: "1"
kind: "grpc"
target: "http://{addr}"
grpc:
  proto_files: ["{}"]
  include_paths: ["{}", "{}"]
phases:
  - name: "p1"
    executor: "constant-arrival-rate"
    rate: 10
    duration: "250ms"
scenarios:
  - name: "orders"
    steps:
      - name: "create"
        grpc:
          method: "orders.v1.OrderService/CreateOrder"
          metadata:
            x-client-id: "e2e-runner"
          json:
            account_id: "acct-101"
            amount: {{ currency: "USD", units: 2500 }}
            note: "hello-include"
        checks:
          - grpc_status: 0
          - jsonpath: "$.status"
thresholds:
  - "http_req_failed == 0"
"#,
            proto_path.display(),
            inc_dir.display(),
            proto_path.parent().unwrap().display()
        ),
    );

    let out = run_cli_async(
        vec![
            "run".into(),
            "--allow-loopback".into(),
            "--output-json".into(),
            out_json.to_string_lossy().into(),
            spec_path.to_string_lossy().into(),
        ],
        vec![],
        None,
    )
    .await;
    assert_eq!(out.code, Some(0), "stderr={}", out.stderr);

    let report: serde_json::Value =
        serde_json::from_str(&std::fs::read_to_string(&out_json).unwrap()).unwrap();
    assert!(report["summary"]["http_reqs_total"].as_u64().unwrap() > 0);
    assert_eq!(report["summary"]["http_req_failed"], 0);

    let calls = captured.lock().await;
    assert!(!calls.is_empty());
    assert_eq!(calls[0].method, "CreateOrder");
    assert_eq!(
        calls[0].metadata.get("x-client-id").map(String::as_str),
        Some("e2e-runner")
    );
    assert_eq!(calls[0].payload["accountId"], "acct-101");
    assert_eq!(calls[0].payload["amount"]["currency"], "USD");

    server.abort();
}

#[cfg(feature = "protocols")]
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn t1_a3_02_grpc_via_precompiled_binpb_descriptor_set() {
    let (addr, pool, captured, server) =
        spawn_mock_orders_grpc_server(ReflectionMode::None, None).await;

    let tmp = TempDir::new("t1_a3_02");
    let binpb_path = tmp.write_file("orders.binpb", pool.encode_to_vec());
    let out_json = tmp.path().join("binpb_out.json");
    let spec_path = tmp.write_file(
        "grpc_binpb.yaml",
        format!(
            r#"
version: "1"
kind: "grpc"
target: "http://{addr}"
grpc:
  descriptor_set: "{}"
phases:
  - name: "p1"
    executor: "constant-arrival-rate"
    rate: 10
    duration: "200ms"
scenarios:
  - name: "orders"
    steps:
      - name: "create"
        grpc:
          method: "orders.v1.OrderService/CreateOrder"
          json: {{ account_id: "binpb-acct" }}
        checks:
          - grpc_status: 0
thresholds:
  - "http_req_failed == 0"
"#,
            binpb_path.display()
        ),
    );

    let out = run_cli_async(
        vec![
            "run".into(),
            "--allow-loopback".into(),
            "--output-json".into(),
            out_json.to_string_lossy().into(),
            spec_path.to_string_lossy().into(),
        ],
        vec![],
        None,
    )
    .await;
    assert_eq!(out.code, Some(0), "stderr={}", out.stderr);

    let report: serde_json::Value =
        serde_json::from_str(&std::fs::read_to_string(&out_json).unwrap()).unwrap();
    assert!(report["summary"]["http_reqs_total"].as_u64().unwrap() > 0);
    assert_eq!(report["summary"]["http_req_failed"], 0);
    assert!(!captured.lock().await.is_empty());

    server.abort();
}

#[cfg(feature = "protocols")]
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn t1_a3_03_grpc_via_server_reflection_v1() {
    let (addr, _pool, captured, server) =
        spawn_mock_orders_grpc_server(ReflectionMode::V1, None).await;

    let tmp = TempDir::new("t1_a3_03");
    let out_json = tmp.path().join("refl_out.json");
    let spec_path = tmp.write_file(
        "grpc_refl.yaml",
        format!(
            r#"
version: "1"
kind: "grpc"
target: "http://{addr}"
grpc:
  reflection: true
phases:
  - name: "p1"
    executor: "constant-arrival-rate"
    rate: 10
    duration: "200ms"
scenarios:
  - name: "orders"
    steps:
      - name: "create"
        grpc:
          method: "orders.v1.OrderService/CreateOrder"
          json: {{ account_id: "refl-acct" }}
        checks:
          - grpc_status: 0
thresholds:
  - "http_req_failed == 0"
"#,
        ),
    );

    let out = run_cli_async(
        vec![
            "run".into(),
            "--allow-loopback".into(),
            "--output-json".into(),
            out_json.to_string_lossy().into(),
            spec_path.to_string_lossy().into(),
        ],
        vec![],
        None,
    )
    .await;
    assert_eq!(out.code, Some(0), "stderr={}", out.stderr);

    let report: serde_json::Value =
        serde_json::from_str(&std::fs::read_to_string(&out_json).unwrap()).unwrap();
    assert!(report["summary"]["http_reqs_total"].as_u64().unwrap() > 0);
    assert_eq!(report["summary"]["http_req_failed"], 0);
    assert!(!captured.lock().await.is_empty());

    server.abort();
}

#[cfg(feature = "protocols")]
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn t1_a3_04_grpc_extract_jsonpath_and_grpc_status_0() {
    let (addr, _pool, captured, server) =
        spawn_mock_orders_grpc_server(ReflectionMode::None, None).await;

    let tmp = TempDir::new("t1_a3_04");
    let (proto_path, inc_dir, _) = write_orders_proto_tree(tmp.path());
    let spec_path = tmp.write_file(
        "grpc_chain.yaml",
        format!(
            r#"
version: "1"
kind: "grpc"
target: "http://{addr}"
grpc:
  proto_files: ["{}"]
  include_paths: ["{}", "{}"]
phases:
  - name: "p1"
    executor: "constant-vus"
    vus: 1
    duration: "150ms"
scenarios:
  - name: "chain"
    steps:
      - name: "create"
        grpc:
          method: "orders.v1.OrderService/CreateOrder"
          json: {{ account_id: "chain-1" }}
        extract:
          order_id: "$.orderId"
          secret_tok: {{ path: "$.token", secret: true }}
        checks:
          - grpc_status: 0
      - name: "get"
        grpc:
          method: "orders.v1.OrderService/GetOrder"
          metadata:
            authorization: "Bearer {{{{secret_tok}}}}"
          json:
            order_id: "{{{{order_id}}}}"
        checks:
          - grpc_status: 0
          - jsonpath: "$.status"
            min_len: 1
thresholds:
  - "http_req_failed == 0"
"#,
            proto_path.display(),
            inc_dir.display(),
            proto_path.parent().unwrap().display()
        ),
    );

    let out = run_cli_async(
        vec![
            "run".into(),
            "--allow-loopback".into(),
            spec_path.to_string_lossy().into(),
        ],
        vec![],
        None,
    )
    .await;
    assert_eq!(out.code, Some(0), "stderr={}", out.stderr);

    let calls = captured.lock().await;
    let get_call = calls
        .iter()
        .find(|c| c.method == "GetOrder")
        .expect("expected GetOrder call");
    assert_eq!(get_call.payload["orderId"], "ord-4242");
    assert_eq!(
        get_call.metadata.get("authorization").map(String::as_str),
        Some("Bearer tok_secret_998877")
    );

    server.abort();
}

#[cfg(feature = "protocols")]
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn t1_a3_05_grpc_dry_run_and_smoke() {
    let tmp = TempDir::new("t1_a3_05");
    let (proto_path, inc_dir, _) = write_orders_proto_tree(tmp.path());

    // Offline port (no server running) for --dry-run
    let unused_port = reserve_ephemeral_port();
    let dry_spec = tmp.write_file(
        "dry.yaml",
        format!(
            r#"
version: "1"
kind: "grpc"
target: "http://127.0.0.1:{unused_port}"
grpc:
  proto_files: ["{}"]
  include_paths: ["{}", "{}"]
phases: [{{ name: "p1", executor: "constant-vus", vus: 1, duration: "1s" }}]
scenarios:
  - name: "s1"
    steps:
      - grpc:
          method: "orders.v1.OrderService/CreateOrder"
          json: {{ account_id: "dry" }}
"#,
            proto_path.display(),
            inc_dir.display(),
            proto_path.parent().unwrap().display()
        ),
    );
    let dry_out = run_cli_async(
        vec![
            "run".into(),
            "--dry-run".into(),
            dry_spec.to_string_lossy().into(),
        ],
        vec![],
        None,
    )
    .await;
    assert_eq!(dry_out.code, Some(0), "stderr={}", dry_out.stderr);
    let dry_json: serde_json::Value =
        serde_json::from_str(&dry_out.stdout).expect("DryRunSummary JSON");
    assert_eq!(dry_json["scenarios"], 1);

    // Live server for --smoke
    let (addr, _pool, _cap, server) =
        spawn_mock_orders_grpc_server(ReflectionMode::None, None).await;
    let smoke_spec = tmp.write_file(
        "smoke.yaml",
        format!(
            r#"
version: "1"
kind: "grpc"
target: "http://{addr}"
grpc:
  proto_files: ["{}"]
  include_paths: ["{}", "{}"]
phases: [{{ name: "p1", executor: "constant-vus", vus: 1, duration: "1s" }}]
scenarios:
  - name: "s1"
    steps:
      - name: "create"
        grpc:
          method: "orders.v1.OrderService/CreateOrder"
          json: {{ account_id: "smoke" }}
        checks:
          - grpc_status: 0
"#,
            proto_path.display(),
            inc_dir.display(),
            proto_path.parent().unwrap().display()
        ),
    );
    let smoke_out = run_cli_async(
        vec![
            "run".into(),
            "--smoke".into(),
            "--allow-loopback".into(),
            smoke_spec.to_string_lossy().into(),
        ],
        vec![],
        None,
    )
    .await;
    assert_eq!(smoke_out.code, Some(0), "stderr={}", smoke_out.stderr);
    let smoke_json: serde_json::Value =
        serde_json::from_str(&smoke_out.stdout).expect("SmokeTrace JSON");
    assert_eq!(smoke_json["passed"], true);
    let snippet = smoke_json["steps"][0]["response_body_snippet"]
        .as_str()
        .expect("response_body_snippet");
    assert!(snippet.contains("ord-4242"), "snippet={snippet}");

    server.abort();
}

// ============================================================================
// Tier 1 — Area 4: WebSocket Protocol Dispatch (5 tests)
// ============================================================================

#[cfg(feature = "protocols")]
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn t1_a4_01_ws_text_frame_echo() {
    let (addr, _conns, captured, server) = spawn_ws_echo_server(None).await;
    let tmp = TempDir::new("t1_a4_01");
    let out_json = tmp.path().join("ws_text.json");
    let spec_path = tmp.write_file(
        "ws_text.yaml",
        format!(
            r#"
version: "1"
kind: "ws"
target: "ws://{addr}"
phases:
  - name: "p1"
    executor: "constant-vus"
    vus: 1
    duration: "150ms"
scenarios:
  - name: "chat"
    steps:
      - name: "echo"
        ws:
          path: "/v1/stream"
          send_text: '{{"msg":"hi"}}'
          frames: 5
thresholds:
  - "http_req_failed == 0"
"#
        ),
    );

    let out = run_cli_async(
        vec![
            "run".into(),
            "--allow-loopback".into(),
            "--output-json".into(),
            out_json.to_string_lossy().into(),
            spec_path.to_string_lossy().into(),
        ],
        vec![],
        None,
    )
    .await;
    assert_eq!(out.code, Some(0), "stderr={}", out.stderr);

    let report: serde_json::Value =
        serde_json::from_str(&std::fs::read_to_string(&out_json).unwrap()).unwrap();
    assert!(report["summary"]["http_reqs_total"].as_u64().unwrap() >= 5);
    assert_eq!(report["summary"]["http_req_failed"], 0);

    let conns = captured.lock().await;
    assert!(!conns.is_empty());
    assert!(conns[0].text_frames.len() >= 5);
    assert_eq!(conns[0].text_frames[0], r#"{"msg":"hi"}"#);

    server.abort();
}

#[cfg(feature = "protocols")]
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn t1_a4_02_ws_binary_frame_base64() {
    let (addr, _conns, captured, server) = spawn_ws_echo_server(None).await;
    let tmp = TempDir::new("t1_a4_02");
    let spec_path = tmp.write_file(
        "ws_bin.yaml",
        format!(
            r#"
version: "1"
kind: "ws"
target: "ws://{addr}"
phases:
  - name: "p1"
    executor: "constant-vus"
    vus: 1
    duration: "150ms"
scenarios:
  - name: "bin"
    steps:
      - name: "echo_bin"
        ws:
          path: "/bin"
          send_binary_base64: "AQIDBA=="
          frames: 3
thresholds:
  - "http_req_failed == 0"
"#
        ),
    );

    let out = run_cli_async(
        vec![
            "run".into(),
            "--allow-loopback".into(),
            spec_path.to_string_lossy().into(),
        ],
        vec![],
        None,
    )
    .await;
    assert_eq!(out.code, Some(0), "stderr={}", out.stderr);

    let conns = captured.lock().await;
    assert!(!conns.is_empty());
    assert!(conns[0].binary_frames.len() >= 3);
    assert_eq!(conns[0].binary_frames[0], vec![1u8, 2, 3, 4]);

    server.abort();
}

#[cfg(feature = "protocols")]
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn t1_a4_03_ws_custom_headers_and_path_templating() {
    let (http_addr, _http_cap, http_srv) =
        spawn_mock_http_router(|_| MockHttpReply::json(200, serde_json::json!({"room": "42"})))
            .await;
    let (ws_addr, _conns, captured, ws_srv) = spawn_ws_echo_server(None).await;

    let tmp = TempDir::new("t1_a4_03");
    let spec_path = tmp.write_file(
        "ws_tpl.yaml",
        format!(
            r#"
version: "1"
kind: "ws"
target: "ws://{ws_addr}"
setup:
  - get: "http://{http_addr}/room"
    extract:
      room: "$.room"
phases:
  - name: "p1"
    executor: "constant-vus"
    vus: 1
    duration: "120ms"
scenarios:
  - name: "templated"
    steps:
      - ws:
          path: "/room/{{{{room}}}}"
          headers:
            Authorization: "Bearer tok"
          send_text: "hello"
          frames: 1
thresholds:
  - "http_req_failed == 0"
"#
        ),
    );

    let out = run_cli_async(
        vec![
            "run".into(),
            "--allow-loopback".into(),
            spec_path.to_string_lossy().into(),
        ],
        vec![],
        None,
    )
    .await;
    assert_eq!(out.code, Some(0), "stderr={}", out.stderr);

    let conns = captured.lock().await;
    assert!(!conns.is_empty());
    assert_eq!(conns[0].path, "/room/42");
    assert_eq!(
        conns[0].headers.get("authorization").map(String::as_str),
        Some("Bearer tok")
    );

    ws_srv.abort();
    http_srv.abort();
}

#[cfg(all(feature = "protocols", feature = "telemetry"))]
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn t1_a4_04_ws_keepalive_ping_interval_and_ping_series() {
    let (ws_addr, _conns, captured, ws_srv) = spawn_ws_echo_server(None).await;
    let (rw_addr, rw_reqs, rw_stop, rw_srv) =
        spawn_mock_telemetry_collector(TelemetryMockResponse::default()).await;

    let tmp = TempDir::new("t1_a4_04");
    let spec_path = tmp.write_file(
        "ws_ping.yaml",
        format!(
            r#"
version: "1"
kind: "ws"
target: "ws://{ws_addr}"
telemetry:
  region: "local"
  prometheus_remote_write:
    endpoint: "http://{rw_addr}/api/v1/write"
    interval: "80ms"
phases:
  - name: "p1"
    executor: "constant-vus"
    vus: 1
    duration: "250ms"
scenarios:
  - name: "ws_keepalive"
    steps:
      - name: "chat_ws"
        ws:
          path: "/stream"
          send_text: "ping-test"
          frames: 4
          ping_interval: "20ms"
          send_interval: "15ms"
"#
        ),
    );

    let out = run_cli_async(
        vec![
            "run".into(),
            "--allow-loopback".into(),
            spec_path.to_string_lossy().into(),
        ],
        vec![],
        None,
    )
    .await;
    assert_eq!(out.code, Some(0), "stderr={}", out.stderr);

    let conns = captured.lock().await;
    assert!(
        conns.iter().any(|c| c.pings_received > 0),
        "expected server to receive WS Ping frames"
    );

    let pushed = rw_reqs.lock().await;
    assert!(!pushed.is_empty(), "expected Remote Write flush");
    let last_body = &pushed.last().unwrap().1;
    let decompressed = snap::raw::Decoder::new().decompress_vec(last_body).unwrap();
    let decoded = <loadbench_core::telemetry::prom_proto::WriteRequest as prost::Message>::decode(
        decompressed.as_slice(),
    )
    .unwrap();
    let step_labels: Vec<String> = decoded
        .timeseries
        .iter()
        .filter_map(|ts| {
            ts.labels
                .iter()
                .find(|l| l.name == "step")
                .map(|l| l.value.clone())
        })
        .collect();
    assert!(
        step_labels.iter().any(|s| s == "chat_ws"),
        "expected chat_ws series in {step_labels:?}"
    );
    assert!(
        step_labels.iter().any(|s| s == "chat_ws:ping"),
        "expected chat_ws:ping series in {step_labels:?}"
    );

    let _ = rw_stop.send(true);
    let _ = rw_srv.await;
    ws_srv.abort();
}

#[cfg(feature = "protocols")]
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn t1_a4_05_ws_smoke() {
    let (addr, _conns, _cap, server) = spawn_ws_echo_server(None).await;
    let tmp = TempDir::new("t1_a4_05");
    let spec_path = tmp.write_file(
        "ws_smoke.yaml",
        format!(
            r#"
version: "1"
kind: "ws"
target: "ws://{addr}"
phases: [{{ name: "p1", executor: "constant-vus", vus: 1, duration: "1s" }}]
scenarios:
  - name: "s1"
    steps:
      - name: "echo"
        ws:
          path: "/ws"
          send_text: "smoke-ping"
          frames: 2
"#
        ),
    );

    let out = run_cli_async(
        vec![
            "run".into(),
            "--smoke".into(),
            "--allow-loopback".into(),
            spec_path.to_string_lossy().into(),
        ],
        vec![],
        None,
    )
    .await;
    assert_eq!(out.code, Some(0), "stderr={}", out.stderr);
    let trace: serde_json::Value = serde_json::from_str(&out.stdout).expect("SmokeTrace JSON");
    assert_eq!(trace["passed"], true);
    assert!(!trace["steps"].as_array().unwrap().is_empty());

    server.abort();
}

// ============================================================================
// Tier 1 — Area 5: SSE Protocol Dispatch (5 tests)
// ============================================================================

#[cfg(feature = "protocols")]
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn t1_a5_01_sse_get_stream_with_min_max_events() {
    let (addr, captured, server) = spawn_sse_mock_server(SseMockBehavior::Events {
        count: 4,
        ttfe_delay: std::time::Duration::from_millis(5),
        inter_delay: std::time::Duration::from_millis(5),
        payload_prefix: "evt".to_string(),
    })
    .await;

    let tmp = TempDir::new("t1_a5_01");
    let spec_path = tmp.write_file(
        "sse_get.yaml",
        format!(
            r#"
version: "1"
kind: "sse"
target: "http://{addr}"
phases:
  - name: "p1"
    executor: "constant-arrival-rate"
    rate: 5
    duration: "150ms"
scenarios:
  - name: "stream"
    steps:
      - name: "sub"
        sse:
          method: "GET"
          path: "/events"
        checks:
          - status: 200
            min_events: 4
            max_events: 4
thresholds:
  - "http_req_failed == 0"
"#
        ),
    );

    let out = run_cli_async(
        vec![
            "run".into(),
            "--allow-loopback".into(),
            spec_path.to_string_lossy().into(),
        ],
        vec![],
        None,
    )
    .await;
    assert_eq!(out.code, Some(0), "stderr={}", out.stderr);

    let reqs = captured.lock().await;
    assert!(!reqs.is_empty());
    assert_eq!(reqs[0].method, "GET");
    assert_eq!(
        reqs[0].headers.get("accept").map(String::as_str),
        Some("text/event-stream")
    );
    assert_eq!(
        reqs[0].headers.get("accept-encoding").map(String::as_str),
        Some("identity")
    );

    server.abort();
}

#[cfg(feature = "protocols")]
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn t1_a5_02_sse_post_json_and_max_events_early_stop() {
    let (addr, captured, server) = spawn_sse_mock_server(SseMockBehavior::Events {
        count: 10,
        ttfe_delay: std::time::Duration::from_millis(2),
        inter_delay: std::time::Duration::from_millis(2),
        payload_prefix: "chunk".to_string(),
    })
    .await;

    let tmp = TempDir::new("t1_a5_02");
    let spec_path = tmp.write_file(
        "sse_post.yaml",
        format!(
            r#"
version: "1"
kind: "sse"
target: "http://{addr}"
phases:
  - name: "p1"
    executor: "constant-vus"
    vus: 1
    duration: "120ms"
scenarios:
  - name: "stream"
    steps:
      - name: "sub_post"
        sse:
          method: "POST"
          path: "/stream"
          json: {{ topic: "t" }}
          max_events: 3
        checks:
          - status: 200
            min_events: 3
            max_events: 3
thresholds:
  - "http_req_failed == 0"
"#
        ),
    );

    let out = run_cli_async(
        vec![
            "run".into(),
            "--allow-loopback".into(),
            spec_path.to_string_lossy().into(),
        ],
        vec![],
        None,
    )
    .await;
    assert_eq!(out.code, Some(0), "stderr={}", out.stderr);

    let reqs = captured.lock().await;
    assert!(!reqs.is_empty());
    assert_eq!(reqs[0].method, "POST");
    let body_json: serde_json::Value = serde_json::from_slice(&reqs[0].body).unwrap();
    assert_eq!(body_json["topic"], "t");

    server.abort();
}

#[cfg(all(feature = "protocols", feature = "telemetry"))]
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn t1_a5_03_sse_ttfe_and_inter_event_metric_subseries() {
    let (sse_addr, _cap, sse_srv) = spawn_sse_mock_server(SseMockBehavior::Events {
        count: 3,
        ttfe_delay: std::time::Duration::from_millis(15),
        inter_delay: std::time::Duration::from_millis(15),
        payload_prefix: "tok".to_string(),
    })
    .await;
    let (rw_addr, rw_reqs, rw_stop, rw_srv) =
        spawn_mock_telemetry_collector(TelemetryMockResponse::default()).await;

    let tmp = TempDir::new("t1_a5_03");
    let spec_path = tmp.write_file(
        "sse_metrics.yaml",
        format!(
            r#"
version: "1"
kind: "sse"
target: "http://{sse_addr}"
telemetry:
  region: "local"
  prometheus_remote_write:
    endpoint: "http://{rw_addr}/api/v1/write"
    interval: "80ms"
phases:
  - name: "p1"
    executor: "constant-vus"
    vus: 1
    duration: "220ms"
scenarios:
  - name: "infer"
    steps:
      - name: "tokens"
        sse:
          path: "/tokens"
        checks:
          - status: 200
            min_events: 3
"#
        ),
    );

    let out = run_cli_async(
        vec![
            "run".into(),
            "--allow-loopback".into(),
            spec_path.to_string_lossy().into(),
        ],
        vec![],
        None,
    )
    .await;
    assert_eq!(out.code, Some(0), "stderr={}", out.stderr);

    let pushed = rw_reqs.lock().await;
    assert!(!pushed.is_empty());
    let last_body = &pushed.last().unwrap().1;
    let decompressed = snap::raw::Decoder::new().decompress_vec(last_body).unwrap();
    let decoded = <loadbench_core::telemetry::prom_proto::WriteRequest as prost::Message>::decode(
        decompressed.as_slice(),
    )
    .unwrap();
    let step_labels: Vec<String> = decoded
        .timeseries
        .iter()
        .filter_map(|ts| {
            ts.labels
                .iter()
                .find(|l| l.name == "step")
                .map(|l| l.value.clone())
        })
        .collect();
    assert!(step_labels.iter().any(|s| s == "tokens"));
    assert!(step_labels.iter().any(|s| s == "tokens:ttfe"));
    assert!(step_labels.iter().any(|s| s == "tokens:inter_event"));

    let _ = rw_stop.send(true);
    let _ = rw_srv.await;
    sse_srv.abort();
}

#[cfg(feature = "protocols")]
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn t1_a5_04_sse_collect_events_false_streaming_throughput() {
    let (addr, _cap, server) = spawn_sse_mock_server(SseMockBehavior::Events {
        count: 50,
        ttfe_delay: std::time::Duration::ZERO,
        inter_delay: std::time::Duration::ZERO,
        payload_prefix: "fast".to_string(),
    })
    .await;

    let tmp = TempDir::new("t1_a5_04");
    let spec_path = tmp.write_file(
        "sse_nocollect.yaml",
        format!(
            r#"
version: "1"
kind: "sse"
target: "http://{addr}"
phases:
  - name: "p1"
    executor: "constant-vus"
    vus: 1
    duration: "150ms"
scenarios:
  - name: "fast"
    steps:
      - name: "bulk"
        sse:
          path: "/bulk"
          collect_events: false
        checks:
          - status: 200
            min_events: 50
thresholds:
  - "http_req_failed == 0"
"#
        ),
    );

    let out = run_cli_async(
        vec![
            "run".into(),
            "--allow-loopback".into(),
            spec_path.to_string_lossy().into(),
        ],
        vec![],
        None,
    )
    .await;
    assert_eq!(out.code, Some(0), "stderr={}", out.stderr);
    server.abort();
}

#[cfg(feature = "protocols")]
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn t1_a5_05_sse_smoke() {
    let (addr, _cap, server) = spawn_sse_mock_server(SseMockBehavior::Events {
        count: 2,
        ttfe_delay: std::time::Duration::from_millis(10),
        inter_delay: std::time::Duration::from_millis(5),
        payload_prefix: "smk".to_string(),
    })
    .await;

    let tmp = TempDir::new("t1_a5_05");
    let spec_path = tmp.write_file(
        "sse_smoke.yaml",
        format!(
            r#"
version: "1"
kind: "sse"
target: "http://{addr}"
phases: [{{ name: "p1", executor: "constant-vus", vus: 1, duration: "1s" }}]
scenarios:
  - name: "s1"
    steps:
      - name: "events"
        sse:
          path: "/events"
        checks:
          - status: 200
            min_events: 2
"#
        ),
    );

    let out = run_cli_async(
        vec![
            "run".into(),
            "--smoke".into(),
            "--allow-loopback".into(),
            spec_path.to_string_lossy().into(),
        ],
        vec![],
        None,
    )
    .await;
    assert_eq!(out.code, Some(0), "stderr={}", out.stderr);
    let trace: serde_json::Value = serde_json::from_str(&out.stdout).expect("SmokeTrace JSON");
    assert_eq!(trace["passed"], true);
    server.abort();
}

// ============================================================================
// Tier 1 — Area 6: HTTP/3 Protocol Dispatch (5 tests)
// ============================================================================

#[cfg(feature = "http3")]
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn t1_a6_01_h3_get_and_post_over_quic_loopback() {
    let pki = generate_loopback_pki();
    let (addr, _pkts, captured, server) = spawn_mock_h3_server(
        std::net::IpAddr::V4(std::net::Ipv4Addr::LOCALHOST),
        vec![b"h3".to_vec()],
        StatusCode::OK,
        &pki,
    );

    let tmp = TempDir::new("t1_a6_01");
    let ca_path = tmp.write_file("ca.pem", &pki.ca_pem);
    let out_json = tmp.path().join("h3_out.json");
    let spec_path = tmp.write_file(
        "h3.yaml",
        format!(
            r#"
version: "1"
kind: "http3"
target: "https://{addr}"
phases:
  - name: "p1"
    executor: "constant-arrival-rate"
    rate: 10
    duration: "250ms"
scenarios:
  - name: "h3_flow"
    steps:
      - name: "get_root"
        get: "/fast"
        checks: [{{ status: 200 }}]
      - name: "post_item"
        post: "/items"
        json: {{ sku: "quic-1" }}
        checks: [{{ status: 200 }}]
thresholds:
  - "http_req_failed == 0"
"#
        ),
    );

    let out = run_cli_async(
        vec![
            "run".into(),
            "--allow-loopback".into(),
            "--tls-ca".into(),
            ca_path.to_string_lossy().into(),
            "--output-json".into(),
            out_json.to_string_lossy().into(),
            spec_path.to_string_lossy().into(),
        ],
        vec![],
        None,
    )
    .await;
    assert_eq!(out.code, Some(0), "stderr={}", out.stderr);

    let report: serde_json::Value =
        serde_json::from_str(&std::fs::read_to_string(&out_json).unwrap()).unwrap();
    assert!(report["summary"]["http_reqs_total"].as_u64().unwrap() >= 2);
    assert_eq!(report["summary"]["http_req_failed"], 0);

    let reqs = captured.lock().await;
    assert!(reqs.iter().any(|r| r.method == "GET" && r.path == "/fast"));
    assert!(
        reqs.iter()
            .any(|r| r.method == "POST" && r.path == "/items")
    );

    server.abort();
}

#[cfg(feature = "http3")]
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn t1_a6_02_h3_extract_and_jsonpath_checks() {
    let pki = generate_loopback_pki();
    let (addr, _pkts, captured, server) = spawn_mock_h3_server(
        std::net::IpAddr::V4(std::net::Ipv4Addr::LOCALHOST),
        vec![b"h3".to_vec()],
        StatusCode::OK,
        &pki,
    );

    let tmp = TempDir::new("t1_a6_02");
    let ca_path = tmp.write_file("ca.pem", &pki.ca_pem);
    let spec_path = tmp.write_file(
        "h3_extract.yaml",
        format!(
            r#"
version: "1"
kind: "http3"
target: "https://{addr}"
phases:
  - name: "p1"
    executor: "constant-vus"
    vus: 1
    duration: "200ms"
scenarios:
  - name: "h3_chain"
    steps:
      - name: "step1"
        get: "/seed"
        extract:
          item_id: "$.id"
        checks:
          - status: 200
            jsonpath: "$.id"
            min_len: 1
      - name: "step2"
        get: "/items/{{{{item_id}}}}"
        checks:
          - status: 200
thresholds:
  - "http_req_failed == 0"
"#
        ),
    );

    let out = run_cli_async(
        vec![
            "run".into(),
            "--allow-loopback".into(),
            "--tls-ca".into(),
            ca_path.to_string_lossy().into(),
            spec_path.to_string_lossy().into(),
        ],
        vec![],
        None,
    )
    .await;
    assert_eq!(out.code, Some(0), "stderr={}", out.stderr);

    let reqs = captured.lock().await;
    assert!(reqs.iter().any(|r| r.path == "/items/h3-99"));
    server.abort();
}

#[cfg(feature = "http3")]
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn t1_a6_03_h3_smoke_alpn_and_alt_svc_capture() {
    let pki = generate_loopback_pki();
    let (addr, _pkts, _cap, server) = spawn_mock_h3_server(
        std::net::IpAddr::V4(std::net::Ipv4Addr::LOCALHOST),
        vec![b"h3".to_vec()],
        StatusCode::OK,
        &pki,
    );

    let tmp = TempDir::new("t1_a6_03");
    let ca_path = tmp.write_file("ca.pem", &pki.ca_pem);
    let spec_path = tmp.write_file(
        "h3_smoke.yaml",
        format!(
            r#"
version: "1"
kind: "http3"
target: "https://{addr}"
phases: [{{ name: "p1", executor: "constant-vus", vus: 1, duration: "1s" }}]
scenarios:
  - name: "s1"
    steps:
      - name: "root"
        get: "/"
        checks: [{{ status: 200 }}]
"#
        ),
    );

    let out = run_cli_async(
        vec![
            "run".into(),
            "--smoke".into(),
            "--allow-loopback".into(),
            "--tls-ca".into(),
            ca_path.to_string_lossy().into(),
            spec_path.to_string_lossy().into(),
        ],
        vec![],
        None,
    )
    .await;
    assert_eq!(out.code, Some(0), "stderr={}", out.stderr);
    let trace: serde_json::Value = serde_json::from_str(&out.stdout).expect("SmokeTrace JSON");
    assert_eq!(trace["passed"], true);
    let serialized = trace.to_string();
    assert!(serialized.contains("h3"), "trace={serialized}");
    assert!(
        serialized.to_ascii_lowercase().contains("alt-svc") || serialized.contains("ma=86400"),
        "expected Alt-Svc info in trace={serialized}"
    );

    server.abort();
}

#[cfg(all(feature = "http3", feature = "telemetry"))]
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn t1_a6_04_h3_quic_handshake_telemetry_series() {
    let pki = generate_loopback_pki();
    let (h3_addr, _pkts, _cap, h3_srv) = spawn_mock_h3_server(
        std::net::IpAddr::V4(std::net::Ipv4Addr::LOCALHOST),
        vec![b"h3".to_vec()],
        StatusCode::OK,
        &pki,
    );
    let (rw_addr, rw_reqs, rw_stop, rw_srv) =
        spawn_mock_telemetry_collector(TelemetryMockResponse::default()).await;

    let tmp = TempDir::new("t1_a6_04");
    let ca_path = tmp.write_file("ca.pem", &pki.ca_pem);
    let spec_path = tmp.write_file(
        "h3_tel.yaml",
        format!(
            r#"
version: "1"
kind: "http3"
target: "https://{h3_addr}"
telemetry:
  region: "local"
  prometheus_remote_write:
    endpoint: "http://{rw_addr}/api/v1/write"
    interval: "80ms"
phases:
  - name: "p1"
    executor: "constant-vus"
    vus: 1
    duration: "220ms"
scenarios:
  - name: "s1"
    steps:
      - name: "edge_get"
        get: "/edge"
        checks: [{{ status: 200 }}]
"#
        ),
    );

    let out = run_cli_async(
        vec![
            "run".into(),
            "--allow-loopback".into(),
            "--tls-ca".into(),
            ca_path.to_string_lossy().into(),
            spec_path.to_string_lossy().into(),
        ],
        vec![],
        None,
    )
    .await;
    assert_eq!(out.code, Some(0), "stderr={}", out.stderr);

    let pushed = rw_reqs.lock().await;
    assert!(!pushed.is_empty());
    let last_body = &pushed.last().unwrap().1;
    let decompressed = snap::raw::Decoder::new().decompress_vec(last_body).unwrap();
    let decoded = <loadbench_core::telemetry::prom_proto::WriteRequest as prost::Message>::decode(
        decompressed.as_slice(),
    )
    .unwrap();
    let step_labels: Vec<String> = decoded
        .timeseries
        .iter()
        .filter_map(|ts| {
            ts.labels
                .iter()
                .find(|l| l.name == "step")
                .map(|l| l.value.clone())
        })
        .collect();
    assert!(step_labels.iter().any(|s| s == "edge_get"));
    assert!(step_labels.iter().any(|s| s == "edge_get:quic_handshake"));

    let _ = rw_stop.send(true);
    let _ = rw_srv.await;
    h3_srv.abort();
}

#[cfg(feature = "http3")]
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn t1_a6_05_standalone_http3_binary_runs_kind_http3() {
    // Runs in both `--features http3` standalone (without `protocols`) and `--all-features`.
    let pki = generate_loopback_pki();
    let (addr, _pkts, captured, server) = spawn_mock_h3_server(
        std::net::IpAddr::V4(std::net::Ipv4Addr::LOCALHOST),
        vec![b"h3".to_vec()],
        StatusCode::OK,
        &pki,
    );

    let tmp = TempDir::new("t1_a6_05");
    let ca_path = tmp.write_file("ca.pem", &pki.ca_pem);
    let spec_path = tmp.write_file(
        "h3_standalone.yaml",
        format!(
            r#"
version: "1"
kind: "http3"
target: "https://{addr}"
phases:
  - name: "p1"
    executor: "constant-vus"
    vus: 1
    duration: "150ms"
scenarios:
  - name: "s1"
    steps:
      - name: "health"
        get: "/healthz"
        checks: [{{ status: 200 }}]
thresholds:
  - "http_req_failed == 0"
"#
        ),
    );

    let out = run_cli_async(
        vec![
            "run".into(),
            "--allow-loopback".into(),
            "--tls-ca".into(),
            ca_path.to_string_lossy().into(),
            spec_path.to_string_lossy().into(),
        ],
        vec![],
        None,
    )
    .await;
    assert_eq!(out.code, Some(0), "stderr={}", out.stderr);
    assert!(!captured.lock().await.is_empty());

    server.abort();
}

use super::harness::*;

// ============================================================================
// Tier 4: Real-World Multi-Feature End-to-End Scenarios (6 tests)
// ============================================================================

#[cfg(all(feature = "protocols", feature = "scripting", feature = "telemetry"))]
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn t4_01_signed_financial_grpc_gateway_load_and_slo_gate() {
    let tmp = TempDir::new("t4_01");
    let (proto_path, inc_dir, _) = write_orders_proto_tree(tmp.path());

    let (http_addr, http_cap, http_srv) = spawn_mock_http_router(|req| match req.path.as_str() {
        "/setup" => MockHttpReply::json(200, serde_json::json!({ "acct": "acct-fin-01" })),
        "/auth" => MockHttpReply::json(200, serde_json::json!({ "jwt": "jwt_fin_secret_401" })),
        p if p.starts_with("/teardown") => {
            MockHttpReply::json(200, serde_json::json!({ "ok": true }))
        }
        _ => MockHttpReply::text(404, "not found"),
    })
    .await;

    let (grpc_addr, _pool, grpc_cap, grpc_srv) =
        spawn_mock_orders_grpc_server(ReflectionMode::None, Some("jwt_fin_secret_401".into()))
            .await;
    let (rw_addr, rw_reqs, rw_stop, rw_srv) =
        spawn_mock_telemetry_collector(TelemetryMockResponse::default()).await;

    let policy_path = tmp.write_file(
        "fin_policy.yaml",
        r#"
cidrs:
  allow_loopback: true
allow_hosts: ["127.0.0.1"]
max_rps: 50
max_hook_operations: 500
"#,
    );
    let metrics_port = reserve_ephemeral_port();
    let baseline_path = tmp.path().join("baseline.json");
    let report2_path = tmp.path().join("report2.json");

    let spec_path = tmp.write_file(
        "fin_grpc.yaml",
        format!(
            r#"
version: "1"
kind: "grpc"
target: "http://{grpc_addr}"
grpc:
  proto_files: ["{}"]
  include_paths: ["{}", "{}"]
setup:
  - post: "http://{http_addr}/setup"
    extract:
      acct:
        path: "$.acct"
auth:
  refresh_interval: "60s"
  step:
    post: "http://{http_addr}/auth"
    extract:
      jwt:
        path: "$.jwt"
        secret: true
teardown:
  - delete: "http://{http_addr}/teardown?acct={{{{acct}}}}"
hooks:
  max_operations: 500
  before_request:
    script: |
      fn before_request(req) {{
        let ts = unix_timestamp_ms().to_string();
        req.set_header("x-ts", ts);
        req.set_header("x-hmac", hmac_sha256_hex("fin-hmac-key", ts + ":" + req.path));
        req
      }}
  after_response:
    script: |
      fn after_response(resp) {{
        if resp.status == 0 && resp.body.contains("CREATED") {{
          resp.set_var("skip_fallback", "1");
        }}
        resp
      }}
telemetry:
  metrics_server:
    bind: "127.0.0.1:{metrics_port}"
    auth_token: "fin-metrics-tok"
  prometheus_remote_write:
    endpoint: "http://{rw_addr}/api/v1/write"
    interval: "50ms"
phases:
  - name: "steady"
    executor: "constant-arrival-rate"
    rate: 10
    duration: "1500ms"
scenarios:
  - name: "orders"
    steps:
      - name: "create_order"
        grpc:
          method: "orders.v1.OrderService/CreateOrder"
          metadata:
            authorization: "Bearer {{{{jwt}}}}"
            x-acct: "{{{{acct}}}}"
          json:
            account_id: "ord-fin"
            amount:
              currency: "USD"
              units: 12500
        extract:
          created_id:
            path: "$.orderId"
        checks:
          - grpc_status: 0
          - jsonpath: "$.status"
            min_len: 1
      - name: "fallback_cancel"
        hooks:
          before_request:
            script: |
              fn before_request(req) {{
                if req.get_var("skip_fallback") == "1" {{
                  req.skip();
                }}
                req
              }}
        grpc:
          method: "orders.v1.OrderService/GetOrder"
          json:
            order_id: "{{{{created_id}}}}"
thresholds:
  - "http_req_failed == 0"
"#,
            proto_path.display(),
            inc_dir.display(),
            proto_path.parent().unwrap().display(),
        ),
    );

    // Run 1: produce baseline + probe /metrics mid-run (401 on bad token, 200 on valid token)
    let cli_fut = run_cli_async(
        vec![
            "run".into(),
            "--policy".into(),
            policy_path.to_str().unwrap().into(),
            "--output-json".into(),
            baseline_path.to_str().unwrap().into(),
            spec_path.to_str().unwrap().into(),
        ],
        vec![],
        None,
    );
    tokio::pin!(cli_fut);

    let metrics_addr: std::net::SocketAddr = format!("127.0.0.1:{metrics_port}").parse().unwrap();
    let mut saw_auth_401 = false;
    let mut saw_auth_200 = false;
    let mut cli_res1 = None;
    let poll_deadline = tokio::time::Instant::now() + std::time::Duration::from_secs(12);
    while tokio::time::Instant::now() < poll_deadline {
        tokio::select! {
            biased;
            res = &mut cli_fut => {
                cli_res1 = Some(res);
                break;
            }
            _ = tokio::time::sleep(std::time::Duration::from_millis(40)) => {}
        }
        if !saw_auth_401
            && let Ok(Ok((st_bad, _, _))) = tokio::time::timeout(
                std::time::Duration::from_millis(250),
                try_send_raw_http_request(
                    metrics_addr,
                    "GET",
                    "/metrics",
                    &[("Authorization", "Bearer bad-tok")],
                    b"",
                ),
            )
            .await
            && st_bad == 401
        {
            saw_auth_401 = true;
        }
        if saw_auth_401
            && !saw_auth_200
            && let Ok(Ok((st_ok, _, body_ok))) = tokio::time::timeout(
                std::time::Duration::from_millis(250),
                try_send_raw_http_request(
                    metrics_addr,
                    "GET",
                    "/metrics",
                    &[("Authorization", "Bearer fin-metrics-tok")],
                    b"",
                ),
            )
            .await
            && st_ok == 200
            && body_ok.contains("create_order")
        {
            saw_auth_200 = true;
            break;
        }
    }

    let out1 = match cli_res1 {
        Some(r) => r,
        None => cli_fut.await,
    };
    assert_eq!(
        out1.code,
        Some(0),
        "Run 1 failed: stdout={}, stderr={}",
        out1.stdout,
        out1.stderr
    );
    assert!(saw_auth_401, "expected 401 on invalid Bearer token");
    assert!(saw_auth_200, "expected 200 on valid Bearer token");

    let base_txt = std::fs::read_to_string(&baseline_path).unwrap();
    assert!(
        !base_txt.contains("jwt_fin_secret_401") && !out1.stderr.contains("jwt_fin_secret_401"),
        "JWT leaked in baseline or stderr!"
    );

    // Verify lifecycle + gRPC HMAC metadata + skipped fallback_cancel + Remote Write final flush
    {
        let h_reqs = http_cap.lock().await;
        assert!(h_reqs.iter().any(|r| r.path == "/setup"));
        assert!(h_reqs.iter().any(|r| r.path == "/auth"));
        assert!(
            h_reqs
                .iter()
                .any(|r| r.method == "DELETE" && r.path.contains("acct-fin-01"))
        );
        let g_calls = grpc_cap.lock().await;
        assert!(!g_calls.is_empty());
        assert!(
            g_calls.iter().all(|c| c.method == "CreateOrder"),
            "fallback_cancel should have been skipped by Rhai hook: {:?}",
            g_calls
        );
        assert!(g_calls.iter().all(|c| c.metadata.contains_key("x-hmac")
            && c.metadata.get("authorization").map(String::as_str)
                == Some("Bearer jwt_fin_secret_401")));
        assert!(
            !rw_reqs.lock().await.is_empty(),
            "expected RemoteWrite export"
        );
    }

    // Run 2: regression diff against baseline passes (exit 0)
    let out2 = run_cli_async(
        vec![
            "run".into(),
            "--policy".into(),
            policy_path.to_str().unwrap().into(),
            "--output-json".into(),
            report2_path.to_str().unwrap().into(),
            "--baseline".into(),
            baseline_path.to_str().unwrap().into(),
            spec_path.to_str().unwrap().into(),
        ],
        vec![],
        None,
    )
    .await;
    assert_eq!(
        out2.code,
        Some(0),
        "baseline diff run failed: stderr={}",
        out2.stderr
    );

    let _ = rw_stop.send(true);
    let _ = rw_srv.await;
    grpc_srv.abort();
    http_srv.abort();
}

#[cfg(all(feature = "protocols", feature = "telemetry"))]
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn t4_02_ai_inference_sse_streaming_and_scheduled_regression_alert() {
    let tmp = TempDir::new("t4_02");
    let (otlp_addr, otlp_reqs, otlp_stop, otlp_srv) =
        spawn_mock_telemetry_collector(TelemetryMockResponse::default()).await;
    let (wh_addr, wh_cap, wh_srv) =
        spawn_mock_http_router(|_req| MockHttpReply::text(200, "ok")).await;

    // Run 1: healthy SSE token stream (3 chunks, max_events: 3) -> exit 0
    let (sse_ok_addr, _cap_ok, sse_ok_srv) = spawn_sse_mock_server(SseMockBehavior::Events {
        count: 5,
        ttfe_delay: std::time::Duration::from_millis(5),
        inter_delay: std::time::Duration::from_millis(5),
        payload_prefix: "tok".into(),
    })
    .await;

    let ok_spec = tmp.write_file(
        "sse_ok.yaml",
        format!(
            r#"
version: "1"
kind: "sse"
target: "http://{sse_ok_addr}"
telemetry:
  otlp:
    endpoint: "http://{otlp_addr}/v1/metrics"
    interval: "5s"
    headers:
      x-otlp-key: "${{OTLP_KEY}}"
phases:
  - name: "p1"
    executor: "constant-arrival-rate"
    rate: 4
    duration: "250ms"
scenarios:
  - name: "infer"
    steps:
      - name: "gen_tokens"
        sse:
          method: "POST"
          path: "/v1/chat/completions"
          json:
            prompt: "hello"
          max_events: 3
        checks:
          - min_events: 3
          - jsonpath: "$[*].text"
            min_matches: 3
thresholds:
  - "http_req_failed == 0"
"#
        ),
    );
    let r_ok = run_cli_async(
        vec![
            "schedule".into(),
            "--once".into(),
            "--allow-loopback".into(),
            "--webhook".into(),
            format!("http://{wh_addr}/alert"),
            ok_spec.to_str().unwrap().into(),
        ],
        vec![("OTLP_KEY".into(), "otlp_secret_key_402".into())],
        None,
    )
    .await;
    assert_eq!(
        r_ok.code,
        Some(0),
        "healthy SSE failed: stderr={}",
        r_ok.stderr
    );
    assert!(
        wh_cap.lock().await.is_empty(),
        "webhook should NOT fire on healthy pass"
    );

    {
        let otlp = otlp_reqs.lock().await;
        assert!(!otlp.is_empty());
        let decoded =
            <loadbench_core::telemetry::otlp_proto::ExportMetricsServiceRequest as prost::Message>::decode(
                otlp[otlp.len() - 1].1.as_ref(),
            )
            .unwrap();
        let dbg = format!("{decoded:?}");
        assert!(
            dbg.contains("gen_tokens")
                && dbg.contains("gen_tokens:ttfe")
                && dbg.contains("gen_tokens:inter_event"),
            "expected SSE TTFE & inter_event series in OTLP: {dbg}"
        );
    }
    sse_ok_srv.abort();

    // Run 2: degraded SSE server returning 500 echoing OTLP_KEY -> webhook alert fires, key scrubbed, exit 1
    let (sse_bad_addr, _cap_bad, sse_bad_srv) =
        spawn_sse_mock_server(SseMockBehavior::StatusError {
            status: 500,
            body: "upstream failure echoing otlp_secret_key_402".into(),
        })
        .await;
    let bad_spec = tmp.write_file(
        "sse_bad.yaml",
        format!(
            r#"
version: "1"
kind: "sse"
target: "http://{sse_bad_addr}"
telemetry:
  otlp:
    endpoint: "http://{otlp_addr}/v1/metrics"
    interval: "5s"
    headers:
      x-otlp-key: "${{OTLP_KEY}}"
phases:
  - name: "p1"
    executor: "constant-arrival-rate"
    rate: 4
    duration: "200ms"
scenarios:
  - name: "infer"
    steps:
      - name: "gen_tokens"
        sse:
          method: "POST"
          path: "/v1/chat/completions"
          json:
            prompt: "hello"
        checks:
          - min_events: 3
thresholds:
  - "http_req_failed == 0"
"#
        ),
    );
    let r_bad = run_cli_async(
        vec![
            "schedule".into(),
            "--once".into(),
            "--allow-loopback".into(),
            "--webhook".into(),
            format!("http://{wh_addr}/alert"),
            bad_spec.to_str().unwrap().into(),
        ],
        vec![("OTLP_KEY".into(), "otlp_secret_key_402".into())],
        None,
    )
    .await;
    assert_eq!(r_bad.code, Some(1), "expected exit 1 on degraded SSE");
    assert!(
        !r_bad.stderr.contains("otlp_secret_key_402")
            && !r_bad.stdout.contains("otlp_secret_key_402"),
        "OTLP_KEY leaked in stderr/stdout! stderr={}",
        r_bad.stderr
    );
    assert!(
        !wh_cap.lock().await.is_empty(),
        "expected webhook alert on threshold breach"
    );

    sse_bad_srv.abort();
    wh_srv.abort();
    let _ = otlp_stop.send(true);
    let _ = otlp_srv.await;
}

#[cfg(any(feature = "http3", feature = "protocols"))]
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn t4_03_edge_http3_and_websocket_realtime_duo() {
    let tmp = TempDir::new("t4_03");

    // HTTP/3 leg (executes both on standalone `--features http3` and on `--all-features`)
    #[cfg(feature = "http3")]
    {
        let pki = generate_loopback_pki();
        let ca_file = tmp.write_file("h3_ca.pem", &pki.ca_pem);
        let (h3_addr, h3_cnt, h3_cap, h3_srv) = spawn_mock_h3_server(
            "127.0.0.1".parse().unwrap(),
            vec![b"h3".to_vec()],
            http::StatusCode::OK,
            &pki,
        );

        let h3_spec = tmp.write_file(
            "h3_duo.yaml",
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
  - name: "edge"
    steps:
      - name: "h3_fetch"
        get: "/edge-asset"
        checks:
          - status: 200
thresholds:
  - "http_req_failed == 0"
"#
            ),
        );

        let smoke = run_cli_async(
            vec![
                "run".into(),
                "--allow-loopback".into(),
                "--tls-ca".into(),
                ca_file.to_string_lossy().into(),
                "--smoke".into(),
                h3_spec.to_str().unwrap().into(),
            ],
            vec![],
            None,
        )
        .await;
        assert_eq!(
            smoke.code,
            Some(0),
            "H3 smoke failed: stderr={}",
            smoke.stderr
        );
        let trace: serde_json::Value = serde_json::from_str(&smoke.stdout).unwrap();
        assert_eq!(trace["passed"], true);
        let has_alt_svc = trace["steps"][0]["response_headers"]
            .as_array()
            .is_some_and(|hdrs| {
                hdrs.iter().any(|pair| {
                    pair[0]
                        .as_str()
                        .is_some_and(|k| k.eq_ignore_ascii_case("alt-svc"))
                        && pair[1].as_str().is_some_and(|v| v.contains("h3"))
                })
            });
        assert!(
            has_alt_svc,
            "expected Alt-Svc header in H3 SmokeTrace response_headers: {trace}"
        );

        let run_res = run_cli_async(
            vec![
                "run".into(),
                "--allow-loopback".into(),
                "--tls-ca".into(),
                ca_file.to_string_lossy().into(),
                h3_spec.to_str().unwrap().into(),
            ],
            vec![],
            None,
        )
        .await;
        assert_eq!(
            run_res.code,
            Some(0),
            "H3 run failed: stderr={}",
            run_res.stderr
        );
        assert!(h3_cap.lock().await.len() > 1);
        assert!(h3_cnt.load(std::sync::atomic::Ordering::SeqCst) >= 1);
        h3_srv.abort();
    }

    // WebSocket leg (executes on `--features protocols` / `--all-features`)
    #[cfg(feature = "protocols")]
    {
        let (ws_addr, _ws_cnt, ws_cap, ws_srv) = spawn_ws_echo_server(None).await;
        let ws_spec = tmp.write_file(
            "ws_duo.yaml",
            format!(
                r#"
version: "1"
kind: "ws"
target: "ws://{ws_addr}"
phases:
  - name: "p1"
    executor: "constant-arrival-rate"
    rate: 6
    duration: "350ms"
scenarios:
  - name: "realtime"
    steps:
      - name: "ws_bin"
        ws:
          path: "/rt"
          send_binary_base64: "AAECAw=="
          frames: 1
          ping_interval: "25ms"
      - name: "ws_txt"
        ws:
          path: "/rt"
          send_text: "hello-rt"
          frames: 1
thresholds:
  - "http_req_failed == 0"
"#
            ),
        );

        let ws_res = run_cli_async(
            vec![
                "run".into(),
                "--allow-loopback".into(),
                ws_spec.to_str().unwrap().into(),
            ],
            vec![],
            None,
        )
        .await;
        assert_eq!(
            ws_res.code,
            Some(0),
            "WS duo failed: stderr={}",
            ws_res.stderr
        );
        let conns = ws_cap.lock().await;
        assert!(!conns.is_empty());
        assert!(conns.iter().any(|c| !c.binary_frames.is_empty()));
        assert!(
            conns
                .iter()
                .any(|c| c.text_frames.iter().any(|t| t == "hello-rt"))
        );
        ws_srv.abort();
    }
}

#[cfg(all(feature = "mcp", feature = "protocols", feature = "telemetry"))]
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn t4_04_ai_agent_sandboxed_mcp_lifecycle() {
    let tmp = TempDir::new("t4_04");
    let (_, _, pool) = write_orders_proto_tree(tmp.path());
    tmp.write_file("protos/svc.binpb", pool.encode_to_vec());

    let (grpc_addr, _p, _cap, grpc_srv) =
        spawn_mock_orders_grpc_server(ReflectionMode::None, Some("mcp_e2e_key_404".into())).await;

    let policy_path = tmp.write_file(
        "mcp_policy.yaml",
        r#"
cidrs:
  allow_loopback: true
allow_hosts: ["127.0.0.1"]
max_rps: 25
"#,
    );

    // Phase 1: Stdio agent sandbox rejection probes
    {
        let mut stdio = McpStdioClient::spawn(
            &[
                "--workspace-root",
                tmp.path().to_str().unwrap(),
                "--policy",
                policy_path.to_str().unwrap(),
            ],
            &[],
            None,
        );

        let rhai_spec = r#"
version: "1"
kind: "http"
target: "http://127.0.0.1:8080"
hooks:
  before_request:
    script: "fn before_request(req) { req }"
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
        assert_eq!(
            stdio
                .call_tool(
                    "validate_spec",
                    serde_json::json!({ "spec_yaml": rhai_spec })
                )
                .unwrap()["valid"],
            false
        );

        let trav_spec = r#"
version: "1"
kind: "grpc"
target: "http://127.0.0.1:8080"
grpc:
  proto_files: ["../x.proto"]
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
        assert_eq!(
            stdio
                .call_tool(
                    "validate_spec",
                    serde_json::json!({ "spec_yaml": trav_spec })
                )
                .unwrap()["valid"],
            false
        );

        let metrics_srv_spec = r#"
version: "1"
kind: "http"
target: "http://127.0.0.1:8080"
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
        assert_eq!(
            stdio
                .call_tool(
                    "validate_spec",
                    serde_json::json!({ "spec_yaml": metrics_srv_spec }),
                )
                .unwrap()["valid"],
            false
        );

        let ssrf_telem_spec = r#"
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
"#;
        assert_eq!(
            stdio
                .call_tool(
                    "validate_spec",
                    serde_json::json!({ "spec_yaml": ssrf_telem_spec }),
                )
                .unwrap()["valid"],
            false
        );
    }

    // Phase 2: Streamable HTTP with bearer token, valid jailed gRPC spec + scale_load + diff_baseline
    let mut http_mcp = McpHttpProcess::spawn(
        &[
            "--workspace-root",
            tmp.path().to_str().unwrap(),
            "--policy",
            policy_path.to_str().unwrap(),
            "--env-allow",
            "API_KEY",
        ],
        &[("API_KEY", "mcp_e2e_key_404")],
        "mcp-bearer-404",
    )
    .await;

    // Create a jailed baseline JSON report via CLI first
    let baseline_cli_spec = tmp.write_file(
        "cli_base.yaml",
        format!(
            r#"
version: "1"
kind: "grpc"
target: "http://{grpc_addr}"
grpc:
  descriptor_set: "protos/svc.binpb"
phases:
  - name: "p1"
    executor: "constant-arrival-rate"
    rate: 5
    duration: "150ms"
scenarios:
  - name: "s1"
    steps:
      - grpc:
          method: "orders.v1.OrderService/CreateOrder"
          json:
            account_id: "base-1"
            amount:
              currency: "USD"
              units: 10
"#
        ),
    );
    let baseline_file = tmp.path().join("baseline_mcp.json");
    let cli_base_res = run_cli_async(
        vec![
            "run".into(),
            "--allow-loopback".into(),
            "--output-json".into(),
            baseline_file.to_str().unwrap().into(),
            baseline_cli_spec.to_str().unwrap().into(),
        ],
        vec![],
        Some(tmp.path().to_path_buf()),
    )
    .await;
    assert_eq!(cli_base_res.code, Some(0), "stderr={}", cli_base_res.stderr);

    // Now run MCP lifecycle over Streamable HTTP
    let mcp_spec = format!(
        r#"
version: "1"
kind: "grpc"
target: "http://{grpc_addr}"
grpc:
  descriptor_set: "protos/svc.binpb"
phases:
  - name: "p1"
    executor: "constant-arrival-rate"
    rate: 10
    duration: "800ms"
scenarios:
  - name: "s1"
    steps:
      - grpc:
          method: "orders.v1.OrderService/CreateOrder"
          metadata:
            x-api-key: "${{API_KEY}}"
          json:
            account_id: "mcp-1"
            amount:
              currency: "USD"
              units: 10
      - grpc:
          method: "orders.v1.OrderService/FailAuth"
          metadata:
            x-api-key: "${{API_KEY}}"
          json:
            account_id: "fail-1"
            amount:
              currency: "USD"
              units: 1
"#
    );

    let v = http_mcp
        .call_tool(
            "validate_spec",
            serde_json::json!({ "spec_yaml": mcp_spec }),
        )
        .await
        .unwrap();
    assert_eq!(v["valid"], true);

    let run = http_mcp
        .call_tool("run_test", serde_json::json!({ "spec_yaml": mcp_spec }))
        .await
        .unwrap();
    let run_id = run["run_id"].as_str().unwrap().to_string();

    tokio::time::sleep(std::time::Duration::from_millis(80)).await;
    let _live = http_mcp
        .call_tool("get_live_metrics", serde_json::json!({ "run_id": run_id }))
        .await
        .unwrap();

    // Scale above policy max_rps: 25 -> must clamp to 25
    let scaled = http_mcp
        .call_tool(
            "scale_load",
            serde_json::json!({ "run_id": run_id, "rate": 500 }),
        )
        .await
        .unwrap();
    assert!(
        scaled["applied_rate"].as_u64().unwrap_or(999) <= 25,
        "expected scale_load clamped to policy max_rps=25: {scaled}"
    );

    let mut final_res = serde_json::Value::Null;
    for _ in 0..200 {
        tokio::time::sleep(std::time::Duration::from_millis(50)).await;
        let r = http_mcp
            .call_tool("get_results", serde_json::json!({ "run_id": run_id }))
            .await
            .unwrap();
        if r["status"] != "running" {
            final_res = r;
            break;
        }
    }
    assert_eq!(
        final_res["status"], "completed",
        "MCP run_test did not complete before poll timeout: {final_res}"
    );
    let res_s = final_res.to_string();
    assert!(
        !res_s.contains("mcp_e2e_key_404"),
        "API_KEY leaked: {res_s}"
    );
    assert!(
        res_s.contains("<untrusted_response_body") && res_s.contains("[REDACTED]"),
        "expected framed & redacted errors in MCP results: {res_s}"
    );

    let diff = http_mcp
        .call_tool(
            "diff_baseline",
            serde_json::json!({
                "baseline_path": "baseline_mcp.json",
                "current_run_id": run_id,
                "min_samples": 1
            }),
        )
        .await
        .unwrap();
    assert!(diff.get("passed").is_some(), "diff={diff}");

    grpc_srv.abort();
}

#[cfg(all(feature = "cluster", feature = "protocols", feature = "telemetry"))]
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn t4_05_multi_worker_distributed_grpc_and_ws_cluster_with_telemetry() {
    use loadbench_cluster::pb::cluster_service_client::ClusterServiceClient;
    use loadbench_cluster::pb::{
        CompiledFeatures as PbCompiledFeatures, ControlSubscribeRequest, RegisterWorkerRequest,
    };

    let tmp = TempDir::new("t4_05");
    let coord_ws = tmp.path().join("coord_ws");
    let w1_dir = tmp.path().join("w1_empty");
    let w2_dir = tmp.path().join("w2_empty");
    std::fs::create_dir_all(&coord_ws).unwrap();
    std::fs::create_dir_all(&w1_dir).unwrap();
    std::fs::create_dir_all(&w2_dir).unwrap();

    // `.proto` exists ONLY in coordinator workspace; worker dirs have no `.proto` files.
    let (_proto_path, _inc_dir, _) = write_orders_proto_tree(&coord_ws);

    let certs = tmp.path().join("certs");
    let certs_out = run_cli_async(
        vec![
            "certs".into(),
            "--out-dir".into(),
            certs.to_string_lossy().into(),
            "--workers".into(),
            "w1,w2".into(),
        ],
        vec![],
        None,
    )
    .await;
    assert_eq!(certs_out.code, Some(0), "stderr={}", certs_out.stderr);

    let (grpc_addr, _gpool, grpc_cap, grpc_srv) =
        spawn_mock_orders_grpc_server(ReflectionMode::None, None).await;
    let (ws_addr, ws_cnt, ws_cap, ws_srv) = spawn_ws_echo_server(None).await;
    let (rw_addr, rw_reqs, rw_stop, rw_srv) =
        spawn_mock_telemetry_collector(TelemetryMockResponse::default()).await;

    // 1. Distributed gRPC + coordinator-only RemoteWrite across 2 workers (mTLS + ProtoBundle).
    let grpc_spec = coord_ws.join("cluster_grpc.yaml");
    std::fs::write(
        &grpc_spec,
        format!(
            r#"
version: "1"
kind: "grpc"
target: "http://{grpc_addr}"
grpc:
  proto_files: ["protos/orders.proto"]
  include_paths: ["protos/inc", "protos"]
  reflection: false
telemetry:
  region: "cluster-e2e"
  prometheus_remote_write:
    endpoint: "http://{rw_addr}/api/v1/write"
    interval: "50ms"
phases:
  - name: "p1"
    executor: "constant-arrival-rate"
    rate: 10
    duration: "500ms"
scenarios:
  - name: "s1"
    steps:
      - grpc:
          method: "orders.v1.OrderService/CreateOrder"
          json:
            account_id: "ord-t4-05"
            amount:
              currency: "USD"
              units: 42
        checks:
          - grpc_status: 0
thresholds:
  - "http_req_failed == 0"
"#
        ),
    )
    .unwrap();

    let mut coord_grpc = ClusterProc::spawn(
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
            "cluster-tok",
            "--min-workers",
            "2",
            "--allow-loopback",
            "--spec",
            grpc_spec.to_str().unwrap(),
        ],
        &[],
        Some(&coord_ws),
    );
    let coord_grpc_addr = coord_grpc.wait_for_listening_addr().await;
    let connect_grpc_url = format!("https://{coord_grpc_addr}");

    let mut w1_grpc = ClusterProc::spawn(
        &[
            "worker",
            "--connect",
            &connect_grpc_url,
            "--ca",
            certs.join("ca.crt").to_str().unwrap(),
            "--cert",
            certs.join("w1.crt").to_str().unwrap(),
            "--key",
            certs.join("w1.key").to_str().unwrap(),
            "--token",
            "cluster-tok",
            "--worker-id",
            "w1",
            "--allow-loopback",
        ],
        &[],
        Some(&w1_dir),
    );
    let mut w2_grpc = ClusterProc::spawn(
        &[
            "worker",
            "--connect",
            &connect_grpc_url,
            "--ca",
            certs.join("ca.crt").to_str().unwrap(),
            "--cert",
            certs.join("w2.crt").to_str().unwrap(),
            "--key",
            certs.join("w2.key").to_str().unwrap(),
            "--token",
            "cluster-tok",
            "--worker-id",
            "w2",
            "--allow-loopback",
        ],
        &[],
        Some(&w2_dir),
    );

    let cg_exit = coord_grpc
        .wait_for_exit(std::time::Duration::from_secs(10))
        .await;
    assert_eq!(
        cg_exit.code,
        Some(0),
        "gRPC cluster failed: stdout={}, stderr={}",
        cg_exit.stdout,
        cg_exit.stderr
    );
    assert_eq!(
        w1_grpc
            .wait_for_exit(std::time::Duration::from_secs(5))
            .await
            .code,
        Some(0)
    );
    assert_eq!(
        w2_grpc
            .wait_for_exit(std::time::Duration::from_secs(5))
            .await
            .code,
        Some(0)
    );

    let g_calls = grpc_cap.lock().await;
    let g_call_count = g_calls.len();
    assert!(
        g_call_count > 0,
        "mock gRPC server received zero cluster requests"
    );

    {
        let captured_rw = rw_reqs.lock().await;
        assert!(
            !captured_rw.is_empty(),
            "expected coordinator RemoteWrite pushes"
        );
        let decomp = snap::raw::Decoder::new()
            .decompress_vec(&captured_rw[captured_rw.len() - 1].1)
            .unwrap();
        let decoded =
            <loadbench_core::telemetry::prom_proto::WriteRequest as prost::Message>::decode(
                decomp.as_slice(),
            )
            .unwrap();
        let total_ts = decoded
            .timeseries
            .iter()
            .find(|ts| {
                ts.labels
                    .iter()
                    .any(|l| l.name == "__name__" && l.value == "loadbench_http_requests_total")
            })
            .expect("loadbench_http_requests_total missing in RemoteWrite");
        assert_eq!(
            total_ts.samples[0].value, g_call_count as f64,
            "RemoteWrite aggregated total must match gRPC mock server count"
        );
    }

    // 2. Distributed WebSocket cluster across 2 workers (real WS connections & frames).
    let ws_spec = coord_ws.join("cluster_ws.yaml");
    std::fs::write(
        &ws_spec,
        format!(
            r#"
version: "1"
kind: "ws"
target: "ws://{ws_addr}"
phases:
  - name: "p1"
    executor: "constant-vus"
    vus: 4
    duration: "400ms"
scenarios:
  - name: "s1"
    steps:
      - ws:
          path: "/rt"
          send_text: "cluster-ws-ping"
          frames: 1
thresholds:
  - "http_req_failed == 0"
"#
        ),
    )
    .unwrap();

    let mut coord_ws_proc = ClusterProc::spawn(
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
            "cluster-tok",
            "--min-workers",
            "2",
            "--allow-loopback",
            "--spec",
            ws_spec.to_str().unwrap(),
        ],
        &[],
        Some(&coord_ws),
    );
    let coord_ws_addr = coord_ws_proc.wait_for_listening_addr().await;
    let connect_ws_url = format!("https://{coord_ws_addr}");

    let mut w1_ws = ClusterProc::spawn(
        &[
            "worker",
            "--connect",
            &connect_ws_url,
            "--ca",
            certs.join("ca.crt").to_str().unwrap(),
            "--cert",
            certs.join("w1.crt").to_str().unwrap(),
            "--key",
            certs.join("w1.key").to_str().unwrap(),
            "--token",
            "cluster-tok",
            "--worker-id",
            "w1",
            "--allow-loopback",
        ],
        &[],
        Some(&w1_dir),
    );
    let mut w2_ws = ClusterProc::spawn(
        &[
            "worker",
            "--connect",
            &connect_ws_url,
            "--ca",
            certs.join("ca.crt").to_str().unwrap(),
            "--cert",
            certs.join("w2.crt").to_str().unwrap(),
            "--key",
            certs.join("w2.key").to_str().unwrap(),
            "--token",
            "cluster-tok",
            "--worker-id",
            "w2",
            "--allow-loopback",
        ],
        &[],
        Some(&w2_dir),
    );

    let cws_exit = coord_ws_proc
        .wait_for_exit(std::time::Duration::from_secs(10))
        .await;
    assert_eq!(
        cws_exit.code,
        Some(0),
        "WS cluster failed: stdout={}, stderr={}",
        cws_exit.stdout,
        cws_exit.stderr
    );
    assert_eq!(
        w1_ws
            .wait_for_exit(std::time::Duration::from_secs(5))
            .await
            .code,
        Some(0)
    );
    assert_eq!(
        w2_ws
            .wait_for_exit(std::time::Duration::from_secs(5))
            .await
            .code,
        Some(0)
    );

    assert!(
        ws_cnt.load(std::sync::atomic::Ordering::SeqCst) >= 2,
        "expected WS server connections from cluster workers"
    );
    assert!(!ws_cap.lock().await.is_empty());

    // 3. Wire check against spawned coordinator CLI: slim worker lacking `protocols` rejected.
    let mut coord_slim = ClusterProc::spawn(
        &[
            "coordinator",
            "--listen",
            "127.0.0.1:0",
            "--allow-insecure-http",
            "--token",
            "cluster-tok",
            "--min-workers",
            "1",
            "--allow-loopback",
            "--spec",
            grpc_spec.to_str().unwrap(),
        ],
        &[],
        Some(&coord_ws),
    );
    let slim_addr = coord_slim.wait_for_listening_addr().await;
    let mut slim_client = ClusterServiceClient::connect(format!("http://{slim_addr}"))
        .await
        .unwrap();
    let slim_res = slim_client
        .register_worker(RegisterWorkerRequest {
            worker_id: "slim-w3".into(),
            join_token: "cluster-tok".into(),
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
    match slim_res {
        Err(st) => {
            let msg = st.message();
            assert!(
                msg.contains("slim-w3") && msg.contains("protocols"),
                "unexpected rejection msg: {msg}"
            );
        }
        Ok(resp) => {
            let inner = resp.into_inner();
            if !inner.accepted {
                assert!(
                    inner.reason.contains("slim-w3") && inner.reason.contains("protocols"),
                    "unexpected rejection reason: {}",
                    inner.reason
                );
            } else {
                if let Ok(stream_resp) = slim_client
                    .control_stream(ControlSubscribeRequest {
                        worker_id: "slim-w3".into(),
                        join_token: "cluster-tok".into(),
                    })
                    .await
                {
                    let mut ctrl = stream_resp.into_inner();
                    let _ = tokio::time::timeout(std::time::Duration::from_secs(3), ctrl.message())
                        .await;
                }
                let exit = coord_slim
                    .wait_for_exit(std::time::Duration::from_secs(5))
                    .await;
                assert_ne!(exit.code, Some(0));
                let combined = format!("{}\n{}", exit.stdout, exit.stderr);
                assert!(
                    combined.contains("slim-w3") && combined.contains("protocols"),
                    "coordinator must report slim-w3 / protocols mismatch: {combined}"
                );
            }
        }
    }

    let _ = rw_stop.send(true);
    let _ = rw_srv.await;
    ws_srv.abort();
    grpc_srv.abort();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn t4_06_slim_vs_full_supply_chain_and_feature_gate_audit_matrix() {
    // Runs unconditionally in EVERY build configuration (default, --no-default-features,
    // --features protocols, --features http3, --features telemetry, --features scripting, --all-features),
    // verifying `http` passes (`0`) and every gated capability either passes dry-run/validate/schedule
    // when its Cargo feature is enabled or exits `3` naming the missing feature when disabled!
    let tmp = TempDir::new("t4_06");
    tmp.write_file(
        "orders.proto",
        "syntax = \"proto3\"; package orders.v1; message Req { string id = 1; } service OrderService { rpc Create(Req) returns (Req); }",
    );

    let (http_addr, _cap, http_srv) =
        spawn_mock_http_router(|_req| MockHttpReply::text(200, "ok")).await;

    let http_spec = tmp.write_file(
        "m_http.yaml",
        format!(
            r#"
version: "1"
kind: "http"
target: "http://{http_addr}"
phases:
  - name: "p1"
    executor: "constant-arrival-rate"
    rate: 2
    duration: "100ms"
scenarios:
  - name: "s1"
    steps:
      - get: "/"
"#
        ),
    );

    // 1. Canonical HTTP spec ALWAYS succeeds across validate, dry-run, smoke, run, schedule --once
    for args in [
        vec!["validate".to_string(), http_spec.to_string_lossy().into()],
        vec![
            "run".into(),
            "--dry-run".into(),
            http_spec.to_string_lossy().into(),
        ],
        vec![
            "run".into(),
            "--allow-loopback".into(),
            "--smoke".into(),
            http_spec.to_string_lossy().into(),
        ],
        vec![
            "run".into(),
            "--allow-loopback".into(),
            http_spec.to_string_lossy().into(),
        ],
        vec![
            "schedule".into(),
            "--once".into(),
            "--allow-loopback".into(),
            http_spec.to_string_lossy().into(),
        ],
    ] {
        let out = run_cli_async(args.clone(), vec![], Some(tmp.path().to_path_buf())).await;
        assert_eq!(
            out.code,
            Some(0),
            "HTTP canonical `{}` failed: stdout={}, stderr={}",
            args.join(" "),
            out.stdout,
            out.stderr
        );
    }

    // 2. Canonical gated specs matrix
    let gated_matrix = [
        (
            "grpc.yaml",
            cfg!(feature = "protocols"),
            "protocols",
            r#"
version: "1"
kind: "grpc"
target: "https://grpc.example.com:443"
grpc:
  proto_files: ["orders.proto"]
phases:
  - name: "p1"
    executor: "constant-arrival-rate"
    rate: 1
    duration: "100ms"
scenarios:
  - name: "s1"
    steps:
      - grpc:
          method: "orders.v1.OrderService/Create"
          json:
            id: "1"
"#,
        ),
        (
            "ws.yaml",
            cfg!(feature = "protocols"),
            "protocols",
            r#"
version: "1"
kind: "ws"
target: "wss://ws.example.com"
phases:
  - name: "p1"
    executor: "constant-arrival-rate"
    rate: 1
    duration: "100ms"
scenarios:
  - name: "s1"
    steps:
      - ws:
          path: "/ws"
"#,
        ),
        (
            "sse.yaml",
            cfg!(feature = "protocols"),
            "protocols",
            r#"
version: "1"
kind: "sse"
target: "https://sse.example.com"
phases:
  - name: "p1"
    executor: "constant-arrival-rate"
    rate: 1
    duration: "100ms"
scenarios:
  - name: "s1"
    steps:
      - sse:
          path: "/events"
"#,
        ),
        (
            "http3.yaml",
            cfg!(feature = "http3"),
            "http3",
            r#"
version: "1"
kind: "http3"
target: "https://edge.example.com"
phases:
  - name: "p1"
    executor: "constant-arrival-rate"
    rate: 1
    duration: "100ms"
scenarios:
  - name: "s1"
    steps:
      - get: "/"
"#,
        ),
        (
            "http_telem_hooks.yaml",
            cfg!(all(feature = "telemetry", feature = "scripting")),
            if !cfg!(feature = "telemetry") {
                "telemetry"
            } else {
                "scripting"
            },
            &format!(
                r#"
version: "1"
kind: "http"
target: "http://{http_addr}"
telemetry:
  metrics_server:
    bind: "127.0.0.1:0"
hooks:
  before_request:
    script: "fn before_request(req) {{ req }}"
phases:
  - name: "p1"
    executor: "constant-arrival-rate"
    rate: 1
    duration: "100ms"
scenarios:
  - name: "s1"
    steps:
      - get: "/"
"#
            ),
        ),
    ];

    for (name, enabled, missing_feat, yaml) in gated_matrix {
        let p = tmp.write_file(name, yaml);
        let p_s: String = p.to_string_lossy().into();

        for args in [
            vec!["validate".into(), p_s.clone()],
            vec!["run".into(), "--dry-run".into(), p_s.clone()],
        ] {
            let out = run_cli_async(args.clone(), vec![], Some(tmp.path().to_path_buf())).await;
            if enabled {
                assert_eq!(
                    out.code,
                    Some(0),
                    "{name} `{}` expected 0 when compiled, got {:?}: stderr={}",
                    args.join(" "),
                    out.code,
                    out.stderr
                );
            } else {
                assert_eq!(
                    out.code,
                    Some(3),
                    "{name} `{}` expected exit 3 when `{missing_feat}` disabled, got {:?}: stderr={}",
                    args.join(" "),
                    out.code,
                    out.stderr
                );
                assert!(
                    out.stderr.contains(missing_feat),
                    "{name} `{}` stderr missing `{missing_feat}`: {}",
                    args.join(" "),
                    out.stderr
                );
            }
        }

        if !enabled {
            for args in [
                vec!["run".into(), "--smoke".into(), p_s.clone()],
                vec!["run".into(), p_s.clone()],
                vec!["schedule".into(), "--once".into(), p_s.clone()],
            ] {
                let out = run_cli_async(args.clone(), vec![], Some(tmp.path().to_path_buf())).await;
                assert_eq!(
                    out.code,
                    Some(3),
                    "{name} `{}` expected exit 3 when `{missing_feat}` disabled, got {:?}: stderr={}",
                    args.join(" "),
                    out.code,
                    out.stderr
                );
            }
        }
    }

    http_srv.abort();
}

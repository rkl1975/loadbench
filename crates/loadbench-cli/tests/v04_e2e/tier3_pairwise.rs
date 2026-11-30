#[cfg(any(
    feature = "protocols",
    all(feature = "http3", feature = "scripting", feature = "telemetry"),
    all(feature = "telemetry", feature = "scripting"),
    all(
        not(feature = "protocols"),
        not(feature = "http3"),
        not(feature = "telemetry"),
        not(feature = "scripting")
    )
))]
use super::harness::*;

// ============================================================================
// Tier 3: Cross-Feature Pairwise Combinations (12 tests)
// ============================================================================

#[cfg(all(feature = "protocols", feature = "scripting"))]
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn t3_01_grpc_plus_rhai_before_request_and_after_response() {
    let tmp = TempDir::new("t3_01");
    let (proto_path, inc_dir, _) = write_orders_proto_tree(tmp.path());
    let (grpc_addr, _pool, captured, grpc_srv) =
        spawn_mock_orders_grpc_server(ReflectionMode::None, None).await;

    let spec_path = tmp.write_file(
        "grpc_rhai.yaml",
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
        let ts = unix_timestamp_ms().to_string();
        let sig = hmac_sha256_hex("hmac-key-301", ts + ":" + req.path);
        req.set_header("x-sig", sig);
        req.set_header("x-ts", ts);
        req
      }}
  after_response:
    script: |
      fn after_response(resp) {{
        if resp.status == 0 && resp.body.contains("CREATED") {{
          resp.set_var("order_ok", "1");
        }}
        resp
      }}
phases:
  - name: "p1"
    executor: "constant-arrival-rate"
    rate: 5
    duration: "300ms"
scenarios:
  - name: "s1"
    steps:
      - name: "create"
        grpc:
          method: "orders.v1.OrderService/CreateOrder"
          json:
            account_id: "ord-rhai"
            amount:
              currency: "USD"
              units: 420
        checks:
          - grpc_status: 0
      - name: "followup"
        hooks:
          before_request:
            script: |
              fn before_request(req) {{
                if req.get_var("order_ok") == "1" {{
                  req.skip();
                }}
                req
              }}
        grpc:
          method: "orders.v1.OrderService/GetOrder"
          json:
            order_id: "ord-rhai"
thresholds:
  - "http_req_failed == 0"
"#,
            proto_path.display(),
            inc_dir.display(),
            proto_path.parent().unwrap().display(),
        ),
    );

    let res = run_cli_async(
        vec![
            "run".into(),
            "--allow-loopback".into(),
            spec_path.to_str().unwrap().into(),
        ],
        vec![],
        None,
    )
    .await;
    assert_eq!(res.code, Some(0), "stderr={}", res.stderr);

    let calls = captured.lock().await;
    assert!(!calls.is_empty());
    assert!(calls.iter().all(|c| c.method == "CreateOrder"));
    assert!(
        calls
            .iter()
            .all(|c| c.metadata.get("x-sig").is_some_and(|v| v.len() == 64)),
        "expected HMAC-SHA256 hex x-sig metadata on every gRPC request: {:?}",
        calls
    );

    grpc_srv.abort();
}

#[cfg(all(feature = "protocols", feature = "telemetry"))]
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn t3_02_grpc_plus_telemetry_metrics_server_and_otlp() {
    let tmp = TempDir::new("t3_02");
    let (proto_path, inc_dir, _) = write_orders_proto_tree(tmp.path());
    let (grpc_addr, _pool, _captured, grpc_srv) =
        spawn_mock_orders_grpc_server(ReflectionMode::None, None).await;
    let (otlp_addr, otlp_reqs, otlp_stop, otlp_srv) =
        spawn_mock_telemetry_collector(TelemetryMockResponse::default()).await;
    let metrics_port = reserve_ephemeral_port();

    let spec_path = tmp.write_file(
        "grpc_telem.yaml",
        format!(
            r#"
version: "1"
kind: "grpc"
target: "http://{grpc_addr}"
grpc:
  proto_files: ["{}"]
  include_paths: ["{}", "{}"]
telemetry:
  metrics_server:
    bind: "127.0.0.1:{metrics_port}"
  otlp:
    endpoint: "http://{otlp_addr}/v1/metrics"
    interval: "50ms"
phases:
  - name: "p1"
    executor: "constant-arrival-rate"
    rate: 8
    duration: "1500ms"
scenarios:
  - name: "s1"
    steps:
      - name: "grpc_ok"
        grpc:
          method: "orders.v1.OrderService/CreateOrder"
          json:
            account_id: "ok-1"
            amount:
              currency: "USD"
              units: 10
        checks:
          - grpc_status: 0
      - name: "grpc_denied"
        grpc:
          method: "orders.v1.OrderService/CreateOrder"
          json:
            account_id: "deny-1"
            amount:
              currency: "USD"
              units: 10
        checks:
          - grpc_status: 7
thresholds:
  - "http_req_failed == 0"
"#,
            proto_path.display(),
            inc_dir.display(),
            proto_path.parent().unwrap().display(),
        ),
    );

    let cli_fut = run_cli_async(
        vec![
            "run".into(),
            "--allow-loopback".into(),
            spec_path.to_str().unwrap().into(),
        ],
        vec![],
        None,
    );
    tokio::pin!(cli_fut);

    // Scrape /metrics mid-run
    let metrics_addr: std::net::SocketAddr = format!("127.0.0.1:{metrics_port}").parse().unwrap();
    let mut scraped_body = String::new();
    let poll_deadline = tokio::time::Instant::now() + std::time::Duration::from_secs(10);
    while tokio::time::Instant::now() < poll_deadline {
        tokio::select! {
            biased;
            res = &mut cli_fut => {
                panic!(
                    "loadbench exited before /metrics scrape succeeded: code={:?} stdout={} stderr={}",
                    res.code, res.stdout, res.stderr
                );
            }
            _ = tokio::time::sleep(std::time::Duration::from_millis(40)) => {}
        }
        if let Ok(Ok((200, _, body))) = tokio::time::timeout(
            std::time::Duration::from_millis(250),
            try_send_raw_http_request(metrics_addr, "GET", "/metrics", &[], b""),
        )
        .await
            && body.contains("grpc_ok")
            && body.contains("grpc_denied")
        {
            scraped_body = body;
            break;
        }
    }
    assert!(
        !scraped_body.is_empty(),
        "timed out waiting to scrape /metrics before deadline"
    );

    let out = cli_fut.await;
    assert_eq!(
        out.code,
        Some(0),
        "stdout={}, stderr={}",
        out.stdout,
        out.stderr
    );
    assert!(
        scraped_body.contains("status_class=\"2xx\"")
            && scraped_body.contains("status_class=\"4xx\""),
        "expected both 2xx and 4xx status_class series in /metrics: {scraped_body}"
    );

    // Also inspect decoded OTLP final flush
    let captured_otlp = otlp_reqs.lock().await;
    assert!(!captured_otlp.is_empty());
    let last = &captured_otlp[captured_otlp.len() - 1].1;
    let decoded =
        <loadbench_core::telemetry::otlp_proto::ExportMetricsServiceRequest as prost::Message>::decode(
            last.as_ref(),
        )
        .unwrap();
    let debug_str = format!("{decoded:?}");
    assert!(
        debug_str.contains("2xx") && debug_str.contains("4xx"),
        "otlp={debug_str}"
    );

    let _ = otlp_stop.send(true);
    let _ = otlp_srv.await;
    grpc_srv.abort();
}

#[cfg(all(feature = "protocols", feature = "telemetry"))]
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn t3_03_ws_plus_telemetry_prometheus_remote_write() {
    let tmp = TempDir::new("t3_03");
    let (ws_addr, _ws_cnt, _ws_cap, ws_srv) = spawn_ws_echo_server(None).await;
    let (rw_addr, rw_reqs, rw_stop, rw_srv) =
        spawn_mock_telemetry_collector(TelemetryMockResponse::default()).await;

    let spec_path = tmp.write_file(
        "ws_rw.yaml",
        format!(
            r#"
version: "1"
kind: "ws"
target: "ws://{ws_addr}"
telemetry:
  region: "us-east-1"
  prometheus_remote_write:
    endpoint: "http://{rw_addr}/api/v1/write"
    interval: "50ms"
phases:
  - name: "p1"
    executor: "constant-arrival-rate"
    rate: 5
    duration: "350ms"
scenarios:
  - name: "s1"
    steps:
      - name: "ws_chat"
        ws:
          path: "/chat"
          send_text: "hello"
          frames: 4
          send_interval: "15ms"
          ping_interval: "20ms"
thresholds:
  - "http_req_failed == 0"
"#
        ),
    );

    let res = run_cli_async(
        vec![
            "run".into(),
            "--allow-loopback".into(),
            spec_path.to_str().unwrap().into(),
        ],
        vec![],
        None,
    )
    .await;
    assert_eq!(res.code, Some(0), "stderr={}", res.stderr);

    let reqs = rw_reqs.lock().await;
    assert!(!reqs.is_empty());
    let last = &reqs[reqs.len() - 1].1;
    let decompressed = snap::raw::Decoder::new().decompress_vec(last).unwrap();
    let decoded = <loadbench_core::telemetry::prom_proto::WriteRequest as prost::Message>::decode(
        decompressed.as_slice(),
    )
    .unwrap();

    let mut saw_step = false;
    let mut saw_ping = false;
    let mut saw_region = false;
    for ts in &decoded.timeseries {
        for lbl in &ts.labels {
            if lbl.name == "step" && lbl.value == "ws_chat" {
                saw_step = true;
            }
            if lbl.name == "step" && lbl.value == "ws_chat:ping" {
                saw_ping = true;
            }
            if lbl.name == "region" && lbl.value == "us-east-1" {
                saw_region = true;
            }
        }
    }
    assert!(saw_step, "missing step=ws_chat in RemoteWrite");
    assert!(saw_ping, "missing step=ws_chat:ping in RemoteWrite");
    assert!(saw_region, "missing region=us-east-1 label in RemoteWrite");

    let _ = rw_stop.send(true);
    let _ = rw_srv.await;
    ws_srv.abort();
}

#[cfg(all(feature = "protocols", feature = "telemetry"))]
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn t3_04_sse_plus_telemetry_metrics_server_and_thresholds() {
    let tmp = TempDir::new("t3_04");
    let (sse_addr, _cap, sse_srv) = spawn_sse_mock_server(SseMockBehavior::Events {
        count: 3,
        ttfe_delay: std::time::Duration::from_millis(5),
        inter_delay: std::time::Duration::from_millis(5),
        payload_prefix: "tok".into(),
    })
    .await;
    let metrics_port = reserve_ephemeral_port();

    let spec_path = tmp.write_file(
        "sse_telem.yaml",
        format!(
            r#"
version: "1"
kind: "sse"
target: "http://{sse_addr}"
telemetry:
  metrics_server:
    bind: "127.0.0.1:{metrics_port}"
phases:
  - name: "p1"
    executor: "constant-arrival-rate"
    rate: 6
    duration: "1500ms"
scenarios:
  - name: "s1"
    steps:
      - name: "llm_stream"
        sse:
          path: "/v1/tokens"
        checks:
          - min_events: 2
thresholds:
  - "http_req_duration{{quantile:p95}} < 5000ms"
  - "http_req_failed == 0"
"#
        ),
    );

    let cli_fut = run_cli_async(
        vec![
            "run".into(),
            "--allow-loopback".into(),
            spec_path.to_str().unwrap().into(),
        ],
        vec![],
        None,
    );
    tokio::pin!(cli_fut);

    let metrics_addr: std::net::SocketAddr = format!("127.0.0.1:{metrics_port}").parse().unwrap();
    let mut scraped = String::new();
    let poll_deadline = tokio::time::Instant::now() + std::time::Duration::from_secs(10);
    while tokio::time::Instant::now() < poll_deadline {
        tokio::select! {
            biased;
            res = &mut cli_fut => {
                panic!(
                    "loadbench exited before /metrics scrape succeeded: code={:?} stdout={} stderr={}",
                    res.code, res.stdout, res.stderr
                );
            }
            _ = tokio::time::sleep(std::time::Duration::from_millis(40)) => {}
        }
        if let Ok(Ok((200, _, body))) = tokio::time::timeout(
            std::time::Duration::from_millis(250),
            try_send_raw_http_request(metrics_addr, "GET", "/metrics", &[], b""),
        )
        .await
            && body.contains("llm_stream:ttfe")
            && body.contains("llm_stream:inter_event")
        {
            scraped = body;
            break;
        }
    }
    assert!(
        !scraped.is_empty(),
        "timed out waiting to scrape /metrics before deadline"
    );

    let out = cli_fut.await;
    assert_eq!(out.code, Some(0), "stderr={}", out.stderr);
    assert!(scraped.contains("llm_stream\""), "scraped={scraped}");
    assert!(scraped.contains("llm_stream:ttfe"), "scraped={scraped}");
    assert!(
        scraped.contains("llm_stream:inter_event"),
        "scraped={scraped}"
    );

    sse_srv.abort();
}

#[cfg(all(feature = "http3", feature = "scripting", feature = "telemetry"))]
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn t3_05_http3_plus_rhai_hooks_and_telemetry() {
    let tmp = TempDir::new("t3_05");
    let pki = generate_loopback_pki();
    let ca_file = tmp.write_file("ca.pem", &pki.ca_pem);
    let (h3_addr, _cnt, h3_cap, h3_srv) = spawn_mock_h3_server(
        "127.0.0.1".parse().unwrap(),
        vec![b"h3".to_vec()],
        http::StatusCode::OK,
        &pki,
    );
    let metrics_port = reserve_ephemeral_port();

    let spec_path = tmp.write_file(
        "h3_rhai_telem.yaml",
        format!(
            r#"
version: "1"
kind: "http3"
target: "https://{h3_addr}"
hooks:
  before_request:
    script: |
      fn before_request(req) {{
        req.set_header("x-h3-signed", hmac_sha256_hex("h3-key", req.path));
        req
      }}
telemetry:
  metrics_server:
    bind: "127.0.0.1:{metrics_port}"
phases:
  - name: "p1"
    executor: "constant-arrival-rate"
    rate: 6
    duration: "1500ms"
scenarios:
  - name: "s1"
    steps:
      - name: "h3_edge"
        get: "/edge"
        checks:
          - status: 200
thresholds:
  - "http_req_failed == 0"
"#
        ),
    );

    let cli_fut = run_cli_async(
        vec![
            "run".into(),
            "--allow-loopback".into(),
            "--tls-ca".into(),
            ca_file.to_string_lossy().into(),
            spec_path.to_str().unwrap().into(),
        ],
        vec![],
        None,
    );
    tokio::pin!(cli_fut);

    let metrics_addr: std::net::SocketAddr = format!("127.0.0.1:{metrics_port}").parse().unwrap();
    let mut scraped = String::new();
    let mut cli_res = None;
    let poll_deadline = tokio::time::Instant::now() + std::time::Duration::from_secs(10);
    while tokio::time::Instant::now() < poll_deadline {
        tokio::select! {
            biased;
            res = &mut cli_fut => {
                cli_res = Some(res);
                break;
            }
            _ = tokio::time::sleep(std::time::Duration::from_millis(40)) => {}
        }
        if let Ok(Ok((200, _, body))) = tokio::time::timeout(
            std::time::Duration::from_millis(250),
            try_send_raw_http_request(metrics_addr, "GET", "/metrics", &[], b""),
        )
        .await
            && body.contains("h3_edge:quic_handshake")
        {
            scraped = body;
            break;
        }
    }

    let out = match cli_res {
        Some(r) => r,
        None => cli_fut.await,
    };
    assert_eq!(out.code, Some(0), "stderr={}", out.stderr);
    assert!(
        scraped.contains("h3_edge:quic_handshake"),
        "scraped={scraped}"
    );
    let reqs = h3_cap.lock().await;
    assert!(!reqs.is_empty());
    assert!(
        reqs.iter()
            .all(|r| r.headers.get("x-h3-signed").is_some_and(|v| v.len() == 64)),
        "missing hook-injected x-h3-signed header on H3 requests"
    );

    h3_srv.abort();
}

#[cfg(feature = "protocols")]
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn t3_06_setup_auth_http_plus_grpc_plus_teardown_http() {
    let tmp = TempDir::new("t3_06");
    let (proto_path, inc_dir, _) = write_orders_proto_tree(tmp.path());

    let (http_addr, http_cap, http_srv) = spawn_mock_http_router(|req| {
        if req.path == "/setup" {
            MockHttpReply::json(200, serde_json::json!({ "tenant_id": "ten-909" }))
        } else if req.path == "/auth" {
            MockHttpReply::json(200, serde_json::json!({ "jwt": "jwt_super_secret_306" }))
        } else if req.path == "/teardown" {
            MockHttpReply::json(200, serde_json::json!({ "deleted": true }))
        } else {
            MockHttpReply::text(404, "not found")
        }
    })
    .await;

    let (grpc_addr, _pool, grpc_cap, grpc_srv) =
        spawn_mock_orders_grpc_server(ReflectionMode::None, Some("jwt_super_secret_306".into()))
            .await;

    let report_path = tmp.path().join("lifecycle_grpc.json");
    let spec_path = tmp.write_file(
        "lifecycle_grpc.yaml",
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
      tenant_id:
        path: "$.tenant_id"
auth:
  refresh_interval: "60s"
  step:
    post: "http://{http_addr}/auth"
    extract:
      jwt:
        path: "$.jwt"
        secret: true
teardown:
  - delete: "http://{http_addr}/teardown?tenant={{{{tenant_id}}}}"
phases:
  - name: "p1"
    executor: "constant-arrival-rate"
    rate: 4
    duration: "250ms"
scenarios:
  - name: "s1"
    steps:
      - grpc:
          method: "orders.v1.OrderService/CreateOrder"
          metadata:
            authorization: "Bearer {{{{jwt}}}}"
            x-tenant: "{{{{tenant_id}}}}"
          json:
            account_id: "ord-lc"
            amount:
              currency: "USD"
              units: 100
        checks:
          - grpc_status: 0
      - grpc:
          method: "orders.v1.OrderService/FailAuth"
          metadata:
            authorization: "Bearer {{{{jwt}}}}"
          json:
            account_id: "fail-lc"
            amount:
              currency: "USD"
              units: 1
        checks:
          - grpc_status: 7
thresholds:
  - "http_req_failed == 0"
"#,
            proto_path.display(),
            inc_dir.display(),
            proto_path.parent().unwrap().display(),
        ),
    );

    let res = run_cli_async(
        vec![
            "run".into(),
            "--allow-loopback".into(),
            "--output-json".into(),
            report_path.to_str().unwrap().into(),
            spec_path.to_str().unwrap().into(),
        ],
        vec![],
        None,
    )
    .await;
    assert_eq!(res.code, Some(0), "stderr={}", res.stderr);

    let http_reqs = http_cap.lock().await;
    assert!(
        http_reqs
            .iter()
            .any(|r| r.method == "POST" && r.path == "/setup")
    );
    assert!(
        http_reqs
            .iter()
            .any(|r| r.method == "POST" && r.path == "/auth")
    );
    assert!(
        http_reqs
            .iter()
            .any(|r| r.method == "DELETE" && r.path.contains("/teardown?tenant=ten-909")),
        "missing teardown DELETE with extracted tenant_id: {:?}",
        http_reqs
    );

    let g_calls = grpc_cap.lock().await;
    assert!(!g_calls.is_empty());
    assert!(
        g_calls
            .iter()
            .all(|c| c.metadata.get("authorization").map(String::as_str)
                == Some("Bearer jwt_super_secret_306"))
    );

    let report_txt = std::fs::read_to_string(&report_path).unwrap();
    assert!(
        !report_txt.contains("jwt_super_secret_306")
            && !res.stderr.contains("jwt_super_secret_306"),
        "secret jwt leaked!"
    );

    grpc_srv.abort();
    http_srv.abort();
}

#[cfg(feature = "protocols")]
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn t3_07_feeders_sensitive_columns_plus_ws_sse_redactor() {
    let tmp = TempDir::new("t3_07");
    let feeder_csv = tmp.write_file(
        "users.csv",
        "username,secret_tok\nalice,feeder_secret_tok_777\nbob,feeder_secret_tok_888\n",
    );

    let (sse_addr, _cap, sse_srv) = spawn_sse_mock_server(SseMockBehavior::StatusError {
        status: 500,
        body: "echoed feeder_secret_tok_777 feeder_secret_tok_888".into(),
    })
    .await;

    let report_path = tmp.path().join("feeder_redact.json");
    let spec_path = tmp.write_file(
        "feeder_sse_redact.yaml",
        format!(
            r#"
version: "1"
kind: "sse"
target: "http://{sse_addr}"
feeders:
  users:
    path: "{}"
    mode: "shared"
    on_exhausted: "wrap"
    sensitive_columns: ["secret_tok"]
phases:
  - name: "p1"
    executor: "constant-arrival-rate"
    rate: 10
    duration: "200ms"
scenarios:
  - name: "s1"
    steps:
      - sse:
          path: "/stream"
          headers:
            x-user-token: "{{{{users.secret_tok}}}}"
thresholds:
  - "http_req_failed == 0"
"#,
            feeder_csv.display()
        ),
    );

    let res = run_cli_async(
        vec![
            "run".into(),
            "--allow-loopback".into(),
            "--output-json".into(),
            report_path.to_str().unwrap().into(),
            spec_path.to_str().unwrap().into(),
        ],
        vec![],
        Some(tmp.path().to_path_buf()),
    )
    .await;

    assert_eq!(res.code, Some(1), "stderr={}", res.stderr);
    let report_raw = std::fs::read_to_string(&report_path).unwrap();
    for secret in ["feeder_secret_tok_777", "feeder_secret_tok_888"] {
        assert!(
            !report_raw.contains(secret) && !res.stderr.contains(secret),
            "sensitive feeder column `{secret}` leaked! report={report_raw}"
        );
    }

    let smoke = run_cli_async(
        vec![
            "run".into(),
            "--allow-loopback".into(),
            "--smoke".into(),
            spec_path.to_str().unwrap().into(),
        ],
        vec![],
        Some(tmp.path().to_path_buf()),
    )
    .await;
    assert_eq!(smoke.code, Some(1), "smoke stderr={}", smoke.stderr);
    assert!(
        !smoke.stdout.contains("feeder_secret_tok_777")
            && !smoke.stderr.contains("feeder_secret_tok_777"),
        "sensitive feeder column `feeder_secret_tok_777` leaked in smoke trace! stdout={}",
        smoke.stdout
    );
    assert!(
        smoke.stdout.contains("[REDACTED]"),
        "expected [REDACTED] in smoke trace headers/body: {}",
        smoke.stdout
    );

    sse_srv.abort();
}

#[cfg(all(feature = "protocols", feature = "telemetry"))]
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn t3_08_schedule_once_plus_grpc_plus_telemetry_webhook_alert() {
    let tmp = TempDir::new("t3_08");
    let (proto_path, inc_dir, _) = write_orders_proto_tree(tmp.path());
    let (grpc_addr, _pool, _gcap, grpc_srv) =
        spawn_mock_orders_grpc_server(ReflectionMode::None, None).await;
    let (otlp_addr, otlp_reqs, otlp_stop, otlp_srv) =
        spawn_mock_telemetry_collector(TelemetryMockResponse::default()).await;
    let (wh_addr, wh_cap, wh_srv) =
        spawn_mock_http_router(|_req| MockHttpReply::text(200, "alert received")).await;

    let spec_path = tmp.write_file(
        "sched_grpc.yaml",
        format!(
            r#"
version: "1"
kind: "grpc"
target: "http://{grpc_addr}"
grpc:
  proto_files: ["{}"]
  include_paths: ["{}", "{}"]
telemetry:
  otlp:
    endpoint: "http://{otlp_addr}/v1/metrics"
    interval: "5s"
phases:
  - name: "p1"
    executor: "constant-arrival-rate"
    rate: 4
    duration: "200ms"
scenarios:
  - name: "s1"
    steps:
      - grpc:
          method: "orders.v1.OrderService/FailAuth"
          json:
            account_id: "fail-1"
            amount:
              currency: "USD"
              units: 1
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

    let res = run_cli_async(
        vec![
            "schedule".into(),
            "--once".into(),
            "--allow-loopback".into(),
            "--webhook".into(),
            format!("http://{wh_addr}/alert"),
            spec_path.to_str().unwrap().into(),
        ],
        vec![],
        None,
    )
    .await;
    assert_eq!(res.code, Some(1), "stderr={}", res.stderr);
    assert!(
        !otlp_reqs.lock().await.is_empty(),
        "expected OTLP final flush before schedule --once exited"
    );
    assert!(
        !wh_cap.lock().await.is_empty(),
        "expected threshold failure webhook alert to fire"
    );

    let _ = otlp_stop.send(true);
    let _ = otlp_srv.await;
    wh_srv.abort();
    grpc_srv.abort();
}

#[cfg(all(feature = "telemetry", feature = "scripting"))]
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn t3_09_operator_policy_intersection_max_rps_hook_ops_and_telemetry_ssrf_n1() {
    let tmp = TempDir::new("t3_09");
    let (http_addr, http_cap, http_srv) =
        spawn_mock_http_router(|_req| MockHttpReply::text(200, "ok")).await;
    let (otlp_addr, otlp_reqs, otlp_stop, otlp_srv) =
        spawn_mock_telemetry_collector(TelemetryMockResponse::default()).await;

    let policy_path = tmp.write_file(
        "op_policy.yaml",
        r#"
cidrs:
  allow_loopback: true
allow_hosts: ["127.0.0.1"]
max_rps: 50
max_hook_operations: 300
"#,
    );
    let report_path = tmp.path().join("policy_intersect.json");
    let spec_path = tmp.write_file(
        "policy_intersect.yaml",
        format!(
            r#"
version: "1"
kind: "http"
target: "http://{http_addr}"
safety:
  max_rps: 500
  allow_hosts: ["127.0.0.1"]
hooks:
  max_operations: 9000
  before_request:
    script: |
      fn before_request(req) {{
        let x = 0;
        for i in 0..800 {{
          x += i;
        }}
        req
      }}
telemetry:
  otlp:
    endpoint: "http://{otlp_addr}/v1/metrics"
    interval: "50ms"
phases:
  - name: "p1"
    executor: "constant-arrival-rate"
    rate: 150
    duration: "1200ms"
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
            "--policy".into(),
            policy_path.to_str().unwrap().into(),
            "--output-json".into(),
            report_path.to_str().unwrap().into(),
            spec_path.to_str().unwrap().into(),
        ],
        vec![],
        None,
    )
    .await;

    assert_eq!(
        res.code,
        Some(1),
        "expected threshold failure exit 1, stderr={}",
        res.stderr
    );
    // 800-iter loop hits policy-clamped max_hook_operations == 300 -> OperationsLimitExceeded { limit: 300 }
    let report: serde_json::Value =
        serde_json::from_str(&std::fs::read_to_string(&report_path).unwrap()).unwrap();
    assert!(
        report["errors"].to_string().contains("300"),
        "expected clamped limit 300 in errors: {}",
        report["errors"]
    );
    // Rate 150 over 1200ms exceeds policy-clamped max_rps == 50 (initial burst 50) -> policy_throttled_total > 0
    assert!(
        report["generator_health"]["policy_throttled_total"]
            .as_u64()
            .unwrap_or(0)
            > 0,
        "expected policy max_rps=50 clamping to throttle 150 rps over 1.2s: {}",
        report["generator_health"]
    );
    // And telemetry was permitted by operator_policy (not blocked)
    assert!(!otlp_reqs.lock().await.is_empty());
    let _ = http_cap;

    let _ = otlp_stop.send(true);
    let _ = otlp_srv.await;
    http_srv.abort();
}

#[cfg(all(feature = "mcp", feature = "protocols"))]
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn t3_10_mcp_plus_grpc_descriptor_set_workspace_jail_and_redactor() {
    let tmp = TempDir::new("t3_10");
    let (_, _, pool) = write_orders_proto_tree(tmp.path());
    tmp.write_file("protos/svc.binpb", pool.encode_to_vec());

    let (grpc_addr, _p, _cap, grpc_srv) =
        spawn_mock_orders_grpc_server(ReflectionMode::None, Some("mcp_api_key_secret_310".into()))
            .await;

    let mut client = McpStdioClient::spawn(
        &[
            "--workspace-root",
            tmp.path().to_str().unwrap(),
            "--allow-loopback",
            "--env-allow",
            "API_KEY",
        ],
        &[("API_KEY", "mcp_api_key_secret_310")],
        None,
    );

    let spec = format!(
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
    duration: "200ms"
scenarios:
  - name: "s1"
    steps:
      - grpc:
          method: "orders.v1.OrderService/FailAuth"
          metadata:
            x-api-key: "${{API_KEY}}"
          json:
            account_id: "fail-mcp"
            amount:
              currency: "USD"
              units: 1
"#
    );

    let val = client
        .call_tool("validate_spec", serde_json::json!({ "spec_yaml": spec }))
        .unwrap();
    assert_eq!(val["valid"], true, "val={val}");

    let run = client
        .call_tool("run_test", serde_json::json!({ "spec_yaml": spec }))
        .unwrap();
    let run_id = run["run_id"].as_str().unwrap().to_string();

    let deadline = tokio::time::Instant::now() + std::time::Duration::from_secs(10);
    let results = loop {
        tokio::time::sleep(std::time::Duration::from_millis(50)).await;
        let r = client
            .call_tool("get_results", serde_json::json!({ "run_id": run_id }))
            .unwrap();
        if r["status"] != "running" {
            break r;
        }
        assert!(
            tokio::time::Instant::now() < deadline,
            "timeout waiting for t3_10 MCP run: last={r}"
        );
    };
    assert_eq!(results["status"], "completed", "results={results}");
    let res_text = results.to_string();
    assert!(
        !res_text.contains("mcp_api_key_secret_310"),
        "API_KEY leaked in MCP get_results! {res_text}"
    );
    assert!(
        res_text.contains("[REDACTED]") && res_text.contains("<untrusted_response_body"),
        "expected redacted untrusted_response_body framing in MCP results: {res_text}"
    );

    grpc_srv.abort();
}

#[cfg(all(feature = "cluster", feature = "protocols"))]
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn t3_11_cluster_plus_grpc_proto_bundle_and_secret_set() {
    let tmp = TempDir::new("t3_11");
    let coord_ws = tmp.path().join("coord_ws");
    let w1_dir = tmp.path().join("worker1_empty");
    let w2_dir = tmp.path().join("worker2_empty");
    std::fs::create_dir_all(&coord_ws).unwrap();
    std::fs::create_dir_all(&w1_dir).unwrap();
    std::fs::create_dir_all(&w2_dir).unwrap();

    // `.proto` files exist ONLY in `coord_ws`; worker directories have zero `.proto` files.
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
    assert_eq!(certs_out.code, Some(0), "certs stderr={}", certs_out.stderr);

    let (http_addr, _http_cap, http_srv) = spawn_mock_http_router(|req| {
        if req.path == "/auth" {
            MockHttpReply::json(200, serde_json::json!({ "jwt": "cluster_jwt_secret_311" }))
        } else {
            MockHttpReply::text(404, "not found")
        }
    })
    .await;

    let (grpc_addr, _p, grpc_cap, grpc_srv) =
        spawn_mock_orders_grpc_server(ReflectionMode::None, Some("cluster_jwt_secret_311".into()))
            .await;

    let spec_path = coord_ws.join("cluster_grpc.yaml");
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
  reflection: false
auth:
  refresh_interval: "60s"
  step:
    post: "http://{http_addr}/auth"
    extract:
      jwt:
        path: "$.jwt"
        secret: true
phases:
  - name: "p1"
    executor: "constant-arrival-rate"
    rate: 6
    duration: "500ms"
scenarios:
  - name: "s1"
    steps:
      - name: "ok_order"
        grpc:
          method: "orders.v1.OrderService/CreateOrder"
          metadata:
            authorization: "Bearer {{{{jwt}}}}"
          json:
            account_id: "ord-bundle"
            amount:
              currency: "USD"
              units: 50
        checks:
          - grpc_status: 0
      - name: "fail_echo"
        grpc:
          method: "orders.v1.OrderService/FailAuth"
          metadata:
            authorization: "Bearer {{{{jwt}}}}"
          json:
            account_id: "fail-bundle"
            amount:
              currency: "USD"
              units: 1
        checks:
          - grpc_status: 0
thresholds:
  - "http_req_failed == 0"
"#
        ),
    )
    .unwrap();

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
            "tok-t3-11",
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
    let connect_url = format!("https://{coord_addr}");

    let mut w1 = ClusterProc::spawn(
        &[
            "worker",
            "--connect",
            &connect_url,
            "--ca",
            certs.join("ca.crt").to_str().unwrap(),
            "--cert",
            certs.join("w1.crt").to_str().unwrap(),
            "--key",
            certs.join("w1.key").to_str().unwrap(),
            "--token",
            "tok-t3-11",
            "--worker-id",
            "w1",
            "--allow-loopback",
        ],
        &[],
        Some(&w1_dir),
    );
    let mut w2 = ClusterProc::spawn(
        &[
            "worker",
            "--connect",
            &connect_url,
            "--ca",
            certs.join("ca.crt").to_str().unwrap(),
            "--cert",
            certs.join("w2.crt").to_str().unwrap(),
            "--key",
            certs.join("w2.key").to_str().unwrap(),
            "--token",
            "tok-t3-11",
            "--worker-id",
            "w2",
            "--allow-loopback",
        ],
        &[],
        Some(&w2_dir),
    );

    let coord_exit = coord
        .wait_for_exit(std::time::Duration::from_secs(10))
        .await;
    assert_eq!(
        coord_exit.code,
        Some(0),
        "coordinator failed: stdout={}, stderr={}",
        coord_exit.stdout,
        coord_exit.stderr
    );
    let w1_exit = w1.wait_for_exit(std::time::Duration::from_secs(5)).await;
    let w2_exit = w2.wait_for_exit(std::time::Duration::from_secs(5)).await;
    assert_eq!(w1_exit.code, Some(0), "w1 stderr={}", w1_exit.stderr);
    assert_eq!(w2_exit.code, Some(0), "w2 stderr={}", w2_exit.stderr);

    // Server-side verification: workers decoded ProtoBundle and attached SecretSet jwt.
    let calls = grpc_cap.lock().await;
    assert!(!calls.is_empty(), "mock gRPC server received zero calls");
    assert!(calls.iter().any(|c| c.method == "CreateOrder"));
    assert!(calls.iter().any(|c| c.method == "FailAuth"));
    assert!(
        calls
            .iter()
            .all(|c| c.metadata.get("authorization").map(String::as_str)
                == Some("Bearer cluster_jwt_secret_311")),
        "workers must receive SecretSet jwt over mTLS and send Bearer header: {:?}",
        calls
    );

    for src in [
        &coord_exit.stdout,
        &coord_exit.stderr,
        &w1_exit.stdout,
        &w1_exit.stderr,
        &w2_exit.stdout,
        &w2_exit.stderr,
    ] {
        assert!(
            !src.contains("cluster_jwt_secret_311"),
            "SecretSet jwt leaked in cluster output: {src}"
        );
    }

    grpc_srv.abort();
    http_srv.abort();
}

#[cfg(all(
    not(feature = "protocols"),
    not(feature = "http3"),
    not(feature = "telemetry"),
    not(feature = "scripting")
))]
#[test]
fn t3_12_slim_binary_schedule_validate_dry_run_across_gated_features() {
    let tmp = TempDir::new("t3_12");
    tmp.write_file(
        "svc.proto",
        "syntax = \"proto3\"; package p; message M {} service S { rpc C(M) returns (M); }",
    );

    let specs = [
        (
            "grpc.yaml",
            "protocols",
            r#"
version: "1"
kind: "grpc"
target: "http://api.example.com:50051"
grpc:
  proto_files: ["svc.proto"]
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
        ),
        (
            "ws.yaml",
            "protocols",
            r#"
version: "1"
kind: "ws"
target: "wss://api.example.com"
phases:
  - name: "p1"
    executor: "constant-arrival-rate"
    rate: 1
    duration: "1s"
scenarios:
  - name: "s1"
    steps:
      - ws:
          path: "/ws"
"#,
        ),
        (
            "sse.yaml",
            "protocols",
            r#"
version: "1"
kind: "sse"
target: "https://api.example.com"
phases:
  - name: "p1"
    executor: "constant-arrival-rate"
    rate: 1
    duration: "1s"
scenarios:
  - name: "s1"
    steps:
      - sse:
          path: "/sse"
"#,
        ),
        (
            "http3.yaml",
            "http3",
            r#"
version: "1"
kind: "http3"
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
"#,
        ),
        (
            "telemetry.yaml",
            "telemetry",
            r#"
version: "1"
kind: "http"
target: "https://api.example.com"
telemetry:
  otlp:
    endpoint: "https://otel.example.com/v1/metrics"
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
        ),
        (
            "hooks.yaml",
            "scripting",
            r#"
version: "1"
kind: "http"
target: "https://api.example.com"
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
"#,
        ),
    ];

    for (name, feat, yaml) in specs {
        let p = tmp.write_file(name, yaml);
        let p_str = p.to_str().unwrap();

        for args in [
            vec!["validate", p_str],
            vec!["run", "--dry-run", p_str],
            vec!["schedule", "--once", p_str],
        ] {
            let res = run_cli(&args, &[], Some(tmp.path()));
            assert_eq!(
                res.code,
                Some(3),
                "{name} `{}` expected exit 3, got {:?}: stderr={}",
                args.join(" "),
                res.code,
                res.stderr
            );
            assert!(
                res.stderr.contains(feat),
                "{name} `{}` stderr missing feature `{feat}`: {}",
                args.join(" "),
                res.stderr
            );
        }
    }
}

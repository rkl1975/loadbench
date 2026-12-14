use super::super::harness::*;

// ============================================================================
// Tier 2 — Area 3: gRPC Protocol Dispatch (5 tests)
// ============================================================================

#[cfg(feature = "protocols")]
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn t2_a3_01_grpc_ssrf_blocks_loopback_metadata_mapped_v6() {
    let tmp = TempDir::new("t2_a3_01");
    let (proto_path, inc_dir, _) = write_orders_proto_tree(tmp.path());
    let (grpc_addr, _pool, captured, grpc_srv) =
        spawn_mock_orders_grpc_server(ReflectionMode::None, None).await;

    let blocked_targets = [
        format!("http://{grpc_addr}"),
        "http://169.254.169.254:443".to_string(),
        "http://[::ffff:127.0.0.1]:443".to_string(),
    ];

    for (idx, target) in blocked_targets.iter().enumerate() {
        let report_path = tmp.path().join(format!("report_{idx}.json"));
        let spec_path = tmp.write_file(
            &format!("ssrf_{idx}.yaml"),
            format!(
                r#"
version: "1"
kind: "grpc"
target: "{target}"
grpc:
  proto_files: ["{}"]
  include_paths: ["{}", "{}"]
phases:
  - name: "p1"
    executor: "constant-arrival-rate"
    rate: 2
    duration: "150ms"
timeouts:
  connect: "100ms"
  request: "100ms"
scenarios:
  - name: "s1"
    steps:
      - grpc:
          method: "orders.v1.OrderService/CreateOrder"
          json:
            account_id: "ord-ssrf"
            amount: {{ currency: "USD", units: 100 }}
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
                "--output-json".into(),
                report_path.to_string_lossy().into(),
                spec_path.to_string_lossy().into(),
            ],
            vec![],
            None,
        )
        .await;
        assert_ne!(
            res.code,
            Some(0),
            "SSRF target {target} unexpectedly exited 0: {}",
            res.stdout
        );
        if report_path.exists() {
            let report: serde_json::Value =
                serde_json::from_str(&std::fs::read_to_string(&report_path).unwrap()).unwrap();
            let total = report["summary"]["http_reqs_total"].as_u64().unwrap_or(0);
            let failed = report["summary"]["http_req_failed"].as_u64().unwrap_or(0);
            assert!(total > 0 && failed == total, "report={report}");
        }
    }

    assert!(
        captured.lock().await.is_empty(),
        "SSRF leaked a connection to loopback gRPC server!"
    );
    grpc_srv.abort();
}

#[cfg(feature = "protocols")]
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn t2_a3_02_grpc_non_ok_status_check_pass_vs_fail() {
    let tmp = TempDir::new("t2_a3_02");
    let (proto_path, inc_dir, _) = write_orders_proto_tree(tmp.path());
    let (grpc_addr, _pool, _captured, grpc_srv) =
        spawn_mock_orders_grpc_server(ReflectionMode::None, None).await;

    // Test A: server returns PERMISSION_DENIED (7) on account_id starting with "deny-", check expects 7 -> exit 0
    let spec_pass = tmp.write_file(
        "grpc_check_pass.yaml",
        format!(
            r#"
version: "1"
kind: "grpc"
target: "http://{grpc_addr}"
grpc:
  proto_files: ["{}"]
  include_paths: ["{}", "{}"]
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
          json:
            account_id: "deny-42"
            amount: {{ currency: "USD", units: 10 }}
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
    let res_pass = run_cli_async(
        vec![
            "run".into(),
            "--allow-loopback".into(),
            spec_pass.to_str().unwrap().into(),
        ],
        vec![],
        None,
    )
    .await;
    assert_eq!(
        res_pass.code,
        Some(0),
        "stdout={}, stderr={}",
        res_pass.stdout,
        res_pass.stderr
    );

    // Test B: server returns PERMISSION_DENIED (7), check expects OK (0) -> threshold fails (exit 1)
    let report_fail_path = tmp.path().join("fail_report.json");
    let spec_fail = tmp.write_file(
        "grpc_check_fail.yaml",
        format!(
            r#"
version: "1"
kind: "grpc"
target: "http://{grpc_addr}"
grpc:
  proto_files: ["{}"]
  include_paths: ["{}", "{}"]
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
          json:
            account_id: "deny-42"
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
    let res_fail = run_cli_async(
        vec![
            "run".into(),
            "--allow-loopback".into(),
            "--output-json".into(),
            report_fail_path.to_str().unwrap().into(),
            spec_fail.to_str().unwrap().into(),
        ],
        vec![],
        None,
    )
    .await;
    assert_eq!(
        res_fail.code,
        Some(1),
        "stdout={}, stderr={}",
        res_fail.stdout,
        res_fail.stderr
    );
    let report: serde_json::Value =
        serde_json::from_str(&std::fs::read_to_string(&report_fail_path).unwrap()).unwrap();
    assert!(report["summary"]["http_req_failed"].as_u64().unwrap() > 0);
    assert!(!report["errors"].as_array().unwrap().is_empty());

    grpc_srv.abort();
}

#[cfg(feature = "protocols")]
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn t2_a3_03_grpc_unknown_service_method_and_invalid_json() {
    let tmp = TempDir::new("t2_a3_03");
    let (proto_path, inc_dir, _) = write_orders_proto_tree(tmp.path());
    let (grpc_addr, _pool, _captured, grpc_srv) =
        spawn_mock_orders_grpc_server(ReflectionMode::None, None).await;

    let unknown_method = tmp.write_file(
        "unknown_method.yaml",
        format!(
            r#"
version: "1"
kind: "grpc"
target: "http://{grpc_addr}"
grpc:
  proto_files: ["{}"]
  include_paths: ["{}", "{}"]
phases:
  - name: "p1"
    executor: "constant-arrival-rate"
    rate: 1
    duration: "100ms"
scenarios:
  - name: "s1"
    steps:
      - grpc:
          method: "orders.v1.OrderService/DoesNotExist"
          json: {{}}
thresholds:
  - "http_req_failed == 0"
"#,
            proto_path.display(),
            inc_dir.display(),
            proto_path.parent().unwrap().display(),
        ),
    );
    let r1 = run_cli_async(
        vec![
            "run".into(),
            "--allow-loopback".into(),
            unknown_method.to_str().unwrap().into(),
        ],
        vec![],
        None,
    )
    .await;
    assert_eq!(
        r1.code,
        Some(3),
        "expected startup config/proto exit 3 on unknown gRPC method, got {:?}: stdout={}, stderr={}",
        r1.code,
        r1.stdout,
        r1.stderr
    );
    assert!(
        r1.stderr.contains("DoesNotExist") || r1.stderr.contains("not found"),
        "expected unknown method name in stderr: {}",
        r1.stderr
    );

    let bad_json_type = tmp.write_file(
        "bad_json_type.yaml",
        format!(
            r#"
version: "1"
kind: "grpc"
target: "http://{grpc_addr}"
grpc:
  proto_files: ["{}"]
  include_paths: ["{}", "{}"]
phases:
  - name: "p1"
    executor: "constant-arrival-rate"
    rate: 1
    duration: "100ms"
scenarios:
  - name: "s1"
    steps:
      - grpc:
          method: "orders.v1.OrderService/CreateOrder"
          json:
            account_id: 123
            amount: "not-an-object"
thresholds:
  - "http_req_failed == 0"
"#,
            proto_path.display(),
            inc_dir.display(),
            proto_path.parent().unwrap().display(),
        ),
    );
    let bad_json_rep = tmp.path().join("bad_json_type_report.json");
    let r2 = run_cli_async(
        vec![
            "run".into(),
            "--allow-loopback".into(),
            "--output-json".into(),
            bad_json_rep.to_str().unwrap().into(),
            bad_json_type.to_str().unwrap().into(),
        ],
        vec![],
        None,
    )
    .await;
    assert_eq!(
        r2.code,
        Some(1),
        "expected threshold failure exit 1 on protobuf JSON mismatch, got {:?}: stderr={}",
        r2.code,
        r2.stderr
    );
    let r2_report: serde_json::Value =
        serde_json::from_str(&std::fs::read_to_string(&bad_json_rep).unwrap()).unwrap();
    let r2_errors = r2_report["errors"].to_string();
    assert!(
        r2_errors.contains("JSON payload does not match message")
            || r2_errors.contains("CreateOrderRequest")
            || r2_errors.contains("protobuf"),
        "expected protobuf JSON conversion error in report[errors]: {r2_errors}"
    );

    grpc_srv.abort();
}

#[cfg(feature = "protocols")]
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn t2_a3_04_grpc_reflection_unavailable_and_v1alpha_fallback() {
    let tmp = TempDir::new("t2_a3_04");

    // Part 1: Server without reflection -> reflection: true fails startup cleanly with exit 3
    let (no_refl_addr, _p1, _c1, no_refl_srv) =
        spawn_mock_orders_grpc_server(ReflectionMode::None, None).await;
    let spec_no_refl = tmp.write_file(
        "no_refl.yaml",
        format!(
            r#"
version: "1"
kind: "grpc"
target: "http://{no_refl_addr}"
grpc:
  reflection: true
phases:
  - name: "p1"
    executor: "constant-arrival-rate"
    rate: 2
    duration: "100ms"
scenarios:
  - name: "s1"
    steps:
      - grpc:
          method: "orders.v1.OrderService/CreateOrder"
          json:
            account_id: "ord-1"
            amount: {{ currency: "USD", units: 10 }}
"#,
        ),
    );
    let r_fail = run_cli_async(
        vec![
            "run".into(),
            "--allow-loopback".into(),
            spec_no_refl.to_str().unwrap().into(),
        ],
        vec![],
        None,
    )
    .await;
    assert_eq!(
        r_fail.code,
        Some(4),
        "expected protocol/runtime failure exit 4 when reflection unavailable: stdout={}, stderr={}",
        r_fail.stdout,
        r_fail.stderr
    );
    assert!(
        !r_fail.stderr.trim().is_empty(),
        "expected non-empty stderr when reflection unavailable; stdout={}",
        r_fail.stdout
    );
    assert!(
        r_fail.stderr.contains("gRPC")
            && (r_fail.stderr.contains("status 12")
                || r_fail.stderr.contains("status 1")
                || r_fail.stderr.contains("canceled")
                || r_fail.stderr.contains("unimplemented")
                || r_fail.stderr.contains("reflection")),
        "expected gRPC reflection failure detail in stderr, got: {}",
        r_fail.stderr
    );
    no_refl_srv.abort();

    // Part 2: Server with v1alpha-only reflection -> succeeds via fallback
    let (v1alpha_addr, _p2, c2, v1alpha_srv) =
        spawn_mock_orders_grpc_server(ReflectionMode::V1Alpha, None).await;
    let spec_v1alpha = tmp.write_file(
        "v1alpha_refl.yaml",
        format!(
            r#"
version: "1"
kind: "grpc"
target: "http://{v1alpha_addr}"
grpc:
  reflection: true
phases:
  - name: "p1"
    executor: "constant-arrival-rate"
    rate: 2
    duration: "200ms"
scenarios:
  - name: "s1"
    steps:
      - grpc:
          method: "orders.v1.OrderService/CreateOrder"
          json:
            account_id: "ord-alpha"
            amount: {{ currency: "USD", units: 25 }}
        checks:
          - grpc_status: 0
"#,
        ),
    );
    let r_ok = run_cli_async(
        vec![
            "run".into(),
            "--allow-loopback".into(),
            spec_v1alpha.to_str().unwrap().into(),
        ],
        vec![],
        None,
    )
    .await;
    assert_eq!(
        r_ok.code,
        Some(0),
        "v1alpha fallback failed: stdout={}, stderr={}",
        r_ok.stdout,
        r_ok.stderr
    );
    assert!(!c2.lock().await.is_empty());
    v1alpha_srv.abort();
}

#[cfg(feature = "protocols")]
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn t2_a3_05_grpc_single_rps_gate_not_double_consumed() {
    let tmp = TempDir::new("t2_a3_05");
    let (proto_path, inc_dir, _) = write_orders_proto_tree(tmp.path());
    let (grpc_addr, _pool, captured, grpc_srv) =
        spawn_mock_orders_grpc_server(ReflectionMode::None, None).await;

    let report_path = tmp.path().join("rps_report.json");
    let spec_path = tmp.write_file(
        "single_rps.yaml",
        format!(
            r#"
version: "1"
kind: "grpc"
target: "http://{grpc_addr}"
grpc:
  proto_files: ["{}"]
  include_paths: ["{}", "{}"]
safety:
  max_rps: 10
phases:
  - name: "p1"
    executor: "constant-arrival-rate"
    rate: 10
    duration: "2s"
scenarios:
  - name: "s1"
    steps:
      - grpc:
          method: "orders.v1.OrderService/CreateOrder"
          json:
            account_id: "ord-rps"
            amount: {{ currency: "USD", units: 1 }}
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

    let report: serde_json::Value =
        serde_json::from_str(&std::fs::read_to_string(&report_path).unwrap()).unwrap();
    assert_eq!(
        report["generator_health"]["policy_throttled_total"], 0,
        "unexpected throttling in single RPS gate: {report}"
    );
    let count = captured.lock().await.len();
    // Over 2s at 10 rps (20 requests vs initial 10 burst + 20 refilled = 30 tokens):
    // single gate consumes 20 <= 30 (0 throttled); double consumption needs 40 > 30 (throttled).
    assert!(
        (18..=22).contains(&count),
        "expected ~20 requests (single RPS gate, not double-consumed), got {count}"
    );
    grpc_srv.abort();
}

// ============================================================================
// Tier 2 — Area 4: WebSocket Protocol Dispatch (5 tests)
// ============================================================================

#[cfg(feature = "protocols")]
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn t2_a4_01_ws_ssrf_blocks_loopback_private_metadata() {
    let tmp = TempDir::new("t2_a4_01");
    let (ws_addr, conn_count, _captured, ws_srv) = spawn_ws_echo_server(None).await;

    let blocked = [
        format!("ws://{ws_addr}"),
        "ws://10.0.0.1:8080".to_string(),
        "ws://169.254.169.254:80".to_string(),
        "ws://[::ffff:169.254.169.254]:80".to_string(),
    ];

    for (i, target) in blocked.iter().enumerate() {
        let report_path = tmp.path().join(format!("ws_ssrf_{i}.json"));
        let spec_path = tmp.write_file(
            &format!("ws_ssrf_{i}.yaml"),
            format!(
                r#"
version: "1"
kind: "ws"
target: "{target}"
timeouts:
  connect: "100ms"
  request: "100ms"
phases:
  - name: "p1"
    executor: "constant-arrival-rate"
    rate: 2
    duration: "150ms"
scenarios:
  - name: "s1"
    steps:
      - ws:
          path: "/ws"
          send_text: "ping"
thresholds:
  - "http_req_failed == 0"
"#
            ),
        );
        let res = run_cli_async(
            vec![
                "run".into(),
                "--output-json".into(),
                report_path.to_str().unwrap().into(),
                spec_path.to_str().unwrap().into(),
            ],
            vec![],
            None,
        )
        .await;
        assert_ne!(res.code, Some(0), "WS SSRF {target} exited 0");
        if report_path.exists() {
            let report: serde_json::Value =
                serde_json::from_str(&std::fs::read_to_string(&report_path).unwrap()).unwrap();
            assert!(report["summary"]["http_req_failed"].as_u64().unwrap() > 0);
        }
    }

    assert_eq!(
        conn_count.load(std::sync::atomic::Ordering::SeqCst),
        0,
        "WS SSRF leaked TCP connection to loopback server"
    );
    ws_srv.abort();
}

#[cfg(feature = "protocols")]
#[test]
fn t2_a4_02_ws_invalid_send_binary_base64() {
    let tmp = TempDir::new("t2_a4_02");
    let spec_path = tmp.write_file(
        "bad_b64.yaml",
        r#"
version: "1"
kind: "ws"
target: "wss://ws.example.com"
phases:
  - name: "p1"
    executor: "constant-arrival-rate"
    rate: 1
    duration: "1s"
scenarios:
  - name: "s1"
    steps:
      - ws:
          path: "/bin"
          send_binary_base64: "!!!not-base64!!!"
"#,
    );

    let r1 = run_cli(&["validate", spec_path.to_str().unwrap()], &[], None);
    assert_eq!(r1.code, Some(3), "stderr={}", r1.stderr);

    let r2 = run_cli(&["run", spec_path.to_str().unwrap()], &[], None);
    assert_eq!(r2.code, Some(3), "stderr={}", r2.stderr);
}

#[cfg(feature = "protocols")]
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn t2_a4_03_ws_upgrade_rejected_with_http_status() {
    let tmp = TempDir::new("t2_a4_03");
    let (reject_addr, reject_srv) = spawn_ws_reject_server("403 Forbidden").await;

    let spec_path = tmp.write_file(
        "ws_403.yaml",
        format!(
            r#"
version: "1"
kind: "ws"
target: "ws://{reject_addr}"
phases:
  - name: "p1"
    executor: "constant-arrival-rate"
    rate: 1
    duration: "200ms"
scenarios:
  - name: "s1"
    steps:
      - ws:
          path: "/ws"
          send_text: "hello"
"#
        ),
    );

    let smoke = run_cli_async(
        vec![
            "run".into(),
            "--allow-loopback".into(),
            "--smoke".into(),
            spec_path.to_str().unwrap().into(),
        ],
        vec![],
        None,
    )
    .await;
    assert_eq!(smoke.code, Some(1), "stdout={}", smoke.stdout);
    let trace: serde_json::Value = serde_json::from_str(&smoke.stdout).expect("SmokeTrace JSON");
    assert_eq!(trace["passed"], false);

    reject_srv.abort();
}

#[cfg(feature = "protocols")]
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn t2_a4_04_ws_abrupt_close_mid_frame_or_timeout() {
    let tmp = TempDir::new("t2_a4_04");
    // Server echoes 1 frame then drops connection abruptly before frame 2 arrives.
    let (ws_addr, _conn_count, _captured, ws_srv) = spawn_ws_echo_server(Some(1)).await;

    let report_path = tmp.path().join("ws_drop.json");
    let spec_path = tmp.write_file(
        "ws_drop.yaml",
        format!(
            r#"
version: "1"
kind: "ws"
target: "ws://{ws_addr}"
timeouts:
  request: "100ms"
phases:
  - name: "p1"
    executor: "constant-arrival-rate"
    rate: 2
    duration: "200ms"
scenarios:
  - name: "s1"
    steps:
      - ws:
          path: "/ws"
          send_text: "msg"
          frames: 2
          ping_interval: "50ms"
thresholds:
  - "http_req_failed == 0"
"#
        ),
    );

    let res = tokio::time::timeout(
        std::time::Duration::from_secs(10),
        run_cli_async(
            vec![
                "run".into(),
                "--allow-loopback".into(),
                "--output-json".into(),
                report_path.to_str().unwrap().into(),
                spec_path.to_str().unwrap().into(),
            ],
            vec![],
            None,
        ),
    )
    .await
    .expect("WS abrupt close did not hang");

    assert_eq!(
        res.code,
        Some(1),
        "stdout={}, stderr={}",
        res.stdout,
        res.stderr
    );
    let report: serde_json::Value =
        serde_json::from_str(&std::fs::read_to_string(&report_path).unwrap()).unwrap();
    assert!(report["summary"]["http_req_failed"].as_u64().unwrap() > 0);
    ws_srv.abort();
}

#[cfg(feature = "protocols")]
#[test]
fn t2_a4_05_ws_label_cardinality_cap_accounts_for_2x_multiplier() {
    use std::fmt::Write as _;

    // DEFAULT_MAX_LABEL_CARDINALITY is 4_096 (STATUS_CLASS_COUNT = 6).
    // 342 distinct named steps * 6 * 2x (step + step:ping) = 4_104 > 4_096 (1x = 2_052 <= 4_096).
    let tmp = TempDir::new("t2_a4_05");
    let mut steps = String::new();
    for i in 0..342 {
        let _ = writeln!(
            steps,
            "      - name: \"ws_step_{i}\"\n        ws:\n          path: \"/ws/{i}\""
        );
    }

    let yaml = format!(
        r#"
version: "1"
kind: "ws"
target: "wss://ws.example.com"
phases:
  - name: "p1"
    executor: "constant-arrival-rate"
    rate: 1
    duration: "1s"
scenarios:
  - name: "s1"
    steps:
{steps}
"#
    );
    let spec_path = tmp.write_file("ws_card.yaml", yaml);
    let res = run_cli(&["validate", spec_path.to_str().unwrap()], &[], None);
    assert_eq!(
        res.code,
        Some(3),
        "expected CardinalityError exit 3 for 342 WS steps (2x = 4104 > 4096): stdout={}, stderr={}",
        res.stdout,
        res.stderr
    );
}

// ============================================================================
// Tier 2 — Area 5: SSE Protocol Dispatch (5 tests)
// ============================================================================

#[cfg(feature = "protocols")]
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn t2_a5_01_sse_min_and_max_events_violation() {
    let tmp = TempDir::new("t2_a5_01");

    // Part A: Server sends 2 events, spec checks min_events: 3 -> check failure -> exit 1
    let (addr_a, _cap_a, srv_a) = spawn_sse_mock_server(SseMockBehavior::Events {
        count: 2,
        ttfe_delay: std::time::Duration::from_millis(2),
        inter_delay: std::time::Duration::from_millis(2),
        payload_prefix: "a".into(),
    })
    .await;
    let rep_a = tmp.path().join("rep_a.json");
    let spec_a = tmp.write_file(
        "sse_min_fail.yaml",
        format!(
            r#"
version: "1"
kind: "sse"
target: "http://{addr_a}"
phases:
  - name: "p1"
    executor: "constant-arrival-rate"
    rate: 2
    duration: "200ms"
scenarios:
  - name: "s1"
    steps:
      - sse:
          path: "/events"
        checks:
          - min_events: 3
thresholds:
  - "http_req_failed == 0"
"#
        ),
    );
    let r_a = run_cli_async(
        vec![
            "run".into(),
            "--allow-loopback".into(),
            "--output-json".into(),
            rep_a.to_str().unwrap().into(),
            spec_a.to_str().unwrap().into(),
        ],
        vec![],
        None,
    )
    .await;
    assert_eq!(r_a.code, Some(1), "stderr={}", r_a.stderr);
    let json_a: serde_json::Value =
        serde_json::from_str(&std::fs::read_to_string(&rep_a).unwrap()).unwrap();
    assert!(json_a["summary"]["http_req_failed"].as_u64().unwrap() > 0);
    assert!(!json_a["errors"].as_array().unwrap().is_empty());
    srv_a.abort();

    // Part B: Server sends 5 events, sse.max_events unset, check max_events: 3 -> check failure -> exit 1
    let (addr_b, _cap_b, srv_b) = spawn_sse_mock_server(SseMockBehavior::Events {
        count: 5,
        ttfe_delay: std::time::Duration::from_millis(2),
        inter_delay: std::time::Duration::from_millis(2),
        payload_prefix: "b".into(),
    })
    .await;
    let rep_b = tmp.path().join("rep_b.json");
    let spec_b = tmp.write_file(
        "sse_max_fail.yaml",
        format!(
            r#"
version: "1"
kind: "sse"
target: "http://{addr_b}"
phases:
  - name: "p1"
    executor: "constant-arrival-rate"
    rate: 2
    duration: "200ms"
scenarios:
  - name: "s1"
    steps:
      - sse:
          path: "/events"
        checks:
          - max_events: 3
thresholds:
  - "http_req_failed == 0"
"#
        ),
    );
    let r_b = run_cli_async(
        vec![
            "run".into(),
            "--allow-loopback".into(),
            "--output-json".into(),
            rep_b.to_str().unwrap().into(),
            spec_b.to_str().unwrap().into(),
        ],
        vec![],
        None,
    )
    .await;
    assert_eq!(r_b.code, Some(1), "stderr={}", r_b.stderr);
    let json_b: serde_json::Value =
        serde_json::from_str(&std::fs::read_to_string(&rep_b).unwrap()).unwrap();
    assert!(json_b["summary"]["http_req_failed"].as_u64().unwrap() > 0);
    assert!(!json_b["errors"].as_array().unwrap().is_empty());
    srv_b.abort();
}

#[cfg(feature = "protocols")]
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn t2_a5_02_sse_non_2xx_http_status() {
    let tmp = TempDir::new("t2_a5_02");
    let (addr, _cap, srv) = spawn_sse_mock_server(SseMockBehavior::StatusError {
        status: 503,
        body: "service overloaded".into(),
    })
    .await;

    let spec_path = tmp.write_file(
        "sse_503.yaml",
        format!(
            r#"
version: "1"
kind: "sse"
target: "http://{addr}"
phases:
  - name: "p1"
    executor: "constant-arrival-rate"
    rate: 1
    duration: "100ms"
scenarios:
  - name: "s1"
    steps:
      - sse:
          path: "/stream"
"#
        ),
    );

    let smoke = run_cli_async(
        vec![
            "run".into(),
            "--allow-loopback".into(),
            "--smoke".into(),
            spec_path.to_str().unwrap().into(),
        ],
        vec![],
        None,
    )
    .await;
    assert_eq!(smoke.code, Some(1), "stdout={}", smoke.stdout);
    let trace: serde_json::Value = serde_json::from_str(&smoke.stdout).expect("SmokeTrace JSON");
    assert_eq!(trace["passed"], false);
    assert_eq!(trace["steps"][0]["status"], 503);

    srv.abort();
}

#[cfg(feature = "protocols")]
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn t2_a5_03_sse_truncated_stream_timeout() {
    let tmp = TempDir::new("t2_a5_03");
    let (addr, _cap, srv) = spawn_sse_mock_server(SseMockBehavior::TruncatedHang {
        partial_chunk: "data: half".into(),
    })
    .await;

    let rep = tmp.path().join("sse_timeout.json");
    let spec_path = tmp.write_file(
        "sse_timeout.yaml",
        format!(
            r#"
version: "1"
kind: "sse"
target: "http://{addr}"
timeouts:
  request: "100ms"
phases:
  - name: "p1"
    executor: "constant-arrival-rate"
    rate: 2
    duration: "250ms"
scenarios:
  - name: "s1"
    steps:
      - sse:
          path: "/stream"
thresholds:
  - "http_req_failed == 0"
"#
        ),
    );

    let res = tokio::time::timeout(
        std::time::Duration::from_secs(10),
        run_cli_async(
            vec![
                "run".into(),
                "--allow-loopback".into(),
                "--output-json".into(),
                rep.to_str().unwrap().into(),
                spec_path.to_str().unwrap().into(),
            ],
            vec![],
            None,
        ),
    )
    .await
    .expect("SSE truncated hang timed out properly");

    assert_eq!(res.code, Some(1), "stderr={}", res.stderr);
    let json: serde_json::Value =
        serde_json::from_str(&std::fs::read_to_string(&rep).unwrap()).unwrap();
    assert!(json["summary"]["http_req_failed"].as_u64().unwrap() > 0);
    srv.abort();
}

#[cfg(feature = "protocols")]
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn t2_a5_04_sse_ssrf_blocks_metadata_and_private_cidrs() {
    let tmp = TempDir::new("t2_a5_04");
    let (addr, cap, srv) = spawn_sse_mock_server(SseMockBehavior::Events {
        count: 1,
        ttfe_delay: std::time::Duration::from_millis(1),
        inter_delay: std::time::Duration::from_millis(1),
        payload_prefix: "ok".into(),
    })
    .await;

    let targets = [
        format!("http://{addr}"),
        "http://169.254.169.254".to_string(),
        "http://192.168.1.10".to_string(),
    ];

    for (i, target) in targets.iter().enumerate() {
        let rep = tmp.path().join(format!("sse_ssrf_{i}.json"));
        let spec_path = tmp.write_file(
            &format!("sse_ssrf_{i}.yaml"),
            format!(
                r#"
version: "1"
kind: "sse"
target: "{target}"
timeouts:
  connect: "100ms"
  request: "100ms"
phases:
  - name: "p1"
    executor: "constant-arrival-rate"
    rate: 2
    duration: "150ms"
scenarios:
  - name: "s1"
    steps:
      - sse:
          path: "/events"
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
                spec_path.to_str().unwrap().into(),
            ],
            vec![],
            None,
        )
        .await;
        assert_eq!(
            res.code,
            Some(1),
            "SSE SSRF {target} expected exit 1: stderr={}",
            res.stderr
        );
        let report: serde_json::Value =
            serde_json::from_str(&std::fs::read_to_string(&rep).unwrap()).unwrap();
        let failed = report["summary"]["http_req_failed"].as_u64().unwrap();
        let total = report["summary"]["http_reqs_total"].as_u64().unwrap();
        assert!(
            total > 0 && failed == total,
            "SSE SSRF {target} expected all requests failed: {report}"
        );
        let errors_str = report["errors"].to_string().to_ascii_lowercase();
        assert!(
            errors_str.contains("ssrf") || errors_str.contains("blocked"),
            "SSE SSRF {target} expected SSRF error in report[errors]: {errors_str}"
        );
    }

    assert!(cap.lock().await.is_empty());
    srv.abort();
}

#[cfg(feature = "protocols")]
#[test]
fn t2_a5_05_sse_label_cardinality_cap_accounts_for_3x_multiplier() {
    use std::fmt::Write as _;

    // DEFAULT_MAX_LABEL_CARDINALITY is 4_096 (STATUS_CLASS_COUNT = 6).
    // 228 SSE steps * 6 * 3x (step, step:ttfe, step:inter_event) = 4_104 > 4_096 (1x = 1_368 <= 4_096).
    let tmp = TempDir::new("t2_a5_05");
    let mut steps = String::new();
    for i in 0..228 {
        let _ = writeln!(
            steps,
            "      - name: \"sse_step_{i}\"\n        sse:\n          path: \"/ev/{i}\""
        );
    }

    let yaml = format!(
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
{steps}
"#
    );
    let spec_path = tmp.write_file("sse_card.yaml", yaml);
    let res = run_cli(&["validate", spec_path.to_str().unwrap()], &[], None);
    assert_eq!(
        res.code,
        Some(3),
        "expected CardinalityError exit 3 for 228 SSE steps (3x = 4104 > 4096): stderr={}",
        res.stderr
    );
}

// ============================================================================
// Tier 2 — Area 6: HTTP/3 Protocol Dispatch (5 tests)
// ============================================================================

#[cfg(feature = "http3")]
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn t2_a6_01_http3_ssrf_blocks_loopback_and_mapped_metadata() {
    let tmp = TempDir::new("t2_a6_01");
    let pki = generate_loopback_pki();
    let ca_file = tmp.write_file("ca.pem", &pki.ca_pem);
    let (h3_addr, req_count, _cap, h3_srv) = spawn_mock_h3_server(
        "127.0.0.1".parse().unwrap(),
        vec![b"h3".to_vec()],
        http::StatusCode::OK,
        &pki,
    );

    let targets = [
        format!("https://{h3_addr}"),
        "https://[::ffff:169.254.169.254]:443".to_string(),
    ];

    for (i, target) in targets.iter().enumerate() {
        let rep = tmp.path().join(format!("h3_ssrf_{i}.json"));
        let spec_path = tmp.write_file(
            &format!("h3_ssrf_{i}.yaml"),
            format!(
                r#"
version: "1"
kind: "http3"
target: "{target}"
timeouts:
  connect: "100ms"
  tls: "100ms"
  request: "100ms"
phases:
  - name: "p1"
    executor: "constant-arrival-rate"
    rate: 2
    duration: "150ms"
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
                "--tls-ca".into(),
                ca_file.to_string_lossy().into(),
                "--output-json".into(),
                rep.to_str().unwrap().into(),
                spec_path.to_str().unwrap().into(),
            ],
            vec![],
            None,
        )
        .await;
        assert_eq!(
            res.code,
            Some(1),
            "H3 SSRF {target} expected exit 1: stderr={}",
            res.stderr
        );
        let report: serde_json::Value =
            serde_json::from_str(&std::fs::read_to_string(&rep).unwrap()).unwrap();
        let failed = report["summary"]["http_req_failed"].as_u64().unwrap();
        let total = report["summary"]["http_reqs_total"].as_u64().unwrap();
        assert!(
            total > 0 && failed == total,
            "H3 SSRF {target} expected all requests failed: {report}"
        );
        let errors_str = report["errors"].to_string().to_ascii_lowercase();
        assert!(
            errors_str.contains("ssrf") || errors_str.contains("blocked"),
            "H3 SSRF {target} expected SSRF error in report[errors]: {errors_str}"
        );
    }

    assert_eq!(req_count.load(std::sync::atomic::Ordering::SeqCst), 0);
    h3_srv.abort();
}

#[cfg(feature = "http3")]
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn t2_a6_02_http3_alpn_mismatch() {
    let tmp = TempDir::new("t2_a6_02");
    let pki = generate_loopback_pki();
    let ca_file = tmp.write_file("ca.pem", &pki.ca_pem);
    let (h3_addr, _req_count, _cap, h3_srv) = spawn_mock_h3_server(
        "127.0.0.1".parse().unwrap(),
        vec![b"hq-29".to_vec()],
        http::StatusCode::OK,
        &pki,
    );

    let spec_path = tmp.write_file(
        "h3_alpn.yaml",
        format!(
            r#"
version: "1"
kind: "http3"
target: "https://{h3_addr}"
timeouts:
  connect: "500ms"
  tls: "500ms"
  request: "500ms"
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
    );

    let smoke = run_cli_async(
        vec![
            "run".into(),
            "--allow-loopback".into(),
            "--tls-ca".into(),
            ca_file.to_string_lossy().into(),
            "--smoke".into(),
            spec_path.to_str().unwrap().into(),
        ],
        vec![],
        None,
    )
    .await;
    assert_eq!(smoke.code, Some(1), "stdout={}", smoke.stdout);
    let trace: serde_json::Value = serde_json::from_str(&smoke.stdout).expect("SmokeTrace JSON");
    assert_eq!(trace["passed"], false);

    h3_srv.abort();
}

#[cfg(feature = "http3")]
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn t2_a6_03_http3_quic_handshake_timeout() {
    let tmp = TempDir::new("t2_a6_03");
    // Bind a silent UDP socket (reads nothing) so QUIC handshake times out cleanly.
    let blackhole = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
    let addr = blackhole.local_addr().unwrap();

    let rep = tmp.path().join("h3_timeout.json");
    let spec_path = tmp.write_file(
        "h3_timeout.yaml",
        format!(
            r#"
version: "1"
kind: "http3"
target: "https://{addr}"
timeouts:
  connect: "100ms"
  tls: "100ms"
  request: "100ms"
phases:
  - name: "p1"
    executor: "constant-arrival-rate"
    rate: 2
    duration: "200ms"
scenarios:
  - name: "s1"
    steps:
      - get: "/"
thresholds:
  - "http_req_failed == 0"
"#
        ),
    );

    let res = tokio::time::timeout(
        std::time::Duration::from_secs(10),
        run_cli_async(
            vec![
                "run".into(),
                "--allow-loopback".into(),
                "--output-json".into(),
                rep.to_str().unwrap().into(),
                spec_path.to_str().unwrap().into(),
            ],
            vec![],
            None,
        ),
    )
    .await
    .expect("H3 timeout did not hang");

    assert_eq!(res.code, Some(1), "stderr={}", res.stderr);
    let json: serde_json::Value =
        serde_json::from_str(&std::fs::read_to_string(&rep).unwrap()).unwrap();
    assert!(json["summary"]["http_req_failed"].as_u64().unwrap() > 0);
}

#[cfg(feature = "http3")]
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn t2_a6_04_http3_5xx_status_and_check_failure() {
    let tmp = TempDir::new("t2_a6_04");
    let pki = generate_loopback_pki();
    let ca_file = tmp.write_file("ca.pem", &pki.ca_pem);
    let (h3_addr, _req_count, _cap, h3_srv) = spawn_mock_h3_server(
        "127.0.0.1".parse().unwrap(),
        vec![b"h3".to_vec()],
        http::StatusCode::BAD_GATEWAY,
        &pki,
    );

    let rep = tmp.path().join("h3_502.json");
    let spec_path = tmp.write_file(
        "h3_502.yaml",
        format!(
            r#"
version: "1"
kind: "http3"
target: "https://{h3_addr}"
phases:
  - name: "p1"
    executor: "constant-arrival-rate"
    rate: 2
    duration: "200ms"
scenarios:
  - name: "s1"
    steps:
      - get: "/bad"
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
            "--tls-ca".into(),
            ca_file.to_string_lossy().into(),
            "--output-json".into(),
            rep.to_str().unwrap().into(),
            spec_path.to_str().unwrap().into(),
        ],
        vec![],
        None,
    )
    .await;
    assert_eq!(res.code, Some(1), "stderr={}", res.stderr);
    let json: serde_json::Value =
        serde_json::from_str(&std::fs::read_to_string(&rep).unwrap()).unwrap();
    assert!(json["summary"]["http_req_failed"].as_u64().unwrap() > 0);

    h3_srv.abort();
}

#[cfg(feature = "http3")]
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn t2_a6_05_http3_2x_cardinality_multiplier_and_ipv6_loopback() {
    use std::fmt::Write as _;

    let tmp = TempDir::new("t2_a6_05");
    let pki = generate_loopback_pki();
    let ca_file = tmp.write_file("ca.pem", &pki.ca_pem);

    // Part A: IPv6 loopback [::1] pooling works with --allow-loopback
    let (h3_v6_addr, req_count, _cap, h3_srv) = spawn_mock_h3_server(
        "::1".parse().unwrap(),
        vec![b"h3".to_vec()],
        http::StatusCode::OK,
        &pki,
    );
    let spec_v6 = tmp.write_file(
        "h3_v6.yaml",
        format!(
            r#"
version: "1"
kind: "http3"
target: "https://{h3_v6_addr}"
phases:
  - name: "p1"
    executor: "constant-arrival-rate"
    rate: 4
    duration: "250ms"
scenarios:
  - name: "s1"
    steps:
      - name: "v6_get"
        get: "/ping"
        checks:
          - status: 200
thresholds:
  - "http_req_failed == 0"
"#
        ),
    );
    let res_v6 = run_cli_async(
        vec![
            "run".into(),
            "--allow-loopback".into(),
            "--tls-ca".into(),
            ca_file.to_string_lossy().into(),
            spec_v6.to_str().unwrap().into(),
        ],
        vec![],
        None,
    )
    .await;
    assert_eq!(res_v6.code, Some(0), "stderr={}", res_v6.stderr);
    assert!(req_count.load(std::sync::atomic::Ordering::SeqCst) > 0);
    h3_srv.abort();

    // Part B: 2x cardinality multiplier (342 steps * 6 * 2x = 4_104 > 4_096) -> exit 3
    let mut steps = String::new();
    for i in 0..342 {
        let _ = writeln!(steps, "      - name: \"h3_s_{i}\"\n        get: \"/{i}\"");
    }
    let card_spec = tmp.write_file(
        "h3_card.yaml",
        format!(
            r#"
version: "1"
kind: "http3"
target: "https://edge.example.com"
phases:
  - name: "p1"
    executor: "constant-arrival-rate"
    rate: 1
    duration: "1s"
scenarios:
  - name: "s1"
    steps:
{steps}
"#
        ),
    );
    let r_card = run_cli_async(
        vec!["validate".into(), card_spec.to_str().unwrap().into()],
        vec![],
        None,
    )
    .await;
    assert_eq!(r_card.code, Some(3), "stderr={}", r_card.stderr);
}

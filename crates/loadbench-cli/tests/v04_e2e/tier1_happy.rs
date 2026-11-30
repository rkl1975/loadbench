use super::harness::*;

// ============================================================================
// Tier 1 — Area 1: Additive v1 Schema & Backwards Compatibility (6 tests)
// ============================================================================

#[test]
fn t1_a1_01_v1_http_backwards_compatibility() {
    let example = example_http_basic_path();
    let example_str = example.to_str().unwrap();

    let val = run_cli(&["validate", example_str], &[], None);
    assert_eq!(
        val.code,
        Some(0),
        "validate failed: stdout={}, stderr={}",
        val.stdout,
        val.stderr
    );
    assert!(
        val.stdout.contains("valid:"),
        "expected 'valid:' in stdout: {}",
        val.stdout
    );

    let dry = run_cli(&["run", "--dry-run", example_str], &[], None);
    assert_eq!(
        dry.code,
        Some(0),
        "dry-run failed: stdout={}, stderr={}",
        dry.stdout,
        dry.stderr
    );
    let parsed: serde_json::Value =
        serde_json::from_str(&dry.stdout).expect("DryRunSummary JSON output");
    assert_eq!(parsed["target"], "https://staging.example.com");
    assert_eq!(parsed["scenarios"], 1);
    assert_eq!(parsed["phases"], 2);
}

#[cfg(all(feature = "protocols", feature = "http3"))]
#[test]
fn t1_a1_02_all_5_speckind_values_validate() {
    let tmp = TempDir::new("t1_a1_02");
    let (proto_path, inc_dir, _) = write_orders_proto_tree(tmp.path());

    let specs = [
        (
            "http.yaml",
            r#"
version: "1"
kind: "http"
target: "https://api.example.com"
phases:
  - name: "p1"
    executor: "constant-arrival-rate"
    rate: 10
    duration: "5s"
scenarios:
  - name: "s1"
    steps:
      - get: "/healthz"
"#,
        ),
        (
            "grpc.yaml",
            &format!(
                r#"
version: "1"
kind: "grpc"
target: "https://grpc.example.com:443"
grpc:
  proto_files: ["{}"]
  include_paths: ["{}", "{}"]
phases:
  - name: "p1"
    executor: "constant-arrival-rate"
    rate: 10
    duration: "5s"
scenarios:
  - name: "s1"
    steps:
      - grpc:
          method: "orders.v1.OrderService/CreateOrder"
          json: {{ account_id: "a1" }}
"#,
                proto_path.display(),
                inc_dir.display(),
                proto_path.parent().unwrap().display()
            ),
        ),
        (
            "ws.yaml",
            r#"
version: "1"
kind: "ws"
target: "wss://ws.example.com"
phases:
  - name: "p1"
    executor: "constant-vus"
    vus: 1
    duration: "5s"
scenarios:
  - name: "s1"
    steps:
      - ws:
          path: "/stream"
          send_text: "hi"
"#,
        ),
        (
            "sse.yaml",
            r#"
version: "1"
kind: "sse"
target: "https://sse.example.com"
phases:
  - name: "p1"
    executor: "constant-arrival-rate"
    rate: 5
    duration: "5s"
scenarios:
  - name: "s1"
    steps:
      - sse:
          path: "/events"
"#,
        ),
        (
            "http3.yaml",
            r#"
version: "1"
kind: "http3"
target: "https://quic.example.com"
phases:
  - name: "p1"
    executor: "constant-arrival-rate"
    rate: 10
    duration: "5s"
scenarios:
  - name: "s1"
    steps:
      - get: "/h3"
"#,
        ),
    ];

    for (name, content) in specs {
        let path = tmp.write_file(name, content);
        let out = run_cli(&["validate", path.to_str().unwrap()], &[], None);
        assert_eq!(
            out.code,
            Some(0),
            "validate failed for {name}: stderr={}",
            out.stderr
        );
        assert!(out.stdout.contains("valid:"), "missing valid: for {name}");
    }
}

#[cfg(all(feature = "protocols", feature = "telemetry", feature = "scripting"))]
#[test]
fn t1_a1_03_env_var_coercion_across_v04_fields() {
    let tmp = TempDir::new("t1_a1_03");
    let (proto_path, inc_dir, _) = write_orders_proto_tree(tmp.path());

    let grpc_yaml = format!(
        r#"
version: "1"
kind: "grpc"
target: "https://grpc.example.com:443"
grpc:
  proto_files: ["{}"]
  include_paths: ["{}", "{}"]
  reflection: "${{GRPC_REFLECT}}"
telemetry:
  region: "us-east-1"
  prometheus_remote_write:
    endpoint: "https://prom.example.com/write"
    timeout: "${{RW_TIMEOUT}}"
    interval: "${{RW_INT}}"
hooks:
  max_operations: "${{HOOK_OPS}}"
  before_request: |
    fn before_request(req) {{}}
phases:
  - name: "p1"
    executor: "constant-arrival-rate"
    rate: 10
    duration: "5s"
scenarios:
  - name: "s1"
    steps:
      - grpc:
          method: "orders.v1.OrderService/CreateOrder"
          json: {{ account_id: "a1" }}
          calls_per_connection: "${{GRPC_CALLS}}"
        checks:
          - grpc_status: "${{GRPC_STATUS}}"
"#,
        proto_path.display(),
        inc_dir.display(),
        proto_path.parent().unwrap().display()
    );
    let grpc_path = tmp.write_file("grpc_env.yaml", grpc_yaml);

    let ws_path = tmp.write_file(
        "ws_env.yaml",
        r#"
version: "1"
kind: "ws"
target: "wss://ws.example.com"
phases:
  - name: "p1"
    executor: "constant-vus"
    vus: 1
    duration: "5s"
scenarios:
  - name: "s1"
    steps:
      - ws:
          path: "/stream"
          send_text: "ping"
          frames: "${WS_FRAMES}"
          ping_interval: "${WS_PING}"
"#,
    );

    let sse_path = tmp.write_file(
        "sse_env.yaml",
        r#"
version: "1"
kind: "sse"
target: "https://sse.example.com"
phases:
  - name: "p1"
    executor: "constant-arrival-rate"
    rate: 5
    duration: "5s"
scenarios:
  - name: "s1"
    steps:
      - sse:
          path: "/events"
          max_events: "${SSE_MAX}"
          collect_events: "${SSE_COLLECT}"
"#,
    );

    let envs = [
        ("RW_TIMEOUT", "3s"),
        ("RW_INT", "5s"),
        ("HOOK_OPS", "2500"),
        ("GRPC_CALLS", "4"),
        ("WS_FRAMES", "6"),
        ("WS_PING", "250ms"),
        ("SSE_MAX", "12"),
        ("SSE_COLLECT", "true"),
        ("GRPC_REFLECT", "false"),
        ("GRPC_STATUS", "0"),
    ];

    for p in [&grpc_path, &ws_path, &sse_path] {
        let val = run_cli(&["validate", p.to_str().unwrap()], &envs, None);
        assert_eq!(val.code, Some(0), "validate stderr={}", val.stderr);
        let dry = run_cli(&["run", "--dry-run", p.to_str().unwrap()], &envs, None);
        assert_eq!(dry.code, Some(0), "dry-run stderr={}", dry.stderr);
    }
}

#[cfg(all(feature = "telemetry", feature = "scripting"))]
#[test]
fn t1_a1_04_allow_unresolved_env_on_v04_fields() {
    let tmp = TempDir::new("t1_a1_04");
    let path = tmp.write_file(
        "unresolved.yaml",
        r#"
version: "1"
kind: "http"
target: "https://api.example.com"
telemetry:
  prometheus_remote_write:
    endpoint: "https://prom.example.com/write"
    interval: "${UNRESOLVED_RW_INTERVAL_XYZ}"
hooks:
  max_operations: "${UNRESOLVED_HOOK_OPS_XYZ}"
  before_request: "fn before_request(req) {}"
phases:
  - name: "p1"
    executor: "constant-arrival-rate"
    rate: 10
    duration: "5s"
scenarios:
  - name: "s1"
    steps:
      - get: "/health"
"#,
    );

    let out = run_cli(
        &["validate", "--allow-unresolved-env", path.to_str().unwrap()],
        &[],
        None,
    );
    assert_eq!(out.code, Some(0), "stderr={}", out.stderr);
    assert!(out.stdout.contains("valid:"));
}

#[cfg(feature = "scripting")]
#[test]
fn t1_a1_05_rhai_script_source_all_3_forms() {
    let tmp = TempDir::new("t1_a1_05");
    let hook_file = tmp.write_file(
        "hook.rhai",
        r#"fn after_response(resp) { if resp.status >= 500 { resp.abort("5xx"); } }"#,
    );
    let path = tmp.write_file(
        "hooks_forms.yaml",
        format!(
            r#"
version: "1"
kind: "http"
target: "https://api.example.com"
hooks:
  before_request: 'fn before_request(req) {{ req.set_header("X-Top", "1"); }}'
  after_response:
    path: "{}"
phases:
  - name: "p1"
    executor: "constant-arrival-rate"
    rate: 10
    duration: "5s"
scenarios:
  - name: "s1"
    steps:
      - get: "/items"
        hooks:
          before_request:
            script: 'fn before_request(req) {{ req.set_header("X-Step", "2"); }}'
"#,
            hook_file.display()
        ),
    );

    let out = run_cli(&["validate", path.to_str().unwrap()], &[], None);
    assert_eq!(out.code, Some(0), "stderr={}", out.stderr);
    assert!(out.stdout.contains("valid:"));
}

#[cfg(feature = "protocols")]
#[test]
fn t1_a1_06_check_config_protocol_only_checks() {
    let tmp = TempDir::new("t1_a1_06");
    let (proto_path, inc_dir, _) = write_orders_proto_tree(tmp.path());

    let grpc_path = tmp.write_file(
        "grpc_check.yaml",
        format!(
            r#"
version: "1"
kind: "grpc"
target: "https://grpc.example.com:443"
grpc:
  proto_files: ["{}"]
  include_paths: ["{}", "{}"]
phases:
  - name: "p1"
    executor: "constant-arrival-rate"
    rate: 10
    duration: "5s"
scenarios:
  - name: "s1"
    steps:
      - grpc:
          method: "orders.v1.OrderService/CreateOrder"
          json: {{ account_id: "a1" }}
        checks:
          - grpc_status: 0
"#,
            proto_path.display(),
            inc_dir.display(),
            proto_path.parent().unwrap().display()
        ),
    );
    let sse_path = tmp.write_file(
        "sse_check.yaml",
        r#"
version: "1"
kind: "sse"
target: "https://sse.example.com"
phases:
  - name: "p1"
    executor: "constant-arrival-rate"
    rate: 10
    duration: "5s"
scenarios:
  - name: "s1"
    steps:
      - sse:
          path: "/events"
        checks:
          - min_events: 1
            max_events: 10
"#,
    );

    assert_eq!(
        run_cli(&["validate", grpc_path.to_str().unwrap()], &[], None).code,
        Some(0)
    );
    assert_eq!(
        run_cli(&["validate", sse_path.to_str().unwrap()], &[], None).code,
        Some(0)
    );
}

// ============================================================================
// Tier 1 — Area 2: Semantic Validation & Slim Feature Gate (5 tests)
// ============================================================================

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn t1_a2_01_slim_binary_runs_kind_http_normally() {
    let (addr, captured, handle) =
        spawn_mock_http_router(|_| MockHttpReply::json(200, serde_json::json!({"ok": true}))).await;

    let tmp = TempDir::new("t1_a2_01");
    let spec_path = tmp.write_file(
        "http_run.yaml",
        format!(
            r#"
version: "1"
kind: "http"
target: "http://{addr}"
phases:
  - name: "p1"
    executor: "constant-arrival-rate"
    rate: 10
    duration: "150ms"
scenarios:
  - name: "s1"
    steps:
      - get: "/ok"
        checks:
          - status: 200
thresholds:
  - "http_req_failed == 0"
"#
        ),
    );
    let out_json = tmp.path().join("report.json");

    let val = run_cli_async(
        vec!["validate".into(), spec_path.to_string_lossy().into()],
        vec![],
        None,
    )
    .await;
    assert_eq!(val.code, Some(0), "stderr={}", val.stderr);

    let dry = run_cli_async(
        vec![
            "run".into(),
            "--dry-run".into(),
            spec_path.to_string_lossy().into(),
        ],
        vec![],
        None,
    )
    .await;
    assert_eq!(dry.code, Some(0), "stderr={}", dry.stderr);

    let run = run_cli_async(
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
    assert_eq!(run.code, Some(0), "stderr={}", run.stderr);
    assert!(!captured.lock().await.is_empty());

    handle.abort();
}

#[cfg(feature = "protocols")]
#[test]
fn t1_a2_02_protocols_feature_validates_grpc_ws_sse() {
    let tmp = TempDir::new("t1_a2_02");
    let (proto_path, inc_dir, _) = write_orders_proto_tree(tmp.path());

    let grpc = tmp.write_file(
        "g.yaml",
        format!(
            r#"
version: "1"
kind: "grpc"
target: "http://127.0.0.1:50051"
grpc:
  proto_files: ["{}"]
  include_paths: ["{}", "{}"]
phases: [{{ name: "p1", executor: "constant-arrival-rate", rate: 5, duration: "1s" }}]
scenarios: [{{ name: "s1", steps: [{{ grpc: {{ method: "orders.v1.OrderService/CreateOrder" }} }}] }}]
"#,
            proto_path.display(),
            inc_dir.display(),
            proto_path.parent().unwrap().display()
        ),
    );
    let ws = tmp.write_file(
        "w.yaml",
        r#"
version: "1"
kind: "ws"
target: "ws://127.0.0.1:8080"
phases: [{ name: "p1", executor: "constant-vus", vus: 1, duration: "1s" }]
scenarios: [{ name: "s1", steps: [{ ws: { path: "/ws", send_text: "hi" } }] }]
"#,
    );
    let sse = tmp.write_file(
        "s.yaml",
        r#"
version: "1"
kind: "sse"
target: "http://127.0.0.1:8080"
phases: [{ name: "p1", executor: "constant-arrival-rate", rate: 5, duration: "1s" }]
scenarios: [{ name: "s1", steps: [{ sse: { path: "/events" } }] }]
"#,
    );

    for p in [grpc, ws, sse] {
        let out = run_cli(&["validate", p.to_str().unwrap()], &[], None);
        assert_eq!(out.code, Some(0), "stderr={}", out.stderr);
    }
}

#[cfg(feature = "telemetry")]
#[test]
fn t1_a2_03_telemetry_feature_validates_http_with_telemetry() {
    let tmp = TempDir::new("t1_a2_03");
    let p = tmp.write_file(
        "tel.yaml",
        r#"
version: "1"
kind: "http"
target: "https://api.example.com"
telemetry:
  region: "eu-west-1"
  metrics_server:
    bind: "127.0.0.1:9090"
  prometheus_remote_write:
    endpoint: "https://prom.example.com/api/v1/write"
    interval: "10s"
phases: [{ name: "p1", executor: "constant-arrival-rate", rate: 5, duration: "1s" }]
scenarios: [{ name: "s1", steps: [{ get: "/health" }] }]
"#,
    );
    let out = run_cli(&["validate", p.to_str().unwrap()], &[], None);
    assert_eq!(out.code, Some(0), "stderr={}", out.stderr);
}

#[cfg(feature = "scripting")]
#[test]
fn t1_a2_04_scripting_feature_validates_http_with_hooks() {
    let tmp = TempDir::new("t1_a2_04");
    let p = tmp.write_file(
        "hooks.yaml",
        r#"
version: "1"
kind: "http"
target: "https://api.example.com"
hooks:
  max_operations: 500
  before_request: "fn before_request(req) { req.set_header(\"X-Test\", \"1\"); }"
phases: [{ name: "p1", executor: "constant-arrival-rate", rate: 5, duration: "1s" }]
scenarios: [{ name: "s1", steps: [{ get: "/health" }] }]
"#,
    );
    let out = run_cli(&["validate", p.to_str().unwrap()], &[], None);
    assert_eq!(out.code, Some(0), "stderr={}", out.stderr);
}

#[cfg(feature = "protocols")]
#[test]
fn t1_a2_05_setup_teardown_auth_http_steps_allowed_with_kind_grpc() {
    let tmp = TempDir::new("t1_a2_05");
    let (proto_path, inc_dir, _) = write_orders_proto_tree(tmp.path());

    let p = tmp.write_file(
        "grpc_lifecycle.yaml",
        format!(
            r#"
version: "1"
kind: "grpc"
target: "http://127.0.0.1:50051"
grpc:
  proto_files: ["{}"]
  include_paths: ["{}", "{}"]
setup:
  - post: "http://127.0.0.1:8080/seed"
    extract:
      tenant: "$.tenant_id"
auth:
  refresh_interval: "5m"
  step:
    post: "http://127.0.0.1:8080/token"
    extract:
      jwt: {{ path: "$.token", secret: true }}
teardown:
  - delete: "http://127.0.0.1:8080/seed/{{{{tenant}}}}"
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
          metadata:
            authorization: "Bearer {{{{jwt}}}}"
          json: {{ account_id: "{{{{tenant}}}}" }}
"#,
            proto_path.display(),
            inc_dir.display(),
            proto_path.parent().unwrap().display()
        ),
    );
    let out = run_cli(&["validate", p.to_str().unwrap()], &[], None);
    assert_eq!(out.code, Some(0), "stderr={}", out.stderr);
}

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

// ============================================================================
// Tier 1 — Area 7: Telemetry Export & `/metrics` Auth (5 tests)
// ============================================================================

#[cfg(feature = "telemetry")]
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn t1_a7_01_loopback_metrics_exposition_without_auth() {
    let (target_addr, _cap, target_srv) =
        spawn_mock_http_router(|_| MockHttpReply::text(200, "ok")).await;
    let metrics_port = reserve_ephemeral_port();
    let metrics_addr: std::net::SocketAddr = format!("127.0.0.1:{metrics_port}").parse().unwrap();

    let tmp = TempDir::new("t1_a7_01");
    let spec_path = tmp.write_file(
        "metrics_noauth.yaml",
        format!(
            r#"
version: "1"
kind: "http"
target: "http://{target_addr}"
telemetry:
  region: "us-west-2"
  metrics_server:
    bind: "{metrics_addr}"
phases:
  - name: "p1"
    executor: "constant-arrival-rate"
    rate: 20
    duration: "1200ms"
scenarios:
  - name: "s1"
    steps:
      - get: "/ping"
"#
        ),
    );

    let child_fut = run_cli_async(
        vec![
            "run".into(),
            "--allow-loopback".into(),
            spec_path.to_string_lossy().into(),
        ],
        vec![],
        None,
    );
    tokio::pin!(child_fut);

    let mut scraped_body = String::new();
    let mut scraped_ct = String::new();
    let poll_deadline = tokio::time::Instant::now() + std::time::Duration::from_secs(10);
    while tokio::time::Instant::now() < poll_deadline {
        tokio::select! {
            biased;
            res = &mut child_fut => {
                panic!("loadbench exited before mid-run scrape: code={:?} stderr={}", res.code, res.stderr);
            }
            _ = tokio::time::sleep(std::time::Duration::from_millis(40)) => {}
        }
        if let Ok(Ok((st, hdrs, body))) = tokio::time::timeout(
            std::time::Duration::from_millis(250),
            try_send_raw_http_request(metrics_addr, "GET", "/metrics", &[], &[]),
        )
        .await
            && st == 200
            && body.contains("loadbench_http_requests_total")
        {
            scraped_ct = hdrs.get("content-type").cloned().unwrap_or_default();
            scraped_body = body;
            break;
        }
    }

    assert!(
        scraped_ct.contains("text/plain; version=0.0.4"),
        "unexpected content-type: {scraped_ct}"
    );
    assert!(scraped_body.contains("region=\"us-west-2\""));
    assert!(scraped_body.contains("loadbench_http_requests_total"));

    let res = child_fut.await;
    assert_eq!(res.code, Some(0), "stderr={}", res.stderr);
    target_srv.abort();
}

#[cfg(feature = "telemetry")]
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn t1_a7_02_metrics_bearer_token_auth_constant_time() {
    let (target_addr, _cap, target_srv) =
        spawn_mock_http_router(|_| MockHttpReply::text(200, "ok")).await;
    let metrics_port = reserve_ephemeral_port();
    let metrics_addr: std::net::SocketAddr = format!("127.0.0.1:{metrics_port}").parse().unwrap();

    let tmp = TempDir::new("t1_a7_02");
    let spec_path = tmp.write_file(
        "metrics_auth.yaml",
        format!(
            r#"
version: "1"
kind: "http"
target: "http://{target_addr}"
telemetry:
  region: "us-east-1"
  metrics_server:
    bind: "{metrics_addr}"
    auth_token: "${{M_TOK}}"
phases:
  - name: "p1"
    executor: "constant-arrival-rate"
    rate: 15
    duration: "1000ms"
scenarios:
  - name: "s1"
    steps:
      - get: "/ping"
"#
        ),
    );

    let child_fut = run_cli_async(
        vec![
            "run".into(),
            "--allow-loopback".into(),
            spec_path.to_string_lossy().into(),
        ],
        vec![("M_TOK".into(), "prom-secret-token-42".into())],
        None,
    );
    tokio::pin!(child_fut);

    let mut got_200 = false;
    let poll_deadline = tokio::time::Instant::now() + std::time::Duration::from_secs(10);
    while tokio::time::Instant::now() < poll_deadline {
        tokio::select! {
            biased;
            res = &mut child_fut => {
                panic!("loadbench exited early: code={:?} stderr={}", res.code, res.stderr);
            }
            _ = tokio::time::sleep(std::time::Duration::from_millis(40)) => {}
        }
        if let Ok(Ok((st, _hdrs, body))) = tokio::time::timeout(
            std::time::Duration::from_millis(250),
            try_send_raw_http_request(
                metrics_addr,
                "GET",
                "/metrics",
                &[("Authorization", "Bearer prom-secret-token-42")],
                &[],
            ),
        )
        .await
            && st == 200
            && body.contains("loadbench_generator_active_vus")
        {
            got_200 = true;
            break;
        }
    }
    assert!(got_200, "expected 200 OK with valid Bearer token");
    let res = child_fut.await;
    assert_eq!(res.code, Some(0), "stderr={}", res.stderr);
    target_srv.abort();
}

#[cfg(feature = "telemetry")]
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn t1_a7_03_non_loopback_metrics_with_allow_non_loopback_metrics_flag() {
    let (target_addr, _cap, target_srv) =
        spawn_mock_http_router(|_| MockHttpReply::text(200, "ok")).await;
    let metrics_port = reserve_ephemeral_port();
    let probe_addr: std::net::SocketAddr = format!("127.0.0.1:{metrics_port}").parse().unwrap();

    let tmp = TempDir::new("t1_a7_03");
    let spec_path = tmp.write_file(
        "metrics_nonloopback.yaml",
        format!(
            r#"
version: "1"
kind: "http"
target: "http://{target_addr}"
telemetry:
  metrics_server:
    bind: "0.0.0.0:{metrics_port}"
phases:
  - name: "p1"
    executor: "constant-arrival-rate"
    rate: 10
    duration: "1000ms"
scenarios:
  - name: "s1"
    steps:
      - get: "/ping"
"#
        ),
    );

    let child_fut = run_cli_async(
        vec![
            "run".into(),
            "--allow-loopback".into(),
            "--allow-non-loopback-metrics".into(),
            spec_path.to_string_lossy().into(),
        ],
        vec![],
        None,
    );
    tokio::pin!(child_fut);

    let mut reachable = false;
    let poll_deadline = tokio::time::Instant::now() + std::time::Duration::from_secs(10);
    while tokio::time::Instant::now() < poll_deadline {
        tokio::select! {
            biased;
            res = &mut child_fut => {
                panic!("loadbench exited early: code={:?} stderr={}", res.code, res.stderr);
            }
            _ = tokio::time::sleep(std::time::Duration::from_millis(30)) => {}
        }
        if let Ok(Ok((st, _, _))) = tokio::time::timeout(
            std::time::Duration::from_millis(250),
            try_send_raw_http_request(probe_addr, "GET", "/metrics", &[], &[]),
        )
        .await
            && st == 200
        {
            reachable = true;
            break;
        }
    }
    assert!(
        reachable,
        "expected 0.0.0.0 metrics server reachable on loopback"
    );
    let res = child_fut.await;
    assert_eq!(res.code, Some(0), "stderr={}", res.stderr);
    target_srv.abort();
}

#[cfg(feature = "telemetry")]
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn t1_a7_04_prometheus_remote_write_snappy_push_and_shutdown_flush() {
    let (target_addr, _cap, target_srv) =
        spawn_mock_http_router(|_| MockHttpReply::text(200, "ok")).await;
    let (rw_addr, rw_reqs, rw_stop, rw_srv) =
        spawn_mock_telemetry_collector(TelemetryMockResponse::default()).await;

    let tmp = TempDir::new("t1_a7_04");
    let spec_path = tmp.write_file(
        "rw.yaml",
        format!(
            r#"
version: "1"
kind: "http"
target: "http://{target_addr}"
telemetry:
  region: "ap-south-1"
  prometheus_remote_write:
    endpoint: "http://{rw_addr}/api/v1/write"
    interval: "100ms"
    timeout: "2s"
phases:
  - name: "p1"
    executor: "constant-arrival-rate"
    rate: 20
    duration: "500ms"
scenarios:
  - name: "s1"
    steps:
      - name: "hit"
        get: "/ok"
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

    let captured = rw_reqs.lock().await;
    assert!(
        captured.len() >= 2,
        "expected periodic + final flush, got {}",
        captured.len()
    );
    let (hdrs, body) = captured.last().unwrap();
    assert_eq!(hdrs.get(http::header::CONTENT_ENCODING).unwrap(), "snappy");
    assert_eq!(
        hdrs.get("x-prometheus-remote-write-version").unwrap(),
        "0.1.0"
    );

    let decompressed = snap::raw::Decoder::new().decompress_vec(body).unwrap();
    let decoded = <loadbench_core::telemetry::prom_proto::WriteRequest as prost::Message>::decode(
        decompressed.as_slice(),
    )
    .unwrap();
    assert!(!decoded.timeseries.is_empty());
    for ts in &decoded.timeseries {
        let names: Vec<&str> = ts.labels.iter().map(|l| l.name.as_str()).collect();
        let mut sorted = names.clone();
        sorted.sort_unstable();
        assert_eq!(names, sorted, "Remote Write labels must be sorted");
    }
    let reqs_ts = decoded
        .timeseries
        .iter()
        .find(|ts| {
            ts.labels
                .iter()
                .any(|l| l.name == "__name__" && l.value == "loadbench_http_requests_total")
        })
        .expect("requests_total series");
    assert!(reqs_ts.samples[0].value > 0.0);

    let _ = rw_stop.send(true);
    let _ = rw_srv.await;
    target_srv.abort();
}

#[cfg(feature = "telemetry")]
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn t1_a7_05_otlp_protobuf_push_with_x_otlp_key() {
    let (target_addr, _cap, target_srv) =
        spawn_mock_http_router(|_| MockHttpReply::text(200, "ok")).await;
    let (otlp_addr, otlp_reqs, otlp_stop, otlp_srv) =
        spawn_mock_telemetry_collector(TelemetryMockResponse::default()).await;

    let tmp = TempDir::new("t1_a7_05");
    let spec_path = tmp.write_file(
        "otlp.yaml",
        format!(
            r#"
version: "1"
kind: "http"
target: "http://{target_addr}"
telemetry:
  region: "eu-central-1"
  otlp:
    endpoint: "http://{otlp_addr}/v1/metrics"
    headers:
      x-otlp-key: "${{OTLP_KEY}}"
    interval: "100ms"
    timeout: "2s"
phases:
  - name: "p1"
    executor: "constant-arrival-rate"
    rate: 15
    duration: "350ms"
scenarios:
  - name: "s1"
    steps:
      - name: "hit"
        get: "/ok"
"#
        ),
    );

    let out = run_cli_async(
        vec![
            "run".into(),
            "--allow-loopback".into(),
            spec_path.to_string_lossy().into(),
        ],
        vec![("OTLP_KEY".into(), "otlp-secret-key-999".into())],
        None,
    )
    .await;
    assert_eq!(out.code, Some(0), "stderr={}", out.stderr);

    let captured = otlp_reqs.lock().await;
    assert!(!captured.is_empty());
    let (hdrs, body) = captured.last().unwrap();
    assert_eq!(
        hdrs.get(http::header::CONTENT_TYPE).unwrap(),
        "application/x-protobuf"
    );
    assert_eq!(hdrs.get("x-otlp-key").unwrap(), "otlp-secret-key-999");

    let decoded =
        <loadbench_core::telemetry::otlp_proto::ExportMetricsServiceRequest as prost::Message>::decode(
            body.as_ref(),
        )
        .unwrap();
    let res_attrs = &decoded.resource_metrics[0]
        .resource
        .as_ref()
        .unwrap()
        .attributes;
    let has_svc = res_attrs
        .iter()
        .any(|kv| kv.key == "service.name" && format!("{:?}", kv.value).contains("loadbench"));
    let has_reg = res_attrs
        .iter()
        .any(|kv| kv.key == "cloud.region" && format!("{:?}", kv.value).contains("eu-central-1"));
    assert!(has_svc && has_reg, "attrs={res_attrs:?}");

    let _ = otlp_stop.send(true);
    let _ = otlp_srv.await;
    target_srv.abort();
}

// ============================================================================
// Tier 1 — Area 8: Sandboxed Rhai Hooks & BranchAction (5 tests)
// ============================================================================

#[cfg(feature = "scripting")]
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn t1_a8_01_before_request_hmac_signing_and_unix_timestamp_ms() {
    use ring::hmac;

    let (http_addr, captured, http_srv) = spawn_mock_http_router(|req| {
        if req.path == "/auth" {
            MockHttpReply::json(200, serde_json::json!({"signing_key": "hmac-key-007"}))
        } else {
            MockHttpReply::json(200, serde_json::json!({"signed": true}))
        }
    })
    .await;

    let tmp = TempDir::new("t1_a8_01");
    let spec_path = tmp.write_file(
        "rhai_hmac.yaml",
        format!(
            r#"
version: "1"
kind: "http"
target: "http://{http_addr}"
setup:
  - post: "/auth"
    extract:
      KEY: {{ path: "$.signing_key", secret: true }}
hooks:
  before_request: |
    fn before_request(req) {{
      let key = req.get_var("KEY");
      let ts = unix_timestamp_ms();
      let msg = `${{ts}}:${{req.body}}`;
      let sig = hmac_sha256_hex(key, msg);
      req.set_header("X-Ts", `${{ts}}`);
      req.set_header("X-Sig", sig);
    }}
phases:
  - name: "p1"
    executor: "constant-vus"
    vus: 1
    duration: "150ms"
scenarios:
  - name: "signed"
    steps:
      - post: "/orders"
        json: {{ item: "abc" }}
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
            spec_path.to_string_lossy().into(),
        ],
        vec![],
        None,
    )
    .await;
    assert_eq!(out.code, Some(0), "stderr={}", out.stderr);

    let reqs = captured.lock().await;
    let order_req = reqs
        .iter()
        .find(|r| r.path == "/orders")
        .expect("expected /orders request");
    let ts_str = order_req.headers.get("x-ts").expect("X-Ts header");
    let sig_hex = order_req.headers.get("x-sig").expect("X-Sig header");
    let ts_ms: i64 = ts_str.parse().expect("epoch ms integer");
    assert!(
        ts_ms > 1_700_000_000_000,
        "unexpected unix_timestamp_ms={ts_ms}"
    );

    let body_str = String::from_utf8_lossy(&order_req.body);
    let expected_msg = format!("{ts_str}:{body_str}");
    let key = hmac::Key::new(hmac::HMAC_SHA256, b"hmac-key-007");
    let tag = hmac::sign(&key, expected_msg.as_bytes());
    let expected_hex: String = tag.as_ref().iter().map(|b| format!("{b:02x}")).collect();
    assert_eq!(sig_hex, &expected_hex);

    http_srv.abort();
}

#[cfg(feature = "scripting")]
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn t1_a8_02_step_level_hooks_override_spec_level_hooks() {
    let (addr, captured, srv) =
        spawn_mock_http_router(|_| MockHttpReply::json(200, serde_json::json!({"ok": true}))).await;

    let tmp = TempDir::new("t1_a8_02");
    let spec_path = tmp.write_file(
        "hook_override.yaml",
        format!(
            r#"
version: "1"
kind: "http"
target: "http://{addr}"
hooks:
  before_request: |
    fn before_request(req) {{ req.set_header("X-Hook", "top"); }}
phases:
  - name: "p1"
    executor: "constant-vus"
    vus: 1
    duration: "150ms"
scenarios:
  - name: "s1"
    steps:
      - name: "s1"
        get: "/one"
      - name: "s2"
        get: "/two"
        hooks:
          before_request: |
            fn before_request(req) {{ req.set_header("X-Hook", "step"); }}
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
    let r1 = reqs.iter().find(|r| r.path == "/one").unwrap();
    let r2 = reqs.iter().find(|r| r.path == "/two").unwrap();
    assert_eq!(r1.headers.get("x-hook").map(String::as_str), Some("top"));
    assert_eq!(r2.headers.get("x-hook").map(String::as_str), Some("step"));

    srv.abort();
}

#[cfg(feature = "scripting")]
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn t1_a8_03_after_response_mutates_vars_and_case_insensitive_header() {
    let (addr, captured, srv) = spawn_mock_http_router(|req| {
        if req.path == "/first" {
            MockHttpReply {
                status: 200,
                reason: "OK".into(),
                headers: vec![("x-custom-id".into(), "id-777".into())],
                body: br#"{"ok":true}"#.to_vec(),
                delay: std::time::Duration::ZERO,
            }
        } else {
            MockHttpReply::json(200, serde_json::json!({"ok": true}))
        }
    })
    .await;

    let tmp = TempDir::new("t1_a8_03");
    let spec_path = tmp.write_file(
        "after_resp.yaml",
        format!(
            r#"
version: "1"
kind: "http"
target: "http://{addr}"
phases:
  - name: "p1"
    executor: "constant-vus"
    vus: 1
    duration: "150ms"
scenarios:
  - name: "s1"
    steps:
      - name: "first"
        get: "/first"
        hooks:
          after_response: |
            fn after_response(resp) {{
              let id = resp.header("X-Custom-Id");
              resp.set_var("next_id", id);
            }}
      - name: "second"
        get: "/items/{{{{next_id}}}}"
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
    assert!(reqs.iter().any(|r| r.path == "/items/id-777"));
    srv.abort();
}

#[cfg(feature = "scripting")]
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn t1_a8_04_branch_action_skip_step_and_jump_to_step() {
    let (addr, captured, srv) =
        spawn_mock_http_router(|_| MockHttpReply::json(200, serde_json::json!({"ok": true}))).await;

    let tmp = TempDir::new("t1_a8_04");
    let spec_path = tmp.write_file(
        "branch.yaml",
        format!(
            r#"
version: "1"
kind: "http"
target: "http://{addr}"
phases:
  - name: "p1"
    executor: "constant-vus"
    vus: 1
    duration: "150ms"
scenarios:
  - name: "branching"
    steps:
      - name: "step_1"
        get: "/step1"
        hooks:
          after_response: |
            fn after_response(resp) {{
              resp.jump_to("step_3");
            }}
      - name: "step_2"
        get: "/step2"
      - name: "step_3"
        get: "/step3"
      - name: "step_4"
        get: "/step4"
        hooks:
          before_request: |
            fn before_request(req) {{
              req.skip();
            }}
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
    assert!(reqs.iter().any(|r| r.path == "/step1"));
    assert!(
        !reqs.iter().any(|r| r.path == "/step2"),
        "step_2 must be skipped by jump_to"
    );
    assert!(
        reqs.iter().any(|r| r.path == "/step3"),
        "step_3 must execute"
    );
    assert!(
        !reqs.iter().any(|r| r.path == "/step4"),
        "step_4 must be skipped by req.skip()"
    );

    srv.abort();
}

#[cfg(feature = "scripting")]
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn t1_a8_05_operator_policy_max_hook_operations_allows_within_cap() {
    let (addr, _cap, srv) =
        spawn_mock_http_router(|_| MockHttpReply::json(200, serde_json::json!({"ok": true}))).await;

    let tmp = TempDir::new("t1_a8_05");
    let policy_path = tmp.write_file(
        "policy.yaml",
        "cidrs:\n  allow_loopback: true\nmax_hook_operations: 500\n",
    );
    let spec_path = tmp.write_file(
        "within_cap.yaml",
        format!(
            r#"
version: "1"
kind: "http"
target: "http://{addr}"
hooks:
  max_operations: 400
  before_request: |
    fn before_request(req) {{
      let sum = 0;
      for i in 0..10 {{
        sum += i;
      }}
      req.set_header("X-Sum", `${{sum}}`);
    }}
phases:
  - name: "p1"
    executor: "constant-vus"
    vus: 1
    duration: "120ms"
scenarios:
  - name: "s1"
    steps:
      - get: "/ok"
thresholds:
  - "http_req_failed == 0"
"#
        ),
    );

    let out = run_cli_async(
        vec![
            "run".into(),
            "--policy".into(),
            policy_path.to_string_lossy().into(),
            spec_path.to_string_lossy().into(),
        ],
        vec![],
        None,
    )
    .await;
    assert_eq!(out.code, Some(0), "stderr={}", out.stderr);
    srv.abort();
}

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

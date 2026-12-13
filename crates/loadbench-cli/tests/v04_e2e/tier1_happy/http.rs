use super::super::harness::*;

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

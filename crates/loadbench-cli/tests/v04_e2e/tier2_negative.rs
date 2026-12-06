use super::harness::*;

// ============================================================================
// Tier 2 — Area 1: Additive v1 Schema & Backwards Compatibility (5 tests)
// ============================================================================

#[test]
fn t2_a1_01_unknown_top_level_and_nested_field_rejected() {
    let tmp = TempDir::new("t2_a1_01");

    let top_unknown = tmp.write_file(
        "top_unknown.yaml",
        r#"
version: "1"
kind: "http"
target: "https://api.example.com"
unknown_v04_field: true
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
    let r1 = run_cli(&["validate", top_unknown.to_str().unwrap()], &[], None);
    assert_eq!(
        r1.code,
        Some(3),
        "stdout={}, stderr={}",
        r1.stdout,
        r1.stderr
    );
    assert!(
        r1.stderr.contains("unknown_v04_field") || r1.stderr.contains("line"),
        "expected path/line info in stderr: {}",
        r1.stderr
    );

    let telemetry_unknown = tmp.write_file(
        "telemetry_unknown.yaml",
        r#"
version: "1"
kind: "http"
target: "https://api.example.com"
telemetry:
  unknown_key: 1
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
    let r2 = run_cli(
        &["validate", telemetry_unknown.to_str().unwrap()],
        &[],
        None,
    );
    assert_eq!(
        r2.code,
        Some(3),
        "stdout={}, stderr={}",
        r2.stdout,
        r2.stderr
    );
    assert!(
        r2.stderr.contains("telemetry") || r2.stderr.contains("unknown_key"),
        "expected telemetry instance path in stderr: {}",
        r2.stderr
    );

    let grpc_unknown = tmp.write_file(
        "grpc_unknown.yaml",
        r#"
version: "1"
kind: "grpc"
target: "https://api.example.com:443"
grpc:
  reflection: true
  foo: true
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
    let r3 = run_cli(&["validate", grpc_unknown.to_str().unwrap()], &[], None);
    assert_eq!(
        r3.code,
        Some(3),
        "stdout={}, stderr={}",
        r3.stdout,
        r3.stderr
    );
    assert!(
        r3.stderr.contains("grpc") || r3.stderr.contains("foo"),
        "expected grpc instance path in stderr: {}",
        r3.stderr
    );
}

#[test]
fn t2_a1_02_rhai_script_source_empty_and_ambiguous_rejected() {
    let tmp = TempDir::new("t2_a1_02");
    tmp.write_file("a.rhai", "fn before_request(req) { req }\n");

    let empty_src = tmp.write_file(
        "empty_src.yaml",
        r#"
version: "1"
kind: "http"
target: "https://api.example.com"
hooks:
  before_request: {}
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
    let r1 = run_cli(&["validate", empty_src.to_str().unwrap()], &[], None);
    assert_eq!(
        r1.code,
        Some(3),
        "stdout={}, stderr={}",
        r1.stdout,
        r1.stderr
    );

    let both_src = tmp.write_file(
        "both_src.yaml",
        r#"
version: "1"
kind: "http"
target: "https://api.example.com"
hooks:
  before_request:
    script: "fn before_request(req) { req }"
    path: "a.rhai"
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
    let r2 = run_cli(
        &["validate", both_src.to_str().unwrap()],
        &[],
        Some(tmp.path()),
    );
    assert_eq!(
        r2.code,
        Some(3),
        "stdout={}, stderr={}",
        r2.stdout,
        r2.stderr
    );
}

#[test]
fn t2_a1_03_out_of_range_grpc_status_and_max_operations() {
    let tmp = TempDir::new("t2_a1_03");

    let bad_grpc_hi = tmp.write_file(
        "bad_grpc_hi.yaml",
        r#"
version: "1"
kind: "grpc"
target: "http://api.example.com:50051"
grpc:
  reflection: true
phases:
  - name: "p1"
    executor: "constant-arrival-rate"
    rate: 1
    duration: "1s"
scenarios:
  - name: "s1"
    steps:
      - grpc:
          method: "orders.v1.OrderService/Get"
          json: {}
        checks:
          - grpc_status: 17
"#,
    );
    let r1 = run_cli(&["validate", bad_grpc_hi.to_str().unwrap()], &[], None);
    assert_eq!(r1.code, Some(3), "stderr={}", r1.stderr);

    let bad_grpc_neg = tmp.write_file(
        "bad_grpc_neg.yaml",
        r#"
version: "1"
kind: "grpc"
target: "http://api.example.com:50051"
grpc:
  reflection: true
phases:
  - name: "p1"
    executor: "constant-arrival-rate"
    rate: 1
    duration: "1s"
scenarios:
  - name: "s1"
    steps:
      - grpc:
          method: "orders.v1.OrderService/Get"
          json: {}
        checks:
          - grpc_status: -1
"#,
    );
    let r2 = run_cli(&["validate", bad_grpc_neg.to_str().unwrap()], &[], None);
    assert_eq!(r2.code, Some(3), "stderr={}", r2.stderr);

    let bad_max_ops = tmp.write_file(
        "bad_max_ops.yaml",
        r#"
version: "1"
kind: "http"
target: "https://api.example.com"
hooks:
  max_operations: 0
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
    );
    let r3 = run_cli(&["validate", bad_max_ops.to_str().unwrap()], &[], None);
    assert_eq!(r3.code, Some(3), "stderr={}", r3.stderr);
}

#[test]
fn t2_a1_04_invalid_env_var_scalar_coercion() {
    let tmp = TempDir::new("t2_a1_04");

    let ws_spec = tmp.write_file(
        "ws_frames.yaml",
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
          path: "/chat"
          send_text: "hi"
          frames: "${WS_FRAMES}"
"#,
    );
    let r1 = run_cli(
        &["validate", ws_spec.to_str().unwrap()],
        &[("WS_FRAMES", "abc")],
        None,
    );
    assert_eq!(r1.code, Some(3), "stderr={}", r1.stderr);

    let grpc_reflect_spec = tmp.write_file(
        "grpc_reflect.yaml",
        r#"
version: "1"
kind: "grpc"
target: "http://grpc.example.com:50051"
grpc:
  reflection: "${GRPC_REFLECT}"
phases:
  - name: "p1"
    executor: "constant-arrival-rate"
    rate: 1
    duration: "1s"
scenarios:
  - name: "s1"
    steps:
      - grpc:
          method: "orders.v1.OrderService/Get"
          json: {}
"#,
    );
    let r2 = run_cli(
        &["validate", grpc_reflect_spec.to_str().unwrap()],
        &[("GRPC_REFLECT", "maybe")],
        None,
    );
    assert_eq!(r2.code, Some(3), "stderr={}", r2.stderr);

    let rw_timeout_spec = tmp.write_file(
        "rw_timeout.yaml",
        r#"
version: "1"
kind: "http"
target: "https://api.example.com"
telemetry:
  prometheus_remote_write:
    endpoint: "https://prom.example.com/api/v1/write"
    timeout: "${RW_TIMEOUT}"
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
    let r3 = run_cli(
        &["validate", rw_timeout_spec.to_str().unwrap()],
        &[("RW_TIMEOUT", "soon")],
        None,
    );
    assert_eq!(r3.code, Some(3), "stderr={}", r3.stderr);

    let grpc_status_spec = tmp.write_file(
        "grpc_status.yaml",
        r#"
version: "1"
kind: "grpc"
target: "http://grpc.example.com:50051"
grpc:
  reflection: true
phases:
  - name: "p1"
    executor: "constant-arrival-rate"
    rate: 1
    duration: "1s"
scenarios:
  - name: "s1"
    steps:
      - grpc:
          method: "orders.v1.OrderService/Get"
          json: {}
        checks:
          - grpc_status: "${GRPC_STATUS}"
"#,
    );
    let r4 = run_cli(
        &["validate", grpc_status_spec.to_str().unwrap()],
        &[("GRPC_STATUS", "99")],
        None,
    );
    assert_eq!(r4.code, Some(3), "stderr={}", r4.stderr);
}

#[test]
fn t2_a1_05_post_coercion_error_never_leaks_resolved_secrets() {
    let tmp = TempDir::new("t2_a1_05");
    let spec = tmp.write_file(
        "secret_coercion.yaml",
        r#"
version: "1"
kind: "http"
target: "https://api.example.com"
telemetry:
  otlp:
    endpoint: "https://otel.example.com/v1/metrics"
    headers:
      x-otlp-key: "${OTLP_SECRET}"
phases:
  - name: "p1"
    executor: "constant-arrival-rate"
    rate: "${BAD_INT}"
    duration: "1s"
scenarios:
  - name: "s1"
    steps:
      - get: "/"
"#,
    );

    let r = run_cli(
        &["validate", spec.to_str().unwrap()],
        &[
            ("OTLP_SECRET", "super-secret-value-99"),
            ("BAD_INT", "bad-secret-77"),
        ],
        None,
    );
    assert_eq!(r.code, Some(3), "stderr={}", r.stderr);
    assert!(
        !r.stderr.contains("super-secret-value-99") && !r.stdout.contains("super-secret-value-99"),
        "OTLP_SECRET leaked! stdout={}, stderr={}",
        r.stdout,
        r.stderr
    );
    assert!(
        !r.stderr.contains("bad-secret-77") && !r.stdout.contains("bad-secret-77"),
        "BAD_INT secret value leaked! stdout={}, stderr={}",
        r.stdout,
        r.stderr
    );

    // Also verify post-coercion JSON Schema failure does not leak resolved OTLP_SECRET or BAD_RATE=0
    let post_coercion_schema_fail = tmp.write_file(
        "secret_post_schema.yaml",
        r#"
version: "1"
kind: "http"
target: "https://api.example.com"
telemetry:
  otlp:
    endpoint: "https://otel.example.com/v1/metrics"
    headers:
      x-otlp-key: "${OTLP_SECRET}"
phases:
  - name: "p1"
    executor: "constant-arrival-rate"
    rate: "${BAD_RATE}"
    duration: "1s"
scenarios:
  - name: "s1"
    steps:
      - get: "/"
"#,
    );
    let r2 = run_cli(
        &["validate", post_coercion_schema_fail.to_str().unwrap()],
        &[("OTLP_SECRET", "super-secret-value-99"), ("BAD_RATE", "-5")],
        None,
    );
    assert_eq!(r2.code, Some(3), "stderr={}", r2.stderr);
    assert!(
        !r2.stderr.contains("super-secret-value-99")
            && !r2.stdout.contains("super-secret-value-99"),
        "OTLP_SECRET leaked in post-coercion schema validation! stderr={}",
        r2.stderr
    );
}

// ============================================================================
// Tier 2 — Area 2: Semantic Validation & Slim Feature-Gate Exit Code 3 (5 tests)
// ============================================================================

#[test]
fn t2_a2_01_cross_protocol_step_mismatch() {
    let tmp = TempDir::new("t2_a2_01");

    let cases = [
        (
            "grpc_with_get.yaml",
            r#"
version: "1"
kind: "grpc"
target: "http://api.example.com:50051"
grpc:
  reflection: true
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
            "http_with_grpc.yaml",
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
      - grpc:
          method: "orders.v1.OrderService/CreateOrder"
          json: {}
"#,
        ),
        (
            "ws_with_sse.yaml",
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
      - sse:
          path: "/events"
"#,
        ),
        (
            "http3_with_http_target.yaml",
            r#"
version: "1"
kind: "http3"
target: "http://api.example.com"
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

    for (name, yaml) in cases {
        let path = tmp.write_file(name, yaml);
        let res = run_cli(&["validate", path.to_str().unwrap()], &[], None);
        assert_eq!(
            res.code,
            Some(3),
            "case {name}: expected exit 3, stdout={}, stderr={}",
            res.stdout,
            res.stderr
        );
    }
}

#[test]
fn t2_a2_02_mutual_exclusions_and_invalid_bounds() {
    let tmp = TempDir::new("t2_a2_02");

    let cases = [
        (
            "ws_both_text_and_binary.yaml",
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
          path: "/chat"
          send_text: "hello"
          send_binary_base64: "aGVsbG8="
"#,
        ),
        (
            "sse_both_json_and_body.yaml",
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
          method: "POST"
          path: "/stream"
          json:
            prompt: "hi"
          body: "raw"
"#,
        ),
        (
            "sse_min_gt_max_events.yaml",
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
          path: "/stream"
        checks:
          - min_events: 5
            max_events: 2
"#,
        ),
        (
            "otlp_zero_interval.yaml",
            r#"
version: "1"
kind: "http"
target: "https://api.example.com"
telemetry:
  otlp:
    endpoint: "https://otel.example.com/v1/metrics"
    interval: "0s"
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

    for (name, yaml) in cases {
        let path = tmp.write_file(name, yaml);
        let res = run_cli(&["validate", path.to_str().unwrap()], &[], None);
        assert_eq!(
            res.code,
            Some(3),
            "case {name}: expected exit 3, stdout={}, stderr={}",
            res.stdout,
            res.stderr
        );
    }
}

#[test]
fn t2_a2_03_grpc_missing_descriptor_sources() {
    let tmp = TempDir::new("t2_a2_03");

    let empty_sources = tmp.write_file(
        "empty_sources.yaml",
        r#"
version: "1"
kind: "grpc"
target: "http://grpc.example.com:50051"
grpc:
  proto_files: []
  reflection: false
phases:
  - name: "p1"
    executor: "constant-arrival-rate"
    rate: 1
    duration: "1s"
scenarios:
  - name: "s1"
    steps:
      - grpc:
          method: "orders.v1.OrderService/Get"
          json: {}
"#,
    );
    let r1 = run_cli(&["validate", empty_sources.to_str().unwrap()], &[], None);
    assert_eq!(r1.code, Some(3), "stderr={}", r1.stderr);

    let omitted_grpc_block = tmp.write_file(
        "omitted_grpc.yaml",
        r#"
version: "1"
kind: "grpc"
target: "http://grpc.example.com:50051"
phases:
  - name: "p1"
    executor: "constant-arrival-rate"
    rate: 1
    duration: "1s"
scenarios:
  - name: "s1"
    steps:
      - grpc:
          method: "orders.v1.OrderService/Get"
          json: {}
"#,
    );
    let r2 = run_cli(
        &["validate", omitted_grpc_block.to_str().unwrap()],
        &[],
        None,
    );
    assert_eq!(r2.code, Some(3), "stderr={}", r2.stderr);
}

#[cfg(all(
    not(feature = "protocols"),
    not(feature = "http3"),
    not(feature = "telemetry"),
    not(feature = "scripting")
))]
#[test]
fn t2_a2_04_slim_binary_rejects_gated_features() {
    let tmp = TempDir::new("t2_a2_04");
    tmp.write_file(
        "orders.proto",
        "syntax = \"proto3\"; package p; message M {} service S { rpc C(M) returns (M); }",
    );

    let gated_specs = [
        (
            "grpc.yaml",
            "protocols",
            r#"
version: "1"
kind: "grpc"
target: "http://api.example.com:50051"
grpc:
  proto_files: ["orders.proto"]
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

    for (file, expected_feature, yaml) in gated_specs {
        let p = tmp.write_file(file, yaml);
        let p_str = p.to_str().unwrap();

        let invocations: Vec<Vec<&str>> = vec![
            vec!["validate", p_str],
            vec!["run", "--dry-run", p_str],
            vec!["run", "--smoke", p_str],
            vec!["run", p_str],
            vec!["schedule", "--once", p_str],
        ];
        for args in invocations {
            let res = run_cli(&args, &[], Some(tmp.path()));
            assert_eq!(
                res.code,
                Some(3),
                "{file} `{}` exited {:?} (expected 3), stdout={}, stderr={}",
                args.join(" "),
                res.code,
                res.stdout,
                res.stderr
            );
            assert!(
                res.stderr.contains(expected_feature),
                "{file} `{}` missing feature name `{expected_feature}` in stderr: {}",
                args.join(" "),
                res.stderr
            );
        }
    }
}

#[cfg(all(
    feature = "protocols",
    not(feature = "http3"),
    not(feature = "telemetry"),
    not(feature = "scripting")
))]
#[test]
fn t2_a2_05_partial_protocols_binary_rejects_uncompiled_siblings() {
    let tmp = TempDir::new("t2_a2_05");

    let cases = [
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

    for (name, feat, yaml) in cases {
        let p = tmp.write_file(name, yaml);
        let res = run_cli(&["validate", p.to_str().unwrap()], &[], None);
        assert_eq!(res.code, Some(3), "{name} stderr={}", res.stderr);
        assert!(
            res.stderr.contains(feat),
            "{name} expected `{feat}` in stderr: {}",
            res.stderr
        );
    }
}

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

// ============================================================================
// Tier 2 — Area 7: Telemetry Export & `/metrics` Auth (5 tests)
// ============================================================================

#[cfg(feature = "telemetry")]
#[test]
fn t2_a7_01_non_loopback_metrics_server_rejected_without_flag() {
    let tmp = TempDir::new("t2_a7_01");

    for (name, bind) in [
        ("any.yaml", "0.0.0.0:9090"),
        ("private.yaml", "10.0.0.5:9090"),
    ] {
        let spec_path = tmp.write_file(
            name,
            format!(
                r#"
version: "1"
kind: "http"
target: "https://api.example.com"
telemetry:
  metrics_server:
    bind: "{bind}"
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
            ),
        );

        let r = run_cli(
            &["run", "--dry-run", spec_path.to_str().unwrap()],
            &[],
            None,
        );
        assert_eq!(r.code, Some(3), "{name} stderr={}", r.stderr);
        assert!(
            r.stderr.contains("--allow-non-loopback-metrics"),
            "{name} expected --allow-non-loopback-metrics hint in stderr: {}",
            r.stderr
        );

        let r2 = run_cli(&["run", spec_path.to_str().unwrap()], &[], None);
        assert_eq!(r2.code, Some(3), "{name} run stderr={}", r2.stderr);
        assert!(
            r2.stderr.contains("--allow-non-loopback-metrics"),
            "{name} run expected --allow-non-loopback-metrics hint in stderr: {}",
            r2.stderr
        );
    }
}

#[cfg(feature = "telemetry")]
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn t2_a7_02_metrics_server_auth_rejects_bad_headers_methods_paths() {
    let (target_addr, _cap, target_srv) =
        spawn_mock_http_router(|_| MockHttpReply::text(200, "ok")).await;
    let metrics_port = reserve_ephemeral_port();
    let addr: std::net::SocketAddr = format!("127.0.0.1:{metrics_port}").parse().unwrap();

    let tmp = TempDir::new("t2_a7_02");
    let spec_path = tmp.write_file(
        "metrics_auth_neg.yaml",
        format!(
            r#"
version: "1"
kind: "http"
target: "http://{target_addr}"
telemetry:
  region: "auth-test"
  metrics_server:
    bind: "{addr}"
    auth_token: "top-secret-123"
phases:
  - name: "p1"
    executor: "constant-arrival-rate"
    rate: 10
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

    let mut probed = false;
    let poll_deadline = tokio::time::Instant::now() + std::time::Duration::from_secs(10);
    while tokio::time::Instant::now() < poll_deadline {
        tokio::select! {
            biased;
            res = &mut child_fut => {
                panic!("loadbench exited before /metrics auth probes: code={:?} stderr={}", res.code, res.stderr);
            }
            _ = tokio::time::sleep(std::time::Duration::from_millis(40)) => {}
        }
        if let Ok(Ok((c_none, _, _))) = tokio::time::timeout(
            std::time::Duration::from_millis(250),
            try_send_raw_http_request(addr, "GET", "/metrics", &[], b""),
        )
        .await
        {
            assert_eq!(c_none, 401);

            let (c_wrong, _, _) = send_raw_http_request(
                addr,
                "GET",
                "/metrics",
                &[("Authorization", "Bearer wrong")],
                b"",
            )
            .await;
            assert_eq!(c_wrong, 401);

            let (c_basic, _, _) = send_raw_http_request(
                addr,
                "GET",
                "/metrics",
                &[("Authorization", "Basic dG9wLXNlY3JldC0xMjM=")],
                b"",
            )
            .await;
            assert_eq!(c_basic, 401);

            let (c_post, _, _) = send_raw_http_request(
                addr,
                "POST",
                "/metrics",
                &[("Authorization", "Bearer top-secret-123")],
                b"",
            )
            .await;
            assert_eq!(c_post, 405);

            let (c_healthz, _, _) = send_raw_http_request(
                addr,
                "GET",
                "/healthz",
                &[("Authorization", "Bearer top-secret-123")],
                b"",
            )
            .await;
            assert_eq!(c_healthz, 404);

            let (c_ok, _, body_ok) = send_raw_http_request(
                addr,
                "GET",
                "/metrics",
                &[("Authorization", "Bearer top-secret-123")],
                b"",
            )
            .await;
            assert_eq!(c_ok, 200);
            assert!(body_ok.contains("loadbench_"));

            probed = true;
            break;
        }
    }
    assert!(probed, "timed out waiting to probe /metrics auth");

    let res = child_fut.await;
    assert_eq!(res.code, Some(0), "stderr={}", res.stderr);
    target_srv.abort();
}

#[cfg(feature = "telemetry")]
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn t2_a7_03_telemetry_collector_ssrf_swarm_note_n1() {
    let tmp = TempDir::new("t2_a7_03");

    // 1. spec.safety.allow_hosts MUST NOT permit SSRF-blocked telemetry metadata or private collector endpoints.
    let meta_spec = tmp.write_file(
        "meta_otlp.yaml",
        r#"
version: "1"
kind: "http"
target: "http://127.0.0.1:8080"
safety:
  allow_hosts: ["127.0.0.1", "169.254.169.254", "10.0.0.1"]
telemetry:
  otlp:
    endpoint: "http://169.254.169.254/v1/metrics"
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
    );
    let r_meta_dry = run_cli_async(
        vec![
            "run".into(),
            "--dry-run".into(),
            meta_spec.to_str().unwrap().into(),
        ],
        vec![],
        None,
    )
    .await;
    assert_eq!(r_meta_dry.code, Some(3), "stderr={}", r_meta_dry.stderr);

    let r_meta_run = run_cli_async(
        vec!["run".into(), meta_spec.to_str().unwrap().into()],
        vec![],
        None,
    )
    .await;
    assert_eq!(r_meta_run.code, Some(3), "stderr={}", r_meta_run.stderr);

    let priv_rw_spec = tmp.write_file(
        "priv_rw.yaml",
        r#"
version: "1"
kind: "http"
target: "http://127.0.0.1:8080"
safety:
  allow_hosts: ["10.0.0.1"]
telemetry:
  prometheus_remote_write:
    endpoint: "http://10.0.0.1/api/v1/write"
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
    );
    let r_priv = run_cli_async(
        vec![
            "run".into(),
            "--dry-run".into(),
            priv_rw_spec.to_str().unwrap().into(),
        ],
        vec![],
        None,
    )
    .await;
    assert_eq!(r_priv.code, Some(3), "stderr={}", r_priv.stderr);

    // 2. Conversely, operator-allowed loopback collector is NOT blocked just because spec.safety.allow_hosts only names target host.
    let (http_addr, _http_cap, http_srv) =
        spawn_mock_http_router(|_req| MockHttpReply::text(200, "ok")).await;
    let (otlp_addr, otlp_reqs, otlp_stop, otlp_srv) =
        spawn_mock_telemetry_collector(TelemetryMockResponse::default()).await;

    let policy_path = tmp.write_file(
        "op_policy.yaml",
        r#"
cidrs:
  allow_loopback: true
allow_hosts: ["127.0.0.1"]
"#,
    );
    let allowed_spec = tmp.write_file(
        "allowed_otlp.yaml",
        format!(
            r#"
version: "1"
kind: "http"
target: "http://{http_addr}"
safety:
  allow_hosts: ["127.0.0.1"]
telemetry:
  otlp:
    endpoint: "http://{otlp_addr}/v1/metrics"
    interval: "50ms"
phases:
  - name: "p1"
    executor: "constant-arrival-rate"
    rate: 4
    duration: "200ms"
scenarios:
  - name: "s1"
    steps:
      - get: "/"
"#
        ),
    );
    let r_ok = run_cli_async(
        vec![
            "run".into(),
            "--policy".into(),
            policy_path.to_str().unwrap().into(),
            allowed_spec.to_str().unwrap().into(),
        ],
        vec![],
        None,
    )
    .await;
    assert_eq!(r_ok.code, Some(0), "stderr={}", r_ok.stderr);
    assert!(!otlp_reqs.lock().await.is_empty());

    let _ = otlp_stop.send(true);
    let _ = otlp_srv.await;
    http_srv.abort();
}

#[cfg(feature = "telemetry")]
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn t2_a7_04_redactor_scrubs_otlp_key_and_bounded_error_body() {
    let tmp = TempDir::new("t2_a7_04");
    let (http_addr, _http_cap, http_srv) =
        spawn_mock_http_router(|_req| MockHttpReply::text(200, "ok")).await;

    // Mock OTLP collector returns HTTP 500 echoing secrets + >64KB oversized error body
    let mut big_body = String::from("Bearer prom_secret_999 otlp_api_key_888 ");
    big_body.push_str(&"X".repeat(96 * 1024));
    let (otlp_addr, otlp_reqs, otlp_stop, otlp_srv) =
        spawn_mock_telemetry_collector(TelemetryMockResponse {
            status: http::StatusCode::INTERNAL_SERVER_ERROR,
            body: bytes::Bytes::from(big_body),
            delay: std::time::Duration::ZERO,
        })
        .await;

    let report_path = tmp.path().join("redacted_telem.json");
    let spec_path = tmp.write_file(
        "otlp_500.yaml",
        format!(
            r#"
version: "1"
kind: "http"
target: "http://{http_addr}"
telemetry:
  otlp:
    endpoint: "http://{otlp_addr}/v1/metrics"
    interval: "50ms"
    headers:
      x-otlp-key: "${{OTLP_API_KEY}}"
      authorization: "Bearer prom_secret_999"
phases:
  - name: "p1"
    executor: "constant-arrival-rate"
    rate: 4
    duration: "200ms"
scenarios:
  - name: "s1"
    steps:
      - get: "/"
"#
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
        vec![("OTLP_API_KEY".into(), "otlp_api_key_888".into())],
        None,
    )
    .await;

    // Telemetry export failure is non-fatal to the load run itself
    assert_eq!(res.code, Some(0), "stderr={}", res.stderr);
    assert!(
        !otlp_reqs.lock().await.is_empty(),
        "expected OTLP collector to receive at least one export request; stderr={}",
        res.stderr
    );
    assert!(
        res.stderr.contains("[REDACTED]"),
        "expected [REDACTED] in OTLP 500 error stderr; stderr={}",
        res.stderr
    );
    assert!(
        res.stderr.contains("500"),
        "expected HTTP 500 status in OTLP error stderr; stderr={}",
        res.stderr
    );
    let report_text = std::fs::read_to_string(&report_path).unwrap();
    for secret in ["prom_secret_999", "otlp_api_key_888"] {
        assert!(
            !res.stderr.contains(secret)
                && !res.stdout.contains(secret)
                && !report_text.contains(secret),
            "secret `{secret}` leaked! stderr={}",
            res.stderr
        );
    }
    // Bounded stderr/logs even with 96KB response body
    assert!(
        res.stderr.len() < 32 * 1024,
        "expected bounded collector error body, got {} bytes",
        res.stderr.len()
    );

    let _ = otlp_stop.send(true);
    let _ = otlp_srv.await;
    http_srv.abort();
}

#[cfg(feature = "telemetry")]
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn t2_a7_05_slow_collector_never_aborts_load_test() {
    let tmp = TempDir::new("t2_a7_05");
    let (http_addr, http_cap, http_srv) =
        spawn_mock_http_router(|_req| MockHttpReply::text(200, "ok")).await;
    let (otlp_addr, _otlp_reqs, otlp_stop, otlp_srv) =
        spawn_mock_telemetry_collector(TelemetryMockResponse {
            status: http::StatusCode::OK,
            body: bytes::Bytes::new(),
            delay: std::time::Duration::from_secs(2),
        })
        .await;

    let spec_path = tmp.write_file(
        "slow_otlp.yaml",
        format!(
            r#"
version: "1"
kind: "http"
target: "http://{http_addr}"
telemetry:
  otlp:
    endpoint: "http://{otlp_addr}/v1/metrics"
    interval: "50ms"
    timeout: "100ms"
phases:
  - name: "p1"
    executor: "constant-arrival-rate"
    rate: 10
    duration: "300ms"
scenarios:
  - name: "s1"
    steps:
      - get: "/"
"#
        ),
    );

    let res = tokio::time::timeout(
        std::time::Duration::from_secs(10),
        run_cli_async(
            vec![
                "run".into(),
                "--allow-loopback".into(),
                spec_path.to_str().unwrap().into(),
            ],
            vec![],
            None,
        ),
    )
    .await
    .expect("load test finished cleanly despite slow collector");

    assert_eq!(res.code, Some(0), "stderr={}", res.stderr);
    assert!(!http_cap.lock().await.is_empty());

    let _ = otlp_stop.send(true);
    let _ = otlp_srv.await;
    http_srv.abort();
}

// ============================================================================
// Tier 2 — Area 8: Sandboxed Rhai Hooks & BranchAction (5 tests)
// ============================================================================

#[cfg(feature = "scripting")]
#[test]
fn t2_a8_01_rhai_syntax_error_and_unknown_jump_target() {
    let tmp = TempDir::new("t2_a8_01");

    let syntax_err = tmp.write_file(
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
    executor: "constant-arrival-rate"
    rate: 1
    duration: "1s"
scenarios:
  - name: "s1"
    steps:
      - get: "/"
"#,
    );
    let r1 = run_cli(
        &["run", "--dry-run", syntax_err.to_str().unwrap()],
        &[],
        None,
    );
    assert_eq!(r1.code, Some(3), "stderr={}", r1.stderr);

    // Note for #94 / Phase B: `--dry-run` validates static string literal `jump_to("...")` targets
    // against `scenario.steps` names (`v04-master-spec.md` §3.6); dynamic jump targets fail at runtime.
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
        resp.jump_to("nonexistent_step")
      }
phases:
  - name: "p1"
    executor: "constant-arrival-rate"
    rate: 1
    duration: "1s"
scenarios:
  - name: "s1"
    steps:
      - name: "s1_step"
        get: "/"
"#,
    );
    let r2 = run_cli(&["run", "--dry-run", bad_jump.to_str().unwrap()], &[], None);
    assert_eq!(r2.code, Some(3), "stderr={}", r2.stderr);
}

#[cfg(feature = "scripting")]
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn t2_a8_02_operations_limit_exceeded_and_policy_clamping() {
    let tmp = TempDir::new("t2_a8_02");
    let (http_addr, _cap, http_srv) =
        spawn_mock_http_router(|_req| MockHttpReply::text(200, "ok")).await;

    let policy_path = tmp.write_file(
        "op_policy.yaml",
        r#"
cidrs:
  allow_loopback: true
max_hook_operations: 200
"#,
    );
    let report_path = tmp.path().join("ops_limit.json");
    let spec_path = tmp.write_file(
        "ops_limit.yaml",
        format!(
            r#"
version: "1"
kind: "http"
target: "http://{http_addr}"
hooks:
  max_operations: 5000
  before_request:
    script: |
      fn before_request(req) {{
        let sum = 0;
        for i in 0..1000 {{
          sum += i;
        }}
        req
      }}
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

    assert_ne!(res.code, Some(0), "expected failure on ops limit exceeded");
    let report: serde_json::Value =
        serde_json::from_str(&std::fs::read_to_string(&report_path).unwrap()).unwrap();
    let errs_str = report["errors"].to_string();
    assert!(
        errs_str.contains("200")
            && (errs_str.contains("operations") || errs_str.contains("Operations")),
        "expected clamped OperationsLimitExceeded (limit: 200) in errors: {errs_str}"
    );

    http_srv.abort();
}

#[cfg(feature = "scripting")]
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn t2_a8_03_jump_to_step_infinite_loop_capped_at_64() {
    let tmp = TempDir::new("t2_a8_03");
    let (http_addr, cap, http_srv) =
        spawn_mock_http_router(|_req| MockHttpReply::text(200, "ok")).await;

    let report_path = tmp.path().join("jump_cap.json");
    let spec_path = tmp.write_file(
        "jump_loop.yaml",
        format!(
            r#"
version: "1"
kind: "http"
target: "http://{http_addr}"
hooks:
  after_response:
    script: |
      fn after_response(resp) {{
        resp.jump_to("step_1")
      }}
phases:
  - name: "p1"
    executor: "constant-vus"
    vus: 1
    duration: "8s"
scenarios:
  - name: "s1"
    steps:
      - name: "step_1"
        get: "/loop"
thresholds:
  - "http_req_failed == 0"
"#
        ),
    );

    let res = tokio::time::timeout(
        std::time::Duration::from_secs(20),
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
    .expect("JumpToStep infinite loop bounded and finished promptly");

    let hits = cap.lock().await.len();
    assert_eq!(
        res.code,
        Some(1),
        "expected threshold failure exit 1 after exceeding 64 jump cap (hits={hits}): stderr={}",
        res.stderr
    );
    // Each iteration performs 1 initial execution + 64 jumps = 65 requests before aborting iteration
    assert!(
        hits >= 65,
        "expected at least 65 step executions before 64-jump cap aborted iteration, got {hits}"
    );
    let report: serde_json::Value =
        serde_json::from_str(&std::fs::read_to_string(&report_path).unwrap()).unwrap();
    let errors = report["errors"].as_array().unwrap();
    assert!(!errors.is_empty());
    assert!(
        errors.iter().any(|e| e.to_string().contains("64")),
        "expected 64-jump cap error in report[errors]: {errors:?}"
    );

    http_srv.abort();
}

#[cfg(feature = "scripting")]
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn t2_a8_04_abort_iteration_and_redactor_scrubbing() {
    let tmp = TempDir::new("t2_a8_04");
    let (http_addr, _cap, http_srv) =
        spawn_mock_http_router(|_req| MockHttpReply::text(200, "ok")).await;

    let report_path = tmp.path().join("abort_redact.json");
    let spec_path = tmp.write_file(
        "abort_redact.yaml",
        format!(
            r#"
version: "1"
kind: "http"
target: "http://{http_addr}"
hooks:
  before_request:
    script: |
      fn before_request(req) {{
        req.set_var("api_token", "secret_val_12345");
        req.abort("failed with secret_val_12345")
      }}
phases:
  - name: "p1"
    executor: "constant-arrival-rate"
    rate: 10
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

    assert_ne!(res.code, Some(0));
    let report_raw = std::fs::read_to_string(&report_path).unwrap();
    assert!(
        !report_raw.contains("secret_val_12345") && !res.stderr.contains("secret_val_12345"),
        "tainted secret leaked! report={report_raw}, stderr={}",
        res.stderr
    );
    assert!(
        report_raw.contains("[REDACTED]") || res.stderr.contains("[REDACTED]"),
        "expected [REDACTED] in abort error message: {report_raw}"
    );

    http_srv.abort();
}

#[cfg(feature = "scripting")]
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn t2_a8_05_eval_host_io_blocked_and_mcp_scripting_rejected() {
    let tmp = TempDir::new("t2_a8_05");
    for (name, script) in [
        ("eval.yaml", "fn before_request(req) { eval(\"1+1\"); }"),
        (
            "open_file.yaml",
            "fn before_request(req) { open_file(\"/etc/passwd\"); }",
        ),
    ] {
        let p = tmp.write_file(
            name,
            format!(
                r#"
version: "1"
kind: "http"
target: "https://api.example.com"
hooks:
  before_request:
    script: |
      {script}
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
        let r = run_cli_async(
            vec!["run".into(), "--smoke".into(), p.to_str().unwrap().into()],
            vec![],
            None,
        )
        .await;
        assert_ne!(r.code, Some(0), "{name} unexpectedly succeeded");
        if name == "eval.yaml" {
            assert!(
                r.stderr.contains("eval"),
                "{name} expected 'eval' diagnostic in stderr: {}",
                r.stderr
            );
        } else {
            assert!(
                r.stderr.contains("open_file") || r.stdout.contains("open_file"),
                "{name} expected 'open_file' diagnostic in stderr/stdout: stderr={} stdout={}",
                r.stderr,
                r.stdout
            );
        }
    }

    // Opaque-box MCP CLI verification: default `loadbench mcp` (without --allow-rhai) rejects hooks.
    #[cfg(feature = "mcp")]
    {
        let ws_str = tmp.path().to_string_lossy().to_string();
        let hook_yaml = r#"
version: "1"
kind: "http"
target: "http://127.0.0.1:8080"
hooks:
  before_request:
    script: "fn before_request(req) {}"
phases:
  - name: "p1"
    executor: "constant-arrival-rate"
    rate: 1
    duration: "100ms"
scenarios:
  - name: "s1"
    steps:
      - get: "/"
"#;
        tokio::task::spawn_blocking(move || {
            let mut mcp = McpStdioClient::spawn(
                &["--workspace-root", &ws_str, "--allow-loopback"],
                &[],
                None,
            );
            let val = mcp
                .call_tool(
                    "validate_spec",
                    serde_json::json!({ "spec_yaml": hook_yaml }),
                )
                .expect("validate_spec response");
            assert_eq!(val["valid"], false, "expected MCP to reject hooks: {val}");

            let run_err = mcp
                .call_tool("run_test", serde_json::json!({ "spec_yaml": hook_yaml }))
                .expect_err("MCP run_test must reject scripting hooks");
            let msg = run_err.to_string();
            assert!(
                run_err["code"].as_i64() == Some(-32602)
                    || msg.contains("Rhai")
                    || msg.contains("scripting"),
                "unexpected MCP scripting rejection error: {run_err}"
            );
        })
        .await
        .unwrap();
    }
}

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

use super::super::harness::*;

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

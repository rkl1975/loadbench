use std::collections::HashMap;

use super::super::loader::validate_against_schema;
use super::super::*;
use super::helpers::VALID_SPEC;

#[test]
fn v04_backwards_compatibility_and_default_values() {
    let empty_env: HashMap<String, String> = HashMap::new();
    let validated = validate_str_with_env(VALID_SPEC, &empty_env, EnvOptions::default())
        .expect("existing http v1 spec must continue validating");
    let spec = validated.spec.expect("Spec must materialize");
    assert_eq!(spec.kind, SpecKind::Http);
    assert!(spec.grpc.is_none());
    assert!(spec.telemetry.is_none());
    assert!(spec.hooks.is_none());
    let step = &spec.scenarios[0].steps[0];
    assert!(step.grpc.is_none());
    assert!(step.ws.is_none());
    assert!(step.sse.is_none());
    assert!(step.hooks.is_none());
    let check = &step.checks[0];
    assert!(check.grpc_status.is_none());
    assert!(check.min_events.is_none());
    assert!(check.max_events.is_none());

    let tel_default = TelemetryConfig::default();
    assert_eq!(tel_default.region, "local");
    assert!(tel_default.prometheus_remote_write.is_none());
    assert!(tel_default.otlp.is_none());
    assert!(tel_default.metrics_server.is_none());

    let metrics_srv_default = MetricsServerSpecConfig::default();
    assert_eq!(metrics_srv_default.bind, "127.0.0.1:9090");
    assert!(metrics_srv_default.auth_token.is_none());

    let sse_default = SseStepConfig::default();
    assert!(sse_default.collect_events);
}

#[test]
fn v04_http_and_http3_with_telemetry_and_hooks_validate_end_to_end() {
    let yaml_http = r#"
version: "1"
kind: "http"
target: "https://api.example.com"
telemetry:
  prometheus_remote_write:
    endpoint: "https://prom.example.com/api/v1/write"
    headers:
      Authorization: "Bearer ${PROM_TOKEN}"
      timeout: "header-value-not-a-duration"
    timeout: "${PROM_TIMEOUT}"
  otlp:
    endpoint: "https://otel.example.com/v1/metrics"
    headers:
      x-otlp-key: "${OTLP_KEY}"
    interval: "${OTLP_INTERVAL}"
  metrics_server:
    auth_token: "${METRICS_TOKEN}"
hooks:
  max_operations: "${TOP_MAX_OPS}"
  before_request: "fn before_request(req) {}"
  after_response:
    path: "scripts/after.rhai"
phases:
  - name: "steady"
    executor: "constant-arrival-rate"
    rate: 10
    duration: "10s"
scenarios:
  - name: "api"
    steps:
      - get: "/v1/items"
        hooks:
          max_operations: "${STEP_MAX_OPS}"
          before_request:
            script: "fn before_request(req) { req.set_header(\"x-step\", \"1\"); }"
          after_response: "fn after_response(res) {}"
        checks:
          - status: 200
"#;
    let env = HashMap::from([
        ("PROM_TOKEN".to_string(), "prom-secret".to_string()),
        ("PROM_TIMEOUT".to_string(), "15s".to_string()),
        ("OTLP_KEY".to_string(), "otlp-secret".to_string()),
        ("OTLP_INTERVAL".to_string(), "20s".to_string()),
        ("METRICS_TOKEN".to_string(), "metrics-secret".to_string()),
        ("TOP_MAX_OPS".to_string(), "4000".to_string()),
        ("STEP_MAX_OPS".to_string(), "2000".to_string()),
    ]);

    // Unconditional schema + env + semantic validation (independent of Cargo feature flags).
    let initial_http = validate_str(yaml_http).expect("http pre-coercion schema must pass");
    let resolved_http = env::resolve_and_coerce(
        &initial_http.value,
        &initial_http.spans,
        &env,
        EnvOptions::default(),
    )
    .expect("http env coercion must pass");
    validate_against_schema(
        &resolved_http.value,
        &initial_http.spans,
        &resolved_http.resolved_secrets,
    )
    .expect("http post-coercion schema must pass");
    let spec: Spec = serde_json::from_value(resolved_http.value).expect("Spec must deserialize");
    validate_spec_semantics(&spec).expect("http spec semantics must pass");
    let telemetry = spec.telemetry.as_ref().expect("telemetry present");
    assert_eq!(telemetry.region, "local");
    let rw = telemetry.prometheus_remote_write.as_ref().unwrap();
    assert_eq!(rw.timeout, "15s");
    assert_eq!(rw.interval, "10s");
    assert_eq!(
        rw.headers.get("timeout").map(String::as_str),
        Some("header-value-not-a-duration")
    );
    let otlp = telemetry.otlp.as_ref().unwrap();
    assert_eq!(otlp.timeout, "10s");
    assert_eq!(otlp.interval, "20s");
    let ms = telemetry.metrics_server.as_ref().unwrap();
    assert_eq!(ms.bind, "127.0.0.1:9090");
    assert_eq!(ms.auth_token.as_deref(), Some("metrics-secret"));

    let top_hooks = spec.hooks.as_ref().unwrap();
    assert_eq!(top_hooks.max_operations, Some(4000));
    assert_eq!(
        top_hooks.before_request,
        Some(RhaiScriptSource {
            script: Some("fn before_request(req) {}".to_string()),
            path: None,
            ..Default::default()
        })
    );
    assert_eq!(
        top_hooks.after_response,
        Some(RhaiScriptSource {
            script: None,
            path: Some("scripts/after.rhai".to_string()),
            ..Default::default()
        })
    );

    let step_hooks = spec.scenarios[0].steps[0].hooks.as_ref().unwrap();
    assert_eq!(step_hooks.max_operations, Some(2000));

    // Round-trip Spec through serde_json::Value and verify lossless equality.
    let serialized = serde_json::to_value(&spec).unwrap();
    let round_tripped: Spec =
        serde_json::from_value(serialized).expect("round-tripped Spec must deserialize cleanly");
    assert_eq!(round_tripped, spec);

    #[cfg(all(feature = "telemetry", feature = "scripting"))]
    {
        let validated = validate_str_with_env(yaml_http, &env, EnvOptions::default())
            .expect("http spec with telemetry and hooks must validate when enabled");
        assert_eq!(validated.spec.unwrap(), spec);
    }

    #[cfg(not(feature = "telemetry"))]
    {
        let err = validate_str_with_env(yaml_http, &env, EnvOptions::default())
            .expect_err("telemetry disabled must fail fast");
        assert!(matches!(
            err,
            ConfigError::UnsupportedFeature {
                feature: "telemetry",
                capability: "prometheus_remote_write",
                ref path,
            } if path == "/telemetry/prometheus_remote_write"
        ));
    }

    #[cfg(all(feature = "telemetry", not(feature = "scripting")))]
    {
        let err = validate_str_with_env(yaml_http, &env, EnvOptions::default())
            .expect_err("scripting disabled must fail fast");
        assert!(matches!(
            err,
            ConfigError::UnsupportedFeature {
                feature: "scripting",
                capability: "hooks",
                ref path,
            } if path == "/hooks"
        ));
    }

    // HTTP/3 spec validates semantically unconditionally, and gates on http3/telemetry features.
    let yaml_http3 = r#"
version: "1"
kind: "http3"
target: "https://quic.example.com"
telemetry:
  region: "us-west-2"
  metrics_server:
    bind: "127.0.0.1:9191"
phases:
  - name: "quic"
    executor: "constant-vus"
    vus: 2
    duration: "5s"
scenarios:
  - name: "fetch"
    steps:
      - get: "/health"
        checks:
          - status: 200
"#;
    let initial_h3 = validate_str(yaml_http3).expect("http3 schema must pass");
    let h3_spec: Spec =
        serde_json::from_value(initial_h3.value).expect("http3 Spec must deserialize");
    validate_spec_semantics(&h3_spec).expect("http3 spec semantics must pass");
    assert_eq!(h3_spec.kind, SpecKind::Http3);
    assert_eq!(h3_spec.telemetry.as_ref().unwrap().region, "us-west-2");

    #[cfg(all(feature = "http3", feature = "telemetry"))]
    {
        let h3_validated = validate_str_with_env(yaml_http3, &env, EnvOptions::default())
            .expect("http3 spec must validate when http3 and telemetry are enabled");
        assert_eq!(h3_validated.spec.unwrap(), h3_spec);
    }

    #[cfg(not(feature = "http3"))]
    {
        let err = validate_str_with_env(yaml_http3, &env, EnvOptions::default())
            .expect_err("http3 disabled must fail fast");
        assert!(matches!(
            err,
            ConfigError::UnsupportedFeature {
                feature: "http3",
                capability: "http3",
                ref path,
            } if path == "/kind"
        ));
    }
}

#[test]
fn v04_grpc_ws_sse_specs_validate_schema_coerce_env_and_round_trip() {
    let grpc_yaml = r#"
version: "1"
kind: "grpc"
target: "https://grpc.example.com:443"
grpc:
  proto_files: ["${PROTO_PATH}"]
  include_paths: ["${INCLUDE_DIR}"]
  descriptor_set: "${DESC_SET}"
  reflection: "${GRPC_REFL}"
setup:
  - post: "/seed"
    hooks:
      max_operations: "${SETUP_MAX_OPS}"
phases:
  - name: "grpc_phase"
    executor: "constant-arrival-rate"
    rate: 10
    duration: "5s"
scenarios:
  - name: "orders"
    steps:
      - name: "create"
        grpc:
          method: "${GRPC_METHOD}"
          metadata:
            authorization: "Bearer ${GRPC_TOKEN}"
            calls_per_connection: "not-an-integer"
          json:
            item_id: "abc"
          calls_per_connection: "${CALLS_PER_CONN}"
        checks:
          - grpc_status: "${EXPECTED_GRPC_STATUS}"
"#;
    let grpc_env = HashMap::from([
        ("PROTO_PATH".to_string(), "proto/orders.proto".to_string()),
        ("INCLUDE_DIR".to_string(), "proto/".to_string()),
        ("DESC_SET".to_string(), "proto/orders.binpb".to_string()),
        ("GRPC_REFL".to_string(), "true".to_string()),
        ("SETUP_MAX_OPS".to_string(), "1500".to_string()),
        (
            "GRPC_METHOD".to_string(),
            "orders.v1.OrderService/Create".to_string(),
        ),
        ("GRPC_TOKEN".to_string(), "grpc-secret".to_string()),
        ("CALLS_PER_CONN".to_string(), "8".to_string()),
        ("EXPECTED_GRPC_STATUS".to_string(), "0".to_string()),
    ]);

    let initial_grpc = validate_str(grpc_yaml).expect("grpc pre-coercion schema must pass");
    let resolved_grpc = env::resolve_and_coerce(
        &initial_grpc.value,
        &initial_grpc.spans,
        &grpc_env,
        EnvOptions::default(),
    )
    .expect("grpc env coercion must succeed");
    validate_against_schema(
        &resolved_grpc.value,
        &initial_grpc.spans,
        &resolved_grpc.resolved_secrets,
    )
    .expect("grpc post-coercion schema must pass");
    let grpc_spec: Spec =
        serde_json::from_value(resolved_grpc.value).expect("grpc Spec must deserialize");
    assert_eq!(grpc_spec.kind, SpecKind::Grpc);
    let grpc_cfg = grpc_spec.grpc.as_ref().unwrap();
    assert_eq!(grpc_cfg.proto_files, vec!["proto/orders.proto"]);
    assert_eq!(grpc_cfg.include_paths, vec!["proto/"]);
    assert_eq!(
        grpc_cfg.descriptor_set.as_deref(),
        Some("proto/orders.binpb")
    );
    assert!(grpc_cfg.reflection);
    assert_eq!(
        grpc_spec.setup[0]
            .hooks
            .as_ref()
            .and_then(|h| h.max_operations),
        Some(1500)
    );
    let grpc_step = grpc_spec.scenarios[0].steps[0].grpc.as_ref().unwrap();
    assert_eq!(grpc_step.method, "orders.v1.OrderService/Create");
    assert_eq!(grpc_step.calls_per_connection, Some(8));
    assert_eq!(
        grpc_step
            .metadata
            .get("calls_per_connection")
            .map(String::as_str),
        Some("not-an-integer")
    );
    assert_eq!(
        grpc_spec.scenarios[0].steps[0].checks[0].grpc_status,
        Some(0)
    );
    let grpc_rt = serde_json::to_value(&grpc_spec).unwrap();
    let grpc_round_tripped: Spec =
        serde_json::from_value(grpc_rt).expect("round-tripped grpc Spec must deserialize cleanly");
    assert_eq!(grpc_round_tripped, grpc_spec);

    // WebSocket spec
    let ws_yaml = r#"
version: "1"
kind: "ws"
target: "wss://ws.example.com"
phases:
  - name: "ws_phase"
    executor: "constant-vus"
    vus: 4
    duration: "5s"
scenarios:
  - name: "echo"
    steps:
      - ws:
          path: "${WS_PATH}"
          headers:
            ping_interval: "literal-header"
          send_text: "${WS_TEXT}"
          frames: "${WS_FRAMES}"
          ping_interval: "${WS_PING}"
          send_interval: "${WS_SEND}"
"#;
    let ws_env = HashMap::from([
        ("WS_PATH".to_string(), "/v1/stream".to_string()),
        ("WS_TEXT".to_string(), "hello".to_string()),
        ("WS_FRAMES".to_string(), "12".to_string()),
        ("WS_PING".to_string(), "15s".to_string()),
        ("WS_SEND".to_string(), "100ms".to_string()),
    ]);
    let initial_ws = validate_str(ws_yaml).expect("ws pre-coercion schema must pass");
    let resolved_ws = env::resolve_and_coerce(
        &initial_ws.value,
        &initial_ws.spans,
        &ws_env,
        EnvOptions::default(),
    )
    .expect("ws env coercion must succeed");
    validate_against_schema(
        &resolved_ws.value,
        &initial_ws.spans,
        &resolved_ws.resolved_secrets,
    )
    .expect("ws post-coercion schema must pass");
    let ws_spec: Spec =
        serde_json::from_value(resolved_ws.value).expect("ws Spec must deserialize");
    assert_eq!(ws_spec.kind, SpecKind::Ws);
    let ws_step = ws_spec.scenarios[0].steps[0].ws.as_ref().unwrap();
    assert_eq!(ws_step.path.as_deref(), Some("/v1/stream"));
    assert_eq!(ws_step.send_text.as_deref(), Some("hello"));
    assert_eq!(ws_step.frames, Some(12));
    assert_eq!(ws_step.ping_interval.as_deref(), Some("15s"));
    assert_eq!(ws_step.send_interval.as_deref(), Some("100ms"));

    // SSE spec (also check default collect_events: true and coerced collect_events: false)
    let sse_yaml = r#"
version: "1"
kind: "sse"
target: "https://sse.example.com"
phases:
  - name: "sse_phase"
    executor: "constant-vus"
    vus: 2
    duration: "5s"
scenarios:
  - name: "events"
    steps:
      - sse:
          method: "POST"
          path: "${SSE_PATH}"
          headers:
            max_events: "header-value"
          json:
            topic: "news"
          max_events: "${SSE_MAX_EVENTS}"
          collect_events: "${SSE_COLLECT}"
        checks:
          - min_events: "${MIN_EV}"
            max_events: "${MAX_EV}"
      - sse:
          path: "/v1/default-collect"
"#;
    let sse_env = HashMap::from([
        ("SSE_PATH".to_string(), "/v1/events".to_string()),
        ("SSE_MAX_EVENTS".to_string(), "25".to_string()),
        ("SSE_COLLECT".to_string(), "false".to_string()),
        ("MIN_EV".to_string(), "1".to_string()),
        ("MAX_EV".to_string(), "25".to_string()),
    ]);
    let initial_sse = validate_str(sse_yaml).expect("sse pre-coercion schema must pass");
    let resolved_sse = env::resolve_and_coerce(
        &initial_sse.value,
        &initial_sse.spans,
        &sse_env,
        EnvOptions::default(),
    )
    .expect("sse env coercion must succeed");
    validate_against_schema(
        &resolved_sse.value,
        &initial_sse.spans,
        &resolved_sse.resolved_secrets,
    )
    .expect("sse post-coercion schema must pass");
    let sse_spec: Spec =
        serde_json::from_value(resolved_sse.value).expect("sse Spec must deserialize");
    assert_eq!(sse_spec.kind, SpecKind::Sse);
    let sse_step0 = sse_spec.scenarios[0].steps[0].sse.as_ref().unwrap();
    assert_eq!(sse_step0.method.as_deref(), Some("POST"));
    assert_eq!(sse_step0.path, "/v1/events");
    assert_eq!(sse_step0.max_events, Some(25));
    assert!(!sse_step0.collect_events);
    assert_eq!(sse_spec.scenarios[0].steps[0].checks[0].min_events, Some(1));
    assert_eq!(
        sse_spec.scenarios[0].steps[0].checks[0].max_events,
        Some(25)
    );
    let sse_step1 = sse_spec.scenarios[0].steps[1].sse.as_ref().unwrap();
    assert!(sse_step1.collect_events);
}

#[test]
fn v04_post_coercion_errors_never_echo_resolved_secrets() {
    let yaml = r#"
version: "1"
kind: "ws"
target: "wss://ws.example.com"
telemetry:
  prometheus_remote_write:
    endpoint: "https://prom.example.com/api/v1/write"
    headers:
      Authorization: "Bearer ${PROM_WRITE_TOKEN}"
  otlp:
    endpoint: "https://otel.example.com/v1/metrics"
    headers:
      x-otlp-key: "${OTLP_API_KEY}"
  metrics_server:
    auth_token: "${METRICS_TOKEN}"
phases:
  - name: "ws"
    executor: "constant-vus"
    vus: 1
    duration: "5s"
scenarios:
  - name: "stream"
    steps:
      - ws:
          frames: "${WS_FRAMES}"
        checks:
          - grpc_status: "${GRPC_STATUS}"
"#;
    let initial = validate_str(yaml).expect("pre-coercion schema passes");
    let env = HashMap::from([
        (
            "PROM_WRITE_TOKEN".to_string(),
            "prom-secret-999".to_string(),
        ),
        ("OTLP_API_KEY".to_string(), "otlp-secret-888".to_string()),
        (
            "METRICS_TOKEN".to_string(),
            "metrics-secret-777".to_string(),
        ),
        ("WS_FRAMES".to_string(), "-1".to_string()),
        ("GRPC_STATUS".to_string(), "17".to_string()),
    ]);
    let resolved =
        env::resolve_and_coerce(&initial.value, &initial.spans, &env, EnvOptions::default())
            .expect("integers parse before schema bounds check");
    let err = validate_against_schema(&resolved.value, &initial.spans, &resolved.resolved_secrets)
        .expect_err("out-of-range coerced grpc_status and negative frames must fail schema");
    let rendered = format!("{err:?}");
    assert!(!rendered.contains("prom-secret-999"));
    assert!(!rendered.contains("otlp-secret-888"));
    assert!(!rendered.contains("metrics-secret-777"));
}

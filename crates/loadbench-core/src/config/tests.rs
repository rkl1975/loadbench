use std::collections::HashMap;

use super::loader::validate_against_schema;
use super::*;

const VALID_SPEC: &str = r#"
version: "1"
kind: "http"
target: "https://staging-api.example.com"
phases:
  - name: "warmup"
    executor: "constant-arrival-rate"
    rate: 50
    duration: "15s"
    max_in_flight: 100
    record_metrics: false
scenarios:
  - name: "health"
    steps:
      - get: "/healthz"
        checks:
          - status: 200
"#;

#[test]
fn valid_spec_passes_with_spans() {
    let doc = validate_str(VALID_SPEC).expect("valid spec should pass");
    assert_eq!(doc.value["version"], "1");
    assert!(doc.spans.contains_key("/phases/0/rate"));
}

#[test]
fn yaml_12_fidelity_0777_and_yes_string() {
    let yaml = r#"
version: "1"
kind: "http"
target: "https://staging-api.example.com"
phases:
  - name: yes
    executor: "constant-arrival-rate"
    rate: 0777
    duration: "15s"
    max_in_flight: 100
    record_metrics: false
scenarios:
  - name: "health"
    steps:
      - get: "/healthz"
"#;
    let doc = validate_str(yaml).expect("0777 and unquoted yes in string field are valid YAML 1.2");
    assert_eq!(doc.value["phases"][0]["name"], "yes");
    assert_eq!(doc.value["phases"][0]["rate"], 777);
}

#[test]
fn unquoted_yes_in_boolean_field_fails_with_line_col() {
    let yaml = r#"
version: "1"
kind: "http"
target: "https://staging-api.example.com"
phases:
  - name: "warmup"
    executor: "constant-arrival-rate"
    rate: 10
    duration: "15s"
    record_metrics: yes
scenarios:
  - name: "health"
    steps:
      - get: "/healthz"
"#;
    let err = validate_str(yaml).expect_err("yes in boolean field must fail schema validation");
    match err {
        ConfigError::SchemaValidation(violations) => {
            assert_eq!(violations[0].instance_path, "/phases/0/record_metrics");
            let span = violations[0].span.expect("span must be recorded");
            assert_eq!(span.line, 10);
        }
        other => panic!("unexpected error: {other:?}"),
    }
}

#[test]
fn env_placeholder_in_numeric_field_passes_schema() {
    let yaml = r#"
version: "1"
kind: "http"
target: "https://staging-api.example.com"
phases:
  - name: "peak"
    executor: "constant-arrival-rate"
    rate: "${TARGET_RPS}"
    duration: "30s"
scenarios:
  - name: "health"
    steps:
      - get: "/healthz"
"#;
    validate_str(yaml).expect("${TARGET_RPS} should be accepted by intOrEnv oneOf");
}

#[test]
fn alias_bomb_and_excessive_depth_rejected() {
    let mut bomb = String::from(
        "version: \"1\"\nkind: \"http\"\ntarget: \"https://a.test\"\nx: &a [1,1,1,1,1,1,1,1]\n",
    );
    for i in 0..8 {
        let prev = if i == 0 {
            "a".to_string()
        } else {
            format!("b{}", i - 1)
        };
        bomb.push_str(&format!(
            "b{i}: &b{i} [*{prev}, *{prev}, *{prev}, *{prev}, *{prev}, *{prev}, *{prev}, *{prev}]\n"
        ));
    }
    let err = validate_str(&bomb).expect_err("alias bomb must be rejected");
    assert!(
        matches!(
            err,
            ConfigError::MaxNodesExceeded { .. }
                | ConfigError::UnsupportedYaml { .. }
                | ConfigError::YamlParse(_)
        ),
        "unexpected error for alias bomb: {err:?}"
    );

    let mut deep = String::from("a:\n");
    for i in 1..=70 {
        deep.push_str(&"  ".repeat(i));
        deep.push_str("a:\n");
    }
    deep.push_str(&"  ".repeat(71));
    deep.push_str("1\n");
    let depth_err = validate_str(&deep).expect_err("excessive depth must be rejected");
    assert!(matches!(depth_err, ConfigError::MaxDepthExceeded { .. }));
}

#[test]
fn env_scalar_coercion_and_allow_unresolved_flag() {
    let yaml = r#"
version: "1"
kind: "http"
target: "https://staging-api.example.com"
safety:
  abort_on:
    error_rate: "${MAX_ERR_RATE}"
    window: "${ABORT_WINDOW}"
    min_samples: "${MIN_SAMPLES}"
phases:
  - name: "peak"
    executor: "constant-arrival-rate"
    rate: "${TARGET_RPS}"
    duration: "${PHASE_DURATION}"
    record_metrics: "${RECORD_METRICS}"
scenarios:
  - name: "health"
    steps:
      - get: "/healthz"
        headers:
          Authorization: "Bearer ${API_TOKEN}"
"#;

    // Missing env vars fail when allow_unresolved_env is false.
    let empty_env: HashMap<String, String> = HashMap::new();
    let err = validate_str_with_env(yaml, &empty_env, EnvOptions::default())
        .expect_err("missing env vars must fail");
    assert!(matches!(err, ConfigError::EnvResolution(_)));

    // Unresolved env vars pass when allow_unresolved_env is true.
    let unresolved_ok = validate_str_with_env(
        yaml,
        &empty_env,
        EnvOptions {
            allow_unresolved_env: true,
        },
    )
    .expect("allow_unresolved_env should succeed");
    assert!(unresolved_ok.has_unresolved_env);
    assert!(unresolved_ok.spec.is_none());

    // Full env map coerces integer, float, boolean, duration, and interpolates strings.
    let env = HashMap::from([
        ("MAX_ERR_RATE".to_string(), "0.05".to_string()),
        ("ABORT_WINDOW".to_string(), "10s".to_string()),
        ("MIN_SAMPLES".to_string(), "25".to_string()),
        ("TARGET_RPS".to_string(), "250".to_string()),
        ("PHASE_DURATION".to_string(), "30s".to_string()),
        ("RECORD_METRICS".to_string(), "false".to_string()),
        ("API_TOKEN".to_string(), "super-secret-token".to_string()),
    ]);

    let validated =
        validate_str_with_env(yaml, &env, EnvOptions::default()).expect("coerced spec should pass");
    assert!(!validated.has_unresolved_env);
    assert_eq!(validated.document.value["phases"][0]["rate"], 250);
    assert_eq!(
        validated.document.value["phases"][0]["record_metrics"],
        false
    );

    let spec = validated.spec.expect("typed Spec must be populated");
    assert_eq!(spec.phases[0].rate, Some(250));
    assert!(!spec.phases[0].record_metrics);
    assert_eq!(
        spec.scenarios[0].steps[0]
            .headers
            .get("Authorization")
            .map(String::as_str),
        Some("Bearer super-secret-token")
    );
    let abort_on = spec.safety.abort_on.expect("abort_on present");
    assert!((abort_on.error_rate - 0.05).abs() < f64::EPSILON);
    assert_eq!(abort_on.min_samples, Some(25));
}

#[test]
fn post_coercion_errors_never_echo_resolved_secret_values() {
    let yaml = r#"
version: "1"
kind: "http"
target: "https://staging-api.example.com"
phases:
  - name: "peak"
    executor: "constant-arrival-rate"
    rate: "${TARGET_RPS}"
    duration: "30s"
scenarios:
  - name: "health"
    steps:
      - get: "/healthz"
        headers:
          Authorization: "Bearer ${SECRET_TOKEN}"
"#;
    // Negative integer coerces to -5, then fails post-coercion schema minimum: 0.
    let env_neg = HashMap::from([
        ("TARGET_RPS".to_string(), "-5".to_string()),
        ("SECRET_TOKEN".to_string(), "secret-xyz-987".to_string()),
    ]);
    let err = validate_str_with_env(yaml, &env_neg, EnvOptions::default())
        .expect_err("negative coerced rate must fail schema re-validation");
    let rendered = format!("{err:?}");
    assert!(!rendered.contains("secret-xyz-987"));

    // Non-numeric string fails coercion without echoing the raw value.
    let env_bad = HashMap::from([
        ("TARGET_RPS".to_string(), "secret-bad-value-42".to_string()),
        ("SECRET_TOKEN".to_string(), "secret-xyz-987".to_string()),
    ]);
    let err2 = validate_str_with_env(yaml, &env_bad, EnvOptions::default())
        .expect_err("non-integer env var must fail coercion");
    let rendered2 = format!("{err2:?}");
    assert!(!rendered2.contains("secret-bad-value-42"));
}

#[test]
fn jsonpath_rfc9535_min_len_and_min_matches_semantics() {
    let empty_items = serde_json::json!({"items": []});
    let populated_items = serde_json::json!({"items": [{"id": 1}, {"id": 2}]});

    // Singular query with min_len: 1 fails on empty array, passes on non-empty array.
    let len_check = CheckConfig {
        jsonpath: Some("$.items".to_string()),
        min_len: Some(1),
        ..Default::default()
    };
    assert!(matches!(
        evaluate_check(&len_check, None, Some(&empty_items)),
        Err(CheckFailure::LengthTooShort {
            min: 1,
            actual: 0,
            ..
        })
    ));
    assert!(evaluate_check(&len_check, None, Some(&populated_items)).is_ok());

    // Wildcard query with min_matches / max_matches evaluates NodeList cardinality.
    let matches_check = CheckConfig {
        jsonpath: Some("$.items[*]".to_string()),
        min_matches: Some(1),
        max_matches: Some(2),
        ..Default::default()
    };
    assert!(matches!(
        evaluate_check(&matches_check, None, Some(&empty_items)),
        Err(CheckFailure::TooFewMatches {
            min: 1,
            actual: 0,
            ..
        })
    ));
    assert!(evaluate_check(&matches_check, None, Some(&populated_items)).is_ok());

    // String and Object length checks.
    let payload = serde_json::json!({"name": "loadbench", "meta": {"a": 1, "b": 2}, "count": 5});
    let str_check = CheckConfig {
        jsonpath: Some("$.name".to_string()),
        min_len: Some(4),
        max_len: Some(12),
        ..Default::default()
    };
    assert!(evaluate_check(&str_check, None, Some(&payload)).is_ok());

    let obj_check = CheckConfig {
        jsonpath: Some("$.meta".to_string()),
        min_len: Some(2),
        max_len: Some(2),
        ..Default::default()
    };
    assert!(evaluate_check(&obj_check, None, Some(&payload)).is_ok());

    // Number has no length -> UnsupportedLengthType.
    let num_check = CheckConfig {
        jsonpath: Some("$.count".to_string()),
        min_len: Some(1),
        ..Default::default()
    };
    assert!(matches!(
        evaluate_check(&num_check, None, Some(&payload)),
        Err(CheckFailure::UnsupportedLengthType { kind: "number", .. })
    ));
}

#[test]
fn setup_teardown_and_auth_refresh_deserialize_and_validate_offline() {
    let yaml = r#"
version: "1"
kind: "http"
target: "https://staging-api.example.com"
timeouts:
  connect: "5s"
  tls: "5s"
  request: "30s"
  graceful_stop: "10s"
safety:
  allow_hosts: ["staging-api.example.com"]
  max_rps: 5000
  max_in_flight: 2000
setup:
  - post: "/v1/admin/seed"
    headers:
      Authorization: "Bearer ${ADMIN_SEED_TOKEN}"
    extract:
      tenant_id: { path: "$.tenant_id", secret: false }
teardown:
  - delete: "/v1/admin/seed/{{setup.tenant_id}}"
    headers:
      Authorization: "Bearer ${ADMIN_SEED_TOKEN}"
auth:
  refresh_interval: "10m"
  step:
    post: "/v1/auth/service-token"
    json:
      client_secret: "${SERVICE_CLIENT_SECRET}"
    extract:
      service_jwt: { path: "$.access_token", secret: true }
feeders:
  users:
    path: "./data/users.csv"
    mode: "unique"
    on_exhausted: "stop"
    sensitive_columns: ["password"]
phases:
  - name: "peak"
    executor: "ramping-arrival-rate"
    start_rate: 100
    end_rate: 1000
    duration: "2m"
    max_in_flight: 1500
scenarios:
  - name: "checkout"
    weight: 70
    on_extract_failure: "abort_iteration"
    retry_on:
      statuses: [429, 503]
      max_retries: 2
      backoff: "exponential"
    steps:
      - name: "get_cart"
        get: "/v1/cart"
        extract:
          cart_id: "$.cart.id"
        checks:
          - status: 200
          - jsonpath: "$.items"
            min_len: 1
"#;
    let env = HashMap::from([
        ("ADMIN_SEED_TOKEN".to_string(), "seed-tok".to_string()),
        ("SERVICE_CLIENT_SECRET".to_string(), "svc-sec".to_string()),
    ]);

    let validated = validate_str_with_env(yaml, &env, EnvOptions::default())
        .expect("setup/teardown/auth spec must validate offline");
    let spec = validated.spec.expect("Spec must deserialize");
    assert_eq!(spec.setup.len(), 1);
    assert_eq!(spec.teardown.len(), 1);
    let auth = spec.auth.as_ref().expect("auth must be present");
    assert_eq!(
        auth.refresh_interval_duration().unwrap(),
        Some(std::time::Duration::from_secs(600))
    );
    assert!(auth.step.as_ref().unwrap().extract["service_jwt"].secret);
    assert!(!spec.scenarios[0].steps[0].extract["cart_id"].secret);
    assert_eq!(
        spec.scenarios[0].steps[0].extract["cart_id"].source,
        ExtractSource::JsonPath("$.cart.id".to_string())
    );
}

#[test]
fn over_cap_label_cardinality_fails_validation() {
    let err = validate_str_with_options(VALID_SPEC, false, 4)
        .expect_err("cardinality 6 > cap 4 must fail");
    assert!(matches!(
        err,
        ConfigError::LabelCardinality(crate::metrics::CardinalityError {
            estimated: 6,
            max: 4
        })
    ));
}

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
fn v04_unknown_fields_and_invalid_rhai_sources_fail_schema_with_source_spans() {
    let base_prefix = "\
version: \"1\"
kind: \"http\"
target: \"https://api.example.com\"
phases:
  - name: \"p\"
    executor: \"constant-arrival-rate\"
    rate: 1
    duration: \"1s\"
";
    let cases: &[(&str, &str)] = &[
        (
            "bogus_root: true\nscenarios:\n  - name: \"s\"\n    steps:\n      - get: \"/\"\n",
            "",
        ),
        (
            "grpc:\n  bogus: true\nscenarios:\n  - name: \"s\"\n    steps:\n      - get: \"/\"\n",
            "/grpc",
        ),
        (
            "telemetry:\n  bogus: true\nscenarios:\n  - name: \"s\"\n    steps:\n      - get: \"/\"\n",
            "/telemetry",
        ),
        (
            "telemetry:\n  prometheus_remote_write:\n    endpoint: \"https://prom.test\"\n    bogus: 1\nscenarios:\n  - name: \"s\"\n    steps:\n      - get: \"/\"\n",
            "/telemetry/prometheus_remote_write",
        ),
        (
            "telemetry:\n  otlp:\n    endpoint: \"https://otel.test\"\n    bogus: 1\nscenarios:\n  - name: \"s\"\n    steps:\n      - get: \"/\"\n",
            "/telemetry/otlp",
        ),
        (
            "telemetry:\n  metrics_server:\n    bogus: 1\nscenarios:\n  - name: \"s\"\n    steps:\n      - get: \"/\"\n",
            "/telemetry/metrics_server",
        ),
        (
            "hooks:\n  bogus: 1\nscenarios:\n  - name: \"s\"\n    steps:\n      - get: \"/\"\n",
            "/hooks",
        ),
        (
            "scenarios:\n  - name: \"s\"\n    steps:\n      - grpc:\n          method: \"svc/Method\"\n          bogus: 1\n",
            "/scenarios/0/steps/0/grpc",
        ),
        (
            "scenarios:\n  - name: \"s\"\n    steps:\n      - ws:\n          bogus: 1\n",
            "/scenarios/0/steps/0/ws",
        ),
        (
            "scenarios:\n  - name: \"s\"\n    steps:\n      - sse:\n          path: \"/events\"\n          bogus: 1\n",
            "/scenarios/0/steps/0/sse",
        ),
        (
            "scenarios:\n  - name: \"s\"\n    steps:\n      - get: \"/\"\n        hooks:\n          bogus: 1\n",
            "/scenarios/0/steps/0/hooks",
        ),
        (
            "scenarios:\n  - name: \"s\"\n    steps:\n      - get: \"/\"\n        checks:\n          - status: 200\n            bogus: 1\n",
            "/scenarios/0/steps/0/checks/0",
        ),
    ];

    for (suffix, expected_path) in cases {
        let yaml = format!("{base_prefix}{suffix}");
        let err = validate_str(&yaml).expect_err("unknown field must fail schema validation");
        match err {
            ConfigError::SchemaValidation(violations) => {
                assert_eq!(violations[0].instance_path, *expected_path);
                let span = violations[0].span.expect("span must be recorded");
                assert!(span.line > 0 && span.col > 0);
            }
            other => panic!("unexpected error for {expected_path}: {other:?}"),
        }
    }

    // Invalid RhaiScriptSource forms in JSON Schema
    let invalid_rhai_yamls = [
        "hooks:\n  before_request: \"\"\nscenarios:\n  - name: \"s\"\n    steps:\n      - get: \"/\"\n",
        "hooks:\n  before_request: {}\nscenarios:\n  - name: \"s\"\n    steps:\n      - get: \"/\"\n",
        "hooks:\n  before_request:\n    script: \"a\"\n    path: \"b\"\nscenarios:\n  - name: \"s\"\n    steps:\n      - get: \"/\"\n",
        "hooks:\n  before_request:\n    script: \"\"\nscenarios:\n  - name: \"s\"\n    steps:\n      - get: \"/\"\n",
        "hooks:\n  before_request:\n    path: \"\"\nscenarios:\n  - name: \"s\"\n    steps:\n      - get: \"/\"\n",
        "hooks:\n  before_request:\n    unknown: \"x\"\nscenarios:\n  - name: \"s\"\n    steps:\n      - get: \"/\"\n",
    ];
    for suffix in invalid_rhai_yamls {
        let yaml = format!("{base_prefix}{suffix}");
        let err = validate_str(&yaml).expect_err("invalid rhaiSource must fail schema");
        match err {
            ConfigError::SchemaValidation(violations) => {
                assert!(
                    violations[0]
                        .instance_path
                        .starts_with("/hooks/before_request")
                );
                assert!(violations[0].span.is_some());
            }
            other => panic!("unexpected error for invalid rhaiSource: {other:?}"),
        }
    }

    // Direct RhaiScriptSource serde deserialization validation
    assert!(serde_json::from_value::<RhaiScriptSource>(serde_json::json!("")).is_err());
    assert!(serde_json::from_value::<RhaiScriptSource>(serde_json::json!({})).is_err());
    assert!(
        serde_json::from_value::<RhaiScriptSource>(serde_json::json!({"script": "a", "path": "b"}))
            .is_err()
    );
    assert!(serde_json::from_value::<RhaiScriptSource>(serde_json::json!({"script": ""})).is_err());
    assert!(serde_json::from_value::<RhaiScriptSource>(serde_json::json!({"path": ""})).is_err());
    assert!(
        serde_json::from_value::<RhaiScriptSource>(serde_json::json!({"unknown": "x"})).is_err()
    );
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

fn minimal_http_spec() -> Spec {
    let env: HashMap<String, String> = HashMap::new();
    validate_str_with_env(VALID_SPEC, &env, EnvOptions::default())
        .expect("VALID_SPEC must pass")
        .spec
        .expect("Spec must materialize")
}

#[test]
fn config_error_span_returns_primary_source_span() {
    let yaml = "version: \"1\"\nkind: \"http\"\ntarget: \"https://a.test\"\nphases:\n  - name: \"p\"\n    executor: \"constant-arrival-rate\"\n    rate: 1\n    duration: \"1s\"\n    record_metrics: yes\nscenarios:\n  - name: \"s\"\n    steps:\n      - get: \"/\"\n";
    let err = validate_str(yaml).expect_err("must fail schema");
    let span = err.span().expect("schema error must expose span");
    assert_eq!(span.line, 9);

    let feature_err = ConfigError::UnsupportedFeature {
        feature: "telemetry",
        capability: "otlp",
        path: "/telemetry/otlp".to_string(),
    };
    assert!(feature_err.span().is_none());
    let msg = feature_err.to_string();
    assert!(msg.contains("/telemetry/otlp"));
    assert!(msg.contains("--features telemetry"));
    assert!(msg.contains("--all-features"));
}

#[test]
fn validate_spec_semantics_enforces_target_schemes_grpc_telemetry_hooks_and_lifecycle() {
    // Target schemes per SpecKind
    let mut s = minimal_http_spec();
    s.target = "ws://example.com".to_string();
    assert!(validate_spec_semantics(&s).is_err());
    s.target = "not a url".to_string();
    assert!(validate_spec_semantics(&s).is_err());

    let mut h3 = minimal_http_spec();
    h3.kind = SpecKind::Http3;
    h3.target = "http://insecure.example.com".to_string();
    assert!(validate_spec_semantics(&h3).is_err());
    h3.target = "https://quic.example.com".to_string();
    validate_spec_semantics(&h3).unwrap();

    let mut ws = minimal_http_spec();
    ws.kind = SpecKind::Ws;
    ws.scenarios[0].steps[0] = StepConfig {
        ws: Some(WsStepConfig {
            send_text: Some("hi".to_string()),
            ..Default::default()
        }),
        ..Default::default()
    };
    ws.target = "https://ws.example.com".to_string();
    assert!(validate_spec_semantics(&ws).is_err());
    ws.target = "wss://ws.example.com".to_string();
    validate_spec_semantics(&ws).unwrap();

    let mut sse = minimal_http_spec();
    sse.kind = SpecKind::Sse;
    sse.scenarios[0].steps[0] = StepConfig {
        sse: Some(SseStepConfig {
            path: "/events".to_string(),
            ..Default::default()
        }),
        ..Default::default()
    };
    sse.target = "wss://sse.example.com".to_string();
    assert!(validate_spec_semantics(&sse).is_err());
    sse.target = "https://sse.example.com".to_string();
    validate_spec_semantics(&sse).unwrap();

    let mut grpc = minimal_http_spec();
    grpc.kind = SpecKind::Grpc;
    grpc.target = "grpcs://grpc.example.com:443".to_string();
    grpc.scenarios[0].steps[0] = StepConfig {
        grpc: Some(GrpcStepConfig {
            method: "orders.v1.OrderService/Create".to_string(),
            ..Default::default()
        }),
        ..Default::default()
    };
    // Missing top-level spec.grpc fails
    assert!(validate_spec_semantics(&grpc).is_err());
    // Empty spec.grpc fails
    grpc.grpc = Some(GrpcSpecConfig::default());
    assert!(validate_spec_semantics(&grpc).is_err());
    // Whitespace proto_files entry fails
    grpc.grpc = Some(GrpcSpecConfig {
        proto_files: vec!["  ".to_string()],
        ..Default::default()
    });
    assert!(validate_spec_semantics(&grpc).is_err());
    // Reflection: true passes
    grpc.grpc = Some(GrpcSpecConfig {
        reflection: true,
        ..Default::default()
    });
    validate_spec_semantics(&grpc).unwrap();
    // Wrong target scheme fails
    grpc.target = "ws://grpc.example.com".to_string();
    assert!(validate_spec_semantics(&grpc).is_err());

    // spec.grpc on kind: http fails
    let mut http_with_grpc_cfg = minimal_http_spec();
    http_with_grpc_cfg.grpc = Some(GrpcSpecConfig {
        reflection: true,
        ..Default::default()
    });
    assert!(validate_spec_semantics(&http_with_grpc_cfg).is_err());

    // Telemetry semantic checks
    let mut tel = minimal_http_spec();
    tel.telemetry = Some(TelemetryConfig {
        region: "  ".to_string(),
        ..Default::default()
    });
    assert!(validate_spec_semantics(&tel).is_err());

    tel.telemetry = Some(TelemetryConfig {
        region: "local".to_string(),
        prometheus_remote_write: Some(RemoteWriteSpecConfig {
            endpoint: "ftp://prom.example.com".to_string(),
            headers: Default::default(),
            timeout: "10s".to_string(),
            interval: "10s".to_string(),
        }),
        ..Default::default()
    });
    assert!(validate_spec_semantics(&tel).is_err());

    tel.telemetry = Some(TelemetryConfig {
        region: "local".to_string(),
        otlp: Some(OtlpSpecConfig {
            endpoint: "https://otel.example.com/v1/metrics".to_string(),
            headers: Default::default(),
            timeout: "0s".to_string(),
            interval: "10s".to_string(),
        }),
        ..Default::default()
    });
    assert!(validate_spec_semantics(&tel).is_err());

    tel.telemetry = Some(TelemetryConfig {
        region: "local".to_string(),
        metrics_server: Some(MetricsServerSpecConfig {
            bind: "not-a-socket-addr".to_string(),
            auth_token: None,
        }),
        ..Default::default()
    });
    assert!(validate_spec_semantics(&tel).is_err());

    tel.telemetry = Some(TelemetryConfig {
        region: "local".to_string(),
        metrics_server: Some(MetricsServerSpecConfig {
            bind: "127.0.0.1:9090".to_string(),
            auth_token: Some("   ".to_string()),
        }),
        ..Default::default()
    });
    assert!(validate_spec_semantics(&tel).is_err());

    // Top-level hooks max_operations == 0 fails
    let mut hooked = minimal_http_spec();
    hooked.hooks = Some(HooksConfig {
        max_operations: Some(0),
        ..Default::default()
    });
    assert!(validate_spec_semantics(&hooked).is_err());

    // setup/teardown/auth.step must remain strict HTTP steps (reject ws/grpc/sse), while allowing hooks
    let mut setup_ws = minimal_http_spec();
    setup_ws.setup = vec![StepConfig {
        ws: Some(WsStepConfig::default()),
        ..Default::default()
    }];
    assert!(validate_spec_semantics(&setup_ws).is_err());

    let mut setup_hooks_ok = minimal_http_spec();
    setup_hooks_ok.setup = vec![StepConfig {
        post: Some("/seed".to_string()),
        hooks: Some(HooksConfig {
            max_operations: Some(500),
            ..Default::default()
        }),
        ..Default::default()
    }];
    validate_spec_semantics(&setup_hooks_ok).unwrap();
}

/// Review round 2, finding 9: `${ENV}` in the M6 cost fields (`pricing.<model>.*_per_1m`,
/// `safety.max_estimated_cost_usd`) validates under `--allow-unresolved-env`, and still
/// resolves to numbers when the variables are set.
#[cfg(feature = "llm")]
#[test]
fn allow_unresolved_env_tolerates_placeholders_in_llm_cost_fields() {
    let yaml = r#"
version: "1"
kind: "llm"
target: "http://127.0.0.1:11434"
safety:
  max_estimated_cost_usd: "${COST}"
pricing:
  m:
    input_per_1m: "${IN}"
    output_per_1m: "${OUT}"
    cached_per_1m: "${CACHED}"
    reasoning_per_1m: "${REASONING}"
phases:
  - name: "p"
    executor: "constant-vus"
    vus: 1
    duration: "1s"
scenarios:
  - name: "s"
    steps:
      - sse:
          path: "/v1/chat/completions"
          json: { model: "m", max_tokens: 16 }
"#;
    let empty_env: HashMap<String, String> = HashMap::new();
    let ok = validate_str_with_env(
        yaml,
        &empty_env,
        EnvOptions {
            allow_unresolved_env: true,
        },
    )
    .expect("allow_unresolved_env must allow ${ENV} in LLM cost fields");
    assert!(ok.has_unresolved_env);
    // Strict mode still requires the variables.
    assert!(validate_str_with_env(yaml, &empty_env, EnvOptions::default()).is_err());
    // Resolved: typed numbers.
    let env: HashMap<String, String> = [
        ("COST", "1.5"),
        ("IN", "2"),
        ("OUT", "4"),
        ("CACHED", "0.5"),
        ("REASONING", "4"),
    ]
    .into_iter()
    .map(|(k, v)| (k.to_string(), v.to_string()))
    .collect();
    let spec = validate_str_with_env(yaml, &env, EnvOptions::default())
        .unwrap()
        .spec
        .unwrap();
    assert!(spec.safety.max_estimated_cost_usd.is_some());
}

#[test]
fn allow_unresolved_env_tolerates_env_placeholders_in_target_and_still_rejects_bad_literals() {
    let empty_env: HashMap<String, String> = HashMap::new();
    let placeholder_yaml = r#"
version: "1"
kind: "http"
target: "${TARGET_URL}"
phases:
  - name: "p"
    executor: "constant-arrival-rate"
    rate: 10
    duration: "5s"
scenarios:
  - name: "s"
    steps:
      - get: "/health"
"#;
    let ok = validate_str_with_env(
        placeholder_yaml,
        &empty_env,
        EnvOptions {
            allow_unresolved_env: true,
        },
    )
    .expect("allow_unresolved_env must allow ${TARGET_URL}");
    assert!(ok.has_unresolved_env);

    let bad_target_yaml = r#"
version: "1"
kind: "http"
target: "ws://wrong-scheme.example.com"
phases:
  - name: "p"
    executor: "constant-arrival-rate"
    rate: 10
    duration: "5s"
scenarios:
  - name: "s"
    steps:
      - get: "/health"
        headers:
          Authorization: "Bearer ${UNSET_TOK}"
"#;
    let err = validate_str_with_env(
        bad_target_yaml,
        &empty_env,
        EnvOptions {
            allow_unresolved_env: true,
        },
    )
    .expect_err("literal wrong target scheme must still fail with allow_unresolved_env");
    assert!(matches!(
        err,
        ConfigError::SemanticValidation { ref instance_path, .. } if instance_path == "/target"
    ));
}

#[cfg(not(feature = "protocols"))]
#[test]
fn check_spec_features_rejects_protocols_when_disabled() {
    for (kind, expected_cap) in [
        (SpecKind::Grpc, "grpc"),
        (SpecKind::Ws, "ws"),
        (SpecKind::Sse, "sse"),
    ] {
        let mut s = minimal_http_spec();
        s.kind = kind;
        let err = check_spec_features(&s).expect_err("disabled protocols must fail");
        assert!(matches!(
            err,
            ConfigError::UnsupportedFeature {
                feature: "protocols",
                capability,
                ref path,
            } if capability == expected_cap && path == "/kind"
        ));
    }

    let mut s_grpc = minimal_http_spec();
    s_grpc.grpc = Some(GrpcSpecConfig {
        reflection: true,
        ..Default::default()
    });
    assert!(matches!(
        check_spec_features(&s_grpc),
        Err(ConfigError::UnsupportedFeature {
            feature: "protocols",
            capability: "grpc",
            ref path,
        }) if path == "/grpc"
    ));

    let mut s_step_ws = minimal_http_spec();
    s_step_ws.scenarios[0].steps[0].ws = Some(WsStepConfig::default());
    assert!(matches!(
        check_spec_features(&s_step_ws),
        Err(ConfigError::UnsupportedFeature {
            feature: "protocols",
            capability: "ws",
            ref path,
        }) if path == "/scenarios/0/steps/0/ws"
    ));

    let mut s_setup_sse = minimal_http_spec();
    s_setup_sse.setup = vec![StepConfig {
        sse: Some(SseStepConfig::default()),
        ..Default::default()
    }];
    assert!(matches!(
        check_spec_features(&s_setup_sse),
        Err(ConfigError::UnsupportedFeature {
            feature: "protocols",
            capability: "sse",
            ref path,
        }) if path == "/setup/0/sse"
    ));
}

#[cfg(not(feature = "http3"))]
#[test]
fn check_spec_features_rejects_http3_when_disabled() {
    let mut s = minimal_http_spec();
    s.kind = SpecKind::Http3;
    let err = check_spec_features(&s).expect_err("disabled http3 must fail");
    assert!(matches!(
        err,
        ConfigError::UnsupportedFeature {
            feature: "http3",
            capability: "http3",
            ref path,
        } if path == "/kind"
    ));
}

#[cfg(not(feature = "telemetry"))]
#[test]
fn check_spec_features_rejects_telemetry_when_disabled() {
    let mut s = minimal_http_spec();
    s.telemetry = Some(TelemetryConfig::default());
    assert!(matches!(
        check_spec_features(&s),
        Err(ConfigError::UnsupportedFeature {
            feature: "telemetry",
            capability: "telemetry",
            ref path,
        }) if path == "/telemetry"
    ));

    s.telemetry = Some(TelemetryConfig {
        otlp: Some(OtlpSpecConfig {
            endpoint: "https://otel.example.com/v1/metrics".to_string(),
            headers: Default::default(),
            timeout: "10s".to_string(),
            interval: "10s".to_string(),
        }),
        ..Default::default()
    });
    assert!(matches!(
        check_spec_features(&s),
        Err(ConfigError::UnsupportedFeature {
            feature: "telemetry",
            capability: "otlp",
            ref path,
        }) if path == "/telemetry/otlp"
    ));
}

#[cfg(not(feature = "scripting"))]
#[test]
fn check_spec_features_rejects_scripting_when_disabled() {
    let mut s_top = minimal_http_spec();
    s_top.hooks = Some(HooksConfig {
        max_operations: Some(100),
        ..Default::default()
    });
    assert!(matches!(
        check_spec_features(&s_top),
        Err(ConfigError::UnsupportedFeature {
            feature: "scripting",
            capability: "hooks",
            ref path,
        }) if path == "/hooks"
    ));

    let mut s_step = minimal_http_spec();
    s_step.scenarios[0].steps[0].hooks = Some(HooksConfig::default());
    assert!(matches!(
        check_spec_features(&s_step),
        Err(ConfigError::UnsupportedFeature {
            feature: "scripting",
            capability: "hooks",
            ref path,
        }) if path == "/scenarios/0/steps/0/hooks"
    ));

    let mut s_auth = minimal_http_spec();
    s_auth.auth = Some(AuthConfig {
        refresh_interval: Some("5m".to_string()),
        step: Some(StepConfig {
            post: Some("/auth".to_string()),
            hooks: Some(HooksConfig::default()),
            ..Default::default()
        }),
        ..Default::default()
    });
    assert!(matches!(
        check_spec_features(&s_auth),
        Err(ConfigError::UnsupportedFeature {
            feature: "scripting",
            capability: "hooks",
            ref path,
        }) if path == "/auth/step/hooks"
    ));
}

#[test]
fn allow_unresolved_env_with_unparsed_typed_fields_enforces_feature_gates_and_semantics() {
    let empty_env: HashMap<String, String> = HashMap::new();
    let allow_opts = EnvOptions {
        allow_unresolved_env: true,
    };

    let grpc_yaml = r#"
version: "1"
kind: "grpc"
target: "https://grpc.example.com:443"
grpc:
  reflection: "${UNSET_REFL}"
phases:
  - name: "p"
    executor: "constant-vus"
    vus: "${UNSET_VUS}"
    duration: "5s"
scenarios:
  - name: "s"
    steps:
      - grpc:
          method: "orders.v1.OrderService/Create"
          calls_per_connection: "${UNSET_CALLS}"
        checks:
          - grpc_status: "${UNSET_STATUS}"
"#;
    let grpc_res = validate_str_with_env(grpc_yaml, &empty_env, allow_opts);
    #[cfg(not(feature = "protocols"))]
    assert!(matches!(
        grpc_res,
        Err(ConfigError::UnsupportedFeature {
            feature: "protocols",
            capability: "grpc",
            ref path,
        }) if path == "/kind"
    ));
    #[cfg(feature = "protocols")]
    {
        let validated = grpc_res.expect("grpc with unresolved env placeholders must pass");
        assert!(validated.has_unresolved_env);
        assert!(validated.spec.is_none());
    }

    let ws_yaml = r#"
version: "1"
kind: "ws"
target: "wss://ws.example.com"
phases:
  - name: "p"
    executor: "constant-arrival-rate"
    rate: "${UNSET_RATE}"
    duration: "5s"
scenarios:
  - name: "s"
    steps:
      - ws:
          send_text: "hello"
          frames: "${UNSET_FRAMES}"
"#;
    let ws_res = validate_str_with_env(ws_yaml, &empty_env, allow_opts);
    #[cfg(not(feature = "protocols"))]
    assert!(matches!(
        ws_res,
        Err(ConfigError::UnsupportedFeature {
            feature: "protocols",
            capability: "ws",
            ref path,
        }) if path == "/kind"
    ));
    #[cfg(feature = "protocols")]
    assert!(ws_res.is_ok());

    let sse_yaml = r#"
version: "1"
kind: "sse"
target: "https://sse.example.com"
phases:
  - name: "p"
    executor: "constant-arrival-rate"
    rate: "${UNSET_RATE}"
    duration: "5s"
scenarios:
  - name: "s"
    steps:
      - sse:
          path: "/events"
          max_events: "${UNSET_MAX}"
        checks:
          - min_events: 5
            max_events: "${UNSET_MAX}"
      - sse:
          path: "/events2"
        checks:
          - min_events: "${UNSET_MIN}"
            max_events: 5
"#;
    let sse_res = validate_str_with_env(sse_yaml, &empty_env, allow_opts);
    #[cfg(not(feature = "protocols"))]
    assert!(matches!(
        sse_res,
        Err(ConfigError::UnsupportedFeature {
            feature: "protocols",
            capability: "sse",
            ref path,
        }) if path == "/kind"
    ));
    #[cfg(feature = "protocols")]
    assert!(
        sse_res.is_ok(),
        "min_events: 5 + max_events: ${{UNSET_MAX}} must not fail bogus numeric comparison"
    );

    let h3_yaml = r#"
version: "1"
kind: "http3"
target: "https://quic.example.com"
phases:
  - name: "p"
    executor: "constant-vus"
    vus: "${UNSET_VUS}"
    duration: "5s"
scenarios:
  - name: "s"
    steps:
      - get: "/health"
"#;
    let h3_res = validate_str_with_env(h3_yaml, &empty_env, allow_opts);
    #[cfg(not(feature = "http3"))]
    assert!(matches!(
        h3_res,
        Err(ConfigError::UnsupportedFeature {
            feature: "http3",
            capability: "http3",
            ref path,
        }) if path == "/kind"
    ));
    #[cfg(feature = "http3")]
    assert!(h3_res.is_ok());

    let tel_yaml = r#"
version: "1"
kind: "http"
target: "https://api.example.com"
telemetry:
  otlp:
    endpoint: "https://otel.example.com/v1/metrics"
phases:
  - name: "p"
    executor: "constant-arrival-rate"
    rate: "${UNSET_RATE}"
    duration: "5s"
scenarios:
  - name: "s"
    steps:
      - get: "/health"
"#;
    let tel_res = validate_str_with_env(tel_yaml, &empty_env, allow_opts);
    #[cfg(not(feature = "telemetry"))]
    assert!(matches!(
        tel_res,
        Err(ConfigError::UnsupportedFeature {
            feature: "telemetry",
            capability: "otlp",
            ref path,
        }) if path == "/telemetry/otlp"
    ));
    #[cfg(feature = "telemetry")]
    assert!(tel_res.is_ok());

    let hooks_yaml = r#"
version: "1"
kind: "http"
target: "https://api.example.com"
hooks:
  max_operations: "${UNSET_MAX_OPS}"
  before_request: "fn before_request(req) {}"
phases:
  - name: "p"
    executor: "constant-arrival-rate"
    rate: "${UNSET_RATE}"
    duration: "5s"
scenarios:
  - name: "s"
    steps:
      - get: "/health"
"#;
    let hooks_res = validate_str_with_env(hooks_yaml, &empty_env, allow_opts);
    #[cfg(not(feature = "scripting"))]
    assert!(matches!(
        hooks_res,
        Err(ConfigError::UnsupportedFeature {
            feature: "scripting",
            capability: "hooks",
            ref path,
        }) if path == "/hooks"
    ));
    #[cfg(feature = "scripting")]
    assert!(hooks_res.is_ok());

    // Concrete semantic errors must still fail even when rate/vus are unresolved placeholders.
    let bad_duration_yaml = r#"
version: "1"
kind: "http"
target: "https://api.example.com"
phases:
  - name: "p"
    executor: "constant-arrival-rate"
    rate: "${UNSET_RATE}"
    duration: "0s"
scenarios:
  - name: "s"
    steps:
      - get: "/health"
"#;
    let err = validate_str_with_env(bad_duration_yaml, &empty_env, allow_opts)
        .expect_err("duration: 0s alongside unresolved rate must fail SemanticValidation");
    assert!(matches!(
        err,
        ConfigError::SemanticValidation { ref instance_path, .. } if instance_path == "/phases/0/duration"
    ));

    #[cfg(feature = "http3")]
    {
        let bad_h3_target = r#"
version: "1"
kind: "http3"
target: "http://insecure.example.com"
phases:
  - name: "p"
    executor: "constant-arrival-rate"
    rate: "${UNSET_RATE}"
    duration: "5s"
scenarios:
  - name: "s"
    steps:
      - get: "/"
"#;
        let err = validate_str_with_env(bad_h3_target, &empty_env, allow_opts)
            .expect_err("http:// on http3 alongside unresolved rate must fail");
        assert!(matches!(
            err,
            ConfigError::SemanticValidation { ref instance_path, .. } if instance_path == "/target"
        ));
    }

    #[cfg(feature = "scripting")]
    {
        let bad_hooks_ops = r#"
version: "1"
kind: "http"
target: "https://api.example.com"
hooks:
  max_operations: 0
phases:
  - name: "p"
    executor: "constant-arrival-rate"
    rate: "${UNSET_RATE}"
    duration: "5s"
scenarios:
  - name: "s"
    steps:
      - get: "/"
"#;
        let err = validate_str_with_env(bad_hooks_ops, &empty_env, allow_opts)
            .expect_err("hooks.max_operations: 0 alongside unresolved rate must fail");
        assert!(matches!(
            err,
            ConfigError::SemanticValidation { ref instance_path, .. } if instance_path == "/hooks/max_operations"
        ));
    }

    #[cfg(feature = "protocols")]
    {
        let bad_grpc_method = r#"
version: "1"
kind: "grpc"
target: "https://grpc.example.com"
grpc:
  reflection: true
phases:
  - name: "p"
    executor: "constant-vus"
    vus: "${UNSET_VUS}"
    duration: "5s"
scenarios:
  - name: "s"
    steps:
      - grpc:
          method: "InvalidMethod"
"#;
        let err = validate_str_with_env(bad_grpc_method, &empty_env, allow_opts)
            .expect_err("invalid grpc.method alongside unresolved vus must fail");
        assert!(matches!(
            err,
            ConfigError::SemanticValidation { ref instance_path, .. } if instance_path == "/scenarios/0/steps/0/grpc/method"
        ));

        let bad_http_grpc_check = r#"
version: "1"
kind: "http"
target: "https://api.example.com"
phases:
  - name: "p"
    executor: "constant-arrival-rate"
    rate: "${UNSET_RATE}"
    duration: "5s"
scenarios:
  - name: "s"
    steps:
      - get: "/"
        checks:
          - grpc_status: "${UNSET_STATUS}"
"#;
        let err = validate_str_with_env(bad_http_grpc_check, &empty_env, allow_opts)
            .expect_err("grpc_status placeholder on kind: http must still fail");
        assert!(matches!(
            err,
            ConfigError::SemanticValidation { ref instance_path, .. } if instance_path == "/scenarios/0/steps/0/checks/0/grpc_status"
        ));
    }
}

#[test]
fn allow_unresolved_env_accepts_duration_or_env_placeholders() {
    let empty_env: HashMap<String, String> = HashMap::new();
    let yaml = r#"
version: "1"
kind: "http"
target: "https://api.example.com"
timeouts:
  connect: "${CONNECT_TIMEOUT}"
  tls: "${TLS_TIMEOUT}"
  request: "${REQUEST_TIMEOUT}"
  graceful_stop: "${GRACEFUL_STOP}"
safety:
  abort_on:
    error_rate: 0.25
    window: "${ABORT_WIN}"
auth:
  refresh_interval: "${REFRESH}"
  step:
    post: "/auth/token"
phases:
  - name: "p1"
    executor: "constant-vus"
    vus: 2
    duration: "${PHASE_DUR}"
scenarios:
  - name: "s1"
    steps:
      - get: "/health"
"#;
    let validated = validate_str_with_env(
        yaml,
        &empty_env,
        EnvOptions {
            allow_unresolved_env: true,
        },
    )
    .expect("durationOrEnv placeholders must pass with allow_unresolved_env: true");
    assert!(validated.has_unresolved_env);
    let spec = validated
        .spec
        .expect("Spec must still deserialize when only durationOrEnv fields are unresolved");
    assert!(validate_spec(&spec).is_err());

    // Also passes when combined with an unresolved intOrEnv field.
    let combined = yaml.replace("vus: 2", "vus: \"${UNSET_VUS}\"");
    let combined_res = validate_str_with_env(
        &combined,
        &empty_env,
        EnvOptions {
            allow_unresolved_env: true,
        },
    )
    .expect("durationOrEnv + intOrEnv placeholders must pass");
    assert!(combined_res.has_unresolved_env);
    assert!(combined_res.spec.is_none());
}

#[test]
fn replay_env_coercion_and_secret_redaction_cover_h1_fields() {
    let yaml = r#"
version: "1"
kind: "replay"
target: "http://127.0.0.1:8080"
replay:
  source: "${TRACE_SOURCE}"
  format: "har"
  speed: "${REPLAY_SPEED}"
  allow_mutations: "${ALLOW_MUT}"
  preserve_auth: "${PRESERVE_AUTH}"
  replay_recorded_hosts: "${REPLAY_HOSTS}"
"#;
    let valid_env = HashMap::from([
        ("TRACE_SOURCE".to_string(), "./trace.har".to_string()),
        ("REPLAY_SPEED".to_string(), "2.5".to_string()),
        ("ALLOW_MUT".to_string(), "true".to_string()),
        ("PRESERVE_AUTH".to_string(), "false".to_string()),
        ("REPLAY_HOSTS".to_string(), "true".to_string()),
    ]);
    let validated = validate_str_with_env(yaml, &valid_env, EnvOptions::default())
        .expect("valid replay env vars must coerce and validate");
    assert!(!validated.has_unresolved_env);
    let replay = replay_config_from_value(&validated.document.value)
        .expect("replay config parses")
        .expect("replay block present");
    assert_eq!(replay.source, "./trace.har");
    assert!((replay.speed - 2.5).abs() < f64::EPSILON);
    assert!(replay.allow_mutations);
    assert!(!replay.preserve_auth);
    assert!(replay.replay_recorded_hosts);

    // Out-of-range coerced number fails post-coercion schema validation without echoing value.
    let out_of_range_env = HashMap::from([
        ("TRACE_SOURCE".to_string(), "./trace.har".to_string()),
        ("REPLAY_SPEED".to_string(), "0.0005".to_string()),
        ("ALLOW_MUT".to_string(), "false".to_string()),
        ("PRESERVE_AUTH".to_string(), "false".to_string()),
        ("REPLAY_HOSTS".to_string(), "false".to_string()),
    ]);
    let schema_err = validate_str_with_env(yaml, &out_of_range_env, EnvOptions::default())
        .expect_err("speed below 0.001 must fail post-coercion schema validation");
    assert!(matches!(schema_err, ConfigError::SchemaValidation(_)));
    assert!(!format!("{schema_err}").contains("0.0005"));

    // Invalid scalar coercion rejects without echoing secret env values.
    let bad_bool_env = HashMap::from([
        ("TRACE_SOURCE".to_string(), "./trace.har".to_string()),
        ("REPLAY_SPEED".to_string(), "1.0".to_string()),
        ("ALLOW_MUT".to_string(), "secret-bool-flag".to_string()),
        ("PRESERVE_AUTH".to_string(), "false".to_string()),
        ("REPLAY_HOSTS".to_string(), "false".to_string()),
    ]);
    let env_err = validate_str_with_env(yaml, &bad_bool_env, EnvOptions::default())
        .expect_err("invalid boolean env var must fail coercion");
    assert!(matches!(env_err, ConfigError::EnvResolution(_)));
    assert!(!format!("{env_err:?}").contains("secret-bool-flag"));
}

#[test]
fn replay_validation_runs_across_all_validate_str_with_env_branches() {
    let empty_env: HashMap<String, String> = HashMap::new();
    let allow_opts = EnvOptions {
        allow_unresolved_env: true,
    };

    // Branch 1 (!has_unresolved): literal whitespace source fails SemanticValidation.
    let branch1_bad = r#"
version: "1"
kind: "replay"
target: "http://127.0.0.1:8080"
replay:
  source: "   "
"#;
    let err = validate_str_with_env(branch1_bad, &empty_env, EnvOptions::default())
        .expect_err("whitespace replay.source must fail in branch 1");
    assert!(matches!(
        err,
        ConfigError::SemanticValidation { ref instance_path, .. } if instance_path == "/replay/source"
    ));

    // Branch 1 (!has_unresolved): resolved whitespace env var fails SemanticValidation.
    let branch1_env_ws = r#"
version: "1"
kind: "replay"
target: "http://127.0.0.1:8080"
replay:
  source: "${WS_SRC}"
"#;
    let ws_env = HashMap::from([("WS_SRC".to_string(), "   ".to_string())]);
    let err = validate_str_with_env(branch1_env_ws, &ws_env, EnvOptions::default())
        .expect_err("resolved whitespace replay.source must fail in branch 1");
    assert!(matches!(
        err,
        ConfigError::SemanticValidation { ref instance_path, .. } if instance_path == "/replay/source"
    ));

    // Branch 2 (has_unresolved, Spec deserializes): unresolved /replay/* placeholders succeed.
    let branch2_ok = r#"
version: "1"
kind: "replay"
target: "http://127.0.0.1:8080"
replay:
  source: "${UNSET_SRC}"
  speed: "${UNSET_SPEED}"
  allow_mutations: "${UNSET_MUT}"
  preserve_auth: "${UNSET_AUTH}"
  replay_recorded_hosts: "${UNSET_HOSTS}"
"#;
    let ok2 = validate_str_with_env(branch2_ok, &empty_env, allow_opts)
        .expect("unresolved /replay/* placeholders must pass with allow_unresolved_env");
    assert!(ok2.has_unresolved_env);
    assert!(ok2.spec.is_some());

    // Branch 2 (has_unresolved, Spec deserializes): whitespace source alongside unresolved speed fails.
    let branch2_bad = r#"
version: "1"
kind: "replay"
target: "http://127.0.0.1:8080"
replay:
  source: "   "
  speed: "${UNSET_SPEED}"
"#;
    let err = validate_str_with_env(branch2_bad, &empty_env, allow_opts)
        .expect_err("whitespace replay.source must fail in branch 2");
    assert!(matches!(
        err,
        ConfigError::SemanticValidation { ref instance_path, .. } if instance_path == "/replay/source"
    ));

    // Branch 3 (has_unresolved, Spec fails direct deserialization due to safety.max_rps placeholder):
    let branch3_ok = r#"
version: "1"
kind: "replay"
target: "http://127.0.0.1:8080"
safety:
  max_rps: "${UNSET_RPS}"
replay:
  source: "${UNSET_SRC}"
  speed: "${UNSET_SPEED}"
"#;
    let ok3 = validate_str_with_env(branch3_ok, &empty_env, allow_opts)
        .expect("unresolved replay + safety.max_rps must pass in branch 3");
    assert!(ok3.has_unresolved_env);
    assert!(ok3.spec.is_none());

    let branch3_bad = r#"
version: "1"
kind: "replay"
target: "http://127.0.0.1:8080"
safety:
  max_rps: "${UNSET_RPS}"
replay:
  source: "   "
  speed: "${UNSET_SPEED}"
"#;
    let err = validate_str_with_env(branch3_bad, &empty_env, allow_opts)
        .expect_err("whitespace replay.source must fail in branch 3");
    assert!(matches!(
        err,
        ConfigError::SemanticValidation { ref instance_path, .. } if instance_path == "/replay/source"
    ));
}

#[test]
fn required_features_flag_llm_for_spec_and_policy_cost_controls() {
    let mut s = minimal_http_spec();
    assert!(required_spec_features(&s).is_empty());

    s.safety.max_estimated_cost_usd = Some(100_000);
    let req = required_spec_features(&s);
    assert_eq!(
        req,
        vec![(
            "llm",
            "max_estimated_cost_usd",
            "/safety/max_estimated_cost_usd".to_string()
        )]
    );
    let slim = CompiledFeatures {
        protocols: true,
        http3: true,
        telemetry: true,
        scripting: true,
        llm: false,
        m5_spec: true,
        wasm_hooks: false,
        object_store: false,
        ceiling_presence: false,
    };
    assert!(CompiledFeatures::current().ceiling_presence);
    assert!(CompiledFeatures::current().supports("ceiling-presence"));
    assert!(CompiledFeatures::current().supports("ceiling_presence"));
    assert!(!slim.supports("ceiling-presence"));
    assert!(!slim.supports("ceiling_presence"));
    assert!(matches!(
        check_spec_features_against(&s, slim),
        Err(ConfigError::UnsupportedFeature {
            feature: "llm",
            capability: "max_estimated_cost_usd",
            ref path,
        }) if path == "/safety/max_estimated_cost_usd"
    ));

    s.safety.max_estimated_cost_usd = None;
    s.pricing.insert(
        "gpt-4o-mini".to_string(),
        crate::safety::ModelPricing {
            input_per_1m: 150,
            output_per_1m: 600,
            cached_per_1m: None,
            reasoning_per_1m: None,
        },
    );
    assert_eq!(
        required_spec_features(&s),
        vec![("llm", "pricing", "/pricing".to_string())]
    );

    let val = serde_json::json!({
        "version": "1",
        "kind": "http",
        "target": "http://127.0.0.1:8080",
        "safety": { "max_estimated_cost_usd": 0.5 },
        "scenarios": [{ "name": "s", "steps": [{ "get": "/" }] }]
    });
    #[cfg(not(feature = "llm"))]
    assert!(matches!(
        check_value_features(&val),
        Err(ConfigError::UnsupportedFeature {
            feature: "llm",
            capability: "max_estimated_cost_usd",
            ref path,
        }) if path == "/safety/max_estimated_cost_usd"
    ));
    #[cfg(feature = "llm")]
    assert!(check_value_features(&val).is_ok());

    // Policy-level helpers: plain HTTP spec + active policy cap or pricing requires `llm`.
    let plain = minimal_http_spec();
    let cap_policy = crate::safety::EffectivePolicy {
        max_estimated_cost_usd: Some(50_000),
        ..Default::default()
    };
    assert_eq!(
        required_policy_features(&cap_policy),
        vec![(
            "llm",
            "llm_cost_cap",
            "/safety/max_estimated_cost_usd".to_string()
        )]
    );
    assert!(matches!(
        check_policy_features_against(&cap_policy, slim),
        Err(ConfigError::UnsupportedFeature {
            feature: "llm",
            capability: "llm_cost_cap",
            ..
        })
    ));
    let mut pricing_policy = crate::safety::EffectivePolicy::default();
    pricing_policy.pricing.insert(
        "*".to_string(),
        crate::safety::ModelPricing {
            input_per_1m: 100,
            output_per_1m: 200,
            cached_per_1m: None,
            reasoning_per_1m: None,
        },
    );
    assert_eq!(
        required_policy_features(&pricing_policy),
        vec![("llm", "llm_pricing", "/pricing".to_string())]
    );
    assert_eq!(
        required_run_features(&plain, &cap_policy),
        vec![(
            "llm",
            "llm_cost_cap",
            "/safety/max_estimated_cost_usd".to_string()
        )]
    );
    // No duplicate `"llm"` entry when both spec and policy require `llm`.
    let mut llm_spec = minimal_http_spec();
    llm_spec.kind = SpecKind::Llm;
    let merged = required_run_features(&llm_spec, &cap_policy);
    assert_eq!(
        merged.iter().filter(|(f, _, _)| *f == "llm").count(),
        1,
        "{merged:?}"
    );
}

mod wasm_hook_config_tests {
    use super::super::*;

    const BASE: &str = "\
version: \"1\"
kind: \"http\"
target: \"https://api.example.com\"
phases:
  - name: \"p\"
    executor: \"constant-arrival-rate\"
    rate: 1
    duration: \"1s\"
";

    fn spec_with_hooks(hooks: &str) -> String {
        format!("{BASE}{hooks}scenarios:\n  - name: \"s\"\n    steps:\n      - get: \"/\"\n")
    }

    #[test]
    fn wasm_hook_values_pass_schema_and_deserialize() {
        for hooks in [
            "hooks:\n  before_request:\n    wasm_path: \"hooks/sign.wasm\"\n",
            "hooks:\n  after_response:\n    wasm_inline: \"AGFzbQEAAAA=\"\n",
        ] {
            let yaml = spec_with_hooks(hooks);
            let doc = validate_str(&yaml).expect("wasm hook value must pass schema");
            let spec: Spec = serde_json::from_value(doc.value).expect("deserialize");
            let blocks = spec_hooks_blocks(&spec);
            assert_eq!(blocks.len(), 1);
            assert!(blocks[0].1.has_wasm());
            assert!(!blocks[0].1.needs_rhai());
            assert!(spec_has_wasm_hooks(&spec));
            let required = required_spec_features(&spec);
            assert!(
                required.iter().any(|(f, c, p)| *f == "wasm-hooks"
                    && *c == "wasm_hooks"
                    && p.starts_with("/hooks/")),
                "{required:?}"
            );
            assert!(!required.iter().any(|(f, _, _)| *f == "scripting"));
            let no_wasm = CompiledFeatures {
                wasm_hooks: false,
                ..CompiledFeatures::current()
            };
            assert!(matches!(
                check_spec_features_against(&spec, no_wasm),
                Err(ConfigError::UnsupportedFeature {
                    feature: "wasm-hooks",
                    ..
                })
            ));
            let with_wasm = CompiledFeatures {
                wasm_hooks: true,
                ..CompiledFeatures::current()
            };
            assert!(with_wasm.supports("wasm-hooks"));
        }
    }

    #[test]
    fn hybrid_and_double_wasm_values_are_rejected() {
        for hooks in [
            "hooks:\n  before_request:\n    script: \"x\"\n    wasm_path: \"a.wasm\"\n",
            "hooks:\n  before_request:\n    path: \"a.rhai\"\n    wasm_inline: \"AGFzbQEAAAA=\"\n",
            "hooks:\n  before_request:\n    wasm_path: \"a.wasm\"\n    wasm_inline: \"AGFzbQEAAAA=\"\n",
            "hooks:\n  before_request:\n    wasm_path: \"\"\n",
        ] {
            let yaml = spec_with_hooks(hooks);
            assert!(
                matches!(validate_str(&yaml), Err(ConfigError::SchemaValidation(_))),
                "schema must reject {hooks}"
            );
        }
        for value in [
            serde_json::json!({"script": "x", "wasm_path": "a.wasm"}),
            serde_json::json!({"path": "a.rhai", "wasm_inline": "AGFz"}),
            serde_json::json!({"wasm_path": "a.wasm", "wasm_inline": "AGFz"}),
            serde_json::json!({"wasm_inline": ""}),
        ] {
            assert!(
                serde_json::from_value::<RhaiScriptSource>(value.clone()).is_err(),
                "{value}"
            );
        }
        let hybrid = RhaiScriptSource {
            script: Some("x".into()),
            wasm_path: Some("a.wasm".into()),
            ..Default::default()
        };
        let hooks = HooksConfig {
            before_request: Some(hybrid),
            ..Default::default()
        };
        assert!(matches!(
            lifecycle::validate_hooks(&hooks, "/hooks"),
            Err(ConfigError::SemanticValidation { ref instance_path, ref message })
                if instance_path == "/hooks/before_request" && message.contains("cannot mix")
        ));
    }

    #[test]
    fn mixed_rhai_and_wasm_blocks_require_both_features() {
        let yaml = spec_with_hooks(
            "hooks:\n  before_request: \"fn before_request(req) {}\"\n  after_response:\n    wasm_path: \"a.wasm\"\n",
        );
        let doc = validate_str(&yaml).expect("schema");
        let spec: Spec = serde_json::from_value(doc.value).expect("deserialize");
        let features: Vec<&str> = required_spec_features(&spec)
            .into_iter()
            .map(|(f, _, _)| f)
            .collect();
        assert!(features.contains(&"scripting"));
        assert!(features.contains(&"wasm-hooks"));
    }

    #[test]
    fn object_store_feature_parity_covers_specs_values_and_compiled_features() {
        assert_eq!(
            CompiledFeatures::current().object_store,
            cfg!(feature = "object-store")
        );
        assert_eq!(
            CompiledFeatures::current().supports("object-store"),
            cfg!(feature = "object-store")
        );
        assert_eq!(
            CompiledFeatures::current().supports("object_store"),
            cfg!(feature = "object-store")
        );
        let no_obj = CompiledFeatures {
            object_store: false,
            ..CompiledFeatures::current()
        };
        assert_eq!(
            no_obj.missing_from(&["object-store", "m5-spec"]),
            vec!["object-store"]
        );
        let with_obj = CompiledFeatures {
            object_store: true,
            ..no_obj
        };
        assert!(
            with_obj
                .missing_from(&["object-store", "m5-spec"])
                .is_empty()
        );

        let s3_yaml = format!(
            "{BASE}feeders:\n  users:\n    path: \"s3://bucket/users.csv\"\n    mode: \"unique\"\nscenarios:\n  - name: \"s\"\n    steps:\n      - get: \"/{{{{users.id}}}}\"\n"
        );
        let s3_spec: Spec = serde_json::from_value(validate_str(&s3_yaml).unwrap().value).unwrap();
        assert_eq!(
            required_spec_features(&s3_spec),
            vec![(
                "object-store",
                "object_store",
                "/feeders/users/path".to_string()
            )]
        );
        let err = check_spec_features_against(&s3_spec, no_obj).unwrap_err();
        let msg = err.to_string();
        assert!(
            msg.contains("object-store") && msg.contains("object_store"),
            "{msg}"
        );
        assert!(matches!(
            err,
            ConfigError::UnsupportedFeature {
                feature: "object-store",
                capability: "object_store",
                ref path,
            } if path == "/feeders/users/path"
        ));
        assert!(check_spec_features_against(&s3_spec, with_obj).is_ok());

        // Remote https:// anonymous feeder also requires object-store.
        let https_val = serde_json::json!({
            "version": "1",
            "kind": "http",
            "target": "https://api.example.com",
            "feeders": { "u": { "path": "https://cdn.example.com/u.csv" } },
            "scenarios": [{ "name": "s", "steps": [{ "get": "/" }] }]
        });
        let val_err = check_value_features_against(&https_val, no_obj).unwrap_err();
        assert!(matches!(
            val_err,
            ConfigError::UnsupportedFeature {
                feature: "object-store",
                capability: "object_store",
                ref path,
            } if path == "/feeders/u/path"
        ));
        assert!(check_value_features_against(&https_val, with_obj).is_ok());

        // Feeder with unresolved path + object_store block also requires object-store.
        let unresolved_store_val = serde_json::json!({
            "version": "1",
            "kind": "http",
            "target": "https://api.example.com",
            "feeders": {
                "u": {
                    "path": "${FEEDER_URI}",
                    "object_store": { "region": "us-east-1" }
                }
            },
            "scenarios": [{ "name": "s", "steps": [{ "get": "/" }] }]
        });
        let store_err = check_value_features_against(&unresolved_store_val, no_obj).unwrap_err();
        assert!(matches!(
            store_err,
            ConfigError::UnsupportedFeature {
                feature: "object-store",
                capability: "object_store",
                ref path,
            } if path == "/feeders/u/object_store"
        ));
        assert!(check_value_features_against(&unresolved_store_val, with_obj).is_ok());

        // Local file feeder does not require object-store.
        let local_val = serde_json::json!({
            "version": "1",
            "kind": "http",
            "target": "https://api.example.com",
            "feeders": { "u": { "path": "data/users.csv" } },
            "scenarios": [{ "name": "s", "steps": [{ "get": "/" }] }]
        });
        assert!(check_value_features_against(&local_val, no_obj).is_ok());
    }

    #[test]
    fn validate_step_targets_fails_closed_on_deny_all_hosts() {
        let yaml = r#"
version: "1"
kind: http
target: "https://api.example.com"
phases:
  - name: p
    executor: constant-vus
    vus: 1
    duration: 1s
scenarios:
  - name: s
    steps:
      - get: "/health"
"#;
        let spec = validate_str_with_env(
            yaml,
            &ProcessEnv,
            EnvOptions {
                allow_unresolved_env: false,
            },
        )
        .unwrap()
        .spec
        .unwrap();
        let deny_all = crate::safety::SsrfPolicy {
            deny_all_hosts: true,
            ..Default::default()
        };
        let err = validate_step_targets(&spec, &deny_all).unwrap_err();
        assert!(
            matches!(err, ConfigError::SemanticValidation { ref instance_path, .. } if instance_path == "/target"),
            "expected /target SemanticValidation, got {err:?}"
        );

        // Full-URL step path also fails closed when target is not checked or after target.
        let full_url_yaml = r#"
version: "1"
kind: http
target: "https://api.example.com"
phases:
  - name: p
    executor: constant-vus
    vus: 1
    duration: 1s
scenarios:
  - name: s
    steps:
      - get: "https://other.example.com/hook"
"#;
        let full_spec = validate_str_with_env(
            full_url_yaml,
            &ProcessEnv,
            EnvOptions {
                allow_unresolved_env: false,
            },
        )
        .unwrap()
        .spec
        .unwrap();
        let err_full = validate_step_targets(&full_spec, &deny_all).unwrap_err();
        assert!(
            matches!(err_full, ConfigError::SemanticValidation { .. }),
            "expected SemanticValidation, got {err_full:?}"
        );
    }
}

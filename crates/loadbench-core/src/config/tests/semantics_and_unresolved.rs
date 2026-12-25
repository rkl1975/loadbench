use std::collections::HashMap;

use super::super::*;
use super::helpers::minimal_http_spec;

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

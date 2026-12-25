use std::collections::HashMap;

use super::super::*;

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

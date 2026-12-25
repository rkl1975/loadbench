use super::super::*;
use super::helpers::VALID_SPEC;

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

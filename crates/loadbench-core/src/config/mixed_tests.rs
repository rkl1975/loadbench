//! `kind: mixed` schema, semantics, feature-gate, and extraction tests (M5-F1).

use std::collections::HashMap;

use serde_json::{Value, json};

use super::loader::normalize_unresolved_placeholders_for_semantics;
use super::semantics::validate_spec_semantics_inner;
use super::*;
use crate::safety::SsrfPolicy;

const ALL_STEPS: &str = r#"      - post: "/login"
        extract:
          token: { path: "$.token", secret: true }
          session: { header: "x-session-id" }
      - get: "/h3"
        protocol: "http3"
        target: "https://h3.example.com"
      - grpc: { method: "pkg.Svc/Call", metadata: { authorization: "Bearer {{token}}" } }
        target: "grpcs://grpc.example.com:443"
        extract:
          trace: { grpc_metadata: "x-trace-id" }
      - ws: { path: "/live" }
      - sse: { path: "/events" }
"#;

fn mixed_yaml(grpc: bool, steps: &str) -> String {
    let grpc_block = if grpc {
        "grpc:\n  reflection: true\n"
    } else {
        ""
    };
    format!(
        "version: \"1\"\nkind: \"mixed\"\ntarget: \"https://api.example.com\"\n{grpc_block}phases:\n  - name: \"p\"\n    executor: \"constant-vus\"\n    vus: 1\n    duration: \"1s\"\nscenarios:\n  - name: \"journey\"\n    steps:\n{steps}"
    )
}

fn parse(yaml: &str) -> Spec {
    let doc = validate_str(yaml).expect("schema-valid");
    serde_json::from_value(doc.value).expect("deserializes")
}

fn semantic_error(yaml: &str) -> (String, String) {
    match validate_spec_semantics(&parse(yaml)) {
        Err(ConfigError::SemanticValidation {
            instance_path,
            message,
        }) => (instance_path, message),
        other => panic!("expected semantic error, got {other:?}"),
    }
}

#[test]
fn all_protocols_validate_and_resolve() {
    let spec = parse(&mixed_yaml(true, ALL_STEPS));
    validate_spec_semantics(&spec).expect("mixed spec is semantically valid");
    let kinds: Vec<SpecKind> = spec.scenarios[0]
        .steps
        .iter()
        .map(|s| s.resolve_kind(spec.kind, "/x").unwrap())
        .collect();
    assert_eq!(
        kinds,
        [
            SpecKind::Http,
            SpecKind::Http3,
            SpecKind::Grpc,
            SpecKind::Ws,
            SpecKind::Sse
        ]
    );
    assert!(spec_requires_grpc(&spec) && spec_requires_ws(&spec));
    let targets: Vec<String> = scenario_targets(&spec).into_iter().map(|t| t.1).collect();
    assert_eq!(
        targets,
        [
            "https://api.example.com",
            "https://h3.example.com",
            "grpcs://grpc.example.com:443",
            "wss://api.example.com"
        ]
    );

    let features: Vec<&str> = required_spec_features(&spec).iter().map(|f| f.0).collect();
    assert_eq!(features, ["protocols", "http3", "m5-spec"]);

    // Specs survive the JSON round trip used to ship them to cluster workers.
    let shipped = serde_json::to_string(&spec).unwrap();
    assert_eq!(serde_json::from_str::<Spec>(&shipped).unwrap(), spec);
}

#[test]
fn missing_features_are_rejected_for_typed_and_raw_documents() {
    for (feature, enabled, steps, grpc, path) in [
        (
            "http3",
            cfg!(feature = "http3"),
            "      - get: \"/\"\n        protocol: \"http3\"\n",
            false,
            "/scenarios/0/steps/0/protocol",
        ),
        (
            "protocols",
            cfg!(feature = "protocols"),
            "      - get: \"/\"\n      - ws: {}\n",
            false,
            "/scenarios/0/steps/1/ws",
        ),
    ] {
        let yaml = mixed_yaml(grpc, steps);
        let doc = validate_str(&yaml).unwrap();
        for result in [
            check_spec_features(&parse(&yaml)),
            check_value_features(&doc.value),
        ] {
            match result {
                Ok(()) => assert!(enabled, "{feature} must be rejected when disabled"),
                Err(ConfigError::UnsupportedFeature {
                    feature: f,
                    path: p,
                    ..
                }) => {
                    assert!(!enabled);
                    assert_eq!((f, p.as_str()), (feature, path));
                }
                other => panic!("unexpected {other:?}"),
            }
        }
    }
}

#[test]
fn slim_builds_reject_mixed_steps_with_exit_3_errors() {
    // Exercised under every feature set, unlike the cfg-dependent test above.
    let spec = parse(&mixed_yaml(true, ALL_STEPS));
    let slim = CompiledFeatures {
        m5_spec: true,
        ..CompiledFeatures::default()
    };
    match check_spec_features_against(&spec, slim) {
        Err(ConfigError::UnsupportedFeature { feature, path, .. }) => {
            assert_eq!((feature, path.as_str()), ("protocols", "/grpc"));
        }
        other => panic!("{other:?}"),
    }
    let no_h3 = CompiledFeatures {
        protocols: true,
        ..slim
    };
    assert!(matches!(
        check_spec_features_against(&spec, no_h3),
        Err(ConfigError::UnsupportedFeature {
            feature: "http3",
            ..
        })
    ));
    assert!(
        check_spec_features_against(
            &spec,
            CompiledFeatures {
                http3: true,
                ..no_h3
            }
        )
        .is_ok()
    );
}

#[test]
fn ambiguous_or_misplaced_step_fields_are_rejected() {
    for (steps, path) in [
        ("      - name: \"empty\"\n", "/scenarios/0/steps/0"),
        (
            "      - get: \"/\"\n        ws: {}\n",
            "/scenarios/0/steps/0",
        ),
        (
            "      - ws: {}\n        protocol: \"http\"\n",
            "/scenarios/0/steps/0/protocol",
        ),
        (
            "      - ws: {}\n        target: \"https://x.example.com\"\n",
            "/scenarios/0/steps/0/target",
        ),
        (
            "      - get: \"/\"\n        protocol: \"http3\"\n        target: \"http://x.example.com\"\n",
            "/scenarios/0/steps/0/target",
        ),
        (
            "      - get: \"/\"\n        extract: { a: { grpc_metadata: \"x\" } }\n",
            "/scenarios/0/steps/0/extract/a/grpc_metadata",
        ),
        (
            "      - get: \"/\"\n        checks: [{ grpc_status: 0 }]\n",
            "/scenarios/0/steps/0/checks/0/grpc_status",
        ),
    ] {
        assert_eq!(semantic_error(&mixed_yaml(false, steps)).0, path, "{steps}");
    }

    let no_descriptors = mixed_yaml(false, "      - grpc: { method: \"a.B/C\" }\n");
    assert_eq!(semantic_error(&no_descriptors).0, "/grpc");
    let unused_descriptors = mixed_yaml(true, "      - get: \"/\"\n");
    assert_eq!(semantic_error(&unused_descriptors).0, "/grpc");
}

#[test]
fn target_and_protocol_stay_invalid_outside_mixed_scenarios() {
    for field in ["target: \"https://x.example.com\"", "protocol: \"http3\""] {
        let single = mixed_yaml(false, &format!("      - get: \"/\"\n        {field}\n"))
            .replace("\"mixed\"", "\"http\"");
        assert!(semantic_error(&single).1.contains("kind is 'mixed'"));

        let setup = format!(
            "{}setup:\n  - get: \"/\"\n    {field}\n",
            mixed_yaml(false, "      - get: \"/\"\n")
        );
        assert!(semantic_error(&setup).0.starts_with("/setup/0/"));
    }
}

#[test]
fn step_targets_obey_allow_hosts_and_ssrf_policy() {
    let steps = "      - get: \"/\"\n        target: \"https://evil.example.net\"\n";
    let yaml = mixed_yaml(false, steps) + "safety:\n  allow_hosts: [\"api.example.com\"]\n";
    let (path, message) = semantic_error(&yaml);
    assert_eq!(path, "/scenarios/0/steps/0/target");
    assert!(message.contains("allow_hosts"));

    let metadata = parse(&mixed_yaml(
        false,
        "      - get: \"/\"\n        target: \"http://169.254.169.254\"\n",
    ));
    assert!(validate_step_targets(&metadata, &SsrfPolicy::default()).is_err());
    let allowed = SsrfPolicy {
        allow_metadata: true,
        ..Default::default()
    };
    assert!(validate_step_targets(&metadata, &allowed).is_ok());
}

#[test]
fn step_target_resolves_env_placeholders() {
    let yaml = mixed_yaml(
        false,
        "      - get: \"/\"\n        target: \"${STEP_TARGET}\"\n",
    );
    let env = HashMap::from([(
        "STEP_TARGET".to_string(),
        "https://b.example.com".to_string(),
    )]);
    let spec = validate_str_with_env(&yaml, &env, EnvOptions::default())
        .unwrap()
        .spec
        .unwrap();
    assert_eq!(
        spec.scenarios[0].steps[0].target.as_deref(),
        Some("https://b.example.com")
    );
    let unresolved = EnvOptions {
        allow_unresolved_env: true,
    };
    assert!(validate_str_with_env(&yaml, &HashMap::<String, String>::new(), unresolved).is_ok());
}

#[test]
fn extract_schema_is_one_of_without_regex() {
    let step = |extract: &str| {
        validate_str(&mixed_yaml(
            false,
            &format!("      - get: \"/\"\n        extract: {{ v: {extract} }}\n"),
        ))
    };
    for ok in [
        "\"$.a\"",
        "{ path: \"$.a\" }",
        "{ header: \"x-a\", secret: true }",
        "{ grpc_metadata: \"x-a\" }",
    ] {
        assert!(step(ok).is_ok(), "{ok}");
    }
    for bad in [
        "{ regex: \"a\" }",
        "{ secret: true }",
        "{ path: \"$.a\", header: \"x\" }",
        "{ header: \"x\", grpc_metadata: \"x\" }",
        "{ header: \"x\", bogus: 1 }",
    ] {
        assert!(step(bad).is_err(), "{bad}");
        let value: Value = match bad {
            "{ regex: \"a\" }" => json!({ "regex": "a" }),
            _ => continue,
        };
        assert!(serde_json::from_value::<ExtractConfig>(value).is_err());
    }
}

#[test]
fn sensitive_sources_and_names_are_secret() {
    let cfg = |source, secret| ExtractConfig { source, secret };
    let header = |h: &str| ExtractSource::Header(h.to_string());
    let meta = |h: &str| ExtractSource::GrpcMetadata(h.to_string());
    assert!(cfg(header("Authorization"), false).is_secret("v"));
    assert!(cfg(meta("x-auth-token"), false).is_secret("v"));
    assert!(cfg(meta("session-jwt"), false).is_secret("v"));
    assert!(cfg(header("x-id"), true).is_secret("v"));
    assert!(cfg(header("x-id"), false).is_secret("api_key"));
    assert!(!cfg(header("x-id"), false).is_secret("order_id"));
}

#[test]
fn every_shipped_example_is_valid() {
    let dir = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../../examples");
    let mut checked = 0;
    for entry in std::fs::read_dir(dir).unwrap() {
        let path = entry.unwrap().path();
        let text = std::fs::read_to_string(&path).unwrap_or_default();
        if path.extension().is_none_or(|e| e != "yaml") || !text.contains("scenarios:") {
            continue;
        }
        let doc = validate_str(&text).unwrap_or_else(|e| panic!("{}: {e}", path.display()));
        let mut value = doc.value;
        normalize_unresolved_placeholders_for_semantics(&mut value);
        let spec: Spec = serde_json::from_value(value).unwrap();
        validate_spec_semantics_inner(&spec, true)
            .unwrap_or_else(|e| panic!("{}: {e}", path.display()));
        checked += 1;
    }
    assert!(checked >= 9, "found only {checked} example specs");
}

#[test]
fn cardinality_sums_per_step_multipliers() {
    let doc = validate_str(&mixed_yaml(true, ALL_STEPS)).unwrap();
    // http 1 + http3 2 + grpc 1 + ws 2 + sse 3 = 9 series steps.
    let expected = 9 * crate::metrics::STATUS_CLASS_COUNT;
    assert_eq!(
        crate::metrics::validate_spec_json_cardinality(&doc.value, false, expected),
        Ok(expected)
    );
    assert!(
        crate::metrics::validate_spec_json_cardinality(&doc.value, false, expected - 1).is_err()
    );
}

#[test]
fn review_edge_cases() {
    // Upper-case schemes still map to WebSocket schemes for inheriting ws steps.
    let upper = mixed_yaml(false, "      - ws: {}\n").replace("https://api", "HTTPS://api");
    validate_spec_semantics(&parse(&upper)).unwrap();
    assert_eq!(
        scenario_targets(&parse(&upper))[0].1,
        "wss://api.example.com"
    );

    // `graphql_no_errors: false` means "off" everywhere, including gRPC steps.
    let off = mixed_yaml(
        true,
        "      - grpc: { method: a.B/C }\n        checks: [{ grpc_status: 0, graphql_no_errors: false }]\n",
    );
    validate_spec_semantics(&parse(&off)).unwrap();

    // Unresolved header names are checked once resolved, not before.
    let pending = mixed_yaml(
        false,
        "      - get: /\n        extract: { s: { header: \"${HDR}\" } }\n",
    );
    let unresolved = EnvOptions {
        allow_unresolved_env: true,
    };
    assert!(validate_str_with_env(&pending, &HashMap::<String, String>::new(), unresolved).is_ok());

    // graphql-sse with collect_events off could never pass its checks.
    let uncollected = mixed_yaml(
        false,
        "      - sse: { path: /, preset: graphql-sse, collect_events: false, graphql: { query: a } }\n",
    );
    assert_eq!(
        semantic_error(&uncollected).0,
        "/scenarios/0/steps/0/sse/collect_events"
    );
}

#[test]
fn allow_hosts_rejects_disallowed_spec_target_lifecycle_and_full_url_step_paths() {
    // 1. Disallowed top-level spec.target on kind: http
    let bad_spec_target = r#"
version: "1"
kind: "http"
target: "https://evil.example.com"
safety:
  allow_hosts: ["allowed.example.com"]
phases:
  - { name: p, executor: constant-vus, vus: 1, duration: 1s }
scenarios:
  - name: s
    steps:
      - { get: "/ok" }
"#;
    let err = validate_str_with_env(
        bad_spec_target,
        &HashMap::<String, String>::new(),
        EnvOptions::default(),
    )
    .unwrap_err();
    assert!(
        matches!(
            err,
            ConfigError::SemanticValidation { ref instance_path, ref message }
                if instance_path == "/target" && message.contains("allow_hosts")
        ),
        "{err:?}"
    );

    // 2. Disallowed full URLs in mixed ws.path, sse.path, http3 get:, and http get:
    for (step_yaml, expected_path) in [
        (
            "      - get: \"http://evil.example.com:8080/secret\"\n",
            "/scenarios/0/steps/0/get",
        ),
        (
            "      - ws: { path: \"wss://evil.example.com:8443/ws\" }\n",
            "/scenarios/0/steps/0/ws/path",
        ),
        (
            "      - sse: { path: \"https://evil2.example.com:9443/sse\" }\n",
            "/scenarios/0/steps/0/sse/path",
        ),
        (
            "      - protocol: \"http3\"\n        get: \"https://evil3.example.com:7443/h3\"\n",
            "/scenarios/0/steps/0/get",
        ),
    ] {
        let yaml = mixed_yaml(false, step_yaml)
            .replace("https://api.example.com", "https://allowed.example.com")
            + "safety:\n  allow_hosts: [\"allowed.example.com\"]\n";
        let (path, msg) = semantic_error(&yaml);
        assert_eq!(path, expected_path, "{yaml}");
        assert!(msg.contains("allow_hosts"), "{msg}");
    }

    // 3. Disallowed full URLs in setup, teardown, and auth.step
    for (block, expected_path) in [
        (
            "setup:\n  - post: \"https://evil.example.com/seed\"\n",
            "/setup/0/post",
        ),
        (
            "teardown:\n  - delete: \"https://evil.example.com/cleanup\"\n",
            "/teardown/0/delete",
        ),
        (
            "auth:\n  refresh_interval: \"5m\"\n  step:\n    post: \"https://evil.example.com/login\"\n",
            "/auth/step/post",
        ),
    ] {
        let yaml = format!(
            "version: \"1\"\nkind: \"http\"\ntarget: \"https://allowed.example.com\"\nsafety:\n  allow_hosts: [\"allowed.example.com\"]\n{block}phases:\n  - {{ name: p, executor: constant-vus, vus: 1, duration: 1s }}\nscenarios:\n  - name: s\n    steps:\n      - {{ get: \"/ok\" }}\n"
        );
        let (path, msg) = semantic_error(&yaml);
        assert_eq!(path, expected_path);
        assert!(msg.contains("allow_hosts"), "{msg}");
    }

    // 4. Unresolved ${ENV} host placeholders pass with allow_unresolved_env=true,
    // while literal disallowed hosts with ${PATH} still fail.
    let unresolved = EnvOptions {
        allow_unresolved_env: true,
    };
    let env_host_yaml = r#"
version: "1"
kind: "mixed"
target: "https://${ALLOWED_HOST}"
safety:
  allow_hosts: ["allowed.example.com"]
phases:
  - { name: p, executor: constant-vus, vus: 1, duration: 1s }
scenarios:
  - name: s
    steps:
      - get: "https://${STEP_HOST}/items"
      - get: "https://allowed.example.com/{{item_id}}"
      - get: "https://{{dynamic_host}}/items"
"#;
    assert!(
        validate_str_with_env(env_host_yaml, &HashMap::<String, String>::new(), unresolved).is_ok()
    );

    let literal_evil_env_path = r#"
version: "1"
kind: "http"
target: "https://allowed.example.com"
safety:
  allow_hosts: ["allowed.example.com"]
phases:
  - { name: p, executor: constant-vus, vus: 1, duration: 1s }
scenarios:
  - name: s
    steps:
      - get: "https://evil.example.com/${SECRET_PATH}"
"#;
    let err = validate_str_with_env(
        literal_evil_env_path,
        &HashMap::<String, String>::new(),
        unresolved,
    )
    .unwrap_err();
    assert!(
        matches!(
            err,
            ConfigError::SemanticValidation { ref instance_path, .. }
                if instance_path == "/scenarios/0/steps/0/get"
        ),
        "{err:?}"
    );
}

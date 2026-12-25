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

//! `kind: llm` / `sse.profile` schema, semantics, and feature-gate tests (M6-F1-S1).

use serde_json::json;

use super::*;

fn llm_yaml(kind: &str, step: &str) -> String {
    format!(
        "version: \"1\"\nkind: \"{kind}\"\ntarget: \"https://llm.example.com\"\nphases:\n  - name: \"p\"\n    executor: \"constant-vus\"\n    vus: 1\n    duration: \"1s\"\nscenarios:\n  - name: \"chat\"\n    steps:\n      - {step}\n"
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
fn kind_llm_parses_and_validates_with_default_profile() {
    let spec = parse(&llm_yaml(
        "llm",
        "sse: { path: \"/v1/chat/completions\", json: { model: \"test-model\", stream: true } }",
    ));
    assert_eq!(spec.kind, SpecKind::Llm);
    assert!(
        spec.scenarios[0].steps[0]
            .sse
            .as_ref()
            .unwrap()
            .profile
            .is_none()
    );
    validate_spec_semantics(&spec).unwrap();
}

#[test]
fn every_profile_name_is_accepted_by_the_schema() {
    for name in [
        "openai_chat",
        "openai_responses",
        "anthropic_messages",
        "gemini_sse",
    ] {
        let spec = parse(&llm_yaml(
            "llm",
            &format!("sse: {{ path: \"/x\", profile: \"{name}\", json: {{}} }}"),
        ));
        validate_spec_semantics(&spec).unwrap();
        assert_eq!(
            spec.scenarios[0].steps[0]
                .sse
                .as_ref()
                .unwrap()
                .profile
                .unwrap()
                .as_str(),
            name
        );
    }
    assert!(
        validate_str(&llm_yaml(
            "llm",
            "sse: { path: \"/x\", profile: \"bogus\", json: {} }"
        ))
        .is_err()
    );
}

#[test]
fn custom_sse_requires_valid_jsonpaths_and_custom_is_exclusive_to_it() {
    let ok = llm_yaml(
        "llm",
        "sse: { path: \"/x\", profile: \"custom_sse\", json: {}, custom: { content: \"$.t\", completion_tokens: \"$.u.n\" } }",
    );
    validate_spec_semantics(&parse(&ok)).unwrap();

    let missing = llm_yaml(
        "llm",
        "sse: { path: \"/x\", profile: \"custom_sse\", json: {} }",
    );
    let (path, msg) = semantic_error(&missing);
    assert_eq!(path, "/scenarios/0/steps/0/sse/custom");
    assert!(msg.contains("custom_sse"), "{msg}");

    let bad = llm_yaml(
        "llm",
        "sse: { path: \"/x\", profile: \"custom_sse\", json: {}, custom: { content: \"nope\" } }",
    );
    let (path, _) = semantic_error(&bad);
    assert_eq!(path, "/scenarios/0/steps/0/sse/custom/content");

    let stray = llm_yaml(
        "llm",
        "sse: { path: \"/x\", profile: \"openai_chat\", json: {}, custom: { content: \"$.t\" } }",
    );
    let (path, _) = semantic_error(&stray);
    assert_eq!(path, "/scenarios/0/steps/0/sse/custom");
}

#[test]
fn kind_llm_rejects_non_sse_step_shapes() {
    let (path, _) = semantic_error(&llm_yaml("llm", "get: \"/x\""));
    assert_eq!(path, "/scenarios/0/steps/0");
    let (path, msg) = semantic_error(&llm_yaml("llm", "name: \"only-name\""));
    assert_eq!(path, "/scenarios/0/steps/0");
    assert!(msg.contains("'llm'"), "{msg}");
    let (path, _) = semantic_error(&llm_yaml(
        "llm",
        "sse: { path: \"/x\", preset: \"graphql-sse\", graphql: { query: \"{a}\" } }",
    ));
    assert_eq!(path, "/scenarios/0/steps/0/sse/preset");
}

#[test]
fn llm_requires_the_llm_feature_and_sse_profile_steps_too() {
    let llm_spec = parse(&llm_yaml("llm", "sse: { path: \"/x\", json: {} }"));
    let req = required_spec_features(&llm_spec);
    assert!(
        req.iter()
            .any(|(f, c, p)| *f == "llm" && *c == "llm" && p == "/kind")
    );

    let all_but_llm = CompiledFeatures {
        protocols: true,
        http3: true,
        telemetry: true,
        scripting: true,
        m5_spec: true,
        ..CompiledFeatures::default()
    };
    match check_spec_features_against(&llm_spec, all_but_llm) {
        Err(ConfigError::UnsupportedFeature { feature, path, .. }) => {
            assert_eq!((feature, path.as_str()), ("llm", "/kind"))
        }
        other => panic!("{other:?}"),
    }
    assert!(
        check_spec_features_against(
            &llm_spec,
            CompiledFeatures {
                llm: true,
                ..all_but_llm
            }
        )
        .is_ok()
    );

    let mixed = parse(
        "version: \"1\"\nkind: \"mixed\"\ntarget: \"https://api.example.com\"\nphases:\n  - name: \"p\"\n    executor: \"constant-vus\"\n    vus: 1\n    duration: \"1s\"\nscenarios:\n  - name: \"j\"\n    steps:\n      - get: \"/h\"\n      - sse: { path: \"/chat\", profile: \"gemini_sse\", json: {} }\n",
    );
    match check_spec_features_against(&mixed, all_but_llm) {
        Err(ConfigError::UnsupportedFeature { feature, path, .. }) => {
            assert_eq!(
                (feature, path.as_str()),
                ("llm", "/scenarios/0/steps/1/sse/profile")
            );
        }
        other => panic!("{other:?}"),
    }
    let plain_sse_mixed = parse(
        "version: \"1\"\nkind: \"mixed\"\ntarget: \"https://api.example.com\"\nphases:\n  - name: \"p\"\n    executor: \"constant-vus\"\n    vus: 1\n    duration: \"1s\"\nscenarios:\n  - name: \"j\"\n    steps:\n      - sse: { path: \"/events\" }\n",
    );
    assert!(check_spec_features_against(&plain_sse_mixed, all_but_llm).is_ok());
}

#[test]
fn compiled_features_supports_llm_and_matches_cfg() {
    assert_eq!(CompiledFeatures::current().llm, cfg!(feature = "llm"));
    assert_eq!(
        CompiledFeatures::current().supports("llm"),
        cfg!(feature = "llm")
    );
    assert!(!CompiledFeatures::default().supports("llm"));
}

#[test]
fn value_feature_check_flags_llm_kind_and_profile_without_the_feature() {
    let kind = json!({"kind": "llm"});
    let step = json!({
        "kind": "mixed",
        "scenarios": [{"steps": [{"get": "/a"}, {"sse": {"path": "/c", "profile": "openai_chat"}}]}]
    });
    if cfg!(feature = "llm") {
        assert!(check_value_features(&kind).is_ok());
        assert!(check_value_features(&step).is_ok() || cfg!(not(feature = "protocols")));
    } else {
        match check_value_features(&kind) {
            Err(ConfigError::UnsupportedFeature { feature, .. }) => assert_eq!(feature, "llm"),
            other => panic!("{other:?}"),
        }
        match check_value_features(&step) {
            Err(ConfigError::UnsupportedFeature { feature, path, .. }) => {
                assert_eq!(feature, "llm");
                assert_eq!(path, "/scenarios/0/steps/1/sse/profile");
            }
            other => panic!("{other:?}"),
        }
    }
}

#[test]
fn llm_cardinality_adds_telemetry_series_to_sse_series() {
    use crate::metrics::{
        LLM_STEP_SERIES, STATUS_CLASS_COUNT, protocol_series_multiplier,
        validate_spec_json_cardinality,
    };
    // `kind: llm` steps record the SSE series plus `<step>:llm_{ttft,itl,tpot}` (#113).
    assert_eq!(
        protocol_series_multiplier(SpecKind::Llm),
        protocol_series_multiplier(SpecKind::Sse) + LLM_STEP_SERIES.len()
    );
    assert_eq!(protocol_series_multiplier(SpecKind::Llm), 6);
    // Under `kind: mixed` only the `sse.profile` step carries the LLM series:
    // profiled sse 6 + plain sse 3 + http 1 = 10 series steps.
    let spec = serde_json::json!({
        "kind": "mixed",
        "phases": [{ "name": "p" }],
        "scenarios": [{ "name": "s", "steps": [
            { "sse": { "path": "/v1/chat", "profile": "openai_chat" } },
            { "sse": { "path": "/events" } },
            { "get": "/healthz" },
        ]}],
    });
    let expected = 10 * STATUS_CLASS_COUNT;
    assert_eq!(
        validate_spec_json_cardinality(&spec, false, expected),
        Ok(expected)
    );
    assert!(validate_spec_json_cardinality(&spec, false, expected - 1).is_err());
}

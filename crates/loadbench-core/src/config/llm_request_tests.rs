//! `sse.llm` prompt/corpus preset: schema, env coercion, semantics and feature gates (M6 #116).

use std::collections::{BTreeMap, HashMap};

use serde_json::json;

use super::*;

fn spec_yaml(kind: &str, sse: &str) -> String {
    format!(
        "version: \"1\"\nkind: \"{kind}\"\ntarget: \"https://llm.example.com\"\nfeeders:\n  prompts:\n    path: \"prompts.jsonl\"\n    mode: \"random\"\nphases:\n  - name: \"p\"\n    executor: \"constant-vus\"\n    vus: 1\n    duration: \"1s\"\nscenarios:\n  - name: \"chat\"\n    steps:\n      - sse: {sse}\n"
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

const FULL: &str = r#"{ path: "/v1/chat/completions", llm: { model: "test-model", system_prompt: "Be brief.", prompt_dataset: "prompts", prompt_column: "question", max_tokens: 128, temperature: 0.7, tools: [ { name: "get_weather", description: "Weather", parameters: { type: "object", properties: { city: { type: "string" } }, required: ["city"] } } ], extra_body: { top_p: 0.9 } } }"#;

#[test]
fn full_preset_parses_and_validates() {
    let spec = parse(&spec_yaml("llm", FULL));
    validate_spec_semantics(&spec).unwrap();
    let llm = spec.scenarios[0].steps[0]
        .sse
        .as_ref()
        .unwrap()
        .llm
        .as_ref()
        .unwrap();
    assert_eq!(llm.model.as_deref(), Some("test-model"));
    assert_eq!(llm.prompt_dataset.as_deref(), Some("prompts"));
    assert_eq!(llm.prompt_column(), "question");
    assert_eq!(llm.max_tokens, Some(128));
    assert_eq!(llm.temperature, Some(0.7));
    assert_eq!(llm.tools.len(), 1);
    assert_eq!(llm.tools[0].parameters["required"], json!(["city"]));
    assert_eq!(llm.extra_body.as_ref().unwrap()["top_p"], json!(0.9));

    // Default column, default tool parameters, inline prompt template.
    let spec = parse(&spec_yaml(
        "llm",
        r#"{ path: "/x", llm: { model: "m", prompt: "Hi {{prompts.prompt}}", tools: [ { name: "noop" } ] } }"#,
    ));
    validate_spec_semantics(&spec).unwrap();
    let llm = spec.scenarios[0].steps[0]
        .sse
        .as_ref()
        .unwrap()
        .llm
        .as_ref()
        .unwrap();
    assert_eq!(llm.prompt_column(), DEFAULT_PROMPT_COLUMN);
    assert_eq!(
        llm.tools[0].parameters,
        json!({ "type": "object", "properties": {} })
    );
}

#[test]
fn schema_rejects_bad_shapes() {
    for sse in [
        // Out-of-range / wrong-typed scalars.
        r#"{ path: "/x", llm: { model: "m", prompt: "p", temperature: 2.5 } }"#,
        r#"{ path: "/x", llm: { model: "m", prompt: "p", temperature: -0.1 } }"#,
        r#"{ path: "/x", llm: { model: "m", prompt: "p", max_tokens: 0 } }"#,
        r#"{ path: "/x", llm: { model: "m", prompt: "p", max_tokens: "lots" } }"#,
        // Neither / both prompt sources.
        r#"{ path: "/x", llm: { model: "m" } }"#,
        r#"{ path: "/x", llm: { model: "m", prompt: "p", prompt_dataset: "prompts" } }"#,
        // Unknown keys and malformed tools.
        r#"{ path: "/x", llm: { model: "m", prompt: "p", top_k: 3 } }"#,
        r#"{ path: "/x", llm: { model: "m", prompt: "p", tools: [ { name: "has space" } ] } }"#,
        r#"{ path: "/x", llm: { model: "m", prompt: "p", tools: [ { name: "t", parameters: "x" } ] } }"#,
        r#"{ path: "/x", llm: { model: "m", prompt: "p", tools: [ { description: "nameless" } ] } }"#,
        r#"{ path: "/x", llm: { model: "m", prompt: "p", extra_body: [1] } }"#,
        r#"{ path: "/x", llm: { model: "", prompt: "p" } }"#,
    ] {
        assert!(
            validate_str(&spec_yaml("llm", sse)).is_err(),
            "schema accepted {sse}"
        );
    }
}

#[test]
fn semantic_rules_name_the_offending_field() {
    let cases: &[(&str, &str, &str)] = &[
        (
            "sse",
            r#"{ path: "/x", llm: { model: "m", prompt: "p" } }"#,
            "/scenarios/0/steps/0/sse/llm",
        ),
        (
            "llm",
            r#"{ path: "/x", profile: "custom_sse", custom: { content: "$.t" }, llm: { prompt: "p" } }"#,
            "/scenarios/0/steps/0/sse/llm",
        ),
        (
            "llm",
            r#"{ path: "/x", json: { model: "m" }, llm: { model: "m", prompt: "p" } }"#,
            "/scenarios/0/steps/0/sse/json",
        ),
        (
            "llm",
            r#"{ path: "/x", body: "raw", llm: { model: "m", prompt: "p" } }"#,
            "/scenarios/0/steps/0/sse/body",
        ),
        (
            "llm",
            r#"{ path: "/x", llm: { prompt: "p" } }"#,
            "/scenarios/0/steps/0/sse/llm/model",
        ),
        (
            "llm",
            r#"{ path: "/x", profile: "gemini_sse", llm: { model: "m", prompt: "p" } }"#,
            "/scenarios/0/steps/0/sse/llm/model",
        ),
        (
            "llm",
            r#"{ path: "/x", profile: "anthropic_messages", llm: { model: "m", prompt: "p" } }"#,
            "/scenarios/0/steps/0/sse/llm/max_tokens",
        ),
        (
            "llm",
            r#"{ path: "/x", llm: { model: "m", prompt: "p", prompt_column: "c" } }"#,
            "/scenarios/0/steps/0/sse/llm/prompt_column",
        ),
        (
            "llm",
            r#"{ path: "/x", llm: { model: "m", prompt: "   " } }"#,
            "/scenarios/0/steps/0/sse/llm/prompt",
        ),
        (
            "llm",
            r#"{ path: "/x", llm: { model: "m", prompt: "p", tools: [ { name: "a" }, { name: "a" } ] } }"#,
            "/scenarios/0/steps/0/sse/llm/tools/1/name",
        ),
        (
            "llm",
            r#"{ path: "/x", llm: { model: "m", prompt: "p", tools: [ { name: "a", parameters: { type: "array" } } ] } }"#,
            "/scenarios/0/steps/0/sse/llm/tools/0/parameters/type",
        ),
        (
            "llm",
            r#"{ path: "/x", llm: { model: "m", prompt: "p", tools: [ { name: "a", parameters: { type: "object", properties: 5 } } ] } }"#,
            "/scenarios/0/steps/0/sse/llm/tools/0/parameters",
        ),
        (
            "llm",
            r#"{ path: "/x", llm: { model: "m", prompt: "p", extra_body: { messages: [] } } }"#,
            "/scenarios/0/steps/0/sse/llm/extra_body/messages",
        ),
        (
            "llm",
            r#"{ path: "/x", llm: { model: "m", prompt: "p", extra_body: { stream_options: true } } }"#,
            "/scenarios/0/steps/0/sse/llm/extra_body/stream_options",
        ),
        (
            "llm",
            r#"{ path: "/x", profile: "gemini_sse", llm: { prompt: "p", extra_body: { contents: [] } } }"#,
            "/scenarios/0/steps/0/sse/llm/extra_body/contents",
        ),
        (
            "llm",
            r#"{ path: "/x", llm: { model: "m", prompt_dataset: "missing" } }"#,
            "/scenarios/0/steps/0/sse/llm/prompt_dataset",
        ),
    ];
    for (kind, sse, want) in cases {
        let (path, msg) = semantic_error(&spec_yaml(kind, sse));
        assert_eq!(path, *want, "{sse}: {msg}");
    }
}

#[test]
fn every_built_in_profile_accepts_a_valid_preset() {
    for (profile, llm) in [
        (
            "openai_chat",
            r#"{ model: "m", prompt_dataset: "prompts" }"#,
        ),
        (
            "openai_responses",
            r#"{ model: "m", prompt_dataset: "prompts" }"#,
        ),
        (
            "anthropic_messages",
            r#"{ model: "m", prompt_dataset: "prompts", max_tokens: 64 }"#,
        ),
        (
            "gemini_sse",
            r#"{ prompt_dataset: "prompts", extra_body: { generationConfig: { topP: 0.5 } } }"#,
        ),
    ] {
        for kind in ["llm", "mixed"] {
            let sse = format!(r#"{{ path: "/x", profile: "{profile}", llm: {llm} }}"#);
            validate_spec_semantics(&parse(&spec_yaml(kind, &sse)))
                .unwrap_or_else(|e| panic!("{kind}/{profile}: {e:?}"));
        }
    }
}

#[test]
fn prompt_dataset_must_be_an_iteration_feeder() {
    let mut spec = parse(&spec_yaml(
        "llm",
        r#"{ path: "/x", llm: { model: "m", prompt_dataset: "prompts" } }"#,
    ));
    validate_spec_semantics(&spec).unwrap();

    // A feeder consumed as a gRPC stream feeder is not drawn per iteration.
    spec.kind = SpecKind::Mixed;
    spec.scenarios[0].steps[0].sse.as_mut().unwrap().profile = Some(LlmProfile::OpenaiChat);
    spec.grpc = Some(GrpcSpecConfig {
        proto_files: vec!["svc.proto".into()],
        ..GrpcSpecConfig::default()
    });
    spec.scenarios[0].steps.push(StepConfig {
        grpc: Some(GrpcStepConfig {
            method: "pkg.Svc/Stream".into(),
            mode: GrpcMode::ClientStreaming,
            json: Some(json!({ "q": "{{prompts.prompt}}" })),
            stream_feeder: Some("prompts".into()),
            max_messages: Some(2),
            ..GrpcStepConfig::default()
        }),
        ..StepConfig::default()
    });
    match validate_spec_semantics(&spec) {
        Err(ConfigError::SemanticValidation {
            instance_path,
            message,
        }) => {
            assert_eq!(
                instance_path, "/scenarios/0/steps/0/sse/llm/prompt_dataset",
                "{message}"
            );
            assert!(message.contains("stream_feeder"), "{message}");
        }
        other => panic!("{other:?}"),
    }
}

#[test]
fn env_placeholders_coerce_max_tokens_and_temperature() {
    let yaml = spec_yaml(
        "mixed",
        r#"{ path: "/x", profile: "openai_chat", llm: { model: "${LLM_MODEL}", prompt: "p", max_tokens: "${LLM_MAX_TOKENS}", temperature: "${LLM_TEMPERATURE}" } }"#,
    );
    let mut env = BTreeMap::new();
    env.insert("LLM_MODEL".to_string(), "env-model".to_string());
    env.insert("LLM_MAX_TOKENS".to_string(), "256".to_string());
    env.insert("LLM_TEMPERATURE".to_string(), "0.25".to_string());
    let resolved = env::resolve_and_coerce(
        &validate_str(&yaml).unwrap().value,
        &HashMap::new(),
        &env,
        EnvOptions::default(),
    )
    .unwrap();
    let llm = &resolved.value["scenarios"][0]["steps"][0]["sse"]["llm"];
    assert_eq!(llm["max_tokens"], json!(256));
    assert_eq!(llm["temperature"], json!(0.25));
    assert_eq!(llm["model"], json!("env-model"));
    let spec: Spec = serde_json::from_value(resolved.value).unwrap();
    validate_spec_semantics(&spec).unwrap();

    env.insert("LLM_MAX_TOKENS".to_string(), "many".to_string());
    assert!(matches!(
        env::resolve_and_coerce(
            &validate_str(&yaml).unwrap().value,
            &HashMap::new(),
            &env,
            EnvOptions::default(),
        ),
        Err(ConfigError::EnvResolution(_))
    ));

    // Unresolved placeholders in typed preset fields still pass deferred validation.
    let unresolved = validate_str_with_env(
        &yaml,
        &BTreeMap::<String, String>::new(),
        EnvOptions {
            allow_unresolved_env: true,
        },
    );
    if cfg!(feature = "llm") {
        unresolved.expect("deferred validation accepts unresolved typed preset fields");
    } else {
        match unresolved {
            Err(ConfigError::UnsupportedFeature { feature, .. }) => assert_eq!(feature, "llm"),
            other => panic!("{other:?}"),
        }
    }
}

#[test]
fn sse_llm_requires_the_llm_feature() {
    let spec = parse(&spec_yaml(
        "mixed",
        r#"{ path: "/x", profile: "openai_chat", llm: { model: "m", prompt: "p" } }"#,
    ));
    let mut no_profile = spec.clone();
    no_profile.scenarios[0].steps[0]
        .sse
        .as_mut()
        .unwrap()
        .profile = None;
    let req = required_spec_features(&no_profile);
    assert!(
        req.iter()
            .any(|(f, _, p)| *f == "llm" && p == "/scenarios/0/steps/0/sse/llm"),
        "{req:?}"
    );
    let value = json!({
        "kind": "mixed",
        "scenarios": [{"steps": [{"sse": {"path": "/c", "llm": {"prompt": "p"}}}]}]
    });
    if cfg!(feature = "llm") {
        assert!(check_value_features(&value).is_ok() || cfg!(not(feature = "protocols")));
    } else {
        match check_value_features(&value) {
            Err(ConfigError::UnsupportedFeature { feature, path, .. }) => {
                assert_eq!(feature, "llm");
                assert_eq!(path, "/scenarios/0/steps/0/sse/llm");
            }
            other => panic!("{other:?}"),
        }
    }
}

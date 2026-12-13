//! `sse.agentic_loop`: schema, env coercion, semantics and feature gates (M6 #117).

use std::collections::{BTreeMap, HashMap};

use serde_json::json;

use super::*;

fn spec_yaml(kind: &str, sse: &str) -> String {
    format!(
        "version: \"1\"\nkind: \"{kind}\"\ntarget: \"https://llm.example.com\"\nphases:\n  - name: \"p\"\n    executor: \"constant-vus\"\n    vus: 1\n    duration: \"1s\"\nscenarios:\n  - name: \"agent\"\n    steps:\n      - sse: {sse}\n"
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

const LLM: &str =
    r#"llm: { model: "m", prompt: "p", max_tokens: 64, tools: [ { name: "get_weather" } ] }"#;

fn step(profile: &str, agentic: &str) -> String {
    format!(r#"{{ path: "/v1/x", profile: "{profile}", {LLM}, agentic_loop: {agentic} }}"#)
}

#[test]
fn full_block_parses_and_validates_with_defaults() {
    let spec = parse(&spec_yaml(
        "mixed",
        &step(
            "anthropic_messages",
            "{ max_turns: 6, max_context_tokens: 8000, max_tool_calls_per_turn: 4, max_tool_argument_bytes: 1024, max_tool_result_bytes: 65536 }",
        ),
    ));
    validate_spec_semantics(&spec).unwrap();
    let a = spec.scenarios[0].steps[0]
        .sse
        .as_ref()
        .unwrap()
        .agentic_loop
        .clone()
        .unwrap();
    assert_eq!(a.max_turns, 6);
    assert_eq!(a.max_context_tokens, 8000);
    assert_eq!(a.tool_calls_per_turn(), 4);
    assert_eq!(a.tool_argument_bytes(), 1024);
    assert_eq!(a.tool_result_bytes(), MAX_TOOL_PAYLOAD_BYTES);

    // kind: llm defaults to openai_chat; optional caps default to 8 / 64 KiB / 64 KiB.
    let spec = parse(&spec_yaml(
        "llm",
        &format!(
            r#"{{ path: "/v1/x", {LLM}, agentic_loop: {{ max_turns: 3, max_context_tokens: 100 }} }}"#
        ),
    ));
    validate_spec_semantics(&spec).unwrap();
    let a = spec.scenarios[0].steps[0]
        .sse
        .as_ref()
        .unwrap()
        .agentic_loop
        .clone()
        .unwrap();
    assert_eq!(a.tool_calls_per_turn(), DEFAULT_MAX_TOOL_CALLS_PER_TURN);
    assert_eq!(DEFAULT_MAX_TOOL_CALLS_PER_TURN, 8);
    assert_eq!(a.tool_argument_bytes(), 64 * 1024);
    assert_eq!(a.tool_result_bytes(), 64 * 1024);

    // A hand-written sse.json body may seed the conversation too.
    let spec = parse(&spec_yaml(
        "llm",
        r#"{ path: "/v1/x", json: { model: "m", messages: [ { role: "user", content: "hi" } ] }, agentic_loop: { max_turns: 2, max_context_tokens: 100 } }"#,
    ));
    validate_spec_semantics(&spec).unwrap();
}

#[test]
fn schema_rejects_out_of_range_and_missing_limits() {
    for bad in [
        "{ max_context_tokens: 100 }",
        "{ max_turns: 2 }",
        "{ max_turns: 0, max_context_tokens: 100 }",
        "{ max_turns: 257, max_context_tokens: 100 }",
        "{ max_turns: 2, max_context_tokens: 0 }",
        "{ max_turns: 2, max_context_tokens: 10000001 }",
        "{ max_turns: 2, max_context_tokens: 100, max_tool_calls_per_turn: 0 }",
        "{ max_turns: 2, max_context_tokens: 100, max_tool_calls_per_turn: 65 }",
        "{ max_turns: 2, max_context_tokens: 100, max_tool_argument_bytes: 65537 }",
        "{ max_turns: 2, max_context_tokens: 100, max_tool_result_bytes: 0 }",
        "{ max_turns: 2, max_context_tokens: 100, tool_handlers: [] }",
    ] {
        assert!(
            validate_str(&spec_yaml("mixed", &step("openai_chat", bad))).is_err(),
            "schema accepted {bad}"
        );
    }
}

#[test]
fn semantics_reject_unsupported_profiles_and_bad_limits() {
    // D7: only openai_chat and anthropic_messages round-trip tool calls.
    for profile in ["openai_responses", "gemini_sse"] {
        let llm = if profile == "gemini_sse" {
            r#"llm: { prompt: "p" }"#
        } else {
            r#"llm: { model: "m", prompt: "p" }"#
        };
        let yaml = spec_yaml(
            "mixed",
            &format!(
                r#"{{ path: "/v1/x", profile: "{profile}", {llm}, agentic_loop: {{ max_turns: 2, max_context_tokens: 100 }} }}"#
            ),
        );
        let (path, msg) = semantic_error(&yaml);
        assert_eq!(path, "/scenarios/0/steps/0/sse/agentic_loop", "{profile}");
        assert!(
            msg.contains(profile) && msg.contains("openai_chat"),
            "{msg}"
        );
    }
    let custom = spec_yaml(
        "mixed",
        r#"{ path: "/v1/x", profile: "custom_sse", custom: { content: "$.text" }, body: "{}", agentic_loop: { max_turns: 2, max_context_tokens: 100 } }"#,
    );
    let (path, msg) = semantic_error(&custom);
    assert_eq!(path, "/scenarios/0/steps/0/sse/agentic_loop");
    assert!(msg.contains("custom_sse"), "{msg}");

    // A plain SSE step (no profile) cannot run an agent loop.
    let (path, msg) = semantic_error(&spec_yaml(
        "mixed",
        r#"{ path: "/v1/x", json: { messages: [] }, agentic_loop: { max_turns: 2, max_context_tokens: 100 } }"#,
    ));
    assert_eq!(path, "/scenarios/0/steps/0/sse/agentic_loop");
    assert!(msg.contains("LLM profile"), "{msg}");

    // No seed body.
    let (path, msg) = semantic_error(&spec_yaml(
        "llm",
        r#"{ path: "/v1/x", agentic_loop: { max_turns: 2, max_context_tokens: 100 } }"#,
    ));
    assert_eq!(path, "/scenarios/0/steps/0/sse/agentic_loop");
    assert!(msg.contains("seed"), "{msg}");

    // Typed fields bypassing the schema (e.g. built in code) are range-checked too.
    let mut spec = parse(&spec_yaml(
        "mixed",
        &step("openai_chat", "{ max_turns: 2, max_context_tokens: 100 }"),
    ));
    let a = spec.scenarios[0].steps[0]
        .sse
        .as_mut()
        .unwrap()
        .agentic_loop
        .as_mut()
        .unwrap();
    a.max_tool_result_bytes = Some(MAX_TOOL_PAYLOAD_BYTES + 1);
    match validate_spec_semantics(&spec) {
        Err(ConfigError::SemanticValidation { instance_path, .. }) => assert_eq!(
            instance_path,
            "/scenarios/0/steps/0/sse/agentic_loop/max_tool_result_bytes"
        ),
        other => panic!("{other:?}"),
    }
    let a = spec.scenarios[0].steps[0]
        .sse
        .as_mut()
        .unwrap()
        .agentic_loop
        .as_mut()
        .unwrap();
    a.max_tool_result_bytes = None;
    a.max_turns = MAX_AGENTIC_TURNS + 1;
    match validate_spec_semantics(&spec) {
        Err(ConfigError::SemanticValidation { instance_path, .. }) => {
            assert_eq!(
                instance_path,
                "/scenarios/0/steps/0/sse/agentic_loop/max_turns"
            );
        }
        other => panic!("{other:?}"),
    }
}

#[test]
fn env_placeholders_coerce_agentic_limits() {
    let yaml = spec_yaml(
        "mixed",
        &step(
            "openai_chat",
            r#"{ max_turns: "${AGENT_TURNS}", max_context_tokens: "${AGENT_CTX}", max_tool_calls_per_turn: "${AGENT_CALLS}", max_tool_argument_bytes: "${AGENT_ARGS}", max_tool_result_bytes: "${AGENT_RESULT}" }"#,
        ),
    );
    let mut env = BTreeMap::new();
    for (k, v) in [
        ("AGENT_TURNS", "5"),
        ("AGENT_CTX", "4096"),
        ("AGENT_CALLS", "3"),
        ("AGENT_ARGS", "2048"),
        ("AGENT_RESULT", "4096"),
    ] {
        env.insert(k.to_string(), v.to_string());
    }
    let resolved = env::resolve_and_coerce(
        &validate_str(&yaml).unwrap().value,
        &HashMap::new(),
        &env,
        EnvOptions::default(),
    )
    .unwrap();
    let a = &resolved.value["scenarios"][0]["steps"][0]["sse"]["agentic_loop"];
    assert_eq!(a["max_turns"], json!(5));
    assert_eq!(a["max_context_tokens"], json!(4096));
    assert_eq!(a["max_tool_calls_per_turn"], json!(3));
    let spec: Spec = serde_json::from_value(resolved.value).unwrap();
    validate_spec_semantics(&spec).unwrap();

    let unresolved = validate_str_with_env(
        &yaml,
        &BTreeMap::<String, String>::new(),
        EnvOptions {
            allow_unresolved_env: true,
        },
    );
    if cfg!(feature = "llm") {
        unresolved.expect("deferred validation accepts unresolved agentic limits");
    } else {
        match unresolved {
            Err(ConfigError::UnsupportedFeature { feature, .. }) => assert_eq!(feature, "llm"),
            other => panic!("{other:?}"),
        }
    }
}

#[test]
fn agentic_loop_requires_the_llm_feature() {
    let mut spec = parse(&spec_yaml(
        "mixed",
        &step("openai_chat", "{ max_turns: 2, max_context_tokens: 100 }"),
    ));
    let sse = spec.scenarios[0].steps[0].sse.as_mut().unwrap();
    sse.profile = None;
    sse.llm = None;
    let req = required_spec_features(&spec);
    assert!(
        req.iter()
            .any(|(f, _, p)| *f == "llm" && p == "/scenarios/0/steps/0/sse/agentic_loop"),
        "{req:?}"
    );
    let value = json!({
        "kind": "mixed",
        "scenarios": [{"steps": [{"sse": {"path": "/c", "agentic_loop": {"max_turns": 1}}}]}]
    });
    if cfg!(feature = "llm") {
        assert!(check_value_features(&value).is_ok() || cfg!(not(feature = "protocols")));
    } else {
        match check_value_features(&value) {
            Err(ConfigError::UnsupportedFeature { feature, path, .. }) => {
                assert_eq!(feature, "llm");
                assert_eq!(path, "/scenarios/0/steps/0/sse/agentic_loop");
            }
            other => panic!("{other:?}"),
        }
    }
}

//! `sse.agentic_loop.tool_handlers`: schema, semantics, SSRF, env coercion (M6 #118).

use std::collections::{BTreeMap, HashMap};

use serde_json::json;

use super::*;

fn spec_yaml(top: &str, handlers: &str) -> String {
    format!(
        r#"version: "1"
kind: "llm"
target: "https://llm.example.com"
{top}
phases:
  - name: "p"
    executor: "constant-vus"
    vus: 1
    duration: "1s"
scenarios:
  - name: "agent"
    steps:
      - sse:
          path: "/v1/chat/completions"
          llm: {{ model: "m", prompt: "p", max_tokens: 64, tools: [ {{ name: "get_weather" }} ] }}
          agentic_loop:
            max_turns: 4
            max_context_tokens: 8000
            tool_handlers: {handlers}
"#
    )
}

fn parse(yaml: &str) -> Spec {
    let doc = validate_str(yaml).expect("schema-valid");
    serde_json::from_value(doc.value).expect("deserializes")
}

fn semantic_error(spec: &Spec) -> (String, String) {
    match validate_spec_semantics(spec) {
        Err(ConfigError::SemanticValidation {
            instance_path,
            message,
        }) => (instance_path, message),
        other => panic!("expected semantic error, got {other:?}"),
    }
}

const BASE: &str = "/scenarios/0/steps/0/sse/agentic_loop/tool_handlers";

fn handlers_of(spec: &Spec) -> &BTreeMap<String, ToolHandlerConfig> {
    &spec.scenarios[0].steps[0]
        .sse
        .as_ref()
        .unwrap()
        .agentic_loop
        .as_ref()
        .unwrap()
        .tool_handlers
}

#[test]
fn mock_http_and_grpc_handlers_parse_and_validate() {
    let yaml = spec_yaml(
        "grpc: { reflection: true }",
        r#"{
              get_weather: { mock: { latency: "uniform(5ms, 20ms)", result: { temp_c: 21 }, seed: 42 } },
              search: { http: { method: "GET", url: "http://tools.example.com:8080/search/{query}?limit={limit}", headers: { x-team: "bench" }, timeout: "2s" } },
              create: { http: { url: "https://tools.example.com/items", json: { name: "{name}", note: "by {user}" } } },
              lookup: { grpc: { target: "http://grpc.example.com:50051", method: "acme.v1.Users/Get", metadata: { x-tenant: "t1" }, json: { id: "{id}" } } },
              "*": { mock: { result: "unknown tool", is_error: true } }
            }"#,
    );
    let spec = parse(&yaml);
    validate_spec_semantics(&spec).unwrap();
    let h = handlers_of(&spec);
    assert_eq!(h.len(), 5);
    assert_eq!(h["get_weather"].kind(), Some("mock"));
    assert_eq!(h["get_weather"].mock.as_ref().unwrap().seed, Some(42));
    assert_eq!(h["search"].kind(), Some("http"));
    assert_eq!(h["lookup"].kind(), Some("grpc"));
    assert_eq!(h[TOOL_HANDLER_WILDCARD].kind(), Some("mock"));
    assert!(spec_has_grpc_tool_handlers(&spec));
    // Without handlers the block still validates (placeholder results).
    let plain = parse(&spec_yaml("", "{}"));
    validate_spec_semantics(&plain).unwrap();
    assert!(!spec_has_grpc_tool_handlers(&plain));
}

#[test]
fn stdio_handlers_are_forbidden_by_schema_and_semantics() {
    let yaml = spec_yaml(
        "",
        r#"{ shell: { stdio: { command: "/bin/sh", args: ["-c", "id"] } } }"#,
    );
    assert!(validate_str(&yaml).is_err(), "schema must reject stdio");

    // Typed specs that bypass the schema are rejected semantically too.
    let mut spec = parse(&spec_yaml("", r#"{ shell: { mock: {} } }"#));
    let agentic = spec.scenarios[0].steps[0]
        .sse
        .as_mut()
        .unwrap()
        .agentic_loop
        .as_mut()
        .unwrap();
    agentic.tool_handlers.insert(
        "shell".to_string(),
        ToolHandlerConfig {
            stdio: Some(json!({ "command": "/bin/sh" })),
            ..Default::default()
        },
    );
    let (path, msg) = semantic_error(&spec);
    assert_eq!(path, format!("{BASE}/shell/stdio"));
    assert!(
        msg.contains("stdio") && msg.contains("never spawns"),
        "{msg}"
    );
}

#[test]
fn exactly_one_handler_kind_is_required() {
    let yaml = spec_yaml(
        "",
        r#"{ t: { mock: {}, http: { url: "http://tools.example.com/x" } } }"#,
    );
    assert!(validate_str(&yaml).is_err(), "schema allows one kind only");
    assert!(validate_str(&spec_yaml("", "{ t: {} }")).is_err());
    let mut spec = parse(&spec_yaml("", r#"{ t: { mock: {} } }"#));
    let agentic = spec.scenarios[0].steps[0]
        .sse
        .as_mut()
        .unwrap()
        .agentic_loop
        .as_mut()
        .unwrap();
    agentic.tool_handlers.get_mut("t").unwrap().http = Some(HttpToolHandlerConfig {
        url: "http://tools.example.com/x".to_string(),
        ..Default::default()
    });
    let (path, msg) = semantic_error(&spec);
    assert_eq!(path, format!("{BASE}/t"));
    assert!(msg.contains("exactly one"), "{msg}");
}

#[test]
fn url_origins_must_be_static_and_templates_well_formed() {
    for (url, needle) in [
        ("http://{host}/x", "must be static"),
        ("http://tools.example.com:{port}/x", "must be static"),
        ("http://tools.example.com/{{var}}", "VU"),
        ("http://tools.example.com/x#frag", "fragment"),
        ("http://tools.example.com/{a-b}", "invalid URL placeholder"),
    ] {
        let spec = parse(&spec_yaml(
            "",
            &format!(r#"{{ t: {{ http: {{ url: "{url}" }} }} }}"#),
        ));
        let (path, msg) = semantic_error(&spec);
        assert_eq!(path, format!("{BASE}/t/http/url"), "{url}");
        assert!(msg.contains(needle), "{url}: {msg}");
    }
    // Non-HTTP schemes never pass the schema.
    assert!(
        validate_str(&spec_yaml(
            "",
            r#"{ t: { http: { url: "file:///etc/passwd" } } }"#
        ))
        .is_err()
    );
    // gRPC targets are origins only.
    let spec = parse(&spec_yaml(
        "grpc: { reflection: true }",
        r#"{ t: { grpc: { target: "http://grpc.example.com/acme.v1.Users/Get", method: "acme.v1.Users/Get" } } }"#,
    ));
    let (path, _) = semantic_error(&spec);
    assert_eq!(path, format!("{BASE}/t/grpc/target"));
    let spec = parse(&spec_yaml(
        "grpc: { reflection: true }",
        r#"{ t: { grpc: { target: "http://grpc.example.com", method: "NoSlash" } } }"#,
    ));
    let (path, _) = semantic_error(&spec);
    assert_eq!(path, format!("{BASE}/t/grpc/method"));
}

#[test]
fn bad_latency_method_timeout_and_names_are_rejected() {
    let cases = [
        (
            r#"{ t: { mock: { latency: "uniform(9ms, 1ms)" } } }"#,
            "/t/mock/latency",
        ),
        (
            r#"{ t: { http: { method: "GET", url: "http://tools.example.com/x", json: { a: 1 } } } }"#,
            "/t/http/json",
        ),
        (
            r#"{ t: { http: { url: "http://tools.example.com/x", timeout: "0ms" } } }"#,
            "/t/http/timeout",
        ),
    ];
    for (handlers, suffix) in cases {
        let (path, _) = semantic_error(&parse(&spec_yaml("", handlers)));
        assert_eq!(path, format!("{BASE}{suffix}"), "{handlers}");
    }
    assert!(
        validate_str(&spec_yaml(
            "",
            r#"{ t: { http: { method: "TRACE", url: "http://tools.example.com/x" } } }"#
        ))
        .is_err()
    );
    assert!(validate_str(&spec_yaml("", r#"{ "bad name": { mock: {} } }"#)).is_err());
}

#[test]
fn grpc_tool_handlers_reuse_the_spec_grpc_block() {
    let handlers = r#"{ lookup: { grpc: { target: "http://grpc.example.com:50051", method: "acme.v1.Users/Get" } } }"#;
    let (path, msg) = semantic_error(&parse(&spec_yaml("", handlers)));
    assert_eq!(path, format!("{BASE}/lookup/grpc"));
    assert!(msg.contains("grpc.proto_files"), "{msg}");
    // A `grpc` block without descriptor source is rejected as usual.
    let (path, _) = semantic_error(&parse(&spec_yaml("grpc: { reflection: false }", handlers)));
    assert_eq!(path, "/grpc");
    // A `grpc` block on an llm spec without gRPC tools is still invalid.
    let (path, msg) = semantic_error(&parse(&spec_yaml(
        "grpc: { reflection: true }",
        r#"{ t: { mock: {} } }"#,
    )));
    assert_eq!(path, "/grpc");
    assert!(msg.contains("gRPC tool_handlers"), "{msg}");
}

#[test]
fn tool_origins_are_checked_against_the_ssrf_policy() {
    let spec = parse(&spec_yaml(
        "grpc: { reflection: true }",
        r#"{
              ok: { http: { url: "https://tools.example.com/v1/{q}" } },
              rpc: { grpc: { target: "https://grpc.example.com", method: "acme.v1.Users/Get" } }
            }"#,
    ));
    let allow = crate::safety::SsrfPolicy {
        allow_hosts: vec![
            "llm.example.com".to_string(),
            "tools.example.com".to_string(),
            "grpc.example.com".to_string(),
        ],
        ..Default::default()
    };
    validate_step_targets(&spec, &allow).unwrap();
    let narrow = crate::safety::SsrfPolicy {
        allow_hosts: vec![
            "llm.example.com".to_string(),
            "tools.example.com".to_string(),
        ],
        ..Default::default()
    };
    match validate_step_targets(&spec, &narrow) {
        Err(ConfigError::SemanticValidation { instance_path, .. }) => {
            assert_eq!(instance_path, format!("{BASE}/rpc/grpc/target"));
        }
        other => panic!("{other:?}"),
    }

    // IP-literal origins are CIDR-checked even without an allowlist (metadata / loopback).
    for (url, field) in [
        ("http://169.254.169.254/latest/{path}", "meta"),
        ("http://127.0.0.1:9000/x", "loop"),
        ("http://10.1.2.3/x", "private"),
    ] {
        let spec = parse(&spec_yaml(
            "",
            &format!(r#"{{ {field}: {{ http: {{ url: "{url}" }} }} }}"#),
        ));
        match validate_step_targets(&spec, &crate::safety::SsrfPolicy::default()) {
            Err(ConfigError::SemanticValidation { instance_path, .. }) => {
                assert_eq!(instance_path, format!("{BASE}/{field}/http/url"), "{url}");
            }
            other => panic!("{url}: {other:?}"),
        }
    }
    let loopback = parse(&spec_yaml(
        "",
        r#"{ loop: { http: { url: "http://127.0.0.1:9000/x" } } }"#,
    ));
    validate_step_targets(
        &loopback,
        &crate::safety::SsrfPolicy {
            allow_loopback: Some(vec![9000]),
            ..Default::default()
        },
    )
    .unwrap();
}

#[test]
fn env_placeholders_coerce_tool_handler_fields() {
    let yaml = spec_yaml(
        "",
        r#"{ t: { mock: { seed: "${TOOL_SEED}", is_error: "${TOOL_ERR}", latency: "${TOOL_LAT}" } }, h: { http: { url: "${TOOL_URL}", timeout: "${TOOL_TIMEOUT}" } } }"#,
    );
    let mut env = BTreeMap::new();
    for (k, v) in [
        ("TOOL_SEED", "99"),
        ("TOOL_ERR", "true"),
        ("TOOL_LAT", "exponential(5ms)"),
        ("TOOL_URL", "http://tools.example.com/x/{id}"),
        ("TOOL_TIMEOUT", "3s"),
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
    let h = &resolved.value["scenarios"][0]["steps"][0]["sse"]["agentic_loop"]["tool_handlers"];
    assert_eq!(h["t"]["mock"]["seed"], json!(99));
    assert_eq!(h["t"]["mock"]["is_error"], json!(true));
    assert_eq!(h["h"]["http"]["timeout"], json!("3s"));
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
        unresolved.expect("deferred validation accepts unresolved tool handler fields");
    } else {
        match unresolved {
            Err(ConfigError::UnsupportedFeature { feature, .. }) => assert_eq!(feature, "llm"),
            other => panic!("{other:?}"),
        }
    }
}

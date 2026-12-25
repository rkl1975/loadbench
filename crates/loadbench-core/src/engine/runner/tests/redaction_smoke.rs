use super::super::init::register_step_sensitive_headers;
use super::super::taint_rec::scrub_and_truncate_smoke_bytes;
use super::super::*;
use super::helpers::base_runner_spec;
use crate::safety::Redactor;
use crate::transport::TransportConfig;

#[tokio::test]
async fn dry_run_and_smoke_error_fallback_scrub_target_url_secrets() {
    use crate::safety::OperatorPolicy;
    use crate::transport::{DnsMode, DnsResolver};

    let mut spec = base_runner_spec();
    spec.target =
        "https://svc:literal_pw@api.example.com/v1?api_key=secret_key_val_999&ok=1".to_string();
    spec.scenarios[0].steps[0].get = Some("/items/{{missing_template_var}}".to_string());

    let redactor = Redactor::new();
    redactor.add_env_secret("TEST_USER_PW", "literal_pw");
    redactor.add_env_secret("TEST_API_KEY", "secret_key_val_999");

    let dns = Arc::new(DnsResolver::new(DnsMode::Cache).expect("dns"));
    let policy = OperatorPolicy::default().intersect(&spec.safety);
    let runner = ScenarioRunner::new_with_feeders(
        spec,
        policy,
        None,
        redactor,
        TransportConfig::default(),
        dns,
        16,
        Vec::new(),
    )
    .await
    .expect("runner");

    let dry = runner.dry_run().await.expect("dry_run");
    assert!(
        !dry.target.contains("secret_key_val_999") && !dry.target.contains("literal_pw"),
        "dry_run target leaked secret: {}",
        dry.target
    );
    assert_eq!(
        dry.target,
        "https://[REDACTED]@api.example.com/v1?api_key=[REDACTED]&ok=1"
    );

    let smoke = runner.run_smoke().await.expect("run_smoke");
    assert!(!smoke.passed);
    assert_eq!(smoke.steps.len(), 1);
    assert!(
        !smoke.steps[0].url.contains("secret_key_val_999")
            && !smoke.steps[0].url.contains("literal_pw"),
        "smoke step url leaked secret: {}",
        smoke.steps[0].url
    );
    assert_eq!(
        smoke.steps[0].url,
        "https://[REDACTED]@api.example.com/v1?api_key=[REDACTED]&ok=1"
    );
}

#[test]
fn register_step_sensitive_headers_taints_literal_siblings_when_connection_init_has_templates() {
    use crate::config::{StepConfig, WsStepConfig};
    use serde_json::json;

    let init_auth = format!("{} {}", "Bearer", "literal-init-secret-999");
    let step = StepConfig {
        ws: Some(WsStepConfig {
            connection_init: Some(json!({
                "authorization": init_auth,
                "nested": { "api_key": "{{rows.dynamic_key}}" },
                "prompt_tokens": 1200
            })),
            ..Default::default()
        }),
        ..Default::default()
    };
    let redactor = Redactor::new();
    register_step_sensitive_headers(&step, &redactor);
    assert_eq!(redactor.scrub_str("literal-init-secret-999"), "[REDACTED]");
    assert_eq!(
        redactor.scrub_str("{{rows.dynamic_key}}"),
        "{{rows.dynamic_key}}"
    );
    assert_eq!(redactor.scrub_str("1200"), "1200");
}

#[test]
fn register_step_sensitive_headers_taints_llm_provider_credentials_on_sse_steps() {
    use crate::config::{SseStepConfig, StepConfig};

    let mut headers = std::collections::BTreeMap::new();
    headers.insert("x-api-key".to_string(), "test-key-not-real-a".to_string());
    headers.insert(
        "anthropic-api-key".to_string(),
        "test-key-not-real-b".to_string(),
    );
    headers.insert(
        "x-goog-api-key".to_string(),
        "test-key-not-real-g".to_string(),
    );
    headers.insert(
        "OpenAI-Organization".to_string(),
        "org-test-not-real".to_string(),
    );
    headers.insert("content-type".to_string(), "application/json".to_string());
    let step = StepConfig {
        sse: Some(SseStepConfig {
            path: "/v1/chat/completions".to_string(),
            headers,
            ..Default::default()
        }),
        ..Default::default()
    };
    let redactor = Redactor::new();
    register_step_sensitive_headers(&step, &redactor);
    for secret in [
        "test-key-not-real-a",
        "test-key-not-real-b",
        "test-key-not-real-g",
        "org-test-not-real",
    ] {
        assert_eq!(
            redactor.scrub_str(&format!("provider echoed {secret}")),
            "provider echoed [REDACTED]",
            "{secret}"
        );
    }
    assert_eq!(redactor.scrub_str("application/json"), "application/json");
}

/// Review round 2, finding 3: `agentic_loop` tool-handler credentials (HTTP headers, gRPC
/// metadata, MCP headers) are tainted like step headers.
#[test]
fn register_step_sensitive_headers_taints_agentic_tool_handler_credentials() {
    use crate::config::{
        AgenticLoopConfig, GrpcToolHandlerConfig, HttpToolHandlerConfig, McpToolHandlerConfig,
        SseStepConfig, StepConfig, ToolHandlerConfig,
    };

    let hdrs = |pairs: &[(&str, &str)]| {
        pairs
            .iter()
            .map(|(k, v)| ((*k).to_string(), (*v).to_string()))
            .collect::<std::collections::BTreeMap<_, _>>()
    };
    let http_auth = concat!("Bearer", " ", "test-tool-secret-http");
    let mcp_auth = concat!("Bearer", " ", "test-tool-secret-mcp");
    let mut handlers = std::collections::BTreeMap::new();
    handlers.insert(
        "http_tool".to_string(),
        ToolHandlerConfig {
            http: Some(HttpToolHandlerConfig {
                headers: hdrs(&[
                    ("Authorization", http_auth),
                    ("X-Dynamic-Key", "{{rows.k}}"),
                    ("Accept", "application/json"),
                ]),
                ..Default::default()
            }),
            ..Default::default()
        },
    );
    handlers.insert(
        "grpc_tool".to_string(),
        ToolHandlerConfig {
            grpc: Some(GrpcToolHandlerConfig {
                metadata: hdrs(&[("x-api-key", "test-tool-secret-grpc")]),
                ..Default::default()
            }),
            ..Default::default()
        },
    );
    handlers.insert(
        "mcp_tool".to_string(),
        ToolHandlerConfig {
            mcp: Some(McpToolHandlerConfig {
                headers: hdrs(&[("authorization", mcp_auth)]),
                ..Default::default()
            }),
            ..Default::default()
        },
    );
    let step = StepConfig {
        sse: Some(SseStepConfig {
            path: "/v1/chat/completions".to_string(),
            agentic_loop: Some(AgenticLoopConfig {
                max_turns: 2,
                max_context_tokens: 1000,
                max_tool_calls_per_turn: None,
                max_tool_argument_bytes: None,
                max_tool_result_bytes: None,
                tool_handlers: handlers,
            }),
            ..Default::default()
        }),
        ..Default::default()
    };
    let redactor = Redactor::new();
    register_step_sensitive_headers(&step, &redactor);
    for secret in [
        "test-tool-secret-http",
        "test-tool-secret-grpc",
        "test-tool-secret-mcp",
    ] {
        let scrubbed = redactor.scrub_str(&format!("401: bad credential Bearer {secret}"));
        assert!(!scrubbed.contains(secret), "{scrubbed}");
        assert!(scrubbed.contains("[REDACTED]"), "{scrubbed}");
    }
    assert_eq!(redactor.scrub_str("{{rows.k}}"), "{{rows.k}}");
    assert_eq!(redactor.scrub_str("application/json"), "application/json");
}

#[test]
fn smoke_snippet_scrubs_secret_spanning_truncation_boundary() {
    let redactor = Redactor::new();
    let mut guard = redactor.ephemeral_guard();
    let marker = "boundary_token_0000000000_tail";
    guard.add_ephemeral_secret(marker);

    // Place the token so it straddles the 512-byte and 1024-byte caps.
    for cap in [512usize, 1024usize] {
        let prefix = "x".repeat(cap - 10);
        let body = format!("{prefix}{marker}_after");
        let snip = scrub_and_truncate_smoke_bytes(&guard, body.as_bytes(), cap)
            .expect("non-empty body must produce snippet");
        assert!(snip.len() <= cap, "snippet exceeded cap {cap}");
        assert!(
            !snip.contains(&marker[..10]),
            "unredacted secret prefix leaked across {cap}-byte boundary: {snip}"
        );
        assert!(
            snip.contains("[REDACTED]"),
            "expected [REDACTED] in {cap}-byte snippet: {snip}"
        );
    }

    assert!(
        scrub_and_truncate_smoke_bytes(&guard, b"", 512).is_none(),
        "empty body must return None"
    );
}

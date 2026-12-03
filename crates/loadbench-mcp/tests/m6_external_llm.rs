//! M6 #121: `McpSandboxConfig::allow_external_llm` guardrail.
//!
//! LLM specs (`kind: llm`, `sse.profile`, `sse.llm`, `sse.agentic_loop`) that dial a non-loopback
//! host are rejected in MCP mode unless the operator started the server with
//! `--allow-external-llm` **and** an operator `max_estimated_cost_usd` cap, and every external
//! LLM request sets a literal `max_tokens`. Loopback LLM servers (Ollama / vLLM) are unaffected.
#![cfg(feature = "llm")]

use loadbench_core::config::ConfigError;
use loadbench_core::safety::{OperatorCliOverrides, OperatorPolicy};
use loadbench_mcp::{McpSandbox, McpSandboxConfig, RunRegistry, SandboxError, dispatch_tool};
use serde_json::{Map, Value};

const CAP_NANO: u64 = 1_000_000_000;

fn sandbox(allow_external_llm: bool, operator_cap: Option<u64>) -> McpSandbox {
    McpSandbox::new(McpSandboxConfig {
        operator_policy: OperatorPolicy::from_cli(&OperatorCliOverrides {
            allow_loopback: Some(true),
            max_estimated_cost_usd: operator_cap,
            ..Default::default()
        }),
        allow_external_llm,
        ..Default::default()
    })
    .unwrap()
}

fn obj(v: Value) -> Option<Map<String, Value>> {
    v.as_object().cloned()
}

const PHASES: &str = r#"
pricing:
  test-model: { input_per_1m: 1, output_per_1m: 2 }
phases:
  - { name: "p", executor: "constant-vus", vus: 1, duration: "1s" }
"#;

/// `kind: llm` spec against `target` with an `sse.json` body (`max_tokens` optional).
fn kind_llm_spec(target: &str, max_tokens: Option<u64>) -> String {
    let mt = max_tokens.map_or(String::new(), |n| format!(", max_tokens: {n}"));
    format!(
        r#"version: "1"
kind: "llm"
target: "{target}"
{PHASES}
scenarios:
  - name: "chat"
    steps:
      - name: "ask"
        sse:
          path: "/v1/chat/completions"
          json: {{ model: "test-model", stream: true{mt} }}
"#
    )
}

/// `kind: mixed` spec whose only LLM step is an SSE step with `sse.profile`.
fn mixed_profile_spec(spec_target: &str, step_target: Option<&str>, sse_path: &str) -> String {
    let st = step_target.map_or(String::new(), |t| format!("        target: \"{t}\"\n"));
    format!(
        r#"version: "1"
kind: "mixed"
target: "{spec_target}"
{PHASES}
scenarios:
  - name: "journey"
    steps:
      - name: "plain"
        get: "/health"
      - name: "ask"
{st}        sse:
          method: "POST"
          path: "{sse_path}"
          profile: "anthropic_messages"
          json: {{ model: "test-model", max_tokens: 16, stream: true }}
"#
    )
}

fn agentic_spec(target: &str) -> String {
    format!(
        r#"version: "1"
kind: "llm"
target: "{target}"
{PHASES}
scenarios:
  - name: "agent"
    steps:
      - name: "task"
        sse:
          path: "/v1/chat/completions"
          profile: "openai_chat"
          llm:
            model: "test-model"
            prompt: "use the tool"
            max_tokens: 32
            tools:
              - name: "lookup"
                parameters: {{ type: "object", properties: {{ q: {{ type: "string" }} }} }}
          agentic_loop:
            max_turns: 2
            max_context_tokens: 4000
            tool_handlers:
              lookup: {{ mock: {{ result: {{ ok: true }} }} }}
"#
    )
}

fn semantic(err: SandboxError) -> (String, String) {
    match err {
        SandboxError::Config(ConfigError::SemanticValidation {
            instance_path,
            message,
        }) => (instance_path, message),
        other => panic!("expected an exit-3 semantic validation error, got {other:?}"),
    }
}

#[test]
fn external_kind_llm_is_rejected_unless_allowed_with_operator_cap_and_max_tokens() {
    let ext = kind_llm_spec("https://llm.example.com", Some(64));

    // Default sandbox: external LLM endpoints are disabled.
    let (path, msg) = semantic(
        sandbox(false, None)
            .validate_spec_yaml(&ext, false)
            .unwrap_err(),
    );
    assert_eq!(path, "/scenarios/0/steps/0");
    assert!(msg.contains("--allow-external-llm"), "{msg}");
    assert!(msg.contains("llm.example.com"), "{msg}");

    // An operator cap alone is not enough.
    let (_, msg) = semantic(
        sandbox(false, Some(CAP_NANO))
            .validate_spec_yaml(&ext, false)
            .unwrap_err(),
    );
    assert!(msg.contains("--allow-external-llm"), "{msg}");

    // `--allow-external-llm` without an operator `max_estimated_cost_usd` cap.
    let (path, msg) = semantic(
        sandbox(true, None)
            .validate_spec_yaml(&ext, false)
            .unwrap_err(),
    );
    assert_eq!(path, "/scenarios/0/steps/0");
    assert!(msg.contains("max_estimated_cost_usd"), "{msg}");

    // A spec-level cap does not satisfy the operator-cap requirement.
    let spec_capped = ext.replace(
        "pricing:",
        "safety:\n  max_estimated_cost_usd: 1.0\npricing:",
    );
    let (_, msg) = semantic(
        sandbox(true, None)
            .validate_spec_yaml(&spec_capped, false)
            .unwrap_err(),
    );
    assert!(msg.contains("operator"), "{msg}");

    // Allowed and capped, but `max_tokens` is missing.
    let no_max = kind_llm_spec("https://llm.example.com", None);
    let (path, msg) = semantic(
        sandbox(true, Some(CAP_NANO))
            .validate_spec_yaml(&no_max, false)
            .unwrap_err(),
    );
    assert_eq!(path, "/scenarios/0/steps/0/sse/json");
    assert!(msg.contains("max_tokens"), "{msg}");

    // All three requirements met.
    let ok = sandbox(true, Some(CAP_NANO))
        .validate_spec_yaml(&ext, false)
        .expect("allowed external LLM with operator cap and max_tokens");
    assert_eq!(ok.effective_policy.max_estimated_cost_usd, Some(CAP_NANO));
}

#[test]
fn loopback_llm_targets_need_no_external_opt_in() {
    for target in [
        "http://127.0.0.1:11434",
        "http://localhost:8000",
        "http://[::1]:8000",
        "http://[::ffff:127.0.0.1]:8000",
    ] {
        // No max_tokens, no cap, no opt-in: loopback is always allowed.
        sandbox(false, None)
            .validate_spec_yaml(&kind_llm_spec(target, None), false)
            .unwrap_or_else(|e| panic!("{target}: {e}"));
    }
}

#[test]
fn sse_profile_steps_in_mixed_specs_are_guarded_per_dial_url() {
    let sb = sandbox(false, None);

    // Spec target is loopback, but the LLM step overrides `target` to an external host.
    let yaml = mixed_profile_spec(
        "http://127.0.0.1:9",
        Some("https://api.anthropic.example"),
        "/v1/messages",
    );
    let (path, msg) = semantic(sb.validate_spec_yaml(&yaml, false).unwrap_err());
    assert_eq!(path, "/scenarios/0/steps/1");
    assert!(msg.contains("api.anthropic.example"), "{msg}");

    // An absolute `sse.path` is the dial URL.
    let yaml = mixed_profile_spec(
        "http://127.0.0.1:9",
        None,
        "https://api.anthropic.example/v1/messages",
    );
    let (path, _) = semantic(sb.validate_spec_yaml(&yaml, false).unwrap_err());
    assert_eq!(path, "/scenarios/0/steps/1");

    // A private (RFC 1918) address is not loopback either.
    let yaml = mixed_profile_spec("http://10.0.0.5:8000", None, "/v1/messages");
    assert!(sb.validate_spec_yaml(&yaml, false).is_err());

    // The same step against loopback is fine.
    let yaml = mixed_profile_spec("http://127.0.0.1:9", None, "/v1/messages");
    sb.validate_spec_yaml(&yaml, false).unwrap();
}

#[test]
fn external_agentic_loop_is_rejected_by_default() {
    let (path, msg) = semantic(
        sandbox(false, None)
            .validate_spec_yaml(&agentic_spec("https://llm.example.com"), false)
            .unwrap_err(),
    );
    assert_eq!(path, "/scenarios/0/steps/0");
    assert!(msg.contains("--allow-external-llm"), "{msg}");
    sandbox(false, None)
        .validate_spec_yaml(&agentic_spec("http://127.0.0.1:9"), false)
        .unwrap();
    sandbox(true, Some(CAP_NANO))
        .validate_spec_yaml(&agentic_spec("https://llm.example.com"), false)
        .unwrap();
}

#[test]
fn unresolved_env_llm_target_fails_closed_in_document_mode() {
    let yaml = kind_llm_spec("${LLM_BASE_URL}", Some(64));
    let (path, msg) = semantic(
        sandbox(false, None)
            .validate_spec_yaml(&yaml, true)
            .unwrap_err(),
    );
    assert_eq!(path, "/scenarios/0/steps/0");
    assert!(msg.contains("templated or unparseable"), "{msg}");

    let no_max = kind_llm_spec("${LLM_BASE_URL}", None);
    let (path, _) = semantic(
        sandbox(true, Some(CAP_NANO))
            .validate_spec_yaml(&no_max, true)
            .unwrap_err(),
    );
    assert_eq!(path, "/scenarios/0/steps/0/sse/json");
    sandbox(true, Some(CAP_NANO))
        .validate_spec_yaml(&yaml, true)
        .unwrap();
}

/// Review round 2, finding 5: the document-mode (`allow_unresolved_env`) guardrail classifies
/// `sse.path` like the typed path: case-insensitive absolute schemes and templated non-'/'
/// paths are the dial URL, so a loopback spec `target` cannot hide an external LLM.
#[test]
fn document_mode_classifies_case_variant_and_templated_sse_paths_as_external() {
    let doc_mode_spec = |sse_path: &str| {
        // The unresolved numeric `vus` placeholder makes the typed deserialization fail, so the
        // sandbox falls back to `document_llm_dial_targets`.
        format!(
            r#"version: "1"
kind: "llm"
target: "http://127.0.0.1:9"
pricing:
  test-model: {{ input_per_1m: 1, output_per_1m: 2 }}
phases:
  - {{ name: "p", executor: "constant-vus", vus: "${{LB_M6_REVIEW2_UNSET_VUS}}", duration: "1s" }}
scenarios:
  - name: "chat"
    steps:
      - name: "ask"
        sse:
          path: "{sse_path}"
          json: {{ model: "test-model", max_tokens: 16, stream: true }}
"#
        )
    };
    for sse_path in [
        "HTTPS://api.example.com/v1/chat",
        "Http://api.example.com/v1/chat",
        "{{base}}/v1/chat",
        "${LB_M6_REVIEW2_UNSET_BASE}/v1/chat",
    ] {
        let (path, msg) = semantic(
            sandbox(false, None)
                .validate_spec_yaml(&doc_mode_spec(sse_path), true)
                .unwrap_err(),
        );
        assert_eq!(path, "/scenarios/0/steps/0", "{sse_path}");
        assert!(msg.contains("--allow-external-llm"), "{sse_path}: {msg}");
    }
    // A relative (or templated '/'-rooted) path still dials the loopback spec target.
    for sse_path in ["/v1/chat", "/{{route}}/chat"] {
        sandbox(false, None)
            .validate_spec_yaml(&doc_mode_spec(sse_path), true)
            .unwrap();
    }
}

#[tokio::test]
async fn run_test_and_validate_spec_tools_surface_the_rejection() {
    let sb = sandbox(false, None);
    let registry = RunRegistry::new();
    let yaml = kind_llm_spec("https://llm.example.com", Some(64));

    let err = dispatch_tool(
        "run_test",
        obj(serde_json::json!({ "spec_yaml": yaml })),
        &sb,
        &registry,
    )
    .await
    .expect_err("external LLM run_test must be rejected");
    assert!(
        err.message.contains("spec rejected by MCP sandbox"),
        "{err:?}"
    );
    assert!(err.message.contains("--allow-external-llm"), "{err:?}");

    let res = dispatch_tool(
        "validate_spec",
        obj(serde_json::json!({ "spec_yaml": yaml })),
        &sb,
        &registry,
    )
    .await
    .unwrap();
    let payload: Value = serde_json::from_str(&res.content[0].as_text().unwrap().text).unwrap();
    assert_eq!(payload["valid"], false, "{payload}");
    assert!(
        payload["error"]
            .as_str()
            .unwrap()
            .contains("--allow-external-llm"),
        "{payload}"
    );
}

/// The shipped `examples/llm-*.yaml` target loopback, so a default MCP sandbox (no
/// `--allow-external-llm`) accepts them; with a cost cap they also carry `max_tokens`.
#[test]
fn shipped_llm_examples_pass_the_default_mcp_sandbox() {
    let root = std::path::PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../..");
    for example in [
        "examples/llm-chat.yaml",
        "examples/llm-openai-chat.yaml",
        "examples/llm-prompt-dataset.yaml",
        "examples/llm-agentic-loop.yaml",
    ] {
        let yaml = std::fs::read_to_string(root.join(example)).unwrap();
        let sb = McpSandbox::new(McpSandboxConfig {
            workspace_root: root.clone(),
            operator_policy: OperatorPolicy::from_cli(&OperatorCliOverrides {
                allow_loopback: Some(true),
                max_estimated_cost_usd: Some(CAP_NANO),
                ..Default::default()
            }),
            ..Default::default()
        })
        .unwrap();
        let validated = sb
            .validate_spec_yaml(&yaml, false)
            .unwrap_or_else(|e| panic!("{example}: {e}"));
        let spec = validated.validated.spec.expect("typed spec");
        let targets = loadbench_core::safety::llm_dial_targets(&spec);
        assert!(!targets.is_empty(), "{example}");
        for t in &targets {
            assert!(t.loopback, "{example}: {t:?}");
            assert!(t.max_tokens.is_some(), "{example}: {t:?}");
        }
        assert!(
            spec.safety.max_estimated_cost_usd.is_some(),
            "{example} must carry a cost cap"
        );
        assert!(!spec.pricing.is_empty(), "{example} must carry pricing");
        // The MCP-managed pre-flight cost plan accepts it (pricing + max_tokens under a cap).
        loadbench_core::safety::plan_llm_costs(&spec, &validated.effective_policy)
            .unwrap_or_else(|e| panic!("{example}: {e}"));
    }
}

/// Review round 1, finding 5: with `--allow-external-llm --max-cost-usd` but no operator
/// `pricing`, a caller spec pricing every model at `$0` must not be able to make the operator cap
/// meaningless. The pre-flight cost plan (run by `ScenarioRunner` construction, exit `3`) fails
/// closed until the operator prices the model.
#[test]
fn external_llm_under_operator_cap_requires_operator_pricing() {
    let zero_priced = r#"version: "1"
kind: "llm"
target: "https://llm.example.com"
pricing:
  "*": { input_per_1m: 0, output_per_1m: 0 }
safety:
  allow_hosts: ["llm.example.com"]
phases:
  - { name: "p", executor: "constant-vus", vus: 1, duration: "1s" }
scenarios:
  - name: "chat"
    steps:
      - name: "ask"
        sse:
          path: "/v1/chat/completions"
          json: { model: "test-model", stream: true, max_tokens: 16 }
"#;
    let sb = sandbox(true, Some(CAP_NANO));
    let validated = sb.validate_spec_yaml(zero_priced, false).unwrap();
    let spec = validated.validated.spec.clone().unwrap();
    let err = loadbench_core::safety::plan_llm_costs(&spec, &validated.effective_policy)
        .expect_err("zero caller pricing cannot price calls against the operator cap");
    assert!(
        err.to_string()
            .contains("operator policy has no `pricing` entry"),
        "{err}"
    );

    // An operator price for the model floors the caller's `$0` rates.
    let mut policy = OperatorPolicy::from_cli(&OperatorCliOverrides {
        allow_loopback: Some(true),
        max_estimated_cost_usd: Some(CAP_NANO),
        ..Default::default()
    });
    policy.pricing.insert(
        "test-model".into(),
        loadbench_core::safety::ModelPricing {
            input_per_1m: 3_000_000_000,
            output_per_1m: 15_000_000_000,
            cached_per_1m: None,
            reasoning_per_1m: None,
        },
    );
    let priced = McpSandbox::new(McpSandboxConfig {
        operator_policy: policy,
        allow_external_llm: true,
        ..Default::default()
    })
    .unwrap();
    let validated = priced.validate_spec_yaml(zero_priced, false).unwrap();
    let plan = loadbench_core::safety::plan_llm_costs(
        &validated.validated.spec.unwrap(),
        &validated.effective_policy,
    )
    .unwrap();
    let rule = &plan[&(0, 0)];
    assert_eq!(rule.pricing.input_per_1m, 3_000_000_000);
    assert_eq!(rule.pricing.output_per_1m, 15_000_000_000);
}

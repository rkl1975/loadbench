//! `loadbench mcp --max-cost-usd` (M6 #181): the operator's nano-USD LLM cost cap is enforced
//! cumulatively across MCP `run_test` invocations through the sandbox's session-wide ledger.
#![cfg(feature = "llm")]

use std::time::Duration;

use loadbench_core::safety::{OperatorCliOverrides, OperatorPolicy};
use loadbench_mcp::{McpSandbox, McpSandboxConfig, RunRegistry, SandboxError, dispatch_tool};
use serde_json::{Map, Value};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;

/// Usage per call: prompt 11 (4 cached), completion 3 (1 reasoning).
const FRAMES: &[&str] = &[
    r#"{"choices":[{"index":0,"delta":{"role":"assistant","content":"Hel"}}]}"#,
    r#"{"choices":[{"index":0,"delta":{"content":"lo"},"finish_reason":"stop"}]}"#,
    r#"{"choices":[],"usage":{"prompt_tokens":11,"completion_tokens":3,"prompt_tokens_details":{"cached_tokens":4},"completion_tokens_details":{"reasoning_tokens":1}}}"#,
    "[DONE]",
];
/// input $1/1M, output $2/1M: 7*1000 + 4*1000 + 2*2000 + 1*2000 nano-USD.
const CALL_COST_NANO: u64 = 17_000;
/// Session cap: one run settles 2 calls (17_000, then 17_000 + 33_000 reservation = 50_000),
/// and the third reservation (34_000 + 33_000 > 60_000) trips its breaker.
const SESSION_CAP_NANO: u64 = 60_000;

async fn spawn_llm_mock() -> std::net::SocketAddr {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        while let Ok((mut tcp, _)) = listener.accept().await {
            tokio::spawn(async move {
                let mut buf = vec![0u8; 8192];
                let mut read = 0usize;
                loop {
                    let n = tcp.read(&mut buf[read..]).await.unwrap_or(0);
                    if n == 0 {
                        return;
                    }
                    read += n;
                    let text = String::from_utf8_lossy(&buf[..read]).to_string();
                    if let Some(hdr_end) = text.find("\r\n\r\n") {
                        let len = text[..hdr_end]
                            .lines()
                            .find_map(|l| {
                                let (k, v) = l.split_once(':')?;
                                k.eq_ignore_ascii_case("content-length")
                                    .then(|| v.trim().parse::<usize>().ok())?
                            })
                            .unwrap_or(0);
                        if read >= hdr_end + 4 + len {
                            break;
                        }
                    }
                }
                let body: String = FRAMES.iter().map(|f| format!("data: {f}\n\n")).collect();
                let resp = format!(
                    "HTTP/1.1 200 OK\r\ncontent-type: text/event-stream\r\ncontent-length: {}\r\nconnection: close\r\n\r\n{body}",
                    body.len()
                );
                let _ = tcp.write_all(resp.as_bytes()).await;
            });
        }
    });
    addr
}

fn llm_spec(addr: std::net::SocketAddr) -> String {
    format!(
        r#"
version: "1"
kind: "llm"
target: "http://{addr}"
pricing:
  test-model:
    input_per_1m: 1
    output_per_1m: 2
phases:
  - name: "steady"
    executor: "constant-vus"
    vus: 1
    duration: "20s"
scenarios:
  - name: "chat"
    steps:
      - name: "ask"
        sse:
          path: "/v1/chat/completions"
          json: {{ model: "test-model", max_tokens: 10, stream: true }}
"#
    )
}

fn sandbox_with_cap(cap_nano: u64) -> McpSandbox {
    McpSandbox::new(McpSandboxConfig {
        operator_policy: OperatorPolicy::from_cli(&OperatorCliOverrides {
            allow_loopback: Some(true),
            max_estimated_cost_usd: Some(cap_nano),
            ..Default::default()
        }),
        ..Default::default()
    })
    .unwrap()
}

fn obj(v: Value) -> Option<Map<String, Value>> {
    v.as_object().cloned()
}

fn tool_json(res: rmcp::model::CallToolResult) -> Value {
    serde_json::from_str(&res.content[0].as_text().unwrap().text).unwrap()
}

async fn run_to_completion(sandbox: &McpSandbox, registry: &RunRegistry, yaml: &str) -> Value {
    let started = tool_json(
        dispatch_tool(
            "run_test",
            obj(serde_json::json!({ "spec_yaml": yaml })),
            sandbox,
            registry,
        )
        .await
        .expect("run_test accepted"),
    );
    let run_id = started["run_id"].as_str().unwrap().to_string();
    tokio::time::timeout(Duration::from_secs(15), async {
        loop {
            let r = tool_json(
                dispatch_tool(
                    "get_results",
                    obj(serde_json::json!({ "run_id": run_id })),
                    sandbox,
                    registry,
                )
                .await
                .unwrap(),
            );
            if r.get("summary").is_some() || r.get("error").is_some() {
                return r;
            }
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
    })
    .await
    .expect("cost breaker ends the 20s phase early")
}

#[tokio::test]
async fn max_cost_usd_is_enforced_cumulatively_across_run_test_invocations() {
    let addr = spawn_llm_mock().await;
    let yaml = llm_spec(addr);
    let sandbox = sandbox_with_cap(SESSION_CAP_NANO);
    let registry = RunRegistry::new();

    // First run: granted the whole remaining session budget, trips after 2 settled calls.
    let first = run_to_completion(&sandbox, &registry, &yaml).await;
    let cost1 = &first["summary"]["llm_cost"];
    assert_eq!(cost1["budget_exhausted"], true, "{first}");
    assert_eq!(cost1["max_estimated_cost_nano_usd"], SESSION_CAP_NANO);
    assert_eq!(cost1["estimated_cost_nano_usd"], 2 * CALL_COST_NANO);
    let session = sandbox
        .session_cost_ledger()
        .expect("session ledger")
        .snapshot();
    assert_eq!(session.estimated_cost_nano_usd, 2 * CALL_COST_NANO);
    assert_eq!(
        session.reserved_nano_usd, 0,
        "run budget settled and refunded"
    );

    // Second run: only 26_000 nano-USD is left, less than one 33_000 reservation, so it spends
    // nothing. A per-invocation cap alone would have allowed another 34_000.
    let second = run_to_completion(&sandbox, &registry, &yaml).await;
    let cost2 = &second["summary"]["llm_cost"];
    assert_eq!(
        cost2["max_estimated_cost_nano_usd"],
        SESSION_CAP_NANO - 2 * CALL_COST_NANO
    );
    assert_eq!(cost2["estimated_cost_nano_usd"], 0, "{second}");
    assert_eq!(cost2["budget_exhausted"], true);
    let session = sandbox.session_cost_ledger().unwrap().snapshot();
    assert_eq!(session.estimated_cost_nano_usd, 2 * CALL_COST_NANO);
    assert!(session.estimated_cost_nano_usd <= SESSION_CAP_NANO);
}

#[tokio::test]
async fn session_budget_is_held_by_running_tests_and_refunded_when_unused() {
    let addr = spawn_llm_mock().await;
    let yaml = llm_spec(addr);
    let sandbox = sandbox_with_cap(SESSION_CAP_NANO);
    let validated = sandbox.validate_spec_yaml(&yaml, false).unwrap();
    let spec = validated.validated.spec.unwrap();

    let mut eff1 = validated.effective_policy.clone();
    let hold = sandbox
        .reserve_llm_run_budget(&spec, &mut eff1)
        .unwrap()
        .expect("LLM spec under a session cap gets a budget hold");
    assert_eq!(hold.granted_nano_usd(), SESSION_CAP_NANO);
    assert_eq!(eff1.max_estimated_cost_usd, Some(SESSION_CAP_NANO));
    assert_eq!(hold.ledger().cap(), Some(SESSION_CAP_NANO));

    // A concurrent invocation is refused while the whole budget is held.
    let mut eff2 = validated.effective_policy.clone();
    let err = sandbox
        .reserve_llm_run_budget(&spec, &mut eff2)
        .expect_err("budget fully held");
    assert!(matches!(
        err,
        SandboxError::LlmBudgetExhausted {
            cap_nano_usd: SESSION_CAP_NANO,
            spent_nano_usd: SESSION_CAP_NANO
        }
    ));
    // And the MCP tool surfaces it as a rejected call.
    let registry = RunRegistry::new();
    let rejected = dispatch_tool(
        "run_test",
        obj(serde_json::json!({ "spec_yaml": yaml })),
        &sandbox,
        &registry,
    )
    .await
    .expect_err("run_test refused while the session budget is held");
    assert!(
        rejected.message.contains("LLM cost budget exhausted"),
        "{rejected:?}"
    );

    // Dropping an unused hold refunds the session budget.
    drop(hold);
    let session = sandbox.session_cost_ledger().unwrap().snapshot();
    assert_eq!(session.reserved_nano_usd, 0);
    assert_eq!(session.estimated_cost_nano_usd, 0);
    let mut eff3 = validated.effective_policy.clone();
    let again = sandbox
        .reserve_llm_run_budget(&spec, &mut eff3)
        .unwrap()
        .unwrap();
    assert_eq!(again.granted_nano_usd(), SESSION_CAP_NANO);
    drop(again);

    // Non-LLM specs never touch the LLM budget.
    let http = r#"
version: "1"
kind: "http"
target: "http://127.0.0.1:9"
phases:
  - { name: "p", executor: "constant-vus", vus: 1, duration: "1s" }
scenarios:
  - name: "s"
    steps:
      - get: "/"
"#;
    let v = sandbox.validate_spec_yaml(http, false).unwrap();
    let mut eff = v.effective_policy.clone();
    assert!(
        sandbox
            .reserve_llm_run_budget(&v.validated.spec.unwrap(), &mut eff)
            .unwrap()
            .is_none()
    );

    // Without an operator cap there is no session ledger and no hold.
    let uncapped = McpSandbox::new(McpSandboxConfig {
        operator_policy: OperatorPolicy::from_cli(&OperatorCliOverrides {
            allow_loopback: Some(true),
            ..Default::default()
        }),
        ..Default::default()
    })
    .unwrap();
    assert!(uncapped.session_cost_ledger().is_none());
    let mut eff = validated.effective_policy.clone();
    eff.max_estimated_cost_usd = None;
    assert!(
        uncapped
            .reserve_llm_run_budget(&spec, &mut eff)
            .unwrap()
            .is_none()
    );
}

/// Review round 1, findings 2 and 8: a run that settles above its grant (server `usage` above the
/// `char/4` prompt estimate) is charged in full to the session, so the session never re-grants
/// money that was already spent.
#[tokio::test]
async fn run_overspend_is_charged_to_the_session_unclamped() {
    let addr = spawn_llm_mock().await;
    let yaml = llm_spec(addr);
    let sandbox = sandbox_with_cap(SESSION_CAP_NANO);
    let validated = sandbox.validate_spec_yaml(&yaml, false).unwrap();
    let spec = validated.validated.spec.unwrap();

    let mut eff = validated.effective_policy.clone();
    let hold = sandbox
        .reserve_llm_run_budget(&spec, &mut eff)
        .unwrap()
        .unwrap();
    assert_eq!(hold.granted_nano_usd(), SESSION_CAP_NANO);
    // One call reserves 10_000 but the server reports usage worth 70_000 (> the 60_000 grant).
    let r = hold.ledger().reserve(10_000).unwrap();
    hold.ledger().settle(r, 70_000);
    drop(hold);

    let session = sandbox.session_cost_ledger().unwrap().snapshot();
    assert_eq!(
        session.estimated_cost_nano_usd, 70_000,
        "not clamped to the grant"
    );
    assert_eq!(session.reserved_nano_usd, 0);
    assert!(
        session.budget_exhausted,
        "real spend reached the session cap"
    );
    let mut eff2 = validated.effective_policy.clone();
    assert!(matches!(
        sandbox.reserve_llm_run_budget(&spec, &mut eff2),
        Err(SandboxError::LlmBudgetExhausted { .. })
    ));
}

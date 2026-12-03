//! Offline mock-LLM-server tests for the native `agentic_loop` (M6 #117): bounded per-VU
//! `ConversationState`, tool-call round-tripping for `openai_chat` and `anthropic_messages`,
//! clean termination on `finish_reason == "stop"` or `max_turns`, deterministic context bounding
//! within `max_context_tokens`, and `max_tool_calls_per_turn`. Every turn must go through the
//! single LLM choke point (`LlmRunTotals.calls` == requests seen by the server).
#![cfg(feature = "llm")]

use std::convert::Infallible;
use std::net::SocketAddr;
use std::path::PathBuf;
use std::pin::Pin;
use std::sync::{Arc, Mutex};
use std::task::{Context, Poll};
use std::time::Duration;

use bytes::Bytes;
use http::{Response, StatusCode};
use http_body_util::{BodyExt, Full};
use hyper::server::conn::http1;
use hyper::service::service_fn;
use loadbench_core::config::{EnvOptions, LlmProfile, ProcessEnv, validate_str_with_env};
use loadbench_core::engine::ScenarioRunner;
use loadbench_core::protocols::llm_request::LlmRequestEstimate;
use loadbench_core::safety::{OperatorCliOverrides, OperatorPolicy, Redactor, SsrfPolicy};
use loadbench_core::transport::{
    DnsMode, DnsResolver, PoolMode, TransportConfig, TransportTimeouts,
};
use rand::rngs::StdRng;
use rand::{Rng, SeedableRng};
use serde_json::{Value, json};
use tokio::net::TcpListener;

struct TestHyperIo<T>(T);

impl<T: tokio::io::AsyncRead + Unpin> hyper::rt::Read for TestHyperIo<T> {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        mut buf: hyper::rt::ReadBufCursor<'_>,
    ) -> Poll<Result<(), std::io::Error>> {
        let n = unsafe {
            let mut tbuf = tokio::io::ReadBuf::uninit(buf.as_mut());
            match Pin::new(&mut self.0).poll_read(cx, &mut tbuf) {
                Poll::Ready(Ok(())) => tbuf.filled().len(),
                Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                Poll::Pending => return Poll::Pending,
            }
        };
        unsafe {
            buf.advance(n);
        }
        Poll::Ready(Ok(()))
    }
}

impl<T: tokio::io::AsyncWrite + Unpin> hyper::rt::Write for TestHyperIo<T> {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<Result<usize, std::io::Error>> {
        Pin::new(&mut self.0).poll_write(cx, buf)
    }

    fn poll_flush(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<Result<(), std::io::Error>> {
        Pin::new(&mut self.0).poll_flush(cx)
    }

    fn poll_shutdown(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<Result<(), std::io::Error>> {
        Pin::new(&mut self.0).poll_shutdown(cx)
    }
}

/// Builds the SSE response text for one parsed request body.
type Responder = Arc<dyn Fn(&Value) -> String + Send + Sync>;
type Captured = Arc<Mutex<Vec<Value>>>;

async fn spawn_llm_server(responder: Responder) -> (SocketAddr, Captured) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let captured: Captured = Arc::default();
    let sink = captured.clone();
    tokio::spawn(async move {
        while let Ok((tcp, _)) = listener.accept().await {
            let sink = sink.clone();
            let responder = responder.clone();
            tokio::spawn(async move {
                let svc = service_fn(move |req: http::Request<hyper::body::Incoming>| {
                    let sink = sink.clone();
                    let responder = responder.clone();
                    async move {
                        let body = req.into_body().collect().await.unwrap().to_bytes();
                        let value: Value = serde_json::from_slice(&body).expect("JSON body");
                        let sse = responder(&value);
                        sink.lock().unwrap().push(value);
                        Ok::<_, Infallible>(
                            Response::builder()
                                .status(StatusCode::OK)
                                .header("content-type", "text/event-stream")
                                .body(Full::new(Bytes::from(sse)))
                                .unwrap(),
                        )
                    }
                });
                let _ = http1::Builder::new()
                    .serve_connection(TestHyperIo(tcp), svc)
                    .await;
            });
        }
    });
    (addr, captured)
}

async fn build_runner(yaml: &str) -> ScenarioRunner {
    let spec = validate_str_with_env(yaml, &ProcessEnv, EnvOptions::default())
        .unwrap()
        .spec
        .unwrap();
    let op = OperatorPolicy::from_cli(&OperatorCliOverrides {
        allow_loopback: Some(true),
        ..Default::default()
    });
    let eff = op.intersect(&Default::default());
    let ssrf = SsrfPolicy {
        allow_loopback: Some(eff.cidrs.allow_loopback_ports.clone()),
        ..Default::default()
    };
    let transport = TransportConfig {
        pool_mode: PoolMode::PerVu,
        timeouts: TransportTimeouts {
            connect: Duration::from_secs(2),
            tls: Duration::from_secs(2),
            request: Duration::from_secs(5),
            graceful_stop: Duration::from_millis(500),
        },
        ..Default::default()
    };
    let dns = Arc::new(DnsResolver::new(DnsMode::Cache).unwrap());
    ScenarioRunner::new(spec, eff, Some(ssrf), Redactor::new(), transport, dns, 16)
        .await
        .unwrap()
}

fn dataset(name: &str, prompts: &[String]) -> PathBuf {
    let path = std::env::temp_dir().join(format!("lb_m6_117_{}_{name}", std::process::id()));
    let mut csv = String::from("prompt\n");
    for p in prompts {
        csv.push_str(p);
        csv.push('\n');
    }
    std::fs::write(&path, csv).unwrap();
    path
}

/// One VU drains `dataset` (one agent task per row), then the run stops.
fn spec_yaml(
    addr: SocketAddr,
    dataset: &std::path::Path,
    profile: &str,
    path: &str,
    agentic: &str,
) -> String {
    format!(
        r#"
version: "1"
kind: "llm"
target: "http://{addr}"
feeders:
  tasks:
    path: "{dataset}"
    mode: "unique"
    on_exhausted: "stop"
phases:
  - name: "agents"
    executor: "constant-vus"
    vus: 1
    duration: "20s"
scenarios:
  - name: "agent"
    steps:
      - name: "task"
        sse:
          path: "{path}"
          profile: "{profile}"
          llm: {{ model: "test-model", system_prompt: "Use tools.", prompt_dataset: "tasks", max_tokens: 64, tools: [ {{ name: "lookup", parameters: {{ type: "object", properties: {{ q: {{ type: "string" }} }} }} }} ] }}
          agentic_loop: {agentic}
"#,
        dataset = dataset.display()
    )
}

// --- OpenAI chat mock -------------------------------------------------------------------------

fn openai_tool_calls(turn: usize, n: usize, arg_pad: usize) -> String {
    let mut sse = String::new();
    for i in 0..n {
        let args = json!({ "q": format!("t{turn}c{i}{}", "a".repeat(arg_pad)) }).to_string();
        let first = json!({ "choices": [{ "index": 0, "delta": { "tool_calls": [{
            "index": i, "id": format!("call_t{turn}_{i}"), "type": "function",
            "function": { "name": "lookup", "arguments": "" } }] } }] });
        let second = json!({ "choices": [{ "index": 0, "delta": { "tool_calls": [{
            "index": i, "function": { "arguments": args } }] } }] });
        sse.push_str(&format!("data: {first}\n\ndata: {second}\n\n"));
    }
    sse.push_str(
        "data: {\"choices\":[{\"index\":0,\"delta\":{},\"finish_reason\":\"tool_calls\"}]}\n\n",
    );
    sse.push_str("data: [DONE]\n\n");
    sse
}

fn openai_stop(text: &str) -> String {
    let chunk = json!({ "choices": [{ "index": 0, "delta": { "content": text }, "finish_reason": "stop" }] });
    format!("data: {chunk}\n\ndata: [DONE]\n\n")
}

fn user_prompt(body: &Value) -> String {
    body["messages"]
        .as_array()
        .unwrap()
        .iter()
        .find(|m| m["role"] == "user")
        .and_then(|m| m["content"].as_str())
        .unwrap()
        .to_string()
}

fn openai_tool_results(body: &Value) -> Vec<&Value> {
    body["messages"]
        .as_array()
        .unwrap()
        .iter()
        .filter(|m| m["role"] == "tool")
        .collect()
}

/// Seeded plan: task `i` needs `rounds[i]` tool rounds (0..=4) of `calls[i]` calls (1..=3).
fn seeded_plan(seed: u64, tasks: usize) -> Vec<(usize, usize)> {
    let mut rng = StdRng::seed_from_u64(seed);
    (0..tasks)
        .map(|_| (rng.random_range(0..=4), rng.random_range(1..=3)))
        .collect()
}

#[tokio::test]
async fn openai_chat_loop_converges_on_stop_or_max_turns_with_seeded_plan() {
    const MAX_TURNS: usize = 4;
    let plan = seeded_plan(0x117, 8);
    let prompts: Vec<String> = (0..plan.len()).map(|i| format!("task-{i}")).collect();
    let plan_srv = plan.clone();
    let (addr, captured) = spawn_llm_server(Arc::new(move |body: &Value| {
        let task: usize = user_prompt(body)["task-".len()..].parse().unwrap();
        let (rounds, calls) = plan_srv[task];
        let done = openai_tool_results(body).len() / calls;
        if done < rounds {
            openai_tool_calls(done + 1, calls, 0)
        } else {
            openai_stop("final answer")
        }
    }))
    .await;
    let data = dataset("openai.csv", &prompts);
    let yaml = spec_yaml(
        addr,
        &data,
        "openai_chat",
        "/v1/chat/completions",
        &format!("{{ max_turns: {MAX_TURNS}, max_context_tokens: 100000 }}"),
    );
    let runner = build_runner(&yaml).await;
    let summary = runner.run(false).await.unwrap();
    let bodies = captured.lock().unwrap().clone();

    let expected_requests: usize = plan.iter().map(|(r, _)| (r + 1).min(MAX_TURNS)).sum();
    let expected_stopped = plan.iter().filter(|(r, _)| *r < MAX_TURNS).count() as u64;
    assert_eq!(bodies.len(), expected_requests, "plan {plan:?}");
    assert!(
        expected_stopped > 0 && expected_stopped < plan.len() as u64,
        "seed must exercise both stop and max_turns: {plan:?}"
    );
    assert!(
        plan.iter().any(|(r, _)| *r == 0),
        "seed includes a no-tool task: {plan:?}"
    );

    // Every turn went through the choke point.
    let llm = runner.llm_totals();
    assert_eq!(llm.calls as usize, expected_requests);
    let agent = runner.agentic_totals();
    assert_eq!(agent.tasks_started, plan.len() as u64);
    assert_eq!(agent.tasks_finished(), plan.len() as u64);
    assert_eq!(agent.turns as usize, expected_requests);
    assert_eq!(agent.tasks_stopped, expected_stopped);
    assert_eq!(agent.tasks_max_turns, plan.len() as u64 - expected_stopped);
    assert_eq!(agent.tasks_failed, 0);
    assert_eq!(agent.context_trims, 0);
    let executed: u64 = plan
        .iter()
        .map(|(r, c)| ((*r).min(MAX_TURNS - 1) * c) as u64)
        .sum();
    assert_eq!(agent.tool_calls_executed, executed);
    assert_eq!(summary.http_req_failed, 0, "{summary:?}");

    // Conversation shape: system, user, then (assistant tool_calls + N tool results) per round.
    for body in &bodies {
        let task: usize = user_prompt(body)["task-".len()..].parse().unwrap();
        let calls = plan[task].1;
        let msgs = body["messages"].as_array().unwrap();
        assert_eq!(
            msgs[0],
            json!({ "role": "system", "content": "Use tools." })
        );
        assert_eq!(msgs[1]["role"], "user");
        assert_eq!(body["model"], "test-model");
        assert_eq!(body["tools"][0]["function"]["name"], "lookup");
        let rounds = (msgs.len() - 2) / (calls + 1);
        assert_eq!(msgs.len(), 2 + rounds * (calls + 1));
        for r in 0..rounds {
            let base = 2 + r * (calls + 1);
            let assistant = &msgs[base];
            assert_eq!(assistant["role"], "assistant");
            let tc = assistant["tool_calls"].as_array().unwrap();
            assert_eq!(tc.len(), calls);
            for (i, call) in tc.iter().enumerate() {
                let id = format!("call_t{}_{i}", r + 1);
                assert_eq!(call["id"], id.as_str());
                assert_eq!(
                    call["function"]["arguments"],
                    json!({ "q": format!("t{}c{i}", r + 1) }).to_string()
                );
                let result = &msgs[base + 1 + i];
                assert_eq!(result["role"], "tool");
                assert_eq!(result["tool_call_id"], id.as_str());
                assert_eq!(
                    serde_json::from_str::<Value>(result["content"].as_str().unwrap()).unwrap(),
                    json!({ "tool": "lookup", "status": "ok" })
                );
            }
        }
    }
    let _ = std::fs::remove_file(data);
}

#[tokio::test]
async fn context_is_trimmed_deterministically_within_max_context_tokens() {
    const MAX_CTX: u64 = 400;
    // Always ask for tools with ~250-char arguments (~70 tokens per exchange incl. result).
    let (addr, captured) = spawn_llm_server(Arc::new(|body: &Value| {
        openai_tool_calls(openai_tool_results(body).len() + 1, 1, 250)
    }))
    .await;
    let data = dataset("trim.csv", &["task-0".to_string(), "task-1".to_string()]);
    let yaml = spec_yaml(
        addr,
        &data,
        "openai_chat",
        "/v1/chat/completions",
        &format!("{{ max_turns: 10, max_context_tokens: {MAX_CTX} }}"),
    );
    let runner = build_runner(&yaml).await;
    runner.run(false).await.unwrap();
    let bodies = captured.lock().unwrap().clone();
    assert_eq!(bodies.len(), 20, "both tasks ran exactly max_turns turns");
    for (i, body) in bodies.iter().enumerate() {
        let est = LlmRequestEstimate::from_value(LlmProfile::OpenaiChat, body);
        assert!(
            est.estimated_prompt_tokens <= MAX_CTX,
            "request {i}: {} > {MAX_CTX}",
            est.estimated_prompt_tokens
        );
        let msgs = body["messages"].as_array().unwrap();
        assert_eq!(
            msgs[0]["role"], "system",
            "pinned system prompt survives trims"
        );
        assert_eq!(msgs[1]["role"], "user", "pinned user prompt survives trims");
        // Exchanges stay whole: every tool result follows its assistant turn.
        for (j, m) in msgs.iter().enumerate().skip(2) {
            if m["role"] == "tool" {
                assert_eq!(msgs[j - 1]["role"], "assistant");
                assert_eq!(
                    msgs[j - 1]["tool_calls"][0]["id"],
                    m["tool_call_id"],
                    "request {i}"
                );
            }
        }
    }
    // Trimming kicked in and both tasks (same inputs) produced identical request sequences.
    let longest = bodies[..10]
        .iter()
        .map(|b| b["messages"].as_array().unwrap().len())
        .max()
        .unwrap();
    assert!(
        longest < 2 + 2 * 9,
        "context was trimmed (longest {longest})"
    );
    for t in 0..10 {
        let mut a = bodies[t].clone();
        let mut b = bodies[10 + t].clone();
        a["messages"][1]["content"] = json!("");
        b["messages"][1]["content"] = json!("");
        assert_eq!(a, b, "turn {t} is deterministic");
    }
    let agent = runner.agentic_totals();
    assert_eq!(agent.tasks_max_turns, 2);
    assert!(agent.context_trims > 0);
    assert_eq!(runner.llm_totals().calls, 20);
    let _ = std::fs::remove_file(data);
}

#[tokio::test]
async fn tool_calls_per_turn_are_capped_and_results_bounded() {
    // 10 calls per turn; default max_tool_calls_per_turn = 8; 32-byte result cap.
    let (addr, captured) = spawn_llm_server(Arc::new(|body: &Value| {
        if openai_tool_results(body).is_empty() {
            openai_tool_calls(1, 10, 0)
        } else {
            openai_stop("done")
        }
    }))
    .await;
    let data = dataset("cap.csv", &["task-0".to_string()]);
    let yaml = spec_yaml(
        addr,
        &data,
        "openai_chat",
        "/v1/chat/completions",
        "{ max_turns: 3, max_context_tokens: 100000, max_tool_result_bytes: 16 }",
    );
    let runner = build_runner(&yaml).await;
    runner.run(false).await.unwrap();
    let bodies = captured.lock().unwrap().clone();
    assert_eq!(bodies.len(), 2);
    let msgs = bodies[1]["messages"].as_array().unwrap();
    assert_eq!(msgs[2]["tool_calls"].as_array().unwrap().len(), 8);
    let results = openai_tool_results(&bodies[1]);
    assert_eq!(results.len(), 8);
    for r in results {
        assert!(r["content"].as_str().unwrap().len() <= 16);
    }
    let agent = runner.agentic_totals();
    assert_eq!(agent.tool_calls_executed, 8);
    assert_eq!(agent.tool_calls_dropped, 2);
    assert_eq!(agent.tool_results_truncated, 8);
    assert_eq!(agent.tasks_stopped, 1);
    let _ = std::fs::remove_file(data);
}

// --- Anthropic Messages mock ------------------------------------------------------------------

fn anthropic_tool_use(turn: usize) -> String {
    let events = [
        (
            "message_start",
            json!({ "type": "message_start", "message": { "usage": { "input_tokens": 10, "output_tokens": 1 } } }),
        ),
        (
            "content_block_start",
            json!({ "type": "content_block_start", "index": 0, "content_block": { "type": "text", "text": "" } }),
        ),
        (
            "content_block_delta",
            json!({ "type": "content_block_delta", "index": 0, "delta": { "type": "text_delta", "text": "Let me check." } }),
        ),
        (
            "content_block_start",
            json!({ "type": "content_block_start", "index": 1, "content_block": { "type": "tool_use", "id": format!("toolu_{turn}"), "name": "lookup", "input": {} } }),
        ),
        (
            "content_block_delta",
            json!({ "type": "content_block_delta", "index": 1, "delta": { "type": "input_json_delta", "partial_json": format!("{{\"q\":\"turn{turn}\"}}") } }),
        ),
        (
            "message_delta",
            json!({ "type": "message_delta", "delta": { "stop_reason": "tool_use" }, "usage": { "output_tokens": 5 } }),
        ),
        ("message_stop", json!({ "type": "message_stop" })),
    ];
    events
        .iter()
        .map(|(e, d)| format!("event: {e}\ndata: {d}\n\n"))
        .collect()
}

fn anthropic_end_turn() -> String {
    let events = [
        (
            "content_block_start",
            json!({ "type": "content_block_start", "index": 0, "content_block": { "type": "text", "text": "" } }),
        ),
        (
            "content_block_delta",
            json!({ "type": "content_block_delta", "index": 0, "delta": { "type": "text_delta", "text": "All done." } }),
        ),
        (
            "message_delta",
            json!({ "type": "message_delta", "delta": { "stop_reason": "end_turn" }, "usage": { "output_tokens": 3 } }),
        ),
        ("message_stop", json!({ "type": "message_stop" })),
    ];
    events
        .iter()
        .map(|(e, d)| format!("event: {e}\ndata: {d}\n\n"))
        .collect()
}

fn anthropic_tool_results(body: &Value) -> usize {
    body["messages"]
        .as_array()
        .unwrap()
        .iter()
        .filter(|m| m["role"] == "user")
        .filter_map(|m| m["content"].as_array())
        .flatten()
        .filter(|b| b["type"] == "tool_result")
        .count()
}

#[tokio::test]
async fn anthropic_messages_round_trips_tool_use_until_end_turn() {
    let (addr, captured) = spawn_llm_server(Arc::new(|body: &Value| {
        let done = anthropic_tool_results(body);
        if done < 2 {
            anthropic_tool_use(done + 1)
        } else {
            anthropic_end_turn()
        }
    }))
    .await;
    let data = dataset("anthropic.csv", &["task-0".to_string()]);
    let yaml = spec_yaml(
        addr,
        &data,
        "anthropic_messages",
        "/v1/messages",
        "{ max_turns: 5, max_context_tokens: 100000 }",
    );
    let runner = build_runner(&yaml).await;
    runner.run(false).await.unwrap();
    let bodies = captured.lock().unwrap().clone();
    assert_eq!(bodies.len(), 3, "two tool rounds, then end_turn (== stop)");
    let last = &bodies[2];
    assert_eq!(last["system"], "Use tools.");
    assert_eq!(last["max_tokens"], 64);
    assert_eq!(last["tools"][0]["name"], "lookup");
    let msgs = last["messages"].as_array().unwrap();
    let roles: Vec<&str> = msgs.iter().map(|m| m["role"].as_str().unwrap()).collect();
    assert_eq!(roles, ["user", "assistant", "user", "assistant", "user"]);
    for (round, idx) in [(1, 1), (2, 3)] {
        let content = msgs[idx]["content"].as_array().unwrap();
        assert_eq!(
            content[0],
            json!({ "type": "text", "text": "Let me check." })
        );
        assert_eq!(
            content[1],
            json!({ "type": "tool_use", "id": format!("toolu_{round}"), "name": "lookup", "input": { "q": format!("turn{round}") } })
        );
        let result = &msgs[idx + 1]["content"][0];
        assert_eq!(result["type"], "tool_result");
        assert_eq!(result["tool_use_id"], format!("toolu_{round}"));
    }
    let agent = runner.agentic_totals();
    assert_eq!(agent.tasks_stopped, 1);
    assert_eq!(agent.turns, 3);
    assert_eq!(agent.tool_calls_executed, 2);
    let llm = runner.llm_totals();
    assert_eq!(llm.calls, 3);
    assert_eq!(llm.tool_calls, 2);
    let _ = std::fs::remove_file(data);
}

#[tokio::test]
async fn first_request_over_context_budget_sends_nothing() {
    let (addr, captured) = spawn_llm_server(Arc::new(|_: &Value| openai_stop("unreachable"))).await;
    let data = dataset("overflow.csv", &["x".repeat(400)]);
    let yaml = spec_yaml(
        addr,
        &data,
        "openai_chat",
        "/v1/chat/completions",
        "{ max_turns: 3, max_context_tokens: 10 }",
    );
    let runner = build_runner(&yaml).await;
    let summary = runner.run(false).await.unwrap();
    assert!(
        captured.lock().unwrap().is_empty(),
        "no request may exceed the budget"
    );
    assert_eq!(runner.llm_totals().calls, 0);
    let agent = runner.agentic_totals();
    assert_eq!(agent.tasks_context_exhausted, 1);
    assert_eq!(agent.turns, 0);
    assert!(summary.http_req_failed >= 1, "{summary:?}");
    let _ = std::fs::remove_file(data);
}

#[tokio::test]
async fn agentic_loop_skips_remaining_tools_when_stop_requested_mid_turn() {
    use std::sync::atomic::{AtomicBool, Ordering};

    use loadbench_core::engine::agentic::{
        AgenticRunStats, AgenticTermination, ToolExecutor, ToolFuture, ToolInvocation, ToolOutput,
        run_agentic_loop,
    };
    use loadbench_core::engine::llm_exec::LlmOutcomeSink;
    use loadbench_core::protocols::llm::{LlmCallOutcome, LlmStreamSpec};
    use loadbench_core::protocols::llm_conversation::ConversationLimits;
    use loadbench_core::protocols::{ProtocolConnector, SseConfig};

    let (addr, captured) = spawn_llm_server(Arc::new(|_: &Value| openai_tool_calls(1, 3, 0))).await;

    struct StopOnFirstTool {
        stop: Arc<AtomicBool>,
        executed: Arc<Mutex<Vec<String>>>,
    }

    impl ToolExecutor for StopOnFirstTool {
        fn execute<'a>(&'a self, call: ToolInvocation<'a>) -> ToolFuture<'a> {
            let name = call.name.to_string();
            let id = call.call_id.to_string();
            let stop = Arc::clone(&self.stop);
            let executed = Arc::clone(&self.executed);
            Box::pin(async move {
                executed.lock().unwrap().push(id);
                stop.store(true, Ordering::SeqCst);
                ToolOutput {
                    content: json!({ "tool": name, "status": "ok" }).to_string(),
                    is_error: false,
                }
            })
        }
    }

    struct StopWatchSink {
        stop: Arc<AtomicBool>,
    }

    impl LlmOutcomeSink for StopWatchSink {
        fn record(&self, _outcome: &LlmCallOutcome) {}
        fn stop_requested(&self) -> bool {
            self.stop.load(Ordering::SeqCst)
        }
    }

    let ssrf = SsrfPolicy {
        allow_loopback: Some(vec![addr.port()]),
        ..Default::default()
    };
    let dns = Arc::new(DnsResolver::new(DnsMode::Cache).unwrap());
    let connector = ProtocolConnector::with_ssrf_policy(
        dns,
        ssrf,
        TransportTimeouts::default(),
        &Default::default(),
    )
    .unwrap();
    let spec = LlmStreamSpec::new(LlmProfile::OpenaiChat, None).unwrap();
    let sse_cfg = SseConfig {
        uri: format!("http://{addr}/v1/chat/completions")
            .parse()
            .unwrap(),
        method: http::Method::POST,
        headers: http::HeaderMap::new(),
        body: Some(Bytes::from(
            json!({
                "model": "test-model",
                "stream": true,
                "messages": [{ "role": "user", "content": "hi" }]
            })
            .to_string(),
        )),
        max_events: None,
        collect_events: false,
        graphql: false,
        scenario: "agent".into(),
        step: "task".into(),
    };

    let stop = Arc::new(AtomicBool::new(false));
    let executed = Arc::new(Mutex::new(Vec::new()));
    let tools = StopOnFirstTool {
        stop: Arc::clone(&stop),
        executed: Arc::clone(&executed),
    };
    let sink = StopWatchSink { stop };
    let stats = AgenticRunStats::default();
    let limits = ConversationLimits {
        max_turns: 4,
        max_context_tokens: 10_000,
        max_tool_calls_per_turn: 8,
        max_tool_argument_bytes: 64 * 1024,
        max_tool_result_bytes: 64 * 1024,
    };

    let run = run_agentic_loop(
        &connector, &sse_cfg, 0, &spec, &limits, &tools, &sink, &stats,
    )
    .await;

    assert_eq!(run.termination, AgenticTermination::Cancelled);
    assert_eq!(run.turns, 1);
    assert_eq!(run.tool_calls_executed, 1);
    assert_eq!(*executed.lock().unwrap(), vec!["call_t1_0".to_string()]);
    assert_eq!(captured.lock().unwrap().len(), 1);
}

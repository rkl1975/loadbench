//! Cross-track integration tests for M6 (integration of #113 telemetry, #116 `sse.llm`
//! presets, #117/#118 `agentic_loop`, and #120 cost ledger): every `agentic_loop` turn goes
//! through the single choke point with the runner sink, so each turn is (a) recorded in the LLM
//! telemetry (run summary + per-step aggregator series), (b) reserved / reconciled / settled in
//! the nano-USD cost ledger, and (c) has its tool-call arguments validated against the
//! `sse.llm.tools[]` YAML schemas (`llm_tool_call_valid_rate`). A cost cap trips the graceful stop
//! (exit-2 class `aborted_by_circuit_breaker`) mid-task without counting the task as failed.
#![cfg(feature = "llm")]

use std::convert::Infallible;
use std::net::SocketAddr;
use std::path::PathBuf;
use std::pin::Pin;
use std::sync::{Arc, Mutex};
use std::task::{Context, Poll};
use std::time::{Duration, Instant};

use bytes::Bytes;
use http::{Response, StatusCode};
use http_body_util::{BodyExt, Full};
use hyper::server::conn::http1;
use hyper::service::service_fn;
use loadbench_core::config::{EnvOptions, ProcessEnv, validate_str_with_env};
use loadbench_core::engine::ScenarioRunner;
use loadbench_core::safety::{
    EffectivePolicy, OperatorCliOverrides, OperatorPolicy, Redactor, SsrfPolicy,
};
use loadbench_core::transport::{
    DnsMode, DnsResolver, PoolMode, TransportConfig, TransportTimeouts,
};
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

/// One request seen by a mock server: method, path-and-query, body.
#[derive(Debug, Clone)]
struct Seen {
    method: String,
    path: String,
    body: Bytes,
}

type Handler = Arc<dyn Fn(&Seen) -> (StatusCode, &'static str, Bytes) + Send + Sync>;
type Captured = Arc<Mutex<Vec<Seen>>>;

async fn spawn_server(handler: Handler) -> (SocketAddr, Captured) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let captured: Captured = Arc::default();
    let sink = captured.clone();
    tokio::spawn(async move {
        while let Ok((tcp, _)) = listener.accept().await {
            let sink = sink.clone();
            let handler = handler.clone();
            tokio::spawn(async move {
                let svc = service_fn(move |req: http::Request<hyper::body::Incoming>| {
                    let sink = sink.clone();
                    let handler = handler.clone();
                    async move {
                        let method = req.method().to_string();
                        let path = req
                            .uri()
                            .path_and_query()
                            .map_or("/", |p| p.as_str())
                            .to_string();
                        let body = req.into_body().collect().await.unwrap().to_bytes();
                        let seen = Seen { method, path, body };
                        let (status, content_type, out) = handler(&seen);
                        sink.lock().unwrap().push(seen);
                        Ok::<_, Infallible>(
                            Response::builder()
                                .status(status)
                                .header("content-type", content_type)
                                .body(Full::new(out))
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

/// Usage reported on every turn: prompt 10, completion 5. Pricing: input $1/1M (1000 nano per
/// token), output $2/1M (2000 nano per token) => 20_000 nano-USD per turn.
const TURN_COST_NANO: u64 = 10 * 1000 + 5 * 2000;

/// Mock OpenAI-chat LLM: the first turn asks for two `get_weather` calls (one with schema-valid
/// arguments, one with a non-string `city`); any later turn answers `stop`.
fn llm_handler() -> Handler {
    Arc::new(move |seen: &Seen| {
        let body: Value = serde_json::from_slice(&seen.body).expect("JSON body");
        let has_results = body["messages"]
            .as_array()
            .unwrap()
            .iter()
            .any(|m| m["role"] == "tool");
        let usage =
            json!({ "choices": [], "usage": { "prompt_tokens": 10, "completion_tokens": 5 } });
        let mut sse = String::new();
        if has_results {
            let chunk = json!({ "choices": [{ "index": 0, "delta": { "content": "it is sunny" }, "finish_reason": "stop" }] });
            sse.push_str(&format!("data: {chunk}\n\n"));
        } else {
            for (i, args) in [json!({ "city": "Paris" }), json!({ "city": 5 })]
                .iter()
                .enumerate()
            {
                let chunk = json!({ "choices": [{ "index": 0, "delta": { "tool_calls": [{
                    "index": i, "id": format!("call_{i}"), "type": "function",
                    "function": { "name": "get_weather", "arguments": args.to_string() } }] } }] });
                sse.push_str(&format!("data: {chunk}\n\n"));
            }
            sse.push_str(
                "data: {\"choices\":[{\"index\":0,\"delta\":{},\"finish_reason\":\"tool_calls\"}]}\n\n",
            );
        }
        sse.push_str(&format!("data: {usage}\n\n"));
        sse.push_str("data: [DONE]\n\n");
        (StatusCode::OK, "text/event-stream", Bytes::from(sse))
    })
}

fn dataset(name: &str, rows: usize) -> PathBuf {
    let path = std::env::temp_dir().join(format!("lb_m6_int_{}_{name}", std::process::id()));
    let mut csv = String::from("prompt\n");
    for i in 0..rows {
        csv.push_str(&format!("weather task {i}\n"));
    }
    std::fs::write(&path, csv).unwrap();
    path
}

/// One VU drains `data` (one agent task per row) under `safety`, then the run stops.
fn spec_yaml(llm: SocketAddr, data: &std::path::Path, safety: &str) -> String {
    format!(
        r#"
version: "1"
kind: "llm"
target: "http://{llm}"
{safety}
pricing:
  test-model: {{ input_per_1m: 1, output_per_1m: 2 }}
feeders:
  tasks:
    path: "{data}"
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
          path: "/v1/chat/completions"
          llm:
            model: "test-model"
            prompt_dataset: "tasks"
            max_tokens: 64
            tools:
              - name: "get_weather"
                parameters:
                  type: "object"
                  properties: {{ city: {{ type: "string" }} }}
                  required: ["city"]
          agentic_loop:
            max_turns: 4
            max_context_tokens: 100000
            tool_handlers:
              get_weather: {{ mock: {{ latency: "1ms", result: {{ temp_c: 21 }} }} }}
"#,
        data = data.display()
    )
}

async fn build_runner(yaml: &str) -> ScenarioRunner {
    let spec = validate_str_with_env(yaml, &ProcessEnv, EnvOptions::default())
        .unwrap()
        .spec
        .unwrap();
    let eff = OperatorPolicy::from_cli(&OperatorCliOverrides {
        allow_loopback: Some(true),
        ..Default::default()
    })
    .intersect(&Default::default());
    // Standalone-CLI semantics: the spec `safety.max_estimated_cost_usd` is the active cap.
    let eff = EffectivePolicy {
        max_estimated_cost_usd: spec.safety.max_estimated_cost_usd,
        ..eff
    };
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

#[tokio::test]
async fn every_agentic_turn_records_telemetry_settles_cost_and_validates_yaml_tool_schemas() {
    let (llm, seen) = spawn_server(llm_handler()).await;
    const TASKS: u64 = 3;
    let data = dataset("telemetry.csv", TASKS as usize);
    let runner = build_runner(&spec_yaml(llm, &data, "")).await;
    let summary = runner.run(false).await.unwrap();
    let requests = seen.lock().unwrap().len() as u64;
    assert_eq!(requests, 2 * TASKS, "two turns per task");
    assert!(
        seen.lock()
            .unwrap()
            .iter()
            .all(|s| s.method == "POST" && s.path == "/v1/chat/completions")
    );

    // Agent metrics (#118).
    let agentic = summary.agentic.clone().expect("RunSummary.agentic");
    assert_eq!(agentic.tasks_finished, TASKS);
    assert_eq!(agentic.tasks_succeeded, TASKS);
    assert_eq!(agentic.turns_total, 2 * TASKS);

    // LLM telemetry (#113) saw every turn, not just the first request of each task.
    let llm_summary = summary.llm.clone().expect("RunSummary.llm");
    assert_eq!(llm_summary.calls, requests);
    assert_eq!(llm_summary.e2e.samples, requests, "one e2e sample per turn");
    assert_eq!(
        llm_summary.ttft.samples, TASKS,
        "final (content) turns only"
    );
    assert_eq!(llm_summary.tpot.samples, TASKS);
    assert_eq!(llm_summary.input_tokens, 10 * requests);
    assert_eq!(llm_summary.output_tokens, 5 * requests);
    assert_eq!(llm_summary.finish_reasons.get("tool_calls"), Some(&TASKS));
    assert_eq!(llm_summary.finish_reasons.get("stop"), Some(&TASKS));
    // Tool-call validity uses the `sse.llm.tools[]` YAML schema (#116): `{"city": 5}` fails the
    // `type: string` constraint, so exactly half the calls are valid.
    assert_eq!(llm_summary.tool_calls_total, 2 * TASKS);
    assert_eq!(llm_summary.tool_calls_valid, TASKS);
    assert_eq!(llm_summary.tool_call_valid_rate(), Some(0.5));

    // Per-step aggregator series are recorded for agentic turns too.
    {
        let agg = runner.histogram_aggregator().lock().unwrap();
        for suffix in ["llm_ttft", "llm_itl", "llm_tpot"] {
            let step = format!("task:{suffix}");
            assert!(
                agg.iter_by_key()
                    .any(|(k, h)| k.step == step && !h.is_empty()),
                "missing aggregator series {step}"
            );
        }
    }

    // Cost ledger (#120): every turn reserved, reconciled from usage, and settled.
    let cost = summary.llm_cost.clone().expect("RunSummary.llm_cost");
    assert_eq!(cost.calls_settled, requests);
    assert_eq!(cost.estimated_cost_nano_usd, TURN_COST_NANO * requests);
    assert_eq!(cost.reserved_nano_usd, 0, "all reservations settled");
    assert!(!cost.budget_exhausted);
    assert_eq!(runner.llm_totals().cost_nano_usd, TURN_COST_NANO * requests);
    assert!(!summary.aborted_by_circuit_breaker);
    assert_eq!(summary.http_req_failed, 0, "{summary:?}");
    let _ = std::fs::remove_file(data);
}

#[tokio::test]
async fn cost_cap_trips_graceful_stop_mid_agentic_task() {
    let (llm, seen) = spawn_server(llm_handler()).await;
    let data = dataset("cap.csv", 50);
    // $0.0006 = 600_000 nano-USD. Each turn reserves ~ prompt_est*1000 + 64*2000 and settles
    // 20_000, so a handful of turns fit before a reservation is denied.
    let runner = build_runner(&spec_yaml(
        llm,
        &data,
        "safety:\n  max_estimated_cost_usd: 0.0006",
    ))
    .await;
    let started = Instant::now();
    let summary = runner.run(false).await.unwrap();
    assert!(
        started.elapsed() < Duration::from_secs(10),
        "the cost breaker must end the 20s phase early (took {:?})",
        started.elapsed()
    );
    assert!(
        summary.aborted_by_circuit_breaker,
        "cost trip maps to exit 2"
    );
    let cost = summary.llm_cost.clone().expect("RunSummary.llm_cost");
    assert!(cost.budget_exhausted);
    assert!(cost.reservations_denied >= 1);
    assert_eq!(cost.max_estimated_cost_nano_usd, Some(600_000));
    assert!(cost.estimated_cost_nano_usd <= 600_000);
    assert_eq!(cost.reserved_nano_usd, 0);
    let requests = seen.lock().unwrap().len() as u64;
    assert!((2..100).contains(&requests), "requests={requests}");
    // Every turn that reached the server was settled at its usage cost.
    assert_eq!(cost.calls_settled, requests);
    assert_eq!(cost.estimated_cost_nano_usd, TURN_COST_NANO * requests);
    let totals = runner.llm_totals();
    assert_eq!(totals.calls, requests, "refused turns are not LLM calls");
    assert!(totals.budget_refused >= 1);
    // The task interrupted by the breaker is neither failed nor a failed request.
    let agentic = summary.agentic.clone().expect("RunSummary.agentic");
    assert_eq!(agentic.tasks_failed, 0, "{agentic:?}");
    assert!(agentic.tasks_finished < 50);
    assert_eq!(summary.http_req_failed, 0, "{summary:?}");
    let _ = std::fs::remove_file(data);
}

//! Offline mock-server tests for the `llm` feature: `kind: llm`, `sse.profile` under
//! `kind: mixed`, 429 accounting and mid-stream aborts, all through the single LLM choke point.
#![cfg(feature = "llm")]

use std::convert::Infallible;
use std::net::SocketAddr;
use std::pin::Pin;
use std::sync::Arc;
use std::task::{Context, Poll};
use std::time::Duration;

use bytes::Bytes;
use http::{Response, StatusCode};
use http_body_util::{BodyExt, Full, StreamBody};
use hyper::body::Frame;
use hyper::server::conn::http1;
use hyper::service::service_fn;
use loadbench_core::config::{EnvOptions, ProcessEnv, validate_str_with_env};
use loadbench_core::engine::ScenarioRunner;
use loadbench_core::engine::llm_exec::LlmRunTotals;
use loadbench_core::safety::{OperatorCliOverrides, OperatorPolicy, Redactor, SsrfPolicy};
use loadbench_core::transport::{
    DnsMode, DnsResolver, PoolMode, TransportConfig, TransportTimeouts,
};
use tokio::net::TcpListener;
use tokio::sync::mpsc;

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

const OPENAI_FRAMES: &[&str] = &[
    r#"{"choices":[{"index":0,"delta":{"role":"assistant","content":"Hel"}}]}"#,
    r#"{"choices":[{"index":0,"delta":{"content":"lo wor"}}]}"#,
    r#"{"choices":[{"index":0,"delta":{"content":"ld"},"finish_reason":"stop"}]}"#,
    r#"{"choices":[],"usage":{"prompt_tokens":11,"completion_tokens":3,"prompt_tokens_details":{"cached_tokens":4},"completion_tokens_details":{"reasoning_tokens":1}}}"#,
    "[DONE]",
];

const TOOL_FRAMES: &[&str] = &[
    r#"{"choices":[{"index":0,"delta":{"tool_calls":[{"index":0,"id":"call_1","type":"function","function":{"name":"get_weather","arguments":"{\"city\":"}}]}}]}"#,
    r#"{"choices":[{"index":0,"delta":{"tool_calls":[{"index":0,"function":{"arguments":"\"Oslo\"}"}}]}}]}"#,
    r#"{"choices":[{"index":0,"delta":{"tool_calls":[{"index":1,"id":"call_2","type":"function","function":{"name":"get_weather","arguments":"{\"town\":1}"}}]},"finish_reason":"tool_calls"}]}"#,
    "[DONE]",
];

const ANTHROPIC_FRAMES: &[(&str, &str)] = &[
    (
        "message_start",
        r#"{"type":"message_start","message":{"usage":{"input_tokens":9,"output_tokens":1}}}"#,
    ),
    (
        "content_block_delta",
        r#"{"type":"content_block_delta","index":0,"delta":{"type":"text_delta","text":"Hi there"}}"#,
    ),
    (
        "message_delta",
        r#"{"type":"message_delta","delta":{"stop_reason":"end_turn"},"usage":{"output_tokens":7}}"#,
    ),
];

const RESPONSES_FRAMES: &[(&str, &str)] = &[
    (
        "response.created",
        r#"{"type":"response.created","response":{"id":"resp_1"}}"#,
    ),
    (
        "response.output_text.delta",
        r#"{"type":"response.output_text.delta","output_index":0,"delta":"Hel"}"#,
    ),
    (
        "response.output_text.delta",
        r#"{"type":"response.output_text.delta","output_index":0,"delta":"lo"}"#,
    ),
    (
        "response.reasoning_summary_text.delta",
        r#"{"type":"response.reasoning_summary_text.delta","output_index":0,"delta":"think"}"#,
    ),
    (
        "response.completed",
        r#"{"type":"response.completed","response":{"status":"completed","output":[{"type":"message"}],"usage":{"input_tokens":15,"output_tokens":8,"input_tokens_details":{"cached_tokens":5},"output_tokens_details":{"reasoning_tokens":2}}}}"#,
    ),
];

const GEMINI_FRAMES: &[&str] = &[
    r#"{"candidates":[{"content":{"role":"model","parts":[{"text":"plan","thought":true}]},"index":0}]}"#,
    r#"{"candidates":[{"content":{"role":"model","parts":[{"text":"Hi"}]},"index":0}]}"#,
    r#"{"candidates":[{"content":{"role":"model","parts":[{"text":"!"}]},"index":0}]}"#,
    r#"{"candidates":[{"content":{"role":"model","parts":[]},"finishReason":"STOP","index":0}],"usageMetadata":{"promptTokenCount":14,"candidatesTokenCount":4,"cachedContentTokenCount":3,"thoughtsTokenCount":2}}"#,
];

const CUSTOM_FRAMES: &[&str] = &[
    r#"{"meta":{"reason":"r1"}}"#,
    r#"{"delta":{"txt":"A"}}"#,
    r#"{"delta":{"txt":"BC"}}"#,
    r#"{"done":"end_turn","usage":{"in":10,"out":5,"cached":2,"think":1}}"#,
];

async fn spawn_llm_server() -> SocketAddr {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        while let Ok((tcp, _)) = listener.accept().await {
            tokio::spawn(async move {
                let svc = service_fn(
                    move |req: http::Request<hyper::body::Incoming>| async move {
                        let path = req.uri().path().to_owned();
                        let _ = req.into_body().collect().await;
                        if path == "/rate-limited" {
                            return Ok::<_, Infallible>(
                                Response::builder()
                                    .status(StatusCode::TOO_MANY_REQUESTS)
                                    .header("retry-after", "1")
                                    .body(
                                        Full::new(Bytes::from_static(b"{\"error\":\"slow\"}"))
                                            .boxed(),
                                    )
                                    .unwrap(),
                            );
                        }
                        let (tx, rx) = mpsc::channel::<Result<Frame<Bytes>, Infallible>>(8);
                        tokio::spawn(async move {
                            let send = |b: Vec<u8>| Ok(Frame::data(Bytes::from(b)));
                            match path.as_str() {
                                "/anthropic" => {
                                    for (name, data) in ANTHROPIC_FRAMES {
                                        let _ = tx
                                            .send(send(
                                                format!("event: {name}\ndata: {data}\n\n")
                                                    .into_bytes(),
                                            ))
                                            .await;
                                        tokio::time::sleep(Duration::from_millis(3)).await;
                                    }
                                }
                                "/responses" => {
                                    for (name, data) in RESPONSES_FRAMES {
                                        let _ = tx
                                            .send(send(
                                                format!("event: {name}\ndata: {data}\n\n")
                                                    .into_bytes(),
                                            ))
                                            .await;
                                        tokio::time::sleep(Duration::from_millis(3)).await;
                                    }
                                }
                                "/v1beta/models/gemini-2.5-flash:streamGenerateContent" => {
                                    for f in GEMINI_FRAMES {
                                        let _ = tx
                                            .send(send(format!("data: {f}\n\n").into_bytes()))
                                            .await;
                                        tokio::time::sleep(Duration::from_millis(3)).await;
                                    }
                                }
                                "/custom" => {
                                    for f in CUSTOM_FRAMES {
                                        let _ = tx
                                            .send(send(format!("data: {f}\n\n").into_bytes()))
                                            .await;
                                        tokio::time::sleep(Duration::from_millis(3)).await;
                                    }
                                }
                                "/tools" => {
                                    for f in TOOL_FRAMES {
                                        let _ = tx
                                            .send(send(format!("data: {f}\n\n").into_bytes()))
                                            .await;
                                        tokio::time::sleep(Duration::from_millis(3)).await;
                                    }
                                }
                                "/truncated" => {
                                    // Headers + one token, then the server drops the stream.
                                    let _ = tx
                                        .send(send(
                                            format!("data: {}\n\n", OPENAI_FRAMES[0]).into_bytes(),
                                        ))
                                        .await;
                                    tokio::time::sleep(Duration::from_millis(20)).await;
                                    // Dropping `tx` ends the body cleanly without usage/finish.
                                }
                                _ => {
                                    for f in OPENAI_FRAMES {
                                        let _ = tx
                                            .send(send(format!("data: {f}\n\n").into_bytes()))
                                            .await;
                                        tokio::time::sleep(Duration::from_millis(3)).await;
                                    }
                                }
                            }
                        });
                        Ok(Response::builder()
                            .status(StatusCode::OK)
                            .header("content-type", "text/event-stream")
                            .body(BodyExt::boxed(StreamBody::new(
                                tokio_stream::wrappers::ReceiverStream::new(rx),
                            )))
                            .unwrap())
                    },
                );
                let _ = http1::Builder::new()
                    .serve_connection(TestHyperIo(tcp), svc)
                    .await;
            });
        }
    });
    addr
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

async fn smoke_runner(yaml: &str) -> ScenarioRunner {
    let runner = build_runner(yaml).await;
    let smoke = runner.run_smoke().await.unwrap();
    assert!(smoke.steps.iter().all(|s| s.status.is_some()), "{smoke:?}");
    runner
}

async fn run_yaml(yaml: &str) -> LlmRunTotals {
    let runner = build_runner(yaml).await;
    let smoke = runner.run_smoke().await.unwrap();
    assert!(smoke.steps.iter().all(|s| s.status.is_some()), "{smoke:?}");
    runner.llm_totals()
}

fn spec_yaml(kind: &str, addr: SocketAddr, steps: &str) -> String {
    format!(
        r#"
version: "1"
kind: "{kind}"
target: "http://{addr}"
phases:
  - name: "steady"
    executor: "constant-vus"
    vus: 1
    duration: "100ms"
scenarios:
  - name: "chat"
    steps:
{steps}
"#
    )
}

#[tokio::test]
async fn kind_llm_defaults_to_openai_chat_and_records_usage() {
    let addr = spawn_llm_server().await;
    let yaml = spec_yaml(
        "llm",
        addr,
        r#"      - name: "ask"
        sse:
          path: "/v1/chat/completions"
          json:
            model: "test-model"
            stream: true"#,
    );
    let t = run_yaml(&yaml).await;
    assert_eq!(t.calls, 1);
    assert_eq!(t.prompt_tokens, 11);
    assert_eq!(t.completion_tokens, 3);
    assert_eq!(t.cached_tokens, 4);
    assert_eq!(t.reasoning_tokens, 1);
    assert_eq!(t.emitted_chars, "Hello world".len() as u64);
    assert_eq!(t.rate_limited + t.timed_out + t.aborted, 0);
}

#[tokio::test]
async fn mixed_spec_decodes_only_steps_with_sse_profile() {
    let addr = spawn_llm_server().await;
    let yaml = spec_yaml(
        "mixed",
        addr,
        r#"      - name: "claude"
        sse:
          path: "/anthropic"
          profile: "anthropic_messages"
          json:
            model: "test-model"
      - name: "plain"
        sse:
          path: "/v1/chat/completions"
          method: "POST""#,
    );
    let t = run_yaml(&yaml).await;
    // Only the `sse.profile` step goes through the LLM choke point.
    assert_eq!(t.calls, 1);
    assert_eq!(t.prompt_tokens, 9);
    assert_eq!(t.completion_tokens, 7);
    assert_eq!(t.emitted_chars, "Hi there".len() as u64);
}

#[tokio::test]
async fn rate_limited_response_is_counted_and_not_decoded() {
    let addr = spawn_llm_server().await;
    let yaml = spec_yaml(
        "llm",
        addr,
        r#"      - name: "ask"
        sse:
          path: "/rate-limited"
          json:
            model: "test-model""#,
    );
    let t = run_yaml(&yaml).await;
    assert_eq!(t.calls, 1);
    assert_eq!(t.rate_limited, 1);
    assert_eq!(t.emitted_chars, 0);
    assert_eq!(t.completion_tokens, 0);
}

#[tokio::test]
async fn stream_without_usage_falls_back_to_char_estimate() {
    let addr = spawn_llm_server().await;
    let yaml = spec_yaml(
        "llm",
        addr,
        r#"      - name: "ask"
        sse:
          path: "/truncated"
          json:
            model: "test-model""#,
    );
    let t = run_yaml(&yaml).await;
    assert_eq!(t.calls, 1);
    assert_eq!(t.completion_tokens, 0);
    assert_eq!(t.emitted_chars, 3);
    assert_eq!(t.output_tokens, 1, "ceil(3 / 4) fallback");
}

#[tokio::test]
async fn telemetry_records_ttft_itl_tpot_tokens_and_finish_reasons() {
    let addr = spawn_llm_server().await;
    let yaml = spec_yaml(
        "llm",
        addr,
        r#"      - name: "ask"
        sse:
          path: "/v1/chat/completions"
          json:
            model: "test-model"
            stream: true"#,
    );
    let runner = smoke_runner(&yaml).await;
    let s = runner.llm_summary().expect("llm telemetry");
    assert_eq!(s.calls, 1);
    // Three content deltas, ~3 ms apart on loopback: TTFT + two ITL gaps.
    assert_eq!(s.ttft.samples, 1);
    assert_eq!(s.itl.samples, 2);
    assert!(s.itl.p50_ms >= 1.0, "itl {:?}", s.itl);
    // completion_tokens = 3 > 1, the stream completed cleanly: one TPOT sample.
    assert_eq!(s.tpot.samples, 1);
    assert_eq!(s.e2e.samples, 1);
    assert!(s.e2e.max_ms >= s.ttft.min_ms);
    assert_eq!(
        (s.input_tokens, s.output_tokens, s.cached_tokens),
        (11, 3, 4)
    );
    assert!(s.window_secs > 0.0);
    assert!(s.output_tokens_per_sec > 0.0 && s.input_tokens_per_sec > s.output_tokens_per_sec);
    assert_eq!(s.finish_reasons.get("stop"), Some(&1));
    assert_eq!(s.tool_call_valid_rate(), None);
}

#[tokio::test]
async fn tool_call_arguments_are_validated_against_request_tool_schemas() {
    let addr = spawn_llm_server().await;
    let yaml = spec_yaml(
        "llm",
        addr,
        r#"      - name: "tools"
        sse:
          path: "/tools"
          json:
            model: "test-model"
            stream: true
            tools:
              - type: "function"
                function:
                  name: "get_weather"
                  parameters:
                    type: "object"
                    required: ["city"]
                    properties:
                      city: { type: "string" }"#,
    );
    let runner = smoke_runner(&yaml).await;
    let s = runner.llm_summary().expect("llm telemetry");
    assert_eq!((s.tool_calls_total, s.tool_calls_valid), (2, 1));
    assert_eq!(s.tool_call_valid_rate(), Some(0.5));
    assert_eq!(s.finish_reasons.get("tool_calls"), Some(&1));
    // Tool-call-only stream: no content/reasoning delta, so no TTFT and no TPOT.
    assert_eq!(s.ttft.samples, 0);
    assert_eq!(s.tpot.samples, 0);
    assert_eq!(s.itl.samples, 2);
}

#[tokio::test]
async fn rate_limited_calls_are_counted_without_latency_samples() {
    let addr = spawn_llm_server().await;
    let yaml = spec_yaml(
        "llm",
        addr,
        r#"      - name: "ask"
        sse:
          path: "/rate-limited"
          json:
            model: "test-model""#,
    );
    let runner = smoke_runner(&yaml).await;
    let s = runner.llm_summary().expect("llm telemetry");
    assert_eq!((s.calls, s.rate_limited), (1, 1));
    assert_eq!(
        s.ttft.samples + s.itl.samples + s.tpot.samples + s.e2e.samples,
        0
    );
}

#[tokio::test]
async fn full_run_populates_summary_step_series_and_llm_thresholds() {
    let addr = spawn_llm_server().await;
    let yaml = format!(
        r#"
version: "1"
kind: "llm"
target: "http://{addr}"
thresholds:
  - "llm_ttft{{quantile:p95}} < 5s"
  - "llm_itl{{quantile:p99}} < 5s"
  - "llm_tpot < 5s"
  - "llm_tokens_per_sec > 0"
  - "llm_rate_limited == 0"
  - "llm_ttft < 1us"
  - "llm_tool_call_valid_rate > 0.9"
phases:
  - name: "steady"
    executor: "constant-vus"
    vus: 1
    duration: "150ms"
scenarios:
  - name: "chat"
    steps:
      - name: "ask"
        sse:
          path: "/v1/chat/completions"
          json:
            model: "test-model"
            stream: true
"#
    );
    let runner = build_runner(&yaml).await;
    let detailed = runner.run_with_details(false).await.unwrap();
    let llm = detailed.summary.llm.as_ref().expect("summary.llm");
    assert!(llm.calls >= 1);
    assert!(llm.ttft.samples >= 1 && llm.tpot.samples >= 1);
    // Review round 2, finding 10: every call finished with `stop`, except a call that the
    // 150 ms phase end cancelled mid-stream (it may have no finish_reason). So each call
    // without `stop` must be accounted as cancelled.
    let stop = llm.finish_reasons.get("stop").copied().unwrap_or(0);
    assert!(stop >= 1 && stop <= llm.calls, "{llm:?}");
    assert!(llm.calls - stop <= llm.cancelled, "{llm:?}");
    assert_eq!(llm.finish_reasons.len(), 1, "{:?}", llm.finish_reasons);
    let outcomes: Vec<(String, bool)> = detailed
        .threshold_outcomes
        .iter()
        .map(|o| (o.expression.clone(), o.passed))
        .collect();
    assert_eq!(
        outcomes.iter().map(|(_, p)| *p).collect::<Vec<_>>(),
        vec![true, true, true, true, true, false, false],
        "{outcomes:?}"
    );
    assert!(!detailed.thresholds_passed);
    // Per-step series in the HistogramAggregator.
    let agg = runner.histogram_aggregator().lock().unwrap();
    for suffix in ["llm_ttft", "llm_itl", "llm_tpot"] {
        let step = format!("ask:{suffix}");
        assert!(
            agg.iter_by_key()
                .any(|(k, h)| k.step == step && !h.is_empty()),
            "missing aggregator series {step}"
        );
    }
}

/// Review round 2, finding 1: a loopback-priced LLM step whose Rhai `before_request` hook
/// rewrites the request to a non-loopback host must be counted as a failed request
/// (transport error, `http_req_failed`, error ring), never as a silent cost-cap refusal.
#[cfg(feature = "scripting")]
async fn run_rewritten_to_external(
    agentic: bool,
) -> (ScenarioRunner, loadbench_core::engine::RunSummary) {
    let addr = spawn_llm_server().await;
    let agentic_yaml = if agentic {
        r#"
            tools:
              - name: "get_weather"
          agentic_loop:
            max_turns: 2
            max_context_tokens: 100000"#
    } else {
        ""
    };
    let yaml = format!(
        r#"
version: "1"
kind: "llm"
target: "http://{addr}"
phases:
  - name: "steady"
    executor: "constant-vus"
    vus: 1
    duration: "100ms"
scenarios:
  - name: "chat"
    steps:
      - name: "ask"
        think_time: "5ms"
        hooks:
          before_request:
            script: |
              req.path = "http://203.0.113.7/v1/chat/completions";
              "continue"
        sse:
          path: "/v1/chat/completions"
          llm:
            model: "test-model"
            prompt: "hi"
            max_tokens: 16{agentic_yaml}
"#
    );
    let runner = build_runner(&yaml).await;
    let summary = runner.run(false).await.unwrap();
    (runner, summary)
}

#[cfg(feature = "scripting")]
fn assert_policy_refusal_is_a_failed_request(
    runner: &ScenarioRunner,
    summary: &loadbench_core::engine::RunSummary,
) {
    let t = runner.llm_totals();
    assert_eq!(t.calls, 0, "nothing was dialed: {t:?}");
    assert_eq!(t.budget_refused, 0, "not a cost-cap refusal: {t:?}");
    assert!(t.policy_refused >= 1, "{t:?}");
    assert!(summary.http_reqs_total >= 1, "{summary:?}");
    assert_eq!(
        summary.http_req_failed, summary.http_reqs_total,
        "{summary:?}"
    );
    assert!(
        summary
            .errors
            .iter()
            .any(|e| e.error.contains("refusing to dial") && e.error.contains("203.0.113.7")),
        "{:?}",
        summary.errors
    );
    assert!(!summary.aborted_by_circuit_breaker);
}

#[cfg(feature = "scripting")]
#[tokio::test]
async fn loopback_priced_step_rewritten_to_external_host_fails_requests() {
    let (runner, summary) = run_rewritten_to_external(false).await;
    assert_policy_refusal_is_a_failed_request(&runner, &summary);
}

#[cfg(feature = "scripting")]
#[tokio::test]
async fn loopback_priced_agentic_step_rewritten_to_external_host_fails_tasks() {
    let (runner, summary) = run_rewritten_to_external(true).await;
    assert_policy_refusal_is_a_failed_request(&runner, &summary);
    let agentic = summary.agentic.clone().expect("RunSummary.agentic");
    assert!(agentic.tasks_failed >= 1, "{agentic:?}");
    assert_eq!(agentic.tasks_succeeded, 0, "{agentic:?}");
    assert_eq!(agentic.tasks_finished, agentic.tasks_failed, "{agentic:?}");
    assert_eq!(agentic.turns_total, 0, "no turn was dialed: {agentic:?}");
}

#[tokio::test]
async fn live_runner_decodes_openai_responses_stream() {
    let addr = spawn_llm_server().await;
    let yaml = spec_yaml(
        "llm",
        addr,
        r#"      - name: "ask"
        sse:
          path: "/responses"
          profile: "openai_responses"
          llm:
            model: "test-model"
            prompt: "hi"
            max_tokens: 16"#,
    );
    let smoke = smoke_runner(&yaml).await;
    let t = smoke.llm_totals();
    assert_eq!(t.calls, 1);
    assert_eq!(t.prompt_tokens, 15);
    assert_eq!(t.completion_tokens, 8);
    assert_eq!(t.cached_tokens, 5);
    assert_eq!(t.reasoning_tokens, 2);
    assert_eq!(t.emitted_chars, "Hellothink".len() as u64);

    let runner = build_runner(&yaml).await;
    let detailed = runner.run_with_details(false).await.unwrap();
    let llm = detailed.summary.llm.as_ref().expect("summary.llm");
    assert!(llm.calls >= 1);
    assert!(llm.ttft.samples >= 1);
    assert!(llm.itl.samples >= 2);
    assert!(llm.tpot.samples >= 1);
    assert!(llm.finish_reasons.get("stop").copied().unwrap_or(0) >= 1);
    let agg = runner.histogram_aggregator().lock().unwrap();
    for suffix in ["llm_ttft", "llm_itl", "llm_tpot"] {
        let step = format!("ask:{suffix}");
        assert!(
            agg.iter_by_key()
                .any(|(k, h)| k.step == step && !h.is_empty()),
            "missing aggregator series {step}"
        );
    }
}

#[tokio::test]
async fn live_runner_decodes_gemini_sse_stream() {
    let addr = spawn_llm_server().await;
    let yaml = spec_yaml(
        "llm",
        addr,
        r#"      - name: "ask"
        sse:
          path: "/v1beta/models/gemini-2.5-flash:streamGenerateContent?alt=sse"
          profile: "gemini_sse"
          llm:
            prompt: "hi"
            max_tokens: 16"#,
    );
    let smoke = smoke_runner(&yaml).await;
    let t = smoke.llm_totals();
    assert_eq!(t.calls, 1);
    assert_eq!(t.prompt_tokens, 14);
    assert_eq!(t.completion_tokens, 6);
    assert_eq!(t.cached_tokens, 3);
    assert_eq!(t.reasoning_tokens, 2);
    assert_eq!(t.emitted_chars, "planHi!".len() as u64);

    let runner = build_runner(&yaml).await;
    let detailed = runner.run_with_details(false).await.unwrap();
    let llm = detailed.summary.llm.as_ref().expect("summary.llm");
    assert!(llm.calls >= 1);
    assert!(llm.ttft.samples >= 1);
    assert!(llm.itl.samples >= 2);
    assert!(llm.tpot.samples >= 1);
    assert!(llm.finish_reasons.get("stop").copied().unwrap_or(0) >= 1);
    let agg = runner.histogram_aggregator().lock().unwrap();
    for suffix in ["llm_ttft", "llm_itl", "llm_tpot"] {
        let step = format!("ask:{suffix}");
        assert!(
            agg.iter_by_key()
                .any(|(k, h)| k.step == step && !h.is_empty()),
            "missing aggregator series {step}"
        );
    }
}

#[tokio::test]
async fn live_runner_decodes_custom_sse_stream() {
    let addr = spawn_llm_server().await;
    let yaml = spec_yaml(
        "mixed",
        addr,
        r#"      - name: "ask"
        sse:
          method: "POST"
          path: "/custom"
          profile: "custom_sse"
          custom:
            content: "$.delta.txt"
            reasoning: "$.meta.reason"
            finish_reason: "$.done"
            prompt_tokens: "$.usage.in"
            completion_tokens: "$.usage.out"
            cached_tokens: "$.usage.cached"
            reasoning_tokens: "$.usage.think"
          json:
            model: "test-model"
            stream: true"#,
    );
    let smoke = smoke_runner(&yaml).await;
    let t = smoke.llm_totals();
    assert_eq!(t.calls, 1);
    assert_eq!(t.prompt_tokens, 10);
    assert_eq!(t.completion_tokens, 5);
    assert_eq!(t.cached_tokens, 2);
    assert_eq!(t.reasoning_tokens, 1);
    assert_eq!(t.emitted_chars, "r1ABC".len() as u64);

    let runner = build_runner(&yaml).await;
    let detailed = runner.run_with_details(false).await.unwrap();
    let llm = detailed.summary.llm.as_ref().expect("summary.llm");
    assert!(llm.calls >= 1);
    assert!(llm.ttft.samples >= 1);
    assert!(llm.itl.samples >= 2);
    assert!(llm.tpot.samples >= 1);
    assert!(llm.finish_reasons.get("stop").copied().unwrap_or(0) >= 1);
    let agg = runner.histogram_aggregator().lock().unwrap();
    for suffix in ["llm_ttft", "llm_itl", "llm_tpot"] {
        let step = format!("ask:{suffix}");
        assert!(
            agg.iter_by_key()
                .any(|(k, h)| k.step == step && !h.is_empty()),
            "missing aggregator series {step}"
        );
    }
}

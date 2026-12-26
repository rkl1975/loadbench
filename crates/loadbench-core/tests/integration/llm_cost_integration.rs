//! Offline mock-server tests for the LLM cost ledger (#120): pricing pre-flight (exit-3 class
//! errors), the 3-phase nano-USD reservation / reconciliation / aborted-stream settlement, and
//! the `max_estimated_cost_usd` circuit breaker (graceful stop, exit-2 class).

use std::convert::Infallible;
use std::net::SocketAddr;
use std::pin::Pin;
use std::sync::Arc;
use std::task::{Context, Poll};
use std::time::{Duration, Instant};

use bytes::Bytes;
use http::{Response, StatusCode};
use http_body_util::{BodyExt, Full, StreamBody};
use hyper::body::Frame;
use hyper::server::conn::http1;
use hyper::service::service_fn;
use loadbench_core::config::{ConfigError, EnvOptions, ProcessEnv, Spec, validate_str_with_env};
use loadbench_core::engine::{RunnerError, RunnerOptions, ScenarioRunner};
use loadbench_core::safety::{
    CostLedger, EffectivePolicy, OperatorCliOverrides, OperatorPolicy, Redactor, SsrfPolicy,
};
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

/// Server usage per completed call: prompt 11 (4 cached), completion 3 (1 reasoning).
const OPENAI_FRAMES: &[&str] = &[
    r#"{"choices":[{"index":0,"delta":{"role":"assistant","content":"Hel"}}]}"#,
    r#"{"choices":[{"index":0,"delta":{"content":"lo wor"}}]}"#,
    r#"{"choices":[{"index":0,"delta":{"content":"ld"},"finish_reason":"stop"}]}"#,
    r#"{"choices":[],"usage":{"prompt_tokens":11,"completion_tokens":3,"prompt_tokens_details":{"cached_tokens":4},"completion_tokens_details":{"reasoning_tokens":1}}}"#,
    "[DONE]",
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
                                    .body(Full::new(Bytes::from_static(b"{}")).boxed())
                                    .unwrap(),
                            );
                        }
                        let (tx, rx) = mpsc::channel::<Result<Frame<Bytes>, Infallible>>(8);
                        tokio::spawn(async move {
                            let send = |b: String| Ok(Frame::data(Bytes::from(b)));
                            if path == "/hang" {
                                // One 10-char token, then stall past the request timeout.
                                let _ = tx
                                    .send(send(
                                        "data: {\"choices\":[{\"index\":0,\"delta\":{\"content\":\"0123456789\"}}]}\n\n"
                                            .to_string(),
                                    ))
                                    .await;
                                tokio::time::sleep(Duration::from_secs(5)).await;
                                return;
                            }
                            for f in OPENAI_FRAMES {
                                let _ = tx.send(send(format!("data: {f}\n\n"))).await;
                                tokio::time::sleep(Duration::from_millis(2)).await;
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

fn parse(yaml: &str) -> Spec {
    validate_str_with_env(yaml, &ProcessEnv, EnvOptions::default())
        .unwrap()
        .spec
        .unwrap()
}

/// `kind: llm` spec. Pricing: input $1/1M (1000 nano/token, cached defaults to input),
/// output $2/1M (2000 nano/token, reasoning defaults to output).
fn llm_yaml(target: &str, extra: &str, path: &str, json: &str, duration: &str) -> String {
    format!(
        r#"
version: "1"
kind: "llm"
target: "{target}"
{extra}
pricing:
  test-model:
    input_per_1m: 1
    output_per_1m: 2
phases:
  - name: "steady"
    executor: "constant-vus"
    vus: 1
    duration: "{duration}"
scenarios:
  - name: "chat"
    steps:
      - name: "ask"
        sse:
          path: "{path}"
          json: {json}
"#
    )
}

fn transport(request: Duration) -> TransportConfig {
    TransportConfig {
        pool_mode: PoolMode::PerVu,
        timeouts: TransportTimeouts {
            connect: Duration::from_secs(2),
            tls: Duration::from_secs(2),
            request,
            graceful_stop: Duration::from_millis(500),
        },
        ..Default::default()
    }
}

fn loopback_policy(cap_nano: Option<u64>) -> EffectivePolicy {
    OperatorPolicy::from_cli(&OperatorCliOverrides {
        allow_loopback: Some(true),
        max_estimated_cost_usd: cap_nano,
        ..Default::default()
    })
    .intersect(&Default::default())
}

async fn runner_with(
    spec: Spec,
    eff: EffectivePolicy,
    request_timeout: Duration,
    options: RunnerOptions,
) -> Result<ScenarioRunner, RunnerError> {
    let ssrf = SsrfPolicy {
        allow_loopback: eff
            .cidrs
            .allow_loopback
            .then(|| eff.cidrs.allow_loopback_ports.clone()),
        allow_hosts: eff.allow_hosts.clone(),
        ..Default::default()
    };
    let dns = Arc::new(DnsResolver::new(DnsMode::Cache).unwrap());
    ScenarioRunner::new_with_options(
        spec,
        eff,
        Some(ssrf),
        Redactor::new(),
        transport(request_timeout),
        dns,
        16,
        options,
    )
    .await
}

const CALL_COST_NANO: u64 = 7 * 1000 + 4 * 1000 + 2 * 2000 + 2000;

#[tokio::test]
async fn completed_calls_reconcile_server_usage_into_the_run_summary() {
    let addr = spawn_llm_server().await;
    let spec = parse(&llm_yaml(
        &format!("http://{addr}"),
        "",
        "/v1/chat/completions",
        r#"{ model: "test-model", max_tokens: 10, stream: true }"#,
        "100ms",
    ));
    let runner = runner_with(
        spec,
        loopback_policy(None),
        Duration::from_secs(5),
        RunnerOptions::default(),
    )
    .await
    .unwrap();
    runner.run_smoke().await.unwrap();
    let cost = runner.llm_cost().expect("LLM runs always report cost");
    assert_eq!(cost.calls_settled, 1);
    // Exact integer reconciliation of the reported usage; the reservation was refunded.
    assert_eq!(cost.estimated_cost_nano_usd, CALL_COST_NANO);
    assert_eq!(cost.reserved_nano_usd, 0);
    assert!(!cost.budget_exhausted);
    assert_eq!(cost.max_estimated_cost_nano_usd, None);
    assert_eq!(runner.llm_totals().cost_nano_usd, CALL_COST_NANO);
}

#[tokio::test]
async fn cost_cap_trips_a_graceful_stop_and_records_the_estimated_cost() {
    let addr = spawn_llm_server().await;
    // Body is ~13 char/4 tokens: reservation = 13*1000 + 10*2000 = 33_000 nano-USD per call.
    // With a 100_000 nano-USD ($0.0001) cap and 17_000 nano-USD per settled call, the fifth
    // reservation (4*17_000 + 33_000 > 100_000) is denied before dialing.
    let spec = parse(&llm_yaml(
        &format!("http://{addr}"),
        "safety:\n  max_estimated_cost_usd: 0.0001",
        "/v1/chat/completions",
        r#"{ model: "test-model", max_tokens: 10, stream: true }"#,
        "20s",
    ));
    let eff = loopback_policy(None);
    let eff = EffectivePolicy {
        max_estimated_cost_usd: spec.safety.max_estimated_cost_usd,
        ..eff
    };
    assert_eq!(eff.max_estimated_cost_usd, Some(100_000));
    let runner = runner_with(spec, eff, Duration::from_secs(5), RunnerOptions::default())
        .await
        .unwrap();
    let started = Instant::now();
    let summary = runner.run(false).await.unwrap();
    assert!(
        started.elapsed() < Duration::from_secs(10),
        "graceful stop must end the 20s phase early (took {:?})",
        started.elapsed()
    );
    assert!(
        summary.aborted_by_circuit_breaker,
        "cost trip maps to exit 2"
    );
    let cost = summary.llm_cost.expect("estimated cost is recorded");
    assert!(cost.budget_exhausted);
    assert_eq!(cost.calls_settled, 4);
    assert_eq!(cost.estimated_cost_nano_usd, 4 * CALL_COST_NANO);
    assert!(cost.estimated_cost_nano_usd <= 100_000);
    assert!(cost.reservations_denied >= 1);
    assert_eq!(cost.max_estimated_cost_nano_usd, Some(100_000));
    assert_eq!(cost.max_estimated_cost_usd, Some(0.0001));
    assert_eq!(cost.reserved_nano_usd, 0);
    // A refused call sends nothing and is not a failed request.
    assert_eq!(summary.http_req_failed, 0);
    assert_eq!(runner.llm_totals().calls, 4);
}

#[tokio::test]
async fn shared_ledger_makes_the_budget_cumulative_across_runners() {
    let addr = spawn_llm_server().await;
    let yaml = llm_yaml(
        &format!("http://{addr}"),
        "",
        "/v1/chat/completions",
        r#"{ model: "test-model", max_tokens: 10, stream: true }"#,
        "100ms",
    );
    // Room for exactly one call: the second reservation (17_000 settled + 33_000) exceeds 49_000.
    let ledger = Arc::new(CostLedger::new(Some(49_000)));
    for expect_refused in [false, true] {
        let runner = runner_with(
            parse(&yaml),
            loopback_policy(Some(49_000)),
            Duration::from_secs(5),
            RunnerOptions::default().with_cost_ledger(Arc::clone(&ledger)),
        )
        .await
        .unwrap();
        runner.run_smoke().await.unwrap();
        assert_eq!(
            runner.llm_totals().budget_refused,
            u64::from(expect_refused)
        );
    }
    let snap = ledger.snapshot();
    assert_eq!(snap.calls_settled, 1);
    assert_eq!(snap.estimated_cost_nano_usd, CALL_COST_NANO);
    assert!(snap.budget_exhausted);
}

#[tokio::test]
async fn rate_limited_and_pre_header_failures_cost_nothing() {
    let addr = spawn_llm_server().await;
    let spec = parse(&llm_yaml(
        &format!("http://{addr}"),
        "",
        "/rate-limited",
        r#"{ model: "test-model", max_tokens: 10 }"#,
        "100ms",
    ));
    let runner = runner_with(
        spec,
        loopback_policy(Some(1_000_000)),
        Duration::from_secs(5),
        RunnerOptions::default(),
    )
    .await
    .unwrap();
    runner.run_smoke().await.unwrap();
    let cost = runner.llm_cost().unwrap();
    assert_eq!(runner.llm_totals().rate_limited, 1);
    assert_eq!(cost.calls_settled, 1);
    assert_eq!(cost.estimated_cost_nano_usd, 0, "429 is charged $0");
    assert_eq!(cost.reserved_nano_usd, 0);

    // Nothing listens on this port: the connect fails before any response header.
    let closed = {
        let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
        l.local_addr().unwrap()
    };
    let spec = parse(&llm_yaml(
        &format!("http://{closed}"),
        "",
        "/v1/chat/completions",
        r#"{ model: "test-model", max_tokens: 10 }"#,
        "100ms",
    ));
    let runner = runner_with(
        spec,
        loopback_policy(Some(1_000_000)),
        Duration::from_secs(5),
        RunnerOptions::default(),
    )
    .await
    .unwrap();
    let _ = runner.run_smoke().await;
    let cost = runner.llm_cost().unwrap();
    assert_eq!(cost.calls_settled, 1);
    assert_eq!(cost.estimated_cost_nano_usd, 0, "pre-header failure is $0");
    assert_eq!(cost.reserved_nano_usd, 0);
}

#[tokio::test]
async fn timed_out_stream_settles_from_emitted_chars() {
    let addr = spawn_llm_server().await;
    // Zero input price isolates the output side: ceil(10 chars / 4) = 3 tokens at 2000.
    let yaml = format!(
        r#"
version: "1"
kind: "llm"
target: "http://{addr}"
pricing:
  test-model:
    input_per_1m: 0
    output_per_1m: 2
phases:
  - name: "steady"
    executor: "constant-vus"
    vus: 1
    duration: "100ms"
scenarios:
  - name: "chat"
    steps:
      - sse:
          path: "/hang"
          json: {{ model: "test-model", max_tokens: 50 }}
"#
    );
    let runner = runner_with(
        parse(&yaml),
        loopback_policy(Some(1_000_000)),
        Duration::from_millis(300),
        RunnerOptions::default(),
    )
    .await
    .unwrap();
    let _ = runner.run_smoke().await;
    let totals = runner.llm_totals();
    assert_eq!(totals.timed_out, 1, "{totals:?}");
    let cost = runner.llm_cost().unwrap();
    assert_eq!(cost.estimated_cost_nano_usd, 3 * 2000);
    assert_eq!(cost.reserved_nano_usd, 0);
}

#[tokio::test]
async fn unpriced_non_loopback_model_fails_preflight() {
    let yaml = r#"
version: "1"
kind: "llm"
target: "https://llm.example.com"
safety:
  allow_hosts: ["llm.example.com"]
phases:
  - name: "p"
    executor: "constant-vus"
    vus: 1
    duration: "1s"
scenarios:
  - name: "s"
    steps:
      - sse:
          path: "/v1/chat/completions"
          json: { model: "unpriced-model", max_tokens: 8 }
"#;
    let spec = parse(yaml);
    let eff = OperatorPolicy::default().intersect(&spec.safety);
    let err = runner_with(
        spec.clone(),
        eff.clone(),
        Duration::from_secs(1),
        RunnerOptions::default(),
    )
    .await
    .err()
    .expect("unknown non-loopback model must fail closed");
    assert!(
        matches!(err, RunnerError::Config(ConfigError::SemanticValidation { ref message, .. }) if message.contains("unpriced-model")),
        "{err:?}"
    );

    // Operator-policy pricing satisfies the requirement.
    let op = OperatorPolicy::from_yaml_str(
        "pricing:\n  unpriced-model: { input_per_1m: 1, output_per_1m: 1 }\n",
    )
    .unwrap();
    let eff = op.intersect(&spec.safety);
    assert!(
        runner_with(spec, eff, Duration::from_secs(1), RunnerOptions::default())
            .await
            .is_ok()
    );
}

#[tokio::test]
async fn operator_policy_cap_requires_literal_max_tokens() {
    let addr = spawn_llm_server().await;
    let no_max = llm_yaml(
        &format!("http://{addr}"),
        "",
        "/v1/chat/completions",
        r#"{ model: "test-model", stream: true }"#,
        "100ms",
    );
    let op = OperatorPolicy::from_yaml_str(
        "max_estimated_cost_usd: 1\ncidrs:\n  allow_loopback: true\n",
    )
    .unwrap();
    let eff = op.intersect(&Default::default());
    assert!(eff.operator_managed);
    let err = runner_with(
        parse(&no_max),
        eff,
        Duration::from_secs(1),
        RunnerOptions::default(),
    )
    .await
    .err()
    .expect("operator-managed cap without max_tokens must exit 3");
    assert!(
        matches!(err, RunnerError::Config(ConfigError::SemanticValidation { ref message, .. }) if message.contains("max_tokens")),
        "{err:?}"
    );

    // Standalone CLI (`--max-cost-usd` only) reserves DEFAULT_RESERVATION_MAX_TOKENS instead:
    // 4096 * 2000 nano-USD alone exceeds a 1_000_000 nano-USD cap, so the call is refused.
    let runner = runner_with(
        parse(&no_max),
        loopback_policy(Some(1_000_000)),
        Duration::from_secs(5),
        RunnerOptions::default(),
    )
    .await
    .unwrap();
    runner.run_smoke().await.unwrap();
    let cost = runner.llm_cost().unwrap();
    assert_eq!(cost.reservations_denied, 1);
    assert_eq!(cost.calls_settled, 0);
    assert!(cost.budget_exhausted);
    // ...while a 10 USD cap leaves room for the 4096-token reservation.
    let runner = runner_with(
        parse(&no_max),
        loopback_policy(Some(10_000_000_000)),
        Duration::from_secs(5),
        RunnerOptions::default(),
    )
    .await
    .unwrap();
    runner.run_smoke().await.unwrap();
    assert_eq!(runner.llm_cost().unwrap().calls_settled, 1);
}

/// Regression tests for High #2b (graceful stop drains already-reserved in-flight LLM streams
/// while blocking new reservations/waits) and High #3 (`LlmRequestEstimate::from_body` prompt
/// estimate avoids over-reserving on structured/tool-heavy JSON payloads).
async fn spawn_slow_and_no_usage_server(
    slow_delay: Duration,
    fast_usage_prompt: u64,
    fast_usage_completion: u64,
) -> (
    SocketAddr,
    Arc<std::sync::atomic::AtomicU64>,
    Arc<std::sync::atomic::AtomicU64>,
) {
    use std::sync::atomic::{AtomicU64, Ordering};

    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let total_requests = Arc::new(AtomicU64::new(0));
    let completed_streams = Arc::new(AtomicU64::new(0));
    let req_counter = Arc::clone(&total_requests);
    let done_counter = Arc::clone(&completed_streams);

    tokio::spawn(async move {
        while let Ok((tcp, _)) = listener.accept().await {
            let req_counter = Arc::clone(&req_counter);
            let done_counter = Arc::clone(&done_counter);
            tokio::spawn(async move {
                let svc = service_fn(move |req: http::Request<hyper::body::Incoming>| {
                    let req_counter = Arc::clone(&req_counter);
                    let done_counter = Arc::clone(&done_counter);
                    async move {
                        let path = req.uri().path().to_owned();
                        let _ = req.into_body().collect().await;
                        let req_idx = req_counter.fetch_add(1, Ordering::SeqCst);
                        let (tx, rx) = mpsc::channel::<Result<Frame<Bytes>, Infallible>>(8);
                        tokio::spawn(async move {
                            let send = |b: String| Ok(Frame::data(Bytes::from(b)));
                            if path == "/no-usage" {
                                for f in &OPENAI_FRAMES[..3] {
                                    let _ = tx.send(send(format!("data: {f}\n\n"))).await;
                                    tokio::time::sleep(Duration::from_millis(2)).await;
                                }
                                let _ = tx.send(send("data: [DONE]\n\n".to_string())).await;
                                done_counter.fetch_add(1, Ordering::SeqCst);
                                return;
                            }
                            if path == "/slow-first" && req_idx == 0 {
                                let _ = tx
                                    .send(send(format!("data: {}\n\n", OPENAI_FRAMES[0])))
                                    .await;
                                tokio::time::sleep(slow_delay).await;
                                for f in &OPENAI_FRAMES[1..] {
                                    let _ = tx.send(send(format!("data: {f}\n\n"))).await;
                                    tokio::time::sleep(Duration::from_millis(2)).await;
                                }
                                done_counter.fetch_add(1, Ordering::SeqCst);
                                return;
                            }
                            if path == "/slow-always" {
                                let _ = tx
                                    .send(send(format!("data: {}\n\n", OPENAI_FRAMES[0])))
                                    .await;
                                tokio::time::sleep(slow_delay).await;
                                for f in &OPENAI_FRAMES[1..] {
                                    let _ = tx.send(send(format!("data: {f}\n\n"))).await;
                                    tokio::time::sleep(Duration::from_millis(2)).await;
                                }
                                done_counter.fetch_add(1, Ordering::SeqCst);
                                return;
                            }
                            for f in &OPENAI_FRAMES[..3] {
                                let _ = tx.send(send(format!("data: {f}\n\n"))).await;
                                tokio::time::sleep(Duration::from_millis(2)).await;
                            }
                            let usage = serde_json::json!({
                                "choices": [],
                                "usage": {
                                    "prompt_tokens": fast_usage_prompt,
                                    "completion_tokens": fast_usage_completion
                                }
                            });
                            let _ = tx.send(send(format!("data: {usage}\n\n"))).await;
                            let _ = tx.send(send("data: [DONE]\n\n".to_string())).await;
                            done_counter.fetch_add(1, Ordering::SeqCst);
                        });
                        Ok::<_, Infallible>(
                            Response::builder()
                                .status(StatusCode::OK)
                                .header("content-type", "text/event-stream")
                                .body(BodyExt::boxed(StreamBody::new(
                                    tokio_stream::wrappers::ReceiverStream::new(rx),
                                )))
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
    (addr, total_requests, completed_streams)
}

#[tokio::test]
async fn cost_cap_trip_drains_in_flight_llm_stream_cleanly() {
    use std::sync::atomic::Ordering;

    // Request 0 takes 120ms mid-stream (`17_000` nano-USD).
    // Request 1 finishes in ~8ms and reports 15 prompt + 20 completion = `55_000` nano-USD,
    // which immediately hits the `55_000` cap and triggers `trigger_graceful_stop()` while
    // Request 0 is still streaming!
    let (addr, total_requests, completed_streams) =
        spawn_slow_and_no_usage_server(Duration::from_millis(120), 15, 20).await;
    let yaml = format!(
        r#"
version: "1"
kind: "llm"
target: "http://{addr}"
timeouts:
  graceful_stop: "2s"
pricing:
  test-model:
    input_per_1m: 1
    output_per_1m: 2
phases:
  - name: "steady"
    executor: "constant-vus"
    vus: 2
    duration: "20s"
scenarios:
  - name: "chat"
    steps:
      - name: "ask"
        sse:
          path: "/slow-first"
          json:
            model: "test-model"
            max_tokens: 10
            stream: true
            messages:
              - role: "user"
                content: "hi"
"#
    );
    let spec = parse(&yaml);
    let runner = runner_with(
        spec,
        loopback_policy(Some(55_000)),
        Duration::from_secs(5),
        RunnerOptions::default(),
    )
    .await
    .unwrap();
    let started = Instant::now();
    let summary = runner.run(false).await.unwrap();
    assert!(
        started.elapsed() < Duration::from_secs(5),
        "graceful stop must end the 20s phase promptly (took {:?})",
        started.elapsed()
    );
    assert!(summary.aborted_by_circuit_breaker);
    let totals = runner.llm_totals();
    assert_eq!(
        totals.cancelled, 0,
        "in-flight stream must drain cleanly: {totals:?}"
    );
    assert_eq!(totals.aborted, 0, "{totals:?}");
    let completed = completed_streams.load(Ordering::SeqCst);
    assert_eq!(completed, 2, "both reserved calls completed: {totals:?}");
    assert_eq!(total_requests.load(Ordering::SeqCst), 2);
    let cost = summary.llm_cost.expect("llm_cost");
    assert_eq!(cost.calls_settled, completed);
    assert_eq!(cost.reserved_nano_usd, 0);
    assert_eq!(cost.estimated_cost_nano_usd, 55_000 + CALL_COST_NANO);
    assert_eq!(summary.http_req_failed, 0);
}

#[tokio::test]
async fn graceful_stop_blocks_in_flight_waiter_while_draining_active_stream() {
    use std::sync::atomic::Ordering;

    // Cap 25_000 fits exactly ONE reservation (1*1000 + 10*2000 = 21_000), so VU 0 reserves
    // and streams `/slow-always` (120ms), while VU 1 blocks in `reserve_waiting_for_in_flight`.
    // Calling `trigger_graceful_stop()` at ~25ms must drain VU 0 cleanly without allowing VU 1
    // to dial once VU 0 settles.
    let (addr, total_requests, completed_streams) =
        spawn_slow_and_no_usage_server(Duration::from_millis(120), 11, 3).await;
    let yaml = format!(
        r#"
version: "1"
kind: "llm"
target: "http://{addr}"
timeouts:
  graceful_stop: "2s"
pricing:
  test-model:
    input_per_1m: 1
    output_per_1m: 2
phases:
  - name: "steady"
    executor: "constant-vus"
    vus: 2
    duration: "20s"
scenarios:
  - name: "chat"
    steps:
      - name: "ask"
        sse:
          path: "/slow-always"
          json:
            model: "test-model"
            max_tokens: 10
            stream: true
            messages:
              - role: "user"
                content: "hi"
"#
    );
    let runner = Arc::new(
        runner_with(
            parse(&yaml),
            loopback_policy(Some(25_000)),
            Duration::from_secs(5),
            RunnerOptions::default(),
        )
        .await
        .unwrap(),
    );
    let r_sig = Arc::clone(&runner);
    let reqs_ref = Arc::clone(&total_requests);
    let done_ref = Arc::clone(&completed_streams);
    let stopper = tokio::spawn(async move {
        while reqs_ref.load(Ordering::SeqCst) == 0 {
            tokio::time::sleep(Duration::from_millis(2)).await;
        }
        tokio::time::sleep(Duration::from_millis(25)).await;
        assert_eq!(done_ref.load(Ordering::SeqCst), 0);
        r_sig.shutdown_signal().trigger_graceful_stop();
    });

    let started = Instant::now();
    let summary = runner.run(false).await.unwrap();
    stopper.await.unwrap();
    assert!(started.elapsed() < Duration::from_secs(5));
    assert_eq!(total_requests.load(Ordering::SeqCst), 1);
    assert_eq!(completed_streams.load(Ordering::SeqCst), 1);
    let cost = summary.llm_cost.expect("llm_cost");
    assert_eq!(cost.calls_settled, 1);
    assert_eq!(cost.reserved_nano_usd, 0);
    assert_eq!(cost.estimated_cost_nano_usd, CALL_COST_NANO);
    assert_eq!(runner.llm_totals().aborted, 0);
    assert_eq!(summary.http_req_failed, 0);
}

#[tokio::test]
async fn structured_tool_heavy_payload_does_not_over_reserve_prompt_tokens() {
    use loadbench_core::config::LlmProfile;
    use loadbench_core::engine::llm_exec::{BudgetedSink, NoopLlmSink, run_llm_call};
    use loadbench_core::protocols::llm::LlmStreamSpec;
    use loadbench_core::protocols::{ProtocolConnector, SseConfig};
    use loadbench_core::safety::{LlmCostRule, ModelPricing};

    let (addr, _reqs, _done) =
        spawn_slow_and_no_usage_server(Duration::from_millis(1), 11, 3).await;

    // 2-char user prompt ("hi" -> 1 token) surrounded by >4,000 bytes of non-prompt JSON
    // metadata, response_format schema, and extra configuration fields.
    let padding = "x".repeat(4_096);
    let body = serde_json::json!({
        "model": "test-model",
        "max_tokens": 10,
        "stream": true,
        "stream_options": { "include_usage": true },
        "messages": [{ "role": "user", "content": "hi" }],
        "response_format": {
            "type": "json_schema",
            "json_schema": {
                "name": "structured_out",
                "schema": {
                    "type": "object",
                    "description": padding,
                    "properties": { "answer": { "type": "string" } }
                }
            }
        },
        "metadata": { "trace": "abc", "tag": "regression" }
    });
    let body_bytes = bytes::Bytes::from(serde_json::to_vec(&body).unwrap());
    assert!(body_bytes.len() > 4_000);

    let rule = LlmCostRule {
        model: Some("test-model".into()),
        pricing: ModelPricing {
            input_per_1m: 1_000_000_000,
            output_per_1m: 2_000_000_000,
            cached_per_1m: None,
            reasoning_per_1m: None,
        },
        loopback: true,
        fallback_max_tokens: 10,
    };
    let mut spec = LlmStreamSpec::new(LlmProfile::OpenaiChat, None).unwrap();
    spec.set_cost_rule(rule);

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

    // Tight cap: 1 prompt token (1_000) + 10 max_tokens (20_000) = 21_000 nano-USD.
    // Raw-JSON char/4 would exceed 1_000_000 nano-USD and fail immediately.
    for path in ["/v1/chat/completions", "/no-usage"] {
        let ledger = CostLedger::new(Some(21_000));
        let sink = BudgetedSink {
            inner: &NoopLlmSink,
            ledger: &ledger,
            on_exhausted: &|| {},
        };
        let sse_cfg = SseConfig {
            uri: format!("http://{addr}{path}").parse().unwrap(),
            method: http::Method::POST,
            headers: http::HeaderMap::new(),
            body: Some(body_bytes.clone()),
            max_events: None,
            collect_events: false,
            graphql: false,
            scenario: "chat".into(),
            step: "ask".into(),
        };
        let call = run_llm_call(&connector, &sse_cfg, 0, &spec, &sink).await;
        assert!(call.stream.is_ok(), "{path}: {:?}", call.stream);
        assert!(!call.outcome.budget_refused, "{path}");
        assert_eq!(call.outcome.request.estimated_prompt_tokens, 1, "{path}");
        if path == "/no-usage" {
            // Completed 2xx stream without usage settles prompt_est (1) + max_tokens (10) = 21_000.
            assert_eq!(call.outcome.cost_nano_usd, 21_000);
        } else {
            assert_eq!(call.outcome.cost_nano_usd, CALL_COST_NANO);
        }
        assert_eq!(ledger.snapshot().reserved_nano_usd, 0);
    }
}

#[tokio::test]
async fn open_loop_hard_stop_cancels_retry_after_sleep_promptly() {
    use std::sync::atomic::{AtomicU64, Ordering};

    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let hits = Arc::new(AtomicU64::new(0));
    let hits_srv = Arc::clone(&hits);

    tokio::spawn(async move {
        while let Ok((tcp, _)) = listener.accept().await {
            let hits_srv = Arc::clone(&hits_srv);
            tokio::spawn(async move {
                let svc = service_fn(move |req: http::Request<hyper::body::Incoming>| {
                    let hits_srv = Arc::clone(&hits_srv);
                    async move {
                        let _ = req.into_body().collect().await;
                        hits_srv.fetch_add(1, Ordering::SeqCst);
                        Ok::<_, Infallible>(
                            Response::builder()
                                .status(StatusCode::SERVICE_UNAVAILABLE)
                                .header("retry-after", "2")
                                .body(Full::new(Bytes::from_static(b"busy")).boxed())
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

    let yaml = format!(
        r#"
version: "1"
kind: "llm"
target: "http://{addr}"
timeouts:
  graceful_stop: "50ms"
pricing:
  test-model:
    input_per_1m: 1
    output_per_1m: 2
phases:
  - name: "arrival"
    executor: "constant-arrival-rate"
    rate: 10
    duration: "5s"
    max_in_flight: 2
scenarios:
  - name: "retry_503"
    retry_on:
      statuses: [503]
      max_retries: 3
      backoff: "fixed"
    steps:
      - name: "ask"
        sse:
          path: "/v1/chat/completions"
          json:
            model: "test-model"
            max_tokens: 10
            stream: true
            messages:
              - role: "user"
                content: "hi"
"#
    );

    let runner = Arc::new(
        runner_with(
            parse(&yaml),
            loopback_policy(None),
            Duration::from_secs(5),
            RunnerOptions::default(),
        )
        .await
        .unwrap(),
    );

    let r_sig = Arc::clone(&runner);
    let hits_ref = Arc::clone(&hits);
    let stopper = tokio::spawn(async move {
        while hits_ref.load(Ordering::SeqCst) == 0 {
            tokio::time::sleep(Duration::from_millis(2)).await;
        }
        tokio::time::sleep(Duration::from_millis(30)).await;
        r_sig.shutdown_signal().trigger_hard_stop();
    });

    let started = Instant::now();
    let _summary = runner.run(false).await.unwrap();
    stopper.await.unwrap();
    let elapsed = started.elapsed();

    assert!(
        elapsed < Duration::from_millis(300),
        "open-loop Retry-After sleep must abort promptly on hard stop (took {elapsed:?}, expected <300ms)"
    );
    assert!(hits.load(Ordering::SeqCst) >= 1);
}

#[tokio::test]
async fn sec006_loopback_cost_rule_refuses_non_loopback_dns_resolution_before_dial() {
    use loadbench_core::config::LlmProfile;
    use loadbench_core::engine::llm_exec::{LlmOutcomeSink, run_llm_call};
    use loadbench_core::protocols::llm::{LlmCallOutcome, LlmStreamSpec};
    use loadbench_core::protocols::{ProtocolConnector, ProtocolError, SseConfig};
    use loadbench_core::safety::{LlmCostRule, ModelPricing};
    use loadbench_core::transport::TlsOptions;
    use std::collections::HashMap;
    use std::net::IpAddr;
    use std::sync::Mutex;

    struct CaptureSink(Mutex<Vec<LlmCallOutcome>>);
    impl LlmOutcomeSink for CaptureSink {
        fn record(&self, outcome: &LlmCallOutcome) {
            self.0.lock().unwrap().push(outcome.clone());
        }
    }

    let public_ip: IpAddr = "93.184.216.34".parse().unwrap();
    let loopback_ip: IpAddr = "127.0.0.1".parse().unwrap();
    let srv_addr = spawn_llm_server().await;

    let mut bad_records = HashMap::new();
    bad_records.insert("localhost".to_string(), vec![public_ip]);
    bad_records.insert("evil.localhost".to_string(), vec![public_ip]);
    bad_records.insert("localhost.".to_string(), vec![public_ip]);
    let bad_dns = Arc::new(DnsResolver::with_static_records(
        DnsMode::Cache,
        bad_records,
    ));
    let connector = ProtocolConnector::with_ssrf_policy(
        bad_dns,
        SsrfPolicy::default(),
        TransportTimeouts::default(),
        &TlsOptions::default(),
    )
    .unwrap();
    let rule = LlmCostRule {
        model: Some("test-model".to_string()),
        pricing: ModelPricing::FREE,
        loopback: true,
        fallback_max_tokens: 16,
    };
    let mut spec = LlmStreamSpec::new(LlmProfile::OpenaiChat, None).unwrap();
    spec.set_cost_rule(rule);

    for url in [
        "http://localhost:8000/v1/chat/completions",
        "http://evil.localhost:8000/v1/chat/completions",
        "http://localhost.:8000/v1/chat/completions",
    ] {
        let sink = CaptureSink(Mutex::new(Vec::new()));
        let mut cfg = SseConfig::new(url.parse().unwrap());
        cfg.method = http::Method::POST;
        cfg.body = Some(Bytes::from_static(
            br#"{"model":"test-model","max_tokens":10,"stream":true}"#,
        ));
        let call = run_llm_call(&connector, &cfg, 0, &spec, &sink).await;
        assert!(
            call.outcome.policy_refused,
            "{url} must set policy_refused=true"
        );
        assert!(
            matches!(
                call.stream,
                Err(ProtocolError::LoopbackRequired { .. } | ProtocolError::Http(_))
            ),
            "{url}: unexpected stream result {:?}",
            call.stream
        );
    }

    // Valid loopback resolution succeeds.
    let mut ok_records = HashMap::new();
    ok_records.insert("localhost".to_string(), vec![loopback_ip]);
    let ok_dns = Arc::new(DnsResolver::with_static_records(DnsMode::Cache, ok_records));
    let ok_connector = ProtocolConnector::with_ssrf_policy(
        ok_dns,
        SsrfPolicy {
            allow_loopback: Some(vec![srv_addr.port()]),
            ..SsrfPolicy::default()
        },
        TransportTimeouts::default(),
        &TlsOptions::default(),
    )
    .unwrap();
    let sink = CaptureSink(Mutex::new(Vec::new()));
    let mut cfg = SseConfig::new(
        format!("http://localhost:{}/v1/chat/completions", srv_addr.port())
            .parse()
            .unwrap(),
    );
    cfg.method = http::Method::POST;
    cfg.body = Some(Bytes::from_static(
        br#"{"model":"test-model","max_tokens":10,"stream":true}"#,
    ));
    let ok_call = run_llm_call(&ok_connector, &cfg, 0, &spec, &sink).await;
    assert!(!ok_call.outcome.policy_refused);
    assert!(ok_call.stream.is_ok(), "{:?}", ok_call.stream);
}

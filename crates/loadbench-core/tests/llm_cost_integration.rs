//! Offline mock-server tests for the LLM cost ledger (#120): pricing pre-flight (exit-3 class
//! errors), the 3-phase nano-USD reservation / reconciliation / aborted-stream settlement, and
//! the `max_estimated_cost_usd` circuit breaker (graceful stop, exit-2 class).
#![cfg(feature = "llm")]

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

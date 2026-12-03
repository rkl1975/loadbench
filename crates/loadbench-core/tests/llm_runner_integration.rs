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

async fn run_yaml(yaml: &str) -> LlmRunTotals {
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
    let runner = ScenarioRunner::new(spec, eff, Some(ssrf), Redactor::new(), transport, dns, 16)
        .await
        .unwrap();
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

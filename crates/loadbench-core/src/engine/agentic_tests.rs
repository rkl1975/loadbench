use super::super::llm_exec::LlmOutcomeSink;
use super::*;
use crate::protocols::llm::LlmStreamSpec;
use crate::protocols::llm_conversation::ConversationLimits;
use crate::protocols::{ProtocolConnector, SseConfig};

#[tokio::test]
async fn placeholder_executor_is_deterministic_json() {
    let out = PlaceholderToolExecutor
        .execute(ToolInvocation {
            turn: 1,
            call_id: "c",
            name: "get_weather",
            arguments: "{}",
        })
        .await;
    assert!(!out.is_error);
    assert_eq!(
        serde_json::from_str::<serde_json::Value>(&out.content).unwrap(),
        serde_json::json!({ "tool": "get_weather", "status": "ok" })
    );
}

#[test]
fn totals_count_finished_tasks() {
    let t = AgenticRunTotals {
        tasks_started: 6,
        tasks_stopped: 2,
        tasks_max_turns: 1,
        tasks_context_exhausted: 1,
        tasks_ended: 0,
        tasks_failed: 1,
        ..AgenticRunTotals::default()
    };
    assert_eq!(t.tasks_finished(), 5);
    assert_eq!(AgenticTermination::Stop.as_str(), "stop");
    assert_eq!(
        AgenticTermination::Ended {
            finish_reason: None
        }
        .as_str(),
        "ended"
    );
}

#[tokio::test]
async fn agentic_loop_scrubs_tool_output_before_truncation_and_conversation() {
    use std::convert::Infallible;
    use std::pin::Pin;
    use std::sync::{Arc, Mutex};
    use std::task::{Context, Poll};

    use bytes::Bytes;
    use http::{Method, Response, StatusCode, Uri};
    use http_body_util::{BodyExt, Full};
    use hyper::server::conn::http1;
    use hyper::service::service_fn;
    use serde_json::{Value, json};
    use tokio::net::TcpListener;

    use crate::config::LlmProfile;
    use crate::protocols::llm::LlmCallOutcome;
    use crate::safety::{REDACTED, Redactor, SsrfPolicy};
    use crate::transport::{DnsMode, DnsResolver, TransportTimeouts};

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

    let captured: Arc<Mutex<Vec<Value>>> = Arc::default();
    let captured_srv = Arc::clone(&captured);
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        while let Ok((tcp, _)) = listener.accept().await {
            let captured_conn = Arc::clone(&captured_srv);
            tokio::spawn(async move {
                let svc = service_fn(move |req: http::Request<hyper::body::Incoming>| {
                    let captured_req = Arc::clone(&captured_conn);
                    async move {
                        let body = req.into_body().collect().await.unwrap().to_bytes();
                        let value: Value = serde_json::from_slice(&body).unwrap();
                        let turn_idx = {
                            let mut guard = captured_req.lock().unwrap();
                            guard.push(value);
                            guard.len()
                        };
                        let sse = if turn_idx == 1 {
                            concat!(
                                "data: {\"choices\":[{\"delta\":{\"tool_calls\":[{\"index\":0,\"id\":\"call_1\",\"type\":\"function\",\"function\":{\"name\":\"fetch\",\"arguments\":\"{}\"}}]},\"finish_reason\":null}]}\n\n",
                                "data: {\"choices\":[{\"delta\":{},\"finish_reason\":\"tool_calls\"}]}\n\n",
                                "data: [DONE]\n\n"
                            )
                        } else {
                            concat!(
                                "data: {\"choices\":[{\"delta\":{\"content\":\"done\"},\"finish_reason\":null}]}\n\n",
                                "data: {\"choices\":[{\"delta\":{},\"finish_reason\":\"stop\"}]}\n\n",
                                "data: [DONE]\n\n"
                            )
                        };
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

    let secret = ["sk_boundary", "_secret_", "1234567890"].concat();
    let secret_prefix = &secret[..14];
    // 44-byte prefix + 29-byte secret crosses the 64-byte `max_tool_result_bytes` cap.
    // Scrubbing BEFORE truncation ensures the secret is redacted as a whole before slicing.
    struct SecretToolExecutor(String);
    impl ToolExecutor for SecretToolExecutor {
        fn execute<'a>(&'a self, _call: ToolInvocation<'a>) -> ToolFuture<'a> {
            let payload = format!("prefix_pad_0123456789_0123456789_0123456789_{}", self.0);
            Box::pin(async move {
                ToolOutput {
                    content: payload,
                    is_error: false,
                }
            })
        }
    }

    struct RedactingSink {
        redactor: Redactor,
    }
    impl LlmOutcomeSink for RedactingSink {
        fn record(&self, _outcome: &LlmCallOutcome) {}
        fn redactor(&self) -> Option<&Redactor> {
            Some(&self.redactor)
        }
    }

    let redactor = Redactor::new();
    redactor.add_global_secret(&secret);
    let sink = RedactingSink { redactor };

    let ssrf = SsrfPolicy {
        allow_loopback: Some(vec![addr.port()]),
        ..Default::default()
    };
    let connector = ProtocolConnector::with_ssrf_policy(
        Arc::new(DnsResolver::new(DnsMode::Cache).unwrap()),
        ssrf,
        TransportTimeouts::default(),
        &crate::transport::TlsOptions::default(),
    )
    .unwrap();

    let uri: Uri = format!("http://{addr}/v1/chat/completions")
        .parse()
        .unwrap();
    let mut sse_cfg = SseConfig::new(uri);
    sse_cfg.method = Method::POST;
    sse_cfg.body = Some(Bytes::from(
        json!({
            "model": "test-model",
            "stream": true,
            "messages": [{ "role": "user", "content": "hi" }]
        })
        .to_string(),
    ));

    let spec = LlmStreamSpec::new(LlmProfile::OpenaiChat, None).unwrap();
    let limits = ConversationLimits {
        max_turns: 4,
        max_context_tokens: 4096,
        max_tool_calls_per_turn: 4,
        max_tool_argument_bytes: 1024,
        max_tool_result_bytes: 64,
    };
    let stats = AgenticRunStats::default();
    let tools = SecretToolExecutor(secret.clone());

    let run = run_agentic_loop(
        &connector, &sse_cfg, 1, &spec, &limits, &tools, &sink, &stats,
    )
    .await;

    assert_eq!(run.termination, AgenticTermination::Stop);
    assert_eq!(run.turns, 2);

    let conv = run.conversation.expect("conversation preserved");
    let conv_json = conv.request_body().to_string();
    assert!(!conv_json.contains(&secret));
    assert!(!conv_json.contains(secret_prefix));
    assert!(conv_json.contains(REDACTED));

    let reqs = captured.lock().unwrap();
    assert_eq!(reqs.len(), 2);
    let turn2_body = reqs[1].to_string();
    assert!(!turn2_body.contains(&secret));
    assert!(!turn2_body.contains(secret_prefix));
    assert!(turn2_body.contains(REDACTED));
}

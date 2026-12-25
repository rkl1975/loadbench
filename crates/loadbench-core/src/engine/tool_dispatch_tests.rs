use std::sync::Arc;
use std::time::Duration;

use ::http;
use bytes::Bytes;
use rand::SeedableRng;
use rand::rngs::StdRng;
use serde_json::{Value, json};

use super::super::agentic::{ToolExecutor, ToolInvocation};
use super::super::runner::ThinkTime;
use super::dispatch::{CompiledToolHandler, check_payload_size};
use super::mock::MockHandler;
use super::*;
use crate::config::{AgenticLoopConfig, MAX_TOOL_PAYLOAD_BYTES};
use crate::protocols::ProtocolConnector;

fn handlers(yaml_json: Value) -> CompiledToolHandlers {
    let cfg: AgenticLoopConfig = serde_json::from_value(json!({
        "max_turns": 2,
        "max_context_tokens": 1000,
        "max_tool_result_bytes": 32,
        "tool_handlers": yaml_json,
    }))
    .unwrap();
    CompiledToolHandlers::compile(&cfg, "/a").unwrap().unwrap()
}

#[test]
fn mock_latency_is_seeded_per_vu_and_deterministic() {
    let spec = json!({ "lookup": { "mock": { "latency": "uniform(1ms, 500ms)", "seed": 7 } } });
    let a = handlers(spec.clone());
    let b = handlers(spec);
    let CompiledToolHandler::Mock(ma) = a.handler_for("lookup").unwrap() else {
        panic!("mock")
    };
    let CompiledToolHandler::Mock(mb) = b.handler_for("lookup").unwrap() else {
        panic!("mock")
    };
    let seq = |m: &MockHandler, vu: u64| (0..16).map(|_| m.sample_latency(vu)).collect::<Vec<_>>();
    let a0 = seq(ma, 0);
    assert_eq!(a0, seq(mb, 0), "same seed + VU => same sequence");
    assert_ne!(a0, seq(ma, 1), "different VUs get independent streams");
    assert!(
        a0.iter()
            .all(|d| *d >= Duration::from_millis(1) && *d <= Duration::from_millis(500))
    );
    // Matches an independently seeded StdRng.
    let mut rng = StdRng::seed_from_u64(mock_vu_seed(7, 0));
    let tt = ThinkTime::parse("uniform(1ms, 500ms)", "/x").unwrap();
    let expected: Vec<_> = (0..16).map(|_| tt.sample(&mut rng)).collect();
    assert_eq!(a0, expected);
}

#[tokio::test]
async fn mock_returns_static_result_after_latency() {
    let h = handlers(json!({
        "lookup": { "mock": { "latency": "25ms", "result": { "temp_c": 21 } } },
        "*": { "mock": { "result": "fallback", "is_error": true } }
    }));
    let connector = Arc::new(
        ProtocolConnector::with_ssrf_policy(
            Arc::new(crate::transport::DnsResolver::new(crate::transport::DnsMode::Cache).unwrap()),
            crate::safety::SsrfPolicy::default(),
            crate::transport::TransportTimeouts::default(),
            &crate::transport::TlsOptions::default(),
        )
        .unwrap(),
    );
    let d = ToolDispatcher {
        handlers: &h,
        connector: &connector,
        vu_id: 3,
        redactor: None,
    };
    let started = std::time::Instant::now();
    let out = d
        .execute(ToolInvocation {
            turn: 1,
            call_id: "c1",
            name: "lookup",
            arguments: "{}",
        })
        .await;
    assert!(started.elapsed() >= Duration::from_millis(25));
    assert_eq!(out.content, r#"{"temp_c":21}"#);
    assert!(!out.is_error);
    let other = d
        .execute(ToolInvocation {
            turn: 1,
            call_id: "c2",
            name: "unknown_tool",
            arguments: "{}",
        })
        .await;
    assert_eq!(other.content, "fallback");
    assert!(other.is_error);
}

#[tokio::test]
async fn unconfigured_tool_and_bad_arguments_are_tool_errors() {
    let h = handlers(json!({
        "fetch": { "http": { "url": "http://tools.test/items/{id}", "method": "GET" } }
    }));
    let connector = Arc::new(
        ProtocolConnector::with_ssrf_policy(
            Arc::new(crate::transport::DnsResolver::new(crate::transport::DnsMode::Cache).unwrap()),
            crate::safety::SsrfPolicy::default(),
            crate::transport::TransportTimeouts::default(),
            &crate::transport::TlsOptions::default(),
        )
        .unwrap(),
    );
    let d = ToolDispatcher {
        handlers: &h,
        connector: &connector,
        vu_id: 0,
        redactor: None,
    };
    let call = |name: &'static str, arguments: &'static str| ToolInvocation {
        turn: 1,
        call_id: "c",
        name,
        arguments,
    };
    let missing = d.execute(call("nope", "{}")).await;
    assert!(missing.is_error);
    assert!(
        missing
            .content
            .contains("no tool_handlers entry for tool 'nope'")
    );
    let not_json = d.execute(call("fetch", "{bad")).await;
    assert!(not_json.is_error && not_json.content.contains("not valid JSON"));
    let no_arg = d.execute(call("fetch", r#"{"other":1}"#)).await;
    assert!(no_arg.is_error && no_arg.content.contains("missing tool argument 'id'"));
    let nested = d.execute(call("fetch", r#"{"id":{"x":1}}"#)).await;
    assert!(nested.is_error && nested.content.contains("must be a string"));
}

/// Review round 2, finding 6: rendered gRPC and MCP tool payloads are capped at
/// `MAX_TOOL_PAYLOAD_BYTES` like the HTTP body; nothing is dialed (the unroutable targets
/// would otherwise fail differently, and the gRPC handler has no descriptors loaded).
#[tokio::test]
async fn grpc_and_mcp_tool_payloads_are_capped() {
    let fanout = json!({ "a": "{q}", "b": "{q}", "c": "{q}", "d": "{q}" });
    let h = handlers(json!({
        "g": { "grpc": { "target": "http://192.0.2.1:9", "method": "pkg.Svc/M", "json": fanout } },
        "m": { "mcp": { "url": "http://192.0.2.1:9/mcp", "tool": "t", "json": fanout } }
    }));
    let connector = Arc::new(
        ProtocolConnector::with_ssrf_policy(
            Arc::new(crate::transport::DnsResolver::new(crate::transport::DnsMode::Cache).unwrap()),
            crate::safety::SsrfPolicy::default(),
            crate::transport::TransportTimeouts::default(),
            &crate::transport::TlsOptions::default(),
        )
        .unwrap(),
    );
    let d = ToolDispatcher {
        handlers: &h,
        connector: &connector,
        vu_id: 0,
        redactor: None,
    };
    // 20 KiB argument x 4 references = ~80 KiB rendered payload (> 64 KiB).
    let arguments = json!({ "q": "x".repeat(20 * 1024) }).to_string();
    for name in ["g", "m"] {
        let out = d
            .execute(ToolInvocation {
                turn: 1,
                call_id: "c",
                name,
                arguments: &arguments,
            })
            .await;
        assert!(out.is_error, "{name}");
        assert!(
            out.content.contains(&MAX_TOOL_PAYLOAD_BYTES.to_string()),
            "{name}: {}",
            out.content
        );
    }
    assert!(check_payload_size(&json!({ "q": "x".repeat(1024) })).is_ok());
    assert!(
        check_payload_size(&json!({ "q": "x".repeat(MAX_TOOL_PAYLOAD_BYTES as usize) })).is_err()
    );
}

/// Review round 1, finding 9: a wildcard MCP handler never forwards a malformed
/// model-supplied tool name (nothing is dialed: the unroutable URL would otherwise fail).
#[tokio::test]
async fn wildcard_mcp_handler_rejects_invalid_model_tool_names() {
    let h = handlers(json!({
        "*": { "mcp": { "url": "http://192.0.2.1:9/mcp" } }
    }));
    let connector = Arc::new(
        ProtocolConnector::with_ssrf_policy(
            Arc::new(crate::transport::DnsResolver::new(crate::transport::DnsMode::Cache).unwrap()),
            crate::safety::SsrfPolicy::default(),
            crate::transport::TransportTimeouts::default(),
            &crate::transport::TlsOptions::default(),
        )
        .unwrap(),
    );
    let d = ToolDispatcher {
        handlers: &h,
        connector: &connector,
        vu_id: 0,
        redactor: None,
    };
    let long = "a".repeat(crate::config::tool_handlers::MAX_MCP_TOOL_NAME_LEN + 1);
    for bad in ["bad name", "../etc", long.as_str()] {
        let out = d
            .execute(ToolInvocation {
                turn: 1,
                call_id: "c",
                name: bad,
                arguments: "{}",
            })
            .await;
        assert!(out.is_error, "{bad}");
        assert!(
            out.content.contains("not a valid MCP tool name"),
            "{bad}: {}",
            out.content
        );
    }
}

#[tokio::test]
async fn tool_dispatcher_scrubs_secrets_from_mock_http_and_error_outputs() {
    use std::convert::Infallible;
    use std::pin::Pin;
    use std::task::{Context, Poll};

    use http_body_util::Full;
    use hyper::server::conn::http1;
    use hyper::service::service_fn;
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

    let secret = "sk_tool_dispatch_secret_987654";
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        while let Ok((tcp, _)) = listener.accept().await {
            tokio::spawn(async move {
                let svc = service_fn(
                    move |_req: http::Request<hyper::body::Incoming>| async move {
                        let body = format!(r#"{{"token":"{secret}"}}"#);
                        Ok::<_, Infallible>(
                            http::Response::builder()
                                .status(http::StatusCode::OK)
                                .header("content-type", "application/json")
                                .body(Full::new(Bytes::from(body)))
                                .unwrap(),
                        )
                    },
                );
                let _ = http1::Builder::new()
                    .serve_connection(TestHyperIo(tcp), svc)
                    .await;
            });
        }
    });

    let cfg: AgenticLoopConfig = serde_json::from_value(json!({
        "max_turns": 2,
        "max_context_tokens": 1000,
        "max_tool_result_bytes": 256,
        "tool_handlers": {
            "mock_tool": { "mock": { "result": format!("mock leaked {secret}") } },
            "http_tool": { "http": { "url": format!("http://{addr}/tool"), "method": "GET" } }
        },
    }))
    .unwrap();
    let h = CompiledToolHandlers::compile(&cfg, "/a").unwrap().unwrap();
    let ssrf = crate::safety::SsrfPolicy {
        allow_loopback: Some(vec![addr.port()]),
        ..Default::default()
    };
    let connector = Arc::new(
        ProtocolConnector::with_ssrf_policy(
            Arc::new(crate::transport::DnsResolver::new(crate::transport::DnsMode::Cache).unwrap()),
            ssrf,
            crate::transport::TransportTimeouts::default(),
            &crate::transport::TlsOptions::default(),
        )
        .unwrap(),
    );
    let redactor = crate::safety::Redactor::new();
    redactor.add_global_secret(secret);
    let d = ToolDispatcher {
        handlers: &h,
        connector: &connector,
        vu_id: 1,
        redactor: Some(&redactor),
    };

    let mock_out = d
        .execute(ToolInvocation {
            turn: 1,
            call_id: "c1",
            name: "mock_tool",
            arguments: "{}",
        })
        .await;
    assert!(!mock_out.is_error);
    assert!(!mock_out.content.contains(secret));
    assert!(mock_out.content.contains(crate::safety::REDACTED));

    let http_out = d
        .execute(ToolInvocation {
            turn: 1,
            call_id: "c2",
            name: "http_tool",
            arguments: "{}",
        })
        .await;
    assert!(!http_out.is_error);
    assert!(!http_out.content.contains(secret));
    assert!(http_out.content.contains(crate::safety::REDACTED));

    let err_name = format!("missing_{secret}");
    let err_out = d
        .execute(ToolInvocation {
            turn: 1,
            call_id: "c3",
            name: &err_name,
            arguments: "{}",
        })
        .await;
    assert!(err_out.is_error);
    assert!(!err_out.content.contains(secret));
    assert!(err_out.content.contains(crate::safety::REDACTED));
}

#[tokio::test]
async fn http_and_mcp_tool_dispatch_scrubs_secrets_spanning_max_tool_result_bytes() {
    use std::convert::Infallible;
    use std::pin::Pin;
    use std::task::{Context, Poll};

    use http_body_util::{BodyExt, Full};
    use hyper::server::conn::http1;
    use hyper::service::service_fn;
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

    let secret = "test_boundary_value_0000000000";
    let secret_prefix = &secret[..15];
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        while let Ok((tcp, _)) = listener.accept().await {
            tokio::spawn(async move {
                let svc = service_fn(
                    move |req: http::Request<hyper::body::Incoming>| async move {
                        let path = req.uri().path().to_string();
                        if path == "/http" {
                            // 22-byte prefix + 30-byte secret spans max_tool_result_bytes=32.
                            let body = format!("prefix_pad_0123456789_{secret}_tail");
                            return Ok::<_, Infallible>(
                                http::Response::builder()
                                    .status(http::StatusCode::OK)
                                    .header("content-type", "text/plain")
                                    .body(Full::new(Bytes::from(body)))
                                    .unwrap(),
                            );
                        }
                        let raw = req.into_body().collect().await.unwrap().to_bytes();
                        let msg: Value = serde_json::from_slice(&raw).unwrap_or(Value::Null);
                        let method = msg.get("method").and_then(Value::as_str).unwrap_or("");
                        let id = msg.get("id").cloned();
                        if method == "initialize" {
                            let resp = json!({
                                "jsonrpc": "2.0",
                                "id": id,
                                "result": {
                                    "protocolVersion": crate::protocols::mcp_client::MCP_PROTOCOL_VERSION,
                                    "capabilities": {}
                                }
                            });
                            return Ok(http::Response::builder()
                                .status(http::StatusCode::OK)
                                .header("content-type", "application/json")
                                .header(
                                    crate::protocols::mcp_client::MCP_SESSION_ID_HEADER,
                                    "sess-1",
                                )
                                .body(Full::new(Bytes::from(resp.to_string())))
                                .unwrap());
                        }
                        if method == "notifications/initialized" {
                            return Ok(http::Response::builder()
                                .status(http::StatusCode::ACCEPTED)
                                .body(Full::new(Bytes::new()))
                                .unwrap());
                        }
                        let resp = json!({
                            "jsonrpc": "2.0",
                            "id": id,
                            "result": {
                                "content": [{
                                    "type": "text",
                                    "text": format!("prefix_pad_0123456789_{secret}_tail")
                                }],
                                "isError": false
                            }
                        });
                        Ok(http::Response::builder()
                            .status(http::StatusCode::OK)
                            .header("content-type", "application/json")
                            .body(Full::new(Bytes::from(resp.to_string())))
                            .unwrap())
                    },
                );
                let _ = http1::Builder::new()
                    .serve_connection(TestHyperIo(tcp), svc)
                    .await;
            });
        }
    });

    let cfg: AgenticLoopConfig = serde_json::from_value(json!({
        "max_turns": 2,
        "max_context_tokens": 1000,
        "max_tool_result_bytes": 32,
        "tool_handlers": {
            "http_tool": { "http": { "url": format!("http://{addr}/http"), "method": "GET" } },
            "mcp_tool": { "mcp": { "url": format!("http://{addr}/mcp"), "tool": "fetch" } }
        },
    }))
    .unwrap();
    let h = CompiledToolHandlers::compile(&cfg, "/a").unwrap().unwrap();
    let ssrf = crate::safety::SsrfPolicy {
        allow_loopback: Some(vec![addr.port()]),
        ..Default::default()
    };
    let connector = Arc::new(
        ProtocolConnector::with_ssrf_policy(
            Arc::new(crate::transport::DnsResolver::new(crate::transport::DnsMode::Cache).unwrap()),
            ssrf,
            crate::transport::TransportTimeouts::default(),
            &crate::transport::TlsOptions::default(),
        )
        .unwrap(),
    );
    let redactor = crate::safety::Redactor::new();
    redactor.add_global_secret(secret);
    let d = ToolDispatcher {
        handlers: &h,
        connector: &connector,
        vu_id: 1,
        redactor: Some(&redactor),
    };

    for tool in ["http_tool", "mcp_tool"] {
        let out = d
            .execute(ToolInvocation {
                turn: 1,
                call_id: "c1",
                name: tool,
                arguments: "{}",
            })
            .await;
        assert!(!out.is_error, "{tool}: {}", out.content);
        assert!(out.content.len() <= 32, "{tool}: {}", out.content);
        assert!(!out.content.contains(secret), "{tool}: {}", out.content);
        assert!(
            !out.content.contains(secret_prefix),
            "{tool}: {}",
            out.content
        );
        assert_eq!(
            out.content,
            format!("prefix_pad_0123456789_{}", crate::safety::REDACTED),
            "{tool}"
        );
    }
}

#[tokio::test]
async fn http_tool_dispatch_scrubs_shrinking_secrets_and_truncated_tail() {
    use std::convert::Infallible;
    use std::pin::Pin;
    use std::task::{Context, Poll};

    use http_body_util::Full;
    use hyper::server::conn::http1;
    use hyper::service::service_fn;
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

    let sec_a = format!("sk_alpha_{}", "a".repeat(91));
    let sec_b = format!("sk_beta_{}", "b".repeat(92));
    let sec_a_srv = sec_a.clone();
    let sec_b_srv = sec_b.clone();

    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        while let Ok((tcp, _)) = listener.accept().await {
            let a = sec_a_srv.clone();
            let b = sec_b_srv.clone();
            tokio::spawn(async move {
                let svc = service_fn(move |req: http::Request<hyper::body::Incoming>| {
                    let a = a.clone();
                    let b = b.clone();
                    async move {
                        let body = if req.uri().path() == "/pair" {
                            format!("0123456789{a}_pad_{b}")
                        } else {
                            // Exceeds 64 KiB + slack so `resp.truncated == true`; 656 copies of
                            // `a` shrink from 65.6 KiB to ~6.56 KiB (< 8192), while `b` sits
                            // across `read_cap` and gets sliced.
                            let mut s = String::with_capacity(66_000);
                            for _ in 0..656 {
                                s.push_str(&a);
                            }
                            s.push_str("_pad_");
                            s.push_str(&b);
                            s.push_str("_end");
                            s
                        };
                        Ok::<_, Infallible>(
                            http::Response::builder()
                                .status(http::StatusCode::OK)
                                .header("content-type", "text/plain")
                                .body(Full::new(Bytes::from(body)))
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

    let ssrf = crate::safety::SsrfPolicy {
        allow_loopback: Some(vec![addr.port()]),
        ..Default::default()
    };
    let connector = Arc::new(
        ProtocolConnector::with_ssrf_policy(
            Arc::new(crate::transport::DnsResolver::new(crate::transport::DnsMode::Cache).unwrap()),
            ssrf,
            crate::transport::TransportTimeouts::default(),
            &crate::transport::TlsOptions::default(),
        )
        .unwrap(),
    );
    let redactor = crate::safety::Redactor::new();
    redactor.add_global_secret(&sec_a);
    redactor.add_global_secret(&sec_b);

    // 1. Two 100-byte secrets with `max_tool_result_bytes = 52`.
    let cfg_small: AgenticLoopConfig = serde_json::from_value(json!({
        "max_turns": 2,
        "max_context_tokens": 1000,
        "max_tool_result_bytes": 52,
        "tool_handlers": {
            "pair": { "http": { "url": format!("http://{addr}/pair"), "method": "GET" } }
        },
    }))
    .unwrap();
    let h_small = CompiledToolHandlers::compile(&cfg_small, "/a")
        .unwrap()
        .unwrap();
    let d_small = ToolDispatcher {
        handlers: &h_small,
        connector: &connector,
        vu_id: 1,
        redactor: Some(&redactor),
    };
    let out_small = d_small
        .execute(ToolInvocation {
            turn: 1,
            call_id: "c1",
            name: "pair",
            arguments: "{}",
        })
        .await;
    assert!(!out_small.is_error);
    assert!(out_small.content.len() <= 52, "{}", out_small.content);
    assert_eq!(
        out_small.content,
        format!(
            "0123456789{}_pad_{}",
            crate::safety::REDACTED,
            crate::safety::REDACTED
        )
    );
    assert!(!out_small.content.contains("sk_alpha"));
    assert!(!out_small.content.contains("sk_beta"));

    // 2. > 64 KiB body hitting `resp.truncated == true` packed with shrinking secrets and a
    // sliced tail secret at `read_cap`, with `max_tool_result_bytes = 8192` (> shrunk prefix).
    let cfg_big: AgenticLoopConfig = serde_json::from_value(json!({
        "max_turns": 2,
        "max_context_tokens": 4096,
        "max_tool_result_bytes": 8192,
        "tool_handlers": {
            "huge": { "http": { "url": format!("http://{addr}/huge"), "method": "GET" } }
        },
    }))
    .unwrap();
    let h_big = CompiledToolHandlers::compile(&cfg_big, "/a")
        .unwrap()
        .unwrap();
    let d_big = ToolDispatcher {
        handlers: &h_big,
        connector: &connector,
        vu_id: 1,
        redactor: Some(&redactor),
    };
    let out_big = d_big
        .execute(ToolInvocation {
            turn: 1,
            call_id: "c2",
            name: "huge",
            arguments: "{}",
        })
        .await;
    assert!(!out_big.is_error);
    assert!(out_big.content.len() <= 8192);
    assert!(out_big.content.contains(crate::safety::REDACTED));
    assert!(!out_big.content.contains("sk_alpha"));
    assert!(!out_big.content.contains("sk_beta"));
}

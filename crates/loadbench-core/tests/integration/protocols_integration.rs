use std::collections::HashMap;
use std::convert::Infallible;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::Duration;

use bytes::Bytes;
use futures_util::{SinkExt, StreamExt};
use http::header::ACCEPT_ENCODING;
use http::{Response, StatusCode, Uri};
use http_body_util::StreamBody;
use hyper::body::Frame;
use loadbench_core::config::SafetyConfig;
use loadbench_core::protocols::{
    MAX_RETAINED_SSE_BYTES, MAX_RETAINED_SSE_EVENTS, ProtocolConnector, ProtocolError, SseConfig,
    SseFramer, WsConfig, WsConnection, run_sse_stream, run_ws_scenario,
};
use loadbench_core::safety::{
    CidrPermissions, OperatorCliOverrides, OperatorPolicy, SsrfBlockReason, SsrfError, SsrfPolicy,
};
use loadbench_core::transport::{
    DnsMode, DnsResolver, TlsOptions, TransportTimeouts, install_rustls_ring_provider,
};
use rcgen::{CertificateParams, KeyPair};
use rustls::ServerConfig;
use rustls::pki_types::pem::PemObject;
use rustls::pki_types::{CertificateDer, PrivateKeyDer};
use tokio::net::TcpListener;
use tokio::sync::mpsc;
use tokio_rustls::TlsAcceptor;
use tokio_tungstenite::tungstenite::Message;

struct TestHyperIo<T>(T);

impl<T: tokio::io::AsyncRead + Unpin> hyper::rt::Read for TestHyperIo<T> {
    fn poll_read(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
        mut buf: hyper::rt::ReadBufCursor<'_>,
    ) -> std::task::Poll<Result<(), std::io::Error>> {
        let n = unsafe {
            let mut tbuf = tokio::io::ReadBuf::uninit(buf.as_mut());
            match std::pin::Pin::new(&mut self.0).poll_read(cx, &mut tbuf) {
                std::task::Poll::Ready(Ok(())) => tbuf.filled().len(),
                std::task::Poll::Ready(Err(e)) => return std::task::Poll::Ready(Err(e)),
                std::task::Poll::Pending => return std::task::Poll::Pending,
            }
        };
        unsafe {
            buf.advance(n);
        }
        std::task::Poll::Ready(Ok(()))
    }
}

impl<T: tokio::io::AsyncWrite + Unpin> hyper::rt::Write for TestHyperIo<T> {
    fn poll_write(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
        buf: &[u8],
    ) -> std::task::Poll<Result<usize, std::io::Error>> {
        std::pin::Pin::new(&mut self.0).poll_write(cx, buf)
    }

    fn poll_flush(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<Result<(), std::io::Error>> {
        std::pin::Pin::new(&mut self.0).poll_flush(cx)
    }

    fn poll_shutdown(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<Result<(), std::io::Error>> {
        std::pin::Pin::new(&mut self.0).poll_shutdown(cx)
    }
}

async fn spawn_ws_echo_server() -> (SocketAddr, Arc<AtomicUsize>, tokio::task::JoinHandle<()>) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let conn_count = Arc::new(AtomicUsize::new(0));
    let conn_count_clone = Arc::clone(&conn_count);

    let handle = tokio::spawn(async move {
        while let Ok((tcp, _)) = listener.accept().await {
            let counter = Arc::clone(&conn_count_clone);
            tokio::spawn(async move {
                let Ok(mut ws) = tokio_tungstenite::accept_async(tcp).await else {
                    return;
                };
                counter.fetch_add(1, Ordering::SeqCst);
                while let Some(Ok(msg)) = ws.next().await {
                    match msg {
                        Message::Text(_) | Message::Binary(_) => {
                            if ws.send(msg).await.is_err() {
                                break;
                            }
                        }
                        Message::Ping(p) => {
                            if ws.send(Message::Pong(p)).await.is_err() {
                                break;
                            }
                        }
                        Message::Close(_) => {
                            let _ = ws.close(None).await;
                            break;
                        }
                        _ => {}
                    }
                }
            });
        }
    });

    (addr, conn_count, handle)
}

#[tokio::test]
async fn ws_scaling_keepalive_and_frame_rtt_histograms() {
    let (addr, conn_count, server) = spawn_ws_echo_server().await;

    let mut records = HashMap::new();
    records.insert(
        "ws.loadbench.test".to_owned(),
        vec![IpAddr::V4(Ipv4Addr::LOCALHOST)],
    );
    let dns = Arc::new(DnsResolver::with_static_records(DnsMode::Cache, records));

    let op_policy = OperatorPolicy {
        allow_hosts: Some(vec!["ws.loadbench.test".to_owned()]),
        max_rps: Some(100),
        max_in_flight: Some(16),
        max_hook_operations: None,
        cidrs: CidrPermissions {
            allow_loopback: true,
            allow_loopback_ports: vec![addr.port()],
            allow_private_cidrs: false,
            allow_metadata: false,
            allow_proxy_env: false,
        },
        max_duration: None,
        ..Default::default()
    };
    let effective = op_policy.intersect(&SafetyConfig::default());
    let connector = ProtocolConnector::new(
        dns,
        &effective,
        TransportTimeouts::default(),
        &TlsOptions::default(),
    )
    .unwrap();

    let uri: Uri = format!("ws://ws.loadbench.test:{}/chat", addr.port())
        .parse()
        .unwrap();
    let mut cfg = WsConfig::new(uri);
    cfg.connections = 4;
    cfg.frames_per_connection = 5;
    cfg.ping_interval = Some(Duration::from_millis(15));
    cfg.send_interval = Some(Duration::from_millis(10));

    let summary = run_ws_scenario(&connector, &cfg).await.unwrap();
    assert_eq!(summary.connections_established, 4);
    assert_eq!(summary.connections_failed, 0);
    assert_eq!(summary.frames_sent, 20);
    assert_eq!(summary.frames_received, 20);
    assert!(summary.pings_sent >= 4, "expected keepalive pings to fire");
    assert!(
        summary.pongs_received >= 4,
        "expected keepalive pongs to be received"
    );
    assert_eq!(summary.frame_rtt_u64.len(), 20);
    assert_eq!(summary.aggregator.run_total().len(), 20);
    assert!(summary.ping_rtt_u64.len() >= 4);
    assert_eq!(conn_count.load(Ordering::SeqCst), 4);

    server.abort();
}

#[tokio::test]
async fn wss_tls_pinning_works_with_rustls_ring() {
    install_rustls_ring_provider();
    let key = KeyPair::generate().unwrap();
    let params = CertificateParams::new(vec!["wss.loadbench.test".to_owned()]).unwrap();
    let cert = params.self_signed(&key).unwrap();
    let cert_pem = cert.pem().into_bytes();
    let key_pem = key.serialize_pem().into_bytes();

    let server_certs: Vec<CertificateDer<'static>> = CertificateDer::pem_slice_iter(&cert_pem)
        .map(|c| c.unwrap())
        .collect();
    let server_key = PrivateKeyDer::from_pem_slice(&key_pem).unwrap();
    let server_cfg = Arc::new(
        ServerConfig::builder_with_provider(loadbench_core::transport::rustls_ring_provider())
            .with_safe_default_protocol_versions()
            .expect("tls protocol versions")
            .with_no_client_auth()
            .with_single_cert(server_certs, server_key)
            .unwrap(),
    );
    let acceptor = TlsAcceptor::from(server_cfg);

    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let server = tokio::spawn(async move {
        if let Ok((tcp, _)) = listener.accept().await
            && let Ok(tls) = acceptor.accept(tcp).await
            && let Ok(mut ws) = tokio_tungstenite::accept_async(tls).await
        {
            while let Some(Ok(msg)) = ws.next().await {
                if matches!(msg, Message::Text(_) | Message::Binary(_))
                    && ws.send(msg).await.is_err()
                {
                    break;
                }
            }
        }
    });

    let mut records = HashMap::new();
    records.insert(
        "wss.loadbench.test".to_owned(),
        vec![IpAddr::V4(Ipv4Addr::LOCALHOST)],
    );
    let dns = Arc::new(DnsResolver::with_static_records(DnsMode::Cache, records));
    let ssrf = SsrfPolicy {
        allow_hosts: vec!["wss.loadbench.test".to_owned()],
        allow_loopback: Some(vec![addr.port()]),
        ..Default::default()
    };
    let tls_opts = TlsOptions {
        custom_ca_pem: Some(cert_pem),
        ..Default::default()
    };
    let connector =
        ProtocolConnector::with_ssrf_policy(dns, ssrf, TransportTimeouts::default(), &tls_opts)
            .unwrap();

    let uri: Uri = format!("wss://wss.loadbench.test:{}/stream", addr.port())
        .parse()
        .unwrap();
    let (mut conn, handshake) = WsConnection::connect(&connector, &uri, &Default::default(), 0)
        .await
        .unwrap();
    assert!(handshake.tls.is_some());

    conn.send_text("hello-wss").await.unwrap();
    let msg = conn.recv_frame().await.unwrap().unwrap();
    assert_eq!(msg.into_text().unwrap().as_str(), "hello-wss");
    assert_eq!(conn.frame_rtt_shard().len(), 1);

    let _ = conn.close().await;
    server.abort();
}

#[tokio::test]
async fn sse_framer_records_ttfe_inter_event_throughput_and_identity_encoding() {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let saw_identity = Arc::new(AtomicUsize::new(0));
    let saw_identity_clone = Arc::clone(&saw_identity);

    let server = tokio::spawn(async move {
        if let Ok((tcp, _)) = listener.accept().await {
            let saw_id = Arc::clone(&saw_identity_clone);
            let svc =
                hyper::service::service_fn(move |req: hyper::Request<hyper::body::Incoming>| {
                    let saw_id = Arc::clone(&saw_id);
                    async move {
                        if req
                            .headers()
                            .get(ACCEPT_ENCODING)
                            .and_then(|v| v.to_str().ok())
                            == Some("identity")
                        {
                            saw_id.fetch_add(1, Ordering::SeqCst);
                        }

                        let (tx, rx) = mpsc::channel::<Result<Frame<Bytes>, Infallible>>(8);
                        tokio::spawn(async move {
                            tokio::time::sleep(Duration::from_millis(15)).await;
                            // Event 1 + partial Event 2 split across poll_frame boundaries
                            let _ = tx
                                .send(Ok(Frame::data(Bytes::from_static(
                                    b": heartbeat\nid: 1\nevent: token\ndata: hel",
                                ))))
                                .await;
                            tokio::time::sleep(Duration::from_millis(12)).await;
                            let _ = tx
                                .send(Ok(Frame::data(Bytes::from_static(
                                    b"lo\n\nid: 2\ndata: line1\ndata: line2\n\n",
                                ))))
                                .await;
                            tokio::time::sleep(Duration::from_millis(12)).await;
                            let _ = tx
                                .send(Ok(Frame::data(Bytes::from_static(
                                    b"id: 3\nretry: 2500\ndata: done\n\n",
                                ))))
                                .await;
                        });

                        let stream = tokio_stream_wrapper(rx);
                        let resp = Response::builder()
                            .status(StatusCode::OK)
                            .header("content-type", "text/event-stream")
                            .body(StreamBody::new(stream))
                            .unwrap();
                        Ok::<_, Infallible>(resp)
                    }
                });
            let _ = hyper::server::conn::http1::Builder::new()
                .serve_connection(TestHyperIo(tcp), svc)
                .await;
        }
    });

    let mut records = HashMap::new();
    records.insert(
        "sse.loadbench.test".to_owned(),
        vec![IpAddr::V4(Ipv4Addr::LOCALHOST)],
    );
    let dns = Arc::new(DnsResolver::with_static_records(DnsMode::Cache, records));
    let ssrf = SsrfPolicy {
        allow_hosts: vec!["sse.loadbench.test".to_owned()],
        allow_loopback: Some(vec![addr.port()]),
        ..Default::default()
    };
    let connector = ProtocolConnector::with_ssrf_policy(
        dns,
        ssrf,
        TransportTimeouts::default(),
        &TlsOptions::default(),
    )
    .unwrap();

    let uri: Uri = format!("http://sse.loadbench.test:{}/events", addr.port())
        .parse()
        .unwrap();
    let cfg = SseConfig::new(uri);
    let summary = run_sse_stream(&connector, &cfg, 0).await.unwrap();

    assert_eq!(saw_identity.load(Ordering::SeqCst), 1);
    assert_eq!(summary.status, StatusCode::OK);
    assert!(summary.completed_cleanly);
    assert_eq!(summary.events_total, 3);
    assert!(summary.ttfe.unwrap() >= Duration::from_millis(10));
    assert!(summary.events_per_sec > 0.0);
    assert_eq!(summary.last_event_id, Some(Bytes::from_static(b"3")));

    assert_eq!(summary.ttfe_shard.len(), 1);
    assert_eq!(summary.ttfe_u64.len(), 1);
    assert_eq!(summary.inter_event_shard.len(), 2);
    assert_eq!(summary.inter_event_u64.len(), 2);
    assert_eq!(summary.aggregator.run_total().len(), 3);

    assert_eq!(
        summary.events[0].event.as_deref(),
        Some(b"token".as_slice())
    );
    assert_eq!(summary.events[0].data, Bytes::from_static(b"hello"));
    assert_eq!(summary.events[1].data, Bytes::from_static(b"line1\nline2"));
    assert_eq!(summary.events[2].retry_ms, Some(2500));

    server.abort();
}

#[tokio::test]
async fn ssrf_denies_metadata_and_loopback_without_allowlist_before_dialing() {
    let (addr, conn_count, server) = spawn_ws_echo_server().await;

    let mut records = HashMap::new();
    records.insert(
        "rebind.example.test".to_owned(),
        vec![IpAddr::V4(Ipv4Addr::LOCALHOST)],
    );
    let dns = Arc::new(DnsResolver::with_static_records(DnsMode::Cache, records));

    // Default EffectivePolicy denies loopback, private CIDRs, and metadata.
    let connector = ProtocolConnector::with_ssrf_policy(
        dns,
        SsrfPolicy::default(),
        TransportTimeouts::default(),
        &TlsOptions::default(),
    )
    .unwrap();

    // 1. Metadata IP literal on WS
    let meta_ws: Uri = "ws://169.254.169.254/latest/meta-data".parse().unwrap();
    let err = WsConnection::connect(&connector, &meta_ws, &Default::default(), 0)
        .await
        .err()
        .expect("metadata IP must be denied");
    assert!(matches!(
        err,
        ProtocolError::Ssrf(SsrfError::BlockedIp {
            reason: SsrfBlockReason::MetadataLinkLocal,
            ..
        })
    ));

    // 2. Loopback IP literal on WS without allowlist
    let loopback_ws: Uri = format!("ws://127.0.0.1:{}/ws", addr.port())
        .parse()
        .unwrap();
    let err = WsConnection::connect(&connector, &loopback_ws, &Default::default(), 0)
        .await
        .err()
        .expect("loopback without allowlist must be denied");
    assert!(matches!(
        err,
        ProtocolError::Ssrf(SsrfError::BlockedIp {
            reason: SsrfBlockReason::Loopback,
            ..
        })
    ));

    // 3. Hostname resolving to 127.0.0.1 via DNS
    let rebind_ws: Uri = format!("ws://rebind.example.test:{}/ws", addr.port())
        .parse()
        .unwrap();
    let err = WsConnection::connect(&connector, &rebind_ws, &Default::default(), 0)
        .await
        .err()
        .expect("DNS resolving to loopback must be denied");
    assert!(matches!(
        err,
        ProtocolError::Ssrf(SsrfError::BlockedIp {
            reason: SsrfBlockReason::Loopback,
            ..
        })
    ));

    // 4. Metadata & loopback on SSE
    let meta_sse: Uri = "http://169.254.169.254/events".parse().unwrap();
    let err = run_sse_stream(&connector, &SseConfig::new(meta_sse), 0)
        .await
        .unwrap_err();
    assert!(matches!(
        err,
        ProtocolError::Ssrf(SsrfError::BlockedIp {
            reason: SsrfBlockReason::MetadataLinkLocal,
            ..
        })
    ));

    let loopback_sse: Uri = format!("http://127.0.0.1:{}/events", addr.port())
        .parse()
        .unwrap();
    let err = run_sse_stream(&connector, &SseConfig::new(loopback_sse), 0)
        .await
        .unwrap_err();
    assert!(matches!(
        err,
        ProtocolError::Ssrf(SsrfError::BlockedIp {
            reason: SsrfBlockReason::Loopback,
            ..
        })
    ));

    // Mock server must never have received a single connection.
    assert_eq!(conn_count.load(Ordering::SeqCst), 0);
    server.abort();
}

#[tokio::test]
async fn operator_policy_enforces_allow_hosts_and_max_rps_for_protocols() {
    let (addr, _conn_count, server) = spawn_ws_echo_server().await;
    let dns = Arc::new(DnsResolver::with_static_records(
        DnsMode::Cache,
        HashMap::new(),
    ));
    let op_policy = OperatorPolicy {
        allow_hosts: Some(vec!["allowed.example.test".to_owned()]),
        max_rps: Some(1),
        max_in_flight: Some(4),
        max_hook_operations: None,
        cidrs: CidrPermissions {
            allow_loopback: true,
            allow_loopback_ports: vec![addr.port()],
            ..Default::default()
        },
        max_duration: None,
        ..Default::default()
    };
    let effective = op_policy.intersect(&SafetyConfig::default());
    let connector = ProtocolConnector::new(
        dns,
        &effective,
        TransportTimeouts::default(),
        &TlsOptions::default(),
    )
    .unwrap();

    // Disallowed host rejected before dialing
    let disallowed: Uri = format!("ws://127.0.0.1:{}/ws", addr.port())
        .parse()
        .unwrap();
    let err = WsConnection::connect(&connector, &disallowed, &Default::default(), 0)
        .await
        .err()
        .expect("unlisted host must be denied");
    assert!(matches!(
        err,
        ProtocolError::Ssrf(SsrfError::HostNotAllowed { .. })
    ));

    // max_rps=1 permits 1st dial attempt and sheds 2nd immediately
    let allowed: Uri = "http://allowed.example.test/events".parse().unwrap();
    let _ = connector
        .dial_pinned(&allowed, ("http", "https"), 0, true)
        .await;
    let second = connector
        .dial_pinned(&allowed, ("http", "https"), 0, true)
        .await;
    assert!(matches!(second, Err(ProtocolError::PolicyThrottled(_))));

    server.abort();
}

#[test]
fn sse_framer_zero_copy_handles_crlf_and_comments() {
    let mut framer = SseFramer::new();
    let t0 = std::time::Instant::now();
    let events = framer.push_chunk(
        Bytes::from_static(b": comment\r\nevent: update\r\ndata: {\"ok\":true}\r\n\r\n"),
        t0,
    );
    assert_eq!(events.len(), 1);
    assert_eq!(events[0].event.as_deref(), Some(b"update".as_slice()));
    assert_eq!(events[0].data, Bytes::from_static(b"{\"ok\":true}"));
    assert_eq!(events[0].arrival, t0);
}

fn tokio_stream_wrapper<T: Send + 'static>(
    mut rx: mpsc::Receiver<T>,
) -> impl futures_util::Stream<Item = T> + Send + 'static {
    async_stream_poll(move |cx| rx.poll_recv(cx))
}

fn async_stream_poll<T, F>(f: F) -> impl futures_util::Stream<Item = T>
where
    F: FnMut(&mut std::task::Context<'_>) -> std::task::Poll<Option<T>> + Unpin,
{
    struct PollStream<F>(F);
    impl<T, F> futures_util::Stream for PollStream<F>
    where
        F: FnMut(&mut std::task::Context<'_>) -> std::task::Poll<Option<T>> + Unpin,
    {
        type Item = T;
        fn poll_next(
            mut self: std::pin::Pin<&mut Self>,
            cx: &mut std::task::Context<'_>,
        ) -> std::task::Poll<Option<Self::Item>> {
            (self.0)(cx)
        }
    }
    PollStream(f)
}

#[tokio::test]
async fn sse_stream_caps_retained_events_and_bytes_while_counting_totals() {
    // 1. Event count cap (> MAX_RETAINED_SSE_EVENTS)
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let total_events = MAX_RETAINED_SSE_EVENTS + 150;
    let srv = tokio::spawn(async move {
        while let Ok((mut sock, _)) = listener.accept().await {
            tokio::spawn(async move {
                use tokio::io::AsyncWriteExt;
                let mut req_buf = [0u8; 2048];
                let _ = tokio::io::AsyncReadExt::read(&mut sock, &mut req_buf).await;
                let head = "HTTP/1.1 200 OK\r\nContent-Type: text/event-stream\r\n\r\n";
                let _ = sock.write_all(head.as_bytes()).await;
                let mut payload = String::new();
                for i in 0..total_events {
                    use std::fmt::Write;
                    let _ = write!(payload, "data: {{\"n\":{i}}}\n\n");
                }
                let _ = sock.write_all(payload.as_bytes()).await;
                let _ = sock.shutdown().await;
            });
        }
    });

    let dns = Arc::new(DnsResolver::new(DnsMode::Cache).unwrap());
    let policy = OperatorPolicy::from_cli(&OperatorCliOverrides {
        allow_loopback: Some(true),
        ..Default::default()
    })
    .intersect(&Default::default());
    let connector = ProtocolConnector::new(
        dns,
        &policy,
        TransportTimeouts::default(),
        &TlsOptions::default(),
    )
    .unwrap();
    let mut cfg = SseConfig::new(format!("http://{addr}/stream").parse().unwrap());
    cfg.collect_events = true;
    let summary = run_sse_stream(&connector, &cfg, 0).await.unwrap();
    assert_eq!(summary.events_total, total_events as u64);
    assert_eq!(summary.events.len(), MAX_RETAINED_SSE_EVENTS);
    assert!(summary.ttfe.is_some());
    assert_eq!(summary.inter_event_u64.len(), (total_events - 1) as u64);
    srv.abort();

    // 2. Byte cap (> MAX_RETAINED_SSE_BYTES)
    let listener2 = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr2 = listener2.local_addr().unwrap();
    let srv2 = tokio::spawn(async move {
        while let Ok((mut sock, _)) = listener2.accept().await {
            tokio::spawn(async move {
                use tokio::io::AsyncWriteExt;
                let mut req_buf = [0u8; 2048];
                let _ = tokio::io::AsyncReadExt::read(&mut sock, &mut req_buf).await;
                let head = "HTTP/1.1 200 OK\r\nContent-Type: text/event-stream\r\n\r\n";
                let _ = sock.write_all(head.as_bytes()).await;
                let big_chunk = "x".repeat(1024 * 1024);
                for _ in 0..18 {
                    let frame = format!("data: {big_chunk}\n\n");
                    let _ = sock.write_all(frame.as_bytes()).await;
                }
                let _ = sock.shutdown().await;
            });
        }
    });
    let mut cfg2 = SseConfig::new(format!("http://{addr2}/big").parse().unwrap());
    cfg2.collect_events = true;
    let summary2 = run_sse_stream(&connector, &cfg2, 0).await.unwrap();
    assert_eq!(summary2.events_total, 18);
    let retained_bytes: usize = summary2.events.iter().map(|e| e.data.len()).sum();
    assert!(retained_bytes <= MAX_RETAINED_SSE_BYTES);
    assert_eq!(summary2.events.len(), 16);
    srv2.abort();
}

#[tokio::test]
async fn protocol_connector_isolates_tls_sessions_across_ports() {
    use rustls::HandshakeKind;
    use rustls::server::ServerSessionMemoryCache;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    install_rustls_ring_provider();
    let key = KeyPair::generate().unwrap();
    let params = CertificateParams::new(vec!["127.0.0.1".to_owned()]).unwrap();
    let cert = params.self_signed(&key).unwrap();
    let cert_pem = cert.pem().into_bytes();
    let key_pem = key.serialize_pem().into_bytes();

    let server_certs: Vec<CertificateDer<'static>> = CertificateDer::pem_slice_iter(&cert_pem)
        .map(|c| c.unwrap())
        .collect();
    let server_key = PrivateKeyDer::from_pem_slice(&key_pem).unwrap();

    // Shared ticket/session cache across P1 and P2 so any cross-port ticket sent by the client
    // would be accepted and observed as `HandshakeKind::Resumed` on P2.
    let shared_sessions = ServerSessionMemoryCache::new(32);

    let spawn_tls_sse = |label: &'static str| {
        let certs = server_certs.clone();
        let key = server_key.clone_key();
        let cache = Arc::clone(&shared_sessions);
        async move {
            let mut srv_cfg = ServerConfig::builder_with_provider(
                loadbench_core::transport::rustls_ring_provider(),
            )
            .with_safe_default_protocol_versions()
            .expect("tls protocol versions")
            .with_no_client_auth()
            .with_single_cert(certs, key)
            .unwrap();
            srv_cfg.session_storage = cache;
            srv_cfg.alpn_protocols = vec![b"http/1.1".to_vec()];
            let acceptor = TlsAcceptor::from(Arc::new(srv_cfg));
            let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
            let addr = listener.local_addr().unwrap();
            let handshakes: Arc<std::sync::Mutex<Vec<Option<HandshakeKind>>>> =
                Arc::new(std::sync::Mutex::new(Vec::new()));
            let log = Arc::clone(&handshakes);
            let handle = tokio::spawn(async move {
                while let Ok((tcp, _)) = listener.accept().await {
                    let acceptor = acceptor.clone();
                    let log = Arc::clone(&log);
                    tokio::spawn(async move {
                        let Ok(mut tls) = acceptor.accept(tcp).await else {
                            return;
                        };
                        log.lock().unwrap().push(tls.get_ref().1.handshake_kind());
                        let mut buf = [0u8; 2048];
                        let _ = tls.read(&mut buf).await;
                        let body = format!("data: {{\"srv\":\"{label}\"}}\n\n");
                        let resp = format!(
                            "HTTP/1.1 200 OK\r\nContent-Type: text/event-stream\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                            body.len()
                        );
                        let _ = tls.write_all(resp.as_bytes()).await;
                        let _ = tls.shutdown().await;
                    });
                }
            });
            (addr, handshakes, handle)
        }
    };

    let (p1, hs1, h1) = spawn_tls_sse("p1").await;
    let (p2, hs2, h2) = spawn_tls_sse("p2").await;

    let dns = Arc::new(DnsResolver::new(DnsMode::Cache).unwrap());
    let policy = OperatorPolicy::from_cli(&OperatorCliOverrides {
        allow_loopback: Some(true),
        ..Default::default()
    })
    .intersect(&SafetyConfig::default());
    let tls_opts = TlsOptions {
        custom_ca_pem: Some(cert_pem),
        ..Default::default()
    };
    let connector =
        ProtocolConnector::new(dns, &policy, TransportTimeouts::default(), &tls_opts).unwrap();

    // 1. First dial to P1 -> Full
    let cfg1 = SseConfig::new(format!("https://{p1}/s1").parse().unwrap());
    run_sse_stream(&connector, &cfg1, 0).await.unwrap();

    // 2. Dial to P2 on same host (127.0.0.1) via the SAME ProtocolConnector -> MUST be Full, NOT Resumed
    let cfg2 = SseConfig::new(format!("https://{p2}/s2").parse().unwrap());
    run_sse_stream(&connector, &cfg2, 0).await.unwrap();

    // 3. Second dial to P1 -> same origin/port resumes cleanly
    run_sse_stream(&connector, &cfg1, 0).await.unwrap();

    assert_eq!(
        *hs1.lock().unwrap(),
        vec![Some(HandshakeKind::Full), Some(HandshakeKind::Resumed)]
    );
    assert_eq!(*hs2.lock().unwrap(), vec![Some(HandshakeKind::Full)]);

    h1.abort();
    h2.abort();
}

#[tokio::test]
async fn ssrf_none_with_allow_hosts_blocks_loopback_private_and_metadata_on_protocol_connector() {
    use loadbench_core::config::{EnvOptions, ProcessEnv, validate_str_with_env};
    use loadbench_core::engine::ScenarioRunner;
    use loadbench_core::safety::Redactor;
    use loadbench_core::transport::TransportConfig;

    let (ws_addr, conn_count, ws_srv) = spawn_ws_echo_server().await;
    let port = ws_addr.port();
    let dns = Arc::new(DnsResolver::with_static_records(
        DnsMode::Cache,
        HashMap::from([
            (
                "ws-loopback.test".to_string(),
                vec![IpAddr::V4(Ipv4Addr::new(127, 0, 0, 1))],
            ),
            (
                "ws-private.test".to_string(),
                vec![IpAddr::V4(Ipv4Addr::new(192, 168, 1, 1))],
            ),
            (
                "ws-meta.test".to_string(),
                vec![IpAddr::V4(Ipv4Addr::new(169, 254, 169, 254))],
            ),
        ]),
    ));

    // Part A: ScenarioRunner with ssrf_policy: None, OperatorPolicy::default(), and explicit allow_hosts.
    let runner_cases = [
        ("ws", format!("ws://{ws_addr}"), "127.0.0.1", "loopback"),
        (
            "ws",
            format!("ws://ws-loopback.test:{port}"),
            "ws-loopback.test",
            "loopback",
        ),
        ("ws", "ws://10.0.0.1".to_string(), "10.0.0.1", "private"),
        (
            "ws",
            "ws://ws-private.test".to_string(),
            "ws-private.test",
            "private",
        ),
        (
            "ws",
            "ws://169.254.169.254".to_string(),
            "169.254.169.254",
            "metadata",
        ),
        (
            "ws",
            "ws://ws-meta.test".to_string(),
            "ws-meta.test",
            "metadata",
        ),
        ("sse", format!("http://{ws_addr}"), "127.0.0.1", "loopback"),
        ("sse", "http://10.0.0.1".to_string(), "10.0.0.1", "private"),
        (
            "sse",
            "http://169.254.169.254".to_string(),
            "169.254.169.254",
            "metadata",
        ),
    ];

    for (kind, target_url, allow_host, expected_reason) in runner_cases {
        let step_yaml = if kind == "ws" {
            "ws:\n          path: \"/chat\""
        } else {
            "sse:\n          path: \"/events\""
        };
        let yaml = format!(
            r#"
version: "1"
kind: "{kind}"
target: "{target_url}"
safety:
  allow_hosts: ["{allow_host}"]
phases:
  - name: "p1"
    executor: "constant-vus"
    vus: 1
    duration: "50ms"
scenarios:
  - name: "s"
    steps:
      - {step_yaml}
"#
        );
        let spec = validate_str_with_env(&yaml, &ProcessEnv, EnvOptions::default())
            .unwrap()
            .spec
            .unwrap();
        let eff = OperatorPolicy::default().intersect(&spec.safety);
        let runner = ScenarioRunner::new(
            spec,
            eff,
            None,
            Redactor::new(),
            TransportConfig::default(),
            Arc::clone(&dns),
            8,
        )
        .await
        .expect("runner constructs; CIDR check fires at protocol dial");

        let smoke = runner.run_smoke().await.expect("smoke runs");
        assert!(
            !smoke.passed,
            "{kind} target {target_url} must be blocked when OperatorPolicy denies {expected_reason}"
        );
        let err_msg = smoke.steps[0].error.as_deref().unwrap_or("");
        assert!(
            err_msg.contains("SSRF policy blocked"),
            "expected SSRF block for {kind} {target_url}, got: {err_msg}"
        );
        assert!(
            err_msg.to_ascii_lowercase().contains(expected_reason),
            "expected reason '{expected_reason}' for {kind} {target_url}, got: {err_msg}"
        );
    }

    // Part B: Direct ProtocolConnector::new with OperatorPolicy::default() + allow_hosts.
    let direct_policy = OperatorPolicy::default().intersect(&SafetyConfig {
        allow_hosts: vec![
            "127.0.0.1".to_string(),
            "10.0.0.1".to_string(),
            "169.254.169.254".to_string(),
        ],
        ..SafetyConfig::default()
    });
    let connector = Arc::new(
        ProtocolConnector::new(
            Arc::clone(&dns),
            &direct_policy,
            TransportTimeouts::default(),
            &TlsOptions::default(),
        )
        .unwrap(),
    );

    for (ws_url, expected_reason) in [
        (format!("ws://{ws_addr}/chat"), SsrfBlockReason::Loopback),
        (
            "ws://10.0.0.1/chat".to_string(),
            SsrfBlockReason::PrivateCidr,
        ),
        (
            "ws://169.254.169.254/chat".to_string(),
            SsrfBlockReason::MetadataLinkLocal,
        ),
    ] {
        let ws_uri: Uri = ws_url.parse().unwrap();
        let headers = http::HeaderMap::new();
        let err = match WsConnection::connect(&connector, &ws_uri, &headers, 0).await {
            Ok(_) => panic!("expected SSRF block for {ws_url}"),
            Err(e) => e,
        };
        assert!(
            matches!(err, ProtocolError::Ssrf(SsrfError::BlockedIp { reason, .. }) if reason == expected_reason),
            "unexpected WS error for {ws_url}: {err:?}"
        );
    }

    for (sse_url, expected_reason) in [
        (
            format!("http://{ws_addr}/events"),
            SsrfBlockReason::Loopback,
        ),
        (
            "http://10.0.0.1/events".to_string(),
            SsrfBlockReason::PrivateCidr,
        ),
        (
            "http://169.254.169.254/events".to_string(),
            SsrfBlockReason::MetadataLinkLocal,
        ),
    ] {
        let cfg = SseConfig::new(sse_url.parse().unwrap());
        let err = run_sse_stream(&connector, &cfg, 0).await.unwrap_err();
        assert!(
            matches!(err, ProtocolError::Ssrf(SsrfError::BlockedIp { reason, .. }) if reason == expected_reason),
            "unexpected SSE error for {sse_url}: {err:?}"
        );
    }

    assert_eq!(conn_count.load(Ordering::SeqCst), 0);
    ws_srv.abort();
}

#[tokio::test]
async fn post_json_strips_userinfo_from_host_header_on_ipv4_and_ipv6() {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    async fn spawn_capture_server(
        bind_addr: &str,
    ) -> (
        SocketAddr,
        Arc<tokio::sync::Mutex<Option<String>>>,
        tokio::task::JoinHandle<()>,
    ) {
        let listener = TcpListener::bind(bind_addr).await.unwrap();
        let addr = listener.local_addr().unwrap();
        let captured = Arc::new(tokio::sync::Mutex::new(None));
        let cap_clone = Arc::clone(&captured);
        let handle = tokio::spawn(async move {
            if let Ok((mut sock, _)) = listener.accept().await {
                let mut buf = vec![0u8; 4096];
                let mut total = 0usize;
                loop {
                    let n = sock.read(&mut buf[total..]).await.unwrap_or(0);
                    if n == 0 {
                        break;
                    }
                    total += n;
                    if buf[..total].windows(4).any(|w| w == b"\r\n\r\n") {
                        break;
                    }
                }
                let raw = String::from_utf8_lossy(&buf[..total]).to_string();
                *cap_clone.lock().await = Some(raw);
                let body = r#"{"ok":true}"#;
                let resp = format!(
                    "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                    body.len()
                );
                let _ = sock.write_all(resp.as_bytes()).await;
                let _ = sock.shutdown().await;
            }
        });
        (addr, captured, handle)
    }

    let dns = Arc::new(DnsResolver::new(DnsMode::Cache).unwrap());
    let policy = OperatorPolicy::from_cli(&OperatorCliOverrides {
        allow_loopback: Some(true),
        ..Default::default()
    })
    .intersect(&SafetyConfig::default());
    let connector = ProtocolConnector::new(
        dns,
        &policy,
        TransportTimeouts::default(),
        &TlsOptions::default(),
    )
    .unwrap();

    // 1. IPv4 with userinfo@ and @ in query
    let (v4_addr, v4_captured, v4_srv) = spawn_capture_server("127.0.0.1:0").await;
    let v4_uri: Uri = format!(
        "http://user:secret_pw@127.0.0.1:{}/graphql?email=a@b.com",
        v4_addr.port()
    )
    .parse()
    .unwrap();
    let (status, _) = connector
        .post_json(
            &v4_uri,
            http::HeaderMap::new(),
            &serde_json::json!({"q": 1}),
            4096,
        )
        .await
        .expect("v4 post_json");
    assert_eq!(status, StatusCode::OK);
    let raw_v4 = v4_captured.lock().await.clone().expect("v4 captured req");
    let raw_v4_lower = raw_v4.to_ascii_lowercase();
    assert!(
        raw_v4.starts_with("POST /graphql?email=a@b.com HTTP/1.1\r\n"),
        "unexpected request line: {raw_v4}"
    );
    assert!(
        raw_v4_lower.contains(&format!("host: 127.0.0.1:{}\r\n", v4_addr.port())),
        "expected clean Host header without userinfo, got: {raw_v4}"
    );
    assert!(
        !raw_v4.contains("user") && !raw_v4.contains("secret_pw"),
        "{raw_v4}"
    );
    v4_srv.abort();

    // 2. IPv6 [::1] with userinfo@ (if IPv6 loopback is available)
    if let Ok(listener) = TcpListener::bind("[::1]:0").await {
        drop(listener);
        let (v6_addr, v6_captured, v6_srv) = spawn_capture_server("[::1]:0").await;
        let v6_uri: Uri = format!("http://user:secret_pw@[::1]:{}/graphql", v6_addr.port())
            .parse()
            .unwrap();
        let (status, _) = connector
            .post_json(
                &v6_uri,
                http::HeaderMap::new(),
                &serde_json::json!({"q": 2}),
                4096,
            )
            .await
            .expect("v6 post_json");
        assert_eq!(status, StatusCode::OK);
        let raw_v6 = v6_captured.lock().await.clone().expect("v6 captured req");
        let raw_v6_lower = raw_v6.to_ascii_lowercase();
        assert!(
            raw_v6_lower.contains(&format!("host: [::1]:{}\r\n", v6_addr.port())),
            "expected IPv6 Host header with brackets and no userinfo, got: {raw_v6}"
        );
        assert!(
            !raw_v6.contains("user") && !raw_v6.contains("secret_pw"),
            "{raw_v6}"
        );
        v6_srv.abort();
    }
}

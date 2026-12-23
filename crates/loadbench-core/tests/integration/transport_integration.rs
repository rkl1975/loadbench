use std::collections::HashMap;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::{Duration, Instant};

use bytes::Bytes;
use http::{HeaderMap, Method, StatusCode, Uri};
use loadbench_core::transport::{
    DnsMode, DnsResolver, HttpProtocol, MultipartForm, PoolMode, RequestBody, ShutdownController,
    TimeoutPhase, TlsOptions, TransportConfig, TransportError, TransportPool, TransportRequest,
    TransportTimeouts, VuCookieJar, install_rustls_ring_provider,
};
use rcgen::{BasicConstraints, CertificateParams, IsCa, KeyPair};
use rustls::pki_types::pem::PemObject;
use rustls::pki_types::{CertificateDer, PrivateKeyDer};
use rustls::server::WebPkiClientVerifier;
use rustls::{RootCertStore, ServerConfig};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;
use tokio_rustls::TlsAcceptor;

struct TestPki {
    ca_pem: Vec<u8>,
    server_cert_pem: Vec<u8>,
    server_key_pem: Vec<u8>,
    client_cert_pem: Vec<u8>,
    client_key_pem: Vec<u8>,
}

fn generate_test_pki(server_dns_name: &str) -> TestPki {
    let ca_key = KeyPair::generate().unwrap();
    let mut ca_params = CertificateParams::new(Vec::new()).unwrap();
    ca_params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
    let ca_cert = ca_params.self_signed(&ca_key).unwrap();
    let ca_issuer = rcgen::Issuer::new(ca_params, &ca_key);

    let server_key = KeyPair::generate().unwrap();
    let server_params = CertificateParams::new(vec![server_dns_name.to_owned()]).unwrap();
    let server_cert = server_params.signed_by(&server_key, &ca_issuer).unwrap();

    let client_key = KeyPair::generate().unwrap();
    let client_params = CertificateParams::new(vec!["loadbench-client".to_owned()]).unwrap();
    let client_cert = client_params.signed_by(&client_key, &ca_issuer).unwrap();

    TestPki {
        ca_pem: ca_cert.pem().into_bytes(),
        server_cert_pem: server_cert.pem().into_bytes(),
        server_key_pem: server_key.serialize_pem().into_bytes(),
        client_cert_pem: client_cert.pem().into_bytes(),
        client_key_pem: client_key.serialize_pem().into_bytes(),
    }
}

fn build_mtls_server_config(pki: &TestPki, alpn: Vec<Vec<u8>>) -> Arc<ServerConfig> {
    install_rustls_ring_provider();
    let mut ca_roots = RootCertStore::empty();
    for cert in CertificateDer::pem_slice_iter(&pki.ca_pem) {
        ca_roots.add(cert.unwrap()).unwrap();
    }
    let client_verifier = WebPkiClientVerifier::builder_with_provider(
        Arc::new(ca_roots),
        loadbench_core::transport::rustls_ring_provider(),
    )
    .build()
    .unwrap();

    let server_certs: Vec<CertificateDer<'static>> =
        CertificateDer::pem_slice_iter(&pki.server_cert_pem)
            .map(|c| c.unwrap())
            .collect();
    let server_key = PrivateKeyDer::from_pem_slice(&pki.server_key_pem).unwrap();

    let mut cfg =
        ServerConfig::builder_with_provider(loadbench_core::transport::rustls_ring_provider())
            .with_safe_default_protocol_versions()
            .expect("tls protocol versions")
            .with_client_cert_verifier(client_verifier)
            .with_single_cert(server_certs, server_key)
            .unwrap();
    cfg.alpn_protocols = alpn;
    Arc::new(cfg)
}

async fn spawn_http1_mtls_server(
    pki: &TestPki,
) -> (SocketAddr, Arc<AtomicUsize>, tokio::task::JoinHandle<()>) {
    let server_cfg = build_mtls_server_config(pki, vec![b"http/1.1".to_vec()]);
    let acceptor = TlsAcceptor::from(server_cfg);
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let conn_count = Arc::new(AtomicUsize::new(0));
    let conn_count_clone = Arc::clone(&conn_count);

    let handle = tokio::spawn(async move {
        while let Ok((tcp, _)) = listener.accept().await {
            let acceptor = acceptor.clone();
            let counter = Arc::clone(&conn_count_clone);
            tokio::spawn(async move {
                let Ok(mut tls) = acceptor.accept(tcp).await else {
                    return;
                };
                counter.fetch_add(1, Ordering::SeqCst);
                let mut buf = [0u8; 8192];
                while let Ok(n) = tls.read(&mut buf).await {
                    if n == 0 {
                        break;
                    }
                    let req_text = String::from_utf8_lossy(&buf[..n]);
                    let resp = if req_text.starts_with("GET /login ") {
                        "HTTP/1.1 200 OK\r\nSet-Cookie: sid=abc123; Path=/\r\nContent-Length: 2\r\n\r\nok"
                    } else if req_text.contains("Cookie: sid=abc123")
                        || req_text.contains("cookie: sid=abc123")
                    {
                        "HTTP/1.1 200 OK\r\nContent-Length: 9\r\n\r\nauthed-ok"
                    } else {
                        "HTTP/1.1 200 OK\r\nContent-Length: 5\r\n\r\nhello"
                    };
                    if tls.write_all(resp.as_bytes()).await.is_err() {
                        break;
                    }
                }
            });
        }
    });

    (addr, conn_count, handle)
}

#[tokio::test]
async fn mtls_sequential_requests_record_cold_then_reused_and_cookies() {
    let pki = generate_test_pki("mock.loadbench.test");
    let (addr, conn_count, server_handle) = spawn_http1_mtls_server(&pki).await;

    let mut records = HashMap::new();
    records.insert(
        "mock.loadbench.test".to_owned(),
        vec![IpAddr::V4(Ipv4Addr::LOCALHOST)],
    );
    let dns = Arc::new(DnsResolver::with_static_records(DnsMode::Cache, records));
    let shutdown = ShutdownController::new();
    let cfg = TransportConfig {
        pool_mode: PoolMode::PerVu,
        timeouts: TransportTimeouts::default(),
        local_ips: vec![IpAddr::V4(Ipv4Addr::LOCALHOST)],
        tls: TlsOptions {
            custom_ca_pem: Some(pki.ca_pem.clone()),
            client_cert_pem: Some(pki.client_cert_pem.clone()),
            client_key_pem: Some(pki.client_key_pem.clone()),
            alpn_protocols: None,
        },
    };
    let pool = TransportPool::new(cfg, dns, shutdown).unwrap();
    let cookies = VuCookieJar::new();

    // Request 1: cold handshake, sets cookie
    let req1 = TransportRequest {
        method: Method::GET,
        uri: format!("https://mock.loadbench.test:{}/login", addr.port())
            .parse::<Uri>()
            .unwrap(),
        headers: HeaderMap::new(),
        body: RequestBody::Empty,
    };
    let resp1 = pool.execute(0, 0, req1, Some(&cookies)).await.unwrap();
    assert_eq!(resp1.status, StatusCode::OK);
    assert_eq!(resp1.body, Bytes::from_static(b"ok"));
    assert!(!resp1.conn_reused);
    assert_eq!(resp1.protocol, HttpProtocol::Http1);
    assert!(resp1.handshake.dns.is_some());
    assert!(resp1.handshake.tcp.is_some());
    assert!(resp1.handshake.tls.is_some());

    // Request 2: warm connection reuse, sends cookie, zero cold-handshake samples
    let req2 = TransportRequest {
        method: Method::GET,
        uri: format!("https://mock.loadbench.test:{}/me", addr.port())
            .parse::<Uri>()
            .unwrap(),
        headers: HeaderMap::new(),
        body: RequestBody::Empty,
    };
    let resp2 = pool.execute(0, 0, req2, Some(&cookies)).await.unwrap();
    assert_eq!(resp2.status, StatusCode::OK);
    assert_eq!(resp2.body, Bytes::from_static(b"authed-ok"));
    assert!(resp2.conn_reused);
    assert_eq!(resp2.handshake.dns, None);
    assert_eq!(resp2.handshake.tcp, None);
    assert_eq!(resp2.handshake.tls, None);
    assert_eq!(conn_count.load(Ordering::SeqCst), 1);

    server_handle.abort();
}

#[tokio::test]
async fn dns_modes_cache_round_robin_and_per_vu() {
    let ip1 = IpAddr::V4(Ipv4Addr::new(10, 0, 0, 1));
    let ip2 = IpAddr::V4(Ipv4Addr::new(10, 0, 0, 2));
    let mut records = HashMap::new();
    records.insert("svc.internal".to_owned(), vec![ip1, ip2]);

    let cache = DnsResolver::with_static_records(DnsMode::Cache, records.clone());
    assert_eq!(cache.resolve("svc.internal", 0).await.unwrap().ip, ip1);
    assert_eq!(cache.resolve("svc.internal", 1).await.unwrap().ip, ip1);

    let rr = DnsResolver::with_static_records(DnsMode::RoundRobin, records.clone());
    assert_eq!(rr.resolve("svc.internal", 0).await.unwrap().ip, ip1);
    assert_eq!(rr.resolve("svc.internal", 0).await.unwrap().ip, ip2);
    assert_eq!(rr.resolve("svc.internal", 0).await.unwrap().ip, ip1);

    let per_vu = DnsResolver::with_static_records(DnsMode::PerVu, records);
    assert_eq!(per_vu.resolve("svc.internal", 0).await.unwrap().ip, ip1);
    assert_eq!(per_vu.resolve("svc.internal", 1).await.unwrap().ip, ip2);
    assert_eq!(per_vu.resolve("svc.internal", 0).await.unwrap().ip, ip1);
}

#[tokio::test]
async fn multipart_body_and_local_ip_binding_arrive_intact() {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();

    let captured = Arc::new(tokio::sync::Mutex::new(Vec::<u8>::new()));
    let captured_clone = Arc::clone(&captured);
    let server = tokio::spawn(async move {
        if let Ok((mut stream, _)) = listener.accept().await {
            let mut buf = vec![0u8; 4096];
            let n = stream.read(&mut buf).await.unwrap();
            *captured_clone.lock().await = buf[..n].to_vec();
            let _ = stream
                .write_all(b"HTTP/1.1 201 Created\r\nContent-Length: 2\r\n\r\nok")
                .await;
        }
    });

    let dns = Arc::new(DnsResolver::with_static_records(
        DnsMode::Cache,
        HashMap::new(),
    ));
    let shutdown = ShutdownController::new();
    let cfg = TransportConfig {
        pool_mode: PoolMode::PerVu,
        timeouts: TransportTimeouts::default(),
        local_ips: vec![IpAddr::V4(Ipv4Addr::LOCALHOST)],
        tls: TlsOptions::default(),
    };
    let pool = TransportPool::new(cfg, dns, shutdown).unwrap();

    let form = MultipartForm::new("lb-boundary-123")
        .text("field1", "val1")
        .file(
            "upload",
            "hello.txt",
            Some("text/plain".to_owned()),
            "file-contents-xyz",
        );

    let req = TransportRequest {
        method: Method::POST,
        uri: format!("http://127.0.0.1:{}/upload", addr.port())
            .parse::<Uri>()
            .unwrap(),
        headers: HeaderMap::new(),
        body: RequestBody::Multipart(form),
    };
    let resp = pool.execute(0, 0, req, None).await.unwrap();
    assert_eq!(resp.status, StatusCode::CREATED);

    let raw = String::from_utf8_lossy(&captured.lock().await).to_string();
    assert!(raw.contains("multipart/form-data; boundary=lb-boundary-123"));
    assert!(raw.contains("name=\"field1\""));
    assert!(raw.contains("val1"));
    assert!(raw.contains("name=\"upload\"; filename=\"hello.txt\""));
    assert!(raw.contains("file-contents-xyz"));

    server.abort();
}

#[tokio::test]
async fn response_duration_includes_delayed_body_transfer() {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();

    let server = tokio::spawn(async move {
        if let Ok((mut stream, _)) = listener.accept().await {
            let mut buf = [0u8; 1024];
            let _ = stream.read(&mut buf).await;
            stream
                .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 4\r\n\r\n")
                .await
                .unwrap();
            stream.flush().await.unwrap();
            tokio::time::sleep(Duration::from_millis(180)).await;
            stream.write_all(b"done").await.unwrap();
        }
    });

    let dns = Arc::new(DnsResolver::with_static_records(
        DnsMode::Cache,
        HashMap::new(),
    ));
    let pool =
        TransportPool::new(TransportConfig::default(), dns, ShutdownController::new()).unwrap();
    let req = TransportRequest {
        method: Method::GET,
        uri: format!("http://127.0.0.1:{}/trickle", addr.port())
            .parse::<Uri>()
            .unwrap(),
        headers: HeaderMap::new(),
        body: RequestBody::Empty,
    };

    let resp = pool.execute(0, 0, req, None).await.unwrap();
    assert_eq!(resp.body, Bytes::from_static(b"done"));
    assert!(
        resp.duration >= Duration::from_millis(120),
        "duration {:?} stopped at response headers instead of including the delayed body",
        resp.duration
    );

    server.abort();
}

#[tokio::test]
async fn request_timeout_clamps_and_returns_error_timeout() {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();

    let server = tokio::spawn(async move {
        if let Ok((mut stream, _)) = listener.accept().await {
            let mut buf = [0u8; 1024];
            let _ = stream.read(&mut buf).await;
            tokio::time::sleep(Duration::from_millis(500)).await;
        }
    });

    let dns = Arc::new(DnsResolver::with_static_records(
        DnsMode::Cache,
        HashMap::new(),
    ));
    let shutdown = ShutdownController::new();
    let req_timeout = Duration::from_millis(80);
    let cfg = TransportConfig {
        timeouts: TransportTimeouts {
            request: req_timeout,
            ..Default::default()
        },
        ..Default::default()
    };
    let pool = TransportPool::new(cfg, dns, shutdown).unwrap();
    let req = TransportRequest {
        method: Method::GET,
        uri: format!("http://127.0.0.1:{}/slow", addr.port())
            .parse::<Uri>()
            .unwrap(),
        headers: HeaderMap::new(),
        body: RequestBody::Empty,
    };

    let err = pool.execute(0, 0, req, None).await.unwrap_err();
    match &err {
        TransportError::Timeout { phase, elapsed } => {
            assert_eq!(*phase, TimeoutPhase::Request);
            assert!(*elapsed <= req_timeout);
        }
        other => panic!("expected Timeout, got {other:?}"),
    }
    assert!(err.to_string().contains("error=timeout"));

    server.abort();
}

#[tokio::test]
async fn shutdown_mid_flight_increments_interrupted_iterations_and_drains_within_graceful_stop() {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();

    let server = tokio::spawn(async move {
        if let Ok((mut stream, _)) = listener.accept().await {
            let mut buf = [0u8; 1024];
            let _ = stream.read(&mut buf).await;
            tokio::time::sleep(Duration::from_secs(2)).await;
        }
    });

    let dns = Arc::new(DnsResolver::with_static_records(
        DnsMode::Cache,
        HashMap::new(),
    ));
    let shutdown = ShutdownController::new();
    let cfg = TransportConfig::default();
    let pool = Arc::new(TransportPool::new(cfg, dns, Arc::clone(&shutdown)).unwrap());

    let pool_clone = Arc::clone(&pool);
    let req_task = tokio::spawn(async move {
        let req = TransportRequest {
            method: Method::GET,
            uri: format!("http://127.0.0.1:{}/hang", addr.port())
                .parse::<Uri>()
                .unwrap(),
            headers: HeaderMap::new(),
            body: RequestBody::Empty,
        };
        pool_clone.execute(0, 0, req, None).await
    });

    tokio::time::sleep(Duration::from_millis(30)).await;
    let start = Instant::now();
    let graceful_stop = Duration::from_millis(500);
    let drained = shutdown.wait_graceful_stop(graceful_stop).await;
    assert!(drained);
    assert!(start.elapsed() < graceful_stop);

    let res = req_task.await.unwrap();
    assert!(matches!(res, Err(TransportError::Interrupted)));
    assert_eq!(shutdown.interrupted_iterations(), 1);

    server.abort();
}

#[derive(Clone, Copy, Default)]
struct TestTokioExecutor;

impl<F> hyper::rt::Executor<F> for TestTokioExecutor
where
    F: std::future::Future + Send + 'static,
    F::Output: Send + 'static,
{
    fn execute(&self, fut: F) {
        tokio::spawn(fut);
    }
}

struct TestTokioIo<T>(T);

impl<T: tokio::io::AsyncRead + Unpin> hyper::rt::Read for TestTokioIo<T> {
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

impl<T: tokio::io::AsyncWrite + Unpin> hyper::rt::Write for TestTokioIo<T> {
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

#[tokio::test]
async fn h2_alpn_and_pooled_connections_per_host_keying() {
    let pki = generate_test_pki("h2.loadbench.test");
    let server_cfg = build_mtls_server_config(&pki, vec![b"h2".to_vec()]);
    let acceptor = TlsAcceptor::from(server_cfg);
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let conn_count = Arc::new(AtomicUsize::new(0));
    let conn_count_clone = Arc::clone(&conn_count);

    let server_handle = tokio::spawn(async move {
        while let Ok((tcp, _)) = listener.accept().await {
            let acceptor = acceptor.clone();
            let counter = Arc::clone(&conn_count_clone);
            tokio::spawn(async move {
                let Ok(tls) = acceptor.accept(tcp).await else {
                    return;
                };
                counter.fetch_add(1, Ordering::SeqCst);
                let svc = hyper::service::service_fn(
                    |_req: hyper::Request<hyper::body::Incoming>| async {
                        Ok::<_, std::convert::Infallible>(hyper::Response::new(
                            http_body_util::Full::new(Bytes::from_static(b"h2-ok")),
                        ))
                    },
                );
                let _ = hyper::server::conn::http2::Builder::new(TestTokioExecutor)
                    .serve_connection(TestTokioIo(tls), svc)
                    .await;
            });
        }
    });

    let mut records = HashMap::new();
    records.insert(
        "h2.loadbench.test".to_owned(),
        vec![IpAddr::V4(Ipv4Addr::LOCALHOST)],
    );
    let dns = Arc::new(DnsResolver::with_static_records(DnsMode::Cache, records));
    let shutdown = ShutdownController::new();
    let cfg = TransportConfig {
        pool_mode: PoolMode::Pooled {
            h2_connections_per_host: 2,
        },
        timeouts: TransportTimeouts::default(),
        local_ips: Vec::new(),
        tls: TlsOptions {
            custom_ca_pem: Some(pki.ca_pem),
            client_cert_pem: Some(pki.client_cert_pem),
            client_key_pem: Some(pki.client_key_pem),
            alpn_protocols: None,
        },
    };
    let pool = TransportPool::new(cfg, dns, shutdown).unwrap();

    // 4 requests across slots 0, 1, 2, 3 with h2_connections_per_host=2:
    // slots 0 & 2 share conn 0; slots 1 & 3 share conn 1 -> exactly 2 H2 connections.
    for slot in 0..4usize {
        let req = TransportRequest {
            method: Method::GET,
            uri: format!("https://h2.loadbench.test:{}/ping", addr.port())
                .parse::<Uri>()
                .unwrap(),
            headers: HeaderMap::new(),
            body: RequestBody::Empty,
        };
        let resp = pool.execute(slot as u64, slot, req, None).await.unwrap();
        assert_eq!(resp.status, StatusCode::OK);
        assert_eq!(resp.body, Bytes::from_static(b"h2-ok"));
        assert_eq!(resp.protocol, HttpProtocol::Http2);
        if slot < 2 {
            assert!(!resp.conn_reused);
            assert!(resp.handshake.tls.is_some());
        } else {
            assert!(resp.conn_reused);
            assert_eq!(resp.handshake.tls, None);
        }
    }
    assert_eq!(conn_count.load(Ordering::SeqCst), 2);

    server_handle.abort();
}

#[tokio::test]
async fn ipv6_loopback_http_and_tls_preserve_bracketed_host_header_and_dial_successfully() {
    use loadbench_core::safety::SsrfPolicy;
    use loadbench_core::transport::execute_with_redirects;

    // 1. Plain HTTP over [::1]:<port>
    let http_listener = TcpListener::bind("[::1]:0").await.unwrap();
    let http_addr = http_listener.local_addr().unwrap();
    let seen_host = Arc::new(tokio::sync::Mutex::new(None::<String>));
    let seen_host_srv = Arc::clone(&seen_host);
    let http_srv = tokio::spawn(async move {
        while let Ok((mut tcp, _)) = http_listener.accept().await {
            let host_out = Arc::clone(&seen_host_srv);
            tokio::spawn(async move {
                let mut buf = [0u8; 4096];
                while let Ok(n) = tcp.read(&mut buf).await {
                    if n == 0 {
                        break;
                    }
                    let req = String::from_utf8_lossy(&buf[..n]);
                    for line in req.split("\r\n") {
                        if let Some((k, v)) = line.split_once(':')
                            && k.trim().eq_ignore_ascii_case("host")
                        {
                            *host_out.lock().await = Some(v.trim().to_string());
                        }
                    }
                    if tcp
                        .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 7\r\n\r\nipv6-ok")
                        .await
                        .is_err()
                    {
                        break;
                    }
                }
            });
        }
    });

    let dns = Arc::new(DnsResolver::new(DnsMode::Cache).unwrap());
    let pool = TransportPool::new(
        TransportConfig::default(),
        Arc::clone(&dns),
        ShutdownController::new(),
    )
    .unwrap();
    let policy = SsrfPolicy {
        allow_loopback: Some(Vec::new()),
        ..Default::default()
    };

    let req = TransportRequest {
        method: Method::GET,
        uri: format!("http://[::1]:{}/v6", http_addr.port())
            .parse::<Uri>()
            .unwrap(),
        headers: HeaderMap::new(),
        body: RequestBody::Empty,
    };
    let resp = execute_with_redirects(&pool, 0, 0, req, None, &policy)
        .await
        .unwrap();
    assert_eq!(resp.status, StatusCode::OK);
    assert_eq!(resp.body, Bytes::from_static(b"ipv6-ok"));
    assert_eq!(
        seen_host.lock().await.as_deref(),
        Some(format!("[::1]:{}", http_addr.port()).as_str())
    );
    http_srv.abort();

    // 2. HTTPS/TLS over [::1]:<port> (verifies ServerName::try_from strips brackets for IPv6 SAN)
    let pki = generate_test_pki("::1");
    install_rustls_ring_provider();
    let server_certs: Vec<CertificateDer<'static>> =
        CertificateDer::pem_slice_iter(&pki.server_cert_pem)
            .map(|c| c.unwrap())
            .collect();
    let server_key = PrivateKeyDer::from_pem_slice(&pki.server_key_pem).unwrap();
    let mut tls_cfg =
        ServerConfig::builder_with_provider(loadbench_core::transport::rustls_ring_provider())
            .with_safe_default_protocol_versions()
            .expect("tls protocol versions")
            .with_no_client_auth()
            .with_single_cert(server_certs, server_key)
            .unwrap();
    tls_cfg.alpn_protocols = vec![b"http/1.1".to_vec()];
    let acceptor = TlsAcceptor::from(Arc::new(tls_cfg));
    let tls_listener = TcpListener::bind("[::1]:0").await.unwrap();
    let tls_addr = tls_listener.local_addr().unwrap();
    let tls_srv = tokio::spawn(async move {
        while let Ok((tcp, _)) = tls_listener.accept().await {
            let acceptor = acceptor.clone();
            tokio::spawn(async move {
                let Ok(mut tls) = acceptor.accept(tcp).await else {
                    return;
                };
                let mut buf = [0u8; 4096];
                while let Ok(n) = tls.read(&mut buf).await {
                    if n == 0 {
                        break;
                    }
                    if tls
                        .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 11\r\n\r\nipv6-tls-ok")
                        .await
                        .is_err()
                    {
                        break;
                    }
                }
            });
        }
    });

    let tls_pool = TransportPool::new(
        TransportConfig {
            tls: TlsOptions {
                custom_ca_pem: Some(pki.ca_pem),
                ..Default::default()
            },
            ..Default::default()
        },
        dns,
        ShutdownController::new(),
    )
    .unwrap();
    let tls_req = TransportRequest {
        method: Method::GET,
        uri: format!("https://[::1]:{}/tls", tls_addr.port())
            .parse::<Uri>()
            .unwrap(),
        headers: HeaderMap::new(),
        body: RequestBody::Empty,
    };
    let tls_resp = execute_with_redirects(&tls_pool, 0, 0, tls_req, None, &policy)
        .await
        .unwrap();
    assert_eq!(tls_resp.status, StatusCode::OK);
    assert_eq!(tls_resp.body, Bytes::from_static(b"ipv6-tls-ok"));
    tls_srv.abort();
}

#[test]
fn transport_pool_isolates_tls_config_per_origin_port() {
    let dns = Arc::new(DnsResolver::new(DnsMode::Cache).expect("dns"));
    let shutdown = ShutdownController::new();
    let pool = TransportPool::new(TransportConfig::default(), dns, shutdown).expect("pool");

    let cfg_8443_a = pool
        .tls_config_for_origin("svc.example.com", 8443)
        .expect("8443a");
    let cfg_8443_b = pool
        .tls_config_for_origin("SVC.EXAMPLE.COM", 8443)
        .expect("8443b");
    let cfg_9443 = pool
        .tls_config_for_origin("svc.example.com", 9443)
        .expect("9443");

    assert!(
        Arc::ptr_eq(&cfg_8443_a, &cfg_8443_b),
        "same origin/port should share TLS session store"
    );
    assert!(
        !Arc::ptr_eq(&cfg_8443_a, &cfg_9443),
        "distinct ports on same host must not share rustls ClientConfig session store"
    );
}

#[tokio::test]
async fn response_body_cap_allows_exact_limit_and_rejects_oversized_http1_and_h2() {
    use loadbench_core::transport::MAX_RESPONSE_BODY_BYTES;

    // 1. Custom limit (1024 bytes): HTTP/1.1 exact succeeds, +1 fails.
    let listener1 = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr1 = listener1.local_addr().unwrap();
    let srv1 = tokio::spawn(async move {
        while let Ok((mut tcp, _)) = listener1.accept().await {
            tokio::spawn(async move {
                let mut buf = [0u8; 4096];
                let Ok(n) = tcp.read(&mut buf).await else {
                    return;
                };
                if n == 0 {
                    return;
                }
                let req_str = String::from_utf8_lossy(&buf[..n]);
                let len = if req_str.contains("/exact") {
                    1024
                } else {
                    1025
                };
                let header = format!(
                    "HTTP/1.1 200 OK\r\nContent-Length: {len}\r\nConnection: close\r\n\r\n"
                );
                if tcp.write_all(header.as_bytes()).await.is_err() {
                    return;
                }
                let body = vec![b'a'; len];
                let _ = tcp.write_all(&body).await;
            });
        }
    });

    let dns = Arc::new(DnsResolver::with_static_records(
        DnsMode::Cache,
        HashMap::from([(
            "cap-h2.loadbench.test".to_owned(),
            vec![IpAddr::V4(Ipv4Addr::LOCALHOST)],
        )]),
    ));
    let pool1 = TransportPool::new(
        TransportConfig::default(),
        Arc::clone(&dns),
        ShutdownController::new(),
    )
    .unwrap()
    .with_max_response_bytes(1024);

    let ok_req1 = TransportRequest {
        method: Method::GET,
        uri: format!("http://127.0.0.1:{}/exact", addr1.port())
            .parse()
            .unwrap(),
        headers: HeaderMap::new(),
        body: RequestBody::Empty,
    };
    let ok_resp1 = pool1
        .execute(0, 0, ok_req1, None)
        .await
        .expect("1024B HTTP/1.1 ok");
    assert_eq!(ok_resp1.body.len(), 1024);

    let err_req1 = TransportRequest {
        method: Method::GET,
        uri: format!("http://127.0.0.1:{}/over", addr1.port())
            .parse()
            .unwrap(),
        headers: HeaderMap::new(),
        body: RequestBody::Empty,
    };
    let err1 = pool1
        .execute(1, 0, err_req1, None)
        .await
        .expect_err("1025B HTTP/1.1 must be rejected");
    assert!(
        matches!(&err1, TransportError::Http(msg) if msg.contains("exceeds maximum allowed size") && msg.contains("1024")),
        "unexpected HTTP/1.1 error: {err1:?}"
    );
    srv1.abort();

    // 2. Custom limit (1024 bytes): HTTP/2 exact succeeds, +1 fails.
    let pki = generate_test_pki("cap-h2.loadbench.test");
    let server_cfg = build_mtls_server_config(&pki, vec![b"h2".to_vec()]);
    let acceptor = TlsAcceptor::from(server_cfg);
    let listener2 = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr2 = listener2.local_addr().unwrap();
    let srv2 = tokio::spawn(async move {
        while let Ok((tcp, _)) = listener2.accept().await {
            let acceptor = acceptor.clone();
            tokio::spawn(async move {
                let Ok(tls) = acceptor.accept(tcp).await else {
                    return;
                };
                let svc = hyper::service::service_fn(
                    |req: hyper::Request<hyper::body::Incoming>| async move {
                        let len = if req.uri().path() == "/exact" {
                            1024
                        } else {
                            1025
                        };
                        Ok::<_, std::convert::Infallible>(hyper::Response::new(
                            http_body_util::Full::new(Bytes::from(vec![b'b'; len])),
                        ))
                    },
                );
                let _ = hyper::server::conn::http2::Builder::new(TestTokioExecutor)
                    .serve_connection(TestTokioIo(tls), svc)
                    .await;
            });
        }
    });

    let cfg2 = TransportConfig {
        pool_mode: PoolMode::PerVu,
        timeouts: TransportTimeouts::default(),
        local_ips: Vec::new(),
        tls: TlsOptions {
            custom_ca_pem: Some(pki.ca_pem),
            client_cert_pem: Some(pki.client_cert_pem),
            client_key_pem: Some(pki.client_key_pem),
            alpn_protocols: None,
        },
    };
    let pool2 = TransportPool::new(cfg2, Arc::clone(&dns), ShutdownController::new())
        .unwrap()
        .with_max_response_bytes(1024);

    let ok_req2 = TransportRequest {
        method: Method::GET,
        uri: format!("https://cap-h2.loadbench.test:{}/exact", addr2.port())
            .parse()
            .unwrap(),
        headers: HeaderMap::new(),
        body: RequestBody::Empty,
    };
    let ok_resp2 = pool2
        .execute(0, 0, ok_req2, None)
        .await
        .expect("1024B H2 ok");
    assert_eq!(ok_resp2.protocol, HttpProtocol::Http2);
    assert_eq!(ok_resp2.body.len(), 1024);

    let err_req2 = TransportRequest {
        method: Method::GET,
        uri: format!("https://cap-h2.loadbench.test:{}/over", addr2.port())
            .parse()
            .unwrap(),
        headers: HeaderMap::new(),
        body: RequestBody::Empty,
    };
    let err2 = pool2
        .execute(0, 0, err_req2, None)
        .await
        .expect_err("1025B H2 must be rejected");
    assert!(
        matches!(&err2, TransportError::Http(msg) if msg.contains("exceeds maximum allowed size") && msg.contains("1024")),
        "unexpected H2 error: {err2:?}"
    );
    srv2.abort();

    // 3. Default limit (MAX_RESPONSE_BODY_BYTES = 16 MiB): streaming 16 MiB + 1 fails.
    assert_eq!(MAX_RESPONSE_BODY_BYTES, 16 * 1024 * 1024);
    let listener3 = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr3 = listener3.local_addr().unwrap();
    let srv3 = tokio::spawn(async move {
        if let Ok((mut tcp, _)) = listener3.accept().await {
            let mut buf = [0u8; 4096];
            let _ = tcp.read(&mut buf).await;
            let total_len = MAX_RESPONSE_BODY_BYTES + 1;
            let header = format!(
                "HTTP/1.1 200 OK\r\nContent-Length: {total_len}\r\nConnection: close\r\n\r\n"
            );
            if tcp.write_all(header.as_bytes()).await.is_ok() {
                let chunk = vec![b'z'; 64 * 1024];
                let mut remaining = total_len;
                while remaining > 0 {
                    let n = remaining.min(chunk.len());
                    if tcp.write_all(&chunk[..n]).await.is_err() {
                        break;
                    }
                    remaining -= n;
                }
            }
        }
    });

    let default_pool =
        TransportPool::new(TransportConfig::default(), dns, ShutdownController::new()).unwrap();
    let req3 = TransportRequest {
        method: Method::GET,
        uri: format!("http://127.0.0.1:{}/huge", addr3.port())
            .parse()
            .unwrap(),
        headers: HeaderMap::new(),
        body: RequestBody::Empty,
    };
    let err3 = default_pool
        .execute(0, 0, req3, None)
        .await
        .expect_err("16 MiB + 1 must be rejected by default TransportPool cap");
    assert!(
        matches!(&err3, TransportError::Http(msg) if msg.contains("16777216") && msg.contains("exceeds maximum allowed size")),
        "unexpected default-cap error: {err3:?}"
    );
    srv3.abort();
}

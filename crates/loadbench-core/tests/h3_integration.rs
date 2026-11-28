#![cfg(feature = "http3")]

use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::sync::Arc;
use std::time::Duration;

use bytes::Bytes;
use http::{HeaderMap, HeaderValue, Method, Response, StatusCode, Uri};
use loadbench_core::protocols::{
    H3Client, H3Config, ProtocolConnector, ProtocolError, parse_alt_svc_headers, run_h3_request,
    run_h3_requests, supports_h3_alt_svc,
};
use loadbench_core::safety::{CidrPermissions, EffectivePolicy, SsrfBlockReason, SsrfError};
use loadbench_core::transport::{
    DnsMode, DnsResolver, TlsOptions, TransportTimeouts, install_rustls_ring_provider,
};
use quinn::crypto::rustls::QuicServerConfig;
use rustls::pki_types::pem::PemObject;
use rustls::pki_types::{CertificateDer, PrivateKeyDer};
use tokio::task::JoinHandle;

fn test_dns() -> Arc<DnsResolver> {
    Arc::new(DnsResolver::new(DnsMode::PerVu).expect("dns resolver"))
}

fn default_timeouts() -> TransportTimeouts {
    TransportTimeouts {
        connect: Duration::from_secs(3),
        tls: Duration::from_secs(3),
        request: Duration::from_secs(3),
        graceful_stop: Duration::from_secs(1),
    }
}

fn generate_loopback_cert() -> (String, Vec<CertificateDer<'static>>, PrivateKeyDer<'static>) {
    let cert =
        rcgen::generate_simple_self_signed(vec!["127.0.0.1".to_owned(), "localhost".to_owned()])
            .expect("generate self-signed cert");
    let cert_pem = cert.cert.pem();
    let key_pem = cert.key_pair.serialize_pem();
    let certs = CertificateDer::pem_slice_iter(cert_pem.as_bytes())
        .collect::<Result<Vec<_>, _>>()
        .expect("parse cert pem");
    let key = PrivateKeyDer::from_pem_slice(key_pem.as_bytes()).expect("parse key pem");
    (cert_pem, certs, key)
}

fn spawn_mock_h3_server(
    alpn_protocols: Vec<Vec<u8>>,
    max_connections: usize,
) -> (SocketAddr, String, JoinHandle<()>) {
    install_rustls_ring_provider();
    let (cert_pem, certs, key) = generate_loopback_cert();

    let mut server_tls = rustls::ServerConfig::builder()
        .with_no_client_auth()
        .with_single_cert(certs, key)
        .expect("server tls config");
    server_tls.alpn_protocols = alpn_protocols;
    let quic_server_cfg = QuicServerConfig::try_from(server_tls).expect("quic server config");
    let server_cfg = quinn::ServerConfig::with_crypto(Arc::new(quic_server_cfg));

    let bind_addr = SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0);
    let server_endpoint = quinn::Endpoint::server(server_cfg, bind_addr).expect("bind h3 server");
    let server_addr = server_endpoint.local_addr().expect("local addr");

    let handle = tokio::spawn(async move {
        for _ in 0..max_connections {
            let Some(incoming) = server_endpoint.accept().await else {
                break;
            };
            tokio::spawn(async move {
                let Ok(conn) = incoming.await else {
                    return;
                };
                let Ok(mut h3_conn) =
                    h3::server::Connection::new(h3_quinn::Connection::new(conn)).await
                else {
                    return;
                };
                while let Ok(Some(resolver)) = h3_conn.accept().await {
                    let Ok((req, mut stream)) = resolver.resolve_request().await else {
                        break;
                    };
                    let method = req.method().clone();
                    let path = req.uri().path().to_owned();
                    let delay = if path == "/slow" {
                        Duration::from_millis(25)
                    } else {
                        Duration::ZERO
                    };
                    if !delay.is_zero() {
                        tokio::time::sleep(delay).await;
                    }
                    let alt_svc_val = format!(
                        r#"h3=":{port}"; ma=86400; persist=1, h3-29=":{port}"; ma=3600"#,
                        port = server_addr.port()
                    );
                    let resp = Response::builder()
                        .status(StatusCode::OK)
                        .header("x-proto", "h3")
                        .header("alt-svc", alt_svc_val)
                        .body(())
                        .expect("response");
                    if stream.send_response(resp).await.is_err() {
                        break;
                    }
                    let payload = Bytes::from(format!("{method} {path}"));
                    if stream.send_data(payload).await.is_err() {
                        break;
                    }
                    let _ = stream.finish().await;
                }
            });
        }
    });

    (server_addr, cert_pem, handle)
}

fn loopback_connector(server_port: u16, cert_pem: String) -> Arc<ProtocolConnector> {
    let policy = EffectivePolicy {
        allow_hosts: vec!["127.0.0.1".to_owned()],
        max_rps: None,
        max_in_flight: None,
        cidrs: CidrPermissions {
            allow_loopback: true,
            allow_loopback_ports: vec![server_port],
            ..Default::default()
        },
        abort_on: None,
    };
    let tls_opts = TlsOptions {
        custom_ca_pem: Some(cert_pem.into_bytes()),
        ..Default::default()
    };
    Arc::new(
        ProtocolConnector::new(test_dns(), &policy, default_timeouts(), &tls_opts)
            .expect("connector"),
    )
}

#[tokio::test]
async fn h3_integration_alpn_alt_svc_and_timing_histograms() {
    let (server_addr, cert_pem, server_handle) = spawn_mock_h3_server(vec![b"h3".to_vec()], 3);
    let connector = loopback_connector(server_addr.port(), cert_pem);

    let uri_fast: Uri = format!("https://127.0.0.1:{}/fast", server_addr.port())
        .parse()
        .expect("valid uri");
    let uri_slow: Uri = format!("https://127.0.0.1:{}/slow", server_addr.port())
        .parse()
        .expect("valid uri");

    let mut cfg1 = H3Config::new(uri_fast);
    cfg1.scenario = "h3_integ".to_owned();
    cfg1.step = "api".to_owned();

    let mut cfg2 = H3Config::new(uri_slow);
    cfg2.method = Method::POST;
    cfg2.body = Some(Bytes::from_static(b"hello-quic"));
    cfg2.scenario = "h3_integ".to_owned();
    cfg2.step = "api".to_owned();

    let mut cfg3 = H3Config::new(
        format!("https://127.0.0.1:{}/status", server_addr.port())
            .parse()
            .expect("valid uri"),
    );
    cfg3.scenario = "h3_integ".to_owned();
    cfg3.step = "api".to_owned();

    let summary = run_h3_requests(connector, &[cfg1, cfg2, cfg3], 0)
        .await
        .expect("h3 requests must succeed");

    assert_eq!(summary.requests_total, 3);
    assert_eq!(summary.requests_failed, 0);
    assert_eq!(summary.responses.len(), 3);

    for resp in &summary.responses {
        assert_eq!(resp.status, StatusCode::OK);
        assert_eq!(resp.negotiated_alpn, "h3");
        assert_eq!(resp.headers.get("x-proto").unwrap(), "h3");
        assert!(supports_h3_alt_svc(&resp.alt_svc));
        assert_eq!(resp.alt_svc.len(), 2);
        assert_eq!(resp.alt_svc[0].protocol, "h3");
        assert_eq!(resp.alt_svc[0].port, Some(server_addr.port()));
        assert_eq!(resp.alt_svc[0].max_age_secs, Some(86400));
        assert!(resp.alt_svc[0].persist);
        assert_eq!(resp.alt_svc[1].protocol, "h3-29");
        assert!(resp.handshake.tls.is_some());
    }
    assert_eq!(summary.responses[0].body, Bytes::from_static(b"GET /fast"));
    assert_eq!(summary.responses[1].body, Bytes::from_static(b"POST /slow"));
    assert_eq!(
        summary.responses[2].body,
        Bytes::from_static(b"GET /status")
    );

    // Verify QUIC handshake and H3 stream latencies were recorded separately in
    // Histogram<u32> shards and Histogram<u64> aggregates.
    assert_eq!(summary.handshake_shard.len(), 3);
    assert_eq!(summary.stream_shard.len(), 3);
    assert_eq!(summary.handshake_u64.len(), 3);
    assert_eq!(summary.stream_u64.len(), 3);
    assert!(
        summary.stream_u64.max() >= 20_000,
        "slow H3 stream request should be >= 20ms in stream histogram, got {}us",
        summary.stream_u64.max()
    );

    // Verify HistogramAggregator has separate series for `:quic_handshake` and `:h3_stream`.
    let keys: Vec<String> = summary
        .aggregator
        .iter_by_key()
        .map(|(k, _)| k.step.clone())
        .collect();
    assert!(keys.iter().any(|s| s == "api:quic_handshake"));
    assert!(keys.iter().any(|s| s == "api:h3_stream"));
    assert_eq!(summary.aggregator.recorded_counters().http_reqs_total, 3);
    assert_eq!(summary.aggregator.recorded_counters().http_req_failed, 0);

    let _ = server_handle.await;
}

#[tokio::test]
async fn h3_integration_rejects_mismatched_alpn() {
    // Server only advertises `h2` ALPN, not `h3`.
    let (server_addr, cert_pem, server_handle) = spawn_mock_h3_server(vec![b"h2".to_vec()], 1);
    let connector = loopback_connector(server_addr.port(), cert_pem);
    let client = H3Client::new(connector).expect("h3 client");

    let uri: Uri = format!("https://127.0.0.1:{}/", server_addr.port())
        .parse()
        .expect("valid uri");
    let err = client
        .send_request(&H3Config::new(uri), 0)
        .await
        .expect_err("ALPN mismatch must fail QUIC handshake");
    assert!(
        matches!(err, ProtocolError::Transport(_) | ProtocolError::Http3(_)),
        "unexpected error for ALPN mismatch: {err:?}"
    );

    server_handle.abort();
}

#[tokio::test]
async fn h3_integration_enforces_ssrf_and_policy_checks() {
    // 1. Metadata CIDR blocked.
    let default_policy = EffectivePolicy {
        allow_hosts: Vec::new(),
        max_rps: None,
        max_in_flight: None,
        cidrs: CidrPermissions::default(),
        abort_on: None,
    };
    let default_conn = Arc::new(
        ProtocolConnector::new(
            test_dns(),
            &default_policy,
            default_timeouts(),
            &TlsOptions::default(),
        )
        .expect("connector"),
    );
    let meta_err = run_h3_request(
        Arc::clone(&default_conn),
        &H3Config::new(Uri::from_static(
            "https://169.254.169.254/latest/meta-data/",
        )),
        0,
    )
    .await
    .expect_err("metadata IP must be blocked");
    assert!(matches!(
        meta_err,
        ProtocolError::Ssrf(SsrfError::BlockedIp {
            reason: SsrfBlockReason::MetadataLinkLocal,
            ..
        })
    ));

    // 2. Loopback blocked when allow_loopback=false.
    let loopback_err = run_h3_request(
        default_conn,
        &H3Config::new(Uri::from_static("https://127.0.0.1:8443/")),
        0,
    )
    .await
    .expect_err("loopback must be blocked without allow_loopback");
    assert!(matches!(
        loopback_err,
        ProtocolError::Ssrf(SsrfError::BlockedIp {
            reason: SsrfBlockReason::Loopback,
            ..
        })
    ));

    // 3. Loopback port not in allow_loopback_ports is blocked.
    let port_policy = EffectivePolicy {
        allow_hosts: vec!["127.0.0.1".to_owned()],
        max_rps: None,
        max_in_flight: None,
        cidrs: CidrPermissions {
            allow_loopback: true,
            allow_loopback_ports: vec![9443],
            ..Default::default()
        },
        abort_on: None,
    };
    let port_conn = Arc::new(
        ProtocolConnector::new(
            test_dns(),
            &port_policy,
            default_timeouts(),
            &TlsOptions::default(),
        )
        .expect("connector"),
    );
    let port_err = run_h3_request(
        port_conn,
        &H3Config::new(Uri::from_static("https://127.0.0.1:8443/")),
        0,
    )
    .await
    .expect_err("non-allowlisted loopback port must be blocked");
    assert!(matches!(port_err, ProtocolError::Ssrf(_)));

    // 4. HeaderMap Alt-Svc parsing sanity check.
    let mut headers = HeaderMap::new();
    headers.insert(
        http::header::ALT_SVC,
        HeaderValue::from_static(r#"h3=":443"; ma=3600"#),
    );
    let parsed = parse_alt_svc_headers(&headers);
    assert!(supports_h3_alt_svc(&parsed));
}

#[tokio::test]
async fn h3_integration_request_timeout_closes_connection_and_releases_permit() {
    install_rustls_ring_provider();
    let (cert_pem, certs, key) = generate_loopback_cert();

    let mut server_tls = rustls::ServerConfig::builder()
        .with_no_client_auth()
        .with_single_cert(certs, key)
        .expect("server tls config");
    server_tls.alpn_protocols = vec![b"h3".to_vec()];
    let quic_server_cfg = QuicServerConfig::try_from(server_tls).expect("quic server config");
    let server_cfg = quinn::ServerConfig::with_crypto(Arc::new(quic_server_cfg));

    let bind_addr = SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0);
    let server_endpoint = quinn::Endpoint::server(server_cfg, bind_addr).expect("bind h3 server");
    let server_addr = server_endpoint.local_addr().expect("local addr");

    let (close_tx, close_rx) = tokio::sync::oneshot::channel();
    let server_task = tokio::spawn(async move {
        if let Some(incoming) = server_endpoint.accept().await {
            let conn = incoming.await.expect("accept quic conn");
            let conn_watch = conn.clone();
            let mut h3_conn: h3::server::Connection<h3_quinn::Connection, Bytes> =
                h3::server::Connection::new(h3_quinn::Connection::new(conn))
                    .await
                    .expect("h3 server handshake");
            if let Ok(Some(resolver)) = h3_conn.accept().await {
                let (_req, _stream) = resolver.resolve_request().await.expect("resolve h3 req");
                // Intentionally hold `_stream` and `h3_conn` open without sending response headers
                // so the client hits its request timeout and must close the QUIC endpoint.
                let close_err = conn_watch.closed().await;
                let _ = close_tx.send(close_err);
            }
        }
    });

    let policy = EffectivePolicy {
        allow_hosts: vec!["127.0.0.1".to_owned()],
        max_rps: None,
        max_in_flight: Some(1),
        cidrs: CidrPermissions {
            allow_loopback: true,
            allow_loopback_ports: vec![server_addr.port()],
            ..Default::default()
        },
        abort_on: None,
    };
    let timeouts = TransportTimeouts {
        connect: Duration::from_secs(2),
        tls: Duration::from_secs(2),
        request: Duration::from_millis(80),
        graceful_stop: Duration::from_secs(1),
    };
    let tls_opts = TlsOptions {
        custom_ca_pem: Some(cert_pem.into_bytes()),
        ..Default::default()
    };
    let connector = Arc::new(
        ProtocolConnector::new(test_dns(), &policy, timeouts, &tls_opts).expect("connector"),
    );
    let client = H3Client::new(Arc::clone(&connector)).expect("h3 client");

    let uri: Uri = format!("https://127.0.0.1:{}/hang", server_addr.port())
        .parse()
        .expect("valid uri");
    let err = client
        .send_request(&H3Config::new(uri), 0)
        .await
        .expect_err("stalled H3 response must trigger request timeout");
    assert!(
        matches!(
            err,
            ProtocolError::Timeout {
                phase: loadbench_core::transport::TimeoutPhase::Request,
                ..
            }
        ),
        "expected request timeout, got: {err:?}"
    );

    // Permit must have been released immediately on timeout.
    let permit = connector
        .acquire_in_flight_permit()
        .expect("max_in_flight=1 permit must be released immediately after timeout")
        .expect("permit must be Some when max_in_flight=1");
    drop(permit);

    // Server must observe ApplicationClosed promptly (not wait for QUIC idle timeout).
    let close_err = tokio::time::timeout(Duration::from_secs(2), close_rx)
        .await
        .expect("server must observe client QUIC close promptly after timeout")
        .expect("close_tx must send close reason");
    assert!(
        matches!(close_err, quinn::ConnectionError::ApplicationClosed(_)),
        "expected ApplicationClosed, got: {close_err:?}"
    );

    let _ = server_task.await;
}

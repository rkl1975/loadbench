use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::sync::Arc;
use std::time::Duration;

use bytes::Bytes;
use http::{Method, Response, StatusCode, Uri};
use quinn::crypto::rustls::QuicServerConfig;
use rustls::pki_types::pem::PemObject;
use rustls::pki_types::{CertificateDer, PrivateKeyDer};

use super::{H3Client, H3Config, MAX_H3_RESPONSE_BODY_BYTES, run_h3_request};
use crate::protocols::{ProtocolConnector, ProtocolError};
use crate::safety::{CidrPermissions, EffectivePolicy, SsrfBlockReason, SsrfError};
use crate::transport::{DnsMode, DnsResolver, TlsOptions, TransportTimeouts};

fn test_dns() -> Arc<DnsResolver> {
    Arc::new(DnsResolver::new(DnsMode::PerVu).expect("dns resolver"))
}

fn default_timeouts() -> TransportTimeouts {
    TransportTimeouts {
        connect: Duration::from_secs(2),
        tls: Duration::from_secs(2),
        request: Duration::from_secs(2),
        graceful_stop: Duration::from_secs(1),
    }
}

fn default_policy() -> EffectivePolicy {
    EffectivePolicy {
        allow_hosts: Vec::new(),
        max_rps: None,
        max_in_flight: None,
        max_hook_operations: None,
        cidrs: CidrPermissions::default(),
        abort_on: None,
        max_duration: None,
        ..Default::default()
    }
}

#[tokio::test]
async fn h3_denies_metadata_cidr_169_254_169_254() {
    let policy = default_policy();
    let connector = Arc::new(
        ProtocolConnector::new(
            test_dns(),
            &policy,
            default_timeouts(),
            &TlsOptions::default(),
        )
        .expect("connector"),
    );
    let cfg = H3Config::new(Uri::from_static(
        "https://169.254.169.254/latest/meta-data/",
    ));
    let err = run_h3_request(connector, &cfg, 0)
        .await
        .expect_err("metadata CIDR must be denied");
    assert!(
        matches!(
            err,
            ProtocolError::Ssrf(SsrfError::BlockedIp {
                reason: SsrfBlockReason::MetadataLinkLocal,
                ..
            })
        ),
        "unexpected error: {err:?}"
    );
}

#[tokio::test]
async fn h3_denies_loopback_without_allowlist() {
    let policy = default_policy();
    let connector = Arc::new(
        ProtocolConnector::new(
            test_dns(),
            &policy,
            default_timeouts(),
            &TlsOptions::default(),
        )
        .expect("connector"),
    );
    let cfg = H3Config::new(Uri::from_static("https://127.0.0.1:8443/health"));
    let err = run_h3_request(connector, &cfg, 0)
        .await
        .expect_err("loopback must be denied when allow_loopback=false");
    assert!(
        matches!(
            err,
            ProtocolError::Ssrf(SsrfError::BlockedIp {
                reason: SsrfBlockReason::Loopback,
                ..
            })
        ),
        "unexpected error: {err:?}"
    );
}

#[tokio::test]
async fn h3_enforces_effective_policy_allow_hosts_max_rps_and_max_in_flight() {
    let policy = EffectivePolicy {
        allow_hosts: vec!["api.example.com".to_owned()],
        max_rps: None,
        max_in_flight: Some(1),
        max_hook_operations: None,
        cidrs: CidrPermissions {
            allow_loopback: true,
            ..Default::default()
        },
        abort_on: None,
        max_duration: None,
        ..Default::default()
    };
    let connector = Arc::new(
        ProtocolConnector::new(
            test_dns(),
            &policy,
            default_timeouts(),
            &TlsOptions::default(),
        )
        .expect("connector"),
    );

    // Non-allowlisted host is rejected before any UDP socket is opened.
    let disallowed = H3Config::new(Uri::from_static("https://127.0.0.1:8443/"));
    let err = run_h3_request(Arc::clone(&connector), &disallowed, 0)
        .await
        .expect_err("non-allowlisted host must be denied");
    assert!(
        matches!(err, ProtocolError::Ssrf(SsrfError::HostNotAllowed { .. })),
        "unexpected error: {err:?}"
    );

    // max_in_flight = 1: holding one permit rejects the next dial immediately.
    let held_permit = connector
        .acquire_in_flight_permit()
        .expect("permit check")
        .expect("permit acquired");
    let allowed = H3Config::new(Uri::from_static("https://api.example.com/"));
    let err = run_h3_request(Arc::clone(&connector), &allowed, 0)
        .await
        .expect_err("max_in_flight=1 must reject concurrent dial");
    assert!(
        matches!(err, ProtocolError::MaxInFlightExceeded { max: 1 }),
        "unexpected error: {err:?}"
    );
    drop(held_permit);

    // max_rps = 1: first check consumes the single token, second check throttles.
    let rps_policy = EffectivePolicy {
        allow_hosts: vec!["api.example.com".to_owned()],
        max_rps: Some(1),
        max_in_flight: None,
        max_hook_operations: None,
        cidrs: CidrPermissions::default(),
        abort_on: None,
        max_duration: None,
        ..Default::default()
    };
    let rps_connector = Arc::new(
        ProtocolConnector::new(
            test_dns(),
            &rps_policy,
            default_timeouts(),
            &TlsOptions::default(),
        )
        .expect("rps connector"),
    );
    rps_connector
        .limiter()
        .check()
        .expect("first token available");
    let err = run_h3_request(rps_connector, &allowed, 0)
        .await
        .expect_err("max_rps=1 must throttle second dial");
    assert!(
        matches!(err, ProtocolError::PolicyThrottled(_)),
        "unexpected error: {err:?}"
    );
}

#[tokio::test]
async fn h3_loopback_roundtrip_over_quic() {
    crate::transport::install_rustls_ring_provider();

    let cert =
        rcgen::generate_simple_self_signed(vec!["127.0.0.1".to_owned(), "localhost".to_owned()])
            .expect("generate self-signed cert");
    let cert_pem = cert.cert.pem();
    let key_pem = cert.signing_key.serialize_pem();

    let certs: Vec<CertificateDer<'static>> = CertificateDer::pem_slice_iter(cert_pem.as_bytes())
        .collect::<Result<Vec<_>, _>>()
        .expect("parse cert pem");
    let key = PrivateKeyDer::from_pem_slice(key_pem.as_bytes()).expect("parse key pem");

    let mut server_tls =
        rustls::ServerConfig::builder_with_provider(crate::transport::rustls_ring_provider())
            .with_safe_default_protocol_versions()
            .expect("tls protocol versions")
            .with_no_client_auth()
            .with_single_cert(certs, key)
            .expect("server tls config");
    server_tls.alpn_protocols = vec![b"h3".to_vec()];
    let quic_server_cfg = QuicServerConfig::try_from(server_tls).expect("quic server config");
    let server_cfg = quinn::ServerConfig::with_crypto(Arc::new(quic_server_cfg));

    let bind_addr = SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0);
    let server_endpoint = quinn::Endpoint::server(server_cfg, bind_addr).expect("bind h3 server");
    let server_addr = server_endpoint.local_addr().expect("local addr");

    let server_task = tokio::spawn(async move {
        if let Some(incoming) = server_endpoint.accept().await {
            let conn = incoming.await.expect("accept quic conn");
            let mut h3_conn = h3::server::Connection::new(h3_quinn::Connection::new(conn))
                .await
                .expect("h3 server handshake");
            if let Ok(Some(resolver)) = h3_conn.accept().await {
                let (req, mut stream) = resolver.resolve_request().await.expect("resolve h3 req");
                let method = req.method().clone();
                let path = req.uri().path().to_owned();
                let resp = Response::builder()
                    .status(StatusCode::OK)
                    .header("x-proto", "h3")
                    .body(())
                    .expect("response");
                stream.send_response(resp).await.expect("send h3 response");
                stream
                    .send_data(Bytes::from(format!("{method} {path}")))
                    .await
                    .expect("send h3 body");
                stream.finish().await.expect("finish h3 stream");
                // Keep the server connection alive until the client closes it.
                let _ = h3_conn.accept().await;
            }
        }
    });

    let policy = EffectivePolicy {
        allow_hosts: vec!["127.0.0.1".to_owned()],
        max_rps: None,
        max_in_flight: None,
        max_hook_operations: None,
        cidrs: CidrPermissions {
            allow_loopback: true,
            allow_loopback_ports: vec![server_addr.port()],
            ..Default::default()
        },
        abort_on: None,
        max_duration: None,
        ..Default::default()
    };
    let tls_opts = TlsOptions {
        custom_ca_pem: Some(cert_pem.into_bytes()),
        ..Default::default()
    };
    let connector = Arc::new(
        ProtocolConnector::new(test_dns(), &policy, default_timeouts(), &tls_opts)
            .expect("connector"),
    );
    let client = H3Client::new(connector).expect("h3 client");

    let uri: Uri = format!("https://127.0.0.1:{}/hello-h3", server_addr.port())
        .parse()
        .expect("valid uri");
    let mut cfg = H3Config::new(uri);
    cfg.method = Method::POST;
    cfg.body = Some(Bytes::from_static(b"payload"));

    let resp = client.send_request(&cfg, 0).await.expect("h3 response");
    assert_eq!(resp.status, StatusCode::OK);
    assert_eq!(resp.headers.get("x-proto").unwrap(), "h3");
    assert_eq!(resp.body, Bytes::from_static(b"POST /hello-h3"));
    assert_eq!(resp.pinned_addr.port(), server_addr.port());
    assert_eq!(resp.negotiated_alpn, "h3");
    assert!(resp.handshake.tls.is_some());
    assert_eq!(resp.handshake.tls, Some(resp.quic_handshake_duration));

    let _ = server_task.await;
}

#[test]
fn alt_svc_parser_handles_h3_drafts_clear_and_parameters() {
    let entries = super::parse_alt_svc(
        r#"h3=":443"; ma=86400; persist=1, h3-29="alt.example.com:8443"; ma=3600, h2=":443""#,
    );
    assert_eq!(entries.len(), 3);

    assert_eq!(entries[0].protocol, "h3");
    assert_eq!(entries[0].authority, ":443");
    assert_eq!(entries[0].host, None);
    assert_eq!(entries[0].port, Some(443));
    assert_eq!(entries[0].max_age_secs, Some(86400));
    assert!(entries[0].persist);
    assert!(entries[0].is_h3());

    assert_eq!(entries[1].protocol, "h3-29");
    assert_eq!(entries[1].host.as_deref(), Some("alt.example.com"));
    assert_eq!(entries[1].port, Some(8443));
    assert_eq!(entries[1].max_age_secs, Some(3600));
    assert!(!entries[1].persist);
    assert!(entries[1].is_h3());

    assert_eq!(entries[2].protocol, "h2");
    assert!(!entries[2].is_h3());
    assert!(super::supports_h3_alt_svc(&entries));

    assert!(super::parse_alt_svc("clear").is_empty());
    assert!(!super::supports_h3_alt_svc(&super::parse_alt_svc(
        r#"h2=":443""#
    )));
}

#[tokio::test]
async fn h3_timing_recorder_record_failure_and_finish_tracks_counters() {
    let mut recorder = super::H3TimingRecorder::new().expect("recorder");
    recorder.record_failure();
    recorder.record_failure();

    let summary = recorder.finish().await.expect("finish");
    assert_eq!(summary.requests_total, 2);
    assert_eq!(summary.requests_failed, 2);
    assert!(summary.responses.is_empty());
    assert!(summary.handshake_u64.is_empty());
    assert!(summary.stream_u64.is_empty());
    assert_eq!(summary.aggregator.recorded_counters().http_reqs_total, 2);
    assert_eq!(summary.aggregator.recorded_counters().http_req_failed, 2);
}

#[tokio::test]
async fn h3_client_isolates_quic_tls_sessions_across_ports() {
    use std::sync::atomic::{AtomicUsize, Ordering};

    use rustls::server::{ServerSessionMemoryCache, StoresServerSessions};

    #[derive(Debug)]
    struct SessionTakeSpy {
        inner: Arc<dyn StoresServerSessions>,
        takes: AtomicUsize,
    }

    impl StoresServerSessions for SessionTakeSpy {
        fn put(&self, key: Vec<u8>, value: Vec<u8>) -> bool {
            self.inner.put(key, value)
        }
        fn get(&self, key: &[u8]) -> Option<Vec<u8>> {
            self.inner.get(key)
        }
        fn take(&self, key: &[u8]) -> Option<Vec<u8>> {
            self.takes.fetch_add(1, Ordering::SeqCst);
            self.inner.take(key)
        }
        fn can_cache(&self) -> bool {
            self.inner.can_cache()
        }
    }

    crate::transport::install_rustls_ring_provider();
    let cert = rcgen::generate_simple_self_signed(vec!["127.0.0.1".to_owned()])
        .expect("generate self-signed cert");
    let cert_pem = cert.cert.pem();
    let key_pem = cert.signing_key.serialize_pem();
    let certs: Vec<CertificateDer<'static>> = CertificateDer::pem_slice_iter(cert_pem.as_bytes())
        .collect::<Result<Vec<_>, _>>()
        .expect("parse cert pem");
    let key = PrivateKeyDer::from_pem_slice(key_pem.as_bytes()).expect("parse key pem");

    let shared_cache: Arc<dyn StoresServerSessions> = ServerSessionMemoryCache::new(32);

    let spawn_h3_srv = || {
        let spy = Arc::new(SessionTakeSpy {
            inner: Arc::clone(&shared_cache),
            takes: AtomicUsize::new(0),
        });
        let mut server_tls =
            rustls::ServerConfig::builder_with_provider(crate::transport::rustls_ring_provider())
                .with_safe_default_protocol_versions()
                .expect("tls protocol versions")
                .with_no_client_auth()
                .with_single_cert(certs.clone(), key.clone_key())
                .expect("server tls config");
        server_tls.alpn_protocols = vec![b"h3".to_vec()];
        server_tls.session_storage = Arc::clone(&spy) as Arc<dyn StoresServerSessions>;
        let quic_server_cfg = QuicServerConfig::try_from(server_tls).expect("quic server config");
        let server_cfg = quinn::ServerConfig::with_crypto(Arc::new(quic_server_cfg));
        let bind_addr = SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0);
        let endpoint = quinn::Endpoint::server(server_cfg, bind_addr).expect("bind h3 server");
        let addr = endpoint.local_addr().expect("local addr");
        let task = tokio::spawn(async move {
            while let Some(incoming) = endpoint.accept().await {
                tokio::spawn(async move {
                    let Ok(conn) = incoming.await else { return };
                    let Ok(mut h3_conn) =
                        h3::server::Connection::<_, Bytes>::new(h3_quinn::Connection::new(conn))
                            .await
                    else {
                        return;
                    };
                    if let Ok(Some(resolver)) = h3_conn.accept().await {
                        let Ok((_req, mut stream)) = resolver.resolve_request().await else {
                            return;
                        };
                        let resp = Response::builder()
                            .status(StatusCode::OK)
                            .body(())
                            .expect("response");
                        let _ = stream.send_response(resp).await;
                        let _ = stream.finish().await;
                        let _ = h3_conn.accept().await;
                    }
                });
            }
        });
        (addr, spy, task)
    };

    let (addr1, spy1, task1) = spawn_h3_srv();
    let (addr2, spy2, task2) = spawn_h3_srv();

    let policy = EffectivePolicy {
        allow_hosts: vec!["127.0.0.1".to_owned()],
        max_rps: None,
        max_in_flight: None,
        max_hook_operations: None,
        cidrs: CidrPermissions {
            allow_loopback: true,
            allow_loopback_ports: vec![addr1.port(), addr2.port()],
            ..Default::default()
        },
        abort_on: None,
        max_duration: None,
        ..Default::default()
    };
    let tls_opts = TlsOptions {
        custom_ca_pem: Some(cert_pem.into_bytes()),
        ..Default::default()
    };
    let connector = Arc::new(
        ProtocolConnector::new(test_dns(), &policy, default_timeouts(), &tls_opts)
            .expect("connector"),
    );
    let client = H3Client::new(connector).expect("h3 client");

    let cfg1 = H3Config::new(
        format!("https://127.0.0.1:{}/one", addr1.port())
            .parse()
            .unwrap(),
    );
    let cfg2 = H3Config::new(
        format!("https://127.0.0.1:{}/two", addr2.port())
            .parse()
            .unwrap(),
    );

    assert_eq!(
        client.send_request(&cfg1, 0).await.unwrap().status,
        StatusCode::OK
    );
    assert_eq!(
        client.send_request(&cfg2, 0).await.unwrap().status,
        StatusCode::OK
    );
    assert_eq!(spy2.takes.load(Ordering::SeqCst), 0);

    // Same port/origin resumes cleanly.
    assert_eq!(
        client.send_request(&cfg1, 0).await.unwrap().status,
        StatusCode::OK
    );
    assert_eq!(spy1.takes.load(Ordering::SeqCst), 1);

    task1.abort();
    task2.abort();
}

#[tokio::test]
async fn h3_response_body_cap_allows_exact_limit_and_rejects_oversized() {
    crate::transport::install_rustls_ring_provider();

    assert_eq!(MAX_H3_RESPONSE_BODY_BYTES, 16 * 1024 * 1024);

    let cert =
        rcgen::generate_simple_self_signed(vec!["127.0.0.1".to_owned(), "localhost".to_owned()])
            .expect("generate self-signed cert");
    let cert_pem = cert.cert.pem();
    let key_pem = cert.signing_key.serialize_pem();

    let certs: Vec<CertificateDer<'static>> = CertificateDer::pem_slice_iter(cert_pem.as_bytes())
        .collect::<Result<Vec<_>, _>>()
        .expect("parse cert pem");
    let key = PrivateKeyDer::from_pem_slice(key_pem.as_bytes()).expect("parse key pem");

    let mut server_tls =
        rustls::ServerConfig::builder_with_provider(crate::transport::rustls_ring_provider())
            .with_safe_default_protocol_versions()
            .expect("tls protocol versions")
            .with_no_client_auth()
            .with_single_cert(certs, key)
            .expect("server tls config");
    server_tls.alpn_protocols = vec![b"h3".to_vec()];
    let quic_server_cfg = QuicServerConfig::try_from(server_tls).expect("quic server config");
    let server_cfg = quinn::ServerConfig::with_crypto(Arc::new(quic_server_cfg));

    let bind_addr = SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0);
    let server_endpoint = quinn::Endpoint::server(server_cfg, bind_addr).expect("bind h3 server");
    let server_addr = server_endpoint.local_addr().expect("local addr");

    let server_task = tokio::spawn(async move {
        while let Some(incoming) = server_endpoint.accept().await {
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
                    let resp = Response::builder()
                        .status(StatusCode::OK)
                        .body(())
                        .expect("response");
                    if stream.send_response(resp).await.is_err() {
                        break;
                    }
                    let chunk1 = Bytes::from(vec![b'a'; 2048]);
                    let chunk2 = if req.uri().path() == "/exact" {
                        Bytes::from(vec![b'b'; 2048])
                    } else {
                        Bytes::from(vec![b'b'; 2049])
                    };
                    let _ = stream.send_data(chunk1).await;
                    let _ = stream.send_data(chunk2).await;
                    let _ = stream.finish().await;
                }
            });
        }
    });

    let policy = EffectivePolicy {
        allow_hosts: vec!["127.0.0.1".to_owned()],
        max_rps: None,
        max_in_flight: None,
        max_hook_operations: None,
        cidrs: CidrPermissions {
            allow_loopback: true,
            allow_loopback_ports: vec![server_addr.port()],
            ..Default::default()
        },
        abort_on: None,
        max_duration: None,
        ..Default::default()
    };
    let tls_opts = TlsOptions {
        custom_ca_pem: Some(cert_pem.into_bytes()),
        ..Default::default()
    };
    let connector = Arc::new(
        ProtocolConnector::new(test_dns(), &policy, default_timeouts(), &tls_opts)
            .expect("connector"),
    );

    let default_client = H3Client::new(Arc::clone(&connector)).expect("default h3 client");
    assert_eq!(
        default_client.max_response_bytes,
        MAX_H3_RESPONSE_BODY_BYTES
    );

    let client = H3Client::new(connector)
        .expect("h3 client")
        .with_max_response_bytes(4096);

    let ok_cfg = H3Config::new(
        format!("https://127.0.0.1:{}/exact", server_addr.port())
            .parse()
            .unwrap(),
    );
    let ok_resp = client.send_request(&ok_cfg, 0).await.expect("4096B ok");
    assert_eq!(ok_resp.body.len(), 4096);

    let over_cfg = H3Config::new(
        format!("https://127.0.0.1:{}/over", server_addr.port())
            .parse()
            .unwrap(),
    );
    let err = client
        .send_request(&over_cfg, 0)
        .await
        .expect_err("4097B must be rejected");
    assert!(
        matches!(&err, ProtocolError::Http3(msg) if msg.contains("exceeds maximum allowed size") && msg.contains("4096")),
        "unexpected H3 cap error: {err:?}"
    );

    server_task.abort();
}

/// RFC 9114 §4.1.2: a server may send a complete response and abort reading the request
/// stream (STOP_SENDING) before the client has finished sending. The client must surface
/// the complete response instead of failing on the aborted send side. A body far larger than
/// the QUIC stream receive window keeps the client blocked in `send_data` when the
/// STOP_SENDING arrives, so the race is reproduced deterministically.
#[tokio::test]
async fn h3_keeps_complete_response_when_server_stops_reading_request_early() {
    crate::transport::install_rustls_ring_provider();

    let cert =
        rcgen::generate_simple_self_signed(vec!["127.0.0.1".to_owned(), "localhost".to_owned()])
            .expect("generate self-signed cert");
    let cert_pem = cert.cert.pem();
    let key_pem = cert.signing_key.serialize_pem();
    let certs: Vec<CertificateDer<'static>> = CertificateDer::pem_slice_iter(cert_pem.as_bytes())
        .collect::<Result<Vec<_>, _>>()
        .expect("parse cert pem");
    let key = PrivateKeyDer::from_pem_slice(key_pem.as_bytes()).expect("parse key pem");
    let mut server_tls =
        rustls::ServerConfig::builder_with_provider(crate::transport::rustls_ring_provider())
            .with_safe_default_protocol_versions()
            .expect("tls protocol versions")
            .with_no_client_auth()
            .with_single_cert(certs, key)
            .expect("server tls config");
    server_tls.alpn_protocols = vec![b"h3".to_vec()];
    let quic_server_cfg = QuicServerConfig::try_from(server_tls).expect("quic server config");
    let server_cfg = quinn::ServerConfig::with_crypto(Arc::new(quic_server_cfg));
    let bind_addr = SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0);
    let server_endpoint = quinn::Endpoint::server(server_cfg, bind_addr).expect("bind h3 server");
    let server_addr = server_endpoint.local_addr().expect("local addr");

    let server_task = tokio::spawn(async move {
        while let Some(incoming) = server_endpoint.accept().await {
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
                    let Ok((_req, mut stream)) = resolver.resolve_request().await else {
                        break;
                    };
                    // Abort reading the (large) request body, then send a complete response.
                    stream.stop_sending(h3::error::Code::H3_NO_ERROR);
                    let resp = Response::builder()
                        .status(StatusCode::ACCEPTED)
                        .body(())
                        .expect("response");
                    if stream.send_response(resp).await.is_err() {
                        break;
                    }
                    let _ = stream.send_data(Bytes::from_static(b"early")).await;
                    let _ = stream.finish().await;
                }
            });
        }
    });

    let policy = EffectivePolicy {
        allow_hosts: vec!["127.0.0.1".to_owned()],
        cidrs: CidrPermissions {
            allow_loopback: true,
            allow_loopback_ports: vec![server_addr.port()],
            ..Default::default()
        },
        ..Default::default()
    };
    let tls_opts = TlsOptions {
        custom_ca_pem: Some(cert_pem.into_bytes()),
        ..Default::default()
    };
    let connector = Arc::new(
        ProtocolConnector::new(test_dns(), &policy, default_timeouts(), &tls_opts)
            .expect("connector"),
    );
    let client = H3Client::new(connector).expect("h3 client");

    let mut cfg = H3Config::new(
        format!("https://127.0.0.1:{}/upload", server_addr.port())
            .parse()
            .unwrap(),
    );
    cfg.method = Method::POST;
    cfg.body = Some(Bytes::from(vec![b'x'; 32 * 1024 * 1024]));

    let resp = client
        .send_request(&cfg, 0)
        .await
        .expect("complete response must not be discarded after STOP_SENDING");
    assert_eq!(resp.status, StatusCode::ACCEPTED);
    assert_eq!(resp.body.as_ref(), b"early");

    server_task.abort();
}

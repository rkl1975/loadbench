//! HTTP/3 (QUIC) client behind the `http3` Cargo feature (`quinn` + `h3` + `h3-quinn`
//! using `rustls` `ring` ONLY), routing all UDP/QUIC dials through `safety::ssrf`
//! canonical IP validation and `EffectivePolicy` enforcement.

use std::future::poll_fn;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::sync::Arc;
use std::time::{Duration, Instant};

use bytes::{Buf, Bytes, BytesMut};
use http::{HeaderMap, Method, Request, StatusCode, Uri};
use quinn::crypto::rustls::QuicClientConfig;
use rustls::ClientConfig;

use super::{ProtocolConnector, ProtocolError};
use crate::transport::{
    HandshakeTimings, TimeoutPhase, TransportError, install_rustls_ring_provider,
};

/// Configuration for executing an HTTP/3 request over QUIC.
#[derive(Debug, Clone)]
pub struct H3Config {
    pub uri: Uri,
    pub method: Method,
    pub headers: HeaderMap,
    pub body: Option<Bytes>,
    pub scenario: String,
    pub step: String,
}

impl H3Config {
    /// Create a default `GET` HTTP/3 request config targeting `uri`.
    #[must_use]
    pub fn new(uri: Uri) -> Self {
        Self {
            uri,
            method: Method::GET,
            headers: HeaderMap::new(),
            body: None,
            scenario: "h3".to_owned(),
            step: "h3".to_owned(),
        }
    }
}

/// Response and timing breakdown from an HTTP/3 request.
#[derive(Debug, Clone)]
pub struct H3Response {
    pub status: StatusCode,
    pub headers: HeaderMap,
    pub body: Bytes,
    pub pinned_addr: SocketAddr,
    pub handshake: HandshakeTimings,
    pub request_duration: Duration,
}

/// SSRF-pinned HTTP/3 (QUIC) client enforcing [`crate::safety::EffectivePolicy`].
pub struct H3Client {
    connector: Arc<ProtocolConnector>,
    quic_config: quinn::ClientConfig,
}

impl H3Client {
    /// Construct an [`H3Client`] from a [`ProtocolConnector`], configuring `rustls` (`ring`)
    /// with ALPN `["h3"]`.
    pub fn new(connector: Arc<ProtocolConnector>) -> Result<Self, ProtocolError> {
        install_rustls_ring_provider();
        let mut tls_cfg: ClientConfig = (*connector.tls_config()).as_ref().clone();
        tls_cfg.alpn_protocols = vec![b"h3".to_vec()];
        let quic_tls = QuicClientConfig::try_from(tls_cfg)
            .map_err(|e| ProtocolError::Http3(format!("invalid QUIC TLS config: {e}")))?;
        let quic_config = quinn::ClientConfig::new(Arc::new(quic_tls));
        Ok(Self {
            connector,
            quic_config,
        })
    }

    /// Dial `config.uri` via SSRF-pinned UDP/QUIC and execute a single HTTP/3 request.
    pub async fn send_request(
        &self,
        config: &H3Config,
        vu_id: u64,
    ) -> Result<H3Response, ProtocolError> {
        let (pinned_addr, server_name, dns_duration, _permit) = self
            .connector
            .resolve_pinned(&config.uri, "https", 443, vu_id, true)
            .await?;

        let bind_addr = match pinned_addr {
            SocketAddr::V4(_) => SocketAddr::new(IpAddr::V4(Ipv4Addr::UNSPECIFIED), 0),
            SocketAddr::V6(_) => SocketAddr::new(IpAddr::V6(Ipv6Addr::UNSPECIFIED), 0),
        };
        let mut endpoint =
            quinn::Endpoint::client(bind_addr).map_err(|source| TransportError::Connect {
                addr: pinned_addr,
                source,
            })?;
        endpoint.set_default_client_config(self.quic_config.clone());

        let connect_timeout = self
            .connector
            .timeouts()
            .connect
            .saturating_add(self.connector.timeouts().tls);
        let handshake_start = Instant::now();
        let connecting = endpoint
            .connect(pinned_addr, &server_name)
            .map_err(|e| ProtocolError::Http3(format!("QUIC connect error: {e}")))?;
        let quic_conn = tokio::time::timeout(connect_timeout, connecting)
            .await
            .map_err(|_| ProtocolError::Timeout {
                phase: TimeoutPhase::Tls,
                elapsed: handshake_start.elapsed().min(connect_timeout),
            })?
            .map_err(|e| TransportError::TlsHandshake {
                host: server_name.clone(),
                reason: e.to_string(),
            })?;
        let quic_duration = handshake_start.elapsed();

        let h3_conn = h3_quinn::Connection::new(quic_conn);
        let (mut driver, mut send_request) = h3::client::new(h3_conn)
            .await
            .map_err(|e| ProtocolError::Http3(format!("HTTP/3 handshake failed: {e}")))?;

        let driver_task = tokio::spawn(async move {
            let _ = poll_fn(|cx| driver.poll_close(cx)).await;
        });

        let mut builder = Request::builder()
            .method(config.method.clone())
            .uri(config.uri.clone());
        for (name, val) in &config.headers {
            builder = builder.header(name, val);
        }
        let req = builder
            .body(())
            .map_err(|e| ProtocolError::Http(e.to_string()))?;

        let req_timeout = self.connector.timeouts().request;
        let req_start = Instant::now();
        let response_fut = async {
            let mut stream = send_request
                .send_request(req)
                .await
                .map_err(|e| ProtocolError::Http3(format!("send_request failed: {e}")))?;

            if let Some(body) = &config.body
                && !body.is_empty()
            {
                stream
                    .send_data(body.clone())
                    .await
                    .map_err(|e| ProtocolError::Http3(format!("send_data failed: {e}")))?;
            }
            stream
                .finish()
                .await
                .map_err(|e| ProtocolError::Http3(format!("stream finish failed: {e}")))?;

            let resp = stream
                .recv_response()
                .await
                .map_err(|e| ProtocolError::Http3(format!("recv_response failed: {e}")))?;
            let (parts, ()) = resp.into_parts();

            let mut body_buf = BytesMut::new();
            while let Some(mut chunk) = stream
                .recv_data()
                .await
                .map_err(|e| ProtocolError::Http3(format!("recv_data failed: {e}")))?
            {
                while chunk.has_remaining() {
                    let s = chunk.chunk();
                    body_buf.extend_from_slice(s);
                    let len = s.len();
                    chunk.advance(len);
                }
            }

            Ok::<(http::response::Parts, Bytes), ProtocolError>((parts, body_buf.freeze()))
        };

        let result = tokio::time::timeout(req_timeout, response_fut)
            .await
            .map_err(|_| ProtocolError::Timeout {
                phase: TimeoutPhase::Request,
                elapsed: req_start.elapsed().min(req_timeout),
            })?;
        let request_duration = req_start.elapsed();

        drop(send_request);
        endpoint.close(0u32.into(), b"done");
        let _ = driver_task.await;

        let (parts, body) = result?;
        Ok(H3Response {
            status: parts.status,
            headers: parts.headers,
            body,
            pinned_addr,
            handshake: HandshakeTimings {
                dns: Some(dns_duration),
                tcp: None,
                tls: Some(quic_duration),
            },
            request_duration,
        })
    }
}

/// Dial `config.uri` through `connector` (SSRF-pinned UDP/QUIC, `EffectivePolicy`-enforced)
/// and execute a single HTTP/3 request.
pub async fn run_h3_request(
    connector: Arc<ProtocolConnector>,
    config: &H3Config,
    vu_id: u64,
) -> Result<H3Response, ProtocolError> {
    let client = H3Client::new(connector)?;
    client.send_request(config, vu_id).await
}

#[cfg(test)]
mod tests {
    use std::net::{IpAddr, Ipv4Addr, SocketAddr};
    use std::sync::Arc;
    use std::time::Duration;

    use bytes::Bytes;
    use http::{Method, Response, StatusCode, Uri};
    use quinn::crypto::rustls::QuicServerConfig;
    use rustls::pki_types::pem::PemObject;
    use rustls::pki_types::{CertificateDer, PrivateKeyDer};

    use super::{H3Client, H3Config, run_h3_request};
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
            cidrs: CidrPermissions::default(),
            abort_on: None,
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
            cidrs: CidrPermissions {
                allow_loopback: true,
                ..Default::default()
            },
            abort_on: None,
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
            cidrs: CidrPermissions::default(),
            abort_on: None,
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

        let cert = rcgen::generate_simple_self_signed(vec![
            "127.0.0.1".to_owned(),
            "localhost".to_owned(),
        ])
        .expect("generate self-signed cert");
        let cert_pem = cert.cert.pem();
        let key_pem = cert.key_pair.serialize_pem();

        let certs: Vec<CertificateDer<'static>> =
            CertificateDer::pem_slice_iter(cert_pem.as_bytes())
                .collect::<Result<Vec<_>, _>>()
                .expect("parse cert pem");
        let key = PrivateKeyDer::from_pem_slice(key_pem.as_bytes()).expect("parse key pem");

        let mut server_tls = rustls::ServerConfig::builder()
            .with_no_client_auth()
            .with_single_cert(certs, key)
            .expect("server tls config");
        server_tls.alpn_protocols = vec![b"h3".to_vec()];
        let quic_server_cfg = QuicServerConfig::try_from(server_tls).expect("quic server config");
        let server_cfg = quinn::ServerConfig::with_crypto(Arc::new(quic_server_cfg));

        let bind_addr = SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0);
        let server_endpoint =
            quinn::Endpoint::server(server_cfg, bind_addr).expect("bind h3 server");
        let server_addr = server_endpoint.local_addr().expect("local addr");

        let server_task = tokio::spawn(async move {
            if let Some(incoming) = server_endpoint.accept().await {
                let conn = incoming.await.expect("accept quic conn");
                let mut h3_conn = h3::server::Connection::new(h3_quinn::Connection::new(conn))
                    .await
                    .expect("h3 server handshake");
                if let Ok(Some(resolver)) = h3_conn.accept().await {
                    let (req, mut stream) =
                        resolver.resolve_request().await.expect("resolve h3 req");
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
            cidrs: CidrPermissions {
                allow_loopback: true,
                allow_loopback_ports: vec![server_addr.port()],
                ..Default::default()
            },
            abort_on: None,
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
        assert!(resp.handshake.tls.is_some());

        let _ = server_task.await;
    }
}

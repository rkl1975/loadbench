use std::collections::HashMap;
use std::future::poll_fn;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::sync::{Arc, RwLock};
use std::time::{Duration, Instant};

use bytes::{Buf, Bytes, BytesMut};
use http::{HeaderMap, Method, Request, StatusCode, Uri};
use quinn::crypto::rustls::{HandshakeData, QuicClientConfig};
use rustls::ClientConfig;

use super::super::{ProtocolConnector, ProtocolError};
use super::alt_svc::{AltSvcEntry, parse_alt_svc_headers};
use super::timing::{H3RunSummary, H3TimingRecorder};
use crate::transport::{
    HandshakeTimings, TimeoutPhase, TransportError, install_rustls_ring_provider,
};

/// Maximum buffered HTTP/3 response body size (16 MiB).
pub const MAX_H3_RESPONSE_BODY_BYTES: usize = 16 * 1024 * 1024;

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
    pub negotiated_alpn: String,
    pub alt_svc: Vec<AltSvcEntry>,
    pub handshake: HandshakeTimings,
    pub quic_handshake_duration: Duration,
    pub request_duration: Duration,
}

/// RAII guard ensuring an active QUIC connection and HTTP/3 driver task are closed
/// and boundedly joined/aborted on every exit path (including timeout and cancellation).
struct H3ConnectionGuard {
    conn: quinn::Connection,
    driver_task: Option<tokio::task::JoinHandle<()>>,
}

impl H3ConnectionGuard {
    fn new(conn: quinn::Connection, driver_task: tokio::task::JoinHandle<()>) -> Self {
        Self {
            conn,
            driver_task: Some(driver_task),
        }
    }

    async fn shutdown(mut self) {
        self.conn.close(0u32.into(), b"done");
        if let Some(mut task) = self.driver_task.take()
            && tokio::time::timeout(Duration::from_millis(250), &mut task)
                .await
                .is_err()
        {
            task.abort();
            let _ = task.await;
        }
    }
}

impl Drop for H3ConnectionGuard {
    fn drop(&mut self) {
        if let Some(task) = self.driver_task.take() {
            self.conn.close(0u32.into(), b"cancelled");
            task.abort();
        }
    }
}

/// SSRF-pinned HTTP/3 (QUIC) client enforcing [`crate::safety::EffectivePolicy`].
///
/// Pools lazy IPv4 (`0.0.0.0:0`) and IPv6 (`[::]:0`) `quinn::Endpoint` instances across
/// requests and VUs while closing per-request QUIC connections promptly on completion,
/// timeout, or cancellation.
pub struct H3Client {
    connector: Arc<ProtocolConnector>,
    quic_config: quinn::ClientConfig,
    origin_quic_configs: RwLock<HashMap<(String, u16), quinn::ClientConfig>>,
    v4_endpoint: tokio::sync::OnceCell<quinn::Endpoint>,
    v6_endpoint: tokio::sync::OnceCell<quinn::Endpoint>,
    pub(super) max_response_bytes: usize,
}

impl Drop for H3Client {
    fn drop(&mut self) {
        if let Some(ep) = self.v4_endpoint.get() {
            ep.close(0u32.into(), b"client_dropped");
        }
        if let Some(ep) = self.v6_endpoint.get() {
            ep.close(0u32.into(), b"client_dropped");
        }
    }
}

impl H3Client {
    /// Construct an [`H3Client`] from a [`ProtocolConnector`], configuring `rustls` (`ring`)
    /// with ALPN `["h3"]`.
    pub fn new(connector: Arc<ProtocolConnector>) -> Result<Self, ProtocolError> {
        install_rustls_ring_provider();
        let quic_config = Self::build_quic_config(&connector)?;
        Ok(Self {
            connector,
            quic_config,
            origin_quic_configs: RwLock::new(HashMap::new()),
            v4_endpoint: tokio::sync::OnceCell::new(),
            v6_endpoint: tokio::sync::OnceCell::new(),
            max_response_bytes: MAX_H3_RESPONSE_BODY_BYTES,
        })
    }

    /// Override the maximum buffered HTTP/3 response body size (default: [`MAX_H3_RESPONSE_BODY_BYTES`]).
    #[must_use]
    pub fn with_max_response_bytes(mut self, max_bytes: usize) -> Self {
        self.max_response_bytes = max_bytes;
        self
    }

    fn build_quic_config(
        connector: &ProtocolConnector,
    ) -> Result<quinn::ClientConfig, ProtocolError> {
        let mut tls_cfg: ClientConfig = connector.build_fresh_tls_config()?;
        tls_cfg.alpn_protocols = vec![b"h3".to_vec()];
        let quic_tls = QuicClientConfig::try_from(tls_cfg)
            .map_err(|e| ProtocolError::Http3(format!("invalid QUIC TLS config: {e}")))?;
        Ok(quinn::ClientConfig::new(Arc::new(quic_tls)))
    }

    /// Return a dedicated [`quinn::ClientConfig`] for `(host, port)`, isolating TLS session
    /// resumption stores across distinct ports and origins even on a shared [`H3Client`].
    pub fn quic_config_for_origin(
        &self,
        host: &str,
        port: u16,
    ) -> Result<quinn::ClientConfig, ProtocolError> {
        let key = (host.to_ascii_lowercase(), port);
        if let Some(existing) = self
            .origin_quic_configs
            .read()
            .unwrap_or_else(|p| p.into_inner())
            .get(&key)
        {
            return Ok(existing.clone());
        }
        let built = Self::build_quic_config(&self.connector)?;
        let mut guard = self
            .origin_quic_configs
            .write()
            .unwrap_or_else(|p| p.into_inner());
        Ok(guard.entry(key).or_insert(built).clone())
    }

    /// Return the underlying [`ProtocolConnector`].
    #[must_use]
    pub const fn connector(&self) -> &Arc<ProtocolConnector> {
        &self.connector
    }

    /// Return the local socket addresses of lazily initialized IPv4 and IPv6 endpoints, if any.
    #[must_use]
    // allow-public-api: used by h3_integration
    pub fn endpoint_local_addrs(&self) -> (Option<SocketAddr>, Option<SocketAddr>) {
        (
            self.v4_endpoint.get().and_then(|ep| ep.local_addr().ok()),
            self.v6_endpoint.get().and_then(|ep| ep.local_addr().ok()),
        )
    }

    async fn endpoint_for_addr(
        &self,
        pinned_addr: SocketAddr,
    ) -> Result<&quinn::Endpoint, ProtocolError> {
        let (cell, bind_addr) = match pinned_addr {
            SocketAddr::V4(_) => (
                &self.v4_endpoint,
                SocketAddr::new(IpAddr::V4(Ipv4Addr::UNSPECIFIED), 0),
            ),
            SocketAddr::V6(_) => (
                &self.v6_endpoint,
                SocketAddr::new(IpAddr::V6(Ipv6Addr::UNSPECIFIED), 0),
            ),
        };
        cell.get_or_try_init(|| async move {
            let mut ep =
                quinn::Endpoint::client(bind_addr).map_err(|source| TransportError::Connect {
                    addr: pinned_addr,
                    source,
                })?;
            ep.set_default_client_config(self.quic_config.clone());
            Ok(ep)
        })
        .await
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

        // Build the HTTP request before opening any UDP/QUIC endpoint so invalid
        // method/URI/header inputs fail cleanly without touching the network.
        let mut builder = Request::builder()
            .method(config.method.clone())
            .uri(config.uri.clone());
        for (name, val) in &config.headers {
            builder = builder.header(name, val);
        }
        let req = builder
            .body(())
            .map_err(|e| ProtocolError::Http(e.to_string()))?;

        let endpoint = self.endpoint_for_addr(pinned_addr).await?;
        let quic_cfg = self.quic_config_for_origin(&server_name, pinned_addr.port())?;

        let connect_timeout = self
            .connector
            .timeouts()
            .connect
            .saturating_add(self.connector.timeouts().tls);
        let handshake_start = Instant::now();
        let connecting = endpoint
            .connect_with(quic_cfg, pinned_addr, &server_name)
            .map_err(|e| ProtocolError::Http3(format!("QUIC connect error: {e}")))?;
        let quic_conn = match tokio::time::timeout(connect_timeout, connecting).await {
            Ok(Ok(conn)) => conn,
            Ok(Err(e)) => {
                return Err(TransportError::TlsHandshake {
                    host: server_name.clone(),
                    reason: e.to_string(),
                }
                .into());
            }
            Err(_) => {
                return Err(ProtocolError::Timeout {
                    phase: TimeoutPhase::Tls,
                    elapsed: handshake_start.elapsed().min(connect_timeout),
                });
            }
        };
        let quic_duration = handshake_start.elapsed();
        let negotiated_alpn = match verify_h3_alpn(&quic_conn) {
            Ok(alpn) => alpn,
            Err(err) => {
                quic_conn.close(0u32.into(), b"alpn_mismatch");
                return Err(err);
            }
        };

        let h3_conn = h3_quinn::Connection::new(quic_conn.clone());
        let (mut driver, mut send_request) = match h3::client::new(h3_conn).await {
            Ok(parts) => parts,
            Err(e) => {
                quic_conn.close(0u32.into(), b"h3_handshake_failed");
                return Err(ProtocolError::Http3(format!(
                    "HTTP/3 handshake failed: {e}"
                )));
            }
        };

        let driver_task = tokio::spawn(async move {
            let _ = poll_fn(|cx| driver.poll_close(cx)).await;
        });
        let guard = H3ConnectionGuard::new(quic_conn, driver_task);

        let req_timeout = self.connector.timeouts().request;
        let req_start = Instant::now();
        let response_fut = async {
            let mut stream = send_request
                .send_request(req)
                .await
                .map_err(|e| ProtocolError::Http3(format!("send_request failed: {e}")))?;

            // RFC 9114 §4.1.2: a server MAY send a complete response and then abort reading
            // the request stream (STOP_SENDING) before the client's body/FIN arrives, and
            // "clients MUST NOT discard complete responses as a result of having their request
            // terminated abruptly". A send-side failure is therefore only fatal if no response
            // can be read afterwards; otherwise the race between our FIN and the server's
            // STOP_SENDING surfaces as a spurious transport error under load.
            let send_result: Result<(), ProtocolError> = async {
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
                    .map_err(|e| ProtocolError::Http3(format!("stream finish failed: {e}")))
            }
            .await;

            let resp = match stream.recv_response().await {
                Ok(resp) => resp,
                Err(e) => {
                    return Err(send_result.err().unwrap_or_else(|| {
                        ProtocolError::Http3(format!("recv_response failed: {e}"))
                    }));
                }
            };
            let (parts, ()) = resp.into_parts();

            let max_bytes = self.max_response_bytes;
            let mut body_buf = BytesMut::new();
            while let Some(mut chunk) = stream
                .recv_data()
                .await
                .map_err(|e| ProtocolError::Http3(format!("recv_data failed: {e}")))?
            {
                while chunk.has_remaining() {
                    let s = chunk.chunk();
                    let new_len = body_buf.len().checked_add(s.len()).ok_or_else(|| {
                        ProtocolError::Http3(format!(
                            "HTTP/3 response body exceeds maximum allowed size ({max_bytes} bytes)"
                        ))
                    })?;
                    if new_len > max_bytes {
                        return Err(ProtocolError::Http3(format!(
                            "HTTP/3 response body exceeds maximum allowed size ({max_bytes} bytes)"
                        )));
                    }
                    body_buf.extend_from_slice(s);
                    let len = s.len();
                    chunk.advance(len);
                }
            }

            Ok::<(http::response::Parts, Bytes), ProtocolError>((parts, body_buf.freeze()))
        };

        let timed_result = tokio::time::timeout(req_timeout, response_fut).await;
        let request_duration = req_start.elapsed();

        drop(send_request);
        guard.shutdown().await;

        let inner_result = timed_result.map_err(|_| ProtocolError::Timeout {
            phase: TimeoutPhase::Request,
            elapsed: request_duration.min(req_timeout),
        })?;
        let (parts, body) = inner_result?;
        let alt_svc = parse_alt_svc_headers(&parts.headers);
        Ok(H3Response {
            status: parts.status,
            headers: parts.headers,
            body,
            pinned_addr,
            negotiated_alpn,
            alt_svc,
            handshake: HandshakeTimings {
                dns: Some(dns_duration),
                tcp: None,
                tls: Some(quic_duration),
            },
            quic_handshake_duration: quic_duration,
            request_duration,
        })
    }
}

fn verify_h3_alpn(conn: &quinn::Connection) -> Result<String, ProtocolError> {
    let hs_any = conn
        .handshake_data()
        .ok_or_else(|| ProtocolError::Http3("missing QUIC handshake data for ALPN".to_owned()))?;
    let hs = hs_any
        .downcast::<HandshakeData>()
        .map_err(|_| ProtocolError::Http3("unexpected QUIC handshake data type".to_owned()))?;
    match hs.protocol.as_deref() {
        Some(b"h3") => Ok("h3".to_owned()),
        Some(other) => Err(ProtocolError::Http3(format!(
            "ALPN 'h3' not negotiated (got '{}')",
            String::from_utf8_lossy(other)
        ))),
        None => Err(ProtocolError::Http3(
            "ALPN 'h3' not negotiated (server sent no ALPN)".to_owned(),
        )),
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

/// Execute a sequence of HTTP/3 requests through `connector`, recording QUIC handshake
/// and H3 stream latencies separately into `Histogram<u32>` shards and `Histogram<u64>`
/// aggregates.
pub async fn run_h3_requests(
    connector: Arc<ProtocolConnector>,
    configs: &[H3Config],
    vu_id: u64,
) -> Result<H3RunSummary, ProtocolError> {
    let client = H3Client::new(connector)?;
    let mut recorder = H3TimingRecorder::new()?;
    for cfg in configs {
        let resp = client.send_request(cfg, vu_id).await?;
        recorder.record_response(cfg, resp)?;
    }
    recorder.finish().await
}

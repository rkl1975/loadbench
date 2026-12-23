//! Core transport configuration, request/response types, errors, and TLS provider helpers.

use std::io;
use std::net::{IpAddr, SocketAddr};
use std::sync::Arc;
use std::time::Duration;

use bytes::Bytes;
use http::{HeaderMap, HeaderName, HeaderValue, Method, StatusCode, Uri};
use thiserror::Error;

use super::multipart::MultipartForm;
use crate::safety::SsrfError;
use crate::transport::dns::DnsError;

/// Maximum buffered HTTP response body size (16 MiB).
pub const MAX_RESPONSE_BODY_BYTES: usize = 16 * 1024 * 1024;

/// Return the pure-Rust `ring` `CryptoProvider` for `rustls` builders.
///
/// `rustls` 0.23.48+ deprecates `ring::default_provider()` in favor of
/// post-quantum-capable providers (`aws-lc-rs`), which are banned in
/// `deny.toml` to preserve the pure-Rust / zero-C-lib invariant.
#[allow(deprecated)]
pub fn rustls_ring_provider() -> Arc<rustls::crypto::CryptoProvider> {
    Arc::new(rustls::crypto::ring::default_provider())
}

/// Install the `rustls` `ring` crypto provider as process default (idempotent).
#[allow(deprecated)]
pub fn install_rustls_ring_provider() {
    if rustls::crypto::CryptoProvider::get_default().is_none() {
        let _ = rustls::crypto::ring::default_provider().install_default();
    }
}

/// Connection pooling mode.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum PoolMode {
    /// Dedicated connection per `(vu_id, scheme, authority)`.
    #[default]
    PerVu,
    /// Shared H2/H1 pool keyed by `(slot % h2_connections_per_host, scheme, authority)`.
    Pooled { h2_connections_per_host: usize },
}

/// Negotiated HTTP protocol.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum HttpProtocol {
    Http1,
    Http2,
}

/// Mandatory transport timeouts (§3.3).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct TransportTimeouts {
    pub connect: Duration,
    pub tls: Duration,
    pub request: Duration,
    pub graceful_stop: Duration,
}

impl Default for TransportTimeouts {
    fn default() -> Self {
        Self {
            connect: Duration::from_secs(5),
            tls: Duration::from_secs(5),
            request: Duration::from_secs(30),
            graceful_stop: Duration::from_secs(10),
        }
    }
}

/// Optional custom CA bundle and client mTLS identity (PEM-encoded).
#[derive(Debug, Clone, Default)]
pub struct TlsOptions {
    /// Additional PEM-encoded CA certificates to trust alongside `webpki-roots`.
    pub custom_ca_pem: Option<Vec<u8>>,
    /// Client mTLS certificate chain (PEM-encoded).
    pub client_cert_pem: Option<Vec<u8>>,
    /// Client mTLS private key (PEM-encoded).
    pub client_key_pem: Option<Vec<u8>>,
    /// ALPN protocols advertised during TLS handshake. Defaults to `["h2", "http/1.1"]`.
    pub alpn_protocols: Option<Vec<Vec<u8>>>,
}

/// Configuration for [`TransportPool`](super::TransportPool).
#[derive(Debug, Clone)]
pub struct TransportConfig {
    pub pool_mode: PoolMode,
    pub timeouts: TransportTimeouts,
    pub local_ips: Vec<IpAddr>,
    pub tls: TlsOptions,
}

impl Default for TransportConfig {
    fn default() -> Self {
        Self {
            pool_mode: PoolMode::PerVu,
            timeouts: TransportTimeouts::default(),
            local_ips: Vec::new(),
            tls: TlsOptions::default(),
        }
    }
}

/// Request body variants supported by the transport.
#[derive(Debug, Clone, Default)]
pub enum RequestBody {
    #[default]
    Empty,
    Bytes(Bytes),
    Multipart(MultipartForm),
}

/// Outgoing HTTP request specification.
#[derive(Debug, Clone)]
pub struct TransportRequest {
    pub method: Method,
    pub uri: Uri,
    pub headers: HeaderMap,
    pub body: RequestBody,
}

/// Cold-handshake-only timing deltas (`None` when `conn_reused == true`).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct HandshakeTimings {
    pub dns: Option<Duration>,
    pub tcp: Option<Duration>,
    pub tls: Option<Duration>,
}

/// Transport response with instrumentation metadata.
#[derive(Debug, Clone)]
pub struct TransportResponse {
    pub status: StatusCode,
    pub headers: HeaderMap,
    pub body: Bytes,
    pub conn_reused: bool,
    pub protocol: HttpProtocol,
    pub handshake: HandshakeTimings,
    pub duration: Duration,
}

/// Phase at which a timeout occurred.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TimeoutPhase {
    Connect,
    Tls,
    Request,
}

impl std::fmt::Display for TimeoutPhase {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Connect => write!(f, "connect"),
            Self::Tls => write!(f, "tls"),
            Self::Request => write!(f, "request"),
        }
    }
}

/// Errors produced by [`TransportPool`](super::TransportPool).
#[derive(Debug, Error)]
pub enum TransportError {
    #[error("invalid URI '{0}': missing scheme or authority")]
    InvalidUri(String),
    #[error("unsupported URI scheme '{0}'")]
    UnsupportedScheme(String),
    #[error("TLS configuration error: {0}")]
    TlsConfig(String),
    #[error("DNS error: {0}")]
    Dns(#[from] DnsError),
    #[error("TCP connect error to {addr}: {source}")]
    Connect {
        addr: SocketAddr,
        #[source]
        source: io::Error,
    },
    #[error("no local IP matching address family of remote {0}")]
    NoMatchingLocalIp(SocketAddr),
    #[error("TLS handshake error with '{host}': {reason}")]
    TlsHandshake { host: String, reason: String },
    #[error("HTTP error: {0}")]
    Http(String),
    #[error("error=timeout phase={phase} elapsed_ms={}", elapsed.as_millis())]
    Timeout {
        phase: TimeoutPhase,
        elapsed: Duration,
    },
    #[error("iteration interrupted by shutdown")]
    Interrupted,
    #[error("SSRF policy violation: {0}")]
    Ssrf(#[from] SsrfError),
    /// Per-request signing (e.g. AWS SigV4) failed; never contains secret material.
    #[error("request signing error: {0}")]
    RequestSigning(String),
}

/// Helper to build an HTTP [`HeaderMap`] from string pairs.
pub fn header_map_from_pairs<'a>(
    pairs: impl IntoIterator<Item = (&'a str, &'a str)>,
) -> Result<HeaderMap, TransportError> {
    let mut map = HeaderMap::new();
    for (k, v) in pairs {
        let name = HeaderName::from_bytes(k.as_bytes())
            .map_err(|e| TransportError::Http(e.to_string()))?;
        let val = HeaderValue::from_str(v).map_err(|e| TransportError::Http(e.to_string()))?;
        map.insert(name, val);
    }
    Ok(map)
}

//! Explicit `hyper::client::conn::{http1, http2}` transport, `tokio-rustls` (`ring`),
//! connection pooling, `cookie_store`, multipart bodies, cold-handshake timings, and timeouts.

use std::collections::HashMap;
use std::io;
use std::net::{IpAddr, SocketAddr};
use std::pin::Pin;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
use std::task::{Context, Poll};
use std::time::{Duration, Instant};

use bytes::{BufMut, Bytes, BytesMut};
use cookie_store::CookieStore;
use http::header::{CONTENT_TYPE, COOKIE, HOST, SET_COOKIE};
use http::{HeaderMap, HeaderName, HeaderValue, Method, Request, StatusCode, Uri};
use http_body_util::{BodyExt, Full, Limited};
use hyper::client::conn::{http1, http2};
use hyper::rt::{Executor, Read, ReadBufCursor, Write};
use rustls::pki_types::pem::PemObject;
use rustls::pki_types::{CertificateDer, PrivateKeyDer, ServerName};
use rustls::{ClientConfig, RootCertStore};
use thiserror::Error;
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use tokio::net::{TcpSocket, TcpStream};
use tokio::sync::{Mutex, Notify, watch};
use tokio_rustls::TlsConnector;
use url::Url;

use super::client_cert::RotatingClientCert;
use super::dns::{DnsError, SharedDnsResolver};
use super::sigv4::SigV4Credentials;
use super::transport_auth::SigV4RequestSigner;
use crate::safety::{SsrfError, SsrfPolicy};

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
    /// Dedicated connection per `(vu_id, authority)`.
    #[default]
    PerVu,
    /// Shared H2/H1 pool keyed by `(slot % h2_connections_per_host, authority)`.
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

/// Configuration for [`TransportPool`].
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

/// A single part in a `multipart/form-data` request body.
#[derive(Debug, Clone)]
pub struct MultipartPart {
    pub name: String,
    pub filename: Option<String>,
    pub content_type: Option<String>,
    pub data: Bytes,
}

/// A `multipart/form-data` request body builder.
#[derive(Debug, Clone)]
pub struct MultipartForm {
    pub boundary: String,
    pub parts: Vec<MultipartPart>,
}

impl MultipartForm {
    /// Create a new multipart form with a deterministic or unique boundary.
    pub fn new(boundary: impl Into<String>) -> Self {
        Self {
            boundary: boundary.into(),
            parts: Vec::new(),
        }
    }

    /// Add a text field part.
    pub fn text(mut self, name: impl Into<String>, value: impl Into<Bytes>) -> Self {
        self.parts.push(MultipartPart {
            name: name.into(),
            filename: None,
            content_type: None,
            data: value.into(),
        });
        self
    }

    /// Add a binary/file part.
    pub fn file(
        mut self,
        name: impl Into<String>,
        filename: impl Into<String>,
        content_type: Option<String>,
        data: impl Into<Bytes>,
    ) -> Self {
        self.parts.push(MultipartPart {
            name: name.into(),
            filename: Some(filename.into()),
            content_type,
            data: data.into(),
        });
        self
    }

    /// Encode the multipart body and return `(content_type_header, body_bytes)`.
    pub fn encode(&self) -> (String, Bytes) {
        let mut buf = BytesMut::new();
        for part in &self.parts {
            buf.put_slice(b"--");
            buf.put_slice(self.boundary.as_bytes());
            buf.put_slice(b"\r\nContent-Disposition: form-data; name=\"");
            buf.put_slice(part.name.as_bytes());
            buf.put_slice(b"\"");
            if let Some(filename) = &part.filename {
                buf.put_slice(b"; filename=\"");
                buf.put_slice(filename.as_bytes());
                buf.put_slice(b"\"");
            }
            buf.put_slice(b"\r\n");
            if let Some(ct) = &part.content_type {
                buf.put_slice(b"Content-Type: ");
                buf.put_slice(ct.as_bytes());
                buf.put_slice(b"\r\n");
            }
            buf.put_slice(b"\r\n");
            buf.put_slice(&part.data);
            buf.put_slice(b"\r\n");
        }
        buf.put_slice(b"--");
        buf.put_slice(self.boundary.as_bytes());
        buf.put_slice(b"--\r\n");

        let content_type = format!("multipart/form-data; boundary={}", self.boundary);
        (content_type, buf.freeze())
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

/// Per-VU cookie jar backed by `cookie_store::CookieStore`.
#[derive(Debug, Default)]
pub struct VuCookieJar {
    store: std::sync::Mutex<CookieStore>,
}

impl VuCookieJar {
    pub fn new() -> Self {
        Self::default()
    }

    /// Drop every stored cookie (warm-pool worker reset, M8 #176).
    pub fn clear(&self) {
        self.store
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .clear();
    }

    fn apply_request_cookies(&self, url: &Url, headers: &mut HeaderMap) {
        if headers.contains_key(COOKIE) {
            return;
        }
        let guard = self.store.lock().expect("cookie store lock poisoned");
        let cookie_header: String = guard
            .get_request_values(url)
            .map(|(name, val)| format!("{name}={val}"))
            .collect::<Vec<_>>()
            .join("; ");
        if !cookie_header.is_empty()
            && let Ok(val) = HeaderValue::from_str(&cookie_header)
        {
            headers.insert(COOKIE, val);
        }
    }

    fn store_response_cookies(&self, url: &Url, headers: &HeaderMap) {
        let mut guard = self.store.lock().expect("cookie store lock poisoned");
        for val in headers.get_all(SET_COOKIE) {
            if let Ok(s) = val.to_str() {
                let _ = guard.parse(s, url);
            }
        }
    }
}

/// Shutdown coordinator tracking in-flight requests and `interrupted_iterations`.
#[derive(Debug)]
pub struct ShutdownController {
    tx: watch::Sender<bool>,
    rx: watch::Receiver<bool>,
    shutting_down: AtomicBool,
    in_flight: AtomicUsize,
    interrupted_iterations: AtomicU64,
    drained: Notify,
}

impl ShutdownController {
    pub fn new() -> Arc<Self> {
        let (tx, rx) = watch::channel(false);
        Arc::new(Self {
            tx,
            rx,
            shutting_down: AtomicBool::new(false),
            in_flight: AtomicUsize::new(0),
            interrupted_iterations: AtomicU64::new(0),
            drained: Notify::new(),
        })
    }

    /// Signal all in-flight and future requests to stop.
    pub fn trigger_shutdown(&self) {
        self.shutting_down.store(true, Ordering::SeqCst);
        let _ = self.tx.send(true);
    }

    /// Returns `true` if shutdown has been triggered.
    pub fn is_shutting_down(&self) -> bool {
        self.shutting_down.load(Ordering::SeqCst)
    }

    /// Number of iterations aborted mid-flight due to shutdown.
    pub fn interrupted_iterations(&self) -> u64 {
        self.interrupted_iterations.load(Ordering::Relaxed)
    }

    /// Number of currently active in-flight requests.
    pub fn in_flight(&self) -> usize {
        self.in_flight.load(Ordering::Relaxed)
    }

    /// Wait up to `graceful_stop` for in-flight requests to drain.
    /// Returns `true` if all in-flight requests drained before the deadline.
    pub async fn wait_graceful_stop(&self, graceful_stop: Duration) -> bool {
        self.trigger_shutdown();
        if self.in_flight.load(Ordering::SeqCst) == 0 {
            return true;
        }
        tokio::time::timeout(graceful_stop, async {
            loop {
                let notified = self.drained.notified();
                if self.in_flight.load(Ordering::SeqCst) == 0 {
                    return;
                }
                notified.await;
            }
        })
        .await
        .is_ok()
    }

    fn subscribe(&self) -> watch::Receiver<bool> {
        self.rx.clone()
    }

    fn enter_flight(self: &Arc<Self>) -> InFlightGuard {
        self.in_flight.fetch_add(1, Ordering::SeqCst);
        InFlightGuard {
            controller: Arc::clone(self),
        }
    }

    fn record_interrupted(&self) {
        self.interrupted_iterations.fetch_add(1, Ordering::Relaxed);
    }
}

struct InFlightGuard {
    controller: Arc<ShutdownController>,
}

impl Drop for InFlightGuard {
    fn drop(&mut self) {
        if self.controller.in_flight.fetch_sub(1, Ordering::SeqCst) == 1 {
            self.controller.drained.notify_waiters();
        }
    }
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

/// Errors produced by [`TransportPool`].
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

struct ResponseMeta {
    conn_reused: bool,
    protocol: HttpProtocol,
    handshake: HandshakeTimings,
    elapsed: Duration,
}

#[derive(Debug, Clone, PartialEq, Eq, Hash)]
enum PoolKey {
    PerVu { vu_id: u64, authority: String },
    Pooled { slot: usize, authority: String },
}

enum ConnSender {
    Http1(http1::SendRequest<Full<Bytes>>),
    Http2(http2::SendRequest<Full<Bytes>>),
}

impl ConnSender {
    fn protocol(&self) -> HttpProtocol {
        match self {
            Self::Http1(_) => HttpProtocol::Http1,
            Self::Http2(_) => HttpProtocol::Http2,
        }
    }
}

/// Per-origin `(host, port)` TLS configs, tagged with the client-cert generation they were
/// built for.
type OriginTlsConfigs = HashMap<(String, u16), (u64, Arc<ClientConfig>)>;

/// Output of `TransportPool::prepare_request`.
type PreparedRequest = (Request<Full<Bytes>>, HttpProtocol, bool, HandshakeTimings);

/// Explicit `hyper::client::conn::{http1, http2}` connection pool.
pub struct TransportPool {
    config: TransportConfig,
    tls_config: Arc<ClientConfig>,
    /// Per-origin configs tagged with the client-cert generation they were built for.
    origin_tls_configs: std::sync::RwLock<OriginTlsConfigs>,
    client_cert_resolver: Option<Arc<RotatingClientCert>>,
    request_signer: Option<Arc<SigV4RequestSigner>>,
    dns: SharedDnsResolver,
    pool: Mutex<HashMap<PoolKey, Arc<Mutex<Option<ConnSender>>>>>,
    local_ip_rr: AtomicUsize,
    shutdown: Arc<ShutdownController>,
    ssrf_policy: Option<SsrfPolicy>,
    max_response_bytes: usize,
}

impl TransportPool {
    /// Build a new [`TransportPool`] with a base `Arc<rustls::ClientConfig>` and per-origin
    /// TLS session stores.
    pub fn new(
        config: TransportConfig,
        dns: SharedDnsResolver,
        shutdown: Arc<ShutdownController>,
    ) -> Result<Self, TransportError> {
        install_rustls_ring_provider();
        let tls_config = Arc::new(build_client_config(&config.tls)?);
        Ok(Self {
            config,
            tls_config,
            origin_tls_configs: std::sync::RwLock::new(HashMap::new()),
            dns,
            pool: Mutex::new(HashMap::new()),
            local_ip_rr: AtomicUsize::new(0),
            shutdown,
            ssrf_policy: None,
            max_response_bytes: MAX_RESPONSE_BODY_BYTES,
            client_cert_resolver: None,
            request_signer: None,
        })
    }

    /// Present the client identity from a [`RotatingClientCert`] on every new TLS handshake
    /// (`ClientConfig::with_client_cert_resolver`). Rotation never drops pooled connections;
    /// per-origin configs (and their session-resumption caches) are rebuilt lazily after each
    /// rotation so resumed sessions cannot keep the old identity.
    ///
    /// # Errors
    /// [`TransportError::TlsConfig`] when [`TlsOptions`] already carries a static client
    /// certificate / key (the two are mutually exclusive) or the config cannot be built.
    pub fn with_client_cert_resolver(
        mut self,
        resolver: Arc<RotatingClientCert>,
    ) -> Result<Self, TransportError> {
        self.tls_config = Arc::new(build_client_config_with_resolver(
            &self.config.tls,
            Some(Arc::clone(&resolver)),
        )?);
        self.origin_tls_configs
            .write()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .clear();
        self.client_cert_resolver = Some(resolver);
        Ok(self)
    }

    /// Sign every request with `signer` (AWS SigV4) inside `prepare_request`, after
    /// `before_request` hook mutations (applied by the caller before `execute`) and after
    /// `Host` / cookie / multipart `Content-Type` insertion.
    pub fn set_request_signer(&mut self, signer: Arc<SigV4RequestSigner>) {
        self.request_signer = Some(signer);
    }

    /// Builder form of [`Self::set_request_signer`].
    #[must_use]
    pub fn with_request_signer(mut self, signer: Arc<SigV4RequestSigner>) -> Self {
        self.set_request_signer(signer);
        self
    }

    /// The configured per-request signer, if any.
    #[must_use]
    pub fn request_signer(&self) -> Option<&Arc<SigV4RequestSigner>> {
        self.request_signer.as_ref()
    }

    /// The configured rotating client-certificate resolver, if any.
    #[must_use]
    pub fn client_cert_resolver(&self) -> Option<&Arc<RotatingClientCert>> {
        self.client_cert_resolver.as_ref()
    }

    /// Attach an [`SsrfPolicy`] to enforce pre-connect canonical CIDR filtering and IP pinning.
    pub fn with_ssrf_policy(mut self, policy: SsrfPolicy) -> Self {
        self.ssrf_policy = Some(policy);
        self
    }

    /// Override the maximum buffered response body size (default: [`MAX_RESPONSE_BODY_BYTES`]).
    #[must_use]
    pub fn with_max_response_bytes(mut self, max_bytes: usize) -> Self {
        self.max_response_bytes = max_bytes;
        self
    }

    /// Return the configured [`SsrfPolicy`], if any.
    pub fn ssrf_policy(&self) -> Option<&SsrfPolicy> {
        self.ssrf_policy.as_ref()
    }

    /// Return a reference to the base `Arc<rustls::ClientConfig>`.
    pub fn tls_config(&self) -> &Arc<ClientConfig> {
        &self.tls_config
    }

    /// Return the dedicated `Arc<rustls::ClientConfig>` for `(host, port)`, isolating TLS
    /// session resumption stores across distinct ports/origins.
    pub fn tls_config_for_origin(
        &self,
        host: &str,
        port: u16,
    ) -> Result<Arc<ClientConfig>, TransportError> {
        let key = (host.to_ascii_lowercase(), port);
        let generation = self
            .client_cert_resolver
            .as_ref()
            .map_or(0, |r| r.generation());
        if let Some((built_for, existing)) = self
            .origin_tls_configs
            .read()
            .unwrap_or_else(|p| p.into_inner())
            .get(&key)
            && *built_for == generation
        {
            return Ok(Arc::clone(existing));
        }
        let built = Arc::new(build_client_config_with_resolver(
            &self.config.tls,
            self.client_cert_resolver.clone(),
        )?);
        let mut guard = self
            .origin_tls_configs
            .write()
            .unwrap_or_else(|p| p.into_inner());
        let entry = guard
            .entry(key)
            .or_insert_with(|| (generation, Arc::clone(&built)));
        if entry.0 != generation {
            *entry = (generation, built);
        }
        Ok(Arc::clone(&entry.1))
    }

    /// Return the [`ShutdownController`] attached to this pool.
    pub fn shutdown(&self) -> &Arc<ShutdownController> {
        &self.shutdown
    }

    /// Return the number of cached pooled connections currently tracked.
    pub fn open_connections(&self) -> usize {
        self.pool.try_lock().map(|g| g.len()).unwrap_or(0)
    }

    /// Drop every pooled connection and cached per-origin TLS config (warm-pool worker reset,
    /// M8 #176). Returns the number of pooled connection slots removed.
    pub async fn clear(&self) -> usize {
        let removed = {
            let mut guard = self.pool.lock().await;
            let n = guard.len();
            guard.clear();
            n
        };
        self.origin_tls_configs
            .write()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .clear();
        removed
    }

    /// Execute an HTTP request for `vu_id` and `slot` (used when `PoolMode::Pooled`).
    pub async fn execute(
        &self,
        vu_id: u64,
        slot: usize,
        req: TransportRequest,
        cookies: Option<&VuCookieJar>,
    ) -> Result<TransportResponse, TransportError> {
        self.execute_with_policy(vu_id, slot, req, cookies, self.ssrf_policy.as_ref())
            .await
    }

    pub(crate) async fn execute_with_policy(
        &self,
        vu_id: u64,
        slot: usize,
        req: TransportRequest,
        cookies: Option<&VuCookieJar>,
        ssrf_policy: Option<&SsrfPolicy>,
    ) -> Result<TransportResponse, TransportError> {
        self.execute_hop(vu_id, slot, req, cookies, ssrf_policy, true)
            .await
    }

    /// Like [`Self::execute_with_policy`], with per-request signing controlled by `sign`
    /// (redirect hops that left the original origin are never signed).
    pub(crate) async fn execute_hop(
        &self,
        vu_id: u64,
        slot: usize,
        req: TransportRequest,
        cookies: Option<&VuCookieJar>,
        ssrf_policy: Option<&SsrfPolicy>,
        sign: bool,
    ) -> Result<TransportResponse, TransportError> {
        if self.shutdown.is_shutting_down() {
            self.shutdown.record_interrupted();
            return Err(TransportError::Interrupted);
        }

        let _flight = self.shutdown.enter_flight();
        let mut shutdown_rx = self.shutdown.subscribe();
        let req_timeout = self.config.timeouts.request;
        let overall_start = Instant::now();

        let fut = self.execute_inner(vu_id, slot, req, cookies, ssrf_policy, overall_start, sign);

        tokio::select! {
            biased;
            _ = wait_for_shutdown(&mut shutdown_rx) => {
                self.shutdown.record_interrupted();
                Err(TransportError::Interrupted)
            }
            timed = tokio::time::timeout(req_timeout, fut) => {
                match timed {
                    Ok(res) => res,
                    Err(_) => Err(TransportError::Timeout {
                        phase: TimeoutPhase::Request,
                        elapsed: overall_start.elapsed().min(req_timeout),
                    }),
                }
            }
        }
    }

    #[allow(clippy::too_many_arguments)]
    async fn execute_inner(
        &self,
        vu_id: u64,
        slot: usize,
        req: TransportRequest,
        cookies: Option<&VuCookieJar>,
        ssrf_policy: Option<&SsrfPolicy>,
        overall_start: Instant,
        sign: bool,
    ) -> Result<TransportResponse, TransportError> {
        let scheme = req
            .uri
            .scheme_str()
            .ok_or_else(|| TransportError::InvalidUri(req.uri.to_string()))?;
        let use_tls = match scheme {
            "http" => false,
            "https" => true,
            other => return Err(TransportError::UnsupportedScheme(other.to_owned())),
        };

        let authority = req
            .uri
            .authority()
            .ok_or_else(|| TransportError::InvalidUri(req.uri.to_string()))?
            .as_str()
            .to_owned();
        let host = req
            .uri
            .host()
            .ok_or_else(|| TransportError::InvalidUri(req.uri.to_string()))?
            .to_owned();
        let port = req.uri.port_u16().unwrap_or(if use_tls { 443 } else { 80 });

        let dial_host = host.trim_start_matches('[').trim_end_matches(']');
        if let Some(policy) = ssrf_policy {
            policy.validate_host(&host)?;
            if let Ok(ip) = dial_host.parse::<IpAddr>() {
                policy.validate_ip(ip, port)?;
            }
        }

        let key = match self.config.pool_mode {
            PoolMode::PerVu => PoolKey::PerVu {
                vu_id,
                authority: authority.clone(),
            },
            PoolMode::Pooled {
                h2_connections_per_host,
            } => PoolKey::Pooled {
                slot: slot % h2_connections_per_host.max(1),
                authority: authority.clone(),
            },
        };

        let slot_lock = {
            let mut map = self.pool.lock().await;
            Arc::clone(map.entry(key).or_insert_with(|| Arc::new(Mutex::new(None))))
        };

        let signing = match (&self.request_signer, sign) {
            (Some(signer), true) => {
                let creds = signer
                    .credentials()
                    .await
                    .map_err(|e| TransportError::RequestSigning(e.to_string()))?;
                Some((Arc::clone(signer), creds))
            }
            _ => None,
        };

        let url = Url::parse(&req.uri.to_string()).ok();
        let (hyper_req, protocol, conn_reused, handshake) = self.prepare_request(
            &req,
            &authority,
            url.as_ref(),
            cookies,
            signing.as_ref().map(|(s, c)| (s.as_ref(), c.as_ref())),
        )?;
        let _ = (protocol, conn_reused, handshake);

        let mut conn_guard = slot_lock.lock().await;

        // Try reusing an existing connection from the pool first.
        if let Some(existing) = conn_guard.as_mut() {
            let ready = match existing {
                ConnSender::Http1(sender) => sender.ready().await.is_ok(),
                ConnSender::Http2(sender) => sender.ready().await.is_ok(),
            };
            if ready {
                let protocol = existing.protocol();
                let resp = match existing {
                    ConnSender::Http1(sender) => sender.send_request(hyper_req).await,
                    ConnSender::Http2(sender) => {
                        let mut cloned = sender.clone();
                        drop(conn_guard);
                        cloned.send_request(hyper_req).await
                    }
                }
                .map_err(|e| TransportError::Http(e.to_string()))?;

                return self
                    .collect_response(
                        resp,
                        url.as_ref(),
                        cookies,
                        ResponseMeta {
                            conn_reused: true,
                            protocol,
                            handshake: HandshakeTimings::default(),
                            elapsed: overall_start.elapsed(),
                        },
                    )
                    .await;
            }
            // Stale connection: drop and dial cold.
            *conn_guard = None;
        }

        // Cold handshake: DNS -> TCP -> TLS -> hyper::client::conn handshake.
        let (mut sender, handshake) = self
            .dial_cold(dial_host, port, use_tls, vu_id, ssrf_policy)
            .await?;
        let protocol = sender.protocol();

        let resp_fut = match &mut sender {
            ConnSender::Http1(s) => {
                s.ready()
                    .await
                    .map_err(|e| TransportError::Http(e.to_string()))?;
                let fut = s.send_request(hyper_req);
                *conn_guard = Some(sender);
                fut.await
            }
            ConnSender::Http2(s) => {
                s.ready()
                    .await
                    .map_err(|e| TransportError::Http(e.to_string()))?;
                let mut cloned = s.clone();
                *conn_guard = Some(sender);
                drop(conn_guard);
                cloned.send_request(hyper_req).await
            }
        }
        .map_err(|e| TransportError::Http(e.to_string()))?;

        self.collect_response(
            resp_fut,
            url.as_ref(),
            cookies,
            ResponseMeta {
                conn_reused: false,
                protocol,
                handshake,
                elapsed: overall_start.elapsed(),
            },
        )
        .await
    }

    fn prepare_request(
        &self,
        req: &TransportRequest,
        authority: &str,
        url: Option<&Url>,
        cookies: Option<&VuCookieJar>,
        signing: Option<(&SigV4RequestSigner, &SigV4Credentials)>,
    ) -> Result<PreparedRequest, TransportError> {
        let mut headers = req.headers.clone();
        if !headers.contains_key(HOST)
            && let Ok(val) = HeaderValue::from_str(authority)
        {
            headers.insert(HOST, val);
        }

        if let (Some(jar), Some(u)) = (cookies, url) {
            jar.apply_request_cookies(u, &mut headers);
        }

        let body_bytes = match &req.body {
            RequestBody::Empty => Bytes::new(),
            RequestBody::Bytes(b) => b.clone(),
            RequestBody::Multipart(form) => {
                let (ct, encoded) = form.encode();
                if let Ok(val) = HeaderValue::from_str(&ct) {
                    headers.insert(CONTENT_TYPE, val);
                }
                encoded
            }
        };

        // SigV4 runs last: after hook mutations (already in `req.headers`), Host, cookies and
        // multipart Content-Type, so every header on the wire is covered by SignedHeaders.
        if let Some((signer, creds)) = signing {
            signer
                .sign_with(&req.method, &req.uri, &mut headers, &body_bytes, creds)
                .map_err(|e| TransportError::RequestSigning(e.to_string()))?;
        }

        let path_and_query = req
            .uri
            .path_and_query()
            .map(|pq| pq.as_str())
            .unwrap_or("/");
        let mut builder = Request::builder()
            .method(req.method.clone())
            .uri(path_and_query);
        for (name, val) in &headers {
            builder = builder.header(name, val);
        }
        let hyper_req = builder
            .body(Full::new(body_bytes))
            .expect("valid hyper request");

        Ok((
            hyper_req,
            HttpProtocol::Http1,
            false,
            HandshakeTimings::default(),
        ))
    }

    async fn collect_response(
        &self,
        resp: hyper::Response<hyper::body::Incoming>,
        url: Option<&Url>,
        cookies: Option<&VuCookieJar>,
        meta: ResponseMeta,
    ) -> Result<TransportResponse, TransportError> {
        let (parts, body) = resp.into_parts();
        if let (Some(jar), Some(u)) = (cookies, url) {
            jar.store_response_cookies(u, &parts.headers);
        }
        let max_bytes = self.max_response_bytes;
        let collected = Limited::new(body, max_bytes).collect().await.map_err(|e| {
            if e.is::<http_body_util::LengthLimitError>() {
                TransportError::Http(format!(
                    "response body exceeds maximum allowed size ({max_bytes} bytes): {e}"
                ))
            } else {
                TransportError::Http(e.to_string())
            }
        })?;

        Ok(TransportResponse {
            status: parts.status,
            headers: parts.headers,
            body: collected.to_bytes(),
            conn_reused: meta.conn_reused,
            protocol: meta.protocol,
            handshake: meta.handshake,
            duration: meta.elapsed,
        })
    }

    async fn dial_cold(
        &self,
        host: &str,
        port: u16,
        use_tls: bool,
        vu_id: u64,
        ssrf_policy: Option<&SsrfPolicy>,
    ) -> Result<(ConnSender, HandshakeTimings), TransportError> {
        let dial_host = host.trim_start_matches('[').trim_end_matches(']');
        let resolved = self.dns.resolve(dial_host, vu_id).await?;
        let remote_addr = match ssrf_policy {
            Some(policy) => policy.validate_target(dial_host, port, resolved.ip)?,
            None => SocketAddr::new(resolved.ip, port),
        };

        let tcp_start = Instant::now();
        let tcp_stream = self.connect_tcp(remote_addr).await?;
        let tcp_duration = tcp_start.elapsed();

        if !use_tls {
            let (sender, conn) = http1::handshake(TokioIo::new(tcp_stream))
                .await
                .map_err(|e| TransportError::Http(e.to_string()))?;
            tokio::spawn(async move {
                let _ = conn.await;
            });
            return Ok((
                ConnSender::Http1(sender),
                HandshakeTimings {
                    dns: Some(resolved.duration),
                    tcp: Some(tcp_duration),
                    tls: None,
                },
            ));
        }

        let tls_start = Instant::now();
        let server_name = ServerName::try_from(dial_host.to_owned()).map_err(|e| {
            TransportError::TlsHandshake {
                host: host.to_owned(),
                reason: e.to_string(),
            }
        })?;
        let connector = TlsConnector::from(self.tls_config_for_origin(dial_host, port)?);
        let tls_timeout = self.config.timeouts.tls;
        let tls_stream =
            tokio::time::timeout(tls_timeout, connector.connect(server_name, tcp_stream))
                .await
                .map_err(|_| TransportError::Timeout {
                    phase: TimeoutPhase::Tls,
                    elapsed: tls_start.elapsed().min(tls_timeout),
                })?
                .map_err(|e| TransportError::TlsHandshake {
                    host: host.to_owned(),
                    reason: e.to_string(),
                })?;
        let tls_duration = tls_start.elapsed();

        let negotiated_h2 = tls_stream.get_ref().1.alpn_protocol() == Some(b"h2".as_slice());

        let sender = if negotiated_h2 {
            let (sender, conn) = http2::Builder::new(TokioExecutor)
                .handshake(TokioIo::new(tls_stream))
                .await
                .map_err(|e| TransportError::Http(e.to_string()))?;
            tokio::spawn(async move {
                let _ = conn.await;
            });
            ConnSender::Http2(sender)
        } else {
            let (sender, conn) = http1::handshake(TokioIo::new(tls_stream))
                .await
                .map_err(|e| TransportError::Http(e.to_string()))?;
            tokio::spawn(async move {
                let _ = conn.await;
            });
            ConnSender::Http1(sender)
        };

        Ok((
            sender,
            HandshakeTimings {
                dns: Some(resolved.duration),
                tcp: Some(tcp_duration),
                tls: Some(tls_duration),
            },
        ))
    }

    async fn connect_tcp(&self, remote_addr: SocketAddr) -> Result<TcpStream, TransportError> {
        let connect_timeout = self.config.timeouts.connect;
        let start = Instant::now();

        let local_ip = self.pick_local_ip(remote_addr)?;
        let connect_fut = async {
            let socket = match remote_addr {
                SocketAddr::V4(_) => TcpSocket::new_v4(),
                SocketAddr::V6(_) => TcpSocket::new_v6(),
            }
            .map_err(|source| TransportError::Connect {
                addr: remote_addr,
                source,
            })?;

            if let Some(ip) = local_ip {
                socket
                    .bind(SocketAddr::new(ip, 0))
                    .map_err(|source| TransportError::Connect {
                        addr: remote_addr,
                        source,
                    })?;
            }

            socket
                .connect(remote_addr)
                .await
                .map_err(|source| TransportError::Connect {
                    addr: remote_addr,
                    source,
                })
        };

        tokio::time::timeout(connect_timeout, connect_fut)
            .await
            .map_err(|_| TransportError::Timeout {
                phase: TimeoutPhase::Connect,
                elapsed: start.elapsed().min(connect_timeout),
            })?
    }

    fn pick_local_ip(&self, remote_addr: SocketAddr) -> Result<Option<IpAddr>, TransportError> {
        if self.config.local_ips.is_empty() {
            return Ok(None);
        }
        let matching: Vec<IpAddr> = self
            .config
            .local_ips
            .iter()
            .copied()
            .filter(|ip| {
                matches!(
                    (ip, remote_addr),
                    (IpAddr::V4(_), SocketAddr::V4(_)) | (IpAddr::V6(_), SocketAddr::V6(_))
                )
            })
            .collect();
        if matching.is_empty() {
            return Err(TransportError::NoMatchingLocalIp(remote_addr));
        }
        let idx = self.local_ip_rr.fetch_add(1, Ordering::Relaxed);
        Ok(Some(matching[idx % matching.len()]))
    }
}

async fn wait_for_shutdown(rx: &mut watch::Receiver<bool>) {
    if *rx.borrow() {
        return;
    }
    while rx.changed().await.is_ok() {
        if *rx.borrow() {
            return;
        }
    }
    std::future::pending::<()>().await;
}

/// Validate [`TlsOptions`] (custom CA PEM and optional client mTLS identity) upfront.
pub fn validate_tls_options(opts: &TlsOptions) -> Result<(), TransportError> {
    install_rustls_ring_provider();
    build_client_config(opts).map(|_| ())
}

pub(crate) fn build_client_config(opts: &TlsOptions) -> Result<ClientConfig, TransportError> {
    build_client_config_with_resolver(opts, None)
}

/// Build a `ClientConfig`; when `resolver` is set the client identity comes from it
/// (`with_client_cert_resolver`) and `opts` must not carry a static client cert / key.
pub(crate) fn build_client_config_with_resolver(
    opts: &TlsOptions,
    resolver: Option<Arc<RotatingClientCert>>,
) -> Result<ClientConfig, TransportError> {
    let mut roots = RootCertStore::empty();
    roots.extend(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());

    if let Some(ca_pem) = &opts.custom_ca_pem {
        let mut added = 0usize;
        for cert in CertificateDer::pem_slice_iter(ca_pem) {
            let cert = cert.map_err(|e| TransportError::TlsConfig(e.to_string()))?;
            roots
                .add(cert)
                .map_err(|e| TransportError::TlsConfig(e.to_string()))?;
            added += 1;
        }
        if added == 0 {
            return Err(TransportError::TlsConfig(
                "custom CA PEM contained no valid certificates".to_owned(),
            ));
        }
    }

    let builder = ClientConfig::builder_with_provider(rustls_ring_provider())
        .with_safe_default_protocol_versions()
        .map_err(|e| TransportError::TlsConfig(e.to_string()))?
        .with_root_certificates(roots);
    let mut cfg = match (resolver, &opts.client_cert_pem, &opts.client_key_pem) {
        (Some(resolver), None, None) => builder.with_client_cert_resolver(resolver),
        (Some(_), _, _) => {
            return Err(TransportError::TlsConfig(
                "mtls_client_rotation cannot be combined with a static client certificate"
                    .to_owned(),
            ));
        }
        (None, Some(cert_pem), Some(key_pem)) => {
            let certs: Vec<CertificateDer<'static>> = CertificateDer::pem_slice_iter(cert_pem)
                .collect::<Result<Vec<_>, _>>()
                .map_err(|e| TransportError::TlsConfig(e.to_string()))?;
            let key = PrivateKeyDer::from_pem_slice(key_pem)
                .map_err(|e| TransportError::TlsConfig(e.to_string()))?;
            builder
                .with_client_auth_cert(certs, key)
                .map_err(|e| TransportError::TlsConfig(e.to_string()))?
        }
        (None, None, None) => builder.with_no_client_auth(),
        _ => {
            return Err(TransportError::TlsConfig(
                "both client_cert_pem and client_key_pem must be provided for mTLS".to_owned(),
            ));
        }
    };

    cfg.alpn_protocols = opts
        .alpn_protocols
        .clone()
        .unwrap_or_else(|| vec![b"h2".to_vec(), b"http/1.1".to_vec()]);
    Ok(cfg)
}

/// Minimal `hyper::rt::Executor` backed by `tokio::spawn`.
#[derive(Debug, Clone, Copy, Default)]
pub(crate) struct TokioExecutor;

impl<F> Executor<F> for TokioExecutor
where
    F: std::future::Future + Send + 'static,
    F::Output: Send + 'static,
{
    fn execute(&self, fut: F) {
        tokio::spawn(fut);
    }
}

/// Minimal `hyper::rt::{Read, Write}` adapter over `tokio::io::{AsyncRead, AsyncWrite}`.
pub(crate) struct TokioIo<T> {
    inner: T,
}

impl<T> TokioIo<T> {
    pub(crate) fn new(inner: T) -> Self {
        Self { inner }
    }
}

impl<T: AsyncRead + Unpin> Read for TokioIo<T> {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        mut buf: ReadBufCursor<'_>,
    ) -> Poll<Result<(), io::Error>> {
        let n = unsafe {
            let mut tbuf = ReadBuf::uninit(buf.as_mut());
            match Pin::new(&mut self.inner).poll_read(cx, &mut tbuf) {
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

impl<T: AsyncWrite + Unpin> Write for TokioIo<T> {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<Result<usize, io::Error>> {
        Pin::new(&mut self.inner).poll_write(cx, buf)
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Result<(), io::Error>> {
        Pin::new(&mut self.inner).poll_flush(cx)
    }

    fn poll_shutdown(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<Result<(), io::Error>> {
        Pin::new(&mut self.inner).poll_shutdown(cx)
    }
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

#[cfg(test)]
mod reset_tests {
    use super::*;
    use crate::transport::dns::{DnsMode, DnsResolver};

    #[test]
    fn cookie_jar_clear_drops_all_cookies() {
        let jar = VuCookieJar::new();
        let url = Url::parse("https://api.example.com/x").unwrap();
        let mut resp = HeaderMap::new();
        resp.append(SET_COOKIE, HeaderValue::from_static("sid=abc123; Path=/"));
        jar.store_response_cookies(&url, &resp);
        let mut req = HeaderMap::new();
        jar.apply_request_cookies(&url, &mut req);
        assert!(req.contains_key(COOKIE));

        jar.clear();
        let mut req = HeaderMap::new();
        jar.apply_request_cookies(&url, &mut req);
        assert!(!req.contains_key(COOKIE));
    }

    #[tokio::test]
    async fn transport_pool_clear_drops_slots_and_tls_configs() {
        let dns = Arc::new(DnsResolver::new(DnsMode::Cache).unwrap());
        let pool =
            TransportPool::new(TransportConfig::default(), dns, ShutdownController::new()).unwrap();
        pool.tls_config_for_origin("api.example.com", 443).unwrap();
        pool.pool.lock().await.insert(
            PoolKey::Pooled {
                slot: 0,
                authority: "api.example.com:443".to_string(),
            },
            Arc::new(Mutex::new(None)),
        );
        assert_eq!(pool.open_connections(), 1);

        assert_eq!(pool.clear().await, 1);
        assert_eq!(pool.open_connections(), 0);
        assert!(pool.origin_tls_configs.read().unwrap().is_empty());
        assert_eq!(pool.clear().await, 0);
    }
}

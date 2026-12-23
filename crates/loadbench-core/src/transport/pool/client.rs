//! `hyper` 1.x HTTP/1.1 + H2 connection pool, TLS client builder, and Tokio I/O adapters.

use std::collections::HashMap;
use std::io;
use std::net::{IpAddr, SocketAddr};
use std::pin::Pin;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::task::{Context, Poll};
use std::time::{Duration, Instant};

use bytes::Bytes;
use http::header::{CONTENT_TYPE, HOST};
use http::{HeaderValue, Request};
use http_body_util::{BodyExt, Full, Limited};
use hyper::client::conn::{http1, http2};
use hyper::rt::{Executor, Read, ReadBufCursor, Write};
use rustls::pki_types::pem::PemObject;
use rustls::pki_types::{CertificateDer, PrivateKeyDer, ServerName};
use rustls::{ClientConfig, RootCertStore};
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use tokio::net::{TcpSocket, TcpStream};
use tokio::sync::Mutex;
use tokio_rustls::TlsConnector;
use url::Url;

use super::multipart::VuCookieJar;
use super::shutdown::{ShutdownController, wait_for_shutdown};
use super::types::{
    HandshakeTimings, HttpProtocol, MAX_RESPONSE_BODY_BYTES, PoolMode, RequestBody, TimeoutPhase,
    TlsOptions, TransportConfig, TransportError, TransportRequest, TransportResponse,
    install_rustls_ring_provider, rustls_ring_provider,
};
use crate::safety::SsrfPolicy;
use crate::transport::client_cert::RotatingClientCert;
use crate::transport::dns::SharedDnsResolver;
use crate::transport::sigv4::SigV4Credentials;
use crate::transport::transport_auth::SigV4RequestSigner;

struct ResponseMeta {
    conn_reused: bool,
    protocol: HttpProtocol,
    handshake: HandshakeTimings,
    elapsed: Duration,
}

#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub(super) enum PoolKey {
    PerVu {
        vu_id: u64,
        scheme: String,
        authority: String,
    },
    Pooled {
        slot: usize,
        scheme: String,
        authority: String,
    },
}

pub(super) enum ConnSender {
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
    pub(super) origin_tls_configs: std::sync::RwLock<OriginTlsConfigs>,
    client_cert_resolver: Option<Arc<RotatingClientCert>>,
    request_signer: Option<Arc<SigV4RequestSigner>>,
    dns: SharedDnsResolver,
    pub(super) pool: Mutex<HashMap<PoolKey, Arc<Mutex<Option<ConnSender>>>>>,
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
        let tls_config = Arc::new(super::build_client_config(&config.tls)?);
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
        self.tls_config = Arc::new(super::build_client_config_with_resolver(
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
        let built = Arc::new(super::build_client_config_with_resolver(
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
                scheme: scheme.to_owned(),
                authority: authority.clone(),
            },
            PoolMode::Pooled {
                h2_connections_per_host,
            } => PoolKey::Pooled {
                slot: slot % h2_connections_per_host.max(1),
                scheme: scheme.to_owned(),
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
            let (sender, conn) = http1::handshake(super::TokioIo::new(tcp_stream))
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
            let (sender, conn) = http2::Builder::new(super::TokioExecutor)
                .handshake(super::TokioIo::new(tls_stream))
                .await
                .map_err(|e| TransportError::Http(e.to_string()))?;
            tokio::spawn(async move {
                let _ = conn.await;
            });
            ConnSender::Http2(sender)
        } else {
            let (sender, conn) = http1::handshake(super::TokioIo::new(tls_stream))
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

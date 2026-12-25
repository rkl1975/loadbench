//! `hyper` 1.x HTTP/1.1 + H2 connection pool implementation.

use std::collections::HashMap;
use std::net::IpAddr;
use std::sync::Arc;
use std::sync::atomic::AtomicUsize;
use std::time::Instant;

use bytes::Bytes;
use http::header::{CONTENT_TYPE, HOST};
use http::{HeaderValue, Request};
use http_body_util::{BodyExt, Full, Limited};
use hyper::client::conn::{http1, http2};
use rustls::ClientConfig;
use tokio::sync::Mutex;
use url::Url;

use super::super::cookies::VuCookieJar;
use super::super::shutdown::{ShutdownController, wait_for_shutdown};
use super::super::types::{
    HandshakeTimings, HttpProtocol, MAX_RESPONSE_BODY_BYTES, PoolMode, RequestBody, TimeoutPhase,
    TransportConfig, TransportError, TransportRequest, TransportResponse,
    install_rustls_ring_provider,
};
use super::tls::{build_client_config, build_client_config_with_resolver};
use crate::safety::SsrfPolicy;
use crate::transport::client_cert::RotatingClientCert;
use crate::transport::dns::SharedDnsResolver;
use crate::transport::sigv4::SigV4Credentials;
use crate::transport::transport_auth::SigV4RequestSigner;

struct ResponseMeta {
    conn_reused: bool,
    protocol: HttpProtocol,
    handshake: HandshakeTimings,
    started_at: Instant,
}

#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub(in crate::transport::pool) enum PoolKey {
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

pub(in crate::transport::pool) enum ConnSender {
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
    pub(super) config: TransportConfig,
    tls_config: Arc<ClientConfig>,
    /// Per-origin configs tagged with the client-cert generation they were built for.
    pub(in crate::transport::pool) origin_tls_configs: std::sync::RwLock<OriginTlsConfigs>,
    client_cert_resolver: Option<Arc<RotatingClientCert>>,
    request_signer: Option<Arc<SigV4RequestSigner>>,
    pub(super) dns: SharedDnsResolver,
    pub(in crate::transport::pool) pool: Mutex<HashMap<PoolKey, Arc<Mutex<Option<ConnSender>>>>>,
    pub(super) local_ip_rr: AtomicUsize,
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
    /// [`TransportError::TlsConfig`] when [`crate::transport::pool::TlsOptions`] already carries a
    /// static client certificate / key (the two are mutually exclusive) or the config cannot be built.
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
                            started_at: overall_start,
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
                started_at: overall_start,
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
            duration: meta.started_at.elapsed(),
        })
    }
}

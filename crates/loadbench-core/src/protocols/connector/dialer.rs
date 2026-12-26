use std::collections::HashMap;
use std::net::{IpAddr, SocketAddr};
use std::sync::{Arc, RwLock};
use std::time::{Duration, Instant};

#[cfg(feature = "protocols")]
use http::HeaderMap;
use http::Uri;
use rustls::ClientConfig;
use rustls::pki_types::ServerName;
use tokio::net::TcpStream;
use tokio::sync::{OwnedSemaphorePermit, Semaphore};
use tokio_rustls::TlsConnector;

#[cfg(feature = "protocols")]
use super::types::{CappedResponse, StreamingResponse};
use super::types::{PinnedDial, PinnedStream, ProtocolError};
use crate::safety::{EffectivePolicy, MaxRpsLimiter, SsrfPolicy, ssrf_policy_from_effective};
use crate::transport::pool::build_client_config;
use crate::transport::{
    HandshakeTimings, SharedDnsResolver, TimeoutPhase, TlsOptions, TransportError,
    TransportTimeouts, install_rustls_ring_provider,
};

/// SSRF-pinned connector enforcing [`EffectivePolicy`] (`operator_policy ∩ spec`)
/// for WebSocket and SSE dials.
pub struct ProtocolConnector {
    dns: SharedDnsResolver,
    ssrf: SsrfPolicy,
    limiter: MaxRpsLimiter,
    max_in_flight: Option<(u64, Arc<Semaphore>)>,
    timeouts: TransportTimeouts,
    tls: TlsOptions,
    tls_config: Arc<ClientConfig>,
    origin_tls_configs: RwLock<HashMap<(String, u16), Arc<ClientConfig>>>,
}

impl ProtocolConnector {
    /// Construct a connector from an [`EffectivePolicy`], enforcing its host allowlist,
    /// CIDR permissions, `max_rps` ceiling, and `max_in_flight` cap.
    pub fn new(
        dns: SharedDnsResolver,
        policy: &EffectivePolicy,
        timeouts: TransportTimeouts,
        tls: &TlsOptions,
    ) -> Result<Self, ProtocolError> {
        install_rustls_ring_provider();
        let tls_config = Arc::new(build_client_config(tls)?);
        let max_in_flight = policy.max_in_flight.map(|max| {
            let permits = usize::try_from(max).unwrap_or(usize::MAX);
            (max, Arc::new(Semaphore::new(permits)))
        });
        Ok(Self {
            dns,
            ssrf: ssrf_policy_from_effective(policy),
            limiter: policy.limiter(),
            max_in_flight,
            timeouts,
            tls: tls.clone(),
            tls_config,
            origin_tls_configs: RwLock::new(HashMap::new()),
        })
    }

    /// Construct a connector directly from an [`SsrfPolicy`] without rate/concurrency ceilings.
    pub fn with_ssrf_policy(
        dns: SharedDnsResolver,
        ssrf: SsrfPolicy,
        timeouts: TransportTimeouts,
        tls: &TlsOptions,
    ) -> Result<Self, ProtocolError> {
        install_rustls_ring_provider();
        let tls_config = Arc::new(build_client_config(tls)?);
        Ok(Self {
            dns,
            ssrf,
            limiter: MaxRpsLimiter::new(None),
            max_in_flight: None,
            timeouts,
            tls: tls.clone(),
            tls_config,
            origin_tls_configs: RwLock::new(HashMap::new()),
        })
    }

    /// Access the non-blocking `max_rps` limiter attached to this connector.
    #[must_use]
    pub const fn limiter(&self) -> &MaxRpsLimiter {
        &self.limiter
    }

    /// Access the [`SsrfPolicy`] enforced by this connector.
    #[must_use]
    pub const fn ssrf_policy(&self) -> &SsrfPolicy {
        &self.ssrf
    }

    /// Access the configured [`TransportTimeouts`].
    #[must_use]
    pub const fn timeouts(&self) -> TransportTimeouts {
        self.timeouts
    }

    /// Access the `rustls` [`ClientConfig`] built for this connector.
    #[must_use]
    pub const fn tls_config(&self) -> &Arc<ClientConfig> {
        &self.tls_config
    }

    /// Return the dedicated `Arc<rustls::ClientConfig>` for `(host, port)`, isolating TLS
    /// session resumption stores across distinct ports/origins.
    pub fn tls_config_for_origin(
        &self,
        host: &str,
        port: u16,
    ) -> Result<Arc<ClientConfig>, ProtocolError> {
        let key = (host.to_ascii_lowercase(), port);
        if let Some(existing) = self
            .origin_tls_configs
            .read()
            .unwrap_or_else(|p| p.into_inner())
            .get(&key)
        {
            return Ok(Arc::clone(existing));
        }
        let built = Arc::new(build_client_config(&self.tls)?);
        let mut guard = self
            .origin_tls_configs
            .write()
            .unwrap_or_else(|p| p.into_inner());
        Ok(Arc::clone(guard.entry(key).or_insert(built)))
    }

    #[cfg(feature = "http3")]
    pub(crate) fn build_fresh_tls_config(&self) -> Result<ClientConfig, ProtocolError> {
        Ok(build_client_config(&self.tls)?)
    }

    /// Validate policy ceilings (`max_rps`, `max_in_flight`), URI scheme, host allowlist,
    /// and canonical SSRF CIDR rules, resolving DNS via [`SharedDnsResolver`] and returning
    /// the pinned [`SocketAddr`], stripped server name, DNS duration, and in-flight permit.
    #[cfg_attr(not(feature = "http3"), allow(dead_code))]
    pub(crate) async fn resolve_pinned(
        &self,
        uri: &Uri,
        expected_scheme: &str,
        default_port: u16,
        vu_id: u64,
        enforce_rps: bool,
    ) -> Result<(SocketAddr, String, Duration, Option<OwnedSemaphorePermit>), ProtocolError> {
        if enforce_rps {
            self.limiter.check()?;
        }
        let permit = self.acquire_in_flight_permit()?;

        let scheme = uri
            .scheme_str()
            .ok_or_else(|| ProtocolError::InvalidUri(uri.to_string()))?;
        if !scheme.eq_ignore_ascii_case(expected_scheme) {
            return Err(ProtocolError::UnsupportedScheme(scheme.to_owned()));
        }

        let _authority = uri
            .authority()
            .ok_or_else(|| ProtocolError::InvalidUri(uri.to_string()))?;
        let host = uri
            .host()
            .ok_or_else(|| ProtocolError::InvalidUri(uri.to_string()))?;
        let port = uri.port_u16().unwrap_or(default_port);

        self.ssrf.validate_host(host)?;
        let stripped = host.trim_start_matches('[').trim_end_matches(']');
        if let Ok(ip) = stripped.parse::<IpAddr>() {
            self.ssrf.validate_ip(ip, port)?;
        }

        let resolved = self.dns.resolve(stripped, vu_id).await?;
        let pinned_addr = self.ssrf.validate_target(host, port, resolved.ip)?;
        Ok((pinned_addr, stripped.to_owned(), resolved.duration, permit))
    }

    /// POST a JSON body over an SSRF-pinned connection, without following redirects.
    ///
    /// The response body is limited to `max_bytes` and the exchange to `timeouts.request`.
    #[cfg(feature = "protocols")]
    pub async fn post_json(
        &self,
        uri: &Uri,
        mut headers: HeaderMap,
        body: &serde_json::Value,
        max_bytes: usize,
    ) -> Result<(http::StatusCode, bytes::Bytes), ProtocolError> {
        use http::header::{ACCEPT, CONTENT_TYPE, HOST};
        use http_body_util::{BodyExt as _, Full, Limited};
        use hyper::client::conn::{http1, http2};

        use crate::transport::pool::{TokioExecutor, TokioIo};

        let http_err = |e: hyper::Error| ProtocolError::Http(e.to_string());
        let limit = self.timeouts.request;
        let exchange = async {
            let dial = self.dial_pinned(uri, ("http", "https"), 0, true).await?;
            let json = http::HeaderValue::from_static("application/json");
            headers.insert(CONTENT_TYPE, json.clone());
            headers.insert(ACCEPT, json);
            let path = uri
                .path_and_query()
                .map_or("/", http::uri::PathAndQuery::as_str);
            let host_header = uri.host().map(|h| match uri.port_u16() {
                Some(port) => format!("{h}:{port}"),
                None => h.to_owned(),
            });
            // HTTP/2 carries the authority in the URI, HTTP/1.1 in `Host`.
            let request_uri = if dial.negotiated_h2 {
                match (uri.scheme_str(), host_header.as_deref()) {
                    (Some(scheme), Some(authority)) => format!("{scheme}://{authority}{path}"),
                    _ => uri.to_string(),
                }
            } else {
                if let Some(value) = host_header
                    .as_deref()
                    .and_then(|h| http::HeaderValue::from_str(h).ok())
                {
                    headers.insert(HOST, value);
                }
                path.to_string()
            };
            let mut request = http::Request::post(request_uri)
                .body(Full::new(bytes::Bytes::from(body.to_string())))
                .map_err(|e| ProtocolError::Http(e.to_string()))?;
            *request.headers_mut() = headers;
            let response = if dial.negotiated_h2 {
                let (mut sender, conn) = http2::Builder::new(TokioExecutor)
                    .handshake(TokioIo::new(dial.stream))
                    .await
                    .map_err(http_err)?;
                tokio::spawn(conn);
                sender.send_request(request).await.map_err(http_err)?
            } else {
                let (mut sender, conn) = http1::handshake(TokioIo::new(dial.stream))
                    .await
                    .map_err(http_err)?;
                tokio::spawn(conn);
                sender.send_request(request).await.map_err(http_err)?
            };
            let status = response.status();
            let collected = Limited::new(response.into_body(), max_bytes)
                .collect()
                .await
                .map_err(|e| ProtocolError::Http(e.to_string()))?;
            Ok((status, collected.to_bytes()))
        };
        tokio::time::timeout(limit, exchange)
            .await
            .map_err(|_| ProtocolError::Timeout {
                phase: TimeoutPhase::Request,
                elapsed: limit,
            })?
    }

    /// Send one request over an SSRF-pinned connection (no redirects followed) and read at most
    /// `max_bytes` of the response body; a longer body is cut off and reported as truncated
    /// instead of failing. The whole exchange is bounded by `timeout` (default: the request
    /// timeout). Used by live `agentic_loop` HTTP tool handlers (M6 #118).
    #[cfg(feature = "protocols")]
    pub async fn request_capped(
        &self,
        method: http::Method,
        uri: &Uri,
        headers: HeaderMap,
        body: Option<bytes::Bytes>,
        max_bytes: usize,
        timeout: Option<Duration>,
    ) -> Result<CappedResponse, ProtocolError> {
        use http_body_util::BodyExt as _;

        let limit = timeout.unwrap_or(self.timeouts.request);
        let exchange = async {
            let response = self
                .request_streaming(method, uri, headers, body, 0)
                .await?;
            let StreamingResponse {
                status,
                headers,
                body: mut incoming,
                _in_flight_permit,
            } = response;
            let mut collected = bytes::BytesMut::new();
            let mut truncated = false;
            while let Some(frame) = incoming.frame().await {
                let frame = frame.map_err(|e| ProtocolError::Http(e.to_string()))?;
                if let Ok(data) = frame.into_data() {
                    let room = max_bytes.saturating_sub(collected.len());
                    if data.len() > room {
                        collected.extend_from_slice(&data[..room]);
                        truncated = true;
                        break;
                    }
                    collected.extend_from_slice(&data);
                }
            }
            Ok(CappedResponse {
                status,
                headers,
                body: collected.freeze(),
                truncated,
            })
        };
        tokio::time::timeout(limit, exchange)
            .await
            .map_err(|_| ProtocolError::Timeout {
                phase: TimeoutPhase::Request,
                elapsed: limit,
            })?
    }

    /// Send one request over a fresh SSRF-pinned connection (no redirects followed) and return
    /// the response head with its still-streaming body, so callers can stop reading early (for
    /// example once an SSE stream has delivered the event they wait for). No timeout is applied
    /// here: callers bound the whole exchange themselves. The `max_in_flight` permit is held
    /// until the returned [`StreamingResponse`] is dropped. Used by `request_capped` and the
    /// MCP Streamable-HTTP tool client (M6 #179).
    #[cfg(feature = "protocols")]
    pub async fn request_streaming(
        &self,
        method: http::Method,
        uri: &Uri,
        mut headers: HeaderMap,
        body: Option<bytes::Bytes>,
        vu_id: u64,
    ) -> Result<StreamingResponse, ProtocolError> {
        use http::header::HOST;
        use http_body_util::Full;
        use hyper::client::conn::{http1, http2};

        use crate::transport::pool::{TokioExecutor, TokioIo};

        let http_err = |e: hyper::Error| ProtocolError::Http(e.to_string());
        let dial = self
            .dial_pinned(uri, ("http", "https"), vu_id, true)
            .await?;
        let path = uri
            .path_and_query()
            .map_or("/", http::uri::PathAndQuery::as_str);
        let host_header = uri.host().map(|h| match uri.port_u16() {
            Some(port) => format!("{h}:{port}"),
            None => h.to_owned(),
        });
        let request_uri = if dial.negotiated_h2 {
            match (uri.scheme_str(), host_header.as_deref()) {
                (Some(scheme), Some(authority)) => format!("{scheme}://{authority}{path}"),
                _ => uri.to_string(),
            }
        } else {
            if let Some(value) = host_header
                .as_deref()
                .and_then(|h| http::HeaderValue::from_str(h).ok())
            {
                headers.insert(HOST, value);
            }
            path.to_string()
        };
        let mut request = http::Request::builder()
            .method(method)
            .uri(request_uri)
            .body(Full::new(body.unwrap_or_default()))
            .map_err(|e| ProtocolError::Http(e.to_string()))?;
        *request.headers_mut() = headers;
        let PinnedDial {
            stream,
            negotiated_h2,
            _in_flight_permit,
            ..
        } = dial;
        let response = if negotiated_h2 {
            let (mut sender, conn) = http2::Builder::new(TokioExecutor)
                .handshake(TokioIo::new(stream))
                .await
                .map_err(http_err)?;
            tokio::spawn(conn);
            sender.send_request(request).await.map_err(http_err)?
        } else {
            let (mut sender, conn) = http1::handshake(TokioIo::new(stream))
                .await
                .map_err(http_err)?;
            tokio::spawn(conn);
            sender.send_request(request).await.map_err(http_err)?
        };
        let (parts, body) = response.into_parts();
        Ok(StreamingResponse {
            status: parts.status,
            headers: parts.headers,
            body,
            _in_flight_permit,
        })
    }

    /// Acquire a `max_in_flight` permit if configured on the policy.
    pub fn acquire_in_flight_permit(&self) -> Result<Option<OwnedSemaphorePermit>, ProtocolError> {
        match &self.max_in_flight {
            Some((max, sem)) => {
                Ok(Some(Arc::clone(sem).try_acquire_owned().map_err(|_| {
                    ProtocolError::MaxInFlightExceeded { max: *max }
                })?))
            }
            None => Ok(None),
        }
    }

    /// Dial `uri` through the SSRF-pinned connector:
    /// 1. Enforce `max_rps` (when `enforce_rps` is `true`) and `max_in_flight`.
    /// 2. Validate URI scheme against `allowed_schemes` (`(plain_scheme, tls_scheme)`).
    /// 3. Pre-DNS `allow_hosts` and IP-literal CIDR validation.
    /// 4. Resolve DNS via `SharedDnsResolver` and validate the resolved IP via `SsrfPolicy::validate_target`.
    /// 5. Connect `TcpStream` directly to the pinned canonical `SocketAddr` and perform optional TLS.
    pub async fn dial_pinned(
        &self,
        uri: &Uri,
        allowed_schemes: (&str, &str),
        vu_id: u64,
        enforce_rps: bool,
    ) -> Result<PinnedDial, ProtocolError> {
        self.dial_pinned_inner(uri, allowed_schemes, vu_id, enforce_rps, false)
            .await
    }

    #[cfg(feature = "llm")]
    pub(crate) async fn dial_pinned_loopback(
        &self,
        uri: &Uri,
        allowed_schemes: (&str, &str),
        vu_id: u64,
        enforce_rps: bool,
    ) -> Result<PinnedDial, ProtocolError> {
        self.dial_pinned_inner(uri, allowed_schemes, vu_id, enforce_rps, true)
            .await
    }

    async fn dial_pinned_inner(
        &self,
        uri: &Uri,
        allowed_schemes: (&str, &str),
        vu_id: u64,
        enforce_rps: bool,
        require_loopback: bool,
    ) -> Result<PinnedDial, ProtocolError> {
        if enforce_rps {
            self.limiter.check()?;
        }

        let permit = match &self.max_in_flight {
            Some((max, sem)) => Some(
                Arc::clone(sem)
                    .try_acquire_owned()
                    .map_err(|_| ProtocolError::MaxInFlightExceeded { max: *max })?,
            ),
            None => None,
        };

        let scheme = uri
            .scheme_str()
            .ok_or_else(|| ProtocolError::InvalidUri(uri.to_string()))?;
        let use_tls = if scheme.eq_ignore_ascii_case(allowed_schemes.0) {
            false
        } else if scheme.eq_ignore_ascii_case(allowed_schemes.1) {
            true
        } else {
            return Err(ProtocolError::UnsupportedScheme(scheme.to_owned()));
        };

        let _authority = uri
            .authority()
            .ok_or_else(|| ProtocolError::InvalidUri(uri.to_string()))?;
        let host = uri
            .host()
            .ok_or_else(|| ProtocolError::InvalidUri(uri.to_string()))?;
        let port = uri.port_u16().unwrap_or(if use_tls { 443 } else { 80 });

        // Pre-DNS host & IP-literal validation.
        self.ssrf.validate_host(host)?;
        let stripped = host.trim_start_matches('[').trim_end_matches(']');
        if let Ok(ip) = stripped.parse::<IpAddr>() {
            self.ssrf.validate_ip(ip, port)?;
        }

        // Resolve DNS and pin the canonicalized IP before dialing.
        let resolved = self.dns.resolve(stripped, vu_id).await?;
        let pinned_addr = self.ssrf.validate_target(host, port, resolved.ip)?;
        if require_loopback && !crate::safety::canonicalize_ip(pinned_addr.ip()).is_loopback() {
            return Err(ProtocolError::LoopbackRequired {
                host: host.to_owned(),
                ip: pinned_addr.ip(),
            });
        }

        let tcp_start = Instant::now();
        let tcp_stream =
            tokio::time::timeout(self.timeouts.connect, TcpStream::connect(pinned_addr))
                .await
                .map_err(|_| ProtocolError::Timeout {
                    phase: TimeoutPhase::Connect,
                    elapsed: tcp_start.elapsed().min(self.timeouts.connect),
                })?
                .map_err(|source| TransportError::Connect {
                    addr: pinned_addr,
                    source,
                })?;
        let tcp_duration = tcp_start.elapsed();

        if !use_tls {
            return Ok(PinnedDial {
                stream: PinnedStream::Plain(tcp_stream),
                pinned_addr,
                negotiated_h2: false,
                handshake: HandshakeTimings {
                    dns: Some(resolved.duration),
                    tcp: Some(tcp_duration),
                    tls: None,
                },
                _in_flight_permit: permit,
            });
        }

        let tls_start = Instant::now();
        let server_name = ServerName::try_from(stripped.to_owned()).map_err(|e| {
            TransportError::TlsHandshake {
                host: host.to_owned(),
                reason: e.to_string(),
            }
        })?;
        let tls_config = self.tls_config_for_origin(stripped, port)?;
        let connector = TlsConnector::from(tls_config);
        let tls_stream = tokio::time::timeout(
            self.timeouts.tls,
            connector.connect(server_name, tcp_stream),
        )
        .await
        .map_err(|_| ProtocolError::Timeout {
            phase: TimeoutPhase::Tls,
            elapsed: tls_start.elapsed().min(self.timeouts.tls),
        })?
        .map_err(|e| TransportError::TlsHandshake {
            host: host.to_owned(),
            reason: e.to_string(),
        })?;
        let tls_duration = tls_start.elapsed();
        let negotiated_h2 = tls_stream.get_ref().1.alpn_protocol() == Some(b"h2".as_slice());

        Ok(PinnedDial {
            stream: PinnedStream::Tls(Box::new(tls_stream)),
            pinned_addr,
            negotiated_h2,
            handshake: HandshakeTimings {
                dns: Some(resolved.duration),
                tcp: Some(tcp_duration),
                tls: Some(tls_duration),
            },
            _in_flight_permit: permit,
        })
    }
}

//! Streamable HTTP authentication (bearer token / mTLS) and `Host` / `Origin` validation.

use std::convert::Infallible;
use std::future::Future;
use std::net::SocketAddr;
use std::path::Path;
use std::pin::Pin;
use std::sync::Arc;
use std::task::{Context, Poll};

use axum::body::Body;
use axum::http::{HeaderValue, Request, Response, StatusCode, Version, header};
use rustls::pki_types::pem::PemObject;
use rustls::pki_types::{CertificateDer, PrivateKeyDer};
use rustls::server::WebPkiClientVerifier;
use rustls::{RootCertStore, ServerConfig as RustlsServerConfig};
use subtle::ConstantTimeEq;
use thiserror::Error;
use tower::{Layer, Service};

/// Marker inserted into HTTP request extensions when a client certificate
/// has been verified via mTLS during the TLS handshake.
#[derive(Clone, Copy, Debug)]
pub struct MtlsPeerVerified;

/// Errors returned when configuring or validating Streamable HTTP auth / TLS.
#[derive(Debug, Error)]
pub enum HttpAuthError {
    #[error("Streamable HTTP requires either a non-empty bearer token or mTLS client CA")]
    NoAuthConfigured,
    #[error("failed to read TLS file '{path}': {source}")]
    Io {
        path: String,
        #[source]
        source: std::io::Error,
    },
    #[error("invalid PEM material in '{context}': {message}")]
    Pem { context: String, message: String },
    #[error("failed to build mTLS server config: {0}")]
    Tls(String),
}

/// mTLS configuration for Streamable HTTP.
///
/// `Debug` never prints PEM material and all buffers are zeroized on drop (ADR-0015).
#[derive(Clone, zeroize::Zeroize, zeroize::ZeroizeOnDrop)]
pub struct MtlsConfig {
    pub server_cert_pem: Vec<u8>,
    pub server_key_pem: Vec<u8>,
    pub client_ca_pem: Vec<u8>,
}

/// Placeholder printed instead of secrets in `Debug` output.
const REDACTED_DEBUG: &str = "[REDACTED]";

impl std::fmt::Debug for MtlsConfig {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("MtlsConfig")
            .field("server_cert_pem", &REDACTED_DEBUG)
            .field("server_key_pem", &REDACTED_DEBUG)
            .field("client_ca_pem", &REDACTED_DEBUG)
            .finish()
    }
}

impl MtlsConfig {
    /// Load mTLS server certificate, private key, and client CA bundle from disk.
    pub fn from_files(
        cert_path: &Path,
        key_path: &Path,
        client_ca_path: &Path,
    ) -> Result<Self, HttpAuthError> {
        let server_cert_pem = std::fs::read(cert_path).map_err(|source| HttpAuthError::Io {
            path: cert_path.display().to_string(),
            source,
        })?;
        let server_key_pem = std::fs::read(key_path).map_err(|source| HttpAuthError::Io {
            path: key_path.display().to_string(),
            source,
        })?;
        let client_ca_pem = std::fs::read(client_ca_path).map_err(|source| HttpAuthError::Io {
            path: client_ca_path.display().to_string(),
            source,
        })?;
        Ok(Self {
            server_cert_pem,
            server_key_pem,
            client_ca_pem,
        })
    }

    /// Build a `rustls::ServerConfig` that requires and verifies client certificates
    /// against `client_ca_pem`.
    pub fn build_rustls_server_config(&self) -> Result<Arc<RustlsServerConfig>, HttpAuthError> {
        let certs: Vec<CertificateDer<'static>> =
            CertificateDer::pem_slice_iter(&self.server_cert_pem)
                .collect::<Result<Vec<_>, _>>()
                .map_err(|err| HttpAuthError::Pem {
                    context: "server_cert_pem".to_string(),
                    message: err.to_string(),
                })?;
        if certs.is_empty() {
            return Err(HttpAuthError::Pem {
                context: "server_cert_pem".to_string(),
                message: "no certificates found".to_string(),
            });
        }

        let key = PrivateKeyDer::from_pem_slice(&self.server_key_pem).map_err(|err| {
            HttpAuthError::Pem {
                context: "server_key_pem".to_string(),
                message: err.to_string(),
            }
        })?;

        let mut roots = RootCertStore::empty();
        let mut ca_count = 0usize;
        for cert in CertificateDer::pem_slice_iter(&self.client_ca_pem) {
            let cert = cert.map_err(|err| HttpAuthError::Pem {
                context: "client_ca_pem".to_string(),
                message: err.to_string(),
            })?;
            roots
                .add(cert)
                .map_err(|err| HttpAuthError::Tls(err.to_string()))?;
            ca_count += 1;
        }
        if ca_count == 0 {
            return Err(HttpAuthError::Pem {
                context: "client_ca_pem".to_string(),
                message: "no CA certificates found".to_string(),
            });
        }

        let verifier = WebPkiClientVerifier::builder_with_provider(
            Arc::new(roots),
            loadbench_core::transport::rustls_ring_provider(),
        )
        .build()
        .map_err(|err| HttpAuthError::Tls(err.to_string()))?;

        let mut config = RustlsServerConfig::builder_with_provider(
            loadbench_core::transport::rustls_ring_provider(),
        )
        .with_safe_default_protocol_versions()
        .map_err(|err| HttpAuthError::Tls(err.to_string()))?
        .with_client_cert_verifier(verifier)
        .with_single_cert(certs, key)
        .map_err(|err| HttpAuthError::Tls(err.to_string()))?;
        config.alpn_protocols = vec![b"h2".to_vec(), b"http/1.1".to_vec()];
        Ok(Arc::new(config))
    }
}

/// Configuration for Streamable HTTP authentication and `Host` / `Origin` validation.
///
/// `Debug` redacts `bearer_token`; all fields are zeroized on drop (ADR-0015).
#[derive(Clone, zeroize::Zeroize, zeroize::ZeroizeOnDrop)]
pub struct HttpAuthConfig {
    /// Required bearer token (`Authorization: Bearer <token>`), when configured.
    pub bearer_token: Option<String>,
    /// Whether mTLS client-certificate verification is active on the listener.
    pub require_mtls: bool,
    /// Allowed `Host` header values (case-insensitive).
    pub allowed_hosts: Vec<String>,
    /// Allowed `Origin` header values. When empty, any request carrying an `Origin`
    /// header is rejected with `403 Forbidden`.
    pub allowed_origins: Vec<String>,
}

impl std::fmt::Debug for HttpAuthConfig {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("HttpAuthConfig")
            .field(
                "bearer_token",
                &self.bearer_token.as_ref().map(|_| REDACTED_DEBUG),
            )
            .field("require_mtls", &self.require_mtls)
            .field("allowed_hosts", &self.allowed_hosts)
            .field("allowed_origins", &self.allowed_origins)
            .finish()
    }
}

impl HttpAuthConfig {
    /// Construct a default loopback `Host` allowlist for the given bind address.
    pub fn default_loopback_hosts(addr: SocketAddr) -> Vec<String> {
        let port = addr.port();
        let mut hosts = vec![
            "127.0.0.1".to_string(),
            format!("127.0.0.1:{port}"),
            "localhost".to_string(),
            format!("localhost:{port}"),
            "[::1]".to_string(),
            format!("[::1]:{port}"),
        ];
        let ip = addr.ip();
        if !ip.is_loopback() && !ip.is_unspecified() {
            let ip_str = match ip {
                std::net::IpAddr::V4(v4) => v4.to_string(),
                std::net::IpAddr::V6(v6) => format!("[{v6}]"),
            };
            hosts.push(ip_str.clone());
            hosts.push(format!("{ip_str}:{port}"));
        }
        hosts
    }

    /// Replace `:0` placeholder port entries in `allowed_hosts` with the resolved bound `port`.
    pub fn resolve_ephemeral_port(&mut self, actual_port: u16) {
        if actual_port == 0 {
            return;
        }
        let mut updated = Vec::with_capacity(self.allowed_hosts.len());
        for host in self.allowed_hosts.drain(..) {
            let candidate = if let Some(prefix) = host.strip_suffix(":0") {
                format!("{prefix}:{actual_port}")
            } else {
                host
            };
            if !updated
                .iter()
                .any(|existing: &String| existing.eq_ignore_ascii_case(&candidate))
            {
                updated.push(candidate);
            }
        }
        self.allowed_hosts = updated;
    }

    /// Ensure at least one authentication mechanism (bearer token or mTLS) is enabled.
    pub fn validate(&self) -> Result<(), HttpAuthError> {
        let has_token = self
            .bearer_token
            .as_deref()
            .is_some_and(|t| !t.trim().is_empty());
        if !has_token && !self.require_mtls {
            return Err(HttpAuthError::NoAuthConfigured);
        }
        Ok(())
    }

    fn host_allowed(&self, host: &str) -> bool {
        let host = host.trim();
        self.allowed_hosts
            .iter()
            .any(|allowed| allowed.eq_ignore_ascii_case(host))
    }

    fn origin_allowed(&self, origin: &str) -> bool {
        if self.allowed_origins.is_empty() {
            return false;
        }
        let origin = origin.trim();
        self.allowed_origins
            .iter()
            .any(|allowed| allowed.eq_ignore_ascii_case(origin))
    }

    fn bearer_matches(&self, auth_header: &str) -> bool {
        let Some(expected) = self.bearer_token.as_deref() else {
            return false;
        };
        let Some(provided) = auth_header.strip_prefix("Bearer ") else {
            return false;
        };
        let expected_bytes = expected.as_bytes();
        let provided_bytes = provided.as_bytes();
        expected_bytes.len() == provided_bytes.len()
            && bool::from(expected_bytes.ct_eq(provided_bytes))
    }
}

/// Tower [`Layer`] enforcing `Host`, `Origin`, and Bearer/mTLS auth before invoking MCP handlers.
#[derive(Clone, Debug)]
pub struct HttpAuthLayer {
    config: Arc<HttpAuthConfig>,
}

impl HttpAuthLayer {
    pub fn new(config: HttpAuthConfig) -> Self {
        Self {
            config: Arc::new(config),
        }
    }
}

impl<S> Layer<S> for HttpAuthLayer {
    type Service = HttpAuthService<S>;

    fn layer(&self, inner: S) -> Self::Service {
        HttpAuthService {
            inner,
            config: Arc::clone(&self.config),
        }
    }
}

/// Tower [`Service`] enforcing `Host`, `Origin`, and Bearer/mTLS auth.
#[derive(Clone, Debug)]
pub struct HttpAuthService<S> {
    inner: S,
    config: Arc<HttpAuthConfig>,
}

impl<S> Service<Request<Body>> for HttpAuthService<S>
where
    S: Service<Request<Body>, Response = Response<Body>, Error = Infallible>
        + Clone
        + Send
        + 'static,
    S::Future: Send + 'static,
{
    type Response = Response<Body>;
    type Error = Infallible;
    type Future = Pin<Box<dyn Future<Output = Result<Self::Response, Self::Error>> + Send>>;

    fn poll_ready(&mut self, cx: &mut Context<'_>) -> Poll<Result<(), Self::Error>> {
        self.inner.poll_ready(cx)
    }

    fn call(&mut self, req: Request<Body>) -> Self::Future {
        let config = Arc::clone(&self.config);
        let mut inner = self.inner.clone();

        Box::pin(async move {
            // 1. Validate request authority (`Host` header and/or HTTP/2+ `:authority` pseudo-header).
            //    Reject with 403 Forbidden if missing, duplicated, mismatched, or not allowlisted.
            let mut host_vals = req.headers().get_all(header::HOST).iter();
            let uri_authority = req.uri().authority().map(|a| a.as_str());
            let is_h2_or_h3 = matches!(req.version(), Version::HTTP_2 | Version::HTTP_3);
            let host_ok = match (host_vals.next(), host_vals.next()) {
                (Some(_), Some(_)) => false,
                (Some(v), None) => v.to_str().ok().is_some_and(|h| {
                    config.host_allowed(h)
                        && uri_authority.is_none_or(|auth| h.eq_ignore_ascii_case(auth))
                }),
                (None, _) if is_h2_or_h3 => {
                    uri_authority.is_some_and(|auth| config.host_allowed(auth))
                }
                (None, _) => false,
            };
            if !host_ok {
                return Ok(json_error_response(
                    StatusCode::FORBIDDEN,
                    "forbidden",
                    "missing or disallowed Host header",
                    false,
                ));
            }

            // 2. Validate `Origin` header if present (403 Forbidden if duplicated or disallowed).
            let mut origin_vals = req.headers().get_all(header::ORIGIN).iter();
            let origin_ok = match (origin_vals.next(), origin_vals.next()) {
                (None, _) => true,
                (Some(v), None) => v.to_str().ok().is_some_and(|o| config.origin_allowed(o)),
                (Some(_), Some(_)) => false,
            };
            if !origin_ok {
                return Ok(json_error_response(
                    StatusCode::FORBIDDEN,
                    "forbidden",
                    "disallowed Origin header",
                    false,
                ));
            }

            // 3. Enforce Bearer token or mTLS authentication (401 Unauthorized).
            let has_bearer = config
                .bearer_token
                .as_deref()
                .is_some_and(|t| !t.trim().is_empty());
            if has_bearer {
                let auth_ok = req
                    .headers()
                    .get(header::AUTHORIZATION)
                    .and_then(|v| v.to_str().ok())
                    .is_some_and(|a| config.bearer_matches(a));
                if !auth_ok {
                    return Ok(json_error_response(
                        StatusCode::UNAUTHORIZED,
                        "unauthorized",
                        "missing or invalid bearer token",
                        true,
                    ));
                }
            } else if config.require_mtls {
                if req.extensions().get::<MtlsPeerVerified>().is_none() {
                    return Ok(json_error_response(
                        StatusCode::UNAUTHORIZED,
                        "unauthorized",
                        "client mTLS certificate required",
                        false,
                    ));
                }
            } else {
                return Ok(json_error_response(
                    StatusCode::UNAUTHORIZED,
                    "unauthorized",
                    "no authentication configured",
                    true,
                ));
            }

            inner.call(req).await
        })
    }
}

fn json_error_response(
    status: StatusCode,
    code: &str,
    message: &str,
    www_authenticate_bearer: bool,
) -> Response<Body> {
    let body = serde_json::json!({
        "error": code,
        "message": message,
    })
    .to_string();
    let mut builder = Response::builder()
        .status(status)
        .header(header::CONTENT_TYPE, "application/json");
    if www_authenticate_bearer {
        builder = builder.header(header::WWW_AUTHENTICATE, HeaderValue::from_static("Bearer"));
    }
    builder
        .body(Body::from(body))
        .unwrap_or_else(|_| Response::new(Body::empty()))
}

#[cfg(test)]
mod m9_redaction_tests {
    use super::*;

    #[test]
    fn mtls_and_http_auth_debug_are_redacted() {
        let mtls = MtlsConfig {
            server_cert_pem: b"cert-pem-not-real".to_vec(),
            server_key_pem: b"key-pem-not-real".to_vec(),
            client_ca_pem: b"ca-pem-not-real".to_vec(),
        };
        let auth = HttpAuthConfig {
            bearer_token: Some("bearer-token-not-real".to_string()),
            require_mtls: true,
            allowed_hosts: vec!["127.0.0.1".to_string()],
            allowed_origins: vec![],
        };
        let dbg = format!("{mtls:?} {auth:#?}");
        for secret in [
            "key-pem-not-real",
            "cert-pem-not-real",
            "bearer-token-not-real",
        ] {
            assert!(!dbg.contains(secret), "{dbg}");
        }
        assert!(dbg.contains("[REDACTED]"));
        assert!(dbg.contains("127.0.0.1"));
    }
}

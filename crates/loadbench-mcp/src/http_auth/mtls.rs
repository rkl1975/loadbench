use std::path::Path;
use std::sync::Arc;

use rustls::pki_types::pem::PemObject;
use rustls::pki_types::{CertificateDer, PrivateKeyDer};
use rustls::server::WebPkiClientVerifier;
use rustls::{RootCertStore, ServerConfig as RustlsServerConfig};
use thiserror::Error;

use super::REDACTED_DEBUG;

/// Marker inserted into HTTP request extensions when a client certificate
/// has been verified via mTLS during the TLS handshake.
#[derive(Clone, Copy, Debug)]
pub struct MtlsPeerVerified;

/// Errors returned when configuring or validating Streamable HTTP auth / TLS.
#[derive(Debug, Error)]
pub enum HttpAuthError {
    #[error("Streamable HTTP requires either a non-empty bearer token or mTLS client CA")]
    NoAuthConfigured,
    #[error(
        "refusing to bind unencrypted HTTP MCP server on non-loopback address {bind_addr}; \
         configure --tls-cert/--tls-key/--tls-client-ca or pass --allow-insecure-http"
    )]
    InsecureNonLoopbackBind { bind_addr: std::net::SocketAddr },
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

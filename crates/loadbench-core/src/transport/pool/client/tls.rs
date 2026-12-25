//! TLS `rustls::ClientConfig` builders and upfront validation for [`super::TransportPool`].

use std::sync::Arc;

use rustls::pki_types::pem::PemObject;
use rustls::pki_types::{CertificateDer, PrivateKeyDer};
use rustls::{ClientConfig, RootCertStore};

use super::super::types::{
    TlsOptions, TransportError, install_rustls_ring_provider, rustls_ring_provider,
};
use crate::transport::client_cert::RotatingClientCert;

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
pub(super) fn build_client_config_with_resolver(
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

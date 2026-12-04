//! Transport-level auth wiring for `auth.aws_sigv4` and `auth.mtls_client_rotation`
//! (ADR-0015, #147 / #177).
//!
//! [`build_transport_auth`] turns an [`AuthConfig`] into a [`TransportAuth`]: an optional
//! per-request [`SigV4RequestSigner`] and an optional [`RotatingClientCert`] resolver plus the
//! background rotation watcher. [`TransportAuth::apply`] installs both on a
//! [`TransportPool`]:
//!
//! * the signer runs inside `TransportPool::prepare_request`, i.e. **after** `before_request`
//!   hook mutations (applied by the runner before `execute`) and **after** `Host` / cookie /
//!   multipart `Content-Type` insertion, so every header on the wire (including `host`) is
//!   covered by `SignedHeaders`;
//! * the resolver is installed through `ClientConfig::with_client_cert_resolver`, so rotation
//!   only affects new handshakes and never drops pooled connections.

use std::fmt;
use std::sync::Arc;

use http::{HeaderMap, Method, Uri};
use thiserror::Error;
use tokio::sync::watch;
use tokio::task::JoinHandle;
use zeroize::Zeroizing;

use super::aws_credentials::{
    AwsCredentialError, AwsCredentialProvider, AwsCredentialProviderOptions, Clock,
};
use super::client_cert::{ClientCertError, RotatingClientCert};
use super::pool::{TransportError, TransportPool};
use super::sigv4::{SigV4Credentials, SigV4Error, SigV4Signer, sha256_hex};
use crate::config::{AuthConfig, ConfigError};
use crate::engine::secret_files::SecretFileSource;
use crate::safety::SsrfPolicy;

/// Errors raised by [`build_transport_auth`].
#[derive(Debug, Error)]
pub enum TransportAuthError {
    /// AWS credential provider construction or initial fetch failed.
    #[error(transparent)]
    Credentials(#[from] AwsCredentialError),
    /// The initial mTLS client identity could not be loaded.
    #[error(transparent)]
    ClientCert(#[from] ClientCertError),
    /// An auth config value is invalid (e.g. `refresh_interval`).
    #[error(transparent)]
    Config(#[from] ConfigError),
}

/// Per-request AWS SigV4 signer backed by a refreshing [`AwsCredentialProvider`].
pub struct SigV4RequestSigner {
    signer: SigV4Signer,
    provider: Arc<AwsCredentialProvider>,
    clock: Clock,
}

impl fmt::Debug for SigV4RequestSigner {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SigV4RequestSigner")
            .field("region", &self.signer.region)
            .field("service", &self.signer.service)
            .field("provider", &self.provider)
            .finish()
    }
}

impl SigV4RequestSigner {
    /// Build a signer for `region` / `service` using `provider`.
    #[must_use]
    pub fn new(
        region: impl Into<String>,
        service: impl Into<String>,
        provider: Arc<AwsCredentialProvider>,
        clock: Clock,
    ) -> Self {
        Self {
            signer: SigV4Signer::new(region, service),
            provider,
            clock,
        }
    }

    /// The underlying region / service signer.
    #[must_use]
    pub fn signer(&self) -> &SigV4Signer {
        &self.signer
    }

    /// The credential provider.
    #[must_use]
    pub fn provider(&self) -> &Arc<AwsCredentialProvider> {
        &self.provider
    }

    /// Current (possibly refreshed) credentials.
    ///
    /// # Errors
    /// [`AwsCredentialError`] when no usable credentials can be obtained.
    pub async fn credentials(&self) -> Result<Arc<SigV4Credentials>, AwsCredentialError> {
        self.provider.credentials().await
    }

    /// Sign synchronously with already-resolved credentials. The payload hash is the
    /// SHA-256 of `body` (sent as `x-amz-content-sha256` for S3). `uri` must be absolute
    /// or `headers` must carry `Host`.
    ///
    /// # Errors
    /// [`SigV4Error`] from [`SigV4Signer::sign`].
    pub fn sign_with(
        &self,
        method: &Method,
        uri: &Uri,
        headers: &mut HeaderMap,
        body: &[u8],
        creds: &SigV4Credentials,
    ) -> Result<(), SigV4Error> {
        self.signer.sign(
            method,
            uri,
            headers,
            &sha256_hex(body),
            creds,
            (self.clock)(),
        )
    }

    /// Resolve credentials and sign `headers` in place.
    ///
    /// # Errors
    /// [`TransportError::RequestSigning`] on credential or signing failure.
    pub async fn sign(
        &self,
        method: &Method,
        uri: &Uri,
        headers: &mut HeaderMap,
        body: &[u8],
    ) -> Result<(), TransportError> {
        let creds = self
            .credentials()
            .await
            .map_err(|e| TransportError::RequestSigning(e.to_string()))?;
        self.sign_with(method, uri, headers, body, &creds)
            .map_err(|e| TransportError::RequestSigning(e.to_string()))
    }
}

/// Stop handle for transport-auth background tasks (mTLS file watcher / SIGHUP).
/// Dropping it stops the tasks.
pub struct TransportAuthTasks {
    stop: watch::Sender<bool>,
    handles: Vec<JoinHandle<()>>,
}

impl fmt::Debug for TransportAuthTasks {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("TransportAuthTasks")
            .field("tasks", &self.handles.len())
            .finish()
    }
}

impl TransportAuthTasks {
    fn new() -> Self {
        let (stop, _) = watch::channel(false);
        Self {
            stop,
            handles: Vec::new(),
        }
    }

    /// Number of running background tasks.
    #[must_use]
    pub fn len(&self) -> usize {
        self.handles.len()
    }

    /// `true` when no background task was spawned.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.handles.is_empty()
    }

    /// Signal every task to stop and wait for them to exit.
    pub async fn stop(mut self) {
        let _ = self.stop.send(true);
        for h in std::mem::take(&mut self.handles) {
            let _ = h.await;
        }
    }
}

impl Drop for TransportAuthTasks {
    fn drop(&mut self) {
        let _ = self.stop.send(true);
        for h in &self.handles {
            h.abort();
        }
    }
}

/// Result of [`build_transport_auth`].
#[derive(Debug)]
pub struct TransportAuth {
    /// Per-request SigV4 signer (`auth.aws_sigv4`).
    pub signer: Option<Arc<SigV4RequestSigner>>,
    /// Rotating mTLS client identity (`auth.mtls_client_rotation`).
    pub client_cert: Option<Arc<RotatingClientCert>>,
    /// Background task stop handle; keep alive for the duration of the run.
    pub tasks: TransportAuthTasks,
}

impl TransportAuth {
    /// No signer and no client-certificate resolver.
    #[must_use]
    pub fn none() -> Self {
        Self {
            signer: None,
            client_cert: None,
            tasks: TransportAuthTasks::new(),
        }
    }

    /// `true` when neither SigV4 nor mTLS rotation is configured.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.signer.is_none() && self.client_cert.is_none()
    }

    /// Install the signer and client-certificate resolver on `pool`.
    ///
    /// # Errors
    /// [`TransportError::TlsConfig`] when the pool's TLS options already carry a static
    /// client identity (conflicts with rotation) or the config cannot be rebuilt.
    pub fn apply(&self, mut pool: TransportPool) -> Result<TransportPool, TransportError> {
        if let Some(cert) = &self.client_cert {
            pool = pool.with_client_cert_resolver(Arc::clone(cert))?;
        }
        if let Some(signer) = &self.signer {
            pool.set_request_signer(Arc::clone(signer));
        }
        Ok(pool)
    }
}

/// Options for [`build_transport_auth`].
#[derive(Clone, Default)]
pub struct TransportAuthOptions {
    /// Credential provider options (env lookup, clock, endpoints, DNS, redactor).
    pub aws: AwsCredentialProviderOptions,
    /// Skip spawning the mTLS file watcher / SIGHUP task (worker mode with streamed PEMs).
    pub disable_cert_watcher: bool,
    /// Pre-loaded mTLS client cert & key PEM bytes (worker mode via `SecretSet`).
    pub preloaded_client_cert_pem: Option<(Vec<u8>, Zeroizing<Vec<u8>>)>,
}

impl fmt::Debug for TransportAuthOptions {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("TransportAuthOptions")
            .field("aws", &self.aws)
            .field("disable_cert_watcher", &self.disable_cert_watcher)
            .field(
                "has_preloaded_client_cert_pem",
                &self.preloaded_client_cert_pem.is_some(),
            )
            .finish()
    }
}

/// Build the transport auth (SigV4 signer and/or rotating client cert) for `auth`.
///
/// * `aws_sigv4`: builds an [`AwsCredentialProvider`] (IMDS fails closed unless
///   `ssrf.allow_metadata`) and eagerly resolves credentials once so misconfiguration fails
///   before the run starts.
/// * `mtls_client_rotation`: loads and validates the initial pair through `secret_files` and,
///   unless disabled or the source is jailed, spawns the mtime poller / SIGHUP watcher.
///
/// Must be called inside a Tokio runtime.
///
/// # Errors
/// [`TransportAuthError`] for any credential, certificate, or config failure.
pub async fn build_transport_auth(
    auth: Option<&AuthConfig>,
    secret_files: &SecretFileSource,
    ssrf: Option<&SsrfPolicy>,
    options: TransportAuthOptions,
) -> Result<TransportAuth, TransportAuthError> {
    let mut out = TransportAuth::none();
    let Some(auth) = auth else {
        return Ok(out);
    };
    if let Some(cfg) = &auth.aws_sigv4 {
        let clock = Arc::clone(&options.aws.clock);
        let provider = Arc::new(AwsCredentialProvider::new(
            cfg,
            secret_files,
            ssrf,
            options.aws.clone(),
        )?);
        provider.credentials().await?;
        out.signer = Some(Arc::new(SigV4RequestSigner::new(
            cfg.region.clone(),
            cfg.service.clone(),
            provider,
            clock,
        )));
    }
    if let Some(m) = &auth.mtls_client_rotation {
        let interval = m.refresh_interval_duration()?;
        let (cert, from_preloaded) =
            if let Some((cert_pem, key_pem)) = &options.preloaded_client_cert_pem {
                (
                    Arc::new(RotatingClientCert::from_pem(cert_pem, key_pem)?),
                    true,
                )
            } else {
                (
                    Arc::new(RotatingClientCert::from_files(
                        m.client_cert.clone(),
                        m.client_key.clone(),
                        secret_files.clone(),
                    )?),
                    false,
                )
            };
        if !from_preloaded
            && !options.disable_cert_watcher
            && let Some(h) = cert.spawn_watcher(interval, out.tasks.stop.subscribe())
        {
            out.tasks.handles.push(h);
        }
        out.client_cert = Some(cert);
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::MtlsClientRotationConfig;

    #[tokio::test]
    async fn h1_preloaded_client_cert_pem_skips_filesystem_and_watcher() {
        let key = rcgen::KeyPair::generate().unwrap();
        let params = rcgen::CertificateParams::new(vec!["worker.test".to_owned()]).unwrap();
        let cert = params.self_signed(&key).unwrap();
        let cert_pem = cert.pem().into_bytes();
        let key_pem = Zeroizing::new(key.serialize_pem().into_bytes());

        let auth_cfg = AuthConfig {
            mtls_client_rotation: Some(MtlsClientRotationConfig {
                client_cert: "<preloaded:mtls_client_cert>".to_owned(),
                client_key: "<preloaded:mtls_client_key>".to_owned(),
                refresh_interval: Some("50ms".to_owned()),
            }),
            ..Default::default()
        };
        let opts = TransportAuthOptions {
            disable_cert_watcher: false,
            preloaded_client_cert_pem: Some((cert_pem.clone(), key_pem)),
            ..Default::default()
        };
        let dbg = format!("{opts:?}");
        assert!(dbg.contains("has_preloaded_client_cert_pem: true"), "{dbg}");
        assert!(!dbg.contains("PRIVATE KEY"), "{dbg}");

        let auth = build_transport_auth(Some(&auth_cfg), &SecretFileSource::default(), None, opts)
            .await
            .unwrap();
        assert!(
            auth.tasks.is_empty(),
            "must not spawn watcher for preloaded PEM"
        );
        let reloader = auth.client_cert.as_ref().unwrap();
        assert_eq!(reloader.current_pem().unwrap().0, cert_pem);
    }
}

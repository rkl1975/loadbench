//! Dynamic mTLS client-certificate rotation (`auth.mtls_client_rotation`, ADR-0015, #177).
//!
//! [`RotatingClientCert`] implements [`rustls::client::ResolvesClientCert`] over an
//! [`ArcSwap`]-held [`CertifiedKey`]. Every reload parses the PEM chain, loads the private key
//! with the `ring` provider (`any_supported_type`), and verifies that the key matches the leaf
//! certificate's public key (`CertifiedKey::keys_match`) **before** swapping. On any error the
//! previously installed key stays active and the error is returned.
//!
//! Rotation never drops pooled connections: established TLS sessions keep the identity they
//! were negotiated with, and only new handshakes resolve the new key. Each successful reload
//! bumps [`RotatingClientCert::generation`], which [`super::TransportPool`] uses to discard its
//! per-origin `ClientConfig`s (and therefore their TLS session-resumption caches), so resumed
//! sessions cannot keep presenting the old identity.
//!
//! All file reads go through [`SecretFileSource`] (jail-aware, size capped, zeroizing buffers).

use std::fmt;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex, PoisonError};
use std::time::{Duration, SystemTime};

use arc_swap::ArcSwap;
use rustls::SignatureScheme;
use rustls::client::ResolvesClientCert;
use rustls::pki_types::pem::PemObject;
use rustls::pki_types::{CertificateDer, PrivateKeyDer};
use rustls::sign::CertifiedKey;
use thiserror::Error;
use tokio::sync::watch;
use tokio::task::JoinHandle;
use zeroize::Zeroizing;

use crate::engine::secret_files::{SecretFileError, SecretFileSource};

/// Errors raised while loading or validating a client certificate / key pair.
///
/// Messages never contain key material.
#[derive(Debug, Error, PartialEq, Eq)]
pub enum ClientCertError {
    /// The certificate or key file could not be read.
    #[error("mtls_client_rotation: {0}")]
    Read(#[from] SecretFileError),
    /// The certificate PEM contained no certificates or could not be parsed.
    #[error("mtls_client_rotation: invalid client certificate PEM: {0}")]
    InvalidCertificate(String),
    /// The private key PEM could not be parsed or is of an unsupported type.
    #[error("mtls_client_rotation: invalid client private key PEM: {0}")]
    InvalidKey(String),
    /// SEC1 (`BEGIN EC PRIVATE KEY`) keys are rejected; convert to PKCS#8.
    #[error(
        "mtls_client_rotation: SEC1 'EC PRIVATE KEY' PEM is not supported; convert it to PKCS#8 \
         (openssl pkcs8 -topk8 -nocrypt)"
    )]
    Sec1KeyUnsupported,
    /// The private key does not match the leaf certificate's public key.
    #[error("mtls_client_rotation: private key does not match the leaf certificate: {0}")]
    KeyMismatch(String),
}

/// Rotating mTLS client identity implementing [`ResolvesClientCert`].
pub struct RotatingClientCert {
    current: ArcSwap<CertifiedKey>,
    generation: AtomicU64,
    paths: Option<(String, String)>,
    secret_files: SecretFileSource,
    last_seen: Mutex<Option<(FileStamp, FileStamp)>>,
    last_error: Mutex<Option<String>>,
}

impl fmt::Debug for RotatingClientCert {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("RotatingClientCert")
            .field("cert_path", &self.paths.as_ref().map(|(c, _)| c))
            .field("key_path", &self.paths.as_ref().map(|(_, k)| k))
            .field("generation", &self.generation())
            .field("certified_key", &"[REDACTED]")
            .finish()
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct FileStamp {
    modified: Option<SystemTime>,
    len: u64,
}

fn stamp(path: &str) -> Option<FileStamp> {
    let meta = std::fs::metadata(path).ok()?;
    Some(FileStamp {
        modified: meta.modified().ok(),
        len: meta.len(),
    })
}

impl RotatingClientCert {
    /// Load the initial identity from `cert_path` / `key_path` via `secret_files`.
    ///
    /// # Errors
    /// Any [`ClientCertError`]; there is no previous identity to fall back to.
    pub fn from_files(
        cert_path: impl Into<String>,
        key_path: impl Into<String>,
        secret_files: SecretFileSource,
    ) -> Result<Self, ClientCertError> {
        let cert_path = cert_path.into();
        let key_path = key_path.into();
        let stamps = stamp(&cert_path).zip(stamp(&key_path));
        let cert_pem = secret_files.read(&cert_path)?;
        let key_pem = secret_files.read(&key_path)?;
        let key = certified_key_from_pem(&cert_pem, &key_pem)?;
        Ok(Self {
            current: ArcSwap::from_pointee(key),
            generation: AtomicU64::new(0),
            paths: Some((cert_path, key_path)),
            secret_files,
            last_seen: Mutex::new(stamps),
            last_error: Mutex::new(None),
        })
    }

    /// Build from pre-loaded PEM bytes (worker mode: the coordinator streams rotated PEMs).
    /// [`Self::reload`] is a no-op for such resolvers; use [`Self::reload_from_pem`].
    ///
    /// # Errors
    /// Any validation [`ClientCertError`].
    pub fn from_pem(cert_pem: &[u8], key_pem: &[u8]) -> Result<Self, ClientCertError> {
        let key = certified_key_from_pem(cert_pem, key_pem)?;
        Ok(Self {
            current: ArcSwap::from_pointee(key),
            generation: AtomicU64::new(0),
            paths: None,
            secret_files: SecretFileSource::default(),
            last_seen: Mutex::new(None),
            last_error: Mutex::new(None),
        })
    }

    /// Number of successful rotations since construction (starts at `0`).
    #[must_use]
    pub fn generation(&self) -> u64 {
        self.generation.load(Ordering::Acquire)
    }

    /// The currently installed identity.
    #[must_use]
    pub fn current(&self) -> Arc<CertifiedKey> {
        self.current.load_full()
    }

    /// DER of the currently installed leaf certificate.
    #[must_use]
    pub fn current_leaf_der(&self) -> Option<Vec<u8>> {
        self.current().cert.first().map(|c| c.as_ref().to_vec())
    }

    /// The last reload error recorded by the background watcher, if the most recent attempt
    /// failed (`None` after a successful reload).
    #[must_use]
    pub fn last_error(&self) -> Option<String> {
        self.last_error
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .clone()
    }

    /// Re-read the certificate and key files, validate the pair, and swap atomically.
    ///
    /// Returns `Ok(false)` for PEM-only resolvers (no files to read).
    ///
    /// # Errors
    /// Any [`ClientCertError`]; the previous identity is retained.
    pub fn reload(&self) -> Result<bool, ClientCertError> {
        let Some((cert_path, key_path)) = &self.paths else {
            return Ok(false);
        };
        let stamps = stamp(cert_path).zip(stamp(key_path));
        let result = (|| {
            let cert_pem = self.secret_files.read(cert_path)?;
            let key_pem = self.secret_files.read(key_path)?;
            certified_key_from_pem(&cert_pem, &key_pem)
        })();
        // Record the stamps even on failure so a broken pair is not retried every tick;
        // the next file change (or SIGHUP) triggers a new attempt.
        *self
            .last_seen
            .lock()
            .unwrap_or_else(PoisonError::into_inner) = stamps;
        self.install(result).map(|()| true)
    }

    /// Validate pre-loaded PEM bytes and swap atomically (worker `SecretSetUpdate` path).
    ///
    /// # Errors
    /// Any validation [`ClientCertError`]; the previous identity is retained.
    pub fn reload_from_pem(&self, cert_pem: &[u8], key_pem: &[u8]) -> Result<(), ClientCertError> {
        self.install(certified_key_from_pem(cert_pem, key_pem))
    }

    fn install(
        &self,
        result: Result<CertifiedKey, ClientCertError>,
    ) -> Result<(), ClientCertError> {
        let mut last_error = self
            .last_error
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        match result {
            Ok(key) => {
                self.current.store(Arc::new(key));
                self.generation.fetch_add(1, Ordering::AcqRel);
                *last_error = None;
                Ok(())
            }
            Err(e) => {
                *last_error = Some(e.to_string());
                Err(e)
            }
        }
    }

    /// `true` when either file's mtime/length differs from the last observed stamp.
    fn files_changed(&self) -> bool {
        let Some((cert_path, key_path)) = &self.paths else {
            return false;
        };
        if self.secret_files.forbids_filesystem() {
            return false;
        }
        let now = stamp(cert_path).zip(stamp(key_path));
        now.is_some()
            && *self
                .last_seen
                .lock()
                .unwrap_or_else(PoisonError::into_inner)
                != now
    }

    /// Spawn the background watcher: polls file mtimes every `refresh_interval` and, on Unix,
    /// reloads on `SIGHUP`. Reload errors are recorded ([`Self::last_error`]) and the previous
    /// identity is retained. Returns `None` for PEM-only resolvers and for jailed (pre-loaded)
    /// sources, whose bytes cannot change.
    ///
    /// Must be called inside a Tokio runtime. The SIGHUP handler is registered before this
    /// returns.
    pub fn spawn_watcher(
        self: &Arc<Self>,
        refresh_interval: Duration,
        mut stop: watch::Receiver<bool>,
    ) -> Option<JoinHandle<()>> {
        if self.paths.is_none() || self.secret_files.forbids_filesystem() {
            return None;
        }
        #[cfg(unix)]
        let mut hup = tokio::signal::unix::signal(tokio::signal::unix::SignalKind::hangup()).ok();
        let this = Arc::clone(self);
        let period = refresh_interval.max(Duration::from_millis(10));
        Some(tokio::spawn(async move {
            let mut ticker = tokio::time::interval(period);
            ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
            ticker.tick().await;
            loop {
                #[cfg(unix)]
                let hup_fut = async {
                    match hup.as_mut() {
                        Some(s) => s.recv().await.map(|()| true).unwrap_or(false),
                        None => std::future::pending().await,
                    }
                };
                #[cfg(not(unix))]
                let hup_fut = std::future::pending::<bool>();
                tokio::select! {
                    biased;
                    changed = stop.changed() => {
                        if changed.is_err() || *stop.borrow() {
                            return;
                        }
                    }
                    forced = hup_fut => {
                        if forced {
                            let _ = this.reload();
                        } else {
                            #[cfg(unix)]
                            { hup = None; }
                        }
                    }
                    _ = ticker.tick() => {
                        if this.files_changed() {
                            let _ = this.reload();
                        }
                    }
                }
            }
        }))
    }
}

impl ResolvesClientCert for RotatingClientCert {
    fn resolve(
        &self,
        _root_hint_subjects: &[&[u8]],
        _sigschemes: &[SignatureScheme],
    ) -> Option<Arc<CertifiedKey>> {
        Some(self.current.load_full())
    }

    fn has_certs(&self) -> bool {
        true
    }
}

/// Parse and validate a PEM certificate chain + PEM private key into a [`CertifiedKey`].
///
/// Accepts PKCS#8 (RSA, ECDSA P-256/P-384, Ed25519) and PKCS#1 RSA keys; rejects SEC1.
///
/// # Errors
/// [`ClientCertError`] describing the first validation failure.
pub fn certified_key_from_pem(
    cert_pem: &[u8],
    key_pem: &[u8],
) -> Result<CertifiedKey, ClientCertError> {
    let certs: Vec<CertificateDer<'static>> = CertificateDer::pem_slice_iter(cert_pem)
        .collect::<Result<Vec<_>, _>>()
        .map_err(|e| ClientCertError::InvalidCertificate(e.to_string()))?;
    if certs.is_empty() {
        return Err(ClientCertError::InvalidCertificate(
            "no CERTIFICATE blocks found".to_owned(),
        ));
    }
    if contains_sec1_block(key_pem) {
        return Err(ClientCertError::Sec1KeyUnsupported);
    }
    let key = PrivateKeyDer::from_pem_slice(key_pem)
        .map_err(|e| ClientCertError::InvalidKey(e.to_string()))?;
    let signing_key = rustls::crypto::ring::sign::any_supported_type(&key)
        .map_err(|e| ClientCertError::InvalidKey(e.to_string()))?;
    drop(key);
    let certified = CertifiedKey::new(certs, signing_key);
    certified
        .keys_match()
        .map_err(|e| ClientCertError::KeyMismatch(e.to_string()))?;
    Ok(certified)
}

fn contains_sec1_block(key_pem: &[u8]) -> bool {
    const MARKER: &[u8] = b"-----BEGIN EC PRIVATE KEY-----";
    let key_pem = Zeroizing::new(key_pem.to_vec());
    key_pem.windows(MARKER.len()).any(|w| w == MARKER)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn pair(cn: &str) -> (String, String) {
        let key = rcgen::KeyPair::generate().unwrap();
        let params = rcgen::CertificateParams::new(vec![cn.to_owned()]).unwrap();
        let cert = params.self_signed(&key).unwrap();
        (cert.pem(), key.serialize_pem())
    }

    #[test]
    fn valid_pair_loads_and_mismatch_is_rejected() {
        let (cert_a, key_a) = pair("a.test");
        let (_cert_b, key_b) = pair("b.test");
        assert!(certified_key_from_pem(cert_a.as_bytes(), key_a.as_bytes()).is_ok());
        assert!(matches!(
            certified_key_from_pem(cert_a.as_bytes(), key_b.as_bytes()),
            Err(ClientCertError::KeyMismatch(_))
        ));
        assert!(matches!(
            certified_key_from_pem(b"not pem", key_a.as_bytes()),
            Err(ClientCertError::InvalidCertificate(_))
        ));
        assert!(matches!(
            certified_key_from_pem(
                cert_a.as_bytes(),
                b"-----BEGIN EC PRIVATE KEY-----\nAA==\n-----END EC PRIVATE KEY-----\n"
            ),
            Err(ClientCertError::Sec1KeyUnsupported)
        ));
    }

    #[test]
    fn reload_from_pem_retains_previous_on_error_and_debug_is_redacted() {
        let (cert_a, key_a) = pair("a.test");
        let (cert_b, key_b) = pair("b.test");
        let r = RotatingClientCert::from_pem(cert_a.as_bytes(), key_a.as_bytes()).unwrap();
        let leaf_a = r.current_leaf_der().unwrap();
        assert!(
            r.reload_from_pem(cert_b.as_bytes(), key_a.as_bytes())
                .is_err()
        );
        assert_eq!(r.current_leaf_der().unwrap(), leaf_a);
        assert_eq!(r.generation(), 0);
        assert!(r.last_error().is_some());
        r.reload_from_pem(cert_b.as_bytes(), key_b.as_bytes())
            .unwrap();
        assert_ne!(r.current_leaf_der().unwrap(), leaf_a);
        assert_eq!(r.generation(), 1);
        assert!(r.last_error().is_none());
        assert!(!r.reload().unwrap());
        let dbg = format!("{r:?}");
        assert!(dbg.contains("[REDACTED]"), "{dbg}");
        assert!(!dbg.contains("PRIVATE"), "{dbg}");
        assert!(r.resolve(&[], &[]).is_some());
    }
}

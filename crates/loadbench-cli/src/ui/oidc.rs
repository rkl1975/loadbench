//! `loadbench ui` OIDC bearer verification, RBAC route policy, and HTTPS listener
//! (M9 #148, ADR-0015 Driver 1).
//!
//! * JWKS is fetched only through a `TransportPool` pinned by
//!   `ssrf_policy_for_idp(&OperatorPolicy, [issuer host, jwks host])` (`max_redirects: 0`,
//!   extra hosts only from `OperatorPolicy.allow_idp_hosts`, CIDR opt-ins from `cidrs`),
//!   with a 256 KiB body cap and the `JwksCache` unknown-`kid` cooldown (>= 60s).
//! * Roles: `viewer` may only read/observe (`GET`); `operator` may also mutate (scale,
//!   pause, resume, stop, tag, pin-baseline); `admin` is a superset of `operator`.
//! * The TLS listener uses `rustls` (ring provider) + `tokio-rustls` + `hyper-util`.

use std::fmt;
use std::path::Path;
use std::sync::Arc;
use std::time::{Duration, SystemTime};

use axum::Router;
use axum::http::Method;
use loadbench_core::safety::{
    JwksCache, OidcConfig, OidcError, OperatorPolicy, Role, VerifiedIdentity, ssrf_policy_for_idp,
    validate_claims,
};
use loadbench_core::transport::TlsOptions;
use rustls::ServerConfig;
use rustls_pki_types::pem::PemObject;
use rustls_pki_types::{CertificateDer, PrivateKeyDer};
use tokio::net::TcpListener;
use tokio::sync::watch;
use zeroize::Zeroizing;

#[allow(unused_imports)]
pub use loadbench_core::safety::{
    JwksFetchFn, JwksFetchFuture, transport_jwks_fetcher, validate_oidc_config,
};

/// OIDC bearer verifier for the dashboard: pinned config + JWKS cache + fetcher.
pub struct UiOidcVerifier {
    config: OidcConfig,
    cache: JwksCache,
    fetch: JwksFetchFn,
}

impl fmt::Debug for UiOidcVerifier {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("UiOidcVerifier")
            .field("config", &self.config)
            .field("cooldown", &self.cache.cooldown())
            .finish_non_exhaustive()
    }
}

impl UiOidcVerifier {
    /// Verifier with an injected fetcher and the default (60s) refresh cooldown.
    #[must_use]
    pub fn new(config: OidcConfig, fetch: JwksFetchFn) -> Self {
        Self {
            config,
            cache: JwksCache::default(),
            fetch,
        }
    }

    /// Validate `config` and fetch the JWKS through the IdP-pinned `TransportPool`.
    pub fn for_idp(config: OidcConfig, policy: &OperatorPolicy) -> Result<Self, String> {
        validate_oidc_config(&config)?;
        let hosts = config.idp_hosts().map_err(|e| e.to_string())?;
        let ssrf = ssrf_policy_for_idp(policy, &hosts);
        let fetch = transport_jwks_fetcher(&config.jwks_url, ssrf, TlsOptions::default())?;
        Ok(Self::new(config, fetch))
    }

    /// Verify `token` and resolve its role (errors never contain the token); also returns the
    /// token's `exp` (Unix seconds), so session artefacts derived from it (the SSE ticket
    /// cookie) never outlive the bearer token.
    /// `exp` is `None` only if it is not representable as an integer number of seconds.
    pub async fn verify_with_expiry(
        &self,
        token: &str,
    ) -> Result<(VerifiedIdentity, Option<i64>), OidcError> {
        let fetch = Arc::clone(&self.fetch);
        let claims = self.cache.verify(token, move || fetch()).await?;
        let identity = validate_claims(&claims, &self.config, SystemTime::now())?;
        let exp = claims.get("exp").and_then(serde_json::Value::as_i64);
        Ok((identity, exp))
    }
}

/// Build the [`OidcConfig`] from the `--oidc-*` / `--jwks-url` flags.
///
/// `Ok(None)` when none is set; every flag but `--oidc-role-claim` is then mandatory
/// (`--jwks-url` is required: there is no discovery).
pub fn oidc_config_from_flags(
    issuer: Option<&str>,
    jwks_url: Option<&str>,
    audience: Option<&str>,
    role_claim: &str,
) -> Result<Option<OidcConfig>, String> {
    fn given(v: Option<&str>) -> Option<&str> {
        v.map(str::trim).filter(|s| !s.is_empty())
    }
    let (issuer, jwks_url, audience) = (given(issuer), given(jwks_url), given(audience));
    match (issuer, jwks_url, audience) {
        (None, None, None) => Ok(None),
        (Some(i), Some(j), Some(a)) => {
            let cfg = OidcConfig::new(i, j, a).with_role_claim(role_claim.trim());
            validate_oidc_config(&cfg)?;
            Ok(Some(cfg))
        }
        _ => Err(
            "OIDC requires --oidc-issuer, --jwks-url, and --oidc-audience together (no discovery)"
                .to_string(),
        ),
    }
}

/// Minimum role for a dashboard route: `GET`/`HEAD` are read/observe (`viewer`); every other
/// method mutates state (`operator`). There are no admin-only routes.
#[must_use]
pub fn required_role(method: &Method) -> Role {
    if method == Method::GET || method == Method::HEAD {
        Role::Viewer
    } else {
        Role::Operator
    }
}

/// Role resolved by the auth layer, stored in request extensions.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct AuthenticatedRole(pub Role);

/// Dashboard HTTPS server configuration (`--tls-cert` / `--tls-key`).
#[derive(Clone)]
pub struct UiTlsConfig(Arc<ServerConfig>);

impl fmt::Debug for UiTlsConfig {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("UiTlsConfig([REDACTED])")
    }
}

impl UiTlsConfig {
    /// Load a PEM certificate chain and PEM private key (PKCS#8, PKCS#1, or SEC1) into a
    /// `rustls` (ring provider) server config advertising `h2` and `http/1.1`.
    pub fn from_pem_files(cert: &Path, key: &Path) -> Result<Self, String> {
        let cert_pem = std::fs::read(cert)
            .map_err(|e| format!("failed to read --tls-cert '{}': {e}", cert.display()))?;
        let key_pem = Zeroizing::new(
            std::fs::read(key)
                .map_err(|e| format!("failed to read --tls-key '{}': {e}", key.display()))?,
        );
        Self::from_pem(&cert_pem, &key_pem)
    }

    /// Build from in-memory PEM.
    pub fn from_pem(cert_pem: &[u8], key_pem: &[u8]) -> Result<Self, String> {
        let certs = CertificateDer::pem_slice_iter(cert_pem)
            .collect::<Result<Vec<_>, _>>()
            .map_err(|e| format!("invalid --tls-cert PEM: {e}"))?;
        if certs.is_empty() {
            return Err("--tls-cert contains no certificate".to_string());
        }
        let key = PrivateKeyDer::from_pem_slice(key_pem)
            .map_err(|_| "invalid --tls-key PEM (expected a private key)".to_string())?;
        let provider = loadbench_core::transport::rustls_ring_provider();
        let mut cfg = ServerConfig::builder_with_provider(provider)
            .with_safe_default_protocol_versions()
            .map_err(|e| format!("TLS configuration error: {e}"))?
            .with_no_client_auth()
            .with_single_cert(certs, key)
            .map_err(|e| format!("--tls-cert/--tls-key rejected: {e}"))?;
        cfg.alpn_protocols = vec![b"h2".to_vec(), b"http/1.1".to_vec()];
        Ok(Self(Arc::new(cfg)))
    }

    /// Optional `--tls-cert` / `--tls-key` pair (both or neither).
    pub fn from_flags(cert: Option<&Path>, key: Option<&Path>) -> Result<Option<Self>, String> {
        match (cert, key) {
            (None, None) => Ok(None),
            (Some(c), Some(k)) => Self::from_pem_files(c, k).map(Some),
            _ => Err("--tls-cert and --tls-key must be given together".to_string()),
        }
    }

    pub(crate) fn server_config(&self) -> Arc<ServerConfig> {
        Arc::clone(&self.0)
    }
}

/// Serve `app` over TLS on `listener` until `shutdown` flips to `true` (or its sender drops);
/// open connections are aborted on shutdown.
pub(crate) async fn serve_tls(
    listener: TcpListener,
    app: Router,
    tls: &UiTlsConfig,
    mut shutdown: watch::Receiver<bool>,
) -> std::io::Result<()> {
    use hyper_util::rt::{TokioExecutor, TokioIo};
    use hyper_util::server::conn::auto::Builder;
    use hyper_util::service::TowerToHyperService;

    let acceptor = tokio_rustls::TlsAcceptor::from(tls.server_config());
    let mut conns = tokio::task::JoinSet::new();
    if *shutdown.borrow_and_update() {
        return Ok(());
    }
    loop {
        tokio::select! {
            changed = shutdown.changed() => {
                if changed.is_err() || *shutdown.borrow_and_update() {
                    break;
                }
            }
            Some(_) = conns.join_next(), if !conns.is_empty() => {}
            accepted = listener.accept() => {
                let tcp = match accepted {
                    Ok((tcp, _)) => tcp,
                    Err(_) => {
                        // Transient accept failure (e.g. EMFILE): back off briefly.
                        tokio::time::sleep(Duration::from_millis(50)).await;
                        continue;
                    }
                };
                let acceptor = acceptor.clone();
                let app = app.clone();
                conns.spawn(async move {
                    let Ok(Ok(stream)) =
                        tokio::time::timeout(Duration::from_secs(10), acceptor.accept(tcp)).await
                    else {
                        return;
                    };
                    let _ = Builder::new(TokioExecutor::new())
                        .serve_connection_with_upgrades(
                            TokioIo::new(stream),
                            TowerToHyperService::new(app),
                        )
                        .await;
                });
            }
        }
    }
    conns.abort_all();
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn oidc_flags_require_issuer_jwks_and_audience_together() {
        assert_eq!(oidc_config_from_flags(None, None, None, "roles"), Ok(None));
        for (i, j, a) in [
            (Some("https://idp.example.com"), None, Some("lb")),
            (
                Some("https://idp.example.com"),
                Some("https://idp.example.com/k"),
                None,
            ),
            (None, Some("https://idp.example.com/k"), Some("lb")),
        ] {
            let err = oidc_config_from_flags(i, j, a, "roles").unwrap_err();
            assert!(err.contains("--jwks-url"), "{err}");
        }
        let cfg = oidc_config_from_flags(
            Some("https://idp.example.com"),
            Some("https://keys.example.com/jwks"),
            Some("lb"),
            "realm_access.roles",
        )
        .unwrap()
        .unwrap();
        assert_eq!(cfg.role_claim, "realm_access.roles");
        assert!(
            oidc_config_from_flags(
                Some("https://idp.example.com"),
                Some("http://keys.example.com/jwks"),
                Some("lb"),
                "roles",
            )
            .is_err(),
            "non-loopback http:// JWKS must be refused"
        );
    }

    #[test]
    fn jwks_host_not_in_pinned_set_is_refused() {
        let pinned =
            ssrf_policy_for_idp(&OperatorPolicy::default(), &["idp.example.com".to_string()]);
        assert_eq!(pinned.max_redirects, 0);
        let err = transport_jwks_fetcher(
            "https://evil.example.net/jwks",
            pinned.clone(),
            TlsOptions::default(),
        )
        .err()
        .unwrap();
        assert!(err.contains("refused"), "{err}");
        assert!(
            transport_jwks_fetcher(
                "https://idp.example.com/jwks",
                pinned,
                TlsOptions::default()
            )
            .is_ok()
        );
        // Extra IdP hosts only come from `OperatorPolicy.allow_idp_hosts`.
        let widened = OperatorPolicy {
            allow_idp_hosts: Some(vec!["keys.example.net".to_string()]),
            ..OperatorPolicy::default()
        };
        let ssrf = ssrf_policy_for_idp(&widened, &["idp.example.com".to_string()]);
        assert!(
            transport_jwks_fetcher("https://keys.example.net/jwks", ssrf, TlsOptions::default())
                .is_ok()
        );
        // Loopback JWKS needs the operator policy's loopback opt-in.
        let cfg = OidcConfig::new("http://127.0.0.1:9", "http://127.0.0.1:9/jwks", "lb");
        assert!(UiOidcVerifier::for_idp(cfg, &OperatorPolicy::default()).is_err());
    }

    #[test]
    fn route_roles() {
        assert_eq!(required_role(&Method::GET), Role::Viewer);
        assert_eq!(required_role(&Method::HEAD), Role::Viewer);
        assert_eq!(required_role(&Method::POST), Role::Operator);
        assert_eq!(required_role(&Method::DELETE), Role::Operator);
    }

    #[test]
    fn tls_flags_and_debug_redaction() {
        assert!(UiTlsConfig::from_flags(None, None).unwrap().is_none());
        assert!(UiTlsConfig::from_flags(Some(Path::new("/x")), None).is_err());
        assert!(UiTlsConfig::from_pem(b"", b"").is_err());
        let ck = rcgen::generate_simple_self_signed(vec!["localhost".to_string()]).unwrap();
        let tls = UiTlsConfig::from_pem(
            ck.cert.pem().as_bytes(),
            ck.signing_key.serialize_pem().as_bytes(),
        )
        .unwrap();
        let dbg = format!("{tls:?}");
        assert!(dbg.contains("[REDACTED]") && !dbg.contains("PRIVATE"));
    }
}

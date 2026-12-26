//! `loadbench ui` OIDC bearer verification, RBAC route policy, and HTTPS listener
//! (M9 #148, ADR-0015 Driver 1).
//!
//! * JWKS is fetched only through a `TransportPool` pinned by
//!   `ssrf_policy_for_idp(&OperatorPolicy, [issuer host, jwks host])` (`max_redirects: 0`,
//!   extra hosts only from `OperatorPolicy.allow_idp_hosts`, CIDR opt-ins from `cidrs`),
//!   with a 256 KiB body cap, `JwksCache` rotation refresh (cooldown >= 60s, 15m max age),
//!   and bounded failure backoff.
//! * Roles: `viewer` may only read/observe (`GET`); `operator` may also mutate (scale,
//!   pause, resume, stop, tag, pin-baseline); `admin` is a superset of `operator`.
//! * The TLS listener uses `rustls` (ring provider) + `tokio-rustls` + `hyper-util`.

use std::fmt;
use std::future::Future;
use std::path::Path;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::task::{Context, Poll};
use std::time::{Duration, SystemTime};

use axum::Router;
use axum::http::Method;
use loadbench_core::safety::{
    JwksCache, JwksFetchFn, OidcConfig, OidcError, OperatorPolicy, Role, VerifiedIdentity,
    ssrf_policy_for_idp, transport_jwks_fetcher, validate_claims, validate_oidc_config,
};
use loadbench_core::transport::TlsOptions;
use rustls::ServerConfig;
use rustls_pki_types::pem::PemObject;
use rustls_pki_types::{CertificateDer, PrivateKeyDer};
use tokio::net::TcpListener;
use tokio::sync::watch;
use zeroize::Zeroizing;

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
    /// Verifier with an injected fetcher and the default [`JwksCache`] policy (60s success
    /// cooldown, 15m max age).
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

pub(crate) const MAX_DASHBOARD_CONNECTIONS: usize = 256;
pub(crate) const DASHBOARD_TLS_HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(10);
pub(crate) const DASHBOARD_HEADER_READ_TIMEOUT: Duration = Duration::from_secs(15);
pub(crate) const DASHBOARD_H2_KEEPALIVE_INTERVAL: Duration = Duration::from_secs(30);
pub(crate) const DASHBOARD_H2_KEEPALIVE_TIMEOUT: Duration = Duration::from_secs(10);
const DASHBOARD_H2_MAX_CONCURRENT_STREAMS: u32 = 256;

/// Connection, handshake, header/first-request, and HTTP/2 keepalive bounds for the dashboard.
#[derive(Debug, Clone, Copy)]
pub(crate) struct DashboardServerLimits {
    pub(crate) max_connections: usize,
    pub(crate) tls_handshake_timeout: Duration,
    pub(crate) header_read_timeout: Duration,
    pub(crate) h2_keepalive_interval: Duration,
    pub(crate) h2_keepalive_timeout: Duration,
}

impl Default for DashboardServerLimits {
    fn default() -> Self {
        Self {
            max_connections: MAX_DASHBOARD_CONNECTIONS,
            tls_handshake_timeout: DASHBOARD_TLS_HANDSHAKE_TIMEOUT,
            header_read_timeout: DASHBOARD_HEADER_READ_TIMEOUT,
            h2_keepalive_interval: DASHBOARD_H2_KEEPALIVE_INTERVAL,
            h2_keepalive_timeout: DASHBOARD_H2_KEEPALIVE_TIMEOUT,
        }
    }
}

#[derive(Clone)]
struct FirstRequestService<S> {
    inner: S,
    seen: Arc<AtomicBool>,
}

impl<S, Req> tower::Service<Req> for FirstRequestService<S>
where
    S: tower::Service<Req>,
{
    type Response = S::Response;
    type Error = S::Error;
    type Future = S::Future;

    fn poll_ready(&mut self, cx: &mut Context<'_>) -> Poll<Result<(), Self::Error>> {
        self.inner.poll_ready(cx)
    }

    fn call(&mut self, req: Req) -> Self::Future {
        self.seen.store(true, Ordering::Release);
        self.inner.call(req)
    }
}

async fn drive_with_first_request_deadline<F: Future>(
    conn: F,
    seen: Arc<AtomicBool>,
    timeout: Duration,
) {
    let deadline = tokio::time::sleep(timeout);
    tokio::pin!(deadline);
    tokio::pin!(conn);
    let mut deadline_armed = true;
    loop {
        tokio::select! {
            _ = &mut conn => break,
            _ = &mut deadline, if deadline_armed => {
                if !seen.load(Ordering::Acquire) {
                    break;
                }
                deadline_armed = false;
            }
        }
    }
}

/// Serve `app` over TLS or plain HTTP on `listener` with bounded concurrency, TLS handshake
/// timeout, HTTP/1 header-read timeout, HTTP/2 keepalive/stream caps, and a single-shot
/// first-request deadline until `shutdown` flips to `true`.
pub(crate) async fn serve_bounded(
    listener: TcpListener,
    app: Router,
    tls: Option<&UiTlsConfig>,
    mut shutdown: watch::Receiver<bool>,
    limits: DashboardServerLimits,
) -> std::io::Result<()> {
    use hyper_util::rt::{TokioExecutor, TokioIo, TokioTimer};
    use hyper_util::server::conn::auto::Builder;
    use hyper_util::service::TowerToHyperService;

    let acceptor = tls.map(|cfg| tokio_rustls::TlsAcceptor::from(cfg.server_config()));
    let conn_limit = Arc::new(tokio::sync::Semaphore::new(limits.max_connections.max(1)));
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
                let Ok(permit) = Arc::clone(&conn_limit).try_acquire_owned() else {
                    drop(tcp);
                    continue;
                };
                let acceptor = acceptor.clone();
                let app = app.clone();
                conns.spawn(async move {
                    let _permit = permit;
                    let mut builder = Builder::new(TokioExecutor::new());
                    builder
                        .http1()
                        .timer(TokioTimer::new())
                        .header_read_timeout(limits.header_read_timeout);
                    builder
                        .http2()
                        .timer(TokioTimer::new())
                        .max_concurrent_streams(DASHBOARD_H2_MAX_CONCURRENT_STREAMS)
                        .keep_alive_interval(Some(limits.h2_keepalive_interval))
                        .keep_alive_timeout(limits.h2_keepalive_timeout);
                    let first_request_seen = Arc::new(AtomicBool::new(false));
                    let svc = TowerToHyperService::new(FirstRequestService {
                        inner: app,
                        seen: Arc::clone(&first_request_seen),
                    });
                    if let Some(acceptor) = acceptor {
                        let Ok(Ok(stream)) =
                            tokio::time::timeout(limits.tls_handshake_timeout, acceptor.accept(tcp))
                                .await
                        else {
                            return;
                        };
                        drive_with_first_request_deadline(
                            builder.serve_connection_with_upgrades(TokioIo::new(stream), svc),
                            first_request_seen,
                            limits.header_read_timeout,
                        )
                        .await;
                    } else {
                        drive_with_first_request_deadline(
                            builder.serve_connection_with_upgrades(TokioIo::new(tcp), svc),
                            first_request_seen,
                            limits.header_read_timeout,
                        )
                        .await;
                    }
                });
            }
        }
    }
    conns.abort_all();
    Ok(())
}

/// Serve `app` over TLS on `listener` until `shutdown` flips to `true` (or its sender drops);
/// open connections are aborted on shutdown.
pub(crate) async fn serve_tls(
    listener: TcpListener,
    app: Router,
    tls: &UiTlsConfig,
    shutdown: watch::Receiver<bool>,
) -> std::io::Result<()> {
    serve_bounded(
        listener,
        app,
        Some(tls),
        shutdown,
        DashboardServerLimits::default(),
    )
    .await
}

#[cfg(test)]
#[path = "oidc_tests.rs"]
mod tests;

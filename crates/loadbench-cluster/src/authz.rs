//! mTLS peer identity (`CN` / `OU`) authorization and pooled-worker session tokens (M8 #135).
//!
//! * Worker RPCs require `OU=loadbench-worker`; per-worker certs must have `CN == worker_id`,
//!   while the shared Kubernetes pool cert (`CN=loadbench-worker-pool`) is bound to a
//!   per-registration session token presented in [`SESSION_TOKEN_METADATA`].
//! * Control RPCs (`ObserveCluster`, `ScaleRate`, `Pause`, `Resume`, `Stop`) require
//!   `OU=loadbench-operator` (mapped to the `admin` role) or, when the coordinator is
//!   configured with OIDC (M9 #148), an `authorization: Bearer <jwt>` whose role is
//!   `viewer+` (`ObserveCluster`) or `operator+` (`ScaleRate`, `Pause`, `Resume`, `Stop`).
//!   With OIDC enabled, plaintext peers are no longer implicitly trusted for control RPCs.
//! * Plaintext servers (only via `--allow-insecure-http`) treat every peer as
//!   [`PeerAuth::Insecure`].
//! * Under mTLS, certificates without any `OU` (pre-v0.8 certs) are rejected on every RPC
//!   (lead decision L1); regenerate them with `loadbench certs`.

use std::fmt;
use std::future::Future;
use std::pin::Pin;
use std::sync::Arc;
use std::time::{Duration, SystemTime};

use loadbench_core::safety::{
    JwksCache, MAX_JWKS_BYTES, OidcConfig, OidcError, OperatorPolicy, Role, SsrfPolicy,
    VerifiedIdentity, ssrf_policy_for_idp,
};
use loadbench_core::transport::{
    DnsMode, DnsResolver, RequestBody, ShutdownController, TlsOptions, TransportConfig,
    TransportPool, TransportRequest, TransportTimeouts,
};
use ring::digest::{SHA256, digest};
use ring::rand::{SecureRandom, SystemRandom};
use x509_parser::prelude::{FromDer, X509Certificate};

use crate::certs::sha256_hex;

/// `OU` stamped on worker client certificates.
pub const OU_WORKER: &str = "loadbench-worker";
/// `OU` stamped on operator / control-plane client certificates.
pub const OU_OPERATOR: &str = "loadbench-operator";
/// `OU` stamped on the coordinator server certificate.
pub const OU_COORDINATOR: &str = "loadbench-coordinator";
/// `CN` of the shared Kubernetes worker-pool certificate.
pub const WORKER_POOL_CN: &str = "loadbench-worker-pool";
/// gRPC metadata key carrying the pooled-worker session token.
pub const SESSION_TOKEN_METADATA: &str = "x-worker-session-token";

/// Identity parsed from a verified mTLS peer leaf certificate.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PeerIdentity {
    pub common_name: String,
    pub org_units: Vec<String>,
    pub cert_sha256: String,
}

/// Authentication context of an RPC caller.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PeerAuth {
    /// Plaintext server (`--allow-insecure-http`); no peer certificate.
    Insecure,
    /// Verified mTLS peer.
    Mtls(PeerIdentity),
}

/// Which kind of worker credential authorized a worker RPC.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum WorkerCredential {
    /// Per-worker certificate with `CN == worker_id`.
    PerWorker,
    /// Shared pool certificate (`CN=loadbench-worker-pool`) + session token.
    Pool,
}

/// Authorization / token minting errors.
#[derive(Debug, thiserror::Error)]
pub enum AuthzError {
    #[error("invalid peer certificate: {0}")]
    InvalidCertificate(String),
    #[error("secure random generator failure")]
    Rng,
}

/// Parse `CN`, every `OU`, and the SHA-256 fingerprint from a leaf certificate DER.
///
/// Exactly one non-empty UTF-8 `CN` is required (multiple `CN`s are ambiguous and rejected);
/// `OU` values that are not valid strings are rejected rather than silently skipped.
pub fn parse_peer_identity(leaf_der: &[u8]) -> Result<PeerIdentity, AuthzError> {
    let (rest, cert) = X509Certificate::from_der(leaf_der)
        .map_err(|e| AuthzError::InvalidCertificate(format!("DER parse error: {e}")))?;
    if !rest.is_empty() {
        return Err(AuthzError::InvalidCertificate(
            "trailing data after certificate".to_string(),
        ));
    }
    let subject = cert.subject();

    let mut cns = subject.iter_common_name();
    let cn_attr = cns
        .next()
        .ok_or_else(|| AuthzError::InvalidCertificate("subject has no CN".to_string()))?;
    if cns.next().is_some() {
        return Err(AuthzError::InvalidCertificate(
            "subject has multiple CNs".to_string(),
        ));
    }
    let common_name = cn_attr
        .as_str()
        .map_err(|e| AuthzError::InvalidCertificate(format!("CN is not a string: {e}")))?
        .to_string();
    if common_name.is_empty() {
        return Err(AuthzError::InvalidCertificate(
            "subject CN is empty".to_string(),
        ));
    }

    let org_units = subject
        .iter_organizational_unit()
        .map(|ou| {
            ou.as_str()
                .map(str::to_string)
                .map_err(|e| AuthzError::InvalidCertificate(format!("OU is not a string: {e}")))
        })
        .collect::<Result<Vec<_>, _>>()?;

    Ok(PeerIdentity {
        common_name,
        org_units,
        cert_sha256: sha256_hex(leaf_der),
    })
}

/// Resolve the caller's [`PeerAuth`]. Returns [`PeerAuth::Insecure`] when `!mtls_required`.
#[allow(clippy::result_large_err)]
pub fn peer_auth_from_request<T>(
    req: &tonic::Request<T>,
    mtls_required: bool,
) -> Result<PeerAuth, tonic::Status> {
    if !mtls_required {
        return Ok(PeerAuth::Insecure);
    }
    let certs = req.peer_certs().ok_or_else(|| {
        tonic::Status::unauthenticated("mTLS required: no verified client certificate presented")
    })?;
    let leaf = certs.first().ok_or_else(|| {
        tonic::Status::unauthenticated("mTLS required: empty client certificate chain")
    })?;
    let identity = parse_peer_identity(leaf.as_ref())
        .map_err(|e| tonic::Status::unauthenticated(e.to_string()))?;
    // L1: legacy (pre-v0.8) certificates carry no OU and are rejected on all RPCs.
    if identity.org_units.is_empty() {
        return Err(tonic::Status::permission_denied(
            "client certificate has no OU (pre-v0.8 cert); regenerate with `loadbench certs`",
        ));
    }
    Ok(PeerAuth::Mtls(identity))
}

fn has_ou(id: &PeerIdentity, ou: &str) -> bool {
    id.org_units.iter().any(|o| o == ou)
}

/// Control RPC gate: `Insecure` is allowed; mTLS peers need `OU=loadbench-operator`.
#[allow(clippy::result_large_err)]
pub fn require_operator(auth: &PeerAuth) -> Result<(), tonic::Status> {
    match auth {
        PeerAuth::Insecure => Ok(()),
        // A cert carrying the worker OU never authorizes control RPCs, even if it also
        // (mis)carries the operator OU (ADR-0014 Driver 1).
        PeerAuth::Mtls(id) if has_ou(id, OU_WORKER) => Err(tonic::Status::permission_denied(
            "worker certificates (OU=loadbench-worker) may not call control RPCs",
        )),
        PeerAuth::Mtls(id) if has_ou(id, OU_OPERATOR) => Ok(()),
        PeerAuth::Mtls(_) => Err(tonic::Status::permission_denied(
            "control RPCs require an operator certificate (OU=loadbench-operator)",
        )),
    }
}

/// Pre-frame worker credential gate when `worker_id` is not yet known (e.g. `StreamMetrics`).
///
/// Verifies `OU=loadbench-worker` (and rejects mixed `OU_OPERATOR` / `OU_COORDINATOR`),
/// returning [`WorkerCredential::Pool`] for `CN=loadbench-worker-pool` or
/// [`WorkerCredential::PerWorker`] otherwise (`PeerAuth::Insecure` returns `PerWorker`).
#[allow(clippy::result_large_err)]
pub fn require_worker_cert(auth: &PeerAuth) -> Result<WorkerCredential, tonic::Status> {
    match auth {
        PeerAuth::Insecure => Ok(WorkerCredential::PerWorker),
        PeerAuth::Mtls(id) => {
            if !has_ou(id, OU_WORKER) {
                return Err(tonic::Status::permission_denied(
                    "worker RPCs require a worker certificate (OU=loadbench-worker)",
                ));
            }
            if has_ou(id, OU_OPERATOR) || has_ou(id, OU_COORDINATOR) {
                return Err(tonic::Status::permission_denied(
                    "worker certificate must not carry operator/coordinator OU",
                ));
            }
            if id.common_name == WORKER_POOL_CN {
                Ok(WorkerCredential::Pool)
            } else {
                Ok(WorkerCredential::PerWorker)
            }
        }
    }
}

/// Worker RPC gate: mTLS peers need `OU=loadbench-worker` and `CN == worker_id`
/// (or the shared pool `CN`). `Insecure` is treated as [`WorkerCredential::PerWorker`].
#[allow(clippy::result_large_err)]
pub fn require_worker(auth: &PeerAuth, worker_id: &str) -> Result<WorkerCredential, tonic::Status> {
    let cred = require_worker_cert(auth)?;
    if cred == WorkerCredential::PerWorker
        && let PeerAuth::Mtls(id) = auth
        && id.common_name != worker_id
    {
        return Err(tonic::Status::permission_denied(
            "worker certificate CN does not match worker_id",
        ));
    }
    Ok(cred)
}

/// Opaque pooled-worker session token (hex of 32 random bytes).
#[derive(Clone)]
pub struct WorkerSessionToken(String);

impl WorkerSessionToken {
    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl fmt::Debug for WorkerSessionToken {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("WorkerSessionToken(<redacted>)")
    }
}

/// Coordinator-side binding of a pooled worker's session token.
#[derive(Clone, PartialEq, Eq)]
pub struct SessionBinding {
    pub worker_id: String,
    pub peer_cert_sha256: String,
    pub token_hash: [u8; 32],
}

impl fmt::Debug for SessionBinding {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SessionBinding")
            .field("worker_id", &self.worker_id)
            .field("peer_cert_sha256", &self.peer_cert_sha256)
            .field("token_hash", &"<redacted>")
            .finish()
    }
}

/// Mint a 256-bit session token (ring `SystemRandom`, hex) bound to `worker_id` + peer cert.
pub fn mint_session_token(
    worker_id: &str,
    peer: &PeerIdentity,
) -> Result<(WorkerSessionToken, SessionBinding), AuthzError> {
    let mut raw = [0u8; 32];
    SystemRandom::new()
        .fill(&mut raw)
        .map_err(|_| AuthzError::Rng)?;
    let mut token = String::with_capacity(64);
    for b in raw {
        token.push_str(&format!("{b:02x}"));
    }
    let binding = SessionBinding {
        worker_id: worker_id.to_string(),
        peer_cert_sha256: peer.cert_sha256.clone(),
        token_hash: token_hash(&token),
    };
    Ok((WorkerSessionToken(token), binding))
}

fn token_hash(token: &str) -> [u8; 32] {
    let d = digest(&SHA256, token.as_bytes());
    let mut out = [0u8; 32];
    out.copy_from_slice(d.as_ref());
    out
}

/// Constant-time equality of two fixed-size digests (no early exit; `black_box` keeps the
/// optimizer from short-circuiting the accumulator).
pub(crate) fn ct_eq_32(a: &[u8; 32], b: &[u8; 32]) -> bool {
    let mut acc = 0u8;
    for i in 0..32 {
        acc |= std::hint::black_box(a[i] ^ b[i]);
    }
    std::hint::black_box(acc) == 0
}

/// Constant-time verification of a presented session token against a binding's peer cert and
/// token hash (without checking `worker_id`, for pre-frame stream gates).
#[must_use]
pub fn verify_session_token_for_peer(
    b: &SessionBinding,
    peer: &PeerIdentity,
    presented: &str,
) -> bool {
    // cert fingerprint is not secret; the token comparison is constant-time on SHA-256 digests
    // so neither content nor length of the presented token leaks via timing.
    let token_ok = ct_eq_32(&b.token_hash, &token_hash(presented));
    let cert_ok = b.peer_cert_sha256 == peer.cert_sha256;
    token_ok & cert_ok
}

/// Constant-time verification of a presented session token against its binding.
#[must_use]
pub fn verify_session_token(
    b: &SessionBinding,
    worker_id: &str,
    peer: &PeerIdentity,
    presented: &str,
) -> bool {
    verify_session_token_for_peer(b, peer, presented) & (b.worker_id == worker_id)
}

/// Read the session token from [`SESSION_TOKEN_METADATA`], if present and ASCII.
#[must_use]
pub fn session_token_from_metadata(md: &tonic::metadata::MetadataMap) -> Option<&str> {
    md.get(SESSION_TOKEN_METADATA).and_then(|v| v.to_str().ok())
}

// ---------------------------------------------------------------------------------------------
// M9 #148: OIDC bearer RBAC for control RPCs (operator mTLS stays `admin`; worker mTLS is
// unaffected and never authorizes control RPCs).
// ---------------------------------------------------------------------------------------------

/// gRPC metadata key carrying `Bearer <jwt>` for OIDC-authorized control RPCs.
pub const AUTHORIZATION_METADATA: &str = "authorization";

/// Boxed future returned by a [`JwksFetchFn`] (raw JWKS body or an error message).
pub type JwksFetchFuture = Pin<Box<dyn Future<Output = Result<Vec<u8>, String>> + Send>>;

/// Injected JWKS fetcher. Production fetchers come from [`transport_jwks_fetcher`].
pub type JwksFetchFn = Arc<dyn Fn() -> JwksFetchFuture + Send + Sync>;

/// OIDC bearer-token verifier: pinned [`OidcConfig`] + [`JwksCache`] (unknown-`kid` cooldown,
/// 256 KiB body cap) + an injected JWKS fetcher.
pub struct OidcVerifier {
    config: OidcConfig,
    cache: JwksCache,
    fetch: JwksFetchFn,
}

impl fmt::Debug for OidcVerifier {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("OidcVerifier")
            .field("config", &self.config)
            .field("cooldown", &self.cache.cooldown())
            .finish_non_exhaustive()
    }
}

impl OidcVerifier {
    /// Verifier with the default (60s) unknown-`kid` refresh cooldown.
    #[must_use]
    pub fn new(config: OidcConfig, fetch: JwksFetchFn) -> Self {
        Self::with_cache(config, JwksCache::default(), fetch)
    }

    /// Verifier with an explicit [`JwksCache`].
    #[must_use]
    pub fn with_cache(config: OidcConfig, cache: JwksCache, fetch: JwksFetchFn) -> Self {
        Self {
            config,
            cache,
            fetch,
        }
    }

    /// Validate `config` and build a verifier whose JWKS fetches go exclusively through a
    /// [`TransportPool`] pinned by `ssrf_policy_for_idp(op_policy, [issuer, jwks hosts])`
    /// (`max_redirects: 0`; extra hosts only from `OperatorPolicy.allow_idp_hosts`).
    pub fn for_idp(config: OidcConfig, op_policy: &OperatorPolicy) -> Result<Self, String> {
        validate_oidc_config(&config)?;
        let hosts = config.idp_hosts().map_err(|e| e.to_string())?;
        let ssrf = ssrf_policy_for_idp(op_policy, &hosts);
        let fetch = transport_jwks_fetcher(&config.jwks_url, ssrf, TlsOptions::default())?;
        Ok(Self::new(config, fetch))
    }

    /// Relying-party configuration.
    #[must_use]
    pub fn config(&self) -> &OidcConfig {
        &self.config
    }

    /// Verify `token` (signature, `alg` allowlist, JWK binding, `exp`/`nbf`/`iss`/`aud`/`sub`)
    /// and resolve its role. Errors never contain the token.
    pub async fn verify(&self, token: &str) -> Result<VerifiedIdentity, OidcError> {
        let fetch = Arc::clone(&self.fetch);
        self.cache
            .verify_and_authorize(token, &self.config, SystemTime::now(), move || fetch())
            .await
    }
}

fn parse_http_url(what: &str, raw: &str) -> Result<url::Url, String> {
    let url = url::Url::parse(raw.trim()).map_err(|e| format!("invalid {what} URL: {e}"))?;
    if !matches!(url.scheme(), "http" | "https") {
        return Err(format!("{what} must be an http(s) URL"));
    }
    if url.host_str().is_none_or(str::is_empty) {
        return Err(format!("{what} URL has no host"));
    }
    if !url.username().is_empty() || url.password().is_some() {
        return Err(format!("{what} URL must not contain credentials"));
    }
    Ok(url)
}

fn is_loopback_host(url: &url::Url) -> bool {
    match url.host() {
        Some(url::Host::Ipv4(ip)) => ip.is_loopback(),
        Some(url::Host::Ipv6(ip)) => ip.is_loopback(),
        Some(url::Host::Domain(d)) => d.eq_ignore_ascii_case("localhost"),
        None => false,
    }
}

/// Validate an [`OidcConfig`]: http(s) issuer, `https://` JWKS URL (plain `http://` only for
/// loopback hosts), non-empty audience and role claim.
pub fn validate_oidc_config(cfg: &OidcConfig) -> Result<(), String> {
    parse_http_url("--oidc-issuer", &cfg.issuer)?;
    let jwks = parse_http_url("--jwks-url", &cfg.jwks_url)?;
    if jwks.scheme() != "https" && !is_loopback_host(&jwks) {
        return Err(
            "--jwks-url must use https:// (http:// is only accepted for loopback hosts)"
                .to_string(),
        );
    }
    if cfg.audience.trim().is_empty() {
        return Err("--oidc-audience must not be empty".to_string());
    }
    if cfg.role_claim.trim().is_empty() {
        return Err("--oidc-role-claim must not be empty".to_string());
    }
    Ok(())
}

/// Build a JWKS fetcher that performs a single `GET jwks_url` through a fresh
/// [`TransportPool`] with `ssrf` attached (no redirects are followed: any non-2xx, including
/// 3xx, is an error) and a [`MAX_JWKS_BYTES`] response cap.
///
/// The URL is checked against `ssrf` up front, so a JWKS host outside the pinned set is
/// refused at construction time as well as at fetch time.
pub fn transport_jwks_fetcher(
    jwks_url: &str,
    ssrf: SsrfPolicy,
    tls: TlsOptions,
) -> Result<JwksFetchFn, String> {
    let url = parse_http_url("--jwks-url", jwks_url)?;
    ssrf.validate_url_pre_dns(&url)
        .map_err(|e| format!("JWKS URL refused by IdP SSRF policy: {e}"))?;
    let uri: tonic::codegen::http::Uri = url
        .as_str()
        .parse()
        .map_err(|e| format!("invalid --jwks-url: {e}"))?;
    Ok(Arc::new(move || {
        let uri = uri.clone();
        let ssrf = ssrf.clone();
        let tls = tls.clone();
        Box::pin(async move { fetch_jwks_once(uri, ssrf, tls).await })
    }))
}

async fn fetch_jwks_once(
    uri: tonic::codegen::http::Uri,
    ssrf: SsrfPolicy,
    tls: TlsOptions,
) -> Result<Vec<u8>, String> {
    use tonic::codegen::http::{HeaderMap, HeaderValue, Method, header};

    let dns =
        Arc::new(DnsResolver::new(DnsMode::Cache).map_err(|e| format!("DNS resolver init: {e}"))?);
    let config = TransportConfig {
        timeouts: TransportTimeouts {
            connect: Duration::from_secs(5),
            tls: Duration::from_secs(5),
            request: Duration::from_secs(10),
            graceful_stop: Duration::from_secs(1),
        },
        tls,
        ..TransportConfig::default()
    };
    let pool = TransportPool::new(config, dns, ShutdownController::new())
        .map_err(|e| e.to_string())?
        .with_ssrf_policy(ssrf)
        .with_max_response_bytes(MAX_JWKS_BYTES);
    let mut headers = HeaderMap::new();
    headers.insert(header::ACCEPT, HeaderValue::from_static("application/json"));
    let resp = pool
        .execute(
            0,
            0,
            TransportRequest {
                method: Method::GET,
                uri,
                headers,
                body: RequestBody::Empty,
            },
            None,
        )
        .await
        .map_err(|e| e.to_string())?;
    if !resp.status.is_success() {
        return Err(format!(
            "JWKS endpoint returned HTTP {} (redirects are never followed)",
            resp.status.as_u16()
        ));
    }
    Ok(resp.body.to_vec())
}

/// Read a `Bearer` token from [`AUTHORIZATION_METADATA`].
///
/// `Ok(None)` when absent; `Err(unauthenticated)` when repeated, non-ASCII, empty, or not a
/// `Bearer` credential. The token is never echoed.
#[allow(clippy::result_large_err)]
pub fn bearer_token_from_metadata(
    md: &tonic::metadata::MetadataMap,
) -> Result<Option<&str>, tonic::Status> {
    let mut values = md.get_all(AUTHORIZATION_METADATA).iter();
    let Some(first) = values.next() else {
        return Ok(None);
    };
    if values.next().is_some() {
        return Err(tonic::Status::unauthenticated(
            "multiple authorization metadata entries",
        ));
    }
    let raw = first
        .to_str()
        .map_err(|_| tonic::Status::unauthenticated("malformed authorization metadata"))?;
    let token = raw
        .split_once(' ')
        .filter(|(scheme, _)| scheme.eq_ignore_ascii_case("bearer"))
        .map(|(_, t)| t.trim())
        .filter(|t| !t.is_empty())
        .ok_or_else(|| {
            tonic::Status::unauthenticated("authorization metadata must be 'Bearer <token>'")
        })?;
    Ok(Some(token))
}

/// Map an [`OidcError`] to a gRPC status (`401 → UNAUTHENTICATED`, `403 → PERMISSION_DENIED`).
#[must_use]
pub fn oidc_error_status(err: &OidcError) -> tonic::Status {
    match err {
        OidcError::Unauthenticated(m) => tonic::Status::unauthenticated(format!("oidc: {m}")),
        OidcError::Forbidden(m) => tonic::Status::permission_denied(format!("oidc: {m}")),
    }
}

/// `granted >= required`, else `PERMISSION_DENIED` naming both roles.
#[allow(clippy::result_large_err)]
pub fn require_role(granted: Role, required: Role, rpc: &str) -> Result<(), tonic::Status> {
    if granted >= required {
        Ok(())
    } else {
        Err(tonic::Status::permission_denied(format!(
            "role '{granted}' may not call {rpc} (requires '{required}' or higher)"
        )))
    }
}

/// mTLS half of the control-RPC gate.
///
/// * `Some(Err)`: a worker certificate (`OU=loadbench-worker`) never authorizes control
///   RPCs, even alongside a bearer token.
/// * `Some(Ok(Admin))`: operator certificates (`OU=loadbench-operator`) map to `admin`.
/// * `None`: no decision (a certificate with neither OU); fall back to the bearer token.
#[allow(clippy::result_large_err)]
pub fn control_role_from_peer(id: &PeerIdentity) -> Option<Result<Role, tonic::Status>> {
    if has_ou(id, OU_WORKER) {
        return Some(Err(tonic::Status::permission_denied(
            "worker certificates (OU=loadbench-worker) may not call control RPCs",
        )));
    }
    if has_ou(id, OU_OPERATOR) {
        return Some(Ok(Role::Admin));
    }
    None
}

#[cfg(test)]
mod oidc_tests {
    use super::*;
    use tonic::metadata::{MetadataMap, MetadataValue};

    fn peer(ous: &[&str]) -> PeerIdentity {
        PeerIdentity {
            common_name: "x".to_string(),
            org_units: ous.iter().map(|s| (*s).to_string()).collect(),
            cert_sha256: String::new(),
        }
    }

    #[test]
    fn bearer_metadata_parsing() {
        let mut md = MetadataMap::new();
        assert!(bearer_token_from_metadata(&md).unwrap().is_none());
        md.insert(
            AUTHORIZATION_METADATA,
            MetadataValue::from_static("Bearer abc"),
        );
        assert_eq!(bearer_token_from_metadata(&md).unwrap(), Some("abc"));
        md.insert(
            AUTHORIZATION_METADATA,
            MetadataValue::from_static("bearer xyz"),
        );
        assert_eq!(bearer_token_from_metadata(&md).unwrap(), Some("xyz"));
        for bad in ["Basic abc", "Bearer ", "Bearer"] {
            md.insert(AUTHORIZATION_METADATA, MetadataValue::from_static(bad));
            let err = bearer_token_from_metadata(&md).unwrap_err();
            assert_eq!(err.code(), tonic::Code::Unauthenticated, "{bad}");
        }
        md.insert(
            AUTHORIZATION_METADATA,
            MetadataValue::from_static("Bearer a"),
        );
        md.append(
            AUTHORIZATION_METADATA,
            MetadataValue::from_static("Bearer b"),
        );
        let err = bearer_token_from_metadata(&md).unwrap_err();
        assert_eq!(err.code(), tonic::Code::Unauthenticated);
        assert!(!err.message().contains("Bearer a"));
    }

    #[test]
    fn role_gate_and_peer_mapping() {
        assert!(require_role(Role::Admin, Role::Operator, "Stop").is_ok());
        assert!(require_role(Role::Operator, Role::Operator, "Stop").is_ok());
        let err = require_role(Role::Viewer, Role::Operator, "Stop").unwrap_err();
        assert_eq!(err.code(), tonic::Code::PermissionDenied);

        assert_eq!(
            control_role_from_peer(&peer(&[OU_OPERATOR])).map(|r| r.unwrap()),
            Some(Role::Admin)
        );
        let err = control_role_from_peer(&peer(&[OU_WORKER, OU_OPERATOR]))
            .unwrap()
            .unwrap_err();
        assert_eq!(err.code(), tonic::Code::PermissionDenied);
        assert!(control_role_from_peer(&peer(&["other"])).is_none());

        assert_eq!(
            oidc_error_status(&OidcError::Unauthenticated("x".into())).code(),
            tonic::Code::Unauthenticated
        );
        assert_eq!(
            oidc_error_status(&OidcError::Forbidden("x".into())).code(),
            tonic::Code::PermissionDenied
        );
    }

    #[test]
    fn oidc_config_validation() {
        let ok = OidcConfig::new(
            "https://idp.example.com",
            "https://idp.example.com/jwks",
            "lb",
        );
        assert!(validate_oidc_config(&ok).is_ok());
        let loopback = OidcConfig::new("http://127.0.0.1:1", "http://127.0.0.1:1/jwks", "lb");
        assert!(validate_oidc_config(&loopback).is_ok());
        for bad in [
            OidcConfig::new(
                "https://idp.example.com",
                "http://idp.example.com/jwks",
                "lb",
            ),
            OidcConfig::new(
                "ftp://idp.example.com",
                "https://idp.example.com/jwks",
                "lb",
            ),
            OidcConfig::new(
                "https://idp.example.com",
                "https://u:p@idp.example.com/k",
                "lb",
            ),
            OidcConfig::new(
                "https://idp.example.com",
                "https://idp.example.com/jwks",
                " ",
            ),
            OidcConfig::new(
                "https://idp.example.com",
                "https://idp.example.com/jwks",
                "lb",
            )
            .with_role_claim(""),
        ] {
            assert!(validate_oidc_config(&bad).is_err(), "{bad:?}");
        }
    }

    #[test]
    fn jwks_host_outside_pinned_set_is_refused() {
        let pinned = ssrf_policy_for_idp(&OperatorPolicy::default(), &["idp.example.com".into()]);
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
        assert_eq!(pinned_redirects(), 0);
    }

    fn pinned_redirects() -> usize {
        ssrf_policy_for_idp(&OperatorPolicy::default(), &["idp.example.com".into()]).max_redirects
    }
}

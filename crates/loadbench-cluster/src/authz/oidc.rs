use std::fmt;
use std::sync::Arc;
use std::time::SystemTime;

use loadbench_core::safety::{
    JwksCache, JwksFetchFn, OidcConfig, OidcError, OperatorPolicy, Role, VerifiedIdentity,
    ssrf_policy_for_idp, transport_jwks_fetcher, validate_oidc_config,
};
use loadbench_core::transport::TlsOptions;

use super::mtls::{OU_OPERATOR, OU_WORKER, PeerIdentity, has_ou};

// M9 #148: OIDC bearer RBAC for control RPCs (operator mTLS stays `admin`; worker mTLS is
// unaffected and never authorizes control RPCs).

/// gRPC metadata key carrying `Bearer <jwt>` for OIDC-authorized control RPCs.
pub const AUTHORIZATION_METADATA: &str = "authorization";

/// OIDC bearer-token verifier: pinned [`OidcConfig`] + [`JwksCache`] (rotation refresh, >= 60s
/// success cooldown, 15m max age, bounded failure backoff, 256 KiB body cap) + an injected JWKS
/// fetcher.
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
    /// Verifier with the default [`JwksCache`] policy (60s success cooldown, 15m max age).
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
    /// [`TransportPool`](loadbench_core::transport::TransportPool) pinned by `ssrf_policy_for_idp(op_policy, [issuer, jwks hosts])`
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

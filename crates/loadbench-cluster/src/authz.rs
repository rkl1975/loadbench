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

mod mtls;
mod oidc;
mod session;

pub use loadbench_core::safety::{
    JwksFetchFn, JwksFetchFuture, transport_jwks_fetcher, validate_oidc_config,
};
pub use mtls::{
    OU_COORDINATOR, OU_OPERATOR, OU_WORKER, PeerAuth, PeerIdentity, WORKER_POOL_CN,
    WorkerCredential, parse_peer_identity, peer_auth_from_request, require_operator,
    require_worker, require_worker_cert,
};
pub use oidc::{
    AUTHORIZATION_METADATA, OidcVerifier, bearer_token_from_metadata, control_role_from_peer,
    oidc_error_status, require_role,
};
pub use session::{
    SESSION_TOKEN_METADATA, SessionBinding, WorkerSessionToken, mint_session_token,
    session_token_from_metadata, verify_session_token, verify_session_token_for_peer,
};

/// Authorization / token minting errors.
#[derive(Debug, thiserror::Error)]
pub enum AuthzError {
    #[error("invalid peer certificate: {0}")]
    InvalidCertificate(String),
    #[error("secure random generator failure")]
    Rng,
}

#[cfg(test)]
#[path = "authz_tests.rs"]
mod oidc_tests;

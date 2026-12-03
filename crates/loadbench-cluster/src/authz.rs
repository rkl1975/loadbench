//! mTLS peer identity (`CN` / `OU`) authorization and pooled-worker session tokens (M8 #135).
//!
//! * Worker RPCs require `OU=loadbench-worker`; per-worker certs must have `CN == worker_id`,
//!   while the shared Kubernetes pool cert (`CN=loadbench-worker-pool`) is bound to a
//!   per-registration session token presented in [`SESSION_TOKEN_METADATA`].
//! * Control RPCs (`ObserveCluster`, `ScaleRate`, `Pause`, `Resume`, `Stop`) require
//!   `OU=loadbench-operator`.
//! * Plaintext servers (only via `--allow-insecure-http`) treat every peer as
//!   [`PeerAuth::Insecure`].

use std::fmt;

// M8 stub: B2 parses peer certificates with `x509-parser` in `parse_peer_identity`.
use x509_parser as _;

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
pub fn parse_peer_identity(leaf_der: &[u8]) -> Result<PeerIdentity, AuthzError> {
    let _ = leaf_der;
    todo!("M8 B2: parse_peer_identity via x509-parser")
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
    let _ = req;
    todo!("M8 B2: peer_auth_from_request mTLS branch")
}

/// Control RPC gate: `Insecure` is allowed; mTLS peers need `OU=loadbench-operator`.
#[allow(clippy::result_large_err)]
pub fn require_operator(auth: &PeerAuth) -> Result<(), tonic::Status> {
    match auth {
        PeerAuth::Insecure => Ok(()),
        PeerAuth::Mtls(id) if id.org_units.iter().any(|ou| ou == OU_OPERATOR) => Ok(()),
        PeerAuth::Mtls(_) => Err(tonic::Status::permission_denied(
            "control RPCs require an operator certificate (OU=loadbench-operator)",
        )),
    }
}

/// Worker RPC gate: mTLS peers need `OU=loadbench-worker` and `CN == worker_id`
/// (or the shared pool `CN`). `Insecure` is treated as [`WorkerCredential::PerWorker`].
#[allow(clippy::result_large_err)]
pub fn require_worker(auth: &PeerAuth, worker_id: &str) -> Result<WorkerCredential, tonic::Status> {
    match auth {
        PeerAuth::Insecure => Ok(WorkerCredential::PerWorker),
        PeerAuth::Mtls(id) => {
            if !id.org_units.iter().any(|ou| ou == OU_WORKER) {
                return Err(tonic::Status::permission_denied(
                    "worker RPCs require a worker certificate (OU=loadbench-worker)",
                ));
            }
            if id.common_name == WORKER_POOL_CN {
                Ok(WorkerCredential::Pool)
            } else if id.common_name == worker_id {
                Ok(WorkerCredential::PerWorker)
            } else {
                Err(tonic::Status::permission_denied(
                    "worker certificate CN does not match worker_id",
                ))
            }
        }
    }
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
    let _ = (worker_id, peer);
    todo!("M8 B2: mint_session_token")
}

/// Constant-time verification of a presented session token against its binding.
#[must_use]
pub fn verify_session_token(
    b: &SessionBinding,
    worker_id: &str,
    peer: &PeerIdentity,
    presented: &str,
) -> bool {
    let _ = (b, worker_id, peer, presented);
    todo!("M8 B2: verify_session_token")
}

/// Read the session token from [`SESSION_TOKEN_METADATA`], if present and ASCII.
#[must_use]
pub fn session_token_from_metadata(md: &tonic::metadata::MetadataMap) -> Option<&str> {
    md.get(SESSION_TOKEN_METADATA).and_then(|v| v.to_str().ok())
}

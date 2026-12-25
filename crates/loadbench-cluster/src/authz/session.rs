use std::fmt;

use loadbench_core::util::crypto::constant_time_eq_fixed;
use ring::digest::{SHA256, digest};
use ring::rand::{SecureRandom, SystemRandom};

use super::{AuthzError, PeerIdentity};

/// gRPC metadata key carrying the pooled-worker session token.
pub const SESSION_TOKEN_METADATA: &str = "x-worker-session-token";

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
    let token_ok = constant_time_eq_fixed(&b.token_hash, &token_hash(presented));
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

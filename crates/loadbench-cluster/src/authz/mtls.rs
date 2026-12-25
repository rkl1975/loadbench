use loadbench_core::util::crypto::sha256_hex;
use x509_parser::prelude::{FromDer, X509Certificate};

use super::AuthzError;

/// `OU` stamped on worker client certificates.
pub const OU_WORKER: &str = "loadbench-worker";
/// `OU` stamped on operator / control-plane client certificates.
pub const OU_OPERATOR: &str = "loadbench-operator";
/// `OU` stamped on the coordinator server certificate.
pub const OU_COORDINATOR: &str = "loadbench-coordinator";
/// `CN` of the shared Kubernetes worker-pool certificate.
pub const WORKER_POOL_CN: &str = "loadbench-worker-pool";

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

pub(super) fn has_ou(id: &PeerIdentity, ou: &str) -> bool {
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

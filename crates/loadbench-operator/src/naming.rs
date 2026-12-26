//! Stable names, labels, ports, and Secret keys shared by every reconciler.

use k8s_openapi::apimachinery::pkg::apis::meta::v1::{ObjectMeta, OwnerReference};

/// Server-side apply field manager.
pub const FIELD_MANAGER: &str = "loadbench-operator";

/// Label carrying the owning `LoadTest` name.
pub const LABEL_LOADTEST: &str = "loadbench.dev/loadtest";
/// Label carrying the owning `LoadTestCluster` name.
pub const LABEL_CLUSTER: &str = "loadbench.dev/cluster";
/// Label carrying the pod role ([`ROLE_COORDINATOR`] / [`ROLE_WORKER`]).
pub const LABEL_ROLE: &str = "loadbench.dev/role";
/// [`LABEL_ROLE`] value for coordinator pods.
pub const ROLE_COORDINATOR: &str = "coordinator";
/// [`LABEL_ROLE`] value for worker pods.
pub const ROLE_WORKER: &str = "worker";

/// Coordinator gRPC port.
pub const COORDINATOR_PORT: i32 = 50051;

const MAX_K8S_LABEL_LEN: usize = 63;

/// mTLS Secret key: CA certificate PEM.
pub const SECRET_KEY_CA_CRT: &str = "ca.crt";
/// mTLS Secret key: CA SHA-256 pin (hex).
pub const SECRET_KEY_CA_PIN: &str = "ca.pin";
/// mTLS Secret key: coordinator certificate PEM.
pub const SECRET_KEY_COORDINATOR_CRT: &str = "coordinator.crt";
/// mTLS Secret key: coordinator private key PEM.
pub const SECRET_KEY_COORDINATOR_KEY: &str = "coordinator.key";
/// mTLS Secret key: shared worker-pool certificate PEM.
pub const SECRET_KEY_WORKER_CRT: &str = "worker.crt";
/// mTLS Secret key: shared worker-pool private key PEM.
pub const SECRET_KEY_WORKER_KEY: &str = "worker.key";
/// mTLS Secret key: operator client certificate PEM.
pub const SECRET_KEY_OPERATOR_CRT: &str = "operator.crt";
/// mTLS Secret key: operator client private key PEM.
pub const SECRET_KEY_OPERATOR_KEY: &str = "operator.key";
/// mTLS Secret key: cluster join token.
pub const SECRET_KEY_JOIN_TOKEN: &str = "join-token";

fn scoped_name(prefix: &str, base: &str, suffix: &str) -> String {
    let candidate = format!("{prefix}-{base}-{suffix}");
    if candidate.len() <= MAX_K8S_LABEL_LEN {
        return candidate;
    }
    let hash = &loadbench_core::util::crypto::sha256_hex(base.as_bytes())[..8];
    let overhead = prefix.len() + 1 + 1 + hash.len() + 1 + suffix.len();
    let max_base = MAX_K8S_LABEL_LEN.saturating_sub(overhead);
    let truncated = base
        .get(..max_base)
        .unwrap_or("")
        .trim_end_matches(['-', '.']);
    if truncated.is_empty() {
        format!("{prefix}-{hash}-{suffix}")
    } else {
        format!("{prefix}-{truncated}-{hash}-{suffix}")
    }
}

/// Return `true` when `meta` carries an exact controller `OwnerReference` matching `expected`.
pub(crate) fn has_controller_owner(meta: &ObjectMeta, expected: &OwnerReference) -> bool {
    meta.owner_references.as_deref().is_some_and(|refs| {
        refs.iter().any(|r| {
            r.controller == Some(true)
                && r.api_version == expected.api_version
                && r.kind == expected.kind
                && r.name == expected.name
                && r.uid == expected.uid
        })
    })
}

/// Coordinator Job name for a `LoadTest`.
#[must_use]
pub fn loadtest_coordinator_job(lt: &str) -> String {
    scoped_name("lt", lt, "coordinator")
}

/// Coordinator Service name for a `LoadTest`.
#[must_use]
pub fn loadtest_coordinator_service(lt: &str) -> String {
    scoped_name("lt", lt, "coordinator")
}

/// Worker Job name for a `LoadTest`.
#[must_use]
pub fn loadtest_workers_job(lt: &str) -> String {
    scoped_name("lt", lt, "workers")
}

/// mTLS Secret name for a `LoadTest`.
#[must_use]
pub fn loadtest_mtls_secret(lt: &str) -> String {
    scoped_name("lt", lt, "mtls")
}

/// Name of the per-run policy ConfigMap generated when `policyConfigMapRef` narrows the
/// operator policy.
#[must_use]
pub fn loadtest_policy_configmap(lt: &str) -> String {
    scoped_name("lt", lt, "policy")
}

/// Warm worker-pool Deployment name for a `LoadTestCluster`.
#[must_use]
pub fn cluster_pool_deployment(ltc: &str) -> String {
    scoped_name("ltc", ltc, "pool")
}

/// Coordinator Service name for a `LoadTestCluster`.
#[must_use]
pub fn cluster_coordinator_service(ltc: &str) -> String {
    scoped_name("ltc", ltc, "coordinator")
}

/// mTLS Secret name for a `LoadTestCluster`.
#[must_use]
pub fn cluster_mtls_secret(ltc: &str) -> String {
    scoped_name("ltc", ltc, "mtls")
}

/// In-cluster DNS name of a Service (`<svc>.<ns>.svc`).
#[must_use]
pub fn coordinator_dns(svc: &str, ns: &str) -> String {
    format!("{svc}.{ns}.svc")
}

#[cfg(test)]
#[path = "naming_tests.rs"]
mod tests;

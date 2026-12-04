//! Stable names, labels, ports, and Secret keys shared by every reconciler.

/// CRD API group.
pub const GROUP: &str = "loadbench.dev";
/// CRD API version.
pub const VERSION: &str = "v1alpha1";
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

/// Coordinator Job name for a `LoadTest`.
#[must_use]
pub fn loadtest_coordinator_job(lt: &str) -> String {
    format!("{lt}-coordinator")
}

/// Coordinator Service name for a `LoadTest`.
#[must_use]
pub fn loadtest_coordinator_service(lt: &str) -> String {
    format!("{lt}-coordinator")
}

/// Worker Job name for a `LoadTest`.
#[must_use]
pub fn loadtest_workers_job(lt: &str) -> String {
    format!("{lt}-workers")
}

/// mTLS Secret name for a `LoadTest`.
#[must_use]
pub fn loadtest_mtls_secret(lt: &str) -> String {
    format!("{lt}-mtls")
}

/// Warm worker-pool Deployment name for a `LoadTestCluster`.
#[must_use]
pub fn cluster_pool_deployment(ltc: &str) -> String {
    format!("{ltc}-pool")
}

/// Coordinator Service name for a `LoadTestCluster`.
#[must_use]
pub fn cluster_coordinator_service(ltc: &str) -> String {
    format!("{ltc}-coordinator")
}

/// mTLS Secret name for a `LoadTestCluster`.
#[must_use]
pub fn cluster_mtls_secret(ltc: &str) -> String {
    format!("{ltc}-mtls")
}

/// In-cluster DNS name of a Service (`<svc>.<ns>.svc`).
#[must_use]
pub fn coordinator_dns(svc: &str, ns: &str) -> String {
    format!("{svc}.{ns}.svc")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn names_follow_contract() {
        assert_eq!(loadtest_coordinator_job("lt1"), "lt1-coordinator");
        assert_eq!(loadtest_coordinator_service("lt1"), "lt1-coordinator");
        assert_eq!(loadtest_workers_job("lt1"), "lt1-workers");
        assert_eq!(loadtest_mtls_secret("lt1"), "lt1-mtls");
        assert_eq!(cluster_pool_deployment("c1"), "c1-pool");
        assert_eq!(cluster_coordinator_service("c1"), "c1-coordinator");
        assert_eq!(cluster_mtls_secret("c1"), "c1-mtls");
        assert_eq!(
            coordinator_dns("lt1-coordinator", "ns"),
            "lt1-coordinator.ns.svc"
        );
    }
}

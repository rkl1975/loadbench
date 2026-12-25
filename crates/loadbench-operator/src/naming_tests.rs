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

use super::*;

#[test]
fn names_follow_contract() {
    assert_eq!(loadtest_coordinator_job("lt1"), "lt-lt1-coordinator");
    assert_eq!(loadtest_coordinator_service("lt1"), "lt-lt1-coordinator");
    assert_eq!(loadtest_workers_job("lt1"), "lt-lt1-workers");
    assert_eq!(loadtest_mtls_secret("lt1"), "lt-lt1-mtls");
    assert_eq!(loadtest_policy_configmap("lt1"), "lt-lt1-policy");
    assert_eq!(cluster_pool_deployment("c1"), "ltc-c1-pool");
    assert_eq!(cluster_coordinator_service("c1"), "ltc-c1-coordinator");
    assert_eq!(cluster_mtls_secret("c1"), "ltc-c1-mtls");
    assert_eq!(
        coordinator_dns("lt-lt1-coordinator", "ns"),
        "lt-lt1-coordinator.ns.svc"
    );
}

#[test]
fn loadtest_and_cluster_names_are_disjoint_and_bounded() {
    let pairs = [
        ("alpha", "alpha"),
        ("alpha-pool", "alpha"),
        ("ltc-alpha", "alpha"),
        ("alpha", "lt-alpha"),
    ];
    for (lt_name, ltc_name) in pairs {
        let lt_all = [
            loadtest_coordinator_job(lt_name),
            loadtest_coordinator_service(lt_name),
            loadtest_workers_job(lt_name),
            loadtest_mtls_secret(lt_name),
            loadtest_policy_configmap(lt_name),
        ];
        let ltc_all = [
            cluster_pool_deployment(ltc_name),
            cluster_coordinator_service(ltc_name),
            cluster_mtls_secret(ltc_name),
        ];
        for a in &lt_all {
            assert!(a.starts_with("lt-"), "unexpected prefix: {a}");
            assert!(a.len() <= MAX_K8S_LABEL_LEN, "too long: {a}");
            for b in &ltc_all {
                assert_ne!(a, b, "collision for ({lt_name}, {ltc_name}): {a}");
            }
        }
        for b in &ltc_all {
            assert!(b.starts_with("ltc-"), "unexpected prefix: {b}");
            assert!(b.len() <= MAX_K8S_LABEL_LEN, "too long: {b}");
        }
    }

    let long_a = format!("{}a", "x".repeat(60));
    let long_b = format!("{}b", "x".repeat(60));
    let na = loadtest_coordinator_service(&long_a);
    let nb = loadtest_coordinator_service(&long_b);
    assert!(na.len() <= MAX_K8S_LABEL_LEN, "{na}");
    assert!(nb.len() <= MAX_K8S_LABEL_LEN, "{nb}");
    assert_ne!(na, nb);
}

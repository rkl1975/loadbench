use super::*;

fn owner() -> OwnerReference {
    OwnerReference {
        api_version: "loadbench.dev/v1alpha1".to_string(),
        kind: "LoadTest".to_string(),
        name: "lt1".to_string(),
        uid: "uid-1".to_string(),
        controller: Some(true),
        block_owner_deletion: Some(true),
    }
}

#[test]
fn creds_debug_is_redacted() {
    let creds = OperatorClientCreds {
        ca_pem: "CA-PEM-DUMMY".to_string(),
        cert_pem: "CERT-PEM-DUMMY".to_string(),
        key_pem: "KEY-PEM-DUMMY".to_string(),
        ca_pin: "ab".repeat(32),
        join_token: "dummy-join-token".to_string(),
    };
    let dbg = format!("{creds:?}");
    for needle in [
        "CA-PEM-DUMMY",
        "CERT-PEM-DUMMY",
        "KEY-PEM-DUMMY",
        "dummy-join-token",
    ] {
        assert!(!dbg.contains(needle), "{needle} leaked: {dbg}");
    }
}

#[test]
fn mtls_secret_has_owner_and_no_ca_key() {
    let sans = vec!["lt-lt1-coordinator.ns.svc".to_string()];
    let s = build_mtls_secret("lt-lt1-mtls", "ns", owner(), &sans).unwrap();
    assert_eq!(s.metadata.name.as_deref(), Some("lt-lt1-mtls"));
    assert_eq!(s.metadata.namespace.as_deref(), Some("ns"));
    let refs = s.metadata.owner_references.unwrap();
    assert_eq!(refs.len(), 1);
    assert_eq!(refs[0].uid, "uid-1");
    let data = s.data.unwrap();
    let keys: Vec<&str> = data.keys().map(String::as_str).collect();
    assert_eq!(
        keys,
        [
            "ca.crt",
            "ca.pin",
            "coordinator.crt",
            "coordinator.key",
            "join-token",
            "operator.crt",
            "operator.key",
            "worker.crt",
            "worker.key"
        ]
    );
    let ca = String::from_utf8(data["ca.crt"].0.clone()).unwrap();
    assert!(ca.contains("BEGIN CERTIFICATE"));
    // Only the three leaf keys are private keys; the CA key is never stored.
    let private_keys = data
        .values()
        .filter(|v| String::from_utf8_lossy(&v.0).contains("PRIVATE KEY"))
        .count();
    assert_eq!(private_keys, 3);
    assert_eq!(data["ca.pin"].0.len(), 64);
    assert_eq!(data["join-token"].0.len(), 64);
}

#[test]
fn verify_secret_owner_rejects_unowned_foreign_and_terminating() {
    let expected = owner();
    let mut s = build_mtls_secret("lt-lt1-mtls", "ns", expected.clone(), &[]).unwrap();
    verify_secret_owner(&s, &expected, "lt-lt1-mtls").expect("exact owner accepted");

    let mut foreign_owner = expected.clone();
    foreign_owner.kind = "LoadTestCluster".to_string();
    foreign_owner.uid = "uid-other".to_string();
    let err = verify_secret_owner(&s, &foreign_owner, "lt-lt1-mtls").unwrap_err();
    assert!(matches!(err, OperatorError::InvalidSpec(_)), "{err:?}");

    s.metadata.owner_references = None;
    let err = verify_secret_owner(&s, &expected, "lt-lt1-mtls").unwrap_err();
    assert!(matches!(err, OperatorError::InvalidSpec(_)), "{err:?}");

    s.metadata.owner_references = Some(vec![expected.clone()]);
    s.metadata.deletion_timestamp = Some(k8s_openapi::apimachinery::pkg::apis::meta::v1::Time(
        "2026-01-01T00:00:00Z".parse().unwrap(),
    ));
    let err = verify_secret_owner(&s, &expected, "lt-lt1-mtls").unwrap_err();
    assert!(matches!(err, OperatorError::Policy(_)), "{err:?}");
}

#[test]
fn join_tokens_are_unique() {
    assert_ne!(
        generate_join_token().unwrap(),
        generate_join_token().unwrap()
    );
}

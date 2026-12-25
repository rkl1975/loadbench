use loadbench_core::safety::OperatorPolicy;
use loadbench_core::util::crypto::constant_time_eq;

use super::{
    ClusterError, EndpointSecurityConfig, ParsedJoinToken, ValidatedTransport, WorkerPolicyCeiling,
};

#[test]
fn cluster_security_types_redact_secrets_in_debug_output() {
    let secret = format!("{}_{}", "tok", "synthetic-secret-value-001");
    let pem_body = format!("{}_{}", "synthetic-key-material", "99887766");
    let key_pem = format!(
        "-----BEGIN {}-----\n{pem_body}\n-----END {}-----\n",
        "PRIVATE KEY", "PRIVATE KEY"
    );
    let key_pem_bytes = key_pem.as_bytes().to_vec();
    let key_first_byte_str = format!("{:?}", &key_pem_bytes[..8])
        .trim_end_matches(']')
        .to_owned();

    let sensitive_entry = crate::pb::SecretEntry {
        name: "api_key".into(),
        value: secret.clone(),
        is_secret: false,
    };
    let entry_dbg = format!("{sensitive_entry:?}");
    assert!(!entry_dbg.contains(&secret), "{entry_dbg}");
    assert!(entry_dbg.contains("[REDACTED]"), "{entry_dbg}");

    let parsed = ParsedJoinToken {
        ca_pin_sha256: Some("a".repeat(64)),
        secret: secret.clone(),
    };
    let parsed_dbg = format!("{parsed:?}");
    assert!(!parsed_dbg.contains(&secret), "{parsed_dbg}");
    assert!(
        parsed_dbg.contains("secret: \"<redacted>\""),
        "{parsed_dbg}"
    );

    let cfg = EndpointSecurityConfig {
        endpoint: "https://coord.example.com:9443".into(),
        token: Some(secret.clone()),
        allow_insecure_http: false,
        ca_cert_pem: Some(b"public-ca-cert".to_vec()),
        client_cert_pem: Some(b"public-client-cert".to_vec()),
        client_key_pem: Some(key_pem_bytes.clone()),
        ca_pin_sha256: Some("b".repeat(64)),
    };
    let cfg_dbg = format!("{cfg:?}");
    assert!(!cfg_dbg.contains(&secret), "{cfg_dbg}");
    assert!(!cfg_dbg.contains(&pem_body), "{cfg_dbg}");
    assert!(!cfg_dbg.contains(&key_first_byte_str), "{cfg_dbg}");
    assert!(cfg_dbg.contains("token: Some(\"<redacted>\")"), "{cfg_dbg}");
    assert!(
        cfg_dbg.contains("client_key_pem: Some(\"<redacted>\")"),
        "{cfg_dbg}"
    );

    let mtls = ValidatedTransport::Mtls {
        endpoint: "https://coord.example.com:9443".into(),
        ca_cert_pem: b"public-ca-cert".to_vec(),
        client_cert_pem: b"public-client-cert".to_vec(),
        client_key_pem: key_pem_bytes,
        token_secret: Some(secret.clone()),
    };
    let mtls_dbg = format!("{mtls:?}");
    assert!(!mtls_dbg.contains(&secret), "{mtls_dbg}");
    assert!(!mtls_dbg.contains(&pem_body), "{mtls_dbg}");
    assert!(!mtls_dbg.contains(&key_first_byte_str), "{mtls_dbg}");
    assert!(
        mtls_dbg.contains("client_key_pem: \"<redacted>\""),
        "{mtls_dbg}"
    );
    assert!(
        mtls_dbg.contains("token_secret: Some(\"<redacted>\")"),
        "{mtls_dbg}"
    );

    let plaintext = ValidatedTransport::InsecurePlaintext {
        endpoint: "http://127.0.0.1:9443".into(),
        token_secret: Some(secret.clone()),
    };
    let plaintext_dbg = format!("{plaintext:?}");
    assert!(!plaintext_dbg.contains(&secret), "{plaintext_dbg}");
    assert!(
        plaintext_dbg.contains("token_secret: Some(\"<redacted>\")"),
        "{plaintext_dbg}"
    );
}

#[test]
fn constant_time_eq_handles_equal_diff_len_and_empty() {
    assert!(constant_time_eq(b"", b""));
    assert!(constant_time_eq(b"secret-token", b"secret-token"));
    assert!(!constant_time_eq(b"secret-token", b"secret-tokeN"));
    assert!(!constant_time_eq(b"secret", b"secret2"));
    assert!(!constant_time_eq(b"secret2", b"secret"));
    assert!(!constant_time_eq(b"", b"x"));
    assert!(!constant_time_eq(b"x", b""));
    assert!(!constant_time_eq(b"ab", b"ba"));
    let long_a = vec![0x5au8; 256];
    let mut long_b = long_a.clone();
    assert!(constant_time_eq(&long_a, &long_b));
    long_b[255] ^= 1;
    assert!(!constant_time_eq(&long_a, &long_b));
}

#[test]
fn worker_policy_ceiling_check_target_url_matches_canonical_host_policy() {
    let unrestricted = WorkerPolicyCeiling::default();
    assert!(
        unrestricted
            .check_target_url("https://api.example.com/v1")
            .is_ok()
    );
    assert!(matches!(
        unrestricted.check_target_url("not-a-url"),
        Err(ClusterError::PolicyViolation(_))
    ));

    let deny_all = WorkerPolicyCeiling {
        policy: OperatorPolicy {
            allow_hosts: Some(Vec::new()),
            ..Default::default()
        },
    };
    assert!(matches!(
        deny_all.check_target_url("https://api.example.com/v1"),
        Err(ClusterError::PolicyViolation(_))
    ));

    let wildcard = WorkerPolicyCeiling {
        policy: OperatorPolicy {
            allow_hosts: Some(vec!["*.example.com".to_string(), "*.".to_string()]),
            ..Default::default()
        },
    };
    assert!(
        wildcard
            .check_target_url("https://api.example.com/")
            .is_ok()
    );
    assert!(matches!(
        wildcard.check_target_url("https://example.com/"),
        Err(ClusterError::PolicyViolation(_))
    ));
    assert!(matches!(
        wildcard.check_target_url("https://foo./"),
        Err(ClusterError::PolicyViolation(_))
    ));

    let ipv6_yaml = OperatorPolicy::from_yaml_str("allow_hosts:\n  - \"[2001:DB8::1]\"\n").unwrap();
    let ipv6_ceiling = WorkerPolicyCeiling { policy: ipv6_yaml };
    assert!(
        ipv6_ceiling
            .check_target_url("https://[2001:db8::1]/")
            .is_ok()
    );
    assert!(
        ipv6_ceiling
            .check_target_url("https://[2001:DB8::1]/")
            .is_ok()
    );
    assert!(matches!(
        ipv6_ceiling.check_target_url("https://[2001:db8::2]/"),
        Err(ClusterError::PolicyViolation(_))
    ));
}

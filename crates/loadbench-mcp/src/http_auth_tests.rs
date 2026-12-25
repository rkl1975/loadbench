use super::*;

#[test]
fn mtls_and_http_auth_debug_are_redacted() {
    let mtls = MtlsConfig {
        server_cert_pem: b"cert-pem-not-real".to_vec(),
        server_key_pem: b"key-pem-not-real".to_vec(),
        client_ca_pem: b"ca-pem-not-real".to_vec(),
    };
    let auth = HttpAuthConfig {
        bearer_token: Some("bearer-token-not-real".to_string()),
        require_mtls: true,
        allowed_hosts: vec!["127.0.0.1".to_string()],
        allowed_origins: vec![],
    };
    let dbg = format!("{mtls:?} {auth:#?}");
    for secret in [
        "key-pem-not-real",
        "cert-pem-not-real",
        "bearer-token-not-real",
    ] {
        assert!(!dbg.contains(secret), "{dbg}");
    }
    assert!(dbg.contains("[REDACTED]"));
    assert!(dbg.contains("127.0.0.1"));
}

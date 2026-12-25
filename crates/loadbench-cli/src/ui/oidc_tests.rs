use super::*;

#[test]
fn oidc_flags_require_issuer_jwks_and_audience_together() {
    assert_eq!(oidc_config_from_flags(None, None, None, "roles"), Ok(None));
    for (i, j, a) in [
        (Some("https://idp.example.com"), None, Some("lb")),
        (
            Some("https://idp.example.com"),
            Some("https://idp.example.com/k"),
            None,
        ),
        (None, Some("https://idp.example.com/k"), Some("lb")),
    ] {
        let err = oidc_config_from_flags(i, j, a, "roles").unwrap_err();
        assert!(err.contains("--jwks-url"), "{err}");
    }
    let cfg = oidc_config_from_flags(
        Some("https://idp.example.com"),
        Some("https://keys.example.com/jwks"),
        Some("lb"),
        "realm_access.roles",
    )
    .unwrap()
    .unwrap();
    assert_eq!(cfg.role_claim, "realm_access.roles");
    assert!(
        oidc_config_from_flags(
            Some("https://idp.example.com"),
            Some("http://keys.example.com/jwks"),
            Some("lb"),
            "roles",
        )
        .is_err(),
        "non-loopback http:// JWKS must be refused"
    );
}

#[test]
fn jwks_host_not_in_pinned_set_is_refused() {
    let pinned = ssrf_policy_for_idp(&OperatorPolicy::default(), &["idp.example.com".to_string()]);
    assert_eq!(pinned.max_redirects, 0);
    let err = transport_jwks_fetcher(
        "https://evil.example.net/jwks",
        pinned.clone(),
        TlsOptions::default(),
    )
    .err()
    .unwrap();
    assert!(err.contains("refused"), "{err}");
    assert!(
        transport_jwks_fetcher(
            "https://idp.example.com/jwks",
            pinned,
            TlsOptions::default()
        )
        .is_ok()
    );
    // Extra IdP hosts only come from `OperatorPolicy.allow_idp_hosts`.
    let widened = OperatorPolicy {
        allow_idp_hosts: Some(vec!["keys.example.net".to_string()]),
        ..OperatorPolicy::default()
    };
    let ssrf = ssrf_policy_for_idp(&widened, &["idp.example.com".to_string()]);
    assert!(
        transport_jwks_fetcher("https://keys.example.net/jwks", ssrf, TlsOptions::default())
            .is_ok()
    );
    // Loopback JWKS needs the operator policy's loopback opt-in.
    let cfg = OidcConfig::new("http://127.0.0.1:9", "http://127.0.0.1:9/jwks", "lb");
    assert!(UiOidcVerifier::for_idp(cfg, &OperatorPolicy::default()).is_err());
}

#[test]
fn route_roles() {
    assert_eq!(required_role(&Method::GET), Role::Viewer);
    assert_eq!(required_role(&Method::HEAD), Role::Viewer);
    assert_eq!(required_role(&Method::POST), Role::Operator);
    assert_eq!(required_role(&Method::DELETE), Role::Operator);
}

#[test]
fn tls_flags_and_debug_redaction() {
    assert!(UiTlsConfig::from_flags(None, None).unwrap().is_none());
    assert!(UiTlsConfig::from_flags(Some(Path::new("/x")), None).is_err());
    assert!(UiTlsConfig::from_pem(b"", b"").is_err());
    let ck = rcgen::generate_simple_self_signed(vec!["localhost".to_string()]).unwrap();
    let tls = UiTlsConfig::from_pem(
        ck.cert.pem().as_bytes(),
        ck.signing_key.serialize_pem().as_bytes(),
    )
    .unwrap();
    let dbg = format!("{tls:?}");
    assert!(dbg.contains("[REDACTED]") && !dbg.contains("PRIVATE"));
}

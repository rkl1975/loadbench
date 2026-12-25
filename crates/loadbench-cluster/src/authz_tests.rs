use loadbench_core::safety::{OidcConfig, OidcError, OperatorPolicy, Role, ssrf_policy_for_idp};
use loadbench_core::transport::TlsOptions;
use tonic::metadata::{MetadataMap, MetadataValue};

use super::*;

fn peer(ous: &[&str]) -> PeerIdentity {
    PeerIdentity {
        common_name: "x".to_string(),
        org_units: ous.iter().map(|s| (*s).to_string()).collect(),
        cert_sha256: String::new(),
    }
}

#[test]
fn bearer_metadata_parsing() {
    let mut md = MetadataMap::new();
    assert!(bearer_token_from_metadata(&md).unwrap().is_none());
    md.insert(
        AUTHORIZATION_METADATA,
        MetadataValue::from_static("Bearer abc"),
    );
    assert_eq!(bearer_token_from_metadata(&md).unwrap(), Some("abc"));
    md.insert(
        AUTHORIZATION_METADATA,
        MetadataValue::from_static("bearer xyz"),
    );
    assert_eq!(bearer_token_from_metadata(&md).unwrap(), Some("xyz"));
    for bad in ["Basic abc", "Bearer ", "Bearer"] {
        md.insert(AUTHORIZATION_METADATA, MetadataValue::from_static(bad));
        let err = bearer_token_from_metadata(&md).unwrap_err();
        assert_eq!(err.code(), tonic::Code::Unauthenticated, "{bad}");
    }
    md.insert(
        AUTHORIZATION_METADATA,
        MetadataValue::from_static("Bearer a"),
    );
    md.append(
        AUTHORIZATION_METADATA,
        MetadataValue::from_static("Bearer b"),
    );
    let err = bearer_token_from_metadata(&md).unwrap_err();
    assert_eq!(err.code(), tonic::Code::Unauthenticated);
    assert!(!err.message().contains("Bearer a"));
}

#[test]
fn role_gate_and_peer_mapping() {
    assert!(require_role(Role::Admin, Role::Operator, "Stop").is_ok());
    assert!(require_role(Role::Operator, Role::Operator, "Stop").is_ok());
    let err = require_role(Role::Viewer, Role::Operator, "Stop").unwrap_err();
    assert_eq!(err.code(), tonic::Code::PermissionDenied);

    assert_eq!(
        control_role_from_peer(&peer(&[OU_OPERATOR])).map(|r| r.unwrap()),
        Some(Role::Admin)
    );
    let err = control_role_from_peer(&peer(&[OU_WORKER, OU_OPERATOR]))
        .unwrap()
        .unwrap_err();
    assert_eq!(err.code(), tonic::Code::PermissionDenied);
    assert!(control_role_from_peer(&peer(&["other"])).is_none());

    assert_eq!(
        oidc_error_status(&OidcError::Unauthenticated("x".into())).code(),
        tonic::Code::Unauthenticated
    );
    assert_eq!(
        oidc_error_status(&OidcError::Forbidden("x".into())).code(),
        tonic::Code::PermissionDenied
    );
}

#[test]
fn oidc_config_validation() {
    let ok = OidcConfig::new(
        "https://idp.example.com",
        "https://idp.example.com/jwks",
        "lb",
    );
    assert!(validate_oidc_config(&ok).is_ok());
    let loopback = OidcConfig::new("http://127.0.0.1:1", "http://127.0.0.1:1/jwks", "lb");
    assert!(validate_oidc_config(&loopback).is_ok());
    for bad in [
        OidcConfig::new(
            "https://idp.example.com",
            "http://idp.example.com/jwks",
            "lb",
        ),
        OidcConfig::new(
            "ftp://idp.example.com",
            "https://idp.example.com/jwks",
            "lb",
        ),
        OidcConfig::new(
            "https://idp.example.com",
            "https://u:p@idp.example.com/k",
            "lb",
        ),
        OidcConfig::new(
            "https://idp.example.com",
            "https://idp.example.com/jwks",
            " ",
        ),
        OidcConfig::new(
            "https://idp.example.com",
            "https://idp.example.com/jwks",
            "lb",
        )
        .with_role_claim(""),
    ] {
        assert!(validate_oidc_config(&bad).is_err(), "{bad:?}");
    }
}

#[test]
fn jwks_host_outside_pinned_set_is_refused() {
    let pinned = ssrf_policy_for_idp(&OperatorPolicy::default(), &["idp.example.com".into()]);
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
    assert_eq!(pinned_redirects(), 0);
}

fn pinned_redirects() -> usize {
    ssrf_policy_for_idp(&OperatorPolicy::default(), &["idp.example.com".into()]).max_redirects
}

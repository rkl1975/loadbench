//! M9 `auth` strategy schema + semantic validation tests (#146, #147, #177).

use super::*;

fn yaml_with_auth(auth: &str) -> String {
    format!(
        "version: \"1\"\nkind: \"http\"\ntarget: \"https://api.example.com\"\nauth:\n{auth}\nphases:\n  - name: \"p\"\n    executor: \"constant-vus\"\n    vus: 1\n    duration: \"1s\"\nscenarios:\n  - name: \"s\"\n    steps:\n      - get: \"/\"\n"
    )
}

fn parse(yaml: &str) -> Spec {
    let doc = validate_str(yaml).expect("schema-valid");
    serde_json::from_value(doc.value).expect("deserializes")
}

fn schema_rejects(yaml: &str) {
    assert!(validate_str(yaml).is_err(), "schema should reject:\n{yaml}");
}

fn semantic_err(yaml: &str) -> String {
    match validate_spec_semantics(&parse(yaml)) {
        Err(ConfigError::SemanticValidation { message, .. }) => message,
        other => panic!("expected semantic error, got {other:?}"),
    }
}

const OAUTH: &str = "  oauth2_client_credentials:\n    token_url: \"https://idp.example.com/token\"\n    client_id: \"cid\"\n    client_secret: \"test-secret-not-real\"\n";
const JWT: &str = "  jwt_assertion:\n    private_key_path: \"keys/signer.pem\"\n    alg: \"ES256\"\n    issuer: \"svc\"\n    audience: \"https://idp.example.com/token\"\n";
const SIGV4: &str = "  aws_sigv4:\n    region: \"us-east-1\"\n    service: \"execute-api\"\n    credentials: \"env\"\n";
const MTLS: &str = "  mtls_client_rotation:\n    client_cert: \"certs/client.pem\"\n    client_key: \"certs/client.key\"\n";
const STEP: &str = "  refresh_interval: \"5m\"\n  step:\n    post: \"/login\"\n";

#[test]
fn legacy_refresh_interval_and_step_remain_valid() {
    let spec = parse(&yaml_with_auth(STEP));
    validate_spec_semantics(&spec).expect("legacy auth validates");
    let auth = spec.auth.unwrap();
    assert_eq!(
        auth.refresh_interval_duration().unwrap(),
        Some(std::time::Duration::from_secs(300))
    );
    assert!(auth.step.is_some());
    assert!(auth.worker_side().is_none());
}

#[test]
fn step_without_refresh_interval_is_rejected() {
    schema_rejects(&yaml_with_auth("  step:\n    post: \"/login\"\n"));
}

#[test]
fn each_strategy_validates_alone() {
    for block in [OAUTH, JWT, SIGV4, MTLS] {
        let spec = parse(&yaml_with_auth(block));
        validate_spec_semantics(&spec).unwrap_or_else(|e| panic!("{block}: {e:?}"));
    }
}

#[test]
fn signing_and_rotation_compose_with_a_token_strategy() {
    let yaml = yaml_with_auth(&format!("{OAUTH}{SIGV4}{MTLS}"));
    let spec = parse(&yaml);
    validate_spec_semantics(&spec).expect("oauth2 + sigv4 + mtls validates");
    let worker = spec.auth.as_ref().unwrap().worker_side().unwrap();
    assert!(worker.oauth2_client_credentials.is_none());
    assert!(worker.step.is_none());
    assert!(worker.jwt_assertion.is_none());
    assert!(worker.aws_sigv4.is_some());
    assert!(worker.mtls_client_rotation.is_some());
}

#[test]
fn two_token_strategies_are_rejected() {
    schema_rejects(&yaml_with_auth(&format!("{OAUTH}{JWT}")));
    schema_rejects(&yaml_with_auth(&format!("{STEP}{OAUTH}")));
    // Semantic layer also enforces it (e.g. specs built programmatically).
    let mut spec = parse(&yaml_with_auth(OAUTH));
    spec.auth.as_mut().unwrap().jwt_assertion =
        parse(&yaml_with_auth(JWT)).auth.unwrap().jwt_assertion;
    let err = validate_spec_semantics(&spec).unwrap_err();
    assert!(
        err.to_string().contains("at most one token strategy"),
        "{err}"
    );
}

#[test]
fn empty_auth_block_is_rejected() {
    schema_rejects(&yaml_with_auth("  refresh_interval: \"5m\"\n"));
}

#[test]
fn jwt_alg_allowlist_and_ttl_bounds() {
    schema_rejects(&yaml_with_auth(&JWT.replace("ES256", "HS256")));
    schema_rejects(&yaml_with_auth(&JWT.replace("ES256", "none")));
    let msg = semantic_err(&yaml_with_auth(&format!("{JWT}    ttl: \"2h\"\n")));
    assert!(msg.contains("between 1s and 1h"), "{msg}");
}

#[test]
fn oauth2_token_url_must_be_http_url() {
    let msg = semantic_err(&yaml_with_auth(&OAUTH.replace(
        "https://idp.example.com/token",
        "ftp://idp.example.com/token",
    )));
    assert!(msg.contains("absolute http(s) URL"), "{msg}");
}

#[test]
fn sigv4_static_requires_keys_and_inline_keys_require_static() {
    let msg = semantic_err(&yaml_with_auth(&SIGV4.replace("\"env\"", "\"static\"")));
    assert!(msg.contains("requires access_key_id"), "{msg}");
    let msg = semantic_err(&yaml_with_auth(&format!(
        "{SIGV4}    access_key_id: \"AKIDEXAMPLE\"\n"
    )));
    assert!(msg.contains("only valid with credentials: static"), "{msg}");
    let implicit_static = yaml_with_auth(
        "  aws_sigv4:\n    region: \"us-east-1\"\n    service: \"s3\"\n    access_key_id: \"AKIDEXAMPLE\"\n    secret_access_key: \"test-secret-not-real\"\n",
    );
    let spec = parse(&implicit_static);
    validate_spec_semantics(&spec).expect("implicit static validates");
    assert_eq!(
        spec.auth.unwrap().aws_sigv4.unwrap().credential_source(),
        AwsCredentialSource::Static
    );
}

#[test]
fn mtls_rotation_interval_must_be_positive() {
    let msg = semantic_err(&yaml_with_auth(&format!(
        "{MTLS}    refresh_interval: \"0s\"\n"
    )));
    assert!(msg.contains("greater than 0"), "{msg}");
}

#[test]
fn secret_fields_are_redacted_in_debug() {
    let spec = parse(&yaml_with_auth(&format!(
        "{OAUTH}  aws_sigv4:\n    region: \"us-east-1\"\n    service: \"s3\"\n    access_key_id: \"AKIDEXAMPLE\"\n    secret_access_key: \"aws-secret-not-real\"\n    session_token: \"session-token-not-real\"\n"
    )));
    let dbg = format!("{:?} {:#?}", spec.auth, spec.auth);
    for secret in [
        "test-secret-not-real",
        "aws-secret-not-real",
        "session-token-not-real",
        "AKIDEXAMPLE",
    ] {
        assert!(!dbg.contains(secret), "Debug leaked {secret}: {dbg}");
    }
    assert!(dbg.contains("[REDACTED]"));
}

#[test]
fn token_var_defaults_and_validation() {
    let spec = parse(&yaml_with_auth(OAUTH));
    assert_eq!(
        spec.auth
            .unwrap()
            .oauth2_client_credentials
            .unwrap()
            .token_var(),
        DEFAULT_TOKEN_VAR
    );
    schema_rejects(&yaml_with_auth(&format!(
        "{OAUTH}    token_var: \"bad-name\"\n"
    )));
}

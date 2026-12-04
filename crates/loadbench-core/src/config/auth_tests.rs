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

#[test]
fn h1_and_h4_worker_side_strips_secrets_and_coordinator_paths() {
    // 1. Implicit Static (`credentials: None` + `access_key_id: Some(...)`) + mTLS paths.
    let spec = parse(&yaml_with_auth(
        "  aws_sigv4:\n    region: \"us-east-1\"\n    service: \"s3\"\n    access_key_id: \"AKIDEXAMPLE\"\n    secret_access_key: \"aws-secret-not-real\"\n    session_token: \"session-token-not-real\"\n  mtls_client_rotation:\n    client_cert: \"/host/coordinator/certs/client.pem\"\n    client_key: \"/host/coordinator/certs/client.key\"\n    refresh_interval: \"15s\"\n",
    ));
    let worker = spec.auth.as_ref().unwrap().worker_side().unwrap();
    let aws = worker.aws_sigv4.as_ref().unwrap();
    assert_eq!(aws.credentials, Some(AwsCredentialSource::Static));
    assert_eq!(aws.credential_source(), AwsCredentialSource::Static);
    assert!(aws.access_key_id.is_none());
    assert!(aws.secret_access_key.is_none());
    assert!(aws.session_token.is_none());
    let mtls = worker.mtls_client_rotation.as_ref().unwrap();
    assert_eq!(mtls.client_cert, lifecycle::WORKER_PRELOADED_MTLS_CERT_PATH);
    assert_eq!(mtls.client_key, lifecycle::WORKER_PRELOADED_MTLS_KEY_PATH);
    assert_eq!(mtls.refresh_interval.as_deref(), Some("15s"));

    // 2. WebIdentity with explicit `web_identity_token_file` strips coordinator path to sentinel.
    let wi_spec = parse(&yaml_with_auth(
        "  aws_sigv4:\n    region: \"us-west-2\"\n    service: \"execute-api\"\n    credentials: \"web_identity\"\n    role_arn: \"arn:aws:iam::123456789012:role/test\"\n    web_identity_token_file: \"/var/run/secrets/eks.amazonaws.com/token\"\n",
    ));
    let wi_worker = wi_spec.auth.as_ref().unwrap().worker_side().unwrap();
    let wi_aws = wi_worker.aws_sigv4.as_ref().unwrap();
    assert_eq!(wi_aws.credentials, Some(AwsCredentialSource::WebIdentity));
    assert_eq!(
        wi_aws.role_arn.as_deref(),
        Some("arn:aws:iam::123456789012:role/test")
    );
    assert_eq!(
        wi_aws.web_identity_token_file.as_deref(),
        Some(lifecycle::WORKER_PRELOADED_WEB_IDENTITY_TOKEN_PATH)
    );
}

#[test]
fn m7_aws_sigv4_region_format_is_validated_and_allows_placeholders() {
    for good in ["us-east-1", "eu-central-2", "us-gov-west-1", "cn-north-1"] {
        let yaml = yaml_with_auth(&SIGV4.replace("us-east-1", good));
        validate_spec_semantics(&parse(&yaml)).unwrap_or_else(|e| panic!("{good}: {e:?}"));
    }

    for bad in [
        "../evil",
        "us-east-1/foo",
        "us-east-1.evil.com?",
        "us east 1",
        "us_east_1",
        &"a".repeat(65),
    ] {
        let yaml = yaml_with_auth(&SIGV4.replace("us-east-1", bad));
        match validate_spec_semantics(&parse(&yaml)) {
            Err(ConfigError::SemanticValidation {
                instance_path,
                message,
            }) => {
                assert_eq!(instance_path, "/auth/aws_sigv4/region", "{bad}");
                assert!(message.contains("region"), "{bad}: {message}");
            }
            other => panic!("expected semantic validation failure for '{bad}', got {other:?}"),
        }
    }

    // Placeholders like `${AWS_REGION}` must remain allowed when `allow_unresolved` is set.
    let placeholder_yaml = yaml_with_auth(&SIGV4.replace("us-east-1", "${AWS_REGION}"));
    let empty_env = std::collections::HashMap::<String, String>::new();
    let validated = validate_str_with_env(
        &placeholder_yaml,
        &empty_env,
        EnvOptions {
            allow_unresolved_env: true,
        },
    )
    .expect("placeholder region must validate when allow_unresolved=true");
    assert!(validated.has_unresolved_env);

    // Without `allow_unresolved`, an unresolved placeholder fails env resolution (and literal
    // `${AWS_REGION}` passed to `validate_spec_semantics` directly fails region format).
    assert!(validate_spec_semantics(&parse(&placeholder_yaml)).is_err());
}

#[test]
fn l4_role_arn_and_web_identity_token_file_rejected_outside_web_identity() {
    for src in ["env", "imds"] {
        let base = SIGV4.replace("\"env\"", &format!("\"{src}\""));
        let with_role = yaml_with_auth(&format!(
            "{base}    role_arn: \"arn:aws:iam::123456789012:role/test\"\n"
        ));
        match validate_spec_semantics(&parse(&with_role)) {
            Err(ConfigError::SemanticValidation { instance_path, .. }) => {
                assert_eq!(instance_path, "/auth/aws_sigv4/role_arn");
            }
            other => panic!("expected role_arn rejection for {src}, got {other:?}"),
        }
        let with_tok = yaml_with_auth(&format!(
            "{base}    web_identity_token_file: \"/tmp/token\"\n"
        ));
        match validate_spec_semantics(&parse(&with_tok)) {
            Err(ConfigError::SemanticValidation { instance_path, .. }) => {
                assert_eq!(instance_path, "/auth/aws_sigv4/web_identity_token_file");
            }
            other => panic!("expected token_file rejection for {src}, got {other:?}"),
        }
    }

    // Also check static credentials.
    let static_with_role = yaml_with_auth(
        "  aws_sigv4:\n    region: \"us-east-1\"\n    service: \"s3\"\n    credentials: \"static\"\n    access_key_id: \"AKIDEXAMPLE\"\n    secret_access_key: \"test-secret-not-real\"\n    role_arn: \"arn:aws:iam::123456789012:role/test\"\n",
    );
    match validate_spec_semantics(&parse(&static_with_role)) {
        Err(ConfigError::SemanticValidation { instance_path, .. }) => {
            assert_eq!(instance_path, "/auth/aws_sigv4/role_arn");
        }
        other => panic!("expected role_arn rejection for static, got {other:?}"),
    }

    // Valid web_identity accepts both.
    let valid_wi = yaml_with_auth(
        "  aws_sigv4:\n    region: \"us-east-1\"\n    service: \"sts\"\n    credentials: \"web_identity\"\n    role_arn: \"arn:aws:iam::123456789012:role/test\"\n    web_identity_token_file: \"/tmp/token\"\n",
    );
    validate_spec_semantics(&parse(&valid_wi)).expect("web_identity accepts both fields");
}

use super::*;

fn cfg(source: AwsCredentialSource) -> AwsSigV4Config {
    AwsSigV4Config {
        region: "us-east-1".to_owned(),
        service: "execute-api".to_owned(),
        credentials: Some(source),
        access_key_id: None,
        secret_access_key: None,
        session_token: None,
        role_arn: None,
        web_identity_token_file: None,
    }
}

#[tokio::test]
async fn static_and_env_resolve_immediately_and_register_secrets() {
    let mut c = cfg(AwsCredentialSource::Static);
    c.access_key_id = Some("AKIDEXAMPLE".to_owned());
    c.secret_access_key = Some("test-secret-not-real".to_owned());
    c.session_token = Some("test-session-not-real".to_owned());
    let redactor = Redactor::new();
    let p = AwsCredentialProvider::new(
        &c,
        &SecretFileSource::default(),
        None,
        AwsCredentialProviderOptions {
            redactor: Some(redactor.clone()),
            ..Default::default()
        },
    )
    .unwrap();
    let creds = p.credentials().await.unwrap();
    assert_eq!(creds.access_key_id, "AKIDEXAMPLE");
    assert_eq!(p.fetch_count(), 0);
    assert_eq!(
        redactor.scrub_str("x test-secret-not-real y test-session-not-real"),
        "x [REDACTED] y [REDACTED]"
    );
    let dbg = format!("{p:?}");
    assert!(!dbg.contains("test-secret-not-real"), "{dbg}");

    let env: EnvLookup = Arc::new(|n| match n {
        "AWS_ACCESS_KEY_ID" => Some("AKIDENV".to_owned()),
        "AWS_SECRET_ACCESS_KEY" => Some("test-secret-not-real".to_owned()),
        _ => None,
    });
    let p = AwsCredentialProvider::new(
        &cfg(AwsCredentialSource::Env),
        &SecretFileSource::default(),
        None,
        AwsCredentialProviderOptions {
            env,
            ..Default::default()
        },
    )
    .unwrap();
    assert_eq!(p.credentials().await.unwrap().access_key_id, "AKIDENV");

    let empty: EnvLookup = Arc::new(|_| None);
    let err = AwsCredentialProvider::new(
        &cfg(AwsCredentialSource::Env),
        &SecretFileSource::default(),
        None,
        AwsCredentialProviderOptions {
            env: empty,
            ..Default::default()
        },
    )
    .unwrap_err();
    assert!(matches!(
        err,
        AwsCredentialError::SigV4(SigV4Error::MissingCredentials(_))
    ));
}

#[test]
fn imds_fails_closed_without_allow_metadata() {
    let c = cfg(AwsCredentialSource::Imds);
    for policy in [None, Some(SsrfPolicy::default())] {
        let err = AwsCredentialProvider::new(
            &c,
            &SecretFileSource::default(),
            policy.as_ref(),
            AwsCredentialProviderOptions::default(),
        )
        .unwrap_err();
        assert!(matches!(err, AwsCredentialError::MetadataNotAllowed));
    }
}

#[test]
fn web_identity_requires_role_and_token_file() {
    let env: EnvLookup = Arc::new(|_| None);
    let err = AwsCredentialProvider::new(
        &cfg(AwsCredentialSource::WebIdentity),
        &SecretFileSource::default(),
        None,
        AwsCredentialProviderOptions {
            env,
            ..Default::default()
        },
    )
    .unwrap_err();
    assert!(matches!(err, AwsCredentialError::MissingWebIdentity(_)));
}

#[test]
fn credential_policy_pins_host_and_disables_redirects() {
    let base = SsrfPolicy {
        allow_hosts: vec!["api.example.com".to_owned()],
        allow_metadata: true,
        ..Default::default()
    };
    let p = credential_policy(&base, &Url::parse("http://169.254.169.254").unwrap());
    assert_eq!(p.allow_hosts, vec!["169.254.169.254".to_owned()]);
    assert!(!p.deny_all_hosts);
    assert!(p.allow_metadata);
    assert_eq!(p.max_redirects, 0);

    let deny_all_base = SsrfPolicy {
        deny_all_hosts: true,
        allow_metadata: true,
        ..Default::default()
    };
    let p_denied = credential_policy(
        &deny_all_base,
        &Url::parse("http://169.254.169.254").unwrap(),
    );
    assert!(p_denied.deny_all_hosts);
    assert!(p_denied.validate_host("169.254.169.254").is_err());
}

#[test]
fn m7_provider_rejects_malformed_region_and_accepts_valid() {
    for bad in [
        "",
        "..",
        "us-east-1/evil",
        "us-east-1.evil.com?",
        "us east 1",
        &"a".repeat(65),
    ] {
        let mut c = cfg(AwsCredentialSource::Env);
        c.region = bad.to_owned();
        let err = AwsCredentialProvider::new(
            &c,
            &SecretFileSource::default(),
            None,
            AwsCredentialProviderOptions {
                env: Arc::new(|n| match n {
                    "AWS_ACCESS_KEY_ID" => Some("AKIDEXAMPLE".to_owned()),
                    "AWS_SECRET_ACCESS_KEY" => Some("secret-not-real".to_owned()),
                    _ => None,
                }),
                ..Default::default()
            },
        )
        .unwrap_err();
        assert!(
            matches!(err, AwsCredentialError::Transport(ref m) if m.contains("region")),
            "{bad}: {err:?}"
        );
    }

    for good in ["us-east-1", "eu-central-2", "us-gov-west-1"] {
        let mut c = cfg(AwsCredentialSource::Env);
        c.region = good.to_owned();
        AwsCredentialProvider::new(
            &c,
            &SecretFileSource::default(),
            None,
            AwsCredentialProviderOptions {
                env: Arc::new(|n| match n {
                    "AWS_ACCESS_KEY_ID" => Some("AKIDEXAMPLE".to_owned()),
                    "AWS_SECRET_ACCESS_KEY" => Some("secret-not-real".to_owned()),
                    _ => None,
                }),
                ..Default::default()
            },
        )
        .unwrap_or_else(|e| panic!("{good}: {e:?}"));
    }
}

#[test]
fn l4_parse_endpoint_and_endpoint_err_scrub_secrets() {
    let redactor = Redactor::new();
    redactor.add_global_secret("super-secret-endpoint-tok");

    let err = parse_endpoint(
        "https://user:pass@bad host/super-secret-endpoint-tok",
        Some(&redactor),
    )
    .unwrap_err();
    let msg = err.to_string();
    assert!(!msg.contains("super-secret-endpoint-tok"), "{msg}");
    assert!(!msg.contains("user:pass"), "{msg}");
    assert!(msg.contains("[REDACTED]"), "{msg}");

    let terr = TransportError::InvalidUri(
        "https://sts.example.com/?WebIdentityToken=super-secret-endpoint-tok".to_owned(),
    );
    let e = endpoint_err("sts", &terr, Some(&redactor));
    let emsg = e.to_string();
    assert!(!emsg.contains("super-secret-endpoint-tok"), "{emsg}");
    assert!(emsg.contains("[REDACTED]"), "{emsg}");
}

#[tokio::test]
async fn h5_web_identity_sends_post_form_body_registers_token_and_scrubs_errors() {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::TcpListener;

    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let captured = Arc::new(std::sync::Mutex::new(String::new()));
    let captured_srv = Arc::clone(&captured);
    let server = tokio::spawn(async move {
        while let Ok((mut stream, _)) = listener.accept().await {
            let mut buf = Vec::new();
            let mut tmp = [0u8; 4096];
            let head_end = loop {
                if let Some(pos) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
                    break Some(pos);
                }
                let n = stream.read(&mut tmp).await.unwrap_or(0);
                if n == 0 {
                    break None;
                }
                buf.extend_from_slice(&tmp[..n]);
            };
            let Some(head_end) = head_end else {
                continue;
            };
            let head = String::from_utf8_lossy(&buf[..head_end]).to_string();
            let content_len: usize = head
                .lines()
                .find_map(|l| {
                    let (k, v) = l.split_once(':')?;
                    k.eq_ignore_ascii_case("content-length")
                        .then(|| v.trim().parse().ok())?
                })
                .unwrap_or(0);
            let mut body = buf[head_end + 4..].to_vec();
            while body.len() < content_len {
                let n = stream.read(&mut tmp).await.unwrap_or(0);
                if n == 0 {
                    break;
                }
                body.extend_from_slice(&tmp[..n]);
            }
            *captured_srv.lock().unwrap() =
                format!("{head}\r\n\r\n{}", String::from_utf8_lossy(&body));
            let resp_body = b"<AssumeRoleWithWebIdentityResponse><AssumeRoleWithWebIdentityResult><Credentials>\
                <AccessKeyId>ASIAPOSTTEST</AccessKeyId><SecretAccessKey>sts-secret-not-real</SecretAccessKey>\
                <SessionToken>sts-token-not-real</SessionToken><Expiration>2099-01-01T00:00:00Z</Expiration>\
                </Credentials></AssumeRoleWithWebIdentityResult></AssumeRoleWithWebIdentityResponse>";
            let resp = format!(
                "HTTP/1.1 200 OK\r\nConnection: close\r\nContent-Length: {}\r\n\r\n",
                resp_body.len()
            );
            let _ = stream.write_all(resp.as_bytes()).await;
            let _ = stream.write_all(resp_body).await;
        }
    });

    let secret_token = "eyJhbGciOiJSUzI1NiJ9.web-identity-secret-not-real.sig";
    let files = SecretFileSource::preloaded(std::collections::BTreeMap::from([(
        "/var/run/secrets/token".to_owned(),
        secret_token.as_bytes().to_vec(),
    )]));
    let redactor = Redactor::new();
    let mut c = cfg(AwsCredentialSource::WebIdentity);
    c.role_arn = Some("arn:aws:iam::123456789012:role/test".to_owned());
    c.web_identity_token_file = Some("/var/run/secrets/token".to_owned());

    let policy = SsrfPolicy {
        allow_loopback: Some(vec![port]),
        ..Default::default()
    };
    let p = AwsCredentialProvider::new(
        &c,
        &files,
        Some(&policy),
        AwsCredentialProviderOptions {
            env: Arc::new(|_| None),
            endpoints: AwsCredentialEndpoints {
                imds: None,
                sts: Some(format!("http://127.0.0.1:{port}/sts")),
            },
            redactor: Some(redactor.clone()),
            ..Default::default()
        },
    )
    .unwrap();

    let creds = p.credentials().await.unwrap();
    assert_eq!(creds.access_key_id, "ASIAPOSTTEST");
    server.abort();

    let raw_req = captured.lock().unwrap().clone();
    let (head, body) = raw_req.split_once("\r\n\r\n").unwrap();
    let request_line = head.lines().next().unwrap();
    assert!(
        request_line.starts_with("POST /sts HTTP/1.1"),
        "{request_line}"
    );
    assert!(
        !request_line.contains('?'),
        "query must be empty: {request_line}"
    );
    assert!(
        head.to_ascii_lowercase()
            .contains("content-type: application/x-www-form-urlencoded; charset=utf-8"),
        "{head}"
    );
    assert!(
        head.to_ascii_lowercase()
            .contains("accept: application/xml"),
        "{head}"
    );
    assert!(body.contains("Action=AssumeRoleWithWebIdentity"), "{body}");
    assert!(body.contains("WebIdentityToken="), "{body}");
    assert!(body.contains("web-identity-secret-not-real"), "{body}");

    // Loaded token is immediately registered with Redactor so errors mentioning it are scrubbed.
    assert!(redactor.is_globally_tainted(secret_token));
    let scrubbed_err = redactor.scrub_str(&format!("STS failed for token {secret_token}"));
    assert!(
        !scrubbed_err.contains("web-identity-secret-not-real"),
        "{scrubbed_err}"
    );
    assert!(scrubbed_err.contains("[REDACTED]"), "{scrubbed_err}");
}

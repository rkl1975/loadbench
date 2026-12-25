use super::*;

const ACCESS_KEY: &str = "AKIDEXAMPLE";
const SECRET: &str = "test-secret-not-real";
const TOKEN: &str = "test-session-token-not-real";

fn now() -> SystemTime {
    // 2015-08-30T12:36:00Z
    UNIX_EPOCH + Duration::from_secs(1_440_938_160)
}

fn creds() -> SigV4Credentials {
    SigV4Credentials::new(ACCESS_KEY, SECRET)
}

fn sign(service: &str, uri: &str, creds: &SigV4Credentials) -> (HeaderMap, SigningDetails) {
    let signer = SigV4Signer::new("us-east-1", service);
    let mut headers = HeaderMap::new();
    let details = signer
        .sign_with_details(
            &Method::GET,
            &uri.parse().unwrap(),
            &mut headers,
            EMPTY_PAYLOAD_SHA256,
            creds,
            now(),
        )
        .unwrap();
    (headers, details)
}

fn canonical_path_line(details: &SigningDetails) -> &str {
    details.canonical_request.lines().nth(1).unwrap()
}

#[test]
fn s3_single_encodes_and_non_s3_double_encodes_the_path() {
    let uri = "https://bucket.example.com/my%20dir/a%2Bb.txt";
    let (_, s3) = sign("s3", uri, &creds());
    let (_, api) = sign("execute-api", uri, &creds());
    assert_eq!(canonical_path_line(&s3), "/my%20dir/a%2Bb.txt");
    assert_eq!(canonical_path_line(&api), "/my%2520dir/a%252Bb.txt");
    assert_ne!(s3.signature, api.signature);
}

#[test]
fn s3_does_not_normalize_but_other_services_do() {
    let uri = "https://bucket.example.com/a//./b/../c";
    let (_, s3) = sign("s3", uri, &creds());
    let (_, api) = sign("execute-api", uri, &creds());
    assert_eq!(canonical_path_line(&s3), "/a//./b/../c");
    assert_eq!(canonical_path_line(&api), "/a/c");
}

#[test]
fn content_sha256_header_only_for_s3() {
    let (s3_headers, s3) = sign("s3", "https://b.example.com/k", &creds());
    assert_eq!(
        s3_headers.get(X_AMZ_CONTENT_SHA256).unwrap(),
        EMPTY_PAYLOAD_SHA256
    );
    assert_eq!(s3.signed_headers, "host;x-amz-content-sha256;x-amz-date");

    let (api_headers, api) = sign("execute-api", "https://b.example.com/k", &creds());
    assert!(api_headers.get(X_AMZ_CONTENT_SHA256).is_none());
    assert_eq!(api.signed_headers, "host;x-amz-date");
}

#[test]
fn session_token_is_signed_and_stale_token_removed() {
    let with_token = creds().with_session_token(TOKEN);
    let (mut headers, details) = sign("sts", "https://sts.example.com/", &with_token);
    assert_eq!(headers.get(X_AMZ_SECURITY_TOKEN).unwrap(), TOKEN);
    assert_eq!(
        details.signed_headers,
        "host;x-amz-date;x-amz-security-token"
    );
    assert!(
        details
            .authorization
            .contains("SignedHeaders=host;x-amz-date;x-amz-security-token,")
    );

    let signer = SigV4Signer::new("us-east-1", "sts");
    signer
        .sign(
            &Method::GET,
            &"https://sts.example.com/".parse().unwrap(),
            &mut headers,
            EMPTY_PAYLOAD_SHA256,
            &creds(),
            now(),
        )
        .unwrap();
    assert!(headers.get(X_AMZ_SECURITY_TOKEN).is_none());
}

#[test]
fn host_is_derived_from_authority_or_taken_from_existing_header() {
    let (headers, details) = sign("svc", "https://user@api.example.com:8443/x", &creds());
    assert_eq!(headers.get(HOST).unwrap(), "api.example.com:8443");
    assert!(
        details
            .canonical_request
            .contains("\nhost:api.example.com:8443\n")
    );

    let signer = SigV4Signer::new("us-east-1", "svc");
    let mut headers = HeaderMap::new();
    headers.insert(HOST, HeaderValue::from_static("override.example.com"));
    let details = signer
        .sign_with_details(
            &Method::GET,
            &"https://api.example.com/x".parse().unwrap(),
            &mut headers,
            EMPTY_PAYLOAD_SHA256,
            &creds(),
            now(),
        )
        .unwrap();
    assert!(
        details
            .canonical_request
            .contains("\nhost:override.example.com\n")
    );

    let mut headers = HeaderMap::new();
    let err = signer
        .sign(
            &Method::GET,
            &"/relative".parse().unwrap(),
            &mut headers,
            EMPTY_PAYLOAD_SHA256,
            &creds(),
            now(),
        )
        .unwrap_err();
    assert_eq!(err, SigV4Error::MissingHost);
}

#[test]
fn authorization_header_and_date_are_set() {
    let (headers, details) = sign("svc", "https://api.example.com/", &creds());
    assert_eq!(headers.get(X_AMZ_DATE).unwrap(), "20150830T123600Z");
    let auth = headers.get(AUTHORIZATION).unwrap();
    assert!(auth.is_sensitive());
    assert_eq!(auth.to_str().unwrap(), details.authorization);
    assert!(details.authorization.starts_with(
        "AWS4-HMAC-SHA256 Credential=AKIDEXAMPLE/20150830/us-east-1/svc/aws4_request, \
             SignedHeaders=host;x-amz-date, Signature="
    ));
    assert_eq!(details.signature.len(), 64);
}

#[test]
fn user_agent_and_hop_by_hop_headers_are_not_signed() {
    let signer = SigV4Signer::new("us-east-1", "svc");
    let mut headers = HeaderMap::new();
    headers.insert("user-agent", HeaderValue::from_static("loadbench"));
    headers.insert("connection", HeaderValue::from_static("keep-alive"));
    headers.insert("content-type", HeaderValue::from_static("application/json"));
    let details = signer
        .sign_with_details(
            &Method::POST,
            &"https://api.example.com/".parse().unwrap(),
            &mut headers,
            &sha256_hex(b"{}"),
            &creds(),
            now(),
        )
        .unwrap();
    assert_eq!(details.signed_headers, "content-type;host;x-amz-date");
}

#[test]
fn strip_removes_only_sigv4_headers() {
    let (mut headers, _) = sign(
        "s3",
        "https://b.example.com/k",
        &creds().with_session_token(TOKEN),
    );
    headers.insert("content-type", HeaderValue::from_static("text/plain"));
    strip_sigv4_headers(&mut headers);
    for name in [
        "authorization",
        X_AMZ_DATE,
        X_AMZ_SECURITY_TOKEN,
        X_AMZ_CONTENT_SHA256,
    ] {
        assert!(headers.get(name).is_none(), "{name} must be stripped");
    }
    assert_eq!(headers.len(), 2);
    assert!(headers.contains_key(HOST));
    assert!(headers.contains_key("content-type"));
}

#[test]
fn query_is_decoded_reencoded_and_sorted() {
    assert_eq!(
        canonical_query("b=2&a=x%2fy&a=1&flag&c=sp%20ace+plus"),
        "a=1&a=x%2Fy&b=2&c=sp%20ace%2Bplus&flag="
    );
}

#[test]
fn debug_redacts_secrets() {
    let c = SigV4Credentials::new("AKIATESTNOTREAL00000", SECRET).with_session_token(TOKEN);
    let dbg = format!("{c:?}");
    assert!(!dbg.contains(SECRET));
    assert!(!dbg.contains(TOKEN));
    assert!(!dbg.contains("AKIATESTNOTREAL00000"));
    assert!(dbg.contains("AKIA[REDACTED]"));

    let (_, details) = sign(
        "svc",
        "https://a.example.com/",
        &creds().with_session_token(TOKEN),
    );
    assert!(!format!("{details:?}").contains(TOKEN));
}

#[test]
fn zeroize_clears_secret_fields() {
    let mut c = creds().with_session_token(TOKEN);
    c.zeroize();
    assert!(c.access_key_id.is_empty());
    assert!(c.secret_access_key.is_empty());
    assert!(c.session_token.is_none());
}

#[test]
fn env_credentials() {
    let env = |name: &str| match name {
        ENV_ACCESS_KEY_ID => Some(ACCESS_KEY.to_owned()),
        ENV_SECRET_ACCESS_KEY => Some(SECRET.to_owned()),
        ENV_SESSION_TOKEN => Some(TOKEN.to_owned()),
        _ => None,
    };
    let c = credentials_from_env(env).unwrap();
    assert_eq!(c.access_key_id, ACCESS_KEY);
    assert_eq!(c.secret_access_key, SECRET);
    assert_eq!(c.session_token.as_deref(), Some(TOKEN));

    let missing =
        credentials_from_env(|name| (name == ENV_ACCESS_KEY_ID).then(|| ACCESS_KEY.to_owned()))
            .unwrap_err();
    assert_eq!(
        missing,
        SigV4Error::MissingCredentials(ENV_SECRET_ACCESS_KEY)
    );
    let empty = credentials_from_env(|_| Some(String::new())).unwrap_err();
    assert_eq!(empty, SigV4Error::MissingCredentials(ENV_ACCESS_KEY_ID));
}

#[test]
fn imds_json_is_parsed() {
    let body = br#"{
            "Code" : "Success",
            "LastUpdated" : "2024-01-01T00:00:00Z",
            "Type" : "AWS-HMAC",
            "AccessKeyId" : "ASIATESTNOTREAL",
            "SecretAccessKey" : "test-secret-not-real",
            "Token" : "test-session-token-not-real",
            "Expiration" : "2024-01-01T06:00:00Z"
        }"#;
    let c = parse_imds_credentials_json(body).unwrap();
    assert_eq!(c.access_key_id, "ASIATESTNOTREAL");
    assert_eq!(c.secret_access_key, SECRET);
    assert_eq!(c.session_token.as_deref(), Some(TOKEN));
    let exp = UNIX_EPOCH + Duration::from_secs(1_704_088_800);
    assert_eq!(c.expiration, Some(exp));
    let skew = Duration::from_secs(300);
    assert!(c.expires_within(exp - Duration::from_secs(200), skew));
    assert!(!c.expires_within(exp - Duration::from_secs(400), skew));
}

#[test]
fn imds_json_errors() {
    assert_eq!(
        parse_imds_credentials_json(br#"{"Code":"AssumeRoleUnauthorizedAccess"}"#).unwrap_err(),
        SigV4Error::CredentialEndpointError("AssumeRoleUnauthorizedAccess".to_owned())
    );
    assert_eq!(
        parse_imds_credentials_json(br#"{"Code":"Success","SecretAccessKey":"x"}"#).unwrap_err(),
        SigV4Error::MissingCredentials("AccessKeyId")
    );
    assert_eq!(
        parse_imds_credentials_json(br#"{"AccessKeyId":"A"}"#).unwrap_err(),
        SigV4Error::MissingCredentials("SecretAccessKey")
    );
    let err =
        parse_imds_credentials_json(br#"{"SecretAccessKey":"test-secret-not-real""#).unwrap_err();
    assert!(matches!(err, SigV4Error::MalformedCredentials(_)));
    assert!(!err.to_string().contains(SECRET));
    assert_eq!(
        parse_imds_credentials_json(
            br#"{"AccessKeyId":"A","SecretAccessKey":"s","Expiration":"tomorrow"}"#
        )
        .unwrap_err(),
        SigV4Error::InvalidTimestamp
    );
}

#[test]
fn sts_xml_is_parsed() {
    let body =
        br#"<AssumeRoleWithWebIdentityResponse xmlns="https://sts.amazonaws.com/doc/2011-06-15/">
  <AssumeRoleWithWebIdentityResult>
    <SubjectFromWebIdentityToken>system:serviceaccount:ns:sa</SubjectFromWebIdentityToken>
    <Credentials>
      <SessionToken>test-session&amp;token-not-real</SessionToken>
      <SecretAccessKey>test-secret-not-real</SecretAccessKey>
      <Expiration>2024-01-01T07:00:00+01:00</Expiration>
      <AccessKeyId>ASIATESTNOTREAL</AccessKeyId>
    </Credentials>
  </AssumeRoleWithWebIdentityResult>
</AssumeRoleWithWebIdentityResponse>"#;
    let c = parse_assume_role_with_web_identity_xml(body).unwrap();
    assert_eq!(c.access_key_id, "ASIATESTNOTREAL");
    assert_eq!(c.secret_access_key, SECRET);
    assert_eq!(
        c.session_token.as_deref(),
        Some("test-session&token-not-real")
    );
    assert_eq!(
        c.expiration,
        Some(UNIX_EPOCH + Duration::from_secs(1_704_088_800))
    );
}

#[test]
fn sts_xml_errors() {
    let body = b"<ErrorResponse><Error><Type>Sender</Type><Code>InvalidIdentityToken</Code>\
                     <Message>bad</Message></Error></ErrorResponse>";
    assert_eq!(
        parse_assume_role_with_web_identity_xml(body).unwrap_err(),
        SigV4Error::CredentialEndpointError("InvalidIdentityToken".to_owned())
    );
    assert!(matches!(
        parse_assume_role_with_web_identity_xml(b"<Other/>").unwrap_err(),
        SigV4Error::MalformedCredentials(_)
    ));
    assert_eq!(
        parse_assume_role_with_web_identity_xml(
            b"<Credentials><SecretAccessKey>s</SecretAccessKey></Credentials>"
        )
        .unwrap_err(),
        SigV4Error::MissingCredentials("AccessKeyId")
    );
}

#[test]
fn web_identity_query_is_form_encoded() {
    let q = build_assume_role_with_web_identity_query(
        "arn:aws:iam::123456789012:role/test role",
        "loadbench-session",
        "header.pay+load/sig=",
    );
    assert_eq!(
        q,
        "Action=AssumeRoleWithWebIdentity\
             &RoleArn=arn%3Aaws%3Aiam%3A%3A123456789012%3Arole%2Ftest%20role\
             &RoleSessionName=loadbench-session&Version=2011-06-15\
             &WebIdentityToken=header.pay%2Bload%2Fsig%3D"
    );
}

#[test]
fn imds_constants() {
    assert_eq!(IMDS_TOKEN_PATH, "/latest/api/token");
    assert_eq!(IMDS_TOKEN_HEADER, "x-aws-ec2-metadata-token");
    assert_eq!(
        IMDS_TOKEN_TTL_HEADER,
        "x-aws-ec2-metadata-token-ttl-seconds"
    );
}

#[test]
fn rfc3339_parsing() {
    let base = UNIX_EPOCH + Duration::from_secs(1_440_938_160);
    assert_eq!(parse_rfc3339("2015-08-30T12:36:00Z").unwrap(), base);
    assert_eq!(parse_rfc3339("2015-08-30t12:36:00z").unwrap(), base);
    assert_eq!(parse_rfc3339("2015-08-30T14:36:00+02:00").unwrap(), base);
    assert_eq!(parse_rfc3339("2015-08-30T07:06:00-05:30").unwrap(), base);
    assert_eq!(
        parse_rfc3339("2015-08-30T12:36:00.250Z").unwrap(),
        base + Duration::from_millis(250)
    );
    assert_eq!(
        parse_rfc3339("2000-02-29T00:00:00Z").unwrap(),
        UNIX_EPOCH + Duration::from_secs(951_782_400)
    );
    for bad in [
        "",
        "2015-08-30",
        "2015-08-30T12:36:00",
        "2015-13-01T00:00:00Z",
        "2015-02-29T00:00:00Z",
        "2015-08-30T24:00:00Z",
        "2015-08-30T12:36:00.Z",
        "2015-08-30T12:36:00+0200",
        "1969-12-31T23:59:59Z",
        "2015-08-30T12:36:00Zjunk",
    ] {
        assert_eq!(
            parse_rfc3339(bad),
            Err(SigV4Error::InvalidTimestamp),
            "{bad}"
        );
    }
}

#[test]
fn utc_breakdown_and_amz_dates() {
    let t = UtcDateTime::from_system_time(now()).unwrap();
    assert_eq!(
        (t.year, t.month, t.day, t.hour, t.minute, t.second),
        (2015, 8, 30, 12, 36, 0)
    );
    assert_eq!(t.weekday, 0, "2015-08-30 was a Sunday");
    assert_eq!(
        amz_dates(now()).unwrap(),
        ("20150830T123600Z".to_owned(), "20150830".to_owned())
    );
    assert_eq!(
        amz_dates(UNIX_EPOCH - Duration::from_secs(1)),
        Err(SigV4Error::TimeOutOfRange)
    );
}

#[test]
fn percent_decode_handles_malformed_escapes() {
    assert_eq!(percent_decode_lenient("a%20b%2"), b"a b%2");
    assert_eq!(percent_decode_lenient("%zz%41"), b"%zzA");
    assert_eq!(percent_decode_lenient("+"), b"+");
}

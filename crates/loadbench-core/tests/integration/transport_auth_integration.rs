//! Offline integration tests for transport-level auth (ADR-0015, #147 / #177): AWS SigV4
//! per-request signing in `TransportPool`, redirect stripping / re-signing, IMDS / STS
//! credential providers against loopback mocks, and mTLS client-certificate rotation.

use std::collections::{BTreeMap, HashMap};
use std::net::{IpAddr, Ipv4Addr};
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use bytes::Bytes;
use http::{HeaderMap, HeaderName, HeaderValue, Method, StatusCode, Uri};
use loadbench_core::config::{
    AuthConfig, AwsCredentialSource, AwsSigV4Config, MtlsClientRotationConfig,
};
use loadbench_core::engine::secret_files::SecretFileSource;
use loadbench_core::safety::{Redactor, SsrfPolicy};
use loadbench_core::transport::aws_credentials::{Clock, EnvLookup};
use loadbench_core::transport::sigv4::{SigV4Credentials, SigV4Signer, parse_rfc3339, sha256_hex};
use loadbench_core::transport::{
    AwsCredentialEndpoints, AwsCredentialError, AwsCredentialProviderOptions, DnsMode, DnsResolver,
    RequestBody, ShutdownController, TlsOptions, TransportAuth, TransportAuthError,
    TransportAuthOptions, TransportConfig, TransportPool, TransportRequest, build_transport_auth,
    execute_with_redirects, install_rustls_ring_provider,
};
use rcgen::{BasicConstraints, CertificateParams, DnType, IsCa, KeyPair};
use rustls::pki_types::pem::PemObject;
use rustls::pki_types::{CertificateDer, PrivateKeyDer};
use rustls::server::WebPkiClientVerifier;
use rustls::{RootCertStore, ServerConfig};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;
use tokio_rustls::TlsAcceptor;

const ACCESS_KEY: &str = "AKIDEXAMPLE";
const SECRET_KEY: &str = "test-secret-not-real";
const SESSION_TOKEN: &str = "test-session-token-not-real";

// ---------------------------------------------------------------------------
// Helpers
// ---------------------------------------------------------------------------

/// One captured HTTP/1.1 request.
#[derive(Debug, Clone)]
struct Captured {
    method: String,
    target: String,
    headers: Vec<(String, String)>,
    body: Vec<u8>,
}

impl Captured {
    fn header(&self, name: &str) -> Option<&str> {
        self.headers
            .iter()
            .find(|(n, _)| n == name)
            .map(|(_, v)| v.as_str())
    }
}

/// Read one HTTP/1.1 request (head + `Content-Length` body). `None` on EOF.
async fn read_request<S: AsyncRead + Unpin>(stream: &mut S) -> Option<Captured> {
    let mut buf = Vec::new();
    let mut chunk = [0u8; 4096];
    let head_end = loop {
        if let Some(pos) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
            break pos;
        }
        let n = stream.read(&mut chunk).await.ok()?;
        if n == 0 {
            return None;
        }
        buf.extend_from_slice(&chunk[..n]);
    };
    let head = String::from_utf8_lossy(&buf[..head_end]).to_string();
    let mut lines = head.split("\r\n");
    let mut request_line = lines.next()?.split(' ');
    let method = request_line.next()?.to_owned();
    let target = request_line.next()?.to_owned();
    let headers: Vec<(String, String)> = lines
        .filter_map(|l| l.split_once(':'))
        .map(|(n, v)| (n.trim().to_ascii_lowercase(), v.trim().to_owned()))
        .collect();
    let len: usize = headers
        .iter()
        .find(|(n, _)| n == "content-length")
        .and_then(|(_, v)| v.parse().ok())
        .unwrap_or(0);
    let mut body = buf[head_end + 4..].to_vec();
    while body.len() < len {
        let n = stream.read(&mut chunk).await.ok()?;
        if n == 0 {
            break;
        }
        body.extend_from_slice(&chunk[..n]);
    }
    Some(Captured {
        method,
        target,
        headers,
        body,
    })
}

type Responder = Arc<dyn Fn(&Captured) -> (u16, Vec<(String, String)>, Vec<u8>) + Send + Sync>;

/// Plain-HTTP loopback mock: records every request and answers via `responder`
/// (`Connection: close`).
async fn spawn_mock(
    responder: Responder,
) -> (
    u16,
    Arc<std::sync::Mutex<Vec<Captured>>>,
    tokio::task::JoinHandle<()>,
) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let seen = Arc::new(std::sync::Mutex::new(Vec::new()));
    let seen2 = Arc::clone(&seen);
    let handle = tokio::spawn(async move {
        while let Ok((mut stream, _)) = listener.accept().await {
            let seen = Arc::clone(&seen2);
            let responder = Arc::clone(&responder);
            tokio::spawn(async move {
                let Some(req) = read_request(&mut stream).await else {
                    return;
                };
                let (status, headers, body) = responder(&req);
                seen.lock().unwrap().push(req);
                let mut out = format!(
                    "HTTP/1.1 {status} X\r\nConnection: close\r\nContent-Length: {}\r\n",
                    body.len()
                );
                for (n, v) in headers {
                    out.push_str(&format!("{n}: {v}\r\n"));
                }
                out.push_str("\r\n");
                let _ = stream.write_all(out.as_bytes()).await;
                let _ = stream.write_all(&body).await;
                let _ = stream.shutdown().await;
            });
        }
    });
    (port, seen, handle)
}

fn ok_responder() -> Responder {
    Arc::new(|_| (200, Vec::new(), b"ok".to_vec()))
}

fn sigv4_cfg(service: &str) -> AwsSigV4Config {
    AwsSigV4Config {
        region: "us-east-1".to_owned(),
        service: service.to_owned(),
        credentials: Some(AwsCredentialSource::Static),
        access_key_id: Some(ACCESS_KEY.to_owned()),
        secret_access_key: Some(SECRET_KEY.to_owned()),
        session_token: Some(SESSION_TOKEN.to_owned()),
        role_arn: None,
        web_identity_token_file: None,
    }
}

fn auth_with_sigv4(cfg: AwsSigV4Config) -> AuthConfig {
    AuthConfig {
        aws_sigv4: Some(cfg),
        ..Default::default()
    }
}

fn static_dns(hosts: &[&str]) -> Arc<DnsResolver> {
    let records: HashMap<String, Vec<IpAddr>> = hosts
        .iter()
        .map(|h| ((*h).to_owned(), vec![IpAddr::V4(Ipv4Addr::LOCALHOST)]))
        .collect();
    Arc::new(DnsResolver::with_static_records(DnsMode::Cache, records))
}

fn plain_pool(hosts: &[&str]) -> TransportPool {
    TransportPool::new(
        TransportConfig::default(),
        static_dns(hosts),
        ShutdownController::new(),
    )
    .unwrap()
}

/// `YYYYMMDDTHHMMSSZ` -> `SystemTime`.
fn parse_amz_date(v: &str) -> SystemTime {
    let rfc = format!(
        "{}-{}-{}T{}:{}:{}Z",
        &v[0..4],
        &v[4..6],
        &v[6..8],
        &v[9..11],
        &v[11..13],
        &v[13..15]
    );
    parse_rfc3339(&rfc).unwrap()
}

fn auth_field<'a>(auth: &'a str, key: &str) -> &'a str {
    auth.split([' ', ','])
        .find_map(|part| part.strip_prefix(&format!("{key}=")))
        .unwrap()
}

/// Independently recompute the SigV4 signature for a captured request and assert it matches.
fn assert_valid_signature(req: &Captured, service: &str, authority: &str) -> Vec<String> {
    let auth = req.header("authorization").expect("authorization header");
    assert!(auth.starts_with("AWS4-HMAC-SHA256 "), "{auth}");
    let credential = auth_field(auth, "Credential");
    assert!(
        credential.starts_with(&format!("{ACCESS_KEY}/"))
            && credential.ends_with(&format!("/us-east-1/{service}/aws4_request")),
        "{credential}"
    );
    let signed: Vec<String> = auth_field(auth, "SignedHeaders")
        .split(';')
        .map(str::to_owned)
        .collect();
    let signature = auth_field(auth, "Signature");

    let mut headers = HeaderMap::new();
    for name in &signed {
        let v = req
            .header(name)
            .unwrap_or_else(|| panic!("signed header {name} missing on the wire"));
        headers.insert(
            HeaderName::from_bytes(name.as_bytes()).unwrap(),
            HeaderValue::from_str(v).unwrap(),
        );
    }
    let when = parse_amz_date(req.header("x-amz-date").unwrap());
    let creds = SigV4Credentials::new(ACCESS_KEY, SECRET_KEY).with_session_token(SESSION_TOKEN);
    let uri: Uri = format!("http://{authority}{}", req.target).parse().unwrap();
    let method = Method::from_bytes(req.method.as_bytes()).unwrap();
    let details = SigV4Signer::new("us-east-1", service)
        .sign_with_details(
            &method,
            &uri,
            &mut headers,
            &sha256_hex(&req.body),
            &creds,
            when,
        )
        .unwrap();
    assert_eq!(details.signature, signature, "signature mismatch");
    assert_eq!(details.signed_headers, signed.join(";"));
    signed
}

// ---------------------------------------------------------------------------
// SigV4 signing in TransportPool
// ---------------------------------------------------------------------------

#[tokio::test]
async fn s3_request_is_signed_after_hook_mutation_with_content_sha256() {
    let (port, seen, server) = spawn_mock(ok_responder()).await;
    let auth = build_transport_auth(
        Some(&auth_with_sigv4(sigv4_cfg("s3"))),
        &SecretFileSource::default(),
        None,
        TransportAuthOptions::default(),
    )
    .await
    .unwrap();
    let pool = auth.apply(plain_pool(&[])).unwrap();

    // Simulate a `before_request` hook mutation applied before `execute`.
    let mut req = TransportRequest {
        method: Method::PUT,
        uri: format!("http://127.0.0.1:{port}/bucket/my%20key.txt?versionId=1")
            .parse()
            .unwrap(),
        headers: HeaderMap::new(),
        body: RequestBody::Bytes(Bytes::from_static(b"hello sigv4")),
    };
    req.headers
        .insert("x-hook-added", HeaderValue::from_static("mutated-by-hook"));

    let resp = pool.execute(0, 0, req, None).await.unwrap();
    assert_eq!(resp.status, StatusCode::OK);
    server.abort();

    let captured = seen.lock().unwrap()[0].clone();
    let signed = assert_valid_signature(&captured, "s3", &format!("127.0.0.1:{port}"));
    for name in [
        "host",
        "x-amz-date",
        "x-amz-content-sha256",
        "x-amz-security-token",
        "x-hook-added",
    ] {
        assert!(
            signed.iter().any(|s| s == name),
            "{name} not signed: {signed:?}"
        );
    }
    assert_eq!(
        captured.header("x-amz-content-sha256").unwrap(),
        sha256_hex(b"hello sigv4")
    );
    assert_eq!(
        captured.header("x-amz-security-token").unwrap(),
        SESSION_TOKEN
    );
}

#[tokio::test]
async fn non_s3_request_is_signed_without_content_sha256() {
    let (port, seen, server) = spawn_mock(ok_responder()).await;
    let auth = build_transport_auth(
        Some(&auth_with_sigv4(sigv4_cfg("execute-api"))),
        &SecretFileSource::default(),
        None,
        TransportAuthOptions::default(),
    )
    .await
    .unwrap();
    let pool = auth.apply(plain_pool(&[])).unwrap();
    let req = TransportRequest {
        method: Method::GET,
        uri: format!("http://127.0.0.1:{port}/prod/items?b=2&a=1")
            .parse()
            .unwrap(),
        headers: HeaderMap::new(),
        body: RequestBody::Empty,
    };
    pool.execute(0, 0, req, None).await.unwrap();
    server.abort();
    let captured = seen.lock().unwrap()[0].clone();
    let signed = assert_valid_signature(&captured, "execute-api", &format!("127.0.0.1:{port}"));
    assert!(signed.iter().any(|s| s == "host"));
    assert!(captured.header("x-amz-content-sha256").is_none());
}

// ---------------------------------------------------------------------------
// Redirects
// ---------------------------------------------------------------------------

#[tokio::test]
async fn same_origin_redirect_is_resigned_for_the_new_path() {
    let responder: Responder = Arc::new(|req| {
        if req.target.starts_with("/final") {
            (200, Vec::new(), b"ok".to_vec())
        } else {
            (
                307,
                vec![("Location".to_owned(), "/final?x=1".to_owned())],
                Vec::new(),
            )
        }
    });
    let (port, seen, server) = spawn_mock(responder).await;
    let auth = build_transport_auth(
        Some(&auth_with_sigv4(sigv4_cfg("s3"))),
        &SecretFileSource::default(),
        None,
        TransportAuthOptions::default(),
    )
    .await
    .unwrap();
    let pool = auth.apply(plain_pool(&[])).unwrap();
    let policy = SsrfPolicy {
        allow_loopback: Some(vec![port]),
        ..Default::default()
    };
    let req = TransportRequest {
        method: Method::PUT,
        uri: format!("http://127.0.0.1:{port}/start").parse().unwrap(),
        headers: HeaderMap::new(),
        body: RequestBody::Bytes(Bytes::from_static(b"payload")),
    };
    let resp = execute_with_redirects(&pool, 0, 0, req, None, &policy)
        .await
        .unwrap();
    assert_eq!(resp.status, StatusCode::OK);
    server.abort();
    let reqs = seen.lock().unwrap().clone();
    assert_eq!(reqs.len(), 2);
    assert_eq!(reqs[1].target, "/final?x=1");
    let authority = format!("127.0.0.1:{port}");
    assert_valid_signature(&reqs[0], "s3", &authority);
    assert_valid_signature(&reqs[1], "s3", &authority);
    assert_ne!(
        reqs[0].header("authorization"),
        reqs[1].header("authorization"),
        "second hop must carry a fresh signature"
    );
}

#[tokio::test]
async fn cross_origin_redirect_strips_authorization_and_amz_headers() {
    let (target_port, target_seen, target) = spawn_mock(ok_responder()).await;
    let location = format!("http://target.internal:{target_port}/final");
    let responder: Responder = Arc::new(move |_| {
        (
            302,
            vec![("Location".to_owned(), location.clone())],
            Vec::new(),
        )
    });
    let (start_port, start_seen, start) = spawn_mock(responder).await;

    let auth = build_transport_auth(
        Some(&auth_with_sigv4(sigv4_cfg("s3"))),
        &SecretFileSource::default(),
        None,
        TransportAuthOptions::default(),
    )
    .await
    .unwrap();
    let pool = auth
        .apply(plain_pool(&["start.internal", "target.internal"]))
        .unwrap();
    let policy = SsrfPolicy {
        allow_hosts: vec!["*.internal".to_owned()],
        allow_loopback: Some(vec![start_port, target_port]),
        ..Default::default()
    };
    let req = TransportRequest {
        method: Method::GET,
        uri: format!("http://start.internal:{start_port}/obj")
            .parse()
            .unwrap(),
        headers: HeaderMap::new(),
        body: RequestBody::Empty,
    };
    let resp = execute_with_redirects(&pool, 0, 0, req, None, &policy)
        .await
        .unwrap();
    assert_eq!(resp.status, StatusCode::OK);
    start.abort();
    target.abort();

    let first = start_seen.lock().unwrap()[0].clone();
    assert_valid_signature(&first, "s3", &format!("start.internal:{start_port}"));
    let second = target_seen.lock().unwrap()[0].clone();
    assert!(second.header("authorization").is_none(), "{second:?}");
    assert!(
        !second.headers.iter().any(|(n, _)| n.starts_with("x-amz-")),
        "{second:?}"
    );
    let raw = format!("{second:?}");
    assert!(!raw.contains(SESSION_TOKEN), "{raw}");
    assert!(!raw.contains(ACCESS_KEY), "{raw}");
}

// ---------------------------------------------------------------------------
// Credential providers
// ---------------------------------------------------------------------------

const FUTURE_EXPIRY: &str = "2099-01-01T00:00:00Z";

fn imds_responder(hits: Arc<AtomicUsize>) -> Responder {
    Arc::new(move |req| {
        hits.fetch_add(1, Ordering::SeqCst);
        match (req.method.as_str(), req.target.as_str()) {
            ("PUT", "/latest/api/token") => {
                if req.header("x-aws-ec2-metadata-token-ttl-seconds").is_none() {
                    return (400, Vec::new(), Vec::new());
                }
                (200, Vec::new(), b"imds-session-not-real".to_vec())
            }
            (_, path) if req.header("x-aws-ec2-metadata-token") != Some("imds-session-not-real") => {
                let _ = path;
                (401, Vec::new(), Vec::new())
            }
            ("GET", "/latest/meta-data/iam/security-credentials/") => {
                (200, Vec::new(), b"test-role\n".to_vec())
            }
            ("GET", "/latest/meta-data/iam/security-credentials/test-role") => (
                200,
                Vec::new(),
                format!(
                    r#"{{"Code":"Success","AccessKeyId":"ASIAIMDS","SecretAccessKey":"imds-secret-not-real","Token":"imds-token-not-real","Expiration":"{FUTURE_EXPIRY}"}}"#
                )
                .into_bytes(),
            ),
            _ => (404, Vec::new(), Vec::new()),
        }
    })
}

fn imds_cfg() -> AwsSigV4Config {
    AwsSigV4Config {
        region: "us-east-1".to_owned(),
        service: "execute-api".to_owned(),
        credentials: Some(AwsCredentialSource::Imds),
        access_key_id: None,
        secret_access_key: None,
        session_token: None,
        role_arn: None,
        web_identity_token_file: None,
    }
}

#[tokio::test]
async fn imds_is_refused_without_allow_metadata_and_never_dialed() {
    let hits = Arc::new(AtomicUsize::new(0));
    let (port, _seen, server) = spawn_mock(imds_responder(Arc::clone(&hits))).await;
    let policy = SsrfPolicy {
        allow_loopback: Some(vec![port]),
        allow_metadata: false,
        ..Default::default()
    };
    for ssrf in [None, Some(&policy)] {
        let err = build_transport_auth(
            Some(&auth_with_sigv4(imds_cfg())),
            &SecretFileSource::default(),
            ssrf,
            TransportAuthOptions {
                aws: AwsCredentialProviderOptions {
                    endpoints: AwsCredentialEndpoints {
                        imds: Some(format!("http://127.0.0.1:{port}")),
                        sts: None,
                    },
                    ..Default::default()
                },
                ..Default::default()
            },
        )
        .await
        .unwrap_err();
        assert!(
            matches!(
                err,
                TransportAuthError::Credentials(AwsCredentialError::MetadataNotAllowed)
            ),
            "{err}"
        );
    }
    server.abort();
    assert_eq!(hits.load(Ordering::SeqCst), 0);
}

#[tokio::test]
async fn imds_v2_flow_works_against_loopback_mock_when_explicitly_allowed() {
    let hits = Arc::new(AtomicUsize::new(0));
    let (port, seen, server) = spawn_mock(imds_responder(Arc::clone(&hits))).await;
    let policy = SsrfPolicy {
        allow_loopback: Some(vec![port]),
        allow_metadata: true,
        ..Default::default()
    };
    let redactor = Redactor::new();
    let auth = build_transport_auth(
        Some(&auth_with_sigv4(imds_cfg())),
        &SecretFileSource::default(),
        Some(&policy),
        TransportAuthOptions {
            aws: AwsCredentialProviderOptions {
                endpoints: AwsCredentialEndpoints {
                    imds: Some(format!("http://127.0.0.1:{port}")),
                    sts: None,
                },
                redactor: Some(redactor.clone()),
                ..Default::default()
            },
            ..Default::default()
        },
    )
    .await
    .unwrap();
    server.abort();
    let signer = auth.signer.as_ref().unwrap();
    let creds = signer.credentials().await.unwrap();
    assert_eq!(creds.access_key_id, "ASIAIMDS");
    assert_eq!(creds.session_token.as_deref(), Some("imds-token-not-real"));
    assert_eq!(signer.provider().fetch_count(), 1);
    let reqs = seen.lock().unwrap().clone();
    let methods: Vec<_> = reqs
        .iter()
        .map(|r| (r.method.as_str(), r.target.as_str()))
        .collect();
    assert_eq!(
        methods,
        vec![
            ("PUT", "/latest/api/token"),
            ("GET", "/latest/meta-data/iam/security-credentials/"),
            (
                "GET",
                "/latest/meta-data/iam/security-credentials/test-role"
            ),
        ]
    );
    assert_eq!(
        redactor.scrub_str("imds-secret-not-real imds-token-not-real"),
        "[REDACTED] [REDACTED]"
    );
}

/// Mock STS: each call returns a new access key (`ASIASTS<n>`) expiring at `expiry`.
fn sts_responder(calls: Arc<AtomicUsize>, expiry: &'static str) -> Responder {
    Arc::new(move |req| {
        let n = calls.fetch_add(1, Ordering::SeqCst) + 1;
        let body_str = String::from_utf8_lossy(&req.body);
        let ok = req.method == "POST"
            && !req.target.contains('?')
            && req.header("content-type")
                == Some("application/x-www-form-urlencoded; charset=utf-8")
            && body_str.contains("Action=AssumeRoleWithWebIdentity")
            && body_str.contains("RoleArn=arn%3Aaws%3Aiam%3A%3A123456789012%3Arole%2Ftest")
            && body_str.contains("WebIdentityToken=web-identity-token-not-real")
            && body_str.contains("Version=2011-06-15");
        if !ok {
            return (
                400,
                Vec::new(),
                b"<ErrorResponse><Error><Code>InvalidParameter</Code></Error></ErrorResponse>"
                    .to_vec(),
            );
        }
        let body = format!(
            "<AssumeRoleWithWebIdentityResponse><AssumeRoleWithWebIdentityResult><Credentials>\
             <AccessKeyId>ASIASTS{n}</AccessKeyId><SecretAccessKey>sts-secret-not-real-{n}</SecretAccessKey>\
             <SessionToken>sts-token-not-real-{n}</SessionToken><Expiration>{expiry}</Expiration>\
             </Credentials></AssumeRoleWithWebIdentityResult></AssumeRoleWithWebIdentityResponse>"
        );
        (200, Vec::new(), body.into_bytes())
    })
}

fn web_identity_setup(
    sts_port: u16,
    clock: Clock,
) -> (AuthConfig, SecretFileSource, TransportAuthOptions) {
    let cfg = AwsSigV4Config {
        region: "us-east-1".to_owned(),
        service: "execute-api".to_owned(),
        credentials: Some(AwsCredentialSource::WebIdentity),
        access_key_id: None,
        secret_access_key: None,
        session_token: None,
        role_arn: None,
        web_identity_token_file: None,
    };
    let files = SecretFileSource::preloaded(BTreeMap::from([(
        "/var/run/secrets/token".to_owned(),
        b"web-identity-token-not-real\n".to_vec(),
    )]));
    let env: EnvLookup = Arc::new(|n| match n {
        "AWS_ROLE_ARN" => Some("arn:aws:iam::123456789012:role/test".to_owned()),
        "AWS_WEB_IDENTITY_TOKEN_FILE" => Some("/var/run/secrets/token".to_owned()),
        "AWS_ROLE_SESSION_NAME" => Some("lb-test".to_owned()),
        _ => None,
    });
    let opts = TransportAuthOptions {
        aws: AwsCredentialProviderOptions {
            env,
            clock,
            endpoints: AwsCredentialEndpoints {
                imds: None,
                sts: Some(format!("http://127.0.0.1:{sts_port}/")),
            },
            ..Default::default()
        },
        ..Default::default()
    };
    (auth_with_sigv4(cfg), files, opts)
}

#[tokio::test]
async fn web_identity_flow_against_mock_sts() {
    let calls = Arc::new(AtomicUsize::new(0));
    let (port, seen, server) = spawn_mock(sts_responder(Arc::clone(&calls), FUTURE_EXPIRY)).await;
    let policy = SsrfPolicy {
        allow_loopback: Some(vec![port]),
        ..Default::default()
    };
    let clock: Clock = Arc::new(SystemTime::now);
    let (auth_cfg, files, opts) = web_identity_setup(port, clock);
    let auth = build_transport_auth(Some(&auth_cfg), &files, Some(&policy), opts)
        .await
        .unwrap();
    server.abort();
    let creds = auth.signer.as_ref().unwrap().credentials().await.unwrap();
    assert_eq!(creds.access_key_id, "ASIASTS1");
    assert_eq!(creds.session_token.as_deref(), Some("sts-token-not-real-1"));
    assert_eq!(calls.load(Ordering::SeqCst), 1);
    let req = seen.lock().unwrap()[0].clone();
    assert_eq!(req.method, "POST");
    assert!(!req.target.contains('?'), "{}", req.target);
    let body_str = String::from_utf8_lossy(&req.body);
    assert!(body_str.contains("RoleSessionName=lb-test"), "{body_str}");
}

#[tokio::test]
async fn credentials_refresh_within_five_minutes_of_expiry() {
    // Mock clock starts at 2030-01-01T00:00:00Z; credentials expire 30 minutes later.
    let t0 = parse_rfc3339("2030-01-01T00:00:00Z")
        .unwrap()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_secs();
    let now_secs = Arc::new(AtomicU64::new(t0));
    let clock_secs = Arc::clone(&now_secs);
    let clock: Clock =
        Arc::new(move || UNIX_EPOCH + Duration::from_secs(clock_secs.load(Ordering::SeqCst)));

    let calls = Arc::new(AtomicUsize::new(0));
    let (port, _seen, server) =
        spawn_mock(sts_responder(Arc::clone(&calls), "2030-01-01T00:30:00Z")).await;
    let policy = SsrfPolicy {
        allow_loopback: Some(vec![port]),
        ..Default::default()
    };
    let (auth_cfg, files, opts) = web_identity_setup(port, clock);
    let auth = build_transport_auth(Some(&auth_cfg), &files, Some(&policy), opts)
        .await
        .unwrap();
    let signer = auth.signer.as_ref().unwrap();
    assert_eq!(calls.load(Ordering::SeqCst), 1);

    // 24 minutes in: 6 minutes left -> cached.
    now_secs.store(t0 + 24 * 60, Ordering::SeqCst);
    assert_eq!(
        signer.credentials().await.unwrap().access_key_id,
        "ASIASTS1"
    );
    assert_eq!(calls.load(Ordering::SeqCst), 1);

    // 26 minutes in: 4 minutes left -> refreshed.
    now_secs.store(t0 + 26 * 60, Ordering::SeqCst);
    assert_eq!(
        signer.credentials().await.unwrap().access_key_id,
        "ASIASTS2"
    );
    assert_eq!(calls.load(Ordering::SeqCst), 2);
    assert_eq!(signer.provider().fetch_count(), 2);

    // STS down while the cached (refreshed) credentials are still unexpired -> keep them.
    server.abort();
    now_secs.store(t0 + 27 * 60, Ordering::SeqCst);
    assert_eq!(
        signer.credentials().await.unwrap().access_key_id,
        "ASIASTS2"
    );

    // Past expiry with STS down -> error, never stale credentials.
    now_secs.store(t0 + 31 * 60, Ordering::SeqCst);
    assert!(signer.credentials().await.is_err());
}

// ---------------------------------------------------------------------------
// mTLS client-certificate rotation
// ---------------------------------------------------------------------------

struct Pki {
    ca_pem: String,
    server_chain: Vec<CertificateDer<'static>>,
    server_key_pem: String,
    clients: Vec<(String, String, Vec<u8>)>, // (cert pem, key pem, leaf der)
}

fn pki() -> Pki {
    let ca_key = KeyPair::generate().unwrap();
    let mut ca_params = CertificateParams::new(Vec::new()).unwrap();
    ca_params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
    let ca = ca_params.self_signed(&ca_key).unwrap();
    let ca_issuer = rcgen::Issuer::new(ca_params, &ca_key);
    let server_key = KeyPair::generate().unwrap();
    let server = CertificateParams::new(vec!["localhost".to_owned()])
        .unwrap()
        .signed_by(&server_key, &ca_issuer)
        .unwrap();
    // Distinct CN lengths ensure rotated cert PEMs differ in byte length even when
    // overwritten within a single coarse filesystem mtime tick.
    let clients = ["client-a", "client-b-rotated"]
        .iter()
        .map(|cn| {
            let key = KeyPair::generate().unwrap();
            let mut params = CertificateParams::new(Vec::new()).unwrap();
            params.distinguished_name.push(DnType::CommonName, *cn);
            let cert = params.signed_by(&key, &ca_issuer).unwrap();
            (
                cert.pem(),
                key.serialize_pem(),
                cert.der().as_ref().to_vec(),
            )
        })
        .collect();
    Pki {
        ca_pem: ca.pem(),
        server_chain: vec![server.der().clone()],
        server_key_pem: server_key.serialize_pem(),
        clients,
    }
}

/// mTLS HTTP/1.1 keep-alive server answering every request with `A`, `B` or `?` depending on
/// the client leaf certificate presented on that connection. Returns (port, connections).
async fn spawn_mtls_server(pki: &Pki) -> (u16, Arc<AtomicUsize>, tokio::task::JoinHandle<()>) {
    install_rustls_ring_provider();
    let mut roots = RootCertStore::empty();
    for c in CertificateDer::pem_slice_iter(pki.ca_pem.as_bytes()) {
        roots.add(c.unwrap()).unwrap();
    }
    let verifier = WebPkiClientVerifier::builder_with_provider(
        Arc::new(roots),
        loadbench_core::transport::rustls_ring_provider(),
    )
    .build()
    .unwrap();
    let cfg =
        ServerConfig::builder_with_provider(loadbench_core::transport::rustls_ring_provider())
            .with_safe_default_protocol_versions()
            .expect("tls protocol versions")
            .with_client_cert_verifier(verifier)
            .with_single_cert(
                pki.server_chain.clone(),
                PrivateKeyDer::from_pem_slice(pki.server_key_pem.as_bytes()).unwrap(),
            )
            .unwrap();
    let acceptor = TlsAcceptor::from(Arc::new(cfg));
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let conns = Arc::new(AtomicUsize::new(0));
    let conns2 = Arc::clone(&conns);
    let leaf_a = pki.clients[0].2.clone();
    let leaf_b = pki.clients[1].2.clone();
    let handle = tokio::spawn(async move {
        while let Ok((tcp, _)) = listener.accept().await {
            let acceptor = acceptor.clone();
            let (leaf_a, leaf_b) = (leaf_a.clone(), leaf_b.clone());
            let conns = Arc::clone(&conns2);
            tokio::spawn(async move {
                let Ok(mut tls) = acceptor.accept(tcp).await else {
                    return;
                };
                conns.fetch_add(1, Ordering::SeqCst);
                let leaf = tls
                    .get_ref()
                    .1
                    .peer_certificates()
                    .and_then(|c| c.first())
                    .map(|c| c.as_ref().to_vec());
                let id = match leaf {
                    Some(l) if l == leaf_a => "A",
                    Some(l) if l == leaf_b => "B",
                    _ => "?",
                };
                while read_request(&mut tls).await.is_some() {
                    let resp = format!("HTTP/1.1 200 OK\r\nContent-Length: 1\r\n\r\n{id}");
                    if tls.write_all(resp.as_bytes()).await.is_err() {
                        return;
                    }
                    let _ = tls.flush().await;
                }
            });
        }
    });
    (port, conns, handle)
}

struct TempDir(std::path::PathBuf);

impl TempDir {
    fn new(tag: &str) -> Self {
        let n = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let p = std::env::temp_dir().join(format!("lb-mtls-{tag}-{}-{n}", std::process::id()));
        std::fs::create_dir_all(&p).unwrap();
        Self(p)
    }
    fn path(&self, name: &str) -> String {
        self.0.join(name).to_str().unwrap().to_owned()
    }
}

impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

async fn get_identity(pool: &TransportPool, port: u16, vu: u64) -> (String, bool) {
    let resp = pool
        .execute(
            vu,
            0,
            TransportRequest {
                method: Method::GET,
                uri: format!("https://localhost:{port}/who").parse().unwrap(),
                headers: HeaderMap::new(),
                body: RequestBody::Empty,
            },
            None,
        )
        .await
        .unwrap();
    (
        String::from_utf8(resp.body.to_vec()).unwrap(),
        resp.conn_reused,
    )
}

fn mtls_pool(pki: &Pki, auth: &TransportAuth) -> TransportPool {
    let config = TransportConfig {
        tls: TlsOptions {
            custom_ca_pem: Some(pki.ca_pem.clone().into_bytes()),
            client_cert_pem: None,
            client_key_pem: None,
            alpn_protocols: Some(vec![b"http/1.1".to_vec()]),
        },
        ..Default::default()
    };
    let pool = TransportPool::new(
        config,
        static_dns(&["localhost"]),
        ShutdownController::new(),
    )
    .unwrap();
    auth.apply(pool).unwrap()
}

async fn wait_for_generation(auth: &TransportAuth, generation: u64) {
    let cert = auth.client_cert.as_ref().unwrap();
    tokio::time::timeout(Duration::from_secs(10), async {
        while cert.generation() < generation {
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
    })
    .await
    .expect("rotation did not happen in time");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn mtls_rotation_presents_new_cert_on_new_connections_and_keeps_existing_ones() {
    let pki = pki();
    let (port, conns, server) = spawn_mtls_server(&pki).await;
    let dir = TempDir::new("rotate");
    let (cert_path, key_path) = (dir.path("client.pem"), dir.path("client.key"));
    std::fs::write(&cert_path, &pki.clients[0].0).unwrap();
    std::fs::write(&key_path, &pki.clients[0].1).unwrap();

    let auth_cfg = AuthConfig {
        mtls_client_rotation: Some(MtlsClientRotationConfig {
            client_cert: cert_path.clone(),
            client_key: key_path.clone(),
            refresh_interval: Some("50ms".to_owned()),
        }),
        ..Default::default()
    };
    let auth = build_transport_auth(
        Some(&auth_cfg),
        &SecretFileSource::filesystem(),
        None,
        TransportAuthOptions::default(),
    )
    .await
    .unwrap();
    assert_eq!(auth.tasks.len(), 1);
    let pool = mtls_pool(&pki, &auth);

    assert_eq!(get_identity(&pool, port, 0).await, ("A".to_owned(), false));

    // Rotate files to cert B; the mtime poller picks it up.
    std::fs::write(&cert_path, &pki.clients[1].0).unwrap();
    std::fs::write(&key_path, &pki.clients[1].1).unwrap();
    wait_for_generation(&auth, 1).await;

    // Existing keep-alive connection still works (and keeps its negotiated identity).
    assert_eq!(get_identity(&pool, port, 0).await, ("A".to_owned(), true));
    // New connection (different VU) presents B; no session resumption with the old identity.
    assert_eq!(get_identity(&pool, port, 1).await, ("B".to_owned(), false));
    assert_eq!(conns.load(Ordering::SeqCst), 2);

    // Invalid pair (cert A + key B): reload fails, B retained.
    let cert = Arc::clone(auth.client_cert.as_ref().unwrap());
    std::fs::write(&cert_path, &pki.clients[0].0).unwrap();
    let err = cert.reload().unwrap_err();
    assert!(err.to_string().contains("does not match"), "{err}");
    assert_eq!(cert.generation(), 1);
    assert_eq!(cert.current_leaf_der().unwrap(), pki.clients[1].2);
    assert_eq!(get_identity(&pool, port, 2).await, ("B".to_owned(), false));

    // Debug output never contains key material.
    let dbg = format!("{auth:?}");
    assert!(dbg.contains("[REDACTED]"), "{dbg}");
    assert!(!dbg.contains("PRIVATE KEY"), "{dbg}");

    auth.tasks.stop().await;
    server.abort();
}

#[cfg(unix)]
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn mtls_rotation_reloads_on_sighup() {
    let pki = pki();
    let dir = TempDir::new("sighup");
    let (cert_path, key_path) = (dir.path("client.pem"), dir.path("client.key"));
    std::fs::write(&cert_path, &pki.clients[0].0).unwrap();
    std::fs::write(&key_path, &pki.clients[0].1).unwrap();
    let auth_cfg = AuthConfig {
        mtls_client_rotation: Some(MtlsClientRotationConfig {
            client_cert: cert_path.clone(),
            client_key: key_path.clone(),
            // Long poll interval: only SIGHUP can trigger the reload within the test.
            refresh_interval: Some("1h".to_owned()),
        }),
        ..Default::default()
    };
    let auth = build_transport_auth(
        Some(&auth_cfg),
        &SecretFileSource::filesystem(),
        None,
        TransportAuthOptions::default(),
    )
    .await
    .unwrap();
    std::fs::write(&cert_path, &pki.clients[1].0).unwrap();
    std::fs::write(&key_path, &pki.clients[1].1).unwrap();
    let status = std::process::Command::new("kill")
        .args(["-HUP", &std::process::id().to_string()])
        .status()
        .unwrap();
    assert!(status.success());
    wait_for_generation(&auth, 1).await;
    assert_eq!(
        auth.client_cert
            .as_ref()
            .unwrap()
            .current_leaf_der()
            .unwrap(),
        pki.clients[1].2
    );
}

#[tokio::test]
async fn invalid_initial_pair_is_rejected() {
    let pki = pki();
    let dir = TempDir::new("invalid");
    let (cert_path, key_path) = (dir.path("client.pem"), dir.path("client.key"));
    std::fs::write(&cert_path, &pki.clients[0].0).unwrap();
    std::fs::write(&key_path, &pki.clients[1].1).unwrap();
    let auth_cfg = AuthConfig {
        mtls_client_rotation: Some(MtlsClientRotationConfig {
            client_cert: cert_path,
            client_key: key_path,
            refresh_interval: None,
        }),
        ..Default::default()
    };
    let err = build_transport_auth(
        Some(&auth_cfg),
        &SecretFileSource::filesystem(),
        None,
        TransportAuthOptions::default(),
    )
    .await
    .unwrap_err();
    assert!(matches!(err, TransportAuthError::ClientCert(_)), "{err}");
}

#[tokio::test]
async fn transport_auth_debug_is_redacted() {
    let auth = build_transport_auth(
        Some(&auth_with_sigv4(sigv4_cfg("s3"))),
        &SecretFileSource::default(),
        None,
        TransportAuthOptions::default(),
    )
    .await
    .unwrap();
    let dbg = format!("{auth:?}");
    assert!(dbg.contains("[REDACTED]"), "{dbg}");
    for secret in [SECRET_KEY, SESSION_TOKEN, ACCESS_KEY] {
        assert!(!dbg.contains(secret), "{secret} leaked: {dbg}");
    }
    let none = build_transport_auth(None, &SecretFileSource::default(), None, Default::default())
        .await
        .unwrap();
    assert!(none.is_empty());
    assert!(none.tasks.is_empty());
}

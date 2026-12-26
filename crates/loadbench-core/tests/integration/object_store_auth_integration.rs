//! Offline integration tests for authenticated object-store feeders (ADR-0015, #150 / #178):
//! S3 SigV4, GCS service-account bearer tokens, Azure Shared Key / SAS, redirect stripping and
//! re-signing, and secret-free error messages. Servers are loopback mocks (plain HTTP, or HTTPS
//! with an rcgen test CA for the GCS token endpoint, which must be `https`).

use std::collections::BTreeMap;
use std::sync::Arc;
use std::time::Duration;

use base64::Engine as _;
use base64::engine::general_purpose::STANDARD;
use loadbench_core::config::types::{
    FeederObjectStoreConfig, ObjectStoreCredentials, find_literal_object_store_secret,
};
use loadbench_core::config::{AwsCredentialSource, FeederConfig, FeederMode, OnExhausted};
use loadbench_core::engine::secret_files::SecretFileSource;
use loadbench_core::feeders::object_store::HttpRangeStore;
use loadbench_core::feeders::{Feeder, FeederError, FeederOptions, ObjectStoreAuthOptions};
use loadbench_core::safety::{Redactor, SsrfPolicy};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::net::TcpListener;

const ACCESS_KEY: &str = "AKIDEXAMPLE";
const SECRET_KEY: &str = "test-secret-not-real";
const SESSION_TOKEN: &str = "test-session-token-not-real";
/// `base64("test-key-not-real")`.
const AZ_KEY_B64: &str = "dGVzdC1rZXktbm90LXJlYWw=";
const SAS: &str = "sv=2021-08-06&sp=r&sig=test-sas-sig-not-real";
const GCS_TOKEN: &str = "ya29.test-token-not-real";

const DATA: &[u8] = b"id,name\n1,alice\n2,bob\n3,carol\n";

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
    fn path(&self) -> &str {
        self.target.split('?').next().unwrap_or_default()
    }
}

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

type Reply = (u16, Vec<(String, String)>, Vec<u8>);
type Responder = Arc<dyn Fn(&Captured) -> Reply + Send + Sync>;
type Seen = Arc<std::sync::Mutex<Vec<Captured>>>;

async fn spawn_mock(responder: Responder) -> (u16, Seen, tokio::task::JoinHandle<()>) {
    spawn_mock_with_tls(responder, None).await
}

async fn serve_one<S: AsyncRead + AsyncWrite + Unpin>(
    mut stream: S,
    seen: Seen,
    responder: Responder,
) {
    let Some(req) = read_request(&mut stream).await else {
        return;
    };
    let (status, headers, body) = responder(&req);
    let is_head = req.method == "HEAD";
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
    if !is_head {
        let _ = stream.write_all(&body).await;
    }
    let _ = stream.shutdown().await;
}

async fn spawn_mock_with_tls(
    responder: Responder,
    tls: Option<tokio_rustls::TlsAcceptor>,
) -> (u16, Seen, tokio::task::JoinHandle<()>) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let seen: Seen = Arc::new(std::sync::Mutex::new(Vec::new()));
    let seen2 = Arc::clone(&seen);
    let handle = tokio::spawn(async move {
        while let Ok((stream, _)) = listener.accept().await {
            let seen = Arc::clone(&seen2);
            let responder = Arc::clone(&responder);
            let tls = tls.clone();
            tokio::spawn(async move {
                match tls {
                    Some(acceptor) => {
                        if let Ok(s) = acceptor.accept(stream).await {
                            serve_one(s, seen, responder).await;
                        }
                    }
                    None => serve_one(stream, seen, responder).await,
                }
            });
        }
    });
    (port, seen, handle)
}

/// rcgen test CA PEM + a TLS acceptor for a `127.0.0.1` certificate signed by it.
fn test_tls() -> (Vec<u8>, tokio_rustls::TlsAcceptor) {
    let mut ca_params = rcgen::CertificateParams::default();
    ca_params.is_ca = rcgen::IsCa::Ca(rcgen::BasicConstraints::Unconstrained);
    let ca_key = rcgen::KeyPair::generate().unwrap();
    let ca_cert = ca_params.self_signed(&ca_key).unwrap();
    let ca_issuer = rcgen::Issuer::new(ca_params, &ca_key);
    let srv_params = rcgen::CertificateParams::new(vec!["127.0.0.1".to_string()]).unwrap();
    let srv_key = rcgen::KeyPair::generate().unwrap();
    let srv_cert = srv_params.signed_by(&srv_key, &ca_issuer).unwrap();
    let key = rustls_pki_types::PrivateKeyDer::Pkcs8(rustls_pki_types::PrivatePkcs8KeyDer::from(
        srv_key.serialize_der(),
    ));
    let mut cfg = rustls::ServerConfig::builder_with_provider(
        loadbench_core::transport::rustls_ring_provider(),
    )
    .with_safe_default_protocol_versions()
    .unwrap()
    .with_no_client_auth()
    .with_single_cert(vec![srv_cert.der().clone()], key)
    .unwrap();
    cfg.alpn_protocols = vec![b"http/1.1".to_vec()];
    (
        ca_cert.pem().into_bytes(),
        tokio_rustls::TlsAcceptor::from(Arc::new(cfg)),
    )
}

/// Serve `DATA` with `Range` support.
fn range_reply(req: &Captured) -> Reply {
    if let Some(range) = req.header("range").and_then(|r| r.strip_prefix("bytes=")) {
        let (a, b) = range.split_once('-').unwrap();
        let a: usize = a.parse().unwrap();
        let b: usize = b.parse::<usize>().unwrap().min(DATA.len() - 1);
        return (
            206,
            vec![(
                "content-range".into(),
                format!("bytes {a}-{b}/{}", DATA.len()),
            )],
            DATA[a..=b].to_vec(),
        );
    }
    (200, Vec::new(), DATA.to_vec())
}

fn policy(ports: &[u16], allow_hosts: &[&str]) -> SsrfPolicy {
    SsrfPolicy {
        allow_loopback: Some(ports.to_vec()),
        allow_hosts: allow_hosts.iter().map(|h| (*h).to_owned()).collect(),
        ..SsrfPolicy::default()
    }
}

fn s3_cfg(port: u16) -> FeederObjectStoreConfig {
    store_cfg(|o| {
        o.endpoint_url = Some(format!("http://127.0.0.1:{port}"));
        o.region = Some("us-west-2".into());
        o.credentials = Some(creds(|c| {
            c.source = Some(AwsCredentialSource::Static);
            c.access_key_id = Some(ACCESS_KEY.into());
            c.secret_access_key = Some(SECRET_KEY.into());
            c.session_token = Some(SESSION_TOKEN.into());
        }));
    })
}

fn az_cfg(port: u16, credentials: ObjectStoreCredentials) -> FeederObjectStoreConfig {
    store_cfg(|o| {
        o.endpoint_url = Some(format!("http://127.0.0.1:{port}/testaccount"));
        o.credentials = Some(credentials);
    })
}

fn creds(f: impl FnOnce(&mut ObjectStoreCredentials)) -> ObjectStoreCredentials {
    let mut c = ObjectStoreCredentials::default();
    f(&mut c);
    c
}

fn store_cfg(f: impl FnOnce(&mut FeederObjectStoreConfig)) -> FeederObjectStoreConfig {
    let mut o = FeederObjectStoreConfig::default();
    f(&mut o);
    o
}

fn opts(redactor: &Redactor) -> ObjectStoreAuthOptions {
    ObjectStoreAuthOptions {
        redactor: Some(redactor.clone()),
        ..Default::default()
    }
}

fn assert_no_secrets(msg: &str) {
    for secret in [
        SECRET_KEY,
        SESSION_TOKEN,
        AZ_KEY_B64,
        "test-sas-sig-not-real",
        GCS_TOKEN,
    ] {
        assert!(!msg.contains(secret), "secret leaked in: {msg}");
    }
}

// ---------------------------------------------------------------------------
// S3 SigV4
// ---------------------------------------------------------------------------

#[tokio::test]
async fn s3_range_get_is_sigv4_signed_with_s3_specifics() {
    let (port, seen, _h) = spawn_mock(Arc::new(range_reply)).await;
    let redactor = Redactor::new();
    let store = HttpRangeStore::with_object_store(
        "s3://my-bucket/dir/data file.csv",
        policy(&[port], &[]),
        Some(&s3_cfg(port)),
        &opts(&redactor),
    )
    .unwrap();
    assert!(store.is_authenticated());
    // Path-style is the default with endpoint_url; the key is single-encoded.
    assert_eq!(store.uri().path(), "/my-bucket/dir/data%20file.csv");

    let bytes = store.get_range(0, 7).await.unwrap();
    assert_eq!(&bytes[..], b"id,name");

    let reqs = seen.lock().unwrap().clone();
    assert_eq!(reqs.len(), 1);
    let req = &reqs[0];
    assert_eq!(req.method, "GET");
    let auth = req.header("authorization").expect("authorization");
    assert!(
        auth.starts_with(&format!("AWS4-HMAC-SHA256 Credential={ACCESS_KEY}/")),
        "{auth}"
    );
    assert!(auth.contains("/us-west-2/s3/aws4_request"), "{auth}");
    let signed = auth
        .split("SignedHeaders=")
        .nth(1)
        .unwrap()
        .split(',')
        .next()
        .unwrap();
    for h in [
        "host",
        "range",
        "x-amz-content-sha256",
        "x-amz-date",
        "x-amz-security-token",
    ] {
        assert!(
            signed.split(';').any(|s| s == h),
            "{h} not signed: {signed}"
        );
    }
    assert_eq!(req.header("x-amz-security-token"), Some(SESSION_TOKEN));
    // GET with an empty body: x-amz-content-sha256 is the empty-payload hash.
    assert_eq!(
        req.header("x-amz-content-sha256"),
        Some("e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855")
    );
    assert!(!auth.contains(SECRET_KEY));
}

#[tokio::test]
async fn s3_invalid_range_response_is_object_store_error_without_secrets() {
    let responder: Responder = Arc::new(|_req: &Captured| {
        (
            206,
            vec![(
                "content-range".into(),
                format!("bytes 0-9/100 {SECRET_KEY}"),
            )],
            b"0123456789".to_vec(),
        )
    });
    let (port, _seen, _h) = spawn_mock(responder).await;
    let redactor = Redactor::new();
    let store = HttpRangeStore::with_object_store(
        "s3://my-bucket/data.csv",
        policy(&[port], &[]),
        Some(&s3_cfg(port)),
        &opts(&redactor),
    )
    .unwrap();

    let err = store.get_range(10, 20).await.unwrap_err();
    assert!(matches!(err, FeederError::ObjectStore(_)), "{err:?}");
    let msg = err.to_string();
    assert!(msg.contains("invalid 206 response"), "{msg}");
    assert!(msg.contains("malformed Content-Range"), "{msg}");
    assert_no_secrets(&msg);
}

#[tokio::test]
async fn s3_virtual_hosted_addressing_when_path_style_false() {
    let mut cfg = s3_cfg(9);
    cfg.endpoint_url = Some("https://minio.example.test:9000".into());
    cfg.path_style = Some(false);
    let store = HttpRangeStore::with_object_store(
        "s3://bkt/k.csv",
        SsrfPolicy::default(),
        Some(&cfg),
        &ObjectStoreAuthOptions::default(),
    )
    .unwrap();
    assert_eq!(
        store.uri().to_string(),
        "https://bkt.minio.example.test:9000/k.csv"
    );

    let mut aws = s3_cfg(9);
    aws.endpoint_url = None;
    let store = HttpRangeStore::with_object_store(
        "s3://bkt/k.csv",
        SsrfPolicy::default(),
        Some(&aws),
        &ObjectStoreAuthOptions::default(),
    )
    .unwrap();
    assert_eq!(
        store.uri().to_string(),
        "https://bkt.s3.us-west-2.amazonaws.com/k.csv"
    );
}

#[tokio::test]
async fn s3_imds_requires_allow_metadata() {
    let cfg = store_cfg(|o| {
        o.credentials = Some(creds(|c| {
            c.source = Some(AwsCredentialSource::Imds);
        }));
    });
    let err = HttpRangeStore::with_object_store(
        "s3://bkt/k.csv",
        SsrfPolicy::default(),
        Some(&cfg),
        &ObjectStoreAuthOptions::default(),
    )
    .unwrap_err();
    assert!(err.to_string().contains("allow_metadata"), "{err}");
}

#[tokio::test]
async fn s3_same_origin_redirect_is_resigned_for_the_new_path() {
    let responder: Responder = Arc::new(|req: &Captured| {
        if req.path() == "/bkt/a.csv" {
            (
                307,
                vec![("location".into(), "/bkt/b.csv".into())],
                Vec::new(),
            )
        } else {
            range_reply(req)
        }
    });
    let (port, seen, _h) = spawn_mock(responder).await;
    let store = HttpRangeStore::with_object_store(
        "s3://bkt/a.csv",
        policy(&[port], &[]),
        Some(&s3_cfg(port)),
        &ObjectStoreAuthOptions::default(),
    )
    .unwrap();
    assert_eq!(&store.get_range(0, 2).await.unwrap()[..], b"id");
    let reqs = seen.lock().unwrap().clone();
    assert_eq!(reqs.len(), 2);
    let a1 = reqs[0].header("authorization").unwrap().to_owned();
    let a2 = reqs[1]
        .header("authorization")
        .expect("re-signed hop")
        .to_owned();
    assert_eq!(reqs[1].path(), "/bkt/b.csv");
    let sig = |a: &str| a.rsplit("Signature=").next().unwrap().to_owned();
    assert_ne!(sig(&a1), sig(&a2), "hop must be re-signed for the new path");
}

#[tokio::test]
async fn cross_origin_redirect_fails_closed_without_allow_hosts() {
    let (other_port, other_seen, _h2) = spawn_mock(Arc::new(range_reply)).await;
    let responder: Responder = Arc::new(move |_req: &Captured| {
        (
            302,
            vec![(
                "location".into(),
                format!("http://127.0.0.1:{other_port}/elsewhere.csv"),
            )],
            Vec::new(),
        )
    });
    let (port, _seen, _h) = spawn_mock(responder).await;
    let store = HttpRangeStore::with_object_store(
        "s3://bkt/a.csv",
        policy(&[port, other_port], &[]),
        Some(&s3_cfg(port)),
        &ObjectStoreAuthOptions::default(),
    )
    .unwrap();
    let err = store.get_range(0, 2).await.unwrap_err();
    assert!(matches!(err, FeederError::ObjectStore(_)), "{err:?}");
    assert!(err.to_string().contains("cross-origin redirect"), "{err}");
    assert_no_secrets(&err.to_string());
    assert!(other_seen.lock().unwrap().is_empty());
}

#[tokio::test]
async fn cross_origin_redirect_strips_credentials_when_allowed() {
    let (other_port, other_seen, _h2) = spawn_mock(Arc::new(range_reply)).await;
    let responder: Responder = Arc::new(move |_req: &Captured| {
        (
            302,
            vec![(
                "location".into(),
                format!("http://127.0.0.1:{other_port}/elsewhere.csv"),
            )],
            Vec::new(),
        )
    });
    let (port, _seen, _h) = spawn_mock(responder).await;
    let store = HttpRangeStore::with_object_store(
        "s3://bkt/a.csv",
        policy(&[port, other_port], &["127.0.0.1"]),
        Some(&s3_cfg(port)),
        &ObjectStoreAuthOptions::default(),
    )
    .unwrap();
    assert_eq!(&store.get_range(0, 2).await.unwrap()[..], b"id");
    let reqs = other_seen.lock().unwrap().clone();
    assert_eq!(reqs.len(), 1);
    for (name, _) in &reqs[0].headers {
        assert!(
            name != "authorization" && !name.starts_with("x-amz-"),
            "credential header {name} forwarded cross-origin"
        );
    }
    assert_eq!(reqs[0].header("range"), Some("bytes=0-1"));
}

// ---------------------------------------------------------------------------
// GCS
// ---------------------------------------------------------------------------

/// ring's public 2048-bit RSA test key (`ring/tests/rsa_test_private_key_2048.p8`).
const RING_TEST_RSA_PKCS8_B64: &str = concat!(
    "MIIEvgIBADANBgkqhkiG9w0BAQEFAASCBKgwggSkAgEAAoIBAQDIp4UApaJQ247T",
    "bIW43Pg8S+GVMRT6qsdhbg6iSSL6a3qwH4VYLIFcw73rXtRnYrxTasyqi3JwWwDO",
    "8xay7FCPuWlyQbnjQjhBnMz3M57riwYhR69PWTL2E9m8CucL9tVtRDLoPhN2dYdT",
    "G/qd1WUxdBJEvnXovJImufpEtLihATWNfou3XQxySk8R7Od3diY/rv55YS6x1xZG",
    "536JgoZr4UAOr8NYDTE5tBqqc4AYc3LyLjW9VbKISWFlyIHtFU1YESRcUtVswJ1J",
    "FtTypQvPWuCiY39M+mv52q/BE9uoODtt19pt2Nsi2FEKjTEVmDMIkJoaAzJReqVe",
    "iW4VQkmzAgMBAAECggEAI6TukZDa5rY6BwDOOGq4hi2Moy4W5fiUdpBQdS+80PNq",
    "1gKjc2hkipATGs67uKnnfoIIXXtsFt1zpU+1ho9IOF/dhXh7hw1qZO1v07IN1xXZ",
    "Puw3DkdwMBqSoT7mkE+G1mQ5DtyIJJD4OyFLQeJ4mXJfFGspEvD8nXiIJtBbw+3c",
    "MzbUJRYwTWfTxIHfkq7uuXUs1zn3hGm1Ku3WIQo/e3+y1eiecSTqJqrGGWLtZjB6",
    "689c59RI0leT6jM4tizOIQ3BkUXAetn/HRFbKZRcNFhh0e7+G6QIVTFX/wXHbLZs",
    "JWkPzHxNX2USoWqgpnmgiGZSGTbAt/CJ492NeX0K8QKBgQD4W6jcKVAjlu6SKrhV",
    "lhO8RdjYs4IC+Mi4/1eyhvCtgtPhrHxWb/5zHPrlYZrt3E5rdhvcshNkcOM9cS1M",
    "xwPCnJshs+eWnjXwkl+tWy3ceroc21xAhu9XHrPqNLuyX04YHV/B0Rg23aC+/C8a",
    "Qmikq30yeLxFpTiz0jQdSDgnFwKBgQDO1BfuiMQBoDRDYfUx3NfwJXcw5AX81U62",
    "5OU5aOZc5WBC3I/F4W5S5r3D3CbsiunD+JGxxEuR+xFjSinxQkT9hQ/Vjp5PX53w",
    "J1WmGQmM/VyBlSN6htfCR/Y8ra9nuUiV1qphlTrckdy1wY2VreK/RG3QZcFRlrlv",
    "+mFWGXaTxQKBgQC/yYCHq3uQUDChPU4mAYPyAvomtdBzXQ0cF0rwuVXIl9vpTNqj",
    "oU6cNEfntM0AW/1O7OEtN3LUQHyq6Ogzfwf/VBJUH2p6nGhJA6/Q3jV3Kmrod9kw",
    "l0LiQvpqpRhA8WoMIzrcIA0T6WgFtBbnr1rBtxAyVpwFKEa2TmAiMK/0NwKBgDW7",
    "gCQmP9W0Sx+eWVcE6symzxpSgwO2XubA/JQ3nnFP3fxA1NExybmb3Hz/utUFGcoh",
    "z6gBOSjJszC6Wb8l2kqKwRxYGuTAEIYNkgC+zG5mfBvmJPt2AKOmkmAdN06ZIjRb",
    "OpRzcoFPG6nUiPXz4M6T9nuHk/ugTri6sYLuxpGJAoGBALI0mlazlyncjdZYq8GN",
    "nN8HaQu6uMahky1cgJjnN5LSq8jC03gEhHwyPlFSmjKVXD0En2YyQC5dEZAtFde7",
    "6EJMAqtU3ZbEDADY/0H1ajcguEPUXBtey/xQ2y5tWgsXtaF0PeIfamGlgC2pAnH7",
    "2m5MbRKuM5IiUql/qXNlOreq",
);

fn rsa_pem() -> String {
    let der = STANDARD.decode(RING_TEST_RSA_PKCS8_B64).unwrap();
    let b64 = STANDARD.encode(der);
    let mut out = String::from("-----BEGIN PRIVATE KEY-----\n");
    for chunk in b64.as_bytes().chunks(64) {
        out.push_str(std::str::from_utf8(chunk).unwrap());
        out.push('\n');
    }
    out.push_str("-----END PRIVATE KEY-----\n");
    out
}

#[tokio::test]
async fn gs_service_account_token_is_exchanged_cached_and_sent_as_bearer() {
    let responder: Responder = Arc::new(|req: &Captured| {
        if req.path() == "/token" {
            let body = format!(r#"{{"access_token":"{GCS_TOKEN}","expires_in":3600}}"#);
            (200, Vec::new(), body.into_bytes())
        } else {
            range_reply(req)
        }
    });
    let (ca_pem, acceptor) = test_tls();
    let (port, seen, _h) = spawn_mock_with_tls(responder, Some(acceptor)).await;
    let sa = serde_json::json!({
        "type": "service_account",
        "client_email": "svc@demo.iam.gserviceaccount.com",
        "private_key_id": "kid-1",
        "private_key": rsa_pem(),
        "token_uri": format!("https://127.0.0.1:{port}/token"),
    });
    let mut files = BTreeMap::new();
    files.insert(
        "/jail/sa.json".to_string(),
        serde_json::to_vec(&sa).unwrap(),
    );
    let redactor = Redactor::new();
    let options = ObjectStoreAuthOptions {
        secret_files: SecretFileSource::preloaded(files),
        redactor: Some(redactor.clone()),
        custom_ca_pem: Some(ca_pem),
        ..Default::default()
    };
    let cfg = store_cfg(|o| {
        o.endpoint_url = Some(format!("https://127.0.0.1:{port}"));
        o.credentials_file = Some("/jail/sa.json".into());
    });
    let store = HttpRangeStore::with_object_store(
        "gs://bkt/obj.csv",
        policy(&[port], &[]),
        Some(&cfg),
        &options,
    )
    .unwrap();
    assert_eq!(&store.get_range(0, 2).await.unwrap()[..], b"id");
    assert_eq!(&store.get_range(3, 7).await.unwrap()[..], b"name");

    let reqs = seen.lock().unwrap().clone();
    let token_reqs: Vec<_> = reqs.iter().filter(|r| r.path() == "/token").collect();
    assert_eq!(token_reqs.len(), 1, "token must be cached");
    let form = String::from_utf8(token_reqs[0].body.clone()).unwrap();
    assert!(
        form.contains("grant_type=urn%3Aietf%3Aparams%3Aoauth%3Agrant-type%3Ajwt-bearer"),
        "{form}"
    );
    assert!(form.contains("assertion="), "{form}");
    let data_reqs: Vec<_> = reqs.iter().filter(|r| r.path() == "/bkt/obj.csv").collect();
    assert_eq!(data_reqs.len(), 2);
    for r in data_reqs {
        assert_eq!(
            r.header("authorization"),
            Some(format!("Bearer {GCS_TOKEN}").as_str())
        );
    }
    // The fetched token is tainted.
    assert!(!redactor.scrub_str(GCS_TOKEN).contains(GCS_TOKEN));
}

/// S3-5: a key file's `token_uri` must be `https`, must stay inside `safety.allow_hosts`, and
/// can never reach link-local / metadata addresses even when the base policy allows them.
#[tokio::test]
async fn gs_service_account_token_uri_cannot_widen_ssrf_policy() {
    let open = |token_uri: &str, base: SsrfPolicy| {
        let sa = serde_json::json!({
            "type": "service_account",
            "client_email": "svc@demo.iam.gserviceaccount.com",
            "private_key_id": "kid-1",
            "private_key": rsa_pem(),
            "token_uri": token_uri,
        });
        let mut files = BTreeMap::new();
        files.insert(
            "/jail/sa.json".to_string(),
            serde_json::to_vec(&sa).unwrap(),
        );
        let options = ObjectStoreAuthOptions {
            secret_files: SecretFileSource::preloaded(files),
            ..Default::default()
        };
        let cfg = store_cfg(|o| {
            o.endpoint_url = Some("https://storage.example.test".into());
            o.credentials_file = Some("/jail/sa.json".into());
        });
        HttpRangeStore::with_object_store("gs://bkt/obj.csv", base, Some(&cfg), &options)
    };
    let permissive = SsrfPolicy {
        allow_loopback: Some(Vec::new()),
        allow_metadata: true,
        allow_private_cidrs: true,
        ..SsrfPolicy::default()
    };
    for uri in [
        "http://127.0.0.1:9/token",
        "http://169.254.169.254/computeMetadata/v1/token",
    ] {
        let err = open(uri, permissive.clone()).unwrap_err().to_string();
        assert!(err.contains("must be an https URL"), "{uri}: {err}");
    }

    // https to a metadata IP: building succeeds, but the fetch is blocked by the SSRF policy
    // (metadata never allowed for token endpoints), so no bearer token is ever produced.
    let store = open("https://169.254.169.254/token", permissive.clone()).unwrap();
    let err = store.get_range(0, 2).await.unwrap_err().to_string();
    assert!(err.contains("SSRF policy blocked 169.254.169.254"), "{err}");

    // An operator allow-list is not widened by the key file.
    let restricted = SsrfPolicy {
        allow_hosts: vec!["storage.example.test".into()],
        ..SsrfPolicy::default()
    };
    let err = open("https://oauth2.evil.test/token", restricted)
        .unwrap_err()
        .to_string();
    assert!(err.contains("not in safety.allow_hosts"), "{err}");
}

#[tokio::test]
async fn gs_service_account_not_preloaded_fails_without_fs_read() {
    let options = ObjectStoreAuthOptions {
        secret_files: SecretFileSource::preloaded(BTreeMap::new()),
        ..Default::default()
    };
    let cfg = store_cfg(|o| {
        o.credentials_file = Some("/etc/passwd".into());
    });
    let err = HttpRangeStore::with_object_store(
        "gs://bkt/obj.csv",
        SsrfPolicy::default(),
        Some(&cfg),
        &options,
    )
    .unwrap_err();
    assert!(err.to_string().contains("not pre-loaded"), "{err}");
}

#[tokio::test]
async fn gcs_token_response_accepts_pq_sized_jwt_and_rejects_over_64kib() {
    let pq_token = format!(
        "eyJhbGciOiJNTC1EU0EtODcifQ.{}.{}",
        "c".repeat(4096),
        "d".repeat(8192)
    );
    let oversized_tok = format!("gcs-over-{}", "z".repeat(64 * 1024));
    let pq_body = format!(r#"{{"access_token":"{pq_token}","expires_in":3600}}"#);
    let oversized_body = format!(r#"{{"access_token":"{oversized_tok}","expires_in":3600}}"#);
    let pq_srv = pq_body.clone();
    let over_srv = oversized_body.clone();
    let responder: Responder = Arc::new(move |req: &Captured| {
        if req.path() == "/token-pq" {
            (200, Vec::new(), pq_srv.as_bytes().to_vec())
        } else if req.path() == "/token-over" {
            (200, Vec::new(), over_srv.as_bytes().to_vec())
        } else {
            range_reply(req)
        }
    });
    let (ca_pem, acceptor) = test_tls();
    let (port, seen, _h) = spawn_mock_with_tls(responder, Some(acceptor)).await;

    let open = |token_path: &str| {
        let sa = serde_json::json!({
            "type": "service_account",
            "client_email": "svc@demo.iam.gserviceaccount.com",
            "private_key_id": "kid-1",
            "private_key": rsa_pem(),
            "token_uri": format!("https://127.0.0.1:{port}{token_path}"),
        });
        let mut files = BTreeMap::new();
        files.insert(
            "/jail/sa.json".to_string(),
            serde_json::to_vec(&sa).unwrap(),
        );
        let redactor = Redactor::new();
        let options = ObjectStoreAuthOptions {
            secret_files: SecretFileSource::preloaded(files),
            redactor: Some(redactor.clone()),
            custom_ca_pem: Some(ca_pem.clone()),
            ..Default::default()
        };
        let cfg = store_cfg(|o| {
            o.endpoint_url = Some(format!("https://127.0.0.1:{port}"));
            o.credentials_file = Some("/jail/sa.json".into());
        });
        (
            HttpRangeStore::with_object_store(
                "gs://bkt/obj.csv",
                policy(&[port], &[]),
                Some(&cfg),
                &options,
            )
            .unwrap(),
            redactor,
        )
    };

    let (store_ok, redactor) = open("/token-pq");
    assert_eq!(&store_ok.get_range(0, 2).await.unwrap()[..], b"id");
    assert!(!redactor.scrub_str(&pq_token).contains(&pq_token));
    let reqs = seen.lock().unwrap().clone();
    let data_req = reqs.iter().find(|r| r.path() == "/bkt/obj.csv").unwrap();
    assert_eq!(
        data_req.header("authorization"),
        Some(format!("Bearer {pq_token}").as_str())
    );

    let (store_over, _redactor) = open("/token-over");
    let err = store_over.get_range(0, 2).await.unwrap_err().to_string();
    assert!(err.contains("exceeds maximum allowed size"), "{err}");
    assert!(!err.contains("gcs-over-"), "token leaked: {err}");
}

struct TempCredFile {
    path: std::path::PathBuf,
}

impl TempCredFile {
    fn new(contents: &[u8]) -> Self {
        static COUNTER: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
        let id = COUNTER.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        let path = std::env::temp_dir().join(format!(
            "loadbench-gcs-rot-{}-{id}.json",
            std::process::id()
        ));
        std::fs::write(&path, contents).expect("write temp SA json");
        Self { path }
    }

    fn overwrite(&self, contents: &[u8]) {
        std::fs::write(&self.path, contents).expect("overwrite temp SA json");
    }

    fn path_str(&self) -> String {
        self.path.to_string_lossy().into_owned()
    }
}

impl Drop for TempCredFile {
    fn drop(&mut self) {
        let _ = std::fs::remove_file(&self.path);
    }
}

fn rsa_pkcs1_pem() -> String {
    let pkcs8 = STANDARD.decode(RING_TEST_RSA_PKCS8_B64).unwrap();
    // PKCS#8 header for rsaEncryption is 26 bytes; remainder is PKCS#1 RSAPrivateKey DER.
    let b64 = STANDARD.encode(&pkcs8[26..]);
    let label = ["RSA", "PRIVATE", "KEY"].join(" ");
    let mut out = format!("-----BEGIN {label}-----\n");
    for chunk in b64.as_bytes().chunks(64) {
        out.push_str(std::str::from_utf8(chunk).unwrap());
        out.push('\n');
    }
    out.push_str(&format!("-----END {label}-----\n"));
    out
}

fn extract_assertion_from_form(body: &[u8]) -> String {
    let text = std::str::from_utf8(body).unwrap();
    url::form_urlencoded::parse(text.as_bytes())
        .find(|(k, _)| k == "assertion")
        .map(|(_, v)| v.into_owned())
        .expect("assertion form field")
}

#[tokio::test]
async fn gs_service_account_rotates_credentials_file_fails_closed_on_invalid_and_recovers() {
    use loadbench_core::safety::{JwtAlg, JwtSigningKey, decode_unverified_header, verify_jws};

    let counter = Arc::new(std::sync::atomic::AtomicUsize::new(0));
    let counter_srv = Arc::clone(&counter);
    let responder: Responder = Arc::new(move |req: &Captured| {
        if req.path() == "/token" {
            let n = counter_srv.fetch_add(1, std::sync::atomic::Ordering::SeqCst) + 1;
            let body = format!(r#"{{"access_token":"tok-rot-{n}","expires_in":1}}"#);
            (200, Vec::new(), body.into_bytes())
        } else {
            range_reply(req)
        }
    });
    let (ca_pem, acceptor) = test_tls();
    let (port, seen, _h) = spawn_mock_with_tls(responder, Some(acceptor)).await;
    let rsa_pub = JwtSigningKey::from_pem(rsa_pem().as_bytes(), JwtAlg::Rs256)
        .unwrap()
        .public_jwk(None);

    let sa_v1 = serde_json::json!({
        "type": "service_account",
        "client_email": "svc-v1@demo.iam.gserviceaccount.com",
        "private_key_id": "sa-key-1",
        "private_key": rsa_pem(),
        "token_uri": format!("https://127.0.0.1:{port}/token"),
    });
    let sa_v2 = serde_json::json!({
        "type": "service_account",
        "client_email": "svc-v2@demo.iam.gserviceaccount.com",
        "private_key_id": "sa-key-2",
        "private_key": rsa_pkcs1_pem(),
        "token_uri": format!("https://127.0.0.1:{port}/token"),
    });
    let sa_downgrade = serde_json::json!({
        "type": "service_account",
        "client_email": "svc-bad@demo.iam.gserviceaccount.com",
        "private_key_id": "sa-key-bad",
        "private_key": rsa_pem(),
        "token_uri": format!("http://127.0.0.1:{port}/token"),
    });
    let sa_v3 = serde_json::json!({
        "type": "service_account",
        "client_email": "svc-v3@demo.iam.gserviceaccount.com",
        "private_key_id": "sa-key-3",
        "private_key": rsa_pem(),
        "token_uri": format!("https://127.0.0.1:{port}/token"),
    });

    let cred_file = TempCredFile::new(&serde_json::to_vec(&sa_v1).unwrap());
    let redactor = Redactor::new();
    let options = ObjectStoreAuthOptions {
        secret_files: SecretFileSource::filesystem(),
        redactor: Some(redactor.clone()),
        custom_ca_pem: Some(ca_pem),
        ..Default::default()
    };
    let cfg = store_cfg(|o| {
        o.endpoint_url = Some(format!("https://127.0.0.1:{port}"));
        o.credentials_file = Some(cred_file.path_str());
    });
    let store = HttpRangeStore::with_object_store(
        "gs://bkt/obj.csv",
        policy(&[port], &[]),
        Some(&cfg),
        &options,
    )
    .unwrap();

    // Initial token uses sa-key-1 / svc-v1.
    assert_eq!(&store.get_range(0, 2).await.unwrap()[..], b"id");
    assert!(!redactor.scrub_str("tok-rot-1").contains("tok-rot-1"));

    // Rotate credentials file in place to PKCS#1 sa-key-2 / svc-v2.
    cred_file.overwrite(&serde_json::to_vec(&sa_v2).unwrap());
    tokio::time::sleep(Duration::from_millis(1100)).await;
    assert_eq!(&store.get_range(0, 2).await.unwrap()[..], b"id");
    assert!(!redactor.scrub_str("tok-rot-2").contains("tok-rot-2"));

    // Corrupt replacement fails closed without leaking marker or calling the token endpoint.
    let bad_marker = ["invalid", "secret", "marker-xyz"].join("-");
    cred_file.overwrite(format!("not-json {bad_marker}").as_bytes());
    tokio::time::sleep(Duration::from_millis(1100)).await;
    let err = store.get_range(0, 2).await.unwrap_err().to_string();
    assert!(!err.contains(&bad_marker), "marker leaked: {err}");
    assert_eq!(counter.load(std::sync::atomic::Ordering::SeqCst), 2);

    // Non-HTTPS token_uri downgrade on rotation fails closed after backoff #1 (250ms).
    tokio::time::sleep(Duration::from_millis(300)).await;
    cred_file.overwrite(&serde_json::to_vec(&sa_downgrade).unwrap());
    let err = store.get_range(0, 2).await.unwrap_err().to_string();
    assert!(err.contains("must be an https URL"), "{err}");
    assert_eq!(counter.load(std::sync::atomic::Ordering::SeqCst), 2);

    // Valid sa-key-3 recovers cleanly after backoff #2 (500ms).
    tokio::time::sleep(Duration::from_millis(600)).await;
    cred_file.overwrite(&serde_json::to_vec(&sa_v3).unwrap());
    assert_eq!(&store.get_range(0, 2).await.unwrap()[..], b"id");
    assert!(!redactor.scrub_str("tok-rot-3").contains("tok-rot-3"));

    let reqs = seen.lock().unwrap().clone();
    let token_reqs: Vec<_> = reqs.iter().filter(|r| r.path() == "/token").collect();
    assert_eq!(token_reqs.len(), 3);
    for (req, expected_kid, expected_iss) in [
        (
            token_reqs[0],
            "sa-key-1",
            "svc-v1@demo.iam.gserviceaccount.com",
        ),
        (
            token_reqs[1],
            "sa-key-2",
            "svc-v2@demo.iam.gserviceaccount.com",
        ),
        (
            token_reqs[2],
            "sa-key-3",
            "svc-v3@demo.iam.gserviceaccount.com",
        ),
    ] {
        let assertion = extract_assertion_from_form(&req.body);
        let header = decode_unverified_header(&assertion).unwrap();
        assert_eq!(header.kid.as_deref(), Some(expected_kid));
        let claims = verify_jws(&assertion, &rsa_pub).unwrap();
        assert_eq!(claims["iss"], expected_iss);
    }
}

// ---------------------------------------------------------------------------
// Azure
// ---------------------------------------------------------------------------

#[tokio::test]
async fn az_shared_key_signs_range_get() {
    let (port, seen, _h) = spawn_mock(Arc::new(range_reply)).await;
    let cfg = az_cfg(
        port,
        creds(|c| {
            c.account_key = Some(AZ_KEY_B64.into());
        }),
    );
    let store = HttpRangeStore::with_object_store(
        "az://testaccount/data/f.csv",
        policy(&[port], &[]),
        Some(&cfg),
        &ObjectStoreAuthOptions::default(),
    )
    .unwrap();
    assert_eq!(&store.get_range(0, 2).await.unwrap()[..], b"id");
    let reqs = seen.lock().unwrap().clone();
    assert_eq!(reqs[0].path(), "/testaccount/data/f.csv");
    let auth = reqs[0].header("authorization").unwrap();
    assert!(auth.starts_with("SharedKey testaccount:"), "{auth}");
    assert!(reqs[0].header("x-ms-date").is_some());
    assert!(reqs[0].header("x-ms-version").is_some());
    assert!(!auth.contains(AZ_KEY_B64));
}

#[tokio::test]
async fn az_sas_is_appended_and_scrubbed_from_errors() {
    let responder: Responder = Arc::new(|req: &Captured| {
        if req.target.contains("sig=") {
            (403, Vec::new(), Vec::new())
        } else {
            (400, Vec::new(), Vec::new())
        }
    });
    let (port, seen, _h) = spawn_mock(responder).await;
    let cfg = az_cfg(
        port,
        creds(|c| {
            c.sas_token = Some(format!("?{SAS}"));
        }),
    );
    let redactor = Redactor::new();
    let store = HttpRangeStore::with_object_store(
        "az://testaccount/data/f.csv",
        policy(&[port], &[]),
        Some(&cfg),
        &opts(&redactor),
    )
    .unwrap();
    let err = store.get_range(0, 2).await.unwrap_err();
    assert_no_secrets(&err.to_string());
    let reqs = seen.lock().unwrap().clone();
    assert!(reqs[0].target.ends_with(SAS), "{}", reqs[0].target);
    assert!(reqs[0].header("authorization").is_none());
    assert!(format!("{store:?}").contains("azure_sas"));
    assert_no_secrets(&format!("{store:?}"));

    // Transport failure (nothing listening) on an authenticated store is scrubbed too.
    drop(_h);
    let dead = HttpRangeStore::with_object_store(
        "az://testaccount/data/f.csv",
        policy(&[1], &[]),
        Some(&az_cfg(
            1,
            creds(|c| {
                c.sas_token = Some(SAS.into());
            }),
        )),
        &opts(&redactor),
    )
    .unwrap();
    let err = dead.get_range(0, 2).await.unwrap_err();
    assert!(matches!(err, FeederError::ObjectStore(_)), "{err:?}");
    assert_no_secrets(&err.to_string());
}

// ---------------------------------------------------------------------------
// Feeder end-to-end + config
// ---------------------------------------------------------------------------

#[tokio::test]
async fn feeder_opens_authenticated_s3_object_and_streams_rows() {
    let (port, seen, _h) = spawn_mock(Arc::new(range_reply)).await;
    let config = FeederConfig {
        path: "s3://bkt/users.csv".into(),
        mode: FeederMode::Shared,
        on_exhausted: OnExhausted::Stop,
        sensitive_columns: Vec::new(),
        object_store: Some(s3_cfg(port)),
    };
    let options = FeederOptions {
        ssrf_policy: Some(policy(&[port], &[])),
        ..FeederOptions::default()
    };
    let feeder = Feeder::open_with_options("users", config, options)
        .await
        .unwrap();
    let mut names = Vec::new();
    for _ in 0..3 {
        let row = feeder.next_row(0).await.unwrap();
        let loadbench_core::feeders::FeederOutcome::Row(row) = row else {
            panic!("expected a row");
        };
        names.push(row.get("name").unwrap().to_owned());
    }
    assert_eq!(names, ["alice", "bob", "carol"]);
    let reqs = seen.lock().unwrap().clone();
    assert!(!reqs.is_empty());
    assert!(
        reqs.iter().all(|r| r
            .header("authorization")
            .is_some_and(|a| a.starts_with("AWS4-HMAC-SHA256"))),
        "every feeder request must be signed"
    );
}

#[test]
fn object_store_config_validation_and_debug_redaction() {
    let cfg = s3_cfg(9000);
    assert!(cfg.validate_for_path("s3://b/k.csv", false).is_ok());
    let (field, msg) = cfg.validate_for_path("https://x/k.csv", false).unwrap_err();
    assert!(field.is_empty() && msg.contains("only valid"), "{msg}");
    let (field, _) = cfg.validate_for_path("az://a/c/b.csv", false).unwrap_err();
    assert_eq!(field, "/credentials/source");
    let both = store_cfg(|o| {
        o.credentials = Some(creds(|c| {
            c.account_key = Some("${K}".into());
            c.sas_token = Some("${S}".into());
        }));
    });
    assert!(both.validate_for_path("az://a/c/b.csv", false).is_err());

    let dbg = format!("{cfg:?}");
    assert!(dbg.contains("[REDACTED]"), "{dbg}");
    assert_no_secrets(&dbg);

    let raw = serde_json::json!({
        "feeders": {"u": {"path": "s3://b/k.csv", "object_store": {"credentials": {
            "source": "static",
            "access_key_id": "${AWS_ACCESS_KEY_ID}",
            "secret_access_key": "${AWS_SECRET_ACCESS_KEY}"
        }}}}
    });
    assert!(find_literal_object_store_secret(&raw).is_none());
    let literal = serde_json::json!({
        "feeders": {"u": {"path": "s3://b/k.csv", "object_store": {"credentials": {
            "secret_access_key": SECRET_KEY
        }}}}
    });
    let (ptr, msg) = find_literal_object_store_secret(&literal).unwrap();
    assert_eq!(ptr, "/feeders/u/object_store/credentials/secret_access_key");
    assert_no_secrets(&msg);
}

#[tokio::test]
async fn s3_sidecar_probe_surfaces_403_and_falls_back_on_404() {
    let responder: Responder = Arc::new(|req: &Captured| {
        if req.path() == "/bkt/forbidden.csv.idx" {
            return (403, Vec::new(), Vec::new());
        }
        if req.path().ends_with(".idx") {
            return (404, Vec::new(), Vec::new());
        }
        range_reply(req)
    });
    let (port, _seen, _h) = spawn_mock(responder).await;
    let redactor = Redactor::new();
    let options = FeederOptions {
        ssrf_policy: Some(policy(&[port], &[])),
        object_store_auth: opts(&redactor),
        ..FeederOptions::default()
    };

    // 403 on .idx probe surfaces FeederError::ObjectStore without falling back or leaking secrets.
    let err = Feeder::open_with_options(
        "s3_forbidden",
        FeederConfig {
            path: "s3://bkt/forbidden.csv".into(),
            mode: FeederMode::PerVu,
            on_exhausted: OnExhausted::Stop,
            sensitive_columns: Vec::new(),
            object_store: Some(s3_cfg(port)),
        },
        options.clone(),
    )
    .await
    .err()
    .expect("403 on s3 .idx probe must fail");
    assert!(matches!(err, FeederError::ObjectStore(_)), "{err:?}");
    assert!(err.to_string().contains("403"), "{err}");
    assert_no_secrets(&err.to_string());

    // 404 on .idx probe falls back cleanly to Range GET indexing.
    let feeder = Feeder::open_with_options(
        "s3_fallback",
        FeederConfig {
            path: "s3://bkt/users.csv".into(),
            mode: FeederMode::PerVu,
            on_exhausted: OnExhausted::Stop,
            sensitive_columns: Vec::new(),
            object_store: Some(s3_cfg(port)),
        },
        options,
    )
    .await
    .expect("404 on s3 .idx probe should fall back");
    assert_eq!(feeder.row_count(), Some(3));
}

#[tokio::test]
async fn azure_sas_redacts_case_insensitive_and_percent_decoded_sig() {
    let responder: Responder = Arc::new(range_reply);
    let (port, _seen, _h) = spawn_mock(responder).await;
    let redactor = Redactor::new();
    let options = opts(&redactor);
    let mut creds = ObjectStoreCredentials::default();
    creds.sas_token = Some("sv=2021-08-06&SIG=abc%2Bdef%2Fghi%3D".to_string());
    let mut cfg = FeederObjectStoreConfig::default();
    cfg.endpoint_url = Some(format!("http://127.0.0.1:{port}"));
    cfg.credentials = Some(creds);
    let _ = HttpRangeStore::with_object_store(
        "az://acct/container/data.csv",
        policy(&[port], &[]),
        Some(&cfg),
        &options,
    )
    .expect("azure sas store");
    let scrubbed = redactor.scrub_str("err enc=abc%2Bdef%2Fghi%3D dec=abc+def/ghi= keep=ok");
    assert!(!scrubbed.contains("abc%2Bdef%2Fghi%3D"), "{scrubbed}");
    assert!(!scrubbed.contains("abc+def/ghi="), "{scrubbed}");
    assert!(scrubbed.contains("keep=ok"), "{scrubbed}");
}

//! M9 (#146) end-to-end token lifecycle tests against an in-process mock OAuth2 token endpoint.
//!
//! Covers `oauth2_client_credentials` (post + basic client auth, `expires_in`-driven refresh),
//! `jwt_assertion` as an RFC 7523 jwt-bearer grant and as a self-signed bearer, and the
//! error path for a rejecting token endpoint. No network access: loopback only.

use std::collections::{BTreeMap, HashMap};
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use arc_swap::ArcSwap;
use base64::Engine as _;
use loadbench_core::config::{
    AuthConfig, AwsCredentialSource, AwsSigV4Config, JwtAssertionConfig, OAuth2ClientAuthMethod,
    OAuth2ClientCredentialsConfig,
};
use loadbench_core::engine::lifecycle::{LifecycleError, SharedVars};
use loadbench_core::engine::secret_files::SecretFileSource;
use loadbench_core::engine::start_auth_refresh;
use loadbench_core::feeders::TemplateContext;
use loadbench_core::safety::SsrfPolicy;
use loadbench_core::safety::{
    JwkSet, JwksCache, JwtAlg, JwtSigningKey, MAX_JWT_BYTES, Redactor, verify_jws,
};
use loadbench_core::transport::{
    DnsMode, DnsResolver, PoolMode, ShutdownController, TlsOptions, TransportAuthOptions,
    TransportConfig, TransportPool, TransportTimeouts, build_transport_auth,
};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;

/// Fake client secret: obviously not a real credential.
const CLIENT_SECRET: &str = "test-secret-not-real";
const CLIENT_ID: &str = "loadbench-test-client";

#[derive(Debug, Clone)]
struct SeenRequest {
    method: String,
    path: String,
    headers: HashMap<String, String>,
    body: String,
}

/// Behaviour of the mock token endpoint.
#[derive(Clone, Copy)]
enum Mode {
    /// 200 with `access_token = tok-<n>` and `expires_in = 1`.
    Issue,
    /// 401 with an OAuth2 error body that echoes a secret-looking value.
    Reject,
    /// 307 Temporary Redirect to `http://127.0.0.1:<port>/oauth/token`.
    Redirect(u16),
}

struct MockTokenServer {
    addr: SocketAddr,
    seen: Arc<Mutex<Vec<SeenRequest>>>,
    handle: tokio::task::JoinHandle<()>,
}

impl Drop for MockTokenServer {
    fn drop(&mut self) {
        self.handle.abort();
    }
}

async fn spawn_token_server(mode: Mode) -> MockTokenServer {
    let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
    let addr = listener.local_addr().unwrap();
    let seen: Arc<Mutex<Vec<SeenRequest>>> = Arc::default();
    let seen_srv = Arc::clone(&seen);
    let handle = tokio::spawn(async move {
        loop {
            let Ok((mut sock, _)) = listener.accept().await else {
                return;
            };
            let seen = Arc::clone(&seen_srv);
            tokio::spawn(async move {
                // Serve keep-alive requests on this connection until the client closes it.
                let mut buf = Vec::new();
                loop {
                    let Some(req) = read_request(&mut sock, &mut buf).await else {
                        return;
                    };
                    let n = {
                        let mut g = seen.lock().unwrap();
                        g.push(req);
                        g.len()
                    };
                    let mut extra = String::new();
                    let (status, body) = match mode {
                        Mode::Issue => (
                            "200 OK",
                            format!(
                                r#"{{"access_token":"tok-{n}-opaque","token_type":"Bearer","expires_in":1}}"#
                            ),
                        ),
                        Mode::Reject => (
                            "401 Unauthorized",
                            format!(
                                r#"{{"error":"invalid_client","error_description":"bad secret {CLIENT_SECRET}"}}"#
                            ),
                        ),
                        Mode::Redirect(port) => {
                            extra = format!("location: http://127.0.0.1:{port}/oauth/token\r\n");
                            ("307 Temporary Redirect", String::new())
                        }
                    };
                    let resp = format!(
                        "HTTP/1.1 {status}\r\ncontent-type: application/json\r\n{extra}content-length: {}\r\n\r\n{body}",
                        body.len()
                    );
                    if sock.write_all(resp.as_bytes()).await.is_err() {
                        return;
                    }
                }
            });
        }
    });
    MockTokenServer { addr, seen, handle }
}

/// Minimal HTTP/1.1 request reader (Content-Length bodies only).
async fn read_request(sock: &mut tokio::net::TcpStream, buf: &mut Vec<u8>) -> Option<SeenRequest> {
    let mut chunk = [0_u8; 4096];
    let header_end = loop {
        if let Some(pos) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
            break pos;
        }
        let n = sock.read(&mut chunk).await.ok()?;
        if n == 0 {
            return None;
        }
        buf.extend_from_slice(&chunk[..n]);
    };
    let head = String::from_utf8(buf[..header_end].to_vec()).ok()?;
    let mut lines = head.split("\r\n");
    let mut start = lines.next()?.split(' ');
    let method = start.next()?.to_string();
    let path = start.next()?.to_string();
    let mut headers = HashMap::new();
    for line in lines {
        if let Some((k, v)) = line.split_once(':') {
            headers.insert(k.trim().to_ascii_lowercase(), v.trim().to_string());
        }
    }
    let len: usize = headers
        .get("content-length")
        .and_then(|v| v.parse().ok())
        .unwrap_or(0);
    let body_start = header_end + 4;
    while buf.len() < body_start + len {
        let n = sock.read(&mut chunk).await.ok()?;
        if n == 0 {
            return None;
        }
        buf.extend_from_slice(&chunk[..n]);
    }
    let body = String::from_utf8(buf[body_start..body_start + len].to_vec()).ok()?;
    buf.drain(..body_start + len);
    Some(SeenRequest {
        method,
        path,
        headers,
        body,
    })
}

fn pool() -> Arc<TransportPool> {
    Arc::new(raw_pool())
}

fn raw_pool() -> TransportPool {
    let dns = Arc::new(DnsResolver::with_static_records(
        DnsMode::Cache,
        HashMap::new(),
    ));
    let cfg = TransportConfig {
        pool_mode: PoolMode::PerVu,
        timeouts: TransportTimeouts::default(),
        local_ips: vec![IpAddr::V4(Ipv4Addr::LOCALHOST)],
        tls: TlsOptions::default(),
    };
    TransportPool::new(cfg, dns, ShutdownController::new()).unwrap()
}

/// A pool carrying an AWS SigV4 request signer (official public AWS example credentials),
/// as the runner builds when `auth.aws_sigv4` is combined with a token strategy.
async fn sigv4_signed_pool() -> Arc<TransportPool> {
    let auth = AuthConfig {
        aws_sigv4: Some(AwsSigV4Config {
            region: "us-east-1".to_string(),
            service: "execute-api".to_string(),
            credentials: Some(AwsCredentialSource::Static),
            access_key_id: Some("AKIDEXAMPLE".to_string()),
            secret_access_key: Some("wJalrXUtnFEMI/K7MDENG+bPxRfiCYEXAMPLEKEY".to_string()),
            session_token: Some("test-session-token-not-real".to_string()),
            role_arn: None,
            web_identity_token_file: None,
        }),
        ..AuthConfig::default()
    };
    let transport_auth = build_transport_auth(
        Some(&auth),
        &SecretFileSource::preloaded(BTreeMap::new()),
        None,
        TransportAuthOptions::default(),
    )
    .await
    .expect("static sigv4 transport auth");
    let pool = transport_auth.apply(raw_pool()).unwrap();
    assert!(
        pool.request_signer().is_some(),
        "pool must carry the signer"
    );
    Arc::new(pool)
}

fn assert_not_sigv4_signed(req: &SeenRequest) {
    let amz: Vec<&String> = req
        .headers
        .keys()
        .filter(|k| k.starts_with("x-amz-"))
        .collect();
    assert!(
        amz.is_empty(),
        "token request carried SigV4 headers: {amz:?}"
    );
    if let Some(auth) = req.headers.get("authorization") {
        assert!(
            !auth.starts_with("AWS4-HMAC-SHA256"),
            "token request was SigV4-signed: {auth}"
        );
    }
}

fn shared_vars() -> SharedVars {
    Arc::new(ArcSwap::from_pointee(TemplateContext::new()))
}

fn form(body: &str) -> BTreeMap<String, String> {
    url::form_urlencoded::parse(body.as_bytes())
        .map(|(k, v)| (k.into_owned(), v.into_owned()))
        .collect()
}

fn oauth2_auth(server: &MockTokenServer, method: OAuth2ClientAuthMethod) -> AuthConfig {
    AuthConfig {
        oauth2_client_credentials: Some(OAuth2ClientCredentialsConfig {
            token_url: format!("http://127.0.0.1:{}/oauth/token", server.addr.port()),
            client_id: CLIENT_ID.to_string(),
            client_secret: CLIENT_SECRET.to_string(),
            scope: Some("loadbench.read".to_string()),
            audience: None,
            auth_method: Some(method),
            token_var: None,
        }),
        ..AuthConfig::default()
    }
}

/// Wait (bounded) until `shared_vars[var]` differs from `previous`.
async fn wait_for_new_token(vars: &SharedVars, var: &str, previous: &str) -> String {
    let deadline = tokio::time::Instant::now() + Duration::from_secs(10);
    loop {
        if let Some(v) = vars.load().get(var)
            && v != previous
        {
            return v.to_string();
        }
        assert!(
            tokio::time::Instant::now() < deadline,
            "token `{var}` was not refreshed within 10s"
        );
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
}

#[tokio::test]
async fn oauth2_client_secret_post_publishes_taints_and_refreshes() {
    let server = spawn_token_server(Mode::Issue).await;
    let vars = shared_vars();
    let redactor = Redactor::new();
    let auth = oauth2_auth(&server, OAuth2ClientAuthMethod::ClientSecretPost);

    let refresher = start_auth_refresh(
        &auth,
        "http://127.0.0.1",
        pool(),
        None,
        Arc::clone(&vars),
        redactor.clone(),
        &SecretFileSource::preloaded(BTreeMap::new()),
    )
    .await
    .expect("initial token acquisition");

    // Initial token is available synchronously, before any load phase would start.
    let first = vars.load().get("access_token").map(str::to_string);
    assert_eq!(first.as_deref(), Some("tok-1-opaque"));
    assert!(redactor.is_globally_tainted("tok-1-opaque"));
    // The header-secret taint also covers the `Bearer <token>` variant, so the whole value goes.
    assert_eq!(
        redactor.scrub_str("Authorization: Bearer tok-1-opaque"),
        "Authorization: [REDACTED]"
    );
    assert_eq!(redactor.scrub_str("t=tok-1-opaque"), "t=[REDACTED]");

    {
        let seen = server.seen.lock().unwrap();
        let req = &seen[0];
        assert_eq!(req.method, "POST");
        assert_eq!(req.path, "/oauth/token");
        assert_eq!(
            req.headers.get("content-type").map(String::as_str),
            Some("application/x-www-form-urlencoded")
        );
        assert!(!req.headers.contains_key("authorization"));
        let f = form(&req.body);
        assert_eq!(
            f.get("grant_type").map(String::as_str),
            Some("client_credentials")
        );
        assert_eq!(f.get("client_id").map(String::as_str), Some(CLIENT_ID));
        assert_eq!(
            f.get("client_secret").map(String::as_str),
            Some(CLIENT_SECRET)
        );
        assert_eq!(f.get("scope").map(String::as_str), Some("loadbench.read"));
    }

    // expires_in = 1 -> refresh after max(0.8s, 1s); the background task re-acquires.
    let second = wait_for_new_token(&vars, "access_token", "tok-1-opaque").await;
    assert!(second.starts_with("tok-") && second.ends_with("-opaque"));
    assert!(redactor.is_globally_tainted(&second));

    refresher.stop().await;
    let count_after_stop = server.seen.lock().unwrap().len();
    tokio::time::sleep(Duration::from_millis(1500)).await;
    assert_eq!(
        server.seen.lock().unwrap().len(),
        count_after_stop,
        "no token requests after stop()"
    );
}

#[tokio::test]
async fn oauth2_client_secret_basic_uses_authorization_header() {
    let server = spawn_token_server(Mode::Issue).await;
    let vars = shared_vars();
    let mut auth = oauth2_auth(&server, OAuth2ClientAuthMethod::ClientSecretBasic);
    if let Some(cfg) = auth.oauth2_client_credentials.as_mut() {
        cfg.token_var = Some("svc_token".to_string());
    }

    let refresher = start_auth_refresh(
        &auth,
        "http://127.0.0.1",
        pool(),
        None,
        Arc::clone(&vars),
        Redactor::new(),
        &SecretFileSource::preloaded(BTreeMap::new()),
    )
    .await
    .expect("initial token acquisition");

    assert_eq!(vars.load().get("svc_token"), Some("tok-1-opaque"));
    assert_eq!(vars.load().get("access_token"), None);

    {
        let seen = server.seen.lock().unwrap();
        let req = &seen[0];
        let expected = format!(
            "Basic {}",
            base64::engine::general_purpose::STANDARD
                .encode(format!("{CLIENT_ID}:{CLIENT_SECRET}"))
        );
        assert_eq!(req.headers.get("authorization"), Some(&expected));
        let f = form(&req.body);
        assert_eq!(
            f.get("grant_type").map(String::as_str),
            Some("client_credentials")
        );
        assert!(
            !f.contains_key("client_secret"),
            "secret must not be in the body"
        );
    }
    refresher.stop().await;
}

#[tokio::test]
async fn oauth2_rejecting_endpoint_fails_start_without_leaking_secret() {
    let server = spawn_token_server(Mode::Reject).await;
    let vars = shared_vars();
    let auth = oauth2_auth(&server, OAuth2ClientAuthMethod::ClientSecretPost);

    let err = start_auth_refresh(
        &auth,
        "http://127.0.0.1",
        pool(),
        None,
        Arc::clone(&vars),
        Redactor::new(),
        &SecretFileSource::preloaded(BTreeMap::new()),
    )
    .await
    .err()
    .expect("401 from token endpoint must fail start_auth_refresh");

    assert!(
        matches!(err, LifecycleError::HttpStatus { status: 401, .. }),
        "unexpected error: {err:?}"
    );
    let rendered = format!("{err} {err:?}");
    assert!(
        !rendered.contains(CLIENT_SECRET),
        "error leaked secret: {rendered}"
    );
    assert_eq!(vars.load().get("access_token"), None);
}

fn ec_key_pem() -> String {
    rcgen::KeyPair::generate_for(&rcgen::PKCS_ECDSA_P256_SHA256)
        .unwrap()
        .serialize_pem()
}

fn jwt_auth(token_url: Option<String>) -> AuthConfig {
    AuthConfig {
        jwt_assertion: Some(JwtAssertionConfig {
            private_key_path: "/keys/assertion.pem".to_string(),
            alg: "ES256".to_string(),
            kid: Some("test-kid-1".to_string()),
            issuer: "loadbench-test-issuer".to_string(),
            subject: Some("loadbench-test-subject".to_string()),
            audience: "https://idp.loadbench.test/token".to_string(),
            ttl: Some("2m".to_string()),
            token_url,
            scope: Some("api.read".to_string()),
            token_var: None,
        }),
        ..AuthConfig::default()
    }
}

fn preloaded_key(pem: &str) -> SecretFileSource {
    let mut files = BTreeMap::new();
    files.insert("/keys/assertion.pem".to_string(), pem.as_bytes().to_vec());
    SecretFileSource::preloaded(files)
}

fn assert_assertion_claims(claims: &serde_json::Value) {
    assert_eq!(claims["iss"], "loadbench-test-issuer");
    assert_eq!(claims["sub"], "loadbench-test-subject");
    assert_eq!(claims["aud"], "https://idp.loadbench.test/token");
    let iat = claims["iat"].as_u64().expect("iat");
    let exp = claims["exp"].as_u64().expect("exp");
    assert_eq!(exp - iat, 120, "ttl 2m");
    assert!(
        claims["jti"].as_str().is_some_and(|j| j.len() >= 16),
        "random jti present"
    );
}

#[tokio::test]
async fn jwt_assertion_bearer_grant_posts_verifiable_assertion() {
    let server = spawn_token_server(Mode::Issue).await;
    let pem = ec_key_pem();
    let public = JwtSigningKey::from_pem(pem.as_bytes(), JwtAlg::Es256)
        .unwrap()
        .public_jwk(Some("test-kid-1"));
    let vars = shared_vars();
    let auth = jwt_auth(Some(format!(
        "http://127.0.0.1:{}/oauth/token",
        server.addr.port()
    )));

    let refresher = start_auth_refresh(
        &auth,
        "http://127.0.0.1",
        pool(),
        None,
        Arc::clone(&vars),
        Redactor::new(),
        &preloaded_key(&pem),
    )
    .await
    .expect("initial jwt-bearer exchange");

    assert_eq!(vars.load().get("access_token"), Some("tok-1-opaque"));
    let seen = server.seen.lock().unwrap().clone();
    let f = form(&seen[0].body);
    assert_eq!(
        f.get("grant_type").map(String::as_str),
        Some("urn:ietf:params:oauth:grant-type:jwt-bearer")
    );
    assert_eq!(f.get("scope").map(String::as_str), Some("api.read"));
    let assertion = f.get("assertion").expect("assertion form field");
    let claims = verify_jws(assertion, &public).expect("assertion verifies with public key");
    assert_assertion_claims(&claims);
    refresher.stop().await;
}

#[tokio::test]
async fn jwt_assertion_without_token_url_publishes_self_signed_bearer() {
    let pem = ec_key_pem();
    let public = JwtSigningKey::from_pem(pem.as_bytes(), JwtAlg::Es256)
        .unwrap()
        .public_jwk(Some("test-kid-1"));
    let vars = shared_vars();
    let redactor = Redactor::new();

    let refresher = start_auth_refresh(
        &jwt_auth(None),
        "http://127.0.0.1",
        pool(),
        None,
        Arc::clone(&vars),
        redactor.clone(),
        &preloaded_key(&pem),
    )
    .await
    .expect("self-signed jwt");

    let token = vars
        .load()
        .get("access_token")
        .map(str::to_string)
        .expect("self-signed token published");
    let claims = verify_jws(&token, &public).expect("self-signed JWT verifies");
    assert_assertion_claims(&claims);
    assert!(redactor.is_globally_tainted(&token));
    refresher.stop().await;
}

#[tokio::test]
async fn jwt_assertion_missing_preloaded_key_is_auth_error() {
    let err = start_auth_refresh(
        &jwt_auth(None),
        "http://127.0.0.1",
        pool(),
        None,
        shared_vars(),
        Redactor::new(),
        &SecretFileSource::preloaded(BTreeMap::new()),
    )
    .await
    .err()
    .expect("missing key must fail");
    assert!(
        matches!(err, LifecycleError::Auth { ref strategy, .. } if strategy == "jwt_assertion"),
        "unexpected error: {err:?}"
    );
}

/// S1-1: token endpoint calls must never be SigV4-signed, even when the runner pool carries a
/// signer for `auth.aws_sigv4` (Basic client auth must survive, AWS key id / session token must
/// never reach the IdP).
#[tokio::test]
async fn oauth2_token_request_through_sigv4_pool_is_not_signed() {
    let server = spawn_token_server(Mode::Issue).await;
    let vars = shared_vars();
    let auth = oauth2_auth(&server, OAuth2ClientAuthMethod::ClientSecretBasic);

    let refresher = start_auth_refresh(
        &auth,
        "http://127.0.0.1",
        sigv4_signed_pool().await,
        None,
        Arc::clone(&vars),
        Redactor::new(),
        &SecretFileSource::preloaded(BTreeMap::new()),
    )
    .await
    .expect("initial token acquisition");
    assert_eq!(vars.load().get("access_token"), Some("tok-1-opaque"));

    {
        let seen = server.seen.lock().unwrap();
        let req = &seen[0];
        let expected = format!(
            "Basic {}",
            base64::engine::general_purpose::STANDARD
                .encode(format!("{CLIENT_ID}:{CLIENT_SECRET}"))
        );
        assert_eq!(req.headers.get("authorization"), Some(&expected));
        assert_not_sigv4_signed(req);
        assert!(
            !req.headers
                .values()
                .any(|v| v.contains("AKIDEXAMPLE") || v.contains("test-session-token-not-real")),
            "AWS credentials leaked to the token endpoint"
        );
    }
    refresher.stop().await;
}

/// S1-1: the RFC 7523 jwt-bearer exchange is a token request too and must not be signed.
#[tokio::test]
async fn jwt_bearer_token_request_through_sigv4_pool_is_not_signed() {
    let server = spawn_token_server(Mode::Issue).await;
    let pem = ec_key_pem();
    let vars = shared_vars();
    let auth = jwt_auth(Some(format!(
        "http://127.0.0.1:{}/oauth/token",
        server.addr.port()
    )));

    let refresher = start_auth_refresh(
        &auth,
        "http://127.0.0.1",
        sigv4_signed_pool().await,
        None,
        Arc::clone(&vars),
        Redactor::new(),
        &preloaded_key(&pem),
    )
    .await
    .expect("initial jwt-bearer exchange");
    assert_eq!(vars.load().get("access_token"), Some("tok-1-opaque"));
    {
        let seen = server.seen.lock().unwrap();
        assert!(!seen[0].headers.contains_key("authorization"));
        assert_not_sigv4_signed(&seen[0]);
    }
    refresher.stop().await;
}

/// S1-2: a token endpoint answering 307/308 must not have the secret form body replayed to the
/// redirect target (even when the SSRF policy would allow following it); start fails instead.
#[tokio::test]
async fn oauth2_token_redirect_is_not_followed() {
    let target = spawn_token_server(Mode::Issue).await;
    let server = spawn_token_server(Mode::Redirect(target.addr.port())).await;
    let vars = shared_vars();
    let auth = oauth2_auth(&server, OAuth2ClientAuthMethod::ClientSecretPost);
    let policy = SsrfPolicy {
        allow_loopback: Some(Vec::new()),
        ..SsrfPolicy::default()
    };
    assert!(policy.max_redirects > 0, "policy would otherwise follow");

    let err = start_auth_refresh(
        &auth,
        "http://127.0.0.1",
        pool(),
        Some(policy),
        Arc::clone(&vars),
        Redactor::new(),
        &SecretFileSource::preloaded(BTreeMap::new()),
    )
    .await
    .err()
    .expect("a redirecting token endpoint must fail start_auth_refresh");

    assert!(
        matches!(err, LifecycleError::HttpStatus { status: 307, .. }),
        "unexpected error: {err:?}"
    );
    assert_eq!(server.seen.lock().unwrap().len(), 1);
    assert!(
        target.seen.lock().unwrap().is_empty(),
        "redirect target received the token request"
    );
    assert_eq!(vars.load().get("access_token"), None);
}

#[tokio::test]
async fn jwt_assertion_oversized_claims_rejected_before_publishing() {
    let secret_marker = ["synthetic", "oversized", "claim"].join("-");
    let pem = ec_key_pem();
    let mut auth = jwt_auth(None);
    if let Some(cfg) = auth.jwt_assertion.as_mut() {
        cfg.issuer = format!("{secret_marker}-{}", "a".repeat(MAX_JWT_BYTES));
    }
    let vars = shared_vars();
    let err = start_auth_refresh(
        &auth,
        "http://127.0.0.1",
        pool(),
        None,
        Arc::clone(&vars),
        Redactor::new(),
        &preloaded_key(&pem),
    )
    .await
    .err()
    .expect("oversized JWT assertion must fail");
    let msg = err.to_string();
    assert!(
        matches!(err, LifecycleError::Auth { ref strategy, .. } if strategy == "jwt_assertion"),
        "unexpected error: {err:?}"
    );
    assert!(msg.contains(&MAX_JWT_BYTES.to_string()), "{msg}");
    assert!(!msg.contains(&secret_marker), "claim leaked: {msg}");
    assert_eq!(vars.load().get("access_token"), None);
}

#[tokio::test]
async fn oauth2_token_response_accepts_pq_sized_jwt_and_rejects_over_256kib() {
    let pq_token = format!(
        "eyJhbGciOiJNTC1EU0EtODcifQ.{}.{}",
        "c".repeat(4096),
        "d".repeat(8192)
    );
    assert!(pq_token.len() > 12 * 1024);
    let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
    let addr = listener.local_addr().unwrap();
    let pq_body =
        format!(r#"{{"access_token":"{pq_token}","token_type":"Bearer","expires_in":60}}"#);
    let oversized_tok = format!("tok-over-{}", "z".repeat(256 * 1024));
    let oversized_body =
        format!(r#"{{"access_token":"{oversized_tok}","token_type":"Bearer","expires_in":60}}"#);
    let pq_body_srv = pq_body.clone();
    let oversized_body_srv = oversized_body.clone();
    let srv = tokio::spawn(async move {
        loop {
            let Ok((mut sock, _)) = listener.accept().await else {
                return;
            };
            let pq_body = pq_body_srv.clone();
            let oversized_body = oversized_body_srv.clone();
            tokio::spawn(async move {
                let mut buf = Vec::new();
                let Some(req) = read_request(&mut sock, &mut buf).await else {
                    return;
                };
                let body = if req.path == "/pq" {
                    &pq_body
                } else {
                    &oversized_body
                };
                let resp = format!(
                    "HTTP/1.1 200 OK\r\ncontent-type: application/json\r\ncontent-length: {}\r\n\r\n{body}",
                    body.len()
                );
                let _ = sock.write_all(resp.as_bytes()).await;
            });
        }
    });

    let make_auth = |path: &str| AuthConfig {
        oauth2_client_credentials: Some(OAuth2ClientCredentialsConfig {
            token_url: format!("http://127.0.0.1:{}{path}", addr.port()),
            client_id: CLIENT_ID.to_string(),
            client_secret: CLIENT_SECRET.to_string(),
            scope: None,
            audience: None,
            auth_method: Some(OAuth2ClientAuthMethod::ClientSecretPost),
            token_var: None,
        }),
        ..AuthConfig::default()
    };

    let vars = shared_vars();
    let redactor = Redactor::new();
    let refresher = start_auth_refresh(
        &make_auth("/pq"),
        "http://127.0.0.1",
        pool(),
        None,
        Arc::clone(&vars),
        redactor.clone(),
        &SecretFileSource::preloaded(BTreeMap::new()),
    )
    .await
    .expect("PQ-sized OAuth token accepted");
    assert_eq!(vars.load().get("access_token"), Some(pq_token.as_str()));
    assert!(redactor.is_globally_tainted(&pq_token));
    refresher.stop().await;

    let vars_over = shared_vars();
    let err = start_auth_refresh(
        &make_auth("/oversized"),
        "http://127.0.0.1",
        pool(),
        None,
        Arc::clone(&vars_over),
        Redactor::new(),
        &SecretFileSource::preloaded(BTreeMap::new()),
    )
    .await
    .err()
    .expect("oversized OAuth response must fail");
    let msg = err.to_string();
    assert!(msg.contains("256 KiB"), "{msg}");
    assert!(!msg.contains("tok-over-"), "token leaked: {msg}");
    assert_eq!(vars_over.load().get("access_token"), None);
    srv.abort();
}

struct TempSecretFile {
    path: std::path::PathBuf,
}

impl TempSecretFile {
    fn new(tag: &str, contents: &[u8]) -> Self {
        static COUNTER: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
        let id = COUNTER.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        let path = std::env::temp_dir().join(format!(
            "loadbench-jwt-rot-{tag}-{}-{id}.pem",
            std::process::id()
        ));
        std::fs::write(&path, contents).expect("write temp key");
        Self { path }
    }

    fn overwrite(&self, contents: &[u8]) {
        std::fs::write(&self.path, contents).expect("overwrite temp key");
    }

    fn path_str(&self) -> String {
        self.path.to_string_lossy().into_owned()
    }
}

impl Drop for TempSecretFile {
    fn drop(&mut self) {
        let _ = std::fs::remove_file(&self.path);
    }
}

async fn wait_for_token_change(vars: &SharedVars, previous: &str) -> String {
    let deadline = tokio::time::Instant::now() + Duration::from_secs(6);
    loop {
        if let Some(cur) = vars.load().get("access_token")
            && cur != previous
        {
            return cur.to_string();
        }
        assert!(
            tokio::time::Instant::now() < deadline,
            "timed out waiting for rotated JWT token"
        );
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
}

#[tokio::test]
async fn jwt_assertion_rotates_key_in_place_across_overlapping_keys_and_recovers_from_invalid_replacement()
 {
    let pem_v1 = ec_key_pem();
    let pem_v2 = ec_key_pem();
    let pem_v3 = ec_key_pem();
    let pub_v1 = JwtSigningKey::from_pem(pem_v1.as_bytes(), JwtAlg::Es256)
        .unwrap()
        .public_jwk(None);
    let pub_v2 = JwtSigningKey::from_pem(pem_v2.as_bytes(), JwtAlg::Es256)
        .unwrap()
        .public_jwk(None);
    let pub_v3 = JwtSigningKey::from_pem(pem_v3.as_bytes(), JwtAlg::Es256)
        .unwrap()
        .public_jwk(None);

    let key_file = TempSecretFile::new("self-signed", pem_v1.as_bytes());
    let auth = AuthConfig {
        refresh_interval: Some("1s".to_string()),
        jwt_assertion: Some(JwtAssertionConfig {
            private_key_path: key_file.path_str(),
            alg: "ES256".to_string(),
            kid: None,
            issuer: "loadbench-test-issuer".to_string(),
            subject: Some("loadbench-test-subject".to_string()),
            audience: "https://idp.loadbench.test/token".to_string(),
            ttl: Some("1s".to_string()),
            token_url: None,
            scope: Some("api.read".to_string()),
            token_var: None,
        }),
        ..AuthConfig::default()
    };
    let vars = shared_vars();
    let redactor = Redactor::new();
    let refresher = start_auth_refresh(
        &auth,
        "http://127.0.0.1",
        pool(),
        None,
        Arc::clone(&vars),
        redactor.clone(),
        &SecretFileSource::filesystem(),
    )
    .await
    .expect("initial self-signed assertion");

    let tok_v1 = vars
        .load()
        .get("access_token")
        .map(str::to_string)
        .expect("tok_v1 published");
    assert!(verify_jws(&tok_v1, &pub_v1).is_ok());
    assert!(verify_jws(&tok_v1, &pub_v2).is_err());
    assert!(redactor.is_globally_tainted(&tok_v1));

    // Overlapping JWKS verifies both old and new tokens during key transition.
    let overlap_jwks = serde_json::to_vec(&JwkSet {
        keys: vec![pub_v1.clone(), pub_v2.clone()],
    })
    .unwrap();
    let jwks_cache = JwksCache::default();
    assert!(
        jwks_cache
            .verify(&tok_v1, || std::future::ready(Ok(overlap_jwks.clone())))
            .await
            .is_ok()
    );

    // Rotate in place to v2.
    key_file.overwrite(pem_v2.as_bytes());
    let tok_v2 = wait_for_token_change(&vars, &tok_v1).await;
    assert!(verify_jws(&tok_v2, &pub_v2).is_ok());
    assert!(verify_jws(&tok_v2, &pub_v1).is_err());
    assert!(redactor.is_globally_tainted(&tok_v2));
    assert!(
        jwks_cache
            .verify(&tok_v2, || std::future::ready(Ok(overlap_jwks.clone())))
            .await
            .is_ok()
    );

    // Invalid replacement fails closed and leaves last valid token intact.
    let bad_marker = ["synthetic", "corrupt", "pem"].join("-");
    key_file.overwrite(format!("not a pem {bad_marker}").as_bytes());
    tokio::time::sleep(Duration::from_millis(1250)).await;
    let during_bad = vars
        .load()
        .get("access_token")
        .map(str::to_string)
        .expect("previous token retained");
    assert_eq!(during_bad, tok_v2);
    assert!(!during_bad.contains(&bad_marker));

    // Recover with valid v3 key.
    key_file.overwrite(pem_v3.as_bytes());
    let tok_v3 = wait_for_token_change(&vars, &tok_v2).await;
    assert!(verify_jws(&tok_v3, &pub_v3).is_ok());
    assert!(verify_jws(&tok_v3, &pub_v2).is_err());
    refresher.stop().await;
}

#[tokio::test]
async fn jwt_assertion_bearer_grant_rotates_key_across_token_exchange() {
    let server = spawn_token_server(Mode::Issue).await;
    let pem_v1 = ec_key_pem();
    let pem_v2 = ec_key_pem();
    let pub_v1 = JwtSigningKey::from_pem(pem_v1.as_bytes(), JwtAlg::Es256)
        .unwrap()
        .public_jwk(Some("rot-kid"));
    let pub_v2 = JwtSigningKey::from_pem(pem_v2.as_bytes(), JwtAlg::Es256)
        .unwrap()
        .public_jwk(Some("rot-kid"));

    let key_file = TempSecretFile::new("bearer-grant", pem_v1.as_bytes());
    let auth = AuthConfig {
        jwt_assertion: Some(JwtAssertionConfig {
            private_key_path: key_file.path_str(),
            alg: "ES256".to_string(),
            kid: Some("rot-kid".to_string()),
            issuer: "loadbench-test-issuer".to_string(),
            subject: Some("loadbench-test-subject".to_string()),
            audience: "https://idp.loadbench.test/token".to_string(),
            ttl: Some("2m".to_string()),
            token_url: Some(format!(
                "http://127.0.0.1:{}/oauth/token",
                server.addr.port()
            )),
            scope: Some("api.read".to_string()),
            token_var: None,
        }),
        ..AuthConfig::default()
    };
    let vars = shared_vars();
    let refresher = start_auth_refresh(
        &auth,
        "http://127.0.0.1",
        pool(),
        None,
        Arc::clone(&vars),
        Redactor::new(),
        &SecretFileSource::filesystem(),
    )
    .await
    .expect("initial jwt-bearer exchange");

    let first_assertion = {
        let seen = server.seen.lock().unwrap();
        form(&seen[0].body)
            .get("assertion")
            .cloned()
            .expect("first assertion")
    };
    assert!(verify_jws(&first_assertion, &pub_v1).is_ok());

    key_file.overwrite(pem_v2.as_bytes());
    let deadline = tokio::time::Instant::now() + Duration::from_secs(6);
    loop {
        let rotated = {
            let seen = server.seen.lock().unwrap();
            seen.iter().skip(1).any(|req| {
                form(&req.body)
                    .get("assertion")
                    .is_some_and(|a| verify_jws(a, &pub_v2).is_ok())
            })
        };
        if rotated {
            break;
        }
        assert!(
            tokio::time::Instant::now() < deadline,
            "timed out waiting for rotated bearer-grant assertion"
        );
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    refresher.stop().await;
}

#[tokio::test]
async fn oauth2_basic_and_jwt_assertion_taint_transformed_secrets_and_scrub_invalid_uri() {
    let server = spawn_token_server(Mode::Issue).await;
    let redactor = Redactor::new();
    let vars = shared_vars();
    let auth = oauth2_auth(&server, OAuth2ClientAuthMethod::ClientSecretBasic);
    let refresher = start_auth_refresh(
        &auth,
        "http://127.0.0.1",
        pool(),
        None,
        Arc::clone(&vars),
        redactor.clone(),
        &SecretFileSource::filesystem(),
    )
    .await
    .expect("oauth2 basic refresh");
    let expected_basic = format!(
        "Basic {}",
        base64::engine::general_purpose::STANDARD.encode(format!("{CLIENT_ID}:{CLIENT_SECRET}"))
    );
    let scrubbed = redactor.scrub_str(&format!("leaked {expected_basic} ok-marker"));
    assert!(!scrubbed.contains(&expected_basic), "{scrubbed}");
    assert!(scrubbed.contains("ok-marker"), "{scrubbed}");
    refresher.stop().await;

    let jwt_server = spawn_token_server(Mode::Issue).await;
    let pem = ec_key_pem();
    let key_file = TempSecretFile::new("taint-jwt", pem.as_bytes());
    let jwt_redactor = Redactor::new();
    let jwt_auth = AuthConfig {
        jwt_assertion: Some(JwtAssertionConfig {
            private_key_path: key_file.path_str(),
            alg: "ES256".to_string(),
            kid: Some("taint-kid".to_string()),
            issuer: "loadbench-test-issuer".to_string(),
            subject: Some("loadbench-test-subject".to_string()),
            audience: "https://idp.loadbench.test/token".to_string(),
            ttl: Some("2m".to_string()),
            token_url: Some(format!(
                "http://127.0.0.1:{}/oauth/token",
                jwt_server.addr.port()
            )),
            scope: None,
            token_var: None,
        }),
        ..AuthConfig::default()
    };
    let jwt_refresher = start_auth_refresh(
        &jwt_auth,
        "http://127.0.0.1",
        pool(),
        None,
        shared_vars(),
        jwt_redactor.clone(),
        &SecretFileSource::filesystem(),
    )
    .await
    .expect("jwt bearer exchange");
    let assertion = {
        let seen = jwt_server.seen.lock().unwrap();
        form(&seen[0].body)
            .get("assertion")
            .cloned()
            .expect("assertion sent")
    };
    let scrubbed_jwt = jwt_redactor.scrub_str(&format!("echo {assertion} keep-marker"));
    assert!(!scrubbed_jwt.contains(&assertion), "{scrubbed_jwt}");
    assert!(scrubbed_jwt.contains("keep-marker"), "{scrubbed_jwt}");
    jwt_refresher.stop().await;

    let bad_auth = AuthConfig {
        oauth2_client_credentials: Some(OAuth2ClientCredentialsConfig {
            token_url: "http://user:synthetic-auth-pw@bad host/token?api_key=synthetic-auth-key"
                .to_string(),
            client_id: CLIENT_ID.to_string(),
            client_secret: CLIENT_SECRET.to_string(),
            scope: None,
            audience: None,
            auth_method: None,
            token_var: None,
        }),
        ..AuthConfig::default()
    };
    let err = start_auth_refresh(
        &bad_auth,
        "http://127.0.0.1",
        pool(),
        None,
        shared_vars(),
        Redactor::new(),
        &SecretFileSource::filesystem(),
    )
    .await
    .err()
    .expect("invalid token_url must fail");
    assert!(matches!(err, LifecycleError::InvalidUri { .. }), "{err:?}");
    let msg = err.to_string();
    assert!(!msg.contains("synthetic-auth-pw"), "{msg}");
    assert!(!msg.contains("synthetic-auth-key"), "{msg}");

    let step = loadbench_core::config::StepConfig {
        get: Some("/bad path?api_key=synthetic-render-key".to_string()),
        ..Default::default()
    };
    let compiled = loadbench_core::engine::lifecycle::CompiledStep::compile(&step, 0, "/steps/0")
        .expect("compile step");
    let render_err = compiled
        .render_request(
            "http://user:synthetic-render-pw@example.com",
            &TemplateContext::new(),
        )
        .unwrap_err();
    assert!(
        matches!(render_err, LifecycleError::InvalidUri { .. }),
        "{render_err:?}"
    );
    let rmsg = render_err.to_string();
    assert!(!rmsg.contains("synthetic-render-pw"), "{rmsg}");
    assert!(!rmsg.contains("synthetic-render-key"), "{rmsg}");
}

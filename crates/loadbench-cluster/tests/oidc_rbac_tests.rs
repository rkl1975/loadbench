//! M9 #148: OIDC/JWKS bearer RBAC on `ClusterService` control RPCs.
//!
//! A local loopback JWKS HTTP server is fetched through `OidcVerifier::for_idp`
//! (`TransportPool` + `ssrf_policy_for_idp`). Covers the viewer/operator/admin 401/403 matrix,
//! expired / tampered / `alg: none` / `HS256` / wrong-audience / role-less tokens, operator
//! mTLS as `admin`, worker certificates never authorizing control RPCs, worker RPCs unchanged,
//! redirect refusal, and JWKS caching.

use std::net::SocketAddr;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use loadbench_cluster::grpc::{
    CoordinatorState, CoordinatorTlsConfig, connect_coordinator_client, spawn_coordinator_server,
};
use loadbench_cluster::pb::cluster_service_client::ClusterServiceClient;
use loadbench_cluster::pb::{
    ObserveClusterRequest, PauseRequest, RegisterWorkerRequest, ResumeRequest, ScaleRateRequest,
    StopRequest,
};
use loadbench_cluster::{EndpointSecurityConfig, OidcVerifier};
use loadbench_core::safety::{
    CidrPermissions, JwkSet, JwtAlg, JwtSigningKey, OidcConfig, OperatorPolicy, sign_jwt,
};
use serde_json::{Value, json};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;
use tokio::sync::watch;
use tonic::Code;
use tonic::transport::{Certificate, Channel, ClientTlsConfig, Endpoint};

const AUD: &str = "loadbench-cluster";

// ---------------------------------------------------------------------------------------------
// Local IdP fixture
// ---------------------------------------------------------------------------------------------

fn b64url(data: &[u8]) -> String {
    const ALPHABET: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";
    let mut out = String::with_capacity(data.len().div_ceil(3) * 4);
    for chunk in data.chunks(3) {
        let b = [
            chunk[0],
            chunk.get(1).copied().unwrap_or(0),
            chunk.get(2).copied().unwrap_or(0),
        ];
        let n = (u32::from(b[0]) << 16) | (u32::from(b[1]) << 8) | u32::from(b[2]);
        let chars = chunk.len() + 1;
        for i in 0..chars {
            out.push(ALPHABET[((n >> (18 - 6 * i)) & 0x3f) as usize] as char);
        }
    }
    out
}

/// Serve `response` (a full raw HTTP/1.1 response) to every connection; count requests.
async fn spawn_raw_http_server(response: Vec<u8>) -> (SocketAddr, Arc<AtomicUsize>) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let hits = Arc::new(AtomicUsize::new(0));
    let counter = Arc::clone(&hits);
    let response = Arc::new(response);
    tokio::spawn(async move {
        while let Ok((mut sock, _)) = listener.accept().await {
            let counter = Arc::clone(&counter);
            let response = Arc::clone(&response);
            tokio::spawn(async move {
                let mut buf = Vec::new();
                let mut chunk = [0u8; 1024];
                loop {
                    match sock.read(&mut chunk).await {
                        Ok(0) | Err(_) => return,
                        Ok(n) => buf.extend_from_slice(&chunk[..n]),
                    }
                    if buf.windows(4).any(|w| w == b"\r\n\r\n") {
                        break;
                    }
                }
                counter.fetch_add(1, Ordering::SeqCst);
                let _ = sock.write_all(&response).await;
                let _ = sock.shutdown().await;
            });
        }
    });
    (addr, hits)
}

fn http_response(status: &str, extra_headers: &str, body: &[u8]) -> Vec<u8> {
    let mut out = format!(
        "HTTP/1.1 {status}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n{extra_headers}\r\n",
        body.len()
    )
    .into_bytes();
    out.extend_from_slice(body);
    out
}

fn loopback_policy(port: u16) -> OperatorPolicy {
    OperatorPolicy {
        cidrs: CidrPermissions {
            allow_loopback: true,
            allow_loopback_ports: vec![port],
            ..CidrPermissions::default()
        },
        ..OperatorPolicy::default()
    }
}

struct Idp {
    key: JwtSigningKey,
    issuer: String,
    jwks_hits: Arc<AtomicUsize>,
    verifier: Arc<OidcVerifier>,
}

impl Idp {
    async fn start() -> Self {
        let kp = rcgen::KeyPair::generate_for(&rcgen::PKCS_ED25519).unwrap();
        let key = JwtSigningKey::from_pem(kp.serialize_pem().as_bytes(), JwtAlg::EdDsa).unwrap();
        let jwks = serde_json::to_vec(&JwkSet {
            keys: vec![key.public_jwk(Some("k1"))],
        })
        .unwrap();
        let (addr, jwks_hits) = spawn_raw_http_server(http_response("200 OK", "", &jwks)).await;
        let issuer = format!("http://127.0.0.1:{}", addr.port());
        let cfg = OidcConfig::new(issuer.clone(), format!("{issuer}/jwks.json"), AUD);
        let verifier = Arc::new(OidcVerifier::for_idp(cfg, &loopback_policy(addr.port())).unwrap());
        Self {
            key,
            issuer,
            jwks_hits,
            verifier,
        }
    }

    fn claims(&self, roles: Value) -> Value {
        let now = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_secs();
        json!({
            "iss": self.issuer,
            "aud": AUD,
            "sub": "alice",
            "iat": now,
            "exp": now + 300,
            "roles": roles,
        })
    }

    fn token(&self, roles: Value) -> String {
        sign_jwt(Some("k1"), &self.claims(roles), &self.key).unwrap()
    }

    fn token_with(&self, patch: Value) -> String {
        let mut claims = self.claims(json!(["viewer"]));
        for (k, v) in patch.as_object().unwrap() {
            claims[k] = v.clone();
        }
        sign_jwt(Some("k1"), &claims, &self.key).unwrap()
    }

    /// Every token that must be rejected with `UNAUTHENTICATED`.
    fn bad_tokens(&self) -> Vec<(&'static str, String)> {
        let admin = self.token(json!(["admin"]));
        let mut parts = admin.split('.');
        let (h, _, s) = (
            parts.next().unwrap(),
            parts.next().unwrap(),
            parts.next().unwrap(),
        );
        let mut forged = self.claims(json!(["admin"]));
        forged["sub"] = json!("mallory");
        let tampered = format!("{h}.{}.{s}", b64url(&serde_json::to_vec(&forged).unwrap()));
        let payload = b64url(&serde_json::to_vec(&self.claims(json!(["admin"]))).unwrap());
        let none = format!(
            "{}.{payload}.",
            b64url(br#"{"alg":"none","typ":"JWT","kid":"k1"}"#)
        );
        let hs_header = b64url(br#"{"alg":"HS256","typ":"JWT","kid":"k1"}"#);
        let hs_input = format!("{hs_header}.{payload}");
        let hmac_key = ring::hmac::Key::new(ring::hmac::HMAC_SHA256, b"test-secret-not-real");
        let hs_sig = ring::hmac::sign(&hmac_key, hs_input.as_bytes());
        let hs256 = format!("{hs_input}.{}", b64url(hs_sig.as_ref()));
        let now = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_secs();
        vec![
            ("expired", self.token_with(json!({"exp": now - 3600}))),
            ("tampered", tampered),
            ("alg_none", none),
            ("hs256", hs256),
            ("wrong_aud", self.token_with(json!({"aud": "someone-else"}))),
            (
                "wrong_iss",
                self.token_with(json!({"iss": "https://evil.example.com"})),
            ),
            ("garbage", "not-a-jwt".to_string()),
        ]
    }
}

// ---------------------------------------------------------------------------------------------
// Coordinator fixtures
// ---------------------------------------------------------------------------------------------

struct Coordinator {
    addr: SocketAddr,
    shutdown: watch::Sender<bool>,
}

impl Drop for Coordinator {
    fn drop(&mut self) {
        let _ = self.shutdown.send(true);
    }
}

async fn start_plaintext(state: CoordinatorState) -> Coordinator {
    loadbench_core::transport::install_rustls_ring_provider();
    let (shutdown, rx) = watch::channel(false);
    let (addr, _h) =
        spawn_coordinator_server("127.0.0.1:0".parse().unwrap(), Arc::new(state), None, rx)
            .await
            .unwrap();
    Coordinator { addr, shutdown }
}

async fn plaintext_client(c: &Coordinator) -> ClusterServiceClient<Channel> {
    connect_coordinator_client(&EndpointSecurityConfig {
        endpoint: format!("http://{}", c.addr),
        token: None,
        allow_insecure_http: true,
        ca_cert_pem: None,
        client_cert_pem: None,
        client_key_pem: None,
        ca_pin_sha256: None,
    })
    .await
    .unwrap()
    .0
}

fn with_bearer<T>(msg: T, token: Option<&str>) -> tonic::Request<T> {
    let mut req = tonic::Request::new(msg);
    if let Some(t) = token {
        req.metadata_mut()
            .insert("authorization", format!("Bearer {t}").parse().unwrap());
    }
    req
}

fn observe_req() -> ObserveClusterRequest {
    ObserveClusterRequest {
        run_id: String::new(),
        interval_ms: 100,
    }
}

fn scale_req() -> ScaleRateRequest {
    ScaleRateRequest {
        run_id: String::new(),
        new_rate_per_sec: 5,
    }
}

fn pause_req() -> PauseRequest {
    PauseRequest {
        run_id: String::new(),
        reason: String::new(),
    }
}

fn resume_req() -> ResumeRequest {
    ResumeRequest {
        run_id: String::new(),
    }
}

fn stop_req() -> StopRequest {
    StopRequest {
        run_id: String::new(),
        reason: String::new(),
    }
}

fn register_req(worker_id: &str) -> RegisterWorkerRequest {
    RegisterWorkerRequest {
        worker_id: worker_id.to_string(),
        join_token: String::new(),
        max_rps_cap: 0,
        max_in_flight_cap: 0,
        client_time_unix_ms: 1,
        features: None,
    }
}

/// Status code of each control RPC for `token`: `[observe, scale, pause, resume]`
/// (`Code::Ok` on success). `Pause`/`Resume` without a dispatched run fail with
/// `FAILED_PRECONDITION` *after* authorization, which proves the gate passed.
async fn control_codes(c: &mut ClusterServiceClient<Channel>, token: Option<&str>) -> [Code; 4] {
    let code = |r: Result<(), tonic::Status>| r.map_or_else(|e| e.code(), |()| Code::Ok);
    [
        code(
            c.observe_cluster(with_bearer(observe_req(), token))
                .await
                .map(drop),
        ),
        code(
            c.scale_rate(with_bearer(scale_req(), token))
                .await
                .map(drop),
        ),
        code(c.pause(with_bearer(pause_req(), token)).await.map(drop)),
        code(c.resume(with_bearer(resume_req(), token)).await.map(drop)),
    ]
}

#[tokio::test]
async fn plaintext_coordinator_enforces_oidc_rbac_matrix_on_control_rpcs() {
    let idp = Idp::start().await;
    let state = CoordinatorState::new("run-oidc", Duration::from_millis(100), None)
        .with_oidc_verifier(Arc::clone(&idp.verifier));
    let coord = start_plaintext(state).await;
    let mut c = plaintext_client(&coord).await;
    let fp = Code::FailedPrecondition;

    // No credential at all: plaintext peers are no longer implicitly trusted.
    assert_eq!(
        control_codes(&mut c, None).await,
        [Code::Unauthenticated; 4]
    );

    let viewer = idp.token(json!(["viewer"]));
    assert_eq!(
        control_codes(&mut c, Some(&viewer)).await,
        [
            Code::Ok,
            Code::PermissionDenied,
            Code::PermissionDenied,
            Code::PermissionDenied
        ]
    );
    // Stop & ForceStop with viewer are rejected (PermissionDenied).
    let err = c
        .stop(with_bearer(stop_req(), Some(&viewer)))
        .await
        .unwrap_err();
    assert_eq!(err.code(), Code::PermissionDenied);
    assert!(!err.message().contains(&viewer), "token must not be echoed");
    let err = c
        .force_stop(with_bearer(stop_req(), Some(&viewer)))
        .await
        .unwrap_err();
    assert_eq!(err.code(), Code::PermissionDenied);
    assert!(!err.message().contains(&viewer), "token must not be echoed");

    for role in ["operator", "admin"] {
        let t = idp.token(json!([role]));
        assert_eq!(
            control_codes(&mut c, Some(&t)).await,
            [Code::Ok, Code::Ok, fp, fp],
            "{role}"
        );
    }

    // Highest recognized role wins; string claim accepted.
    let mixed = idp.token(json!(["viewer", "unknown", "operator"]));
    assert_eq!(
        control_codes(&mut c, Some(&mixed)).await,
        [Code::Ok, Code::Ok, fp, fp]
    );
    let single = idp.token(json!("operator"));
    assert_eq!(
        control_codes(&mut c, Some(&single)).await,
        [Code::Ok, Code::Ok, fp, fp]
    );

    // Valid signature but no recognized role: 403.
    let roleless = idp.token(json!(["guest"]));
    assert_eq!(
        control_codes(&mut c, Some(&roleless)).await,
        [Code::PermissionDenied; 4]
    );

    for (name, bad) in idp.bad_tokens() {
        let codes = control_codes(&mut c, Some(&bad)).await;
        assert_eq!(codes, [Code::Unauthenticated; 4], "{name}");
        let err = c
            .observe_cluster(with_bearer(observe_req(), Some(&bad)))
            .await
            .unwrap_err();
        assert!(!err.message().contains(&bad), "{name} echoed");
    }

    // Non-Bearer scheme and duplicate authorization entries.
    let mut req = tonic::Request::new(observe_req());
    req.metadata_mut()
        .insert("authorization", "Basic dXNlcjpwYXNz".parse().unwrap());
    assert_eq!(
        c.observe_cluster(req).await.unwrap_err().code(),
        Code::Unauthenticated
    );
    let mut req = tonic::Request::new(observe_req());
    let admin = idp.token(json!(["admin"]));
    req.metadata_mut()
        .append("authorization", format!("Bearer {viewer}").parse().unwrap());
    req.metadata_mut()
        .append("authorization", format!("Bearer {admin}").parse().unwrap());
    assert_eq!(
        c.observe_cluster(req).await.unwrap_err().code(),
        Code::Unauthenticated
    );

    // Stop and ForceStop with operator/admin succeed.
    let op = idp.token(json!(["operator"]));
    c.stop(with_bearer(stop_req(), Some(&op))).await.unwrap();
    c.force_stop(with_bearer(stop_req(), Some(&op)))
        .await
        .unwrap();
    let admin = idp.token(json!(["admin"]));
    c.force_stop(with_bearer(stop_req(), Some(&admin)))
        .await
        .unwrap();

    // Worker RPCs are unaffected by OIDC (plaintext: no bearer needed).
    let reg = c
        .register_worker(register_req("w-plain"))
        .await
        .unwrap()
        .into_inner();
    assert!(reg.accepted);

    // The JWKS was fetched once and then served from cache (kid known).
    assert_eq!(idp.jwks_hits.load(Ordering::SeqCst), 1);
}

#[tokio::test]
async fn without_oidc_plaintext_control_rpcs_keep_m8_behaviour() {
    let state = CoordinatorState::new("run-legacy", Duration::from_millis(100), None);
    assert!(state.oidc_verifier().is_none());
    let coord = start_plaintext(state).await;
    let mut c = plaintext_client(&coord).await;
    let fp = Code::FailedPrecondition;
    assert_eq!(
        control_codes(&mut c, None).await,
        [Code::Ok, Code::Ok, fp, fp]
    );
    // A bearer token is ignored when OIDC is not configured.
    assert_eq!(
        control_codes(&mut c, Some("not-a-jwt")).await,
        [Code::Ok, Code::Ok, fp, fp]
    );
}

// ---------------------------------------------------------------------------------------------
// mTLS + OIDC
// ---------------------------------------------------------------------------------------------

struct MtlsFixture {
    coord: Coordinator,
    ca: Vec<u8>,
    worker: (Vec<u8>, Vec<u8>),
    operator: (Vec<u8>, Vec<u8>),
    dir: std::path::PathBuf,
}

impl Drop for MtlsFixture {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.dir);
    }
}

async fn start_mtls(state: CoordinatorState, worker: &str) -> MtlsFixture {
    use loadbench_cluster::certs::write_cluster_certs_with_operators;
    let dir = std::env::temp_dir().join(format!("loadbench_oidc_{}", uuid::Uuid::new_v4()));
    let written = write_cluster_certs_with_operators(
        &dir,
        &["127.0.0.1".to_string(), "localhost".to_string()],
        &[worker.to_string()],
        &["op1".to_string()],
    )
    .unwrap();
    let read = |p: &std::path::Path| std::fs::read(p).unwrap();
    let ca = read(&written.ca_cert);
    let (_, wc, wk) = &written.worker_certs[0];
    let (_, oc, ok) = &written.operator_certs[0];
    loadbench_core::transport::install_rustls_ring_provider();
    let (shutdown, rx) = watch::channel(false);
    let (addr, _h) = spawn_coordinator_server(
        "127.0.0.1:0".parse().unwrap(),
        Arc::new(state),
        Some(CoordinatorTlsConfig {
            ca_cert_pem: ca.clone(),
            server_cert_pem: read(&written.coordinator_cert),
            server_key_pem: read(&written.coordinator_key),
        }),
        rx,
    )
    .await
    .unwrap();
    MtlsFixture {
        coord: Coordinator { addr, shutdown },
        ca,
        worker: (read(wc), read(wk)),
        operator: (read(oc), read(ok)),
        dir,
    }
}

impl MtlsFixture {
    async fn with_cert(&self, (cert, key): &(Vec<u8>, Vec<u8>)) -> ClusterServiceClient<Channel> {
        connect_coordinator_client(&EndpointSecurityConfig {
            endpoint: format!("https://127.0.0.1:{}", self.coord.addr.port()),
            token: None,
            allow_insecure_http: false,
            ca_cert_pem: Some(self.ca.clone()),
            client_cert_pem: Some(cert.clone()),
            client_key_pem: Some(key.clone()),
            ca_pin_sha256: None,
        })
        .await
        .unwrap()
        .0
    }

    /// TLS client that verifies the coordinator but presents no client certificate.
    async fn without_cert(&self) -> ClusterServiceClient<Channel> {
        let tls = ClientTlsConfig::new()
            .ca_certificate(Certificate::from_pem(&self.ca))
            .domain_name("localhost");
        let channel =
            Endpoint::from_shared(format!("https://127.0.0.1:{}", self.coord.addr.port()))
                .unwrap()
                .tls_config(tls)
                .unwrap()
                .connect()
                .await
                .unwrap();
        ClusterServiceClient::new(channel)
    }
}

#[tokio::test]
async fn mtls_coordinator_with_oidc_keeps_operator_cert_admin_and_worker_isolation() {
    let idp = Idp::start().await;
    let state = CoordinatorState::new("run-mtls-oidc", Duration::from_millis(100), None)
        .with_oidc_verifier(Arc::clone(&idp.verifier));
    let m = start_mtls(state, "w1").await;
    let fp = Code::FailedPrecondition;
    let admin = idp.token(json!(["admin"]));
    let viewer = idp.token(json!(["viewer"]));

    // Operator mTLS certificate (no bearer) is admin.
    let mut op = m.with_cert(&m.operator).await;
    assert_eq!(
        control_codes(&mut op, None).await,
        [Code::Ok, Code::Ok, fp, fp]
    );
    op.force_stop(stop_req()).await.unwrap();

    // Worker certificate never authorizes control RPCs, even with an admin bearer token.
    let mut w = m.with_cert(&m.worker).await;
    assert_eq!(
        control_codes(&mut w, Some(&admin)).await,
        [Code::PermissionDenied; 4]
    );
    assert_eq!(
        w.force_stop(with_bearer(stop_req(), Some(&admin)))
            .await
            .unwrap_err()
            .code(),
        Code::PermissionDenied
    );
    // ...and worker RPCs keep working for it without any bearer token.
    let reg = w
        .register_worker(register_req("w1"))
        .await
        .unwrap()
        .into_inner();
    assert!(reg.accepted);
    // Operator certificates still may not call worker RPCs.
    assert_eq!(
        op.register_worker(register_req("w1"))
            .await
            .unwrap_err()
            .code(),
        Code::PermissionDenied
    );

    // No client certificate: OIDC bearer RBAC applies.
    let mut anon = m.without_cert().await;
    assert_eq!(
        control_codes(&mut anon, None).await,
        [Code::Unauthenticated; 4]
    );
    assert_eq!(
        control_codes(&mut anon, Some(&viewer)).await,
        [
            Code::Ok,
            Code::PermissionDenied,
            Code::PermissionDenied,
            Code::PermissionDenied
        ]
    );
    assert_eq!(
        control_codes(&mut anon, Some(&admin)).await,
        [Code::Ok, Code::Ok, fp, fp]
    );
    let expired = &idp.bad_tokens()[0].1;
    assert_eq!(
        control_codes(&mut anon, Some(expired)).await,
        [Code::Unauthenticated; 4]
    );
    // Worker RPCs still demand a worker certificate, bearer or not.
    let err = anon
        .register_worker(with_bearer(register_req("w1"), Some(&admin)))
        .await
        .unwrap_err();
    assert_eq!(err.code(), Code::Unauthenticated, "{err:?}");
}

#[tokio::test]
async fn mtls_coordinator_without_oidc_still_requires_client_certificates() {
    let state = CoordinatorState::new("run-mtls-legacy", Duration::from_millis(100), None);
    let m = start_mtls(state, "w2").await;
    // The TLS layer demands a client certificate: the handshake or first RPC fails.
    let tls = ClientTlsConfig::new()
        .ca_certificate(Certificate::from_pem(&m.ca))
        .domain_name("localhost");
    let endpoint = Endpoint::from_shared(format!("https://127.0.0.1:{}", m.coord.addr.port()))
        .unwrap()
        .tls_config(tls)
        .unwrap();
    if let Ok(channel) = endpoint.connect().await {
        let mut c = ClusterServiceClient::new(channel);
        assert!(c.observe_cluster(observe_req()).await.is_err());
    }
    let mut op = m.with_cert(&m.operator).await;
    op.scale_rate(scale_req()).await.unwrap();
}

#[tokio::test]
async fn jwks_redirects_are_refused_and_loopback_needs_operator_policy() {
    // A JWKS endpoint answering 302 is never followed.
    let (target, target_hits) = spawn_raw_http_server(http_response("200 OK", "", b"{}")).await;
    let (addr, hits) = spawn_raw_http_server(http_response(
        "302 Found",
        &format!("Location: http://127.0.0.1:{}/jwks.json\r\n", target.port()),
        b"",
    ))
    .await;
    let issuer = format!("http://127.0.0.1:{}", addr.port());
    let cfg = OidcConfig::new(issuer.clone(), format!("{issuer}/jwks.json"), AUD);
    let verifier = OidcVerifier::for_idp(cfg.clone(), &loopback_policy(addr.port())).unwrap();
    let kp = rcgen::KeyPair::generate_for(&rcgen::PKCS_ED25519).unwrap();
    let key = JwtSigningKey::from_pem(kp.serialize_pem().as_bytes(), JwtAlg::EdDsa).unwrap();
    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_secs();
    let token = sign_jwt(
        Some("k1"),
        &json!({"iss": issuer, "aud": AUD, "sub": "a", "exp": now + 60, "roles": ["admin"]}),
        &key,
    )
    .unwrap();
    let err = verifier.verify(&token).await.unwrap_err();
    assert_eq!(err.http_status(), 401);
    assert!(err.to_string().contains("302"), "{err}");
    assert_eq!(hits.load(Ordering::SeqCst), 1);
    assert_eq!(target_hits.load(Ordering::SeqCst), 0);

    // Loopback IdPs need an explicit `OperatorPolicy.cidrs` opt-in.
    let err = OidcVerifier::for_idp(cfg.clone(), &OperatorPolicy::default()).unwrap_err();
    assert!(err.contains("refused"), "{err}");
    // Wrong loopback port allowlist is refused too.
    assert!(OidcVerifier::for_idp(cfg, &loopback_policy(addr.port().wrapping_add(1))).is_err());
}

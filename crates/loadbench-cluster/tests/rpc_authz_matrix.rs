//! Exhaustive proto-derived `ClusterService` RPC authorization table test (M13 #289).
//!
//! Parses every `rpc <Name>(` definition directly from `proto/cluster.proto` so adding a new RPC
//! without updating this authorization matrix fails deterministically. Exercises 100% of
//! `ClusterService` RPCs across all 5 isolation axes from `loadbench_cluster::authz`:
//!
//! 1. Unauthenticated / no peer cert -> `Unauthenticated` on all RPCs.
//! 2. Legacy pre-v0.8 cert with no `OU` -> `PermissionDenied` on all RPCs.
//! 3. Wrong `OU` role (worker calling operator RPCs and operator calling worker RPCs) ->
//!    `PermissionDenied`.
//! 4. Worker impersonation (`CN != worker_id`) and pooled-worker missing/mismatched
//!    `x-worker-session-token` on all worker RPCs -> rejected.
//! 5. OIDC bearer RBAC (`viewer` permitted on `ObserveCluster` only, denied on
//!    `ScaleRate`/`Pause`/`Resume`/`Stop`/`ForceStop`; `worker` cert + valid OIDC bearer token
//!    still denied; worker RPCs still require worker mTLS certs).

use std::collections::BTreeSet;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::sync::Arc;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use loadbench_cluster::authz::{
    AUTHORIZATION_METADATA, OU_COORDINATOR, OU_OPERATOR, OU_WORKER, SESSION_TOKEN_METADATA,
    WORKER_POOL_CN,
};
use loadbench_cluster::certs::{
    CertKeyPair, generate_ca, generate_leaf_cert, generate_leaf_cert_with_ou,
};
use loadbench_cluster::grpc::{
    CoordinatorState, CoordinatorTlsConfig, connect_coordinator_client, spawn_coordinator_server,
};
use loadbench_cluster::pb::cluster_service_client::ClusterServiceClient;
use loadbench_cluster::pb::{
    AckUniqueBatchRequest, ControlSubscribeRequest, FeederBundleRequest, HeartbeatRequest,
    LeaseUniqueBatchRequest, MetricsDeltaMsg, ObserveClusterRequest, PauseRequest,
    ProtoBundleRequest, RegisterWorkerRequest, ResumeRequest, ScaleRateRequest, StopRequest,
    WasmBundleRequest,
};
use loadbench_cluster::{EndpointSecurityConfig, OidcVerifier};
use loadbench_core::safety::{JwkSet, JwtAlg, JwtSigningKey, OidcConfig, sign_jwt};
use serde_json::{Value, json};
use tokio::sync::watch;
use tonic::Code;
use tonic::transport::{Certificate, Channel, ClientTlsConfig, Endpoint};

const CLUSTER_PROTO: &str = include_str!("../proto/cluster.proto");
const OIDC_ISSUER: &str = "https://idp.loadbench.test";
const OIDC_AUDIENCE: &str = "loadbench-cluster";

// ---------------------------------------------------------------------------------------------
// Proto parser & exhaustive RPC registry
// ---------------------------------------------------------------------------------------------

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
enum ClusterRpc {
    RegisterWorker,
    Heartbeat,
    ControlStream,
    StreamMetrics,
    ScaleRate,
    Stop,
    ForceStop,
    StreamFeederBundle,
    StreamProtoBundle,
    StreamWasmBundle,
    LeaseUniqueBatch,
    AckUniqueBatch,
    Pause,
    Resume,
    ObserveCluster,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum RpcKind {
    Worker,
    Operator,
}

impl ClusterRpc {
    const ALL: &'static [Self] = &[
        Self::RegisterWorker,
        Self::Heartbeat,
        Self::ControlStream,
        Self::StreamMetrics,
        Self::ScaleRate,
        Self::Stop,
        Self::ForceStop,
        Self::StreamFeederBundle,
        Self::StreamProtoBundle,
        Self::StreamWasmBundle,
        Self::LeaseUniqueBatch,
        Self::AckUniqueBatch,
        Self::Pause,
        Self::Resume,
        Self::ObserveCluster,
    ];

    fn proto_name(self) -> &'static str {
        match self {
            Self::RegisterWorker => "RegisterWorker",
            Self::Heartbeat => "Heartbeat",
            Self::ControlStream => "ControlStream",
            Self::StreamMetrics => "StreamMetrics",
            Self::ScaleRate => "ScaleRate",
            Self::Stop => "Stop",
            Self::ForceStop => "ForceStop",
            Self::StreamFeederBundle => "StreamFeederBundle",
            Self::StreamProtoBundle => "StreamProtoBundle",
            Self::StreamWasmBundle => "StreamWasmBundle",
            Self::LeaseUniqueBatch => "LeaseUniqueBatch",
            Self::AckUniqueBatch => "AckUniqueBatch",
            Self::Pause => "Pause",
            Self::Resume => "Resume",
            Self::ObserveCluster => "ObserveCluster",
        }
    }

    fn from_proto_name(name: &str) -> Option<Self> {
        Self::ALL.iter().copied().find(|r| r.proto_name() == name)
    }

    fn kind(self) -> RpcKind {
        match self {
            Self::RegisterWorker
            | Self::Heartbeat
            | Self::ControlStream
            | Self::StreamMetrics
            | Self::StreamFeederBundle
            | Self::StreamProtoBundle
            | Self::StreamWasmBundle
            | Self::LeaseUniqueBatch
            | Self::AckUniqueBatch => RpcKind::Worker,
            Self::ScaleRate
            | Self::Stop
            | Self::ForceStop
            | Self::Pause
            | Self::Resume
            | Self::ObserveCluster => RpcKind::Operator,
        }
    }

    fn is_viewer_allowed(self) -> bool {
        matches!(self, Self::ObserveCluster)
    }
}

/// Extract every `rpc <Name>(` declared inside `service ClusterService { ... }`.
fn parse_cluster_service_rpcs(proto: &str) -> Vec<String> {
    let mut in_service = false;
    let mut brace_depth: usize = 0;
    let mut rpcs = Vec::new();

    for raw_line in proto.lines() {
        let line = raw_line.split("//").next().unwrap_or("").trim();
        if line.is_empty() {
            continue;
        }
        if !in_service {
            if let Some(rest) = line.strip_prefix("service ")
                && rest.trim_start().starts_with("ClusterService")
            {
                in_service = true;
                brace_depth += line.matches('{').count();
                brace_depth = brace_depth.saturating_sub(line.matches('}').count());
            }
            continue;
        }

        if let Some(rest) = line.strip_prefix("rpc ")
            && let Some((name, _)) = rest.split_once('(')
        {
            let name = name.trim();
            if !name.is_empty() {
                rpcs.push(name.to_string());
            }
        }

        brace_depth += line.matches('{').count();
        brace_depth = brace_depth.saturating_sub(line.matches('}').count());
        if brace_depth == 0 {
            break;
        }
    }

    rpcs
}

/// Parse `proto/cluster.proto` and assert 1:1 coverage with `ClusterRpc::ALL`.
fn proto_derived_rpcs() -> Vec<ClusterRpc> {
    let parsed_names = parse_cluster_service_rpcs(CLUSTER_PROTO);
    assert!(
        !parsed_names.is_empty(),
        "failed to parse any RPCs from proto/cluster.proto"
    );

    let mut seen = BTreeSet::new();
    let mut uncovered = Vec::new();
    let mut mapped = Vec::with_capacity(parsed_names.len());
    for name in &parsed_names {
        assert!(
            seen.insert(name.clone()),
            "duplicate rpc '{name}' in proto/cluster.proto"
        );
        match ClusterRpc::from_proto_name(name) {
            Some(rpc) => mapped.push(rpc),
            None => uncovered.push(name.clone()),
        }
    }
    assert!(
        uncovered.is_empty(),
        "proto/cluster.proto declares RPC(s) missing from rpc_authz_matrix: {uncovered:?}. \
         Add them to ClusterRpc and the authz matrix."
    );

    let stale: Vec<&str> = ClusterRpc::ALL
        .iter()
        .map(|r| r.proto_name())
        .filter(|name| !seen.contains(*name))
        .collect();
    assert!(
        stale.is_empty(),
        "ClusterRpc::ALL contains RPC(s) no longer in proto/cluster.proto: {stale:?}"
    );

    mapped
}

// ---------------------------------------------------------------------------------------------
// In-memory PKI, OIDC IdP, and coordinator fixtures
// ---------------------------------------------------------------------------------------------

struct InMemoryIdp {
    key: JwtSigningKey,
    verifier: Arc<OidcVerifier>,
}

impl InMemoryIdp {
    fn new() -> Self {
        let kp = rcgen::KeyPair::generate_for(&rcgen::PKCS_ED25519).unwrap();
        let key = JwtSigningKey::from_pem(kp.serialize_pem().as_bytes(), JwtAlg::EdDsa).unwrap();
        let jwks = serde_json::to_vec(&JwkSet {
            keys: vec![key.public_jwk(Some("k1"))],
        })
        .unwrap();
        let cfg = OidcConfig::new(
            OIDC_ISSUER,
            format!("{OIDC_ISSUER}/jwks.json"),
            OIDC_AUDIENCE,
        );
        let fetch = Arc::new(move || {
            let bytes = jwks.clone();
            Box::pin(async move { Ok(bytes) })
                as std::pin::Pin<
                    Box<dyn std::future::Future<Output = Result<Vec<u8>, String>> + Send>,
                >
        });
        let verifier = Arc::new(OidcVerifier::new(cfg, fetch));
        Self { key, verifier }
    }

    fn token(&self, roles: Value) -> String {
        let now = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_secs();
        let claims = json!({
            "iss": OIDC_ISSUER,
            "aud": OIDC_AUDIENCE,
            "sub": "matrix-user",
            "iat": now,
            "exp": now + 300,
            "roles": roles,
        });
        sign_jwt(Some("k1"), &claims, &self.key).unwrap()
    }
}

struct TestPki {
    ca_cert_pem: Vec<u8>,
    coordinator: CertKeyPair,
    worker_w1: CertKeyPair,
    worker_pool: CertKeyPair,
    operator: CertKeyPair,
    legacy_no_ou: CertKeyPair,
}

impl TestPki {
    fn generate() -> Self {
        let (ca, ca_cert, ca_key) = generate_ca("rpc-authz-matrix-ca").unwrap();
        let coordinator = generate_leaf_cert_with_ou(
            &ca_cert,
            &ca_key,
            "coordinator",
            OU_COORDINATOR,
            &["localhost".to_string()],
            &[IpAddr::V4(Ipv4Addr::LOCALHOST)],
            true,
            false,
        )
        .unwrap();
        let worker_w1 =
            generate_leaf_cert_with_ou(&ca_cert, &ca_key, "w1", OU_WORKER, &[], &[], false, true)
                .unwrap();
        let worker_pool = generate_leaf_cert_with_ou(
            &ca_cert,
            &ca_key,
            WORKER_POOL_CN,
            OU_WORKER,
            &[],
            &[],
            false,
            true,
        )
        .unwrap();
        let operator = generate_leaf_cert_with_ou(
            &ca_cert,
            &ca_key,
            "op1",
            OU_OPERATOR,
            &[],
            &[],
            false,
            true,
        )
        .unwrap();
        // Pre-v0.8 legacy client certificate: valid CA signature, ClientAuth EKU, no OU.
        let legacy_no_ou =
            generate_leaf_cert(&ca_cert, &ca_key, "w1", &[], &[], false, true).unwrap();

        Self {
            ca_cert_pem: ca.cert_pem.as_bytes().to_vec(),
            coordinator,
            worker_w1,
            worker_pool,
            operator,
            legacy_no_ou,
        }
    }

    fn coordinator_tls(&self) -> CoordinatorTlsConfig {
        CoordinatorTlsConfig {
            ca_cert_pem: self.ca_cert_pem.clone(),
            server_cert_pem: self.coordinator.cert_pem.as_bytes().to_vec(),
            server_key_pem: self.coordinator.key_pem.as_bytes().to_vec(),
        }
    }

    async fn client_with_cert(
        &self,
        addr: SocketAddr,
        pair: &CertKeyPair,
    ) -> ClusterServiceClient<Channel> {
        connect_coordinator_client(&EndpointSecurityConfig {
            endpoint: format!("https://127.0.0.1:{}", addr.port()),
            token: None,
            allow_insecure_http: false,
            ca_cert_pem: Some(self.ca_cert_pem.clone()),
            client_cert_pem: Some(pair.cert_pem.as_bytes().to_vec()),
            client_key_pem: Some(pair.key_pem.as_bytes().to_vec()),
            ca_pin_sha256: None,
        })
        .await
        .unwrap()
        .0
    }

    async fn client_without_cert(&self, addr: SocketAddr) -> ClusterServiceClient<Channel> {
        let tls = ClientTlsConfig::new()
            .ca_certificate(Certificate::from_pem(&self.ca_cert_pem))
            .domain_name("localhost");
        let channel = Endpoint::from_shared(format!("https://127.0.0.1:{}", addr.port()))
            .unwrap()
            .tls_config(tls)
            .unwrap()
            .connect()
            .await
            .unwrap();
        ClusterServiceClient::new(channel)
    }
}

struct RunningCoordinator {
    addr: SocketAddr,
    shutdown: watch::Sender<bool>,
}

impl Drop for RunningCoordinator {
    fn drop(&mut self) {
        let _ = self.shutdown.send(true);
    }
}

async fn start_mtls_coordinator(
    pki: &TestPki,
    oidc: Option<Arc<OidcVerifier>>,
) -> RunningCoordinator {
    loadbench_core::transport::install_rustls_ring_provider();
    let mut state = CoordinatorState::new("run-authz-matrix", Duration::from_secs(30), None);
    if let Some(verifier) = oidc {
        state = state.with_oidc_verifier(verifier);
    }
    let (shutdown, rx) = watch::channel(false);
    let (addr, _handle) = spawn_coordinator_server(
        "127.0.0.1:0".parse().unwrap(),
        Arc::new(state),
        Some(pki.coordinator_tls()),
        rx,
    )
    .await
    .unwrap();
    RunningCoordinator { addr, shutdown }
}

// ---------------------------------------------------------------------------------------------
// Generic RPC dispatcher across all 15 ClusterService methods
// ---------------------------------------------------------------------------------------------

fn attach_headers<T>(
    msg: T,
    bearer: Option<&str>,
    session_token: Option<&str>,
) -> tonic::Request<T> {
    let mut req = tonic::Request::new(msg);
    if let Some(tok) = bearer {
        req.metadata_mut().insert(
            AUTHORIZATION_METADATA,
            format!("Bearer {tok}").parse().unwrap(),
        );
    }
    if let Some(sess) = session_token {
        req.metadata_mut()
            .insert(SESSION_TOKEN_METADATA, sess.parse().unwrap());
    }
    req
}

async fn invoke_rpc(
    client: &mut ClusterServiceClient<Channel>,
    rpc: ClusterRpc,
    worker_id: &str,
    bearer: Option<&str>,
    session_token: Option<&str>,
) -> Result<(), tonic::Status> {
    match rpc {
        ClusterRpc::RegisterWorker => client
            .register_worker(attach_headers(
                RegisterWorkerRequest {
                    worker_id: worker_id.to_string(),
                    join_token: String::new(),
                    max_rps_cap: 0,
                    max_in_flight_cap: 0,
                    client_time_unix_ms: 1,
                    features: None,
                },
                bearer,
                session_token,
            ))
            .await
            .map(drop),
        ClusterRpc::Heartbeat => client
            .heartbeat(attach_headers(
                HeartbeatRequest {
                    worker_id: worker_id.to_string(),
                    run_id: String::new(),
                    seq: 1,
                    active_vus: 0,
                    sent_requests: 0,
                },
                bearer,
                session_token,
            ))
            .await
            .map(drop),
        ClusterRpc::ControlStream => client
            .control_stream(attach_headers(
                ControlSubscribeRequest {
                    worker_id: worker_id.to_string(),
                    join_token: String::new(),
                },
                bearer,
                session_token,
            ))
            .await
            .map(drop),
        ClusterRpc::StreamMetrics => {
            let frame = MetricsDeltaMsg {
                worker_id: worker_id.to_string(),
                run_id: String::new(),
                bucket_seq: 1,
                ..MetricsDeltaMsg::default()
            };
            client
                .stream_metrics(attach_headers(
                    tokio_stream::iter(vec![frame]),
                    bearer,
                    session_token,
                ))
                .await
                .map(drop)
        }
        ClusterRpc::ScaleRate => client
            .scale_rate(attach_headers(
                ScaleRateRequest {
                    run_id: String::new(),
                    new_rate_per_sec: 10,
                },
                bearer,
                session_token,
            ))
            .await
            .map(drop),
        ClusterRpc::Stop => client
            .stop(attach_headers(
                StopRequest {
                    run_id: String::new(),
                    reason: "authz-matrix-test".to_string(),
                },
                bearer,
                session_token,
            ))
            .await
            .map(drop),
        ClusterRpc::ForceStop => client
            .force_stop(attach_headers(
                StopRequest {
                    run_id: String::new(),
                    reason: "authz-matrix-test".to_string(),
                },
                bearer,
                session_token,
            ))
            .await
            .map(drop),
        ClusterRpc::StreamFeederBundle => client
            .stream_feeder_bundle(attach_headers(
                FeederBundleRequest {
                    worker_id: worker_id.to_string(),
                    run_id: String::new(),
                    feeder_name: "nonexistent-feeder".to_string(),
                },
                bearer,
                session_token,
            ))
            .await
            .map(drop),
        ClusterRpc::StreamProtoBundle => client
            .stream_proto_bundle(attach_headers(
                ProtoBundleRequest {
                    worker_id: worker_id.to_string(),
                    run_id: String::new(),
                    bundle_id: "nonexistent-bundle".to_string(),
                },
                bearer,
                session_token,
            ))
            .await
            .map(drop),
        ClusterRpc::StreamWasmBundle => client
            .stream_wasm_bundle(attach_headers(
                WasmBundleRequest {
                    worker_id: worker_id.to_string(),
                    run_id: String::new(),
                    sha256: "0".repeat(64),
                },
                bearer,
                session_token,
            ))
            .await
            .map(drop),
        ClusterRpc::LeaseUniqueBatch => client
            .lease_unique_batch(attach_headers(
                LeaseUniqueBatchRequest {
                    worker_id: worker_id.to_string(),
                    run_id: String::new(),
                    feeder_name: "nonexistent-feeder".to_string(),
                    requested_rows: 10,
                },
                bearer,
                session_token,
            ))
            .await
            .map(drop),
        ClusterRpc::AckUniqueBatch => client
            .ack_unique_batch(attach_headers(
                AckUniqueBatchRequest {
                    worker_id: worker_id.to_string(),
                    run_id: String::new(),
                    feeder_name: "nonexistent-feeder".to_string(),
                    lease_id: 1,
                    consumed_rows: 1,
                    completed: false,
                },
                bearer,
                session_token,
            ))
            .await
            .map(drop),
        ClusterRpc::Pause => client
            .pause(attach_headers(
                PauseRequest {
                    run_id: String::new(),
                    reason: "authz-matrix-test".to_string(),
                },
                bearer,
                session_token,
            ))
            .await
            .map(drop),
        ClusterRpc::Resume => client
            .resume(attach_headers(
                ResumeRequest {
                    run_id: String::new(),
                },
                bearer,
                session_token,
            ))
            .await
            .map(drop),
        ClusterRpc::ObserveCluster => client
            .observe_cluster(attach_headers(
                ObserveClusterRequest {
                    run_id: String::new(),
                    interval_ms: 100,
                },
                bearer,
                session_token,
            ))
            .await
            .map(drop),
    }
}

fn status_code(res: Result<(), tonic::Status>) -> Code {
    res.map_or_else(|e| e.code(), |()| Code::Ok)
}

// ---------------------------------------------------------------------------------------------
// Tests
// ---------------------------------------------------------------------------------------------

#[test]
fn proto_parser_covers_every_cluster_service_rpc_and_detects_additions() {
    let rpcs = proto_derived_rpcs();
    assert_eq!(rpcs.len(), ClusterRpc::ALL.len());

    // Simulate someone adding a new RPC to ClusterService without updating the matrix.
    let synthetic_proto = format!(
        "{}\nservice ClusterService {{\n  rpc RegisterWorker(A) returns (B);\n  // rpc CommentedOut(A) returns (B);\n  rpc BrandNewRpc(C) returns (D);\n}}\n",
        "syntax = \"proto3\";"
    );
    let parsed = parse_cluster_service_rpcs(&synthetic_proto);
    assert_eq!(parsed, vec!["RegisterWorker", "BrandNewRpc"]);
    assert!(ClusterRpc::from_proto_name("BrandNewRpc").is_none());
}

/// Axis 1: Unauthenticated / no peer cert -> `Unauthenticated` on 100% of ClusterService RPCs.
#[tokio::test]
async fn axis1_unauthenticated_no_peer_cert_rejected_on_all_rpcs() {
    let rpcs = proto_derived_rpcs();
    let pki = TestPki::generate();
    let idp = InMemoryIdp::new();
    let coord = start_mtls_coordinator(&pki, Some(Arc::clone(&idp.verifier))).await;
    let mut anon = pki.client_without_cert(coord.addr).await;

    for &rpc in &rpcs {
        let code = status_code(invoke_rpc(&mut anon, rpc, "w1", None, None).await);
        assert_eq!(
            code,
            Code::Unauthenticated,
            "axis 1 failed for {}: expected Unauthenticated, got {code:?}",
            rpc.proto_name()
        );
    }
}

/// Axis 2: Legacy pre-v0.8 cert with no `OU` -> `PermissionDenied` on 100% of ClusterService RPCs
/// (both mTLS-only and mTLS + OIDC, even when accompanied by an admin OIDC bearer token).
#[tokio::test]
async fn axis2_legacy_cert_without_ou_rejected_on_all_rpcs() {
    let rpcs = proto_derived_rpcs();
    let pki = TestPki::generate();
    let idp = InMemoryIdp::new();
    let admin_jwt = idp.token(json!(["admin"]));

    // mTLS-only coordinator
    let mtls_only = start_mtls_coordinator(&pki, None).await;
    let mut legacy_client = pki
        .client_with_cert(mtls_only.addr, &pki.legacy_no_ou)
        .await;
    for &rpc in &rpcs {
        let code = status_code(invoke_rpc(&mut legacy_client, rpc, "w1", None, None).await);
        assert_eq!(
            code,
            Code::PermissionDenied,
            "axis 2 (mTLS-only) failed for {}: expected PermissionDenied, got {code:?}",
            rpc.proto_name()
        );
    }

    // mTLS + OIDC coordinator (even with a valid admin bearer token)
    let mtls_oidc = start_mtls_coordinator(&pki, Some(Arc::clone(&idp.verifier))).await;
    let mut legacy_oidc_client = pki
        .client_with_cert(mtls_oidc.addr, &pki.legacy_no_ou)
        .await;
    for &rpc in &rpcs {
        let code = status_code(
            invoke_rpc(&mut legacy_oidc_client, rpc, "w1", Some(&admin_jwt), None).await,
        );
        assert_eq!(
            code,
            Code::PermissionDenied,
            "axis 2 (mTLS+OIDC) failed for {}: expected PermissionDenied, got {code:?}",
            rpc.proto_name()
        );
    }
}

/// Axis 3: Wrong `OU` role (worker calling operator RPCs and operator calling worker RPCs) ->
/// `PermissionDenied` across 100% of ClusterService RPCs.
#[tokio::test]
async fn axis3_wrong_ou_role_rejected_on_all_rpcs() {
    let rpcs = proto_derived_rpcs();
    let pki = TestPki::generate();
    let coord = start_mtls_coordinator(&pki, None).await;

    let mut worker = pki.client_with_cert(coord.addr, &pki.worker_w1).await;
    let mut operator = pki.client_with_cert(coord.addr, &pki.operator).await;

    for &rpc in &rpcs {
        match rpc.kind() {
            RpcKind::Operator => {
                let code = status_code(invoke_rpc(&mut worker, rpc, "w1", None, None).await);
                assert_eq!(
                    code,
                    Code::PermissionDenied,
                    "axis 3 (worker -> operator) failed for {}: got {code:?}",
                    rpc.proto_name()
                );
            }
            RpcKind::Worker => {
                let code = status_code(invoke_rpc(&mut operator, rpc, "w1", None, None).await);
                assert_eq!(
                    code,
                    Code::PermissionDenied,
                    "axis 3 (operator -> worker) failed for {}: got {code:?}",
                    rpc.proto_name()
                );
            }
        }
    }
}

/// Axis 4: Worker impersonation (`CN != worker_id`) and pooled-worker missing/mismatched
/// `x-worker-session-token` on 100% of worker RPCs -> rejected.
#[tokio::test]
async fn axis4_worker_impersonation_and_pool_session_token_enforced_on_all_worker_rpcs() {
    let rpcs = proto_derived_rpcs();
    let worker_rpcs: Vec<ClusterRpc> = rpcs
        .iter()
        .copied()
        .filter(|r| r.kind() == RpcKind::Worker)
        .collect();
    assert!(!worker_rpcs.is_empty());

    let pki = TestPki::generate();
    let coord = start_mtls_coordinator(&pki, None).await;

    // 4a: Per-worker cert (CN="w1") impersonating worker_id="w2" -> PermissionDenied on all worker RPCs.
    let mut w1 = pki.client_with_cert(coord.addr, &pki.worker_w1).await;
    for &rpc in &worker_rpcs {
        let code = status_code(invoke_rpc(&mut w1, rpc, "w2", None, None).await);
        assert_eq!(
            code,
            Code::PermissionDenied,
            "axis 4a (CN=w1 impersonating w2) failed for {}: got {code:?}",
            rpc.proto_name()
        );
    }

    // 4b: Shared pool cert (CN="loadbench-worker-pool") registers two workers to obtain
    // distinct session tokens bound to each worker_id.
    let mut pool = pki.client_with_cert(coord.addr, &pki.worker_pool).await;
    let reg1 = pool
        .register_worker(RegisterWorkerRequest {
            worker_id: "pool-w1".to_string(),
            join_token: String::new(),
            max_rps_cap: 0,
            max_in_flight_cap: 0,
            client_time_unix_ms: 1,
            features: None,
        })
        .await
        .unwrap()
        .into_inner();
    assert!(reg1.accepted);
    assert!(
        !reg1.worker_session_token.is_empty(),
        "pool registration must mint a session token"
    );

    let reg2 = pool
        .register_worker(RegisterWorkerRequest {
            worker_id: "pool-w2".to_string(),
            join_token: String::new(),
            max_rps_cap: 0,
            max_in_flight_cap: 0,
            client_time_unix_ms: 1,
            features: None,
        })
        .await
        .unwrap()
        .into_inner();
    assert!(reg2.accepted);
    assert!(!reg2.worker_session_token.is_empty());
    assert_ne!(reg1.worker_session_token, reg2.worker_session_token);

    let bogus_token = "00".repeat(32);
    let bad_token_cases: &[(&str, Option<&str>)] = &[
        ("missing_session_token", None),
        ("bogus_session_token", Some(&bogus_token)),
        (
            "other_worker_session_token",
            Some(&reg2.worker_session_token),
        ),
    ];

    for &(case_name, token) in bad_token_cases {
        for &rpc in &worker_rpcs {
            let code = status_code(invoke_rpc(&mut pool, rpc, "pool-w1", None, token).await);
            let expected = if rpc == ClusterRpc::RegisterWorker {
                // Re-registering a live pooled worker_id without its current token is rejected
                // with AlreadyExists to prevent session hijacking.
                Code::AlreadyExists
            } else {
                Code::Unauthenticated
            };
            assert_eq!(
                code,
                expected,
                "axis 4b ({case_name}) failed for {}: expected {expected:?}, got {code:?}",
                rpc.proto_name()
            );
        }
    }

    // Sanity check: presenting pool-w1's valid session token passes authz on every worker RPC.
    // Run RegisterWorker last because re-registering rotates the minted session token.
    let mut valid_order = worker_rpcs.clone();
    valid_order.sort_by_key(|r| *r == ClusterRpc::RegisterWorker);
    for rpc in valid_order {
        let code = status_code(
            invoke_rpc(
                &mut pool,
                rpc,
                "pool-w1",
                None,
                Some(&reg1.worker_session_token),
            )
            .await,
        );
        assert!(
            !matches!(
                code,
                Code::Unauthenticated | Code::PermissionDenied | Code::AlreadyExists
            ),
            "axis 4b (valid session token) unexpectedly rejected {}: got {code:?}",
            rpc.proto_name()
        );
    }
}

/// Axis 5: OIDC bearer RBAC across 100% of ClusterService RPCs:
/// - `viewer` bearer (no client cert) permitted on `ObserveCluster` only; denied on
///   `ScaleRate`/`Pause`/`Resume`/`Stop`/`ForceStop`; rejected on all worker RPCs.
/// - `operator` bearer (no client cert) permitted past authz on all operator RPCs; rejected on all
///   worker RPCs.
/// - `worker` cert + valid `admin` or `viewer` OIDC bearer token still denied on all operator RPCs.
#[tokio::test]
async fn axis5_oidc_bearer_rbac_and_worker_cert_isolation_across_all_rpcs() {
    let rpcs = proto_derived_rpcs();
    let pki = TestPki::generate();
    let idp = InMemoryIdp::new();
    let coord = start_mtls_coordinator(&pki, Some(Arc::clone(&idp.verifier))).await;

    let viewer_jwt = idp.token(json!(["viewer"]));
    let operator_jwt = idp.token(json!(["operator"]));
    let admin_jwt = idp.token(json!(["admin"]));

    let mut anon = pki.client_without_cert(coord.addr).await;
    let mut worker = pki.client_with_cert(coord.addr, &pki.worker_w1).await;

    // 5a: viewer bearer token (no client cert)
    for &rpc in &rpcs {
        let code = status_code(invoke_rpc(&mut anon, rpc, "w1", Some(&viewer_jwt), None).await);
        match rpc.kind() {
            RpcKind::Operator if rpc.is_viewer_allowed() => {
                assert_eq!(
                    code,
                    Code::Ok,
                    "axis 5 (viewer -> {}) should be permitted, got {code:?}",
                    rpc.proto_name()
                );
            }
            RpcKind::Operator => {
                assert_eq!(
                    code,
                    Code::PermissionDenied,
                    "axis 5 (viewer -> {}) must be PermissionDenied, got {code:?}",
                    rpc.proto_name()
                );
            }
            RpcKind::Worker => {
                assert_eq!(
                    code,
                    Code::Unauthenticated,
                    "axis 5 (viewer bearer, no cert -> worker RPC {}) must be Unauthenticated, got {code:?}",
                    rpc.proto_name()
                );
            }
        }
    }

    // 5b: worker cert + valid admin/viewer OIDC bearer token -> still PermissionDenied on all
    // operator RPCs.
    for &(label, jwt) in &[("admin", &admin_jwt), ("viewer", &viewer_jwt)] {
        for &rpc in rpcs.iter().filter(|r| r.kind() == RpcKind::Operator) {
            let code = status_code(invoke_rpc(&mut worker, rpc, "w1", Some(jwt), None).await);
            assert_eq!(
                code,
                Code::PermissionDenied,
                "axis 5 (worker cert + {label} bearer -> {}) must be PermissionDenied, got {code:?}",
                rpc.proto_name()
            );
        }
    }

    // 5c: operator bearer token (no client cert) -> passes authz on all operator RPCs, rejected on
    // all worker RPCs. (Run non-stopping control RPCs before Stop/ForceStop so coordinator state
    // stays consistent.)
    let mut ordered = rpcs.clone();
    ordered.sort_by_key(|r| matches!(r, ClusterRpc::Stop | ClusterRpc::ForceStop));
    for rpc in ordered {
        let code = status_code(invoke_rpc(&mut anon, rpc, "w1", Some(&operator_jwt), None).await);
        match rpc.kind() {
            RpcKind::Operator => {
                let expected = match rpc {
                    ClusterRpc::Pause | ClusterRpc::Resume => Code::FailedPrecondition,
                    _ => Code::Ok,
                };
                assert_eq!(
                    code,
                    expected,
                    "axis 5 (operator -> {}) expected {expected:?}, got {code:?}",
                    rpc.proto_name()
                );
            }
            RpcKind::Worker => {
                assert_eq!(
                    code,
                    Code::Unauthenticated,
                    "axis 5 (operator bearer, no cert -> worker RPC {}) must be Unauthenticated, got {code:?}",
                    rpc.proto_name()
                );
            }
        }
    }
}

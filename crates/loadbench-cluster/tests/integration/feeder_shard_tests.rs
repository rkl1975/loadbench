//! #152: in-process coordinator + 3 workers sharding an `s3://` CSV feeder with a `.idx`
//! sidecar (M9 #151). The S3 endpoint is a loopback **HTTPS** mock (rcgen CA + server cert for
//! `127.0.0.1`, trusted through the coordinator's / workers' custom CA option;
//! `object_store.endpoint_url`, path style) that serves keep-alive Range GETs and records every
//! request's connection, `Range` and `Authorization` header. The load target is a separate
//! plain-HTTP loopback mock.
//!
//! Asserts: every `unique` row is consumed exactly once across the 3 workers; every object-store
//! connection (each worker has its own pool) only fetches bytes inside a single shard, and the
//! three shards are each read; every object-store request carries a SigV4 `Authorization`
//! header; the S3 endpoint's certificate is really verified (no CA -> index load fails); the
//! feeder credentials never ride inside the worker `spec_yaml` and are tainted in every worker's
//! Redactor.
use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::io::{Read, Write};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use loadbench_cluster::data_sync::prepare_worker_spec;
use loadbench_cluster::grpc::{
    ConnectRetryConfig, CoordinatorState, WorkerRuntimeState, WorkerSessionOptions,
    run_worker_session_with_options, spawn_coordinator_server,
};
use loadbench_cluster::pb::StartRunCommand;
use loadbench_cluster::{EndpointSecurityConfig, WorkerPolicyCeiling};
use loadbench_core::config::{EnvLookup, EnvOptions, FeederMode, validate_str_with_env};
use loadbench_core::feeders::object_store::SidecarIndex;
use loadbench_core::feeders::{FeederFormat, FeederShardPlan};
use loadbench_core::safety::{CidrPermissions, OperatorCliOverrides, OperatorPolicy};
use tokio::sync::watch;

const ROWS: usize = 30;
// Official AWS documentation example credentials (public, non-functional).
const ACCESS_KEY: &str = "AKIAIOSFODNN7EXAMPLE";
const SECRET_KEY: &str = "wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY";

struct MapEnv(BTreeMap<&'static str, &'static str>);

impl EnvLookup for MapEnv {
    fn get(&self, name: &str) -> Option<String> {
        self.0.get(name).map(|v| (*v).to_string())
    }
}

fn data() -> Vec<u8> {
    let mut out = b"id,name\n".to_vec();
    for i in 0..ROWS {
        out.extend_from_slice(format!("{i},user-{i:03}-{}\n", "x".repeat(i % 4)).as_bytes());
    }
    out
}

fn index_for(data: &[u8]) -> SidecarIndex {
    let mut offsets = Vec::new();
    let mut pos = 0usize;
    for (n, line) in data.split_inclusive(|&b| b == b'\n').enumerate() {
        if n > 0 {
            offsets.push(pos as u64);
        }
        pos += line.len();
    }
    SidecarIndex {
        format: FeederFormat::Csv,
        file_len: data.len() as u64,
        headers: vec!["id".into(), "name".into()],
        offsets,
    }
}

#[derive(Debug, Clone)]
struct Seen {
    conn: u64,
    path: String,
    range: Option<String>,
    authorization: Option<String>,
}

type Log = Arc<Mutex<Vec<Seen>>>;

/// rcgen test CA + a `127.0.0.1` server certificate signed by it.
fn test_tls() -> (Vec<u8>, Arc<rustls::ServerConfig>) {
    let mut ca_params = rcgen::CertificateParams::default();
    ca_params.is_ca = rcgen::IsCa::Ca(rcgen::BasicConstraints::Unconstrained);
    let ca_key = rcgen::KeyPair::generate().unwrap();
    let ca_cert = ca_params.self_signed(&ca_key).unwrap();
    let ca_issuer = rcgen::Issuer::new(ca_params, &ca_key);
    let srv_params =
        rcgen::CertificateParams::new(vec!["127.0.0.1".to_string(), "localhost".to_string()])
            .unwrap();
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
    (ca_cert.pem().into_bytes(), Arc::new(cfg))
}

/// Serve keep-alive HTTP/1.1 requests on one connection until the peer closes it.
fn serve_conn<S: Read + Write>(mut stream: S, conn: u64, log: &Log, data: &[u8], idx: &[u8]) {
    let mut buf = Vec::new();
    let mut chunk = [0u8; 4096];
    loop {
        let head_end = loop {
            if let Some(pos) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
                break pos + 4;
            }
            match stream.read(&mut chunk) {
                Ok(0) | Err(_) => return,
                Ok(n) => buf.extend_from_slice(&chunk[..n]),
            }
        };
        let head = String::from_utf8_lossy(&buf[..head_end]).to_string();
        buf.drain(..head_end);
        let mut lines = head.split("\r\n");
        let mut req = lines.next().unwrap_or_default().split(' ');
        let method = req.next().unwrap_or_default().to_owned();
        let path = req.next().unwrap_or_default().to_owned();
        let headers: Vec<(String, String)> = lines
            .filter_map(|l| l.split_once(':'))
            .map(|(n, v)| (n.trim().to_ascii_lowercase(), v.trim().to_owned()))
            .collect();
        let header = |name: &str| {
            headers
                .iter()
                .find(|(n, _)| n == name)
                .map(|(_, v)| v.clone())
        };
        let range = header("range");
        log.lock().unwrap().push(Seen {
            conn,
            path: path.clone(),
            range: range.clone(),
            authorization: header("authorization"),
        });
        let body: &[u8] = match path.as_str() {
            "/bucket/data.csv" => data,
            "/bucket/data.csv.idx" => idx,
            p if p.starts_with("/hit") => b"ok",
            _ => b"",
        };
        let (status, extra, payload) = if body.is_empty() {
            (404, String::new(), Vec::new())
        } else if let Some(r) = range.as_deref().and_then(|r| r.strip_prefix("bytes=")) {
            let (a, b) = r.split_once('-').unwrap();
            let a: usize = a.parse().unwrap();
            let b: usize = b.parse::<usize>().unwrap().min(body.len() - 1);
            (
                206,
                format!("Content-Range: bytes {a}-{b}/{}\r\n", body.len()),
                body[a..=b].to_vec(),
            )
        } else {
            (200, String::new(), body.to_vec())
        };
        let resp = format!(
            "HTTP/1.1 {status} X\r\nContent-Length: {}\r\n{extra}\r\n",
            payload.len()
        );
        let mut out = resp.into_bytes();
        if method != "HEAD" {
            out.extend_from_slice(&payload);
        }
        if stream
            .write_all(&out)
            .and_then(|()| stream.flush())
            .is_err()
        {
            return;
        }
    }
}

/// One loopback server (HTTPS when `tls` is set): `/bucket/data.csv[.idx]` (S3 path-style,
/// Range-aware) and the load target `/hit?id=<n>`.
fn spawn_mock(data: Vec<u8>, idx: Vec<u8>, tls: Option<Arc<rustls::ServerConfig>>) -> (u16, Log) {
    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port();
    let log: Log = Arc::new(Mutex::new(Vec::new()));
    let log2 = Arc::clone(&log);
    let data = Arc::new(data);
    let idx = Arc::new(idx);
    let next_conn = Arc::new(AtomicU64::new(0));
    std::thread::spawn(move || {
        for stream in listener.incoming() {
            let Ok(stream) = stream else { return };
            let conn = next_conn.fetch_add(1, Ordering::Relaxed);
            let (log, data, idx, tls) = (
                Arc::clone(&log2),
                Arc::clone(&data),
                Arc::clone(&idx),
                tls.clone(),
            );
            std::thread::spawn(move || match tls {
                Some(cfg) => {
                    let Ok(server) = rustls::ServerConnection::new(cfg) else {
                        return;
                    };
                    let tls_stream = rustls::StreamOwned::new(server, stream);
                    serve_conn(tls_stream, conn, &log, &data, &idx);
                }
                None => serve_conn(stream, conn, &log, &data, &idx),
            });
        }
    });
    (port, log)
}

fn assert_sigv4(auth: Option<&str>, path: &str) {
    let auth = auth.unwrap_or_else(|| panic!("unsigned object-store request {path}"));
    assert!(
        auth.starts_with(&format!("AWS4-HMAC-SHA256 Credential={ACCESS_KEY}/")),
        "bad SigV4 credential scope for {path}: {auth}"
    );
    assert!(auth.contains("/us-east-1/s3/aws4_request"), "{auth}");
    let signed = auth
        .split("SignedHeaders=")
        .nth(1)
        .and_then(|s| s.split(',').next())
        .unwrap_or_default();
    for h in ["host", "x-amz-content-sha256", "x-amz-date"] {
        assert!(signed.split(';').any(|s| s == h), "{h} not signed: {auth}");
    }
    let sig = auth.split("Signature=").nth(1).unwrap_or_default();
    assert_eq!(sig.len(), 64, "{auth}");
    assert!(sig.bytes().all(|b| b.is_ascii_hexdigit()), "{auth}");
    assert!(!auth.contains(SECRET_KEY));
}

fn feeder_spec(target_port: u16, s3_port: u16) -> loadbench_core::config::Spec {
    let yaml = format!(
        r#"
version: "1"
kind: "http"
target: "http://127.0.0.1:{target_port}"
phases:
  - name: "p1"
    executor: "constant-vus"
    vus: 3
    duration: "4s"
feeders:
  users:
    path: "s3://bucket/data.csv"
    mode: "unique"
    on_exhausted: "stop"
    object_store:
      endpoint_url: "https://127.0.0.1:{s3_port}"
      region: "us-east-1"
      credentials:
        source: "static"
        access_key_id: "${{FEEDER_AWS_ACCESS_KEY_ID}}"
        secret_access_key: "${{FEEDER_AWS_SECRET_ACCESS_KEY}}"
scenarios:
  - name: "consume"
    steps:
      - name: "hit"
        get: "/hit?id={{{{users.id}}}}"
        checks:
          - status: 200
"#
    );
    let env = MapEnv(BTreeMap::from([
        ("FEEDER_AWS_ACCESS_KEY_ID", ACCESS_KEY),
        ("FEEDER_AWS_SECRET_ACCESS_KEY", SECRET_KEY),
    ]));
    validate_str_with_env(
        &yaml,
        &env,
        EnvOptions {
            allow_unresolved_env: false,
        },
    )
    .unwrap()
    .spec
    .unwrap()
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn three_workers_consume_every_unique_s3_row_exactly_once_within_their_shards() {
    let data = data();
    let index = index_for(&data);
    let (ca_pem, tls_cfg) = test_tls();
    let (s3_port, log) = spawn_mock(data.clone(), index.encode().unwrap(), Some(tls_cfg));
    let (target_port, hits_log) = spawn_mock(Vec::new(), Vec::new(), None);

    let spec = feeder_spec(target_port, s3_port);
    let spec_yaml = serde_json::to_string(&prepare_worker_spec(&spec).unwrap()).unwrap();
    assert!(spec_yaml.contains(SECRET_KEY), "resolved before stripping");

    let loopback = CidrPermissions {
        allow_loopback: true,
        ..CidrPermissions::default()
    };
    let policy = OperatorPolicy {
        cidrs: loopback,
        ..OperatorPolicy::default()
    };

    // The S3 endpoint certificate is really verified: without the test CA the coordinator
    // cannot load the `.idx` sidecar, so the unique feeder refuses to start (S3-1).
    let untrusting = CoordinatorState::new("run-no-ca", Duration::from_millis(100), None)
        .with_operator_policy(policy.clone());
    let mut probe = StartRunCommand {
        run_id: "run-no-ca".to_string(),
        spec_yaml: spec_yaml.clone(),
        ..StartRunCommand::default()
    };
    let err = untrusting
        .prepare_feeder_sharding(&mut probe)
        .await
        .expect_err("untrusted HTTPS endpoint must not be indexed");
    assert!(err.to_string().contains("feeder 'users'"), "{err}");
    assert!(
        log.lock()
            .unwrap()
            .iter()
            .all(|s| s.path != "/bucket/data.csv.idx"),
        "no request may complete over an unverified TLS session"
    );

    let coord_state = Arc::new(
        CoordinatorState::new("run-feeder-shard", Duration::from_millis(100), None)
            .with_operator_policy(policy)
            .with_feeder_tls_ca_pem(Some(ca_pem.clone())),
    );
    let (coord_tx, coord_rx) = watch::channel(false);
    let (coord_addr, coord_handle) = spawn_coordinator_server(
        "127.0.0.1:0".parse().unwrap(),
        Arc::clone(&coord_state),
        None,
        coord_rx,
    )
    .await
    .unwrap();

    let template = StartRunCommand {
        run_id: "run-feeder-shard".to_string(),
        target_url: spec.target.clone(),
        rate_per_sec: 0,
        vus: 3,
        max_in_flight: 3,
        max_rps: 0,
        duration_ms: 4_000,
        start_at_unix_ms: 0,
        global_vu_offset: 0,
        spec_yaml,
        proto_bundle: None,
        connections: None,
        max_estimated_cost_nano_usd: None,
        llm_operator_managed: false,
        llm_operator_pricing: Vec::new(),
        feeder_shards: Vec::new(),
        feeder_secrets: Vec::new(),
        phase_allocations: Vec::new(),
        feeder_bundles: Vec::new(),
        ..StartRunCommand::default()
    };

    // The coordinator strips the credentials out of the worker spec and indexes the feeder.
    let mut inspected = template.clone();
    let sources = coord_state
        .prepare_feeder_sharding(&mut inspected)
        .await
        .unwrap();
    assert_eq!(sources.len(), 1);
    assert_eq!(sources[0].feeder_name, "users");
    assert_eq!(sources[0].offsets.len(), ROWS);
    assert!(!inspected.spec_yaml.contains(SECRET_KEY));
    assert!(!inspected.spec_yaml.contains(ACCESS_KEY));
    let mut secret_names: Vec<&str> = inspected
        .feeder_secrets
        .iter()
        .map(|e| e.name.as_str())
        .collect();
    secret_names.sort_unstable();
    assert_eq!(
        secret_names,
        vec![
            "feeders/users/object_store/credentials/access_key_id",
            "feeders/users/object_store/credentials/secret_access_key",
        ]
    );
    assert!(inspected.feeder_secrets.iter().all(|e| e.is_secret));
    // The coordinator's index fetch was SigV4 signed too.
    for s in log.lock().unwrap().iter() {
        assert_sigv4(s.authorization.as_deref(), &s.path);
    }
    log.lock().unwrap().clear();

    let sec = EndpointSecurityConfig {
        endpoint: format!("http://{coord_addr}"),
        token: None,
        allow_insecure_http: true,
        ca_cert_pem: None,
        client_cert_pem: None,
        client_key_pem: None,
        ca_pin_sha256: None,
    };
    let ceiling = WorkerPolicyCeiling::from_file_and_overrides(
        None,
        &OperatorCliOverrides {
            allow_loopback: Some(true),
            ..Default::default()
        },
    )
    .unwrap();

    let ids = ["w1", "w2", "w3"];
    let mut states = Vec::new();
    let mut handles = Vec::new();
    for id in ids {
        let st = Arc::new(WorkerRuntimeState::new(id));
        states.push(Arc::clone(&st));
        let s = sec.clone();
        let c = ceiling.clone();
        let (_tx, rx) = watch::channel(false);
        // Workers trust the S3 endpoint through their `--tls-ca` bundle.
        let opts = WorkerSessionOptions {
            tls_ca_pem: Some(ca_pem.clone()),
            ..WorkerSessionOptions::default()
        };
        handles.push(tokio::spawn(async move {
            run_worker_session_with_options(
                &s,
                id.to_string(),
                c,
                st,
                rx,
                ConnectRetryConfig::default(),
                opts,
            )
            .await
        }));
    }
    tokio::time::timeout(Duration::from_secs(5), async {
        while coord_state.connected_control_count().await < 3 {
            tokio::time::sleep(Duration::from_millis(15)).await;
        }
    })
    .await
    .unwrap();

    let (delivered, _) = coord_state
        .try_broadcast_start_run_scheduled(template)
        .await
        .unwrap();
    assert_eq!(delivered, 3);

    // Wait until every worker finishes before asserting exact-once consumption.
    tokio::time::timeout(Duration::from_secs(15), async {
        while !coord_state.all_workers_finished().await {
            tokio::time::sleep(Duration::from_millis(25)).await;
        }
    })
    .await
    .unwrap();
    // Let any stray (duplicate) request land before asserting.
    tokio::time::sleep(Duration::from_millis(150)).await;

    let seen = log.lock().unwrap().clone();
    let target_seen = hits_log.lock().unwrap().clone();

    // Every row consumed exactly once across the cluster.
    let mut hits: HashMap<u64, usize> = HashMap::new();
    for s in target_seen.iter().filter(|s| s.path.starts_with("/hit")) {
        let id: u64 = s.path.trim_start_matches("/hit?id=").parse().unwrap();
        *hits.entry(id).or_default() += 1;
    }
    for id in 0..ROWS as u64 {
        assert_eq!(hits.get(&id), Some(&1), "row {id} hits: {hits:?}");
    }
    assert_eq!(hits.len(), ROWS, "unexpected ids: {hits:?}");

    // Workers (ordered by worker_id) each read only inside their own shard. Each worker has
    // its own connection pool and the mock keeps connections alive, so a TLS connection is
    // attributed to exactly one worker: every connection must stay inside a single shard.
    let plan = FeederShardPlan::plan_offsets(
        &index.offsets,
        index.file_len,
        FeederMode::Unique,
        3,
        3,
        &[],
        0,
    )
    .unwrap();
    let mut touched = [false; 3];
    let mut data_requests = 0usize;
    let mut conn_owner: HashMap<u64, usize> = HashMap::new();
    for s in seen.iter().filter(|s| s.path.starts_with("/bucket/")) {
        assert_sigv4(s.authorization.as_deref(), &s.path);
        if s.path != "/bucket/data.csv" {
            assert_eq!(s.path, "/bucket/data.csv.idx");
            continue;
        }
        data_requests += 1;
        let range = s
            .range
            .as_deref()
            .and_then(|r| r.strip_prefix("bytes="))
            .unwrap_or_else(|| panic!("unranged data GET"));
        let (a, b) = range.split_once('-').unwrap();
        let (a, b): (u64, u64) = (a.parse().unwrap(), b.parse::<u64>().unwrap() + 1);
        let owner = plan
            .shards
            .iter()
            .position(|sh| sh.byte_start <= a && b <= sh.byte_end)
            .unwrap_or_else(|| panic!("range [{a},{b}) crosses or leaves every shard"));
        let first = *conn_owner.entry(s.conn).or_insert(owner);
        assert_eq!(
            first, owner,
            "connection {} read from shards {first} and {owner}",
            s.conn
        );
        touched[owner] = true;
    }
    assert!(data_requests >= 3);
    assert_eq!(touched, [true; 3], "every worker read its own shard");
    let owners: BTreeSet<usize> = conn_owner.values().copied().collect();
    assert_eq!(owners.len(), 3, "three workers, three disjoint readers");

    // Feeder credentials are tainted on every worker.
    for st in &states {
        assert!(st.secret_store.redactor().is_globally_tainted(SECRET_KEY));
    }

    let _ = coord_state.broadcast_stop("run-feeder-shard", "done").await;
    for h in handles {
        let _ = tokio::time::timeout(Duration::from_secs(3), h).await;
    }
    let _ = coord_tx.send(true);
    let _ = coord_handle.await;
}

/// S3-1: a `unique` feeder whose `.idx` sidecar is missing must fail the run start (naming the
/// feeder, never a credential) instead of letting every worker open the whole object.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn unique_feeder_with_missing_idx_fails_run_start_closed() {
    let (ca_pem, tls_cfg) = test_tls();
    let (s3_port, log) = spawn_mock(data(), Vec::new(), Some(tls_cfg));
    let (target_port, hits_log) = spawn_mock(Vec::new(), Vec::new(), None);
    let spec = feeder_spec(target_port, s3_port);
    let spec_yaml = serde_json::to_string(&prepare_worker_spec(&spec).unwrap()).unwrap();
    let coord_state = Arc::new(
        CoordinatorState::new("run-missing-idx", Duration::from_millis(100), None)
            .with_operator_policy(OperatorPolicy {
                cidrs: CidrPermissions {
                    allow_loopback: true,
                    ..CidrPermissions::default()
                },
                ..OperatorPolicy::default()
            })
            .with_feeder_tls_ca_pem(Some(ca_pem)),
    );
    let (coord_tx, coord_rx) = watch::channel(false);
    let (coord_addr, coord_handle) = spawn_coordinator_server(
        "127.0.0.1:0".parse().unwrap(),
        Arc::clone(&coord_state),
        None,
        coord_rx,
    )
    .await
    .unwrap();
    let sec = EndpointSecurityConfig {
        endpoint: format!("http://{coord_addr}"),
        token: None,
        allow_insecure_http: true,
        ca_cert_pem: None,
        client_cert_pem: None,
        client_key_pem: None,
        ca_pin_sha256: None,
    };
    let ceiling = WorkerPolicyCeiling::from_file_and_overrides(
        None,
        &OperatorCliOverrides {
            allow_loopback: Some(true),
            ..Default::default()
        },
    )
    .unwrap();
    let mut handles = Vec::new();
    for id in ["w1", "w2", "w3"] {
        let st = Arc::new(WorkerRuntimeState::new(id));
        let s = sec.clone();
        let c = ceiling.clone();
        let (_tx, rx) = watch::channel(false);
        handles.push(tokio::spawn(async move {
            run_worker_session_with_options(
                &s,
                id.to_string(),
                c,
                st,
                rx,
                ConnectRetryConfig::default(),
                WorkerSessionOptions::default(),
            )
            .await
        }));
    }
    tokio::time::timeout(Duration::from_secs(5), async {
        while coord_state.connected_control_count().await < 3 {
            tokio::time::sleep(Duration::from_millis(15)).await;
        }
    })
    .await
    .unwrap();

    let cmd = StartRunCommand {
        run_id: "run-missing-idx".to_string(),
        target_url: spec.target.clone(),
        rate_per_sec: 0,
        vus: 3,
        max_in_flight: 3,
        max_rps: 0,
        duration_ms: 2_000,
        start_at_unix_ms: 0,
        global_vu_offset: 0,
        spec_yaml,
        proto_bundle: None,
        connections: None,
        max_estimated_cost_nano_usd: None,
        llm_operator_managed: false,
        llm_operator_pricing: Vec::new(),
        feeder_shards: Vec::new(),
        feeder_secrets: Vec::new(),
        phase_allocations: Vec::new(),
        feeder_bundles: Vec::new(),
        ..StartRunCommand::default()
    };
    let err = coord_state
        .try_broadcast_start_run_scheduled(cmd)
        .await
        .expect_err("unique feeder without .idx must not start");
    let msg = err.to_string();
    assert!(msg.contains("feeder 'users'"), "{msg}");
    assert!(msg.contains("cannot be sharded"), "{msg}");
    assert!(!msg.contains(SECRET_KEY), "{msg}");
    assert!(!msg.contains(ACCESS_KEY), "{msg}");

    // Nothing was dispatched: no worker fetched data or hit the target.
    assert!(!coord_state.is_run_dispatched());
    let s3_requests_at_refusal = log.lock().unwrap().len();
    tokio::time::sleep(Duration::from_millis(150)).await;
    assert!(!coord_state.is_run_dispatched());
    let seen = log.lock().unwrap().clone();
    assert_eq!(
        seen.len(),
        s3_requests_at_refusal,
        "no additional S3 requests after refused start: {seen:?}"
    );
    assert!(
        seen.iter().any(|s| s.path == "/bucket/data.csv.idx"),
        "the coordinator tried the sidecar: {seen:?}"
    );
    assert!(
        seen.iter().all(|s| s.path == "/bucket/data.csv.idx"),
        "unexpected requests after refused start: {seen:?}"
    );
    assert!(hits_log.lock().unwrap().is_empty(), "no worker ran");

    for h in handles {
        h.abort();
    }
    let _ = coord_tx.send(true);
    let _ = coord_handle.await;
}

fn feeder_spec_with_mode(
    target_port: u16,
    s3_port: u16,
    mode: &str,
    phase_yaml: &str,
    on_exhausted: &str,
) -> loadbench_core::config::Spec {
    let yaml = format!(
        r#"
version: "1"
kind: "http"
target: "http://127.0.0.1:{target_port}"
phases:
{phase_yaml}
feeders:
  users:
    path: "s3://bucket/data.csv"
    mode: "{mode}"
    on_exhausted: "{on_exhausted}"
    object_store:
      endpoint_url: "https://127.0.0.1:{s3_port}"
      region: "us-east-1"
      credentials:
        source: "static"
        access_key_id: "${{FEEDER_AWS_ACCESS_KEY_ID}}"
        secret_access_key: "${{FEEDER_AWS_SECRET_ACCESS_KEY}}"
scenarios:
  - name: "consume"
    steps:
      - name: "hit"
        get: "/hit?id={{{{users.id}}}}"
        checks:
          - status: 200
"#
    );
    let env = MapEnv(BTreeMap::from([
        ("FEEDER_AWS_ACCESS_KEY_ID", ACCESS_KEY),
        ("FEEDER_AWS_SECRET_ACCESS_KEY", SECRET_KEY),
    ]));
    validate_str_with_env(
        &yaml,
        &env,
        EnvOptions {
            allow_unresolved_env: false,
        },
    )
    .unwrap()
    .spec
    .unwrap()
}

async fn run_three_worker_s3_cluster(
    run_id: &str,
    spec: &loadbench_core::config::Spec,
    ca_pem: Vec<u8>,
    vus: u64,
    max_in_flight: u64,
    rate_per_sec: u64,
    duration_ms: u64,
) -> (Vec<Arc<WorkerRuntimeState>>, Arc<CoordinatorState>) {
    let spec_yaml = serde_json::to_string(&prepare_worker_spec(spec).unwrap()).unwrap();
    let policy = OperatorPolicy {
        cidrs: CidrPermissions {
            allow_loopback: true,
            ..CidrPermissions::default()
        },
        ..OperatorPolicy::default()
    };
    let coord_state = Arc::new(
        CoordinatorState::new(run_id, Duration::from_millis(100), None)
            .with_operator_policy(policy)
            .with_feeder_tls_ca_pem(Some(ca_pem.clone())),
    );
    let (coord_tx, coord_rx) = watch::channel(false);
    let (coord_addr, coord_handle) = spawn_coordinator_server(
        "127.0.0.1:0".parse().unwrap(),
        Arc::clone(&coord_state),
        None,
        coord_rx,
    )
    .await
    .unwrap();
    let sec = EndpointSecurityConfig {
        endpoint: format!("http://{coord_addr}"),
        token: None,
        allow_insecure_http: true,
        ca_cert_pem: None,
        client_cert_pem: None,
        client_key_pem: None,
        ca_pin_sha256: None,
    };
    let ceiling = WorkerPolicyCeiling::from_file_and_overrides(
        None,
        &OperatorCliOverrides {
            allow_loopback: Some(true),
            ..Default::default()
        },
    )
    .unwrap();

    let mut states = Vec::new();
    let mut handles = Vec::new();
    for id in ["w1", "w2", "w3"] {
        let st = Arc::new(WorkerRuntimeState::new(id));
        states.push(Arc::clone(&st));
        let s = sec.clone();
        let c = ceiling.clone();
        let (_tx, rx) = watch::channel(false);
        let opts = WorkerSessionOptions {
            tls_ca_pem: Some(ca_pem.clone()),
            ..WorkerSessionOptions::default()
        };
        handles.push(tokio::spawn(async move {
            run_worker_session_with_options(
                &s,
                id.to_string(),
                c,
                st,
                rx,
                ConnectRetryConfig::default(),
                opts,
            )
            .await
        }));
    }
    tokio::time::timeout(Duration::from_secs(5), async {
        while coord_state.connected_control_count().await < 3 {
            tokio::time::sleep(Duration::from_millis(15)).await;
        }
    })
    .await
    .unwrap();

    let template = StartRunCommand {
        run_id: run_id.to_string(),
        target_url: spec.target.clone(),
        rate_per_sec,
        vus,
        max_in_flight,
        max_rps: 0,
        duration_ms,
        start_at_unix_ms: 0,
        global_vu_offset: 0,
        spec_yaml,
        proto_bundle: None,
        connections: None,
        max_estimated_cost_nano_usd: None,
        llm_operator_managed: false,
        llm_operator_pricing: Vec::new(),
        feeder_shards: Vec::new(),
        feeder_secrets: Vec::new(),
        phase_allocations: Vec::new(),
        feeder_bundles: Vec::new(),
        ..StartRunCommand::default()
    };
    let delivered = coord_state.try_broadcast_start_run(template).await.unwrap();
    assert_eq!(delivered, 3);

    tokio::time::timeout(Duration::from_secs(15), async {
        while !coord_state.all_workers_finished().await {
            tokio::time::sleep(Duration::from_millis(25)).await;
        }
    })
    .await
    .unwrap();

    let _ = coord_state.broadcast_stop(run_id, "done").await;
    for h in handles {
        let _ = tokio::time::timeout(Duration::from_secs(3), h).await;
    }
    let _ = coord_tx.send(true);
    let _ = coord_handle.await;
    (states, coord_state)
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn three_workers_zipf_s3_feeder_with_idx_shards_and_serves_valid_rows() {
    let data = data();
    let index = index_for(&data);
    let (ca_pem, tls_cfg) = test_tls();
    let (s3_port, log) = spawn_mock(data, index.encode().unwrap(), Some(tls_cfg));
    let (target_port, hits_log) = spawn_mock(Vec::new(), Vec::new(), None);

    let spec = feeder_spec_with_mode(
        target_port,
        s3_port,
        "zipf",
        "  - name: \"p1\"\n    executor: \"constant-vus\"\n    vus: 3\n    duration: \"250ms\"",
        "wrap",
    );
    let (states, _) = run_three_worker_s3_cluster("run-zipf-s3", &spec, ca_pem, 3, 3, 0, 250).await;

    let seen = log.lock().unwrap().clone();
    let target_seen = hits_log.lock().unwrap().clone();
    let hit_ids: Vec<u64> = target_seen
        .iter()
        .filter(|s| s.path.starts_with("/hit"))
        .map(|s| s.path.trim_start_matches("/hit?id=").parse().unwrap())
        .collect();
    assert!(!hit_ids.is_empty(), "workers must serve zipf requests");
    assert!(hit_ids.iter().all(|&id| id < ROWS as u64), "{hit_ids:?}");

    let plan = FeederShardPlan::plan_offsets(
        &index.offsets,
        index.file_len,
        FeederMode::Zipf,
        3,
        3,
        &[],
        loadbench_cluster::feeder_shard::feeder_base_seed("run-zipf-s3"),
    )
    .unwrap();
    let full_shard = &plan.shards[0];
    let mut conns = BTreeSet::new();
    for s in seen.iter().filter(|s| s.path == "/bucket/data.csv") {
        assert_sigv4(s.authorization.as_deref(), &s.path);
        let range = s
            .range
            .as_deref()
            .and_then(|r| r.strip_prefix("bytes="))
            .unwrap();
        let (a, b) = range.split_once('-').unwrap();
        let (a, b): (u64, u64) = (a.parse().unwrap(), b.parse::<u64>().unwrap() + 1);
        assert!(
            full_shard.byte_start <= a && b <= full_shard.byte_end,
            "range [{a},{b}) outside zipf shard [{},{})",
            full_shard.byte_start,
            full_shard.byte_end
        );
        conns.insert(s.conn);
    }
    assert!(
        conns.len() >= 3,
        "expected at least 3 distinct worker connections reading zipf feeder, got {conns:?}"
    );
    for st in &states {
        assert!(st.secret_store.redactor().is_globally_tainted(SECRET_KEY));
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn three_workers_per_vu_constant_vus_s3_feeder_reads_disjoint_shards() {
    let data = data();
    let index = index_for(&data);
    let (ca_pem, tls_cfg) = test_tls();
    let (s3_port, log) = spawn_mock(data, index.encode().unwrap(), Some(tls_cfg));
    let (target_port, hits_log) = spawn_mock(Vec::new(), Vec::new(), None);

    let spec = feeder_spec_with_mode(
        target_port,
        s3_port,
        "per_vu",
        "  - name: \"p1\"\n    executor: \"constant-vus\"\n    vus: 6\n    duration: \"250ms\"",
        "wrap",
    );
    let (states, _) =
        run_three_worker_s3_cluster("run-per-vu-cvus", &spec, ca_pem, 6, 6, 0, 250).await;

    let target_seen = hits_log.lock().unwrap().clone();
    let hit_ids: BTreeSet<u64> = target_seen
        .iter()
        .filter(|s| s.path.starts_with("/hit"))
        .map(|s| s.path.trim_start_matches("/hit?id=").parse().unwrap())
        .collect();
    assert_eq!(
        hit_ids,
        (0..6u64).collect::<BTreeSet<_>>(),
        "6 VUs across 3 workers must hit disjoint rows 0..6"
    );

    let plan = FeederShardPlan::plan_offsets(
        &index.offsets,
        index.file_len,
        FeederMode::PerVu,
        3,
        6,
        &[(0, 2), (2, 4), (4, 6)],
        0,
    )
    .unwrap();
    let seen = log.lock().unwrap().clone();
    let mut touched = [false; 3];
    let mut conn_owner: HashMap<u64, usize> = HashMap::new();
    for s in seen.iter().filter(|s| s.path == "/bucket/data.csv") {
        assert_sigv4(s.authorization.as_deref(), &s.path);
        let range = s
            .range
            .as_deref()
            .and_then(|r| r.strip_prefix("bytes="))
            .unwrap();
        let (a, b) = range.split_once('-').unwrap();
        let (a, b): (u64, u64) = (a.parse().unwrap(), b.parse::<u64>().unwrap() + 1);
        let owner = plan
            .shards
            .iter()
            .position(|sh| sh.byte_start <= a && b <= sh.byte_end)
            .unwrap_or_else(|| panic!("range [{a},{b}) crosses per_vu shard boundaries"));
        let first = *conn_owner.entry(s.conn).or_insert(owner);
        assert_eq!(first, owner);
        touched[owner] = true;
    }
    assert_eq!(touched, [true; 3], "all 3 workers read their per_vu shard");
    for st in &states {
        assert!(st.secret_store.redactor().is_globally_tainted(SECRET_KEY));
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn three_workers_per_vu_arrival_rate_s3_feeder_shards_by_max_in_flight() {
    let data = data();
    let index = index_for(&data);
    let (ca_pem, tls_cfg) = test_tls();
    let (s3_port, log) = spawn_mock(data, index.encode().unwrap(), Some(tls_cfg));
    let (target_port, hits_log) = spawn_mock(Vec::new(), Vec::new(), None);

    // H7: arrival-rate executor has `vus = 0` and shards `per_vu` by `max_in_flight = 6` (2 per worker).
    let spec = feeder_spec_with_mode(
        target_port,
        s3_port,
        "per_vu",
        "  - name: \"p1\"\n    executor: \"constant-arrival-rate\"\n    rate: 30\n    max_in_flight: 6\n    duration: \"250ms\"",
        "wrap",
    );
    let (_states, _) =
        run_three_worker_s3_cluster("run-per-vu-arrival", &spec, ca_pem, 0, 6, 30, 250).await;

    let target_seen = hits_log.lock().unwrap().clone();
    let hit_ids: BTreeSet<u64> = target_seen
        .iter()
        .filter(|s| s.path.starts_with("/hit"))
        .map(|s| s.path.trim_start_matches("/hit?id=").parse().unwrap())
        .collect();
    assert!(!hit_ids.is_empty(), "arrival-rate workers must hit target");
    assert!(
        hit_ids.iter().all(|&id| id < 6),
        "per_vu arrival-rate with max_in_flight=6 must only touch rows 0..6, got {hit_ids:?}"
    );

    let plan = FeederShardPlan::plan_offsets(
        &index.offsets,
        index.file_len,
        FeederMode::PerVu,
        3,
        6,
        &[(0, 2), (2, 4), (4, 6)],
        0,
    )
    .unwrap();
    let seen = log.lock().unwrap().clone();
    let mut touched = [false; 3];
    let mut conn_owner: HashMap<u64, usize> = HashMap::new();
    for s in seen.iter().filter(|s| s.path == "/bucket/data.csv") {
        assert_sigv4(s.authorization.as_deref(), &s.path);
        let range = s
            .range
            .as_deref()
            .and_then(|r| r.strip_prefix("bytes="))
            .unwrap();
        let (a, b) = range.split_once('-').unwrap();
        let (a, b): (u64, u64) = (a.parse().unwrap(), b.parse::<u64>().unwrap() + 1);
        let owner = plan
            .shards
            .iter()
            .position(|sh| sh.byte_start <= a && b <= sh.byte_end)
            .unwrap_or_else(|| panic!("range [{a},{b}) crosses arrival-rate per_vu shard"));
        let first = *conn_owner.entry(s.conn).or_insert(owner);
        assert_eq!(first, owner);
        touched[owner] = true;
    }
    assert_eq!(
        touched, [true; 3],
        "all 3 workers read their arrival-rate shard"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn m5_credentials_file_is_preloaded_and_tainted_before_load_index() {
    use loadbench_cluster::feeder_shard::{
        feeder_credentials_file_key, load_feeder_shard_sources, preload_feeder_credentials_files,
        strip_feeder_credentials_files, taint_all_feeder_credentials,
    };
    use loadbench_core::config::{
        AwsCredentialSource, FeederConfig, FeederObjectStoreConfig, ObjectStoreCredentials,
        OnExhausted, Spec,
    };
    use loadbench_core::engine::secret_files::SecretFileSource;
    use loadbench_core::feeders::ObjectStoreAuthOptions;
    use loadbench_core::safety::{Redactor, SsrfPolicy};
    use loadbench_core::transport::aws_credentials::{
        AwsCredentialEndpoints, AwsCredentialProviderOptions,
    };

    const SECRET_SA: &str = r#"{"type":"service_account","client_email":"sa@test.iam.gserviceaccount.com","private_key":"sa-key-secret-not-real"}"#;
    const SECRET_WI: &str = "web-identity-secret-token-not-real";
    let dir = std::env::temp_dir().join(format!("lb_m5_creds_{}", uuid::Uuid::new_v4()));
    std::fs::create_dir_all(&dir).unwrap();
    let creds_path = dir.join("sa.json");
    let wi_path = dir.join("wi.jwt");
    std::fs::write(&creds_path, SECRET_SA).unwrap();
    std::fs::write(&wi_path, SECRET_WI).unwrap();

    let (ca_pem, tls_cfg) = test_tls();
    let idx_bytes = index_for(&data()).encode().unwrap();
    let (s3_port, _) = spawn_mock(data(), idx_bytes, Some(tls_cfg));

    // Mock STS server for s3:// WebIdentity `credentials_file` load_index path.
    let sts_listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let sts_port = sts_listener.local_addr().unwrap().port();
    std::thread::spawn(move || {
        for stream in sts_listener.incoming() {
            let Ok(mut stream) = stream else { return };
            std::thread::spawn(move || {
                let mut buf = [0u8; 4096];
                let _ = stream.read(&mut buf);
                let xml = format!(
                    r#"<AssumeRoleWithWebIdentityResponse><AssumeRoleWithWebIdentityResult><Credentials><AccessKeyId>{ACCESS_KEY}</AccessKeyId><SecretAccessKey>{SECRET_KEY}</SecretAccessKey><SessionToken>sts-tok</SessionToken><Expiration>2099-01-01T00:00:00Z</Expiration></Credentials></AssumeRoleWithWebIdentityResult></AssumeRoleWithWebIdentityResponse>"#
                );
                let resp = format!(
                    "HTTP/1.1 200 OK\r\nContent-Type: application/xml\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{xml}",
                    xml.len()
                );
                let _ = stream.write_all(resp.as_bytes());
            });
        }
    });

    let mut spec: Spec = serde_json::from_value(serde_json::json!({
        "version": "1",
        "kind": "http",
        "target": "http://127.0.0.1:1",
        "phases": [{"name": "p", "executor": "constant-vus", "vus": 1, "duration": "1s"}],
        "scenarios": [{"name": "s", "steps": [{"name": "a", "get": "/"}]}],
    }))
    .unwrap();
    spec.feeders.insert(
        "shared_f".into(),
        FeederConfig {
            path: "gs://bucket/shared.csv".into(),
            mode: FeederMode::Shared,
            on_exhausted: OnExhausted::Stop,
            sensitive_columns: Vec::new(),
            object_store: Some({
                let mut os = FeederObjectStoreConfig::default();
                os.endpoint_url = Some(format!("https://127.0.0.1:{s3_port}"));
                os.credentials_file = Some(creds_path.display().to_string());
                os
            }),
        },
    );
    spec.feeders.insert(
        "users".into(),
        FeederConfig {
            path: "s3://bucket/data.csv".into(),
            mode: FeederMode::Unique,
            on_exhausted: OnExhausted::Stop,
            sensitive_columns: Vec::new(),
            object_store: Some({
                let mut os = FeederObjectStoreConfig::default();
                os.endpoint_url = Some(format!("https://127.0.0.1:{s3_port}"));
                os.region = Some("us-east-1".into());
                os.credentials_file = Some(wi_path.display().to_string());
                let mut creds = ObjectStoreCredentials::default();
                creds.source = Some(AwsCredentialSource::WebIdentity);
                os.credentials = Some(creds);
                os
            }),
        },
    );

    // 1. Preload + taint credentials_file for ALL modes (including Shared) BEFORE load_index.
    let preloaded =
        preload_feeder_credentials_files(&spec, &SecretFileSource::filesystem()).unwrap();
    let redactor = Redactor::new();
    taint_all_feeder_credentials(&spec, &preloaded, &redactor);
    assert!(redactor.is_globally_tainted(SECRET_SA));
    assert!(redactor.is_globally_tainted(SECRET_WI));

    let redactor2 = Redactor::new();
    let ssrf = SsrfPolicy {
        allow_loopback: Some(Vec::new()),
        ..Default::default()
    };
    let auth = ObjectStoreAuthOptions {
        secret_files: preloaded.clone(),
        custom_ca_pem: Some(ca_pem.clone()),
        aws: AwsCredentialProviderOptions {
            env: Arc::new(|k| {
                (k == "AWS_ROLE_ARN").then(|| "arn:aws:iam::123456789012:role/t".into())
            }),
            endpoints: AwsCredentialEndpoints {
                sts: Some(format!("http://127.0.0.1:{sts_port}")),
                imds: None,
            },
            ..Default::default()
        },
        ..Default::default()
    };
    let sources = load_feeder_shard_sources(&spec, &ssrf, &redactor2, &auth)
        .await
        .unwrap();
    assert_eq!(sources.len(), 1);
    assert_eq!(sources[0].feeder_name, "users");
    assert!(redactor2.is_globally_tainted(SECRET_SA));
    assert!(redactor2.is_globally_tainted(SECRET_WI));

    let mut stripped_only = spec.clone();
    let entries = strip_feeder_credentials_files(&mut stripped_only, &preloaded).unwrap();
    assert_eq!(entries.len(), 2);
    assert_eq!(
        stripped_only.feeders["users"]
            .object_store
            .as_ref()
            .unwrap()
            .credentials_file
            .as_deref(),
        Some(feeder_credentials_file_key("users").as_str())
    );

    // 2. Even if load_index fails on a sharded feeder using credentials_file, credentials_file
    // was already tainted in Redactor before load_index ran.
    let mut fail_spec = spec.clone();
    fail_spec.feeders.insert(
        "bad_gs".into(),
        FeederConfig {
            path: "gs://bucket/bad.csv".into(),
            mode: FeederMode::Unique,
            on_exhausted: OnExhausted::Stop,
            sensitive_columns: Vec::new(),
            object_store: Some({
                let mut os = FeederObjectStoreConfig::default();
                os.endpoint_url = Some(format!("https://127.0.0.1:{s3_port}"));
                os.credentials_file = Some(creds_path.display().to_string());
                os
            }),
        },
    );
    let redactor3 = Redactor::new();
    let err = load_feeder_shard_sources(&fail_spec, &ssrf, &redactor3, &auth)
        .await
        .expect_err("invalid SA private key fails load_index");
    assert!(!err.to_string().contains("sa-key-secret-not-real"), "{err}");
    assert!(redactor3.is_globally_tainted(SECRET_SA));

    // 3. CoordinatorState::prepare_feeder_sharding preloads credentials_file, runs load_index,
    // and replaces credentials_file with `feeder_credentials_file_key` in worker spec_yaml.
    let mut coord_spec = spec;
    coord_spec.feeders.get_mut("users").unwrap().object_store = Some({
        let mut os = FeederObjectStoreConfig::default();
        os.endpoint_url = Some(format!("https://127.0.0.1:{s3_port}"));
        os.region = Some("us-east-1".into());
        let mut creds = ObjectStoreCredentials::default();
        creds.source = Some(AwsCredentialSource::Static);
        creds.access_key_id = Some(ACCESS_KEY.into());
        creds.secret_access_key = Some(SECRET_KEY.into());
        os.credentials = Some(creds);
        os
    });
    let coord = CoordinatorState::new("run-m5", Duration::from_millis(100), None)
        .with_operator_policy(OperatorPolicy {
            cidrs: CidrPermissions {
                allow_loopback: true,
                ..CidrPermissions::default()
            },
            ..OperatorPolicy::default()
        })
        .with_feeder_tls_ca_pem(Some(ca_pem));
    let mut cmd = StartRunCommand {
        run_id: "run-m5".to_string(),
        spec_yaml: serde_json::to_string(&coord_spec).unwrap(),
        ..StartRunCommand::default()
    };
    let sharded = coord.prepare_feeder_sharding(&mut cmd).await.unwrap();
    assert_eq!(sharded.len(), 1);
    assert!(!cmd.spec_yaml.contains(&creds_path.display().to_string()));
    assert!(!cmd.spec_yaml.contains(SECRET_SA));
    let stripped_spec: Spec = serde_json::from_str(&cmd.spec_yaml).unwrap();
    assert_eq!(
        stripped_spec.feeders["shared_f"]
            .object_store
            .as_ref()
            .unwrap()
            .credentials_file
            .as_deref(),
        Some(feeder_credentials_file_key("shared_f").as_str())
    );
    assert_eq!(
        cmd.feeder_secrets
            .iter()
            .filter(|e| e.name.ends_with("/credentials_file"))
            .count(),
        1
    );
    assert!(
        cmd.feeder_secrets
            .iter()
            .filter(|e| e.name.ends_with("/credentials_file"))
            .all(|e| e.value == SECRET_SA)
    );

    let _ = std::fs::remove_dir_all(&dir);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn l2_zipf_403_probe_error_surfaces_and_query_fragment_sidecar_uri_is_probed() {
    use loadbench_core::config::{FeederConfig, OnExhausted, Spec};
    use loadbench_core::safety::{CidrPermissions, OperatorPolicy};

    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port();
    let seen_paths: Arc<Mutex<Vec<String>>> = Arc::new(Mutex::new(Vec::new()));
    let seen_srv = Arc::clone(&seen_paths);
    std::thread::spawn(move || {
        for stream in listener.incoming() {
            let Ok(mut stream) = stream else { return };
            let log = Arc::clone(&seen_srv);
            std::thread::spawn(move || {
                let mut buf = [0u8; 4096];
                let Ok(n) = stream.read(&mut buf) else {
                    return;
                };
                let head = String::from_utf8_lossy(&buf[..n]);
                let req_path = head
                    .lines()
                    .next()
                    .and_then(|l| l.split(' ').nth(1))
                    .unwrap_or_default()
                    .to_string();
                log.lock().unwrap().push(req_path.clone());
                let status = if req_path.contains("missing") {
                    "404 Not Found"
                } else {
                    "403 Forbidden"
                };
                let resp =
                    format!("HTTP/1.1 {status}\r\nContent-Length: 0\r\nConnection: close\r\n\r\n");
                let _ = stream.write_all(resp.as_bytes());
            });
        }
    });

    let policy = OperatorPolicy {
        cidrs: CidrPermissions {
            allow_loopback: true,
            ..CidrPermissions::default()
        },
        ..OperatorPolicy::default()
    };
    let coord = CoordinatorState::new("run-l2", Duration::from_millis(100), None)
        .with_operator_policy(policy);

    let make_spec = |path: &str, mode: FeederMode| -> Spec {
        let mut spec: Spec = serde_json::from_value(serde_json::json!({
            "version": "1",
            "kind": "http",
            "target": "http://127.0.0.1:1",
            "phases": [{"name": "p", "executor": "constant-vus", "vus": 1, "duration": "1s"}],
            "scenarios": [{"name": "s", "steps": [{"name": "a", "get": "/"}]}],
        }))
        .unwrap();
        spec.feeders.insert(
            "f".into(),
            FeederConfig {
                path: path.into(),
                mode,
                on_exhausted: OnExhausted::Stop,
                sensitive_columns: Vec::new(),
                object_store: None,
            },
        );
        spec
    };

    // 1. 403 on Zipf with `?query#fragment` must probe `/bucket/data.csv.idx?sig=1` and surface Err.
    let mut cmd_403 = StartRunCommand {
        run_id: "run-l2".into(),
        spec_yaml: serde_json::to_string(&make_spec(
            &format!("http://127.0.0.1:{port}/bucket/data.csv?sig=1#frag"),
            FeederMode::Zipf,
        ))
        .unwrap(),
        ..StartRunCommand::default()
    };
    let err = coord
        .prepare_feeder_sharding(&mut cmd_403)
        .await
        .expect_err("zipf 403 probe error must surface");
    assert!(err.to_string().contains("403"), "{err}");
    assert_eq!(
        seen_paths.lock().unwrap().as_slice(),
        &["/bucket/data.csv.idx?sig=1".to_string()]
    );

    // 2. 404 on Zipf falls back cleanly (Ok(empty)); 404 on PerVu fails closed.
    let mut cmd_404_zipf = StartRunCommand {
        run_id: "run-l2".into(),
        spec_yaml: serde_json::to_string(&make_spec(
            &format!("http://127.0.0.1:{port}/bucket/missing.csv?sig=2#frag"),
            FeederMode::Zipf,
        ))
        .unwrap(),
        ..StartRunCommand::default()
    };
    assert!(
        coord
            .prepare_feeder_sharding(&mut cmd_404_zipf)
            .await
            .unwrap()
            .is_empty()
    );

    let mut cmd_404_per_vu = StartRunCommand {
        run_id: "run-l2".into(),
        spec_yaml: serde_json::to_string(&make_spec(
            &format!("http://127.0.0.1:{port}/bucket/missing.csv?sig=2#frag"),
            FeederMode::PerVu,
        ))
        .unwrap(),
        ..StartRunCommand::default()
    };
    let err_pv = coord
        .prepare_feeder_sharding(&mut cmd_404_per_vu)
        .await
        .expect_err("per_vu 404 must fail closed");
    assert!(err_pv.to_string().contains("404"), "{err_pv}");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn three_workers_per_vu_mixed_constant_vus_and_arrival_rate_uses_max_slots() {
    let data = data();
    let index = index_for(&data);
    let (ca_pem, tls_cfg) = test_tls();
    let (s3_port, _log) = spawn_mock(data, index.encode().unwrap(), Some(tls_cfg));
    let (target_port, hits_log) = spawn_mock(Vec::new(), Vec::new(), None);

    // Regression for H7 mixed-phase bug: Phase 1 has vus=2 (slices: w1=1, w2=1, w3=0),
    // Phase 2 has arrival-rate max_in_flight=6 (slices: w1=2, w2=2, w3=2).
    // `plan_feeder_shards` must size each worker's per_vu slice by `vus.max(max_in_flight)` (2 each)
    // rather than `if use_vus { slice.vus } else { slice.max_in_flight }` so arrival-rate slots
    // `vu_id >= slice.vus` do not fail out-of-shard and workers with `vus == 0` do not get empty shards.
    let spec = feeder_spec_with_mode(
        target_port,
        s3_port,
        "per_vu",
        "  - name: \"warmup\"\n    executor: \"constant-vus\"\n    vus: 2\n    duration: \"100ms\"\n  - name: \"steady\"\n    executor: \"constant-arrival-rate\"\n    rate: 30\n    max_in_flight: 6\n    duration: \"250ms\"",
        "wrap",
    );
    let (_states, _) =
        run_three_worker_s3_cluster("run-per-vu-mixed", &spec, ca_pem, 2, 6, 30, 350).await;

    let target_seen = hits_log.lock().unwrap().clone();
    let hit_ids: BTreeSet<u64> = target_seen
        .iter()
        .filter(|s| s.path.starts_with("/hit"))
        .map(|s| s.path.trim_start_matches("/hit?id=").parse().unwrap())
        .collect();
    assert!(
        hit_ids.iter().any(|&id| id >= 2),
        "mixed constant-vus + arrival-rate per_vu must reach arrival-rate VU slots >= 2 across workers, got {hit_ids:?}"
    );
    assert!(
        hit_ids.iter().all(|&id| id < 6),
        "per_vu mixed phases with max(vus, max_in_flight)=6 must stay within rows 0..6, got {hit_ids:?}"
    );
}

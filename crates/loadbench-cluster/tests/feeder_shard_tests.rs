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
#![cfg(feature = "object-store")]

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
    let srv_params =
        rcgen::CertificateParams::new(vec!["127.0.0.1".to_string(), "localhost".to_string()])
            .unwrap();
    let srv_key = rcgen::KeyPair::generate().unwrap();
    let srv_cert = srv_params.signed_by(&srv_key, &ca_cert, &ca_key).unwrap();
    let key = rustls_pki_types::PrivateKeyDer::Pkcs8(rustls_pki_types::PrivatePkcs8KeyDer::from(
        srv_key.serialize_der(),
    ));
    let mut cfg = rustls::ServerConfig::builder_with_provider(Arc::new(
        rustls::crypto::ring::default_provider(),
    ))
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

    // Wait until every row was hit (or the run ends).
    tokio::time::timeout(Duration::from_secs(15), async {
        loop {
            let hits = hits_log
                .lock()
                .unwrap()
                .iter()
                .filter(|s| s.path.starts_with("/hit"))
                .count();
            if hits >= ROWS || coord_state.all_workers_finished().await {
                break;
            }
            tokio::time::sleep(Duration::from_millis(25)).await;
        }
    })
    .await
    .unwrap();
    // Let any stray (duplicate) request land before asserting.
    tokio::time::sleep(Duration::from_millis(300)).await;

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
    tokio::time::sleep(Duration::from_millis(500)).await;
    let seen = log.lock().unwrap().clone();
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

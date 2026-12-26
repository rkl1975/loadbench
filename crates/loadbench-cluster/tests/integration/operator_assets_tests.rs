//! ADR-0022 strict operator asset boundary end-to-end and adversarial integration tests.

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;

use loadbench_cluster::WorkerPolicyCeiling;
use loadbench_cluster::data_sync::{
    CoordinatorLifecycleOrchestrator, DEFAULT_MAX_BUNDLE_BYTES, FeederBundle,
    SECRET_KEY_AWS_WEB_IDENTITY_TOKEN, SECRET_KEY_MTLS_CLIENT_CERT_PEM,
    SECRET_KEY_MTLS_CLIENT_KEY_PEM,
};
use loadbench_cluster::grpc::{
    CoordinatorState, WorkerRuntimeState, WorkerSessionOptions,
    fetch_verified_feeder_bundle_with_session, run_worker_session_with_options,
    spawn_coordinator_server,
};
use loadbench_cluster::operator_assets::{
    AssetRefKind, MAX_WORKER_SPEC_BYTES, OperatorAssetPolicy, OperatorAssetResolver,
    PreparedAssetSet,
};
use loadbench_cluster::pb::cluster_service_client::ClusterServiceClient;
use loadbench_cluster::pb::{
    CompiledFeatures as PbCompiledFeatures, FeederBundleMeta, FeederBundleRequest,
    RegisterWorkerRequest, StartRunCommand,
};
use loadbench_core::config::{EnvOptions, ProcessEnv, Spec, validate_str_with_env};
use loadbench_core::safety::{OperatorCliOverrides, Redactor, SsrfPolicy};
use loadbench_core::transport::{
    DnsMode, DnsResolver, ShutdownController, TransportConfig, TransportPool,
};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;
use tokio::sync::{Mutex, watch};

use crate::common::{connect_plaintext_client, plaintext_sec, temp_certs_dir};

fn parse_spec(yaml: &str) -> Spec {
    validate_str_with_env(yaml, &ProcessEnv, EnvOptions::default())
        .expect("valid yaml")
        .spec
        .expect("materialized spec")
}

fn resolver_for(
    root: &Path,
    refs: &[(&str, AssetRefKind)],
    max_bundle_bytes: u64,
) -> OperatorAssetResolver {
    let mut asset_refs = BTreeMap::new();
    for (name, kind) in refs {
        asset_refs.insert((*name).to_string(), *kind);
    }
    OperatorAssetResolver::open(OperatorAssetPolicy {
        asset_root: Some(root.to_path_buf()),
        asset_refs,
        max_bundle_bytes,
        max_worker_spec_bytes: MAX_WORKER_SPEC_BYTES,
    })
    .expect("open resolver")
}

fn loopback_worker_ceiling() -> WorkerPolicyCeiling {
    WorkerPolicyCeiling::from_file_and_overrides(
        None,
        &OperatorCliOverrides {
            allow_loopback: Some(true),
            ..OperatorCliOverrides::default()
        },
    )
    .expect("loopback ceiling")
}

async fn spawn_recording_http_server() -> (std::net::SocketAddr, Arc<Mutex<Vec<String>>>) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let seen = Arc::new(Mutex::new(Vec::new()));
    let seen_srv = Arc::clone(&seen);
    tokio::spawn(async move {
        loop {
            let Ok((mut stream, _)) = listener.accept().await else {
                break;
            };
            let seen = Arc::clone(&seen_srv);
            tokio::spawn(async move {
                let mut buf = [0u8; 4096];
                if let Ok(n) = stream.read(&mut buf).await
                    && n > 0
                {
                    let req = String::from_utf8_lossy(&buf[..n]).into_owned();
                    seen.lock().await.push(req);
                }
                let resp = "HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok";
                let _ = stream.write_all(resp.as_bytes()).await;
            });
        }
    });
    (addr, seen)
}

fn temp_dir(label: &str) -> PathBuf {
    let dir = temp_certs_dir(label);
    std::fs::create_dir_all(dir.join("data")).unwrap();
    std::fs::create_dir_all(dir.join("creds")).unwrap();
    dir
}

#[tokio::test]
async fn strict_local_feeders_stream_bytes_without_worker_disk_reads_and_drop_on_reset() {
    let root = temp_dir("feeders_e2e");
    let csv_body = "user\nalice\nbob\ncarol\n";
    let jsonl_body = "{\"user\":\"d1\"}\n{\"user\":\"d2\"}\n";
    std::fs::write(root.join("data/users.csv"), csv_body).unwrap();
    std::fs::write(root.join("data/items.jsonl"), jsonl_body).unwrap();

    let (target_addr, seen) = spawn_recording_http_server().await;
    let resolver = resolver_for(
        &root,
        &[("data", AssetRefKind::ConfigMap)],
        DEFAULT_MAX_BUNDLE_BYTES,
    );
    let yaml = format!(
        r#"
version: "1"
kind: "http"
target: "http://{target_addr}"
safety:
  allow_hosts: ["127.0.0.1"]
feeders:
  users_shared:
    path: "data/users.csv"
    mode: "shared"
    on_exhausted: "wrap"
  users_unique:
    path: "data/users.csv"
    mode: "unique"
    on_exhausted: "stop"
  users_per_vu:
    path: "data/users.csv"
    mode: "per_vu"
  users_random:
    path: "data/users.csv"
    mode: "random"
  users_zipf:
    path: "data/items.jsonl"
    mode: "zipf"
phases:
  - name: "p1"
    executor: "constant-vus"
    vus: 2
    duration: "350ms"
scenarios:
  - name: "s1"
    steps:
      - get: "/hit?u={{{{users_shared.user}}}}&q={{{{users_unique.user}}}}&p={{{{users_per_vu.user}}}}&r={{{{users_random.user}}}}&z={{{{users_zipf.user}}}}"
"#
    );
    let spec = parse_spec(&yaml);
    let redactor = Redactor::new();
    let prepared = PreparedAssetSet::prepare(&spec, &resolver, &redactor).unwrap();
    // Mutate and delete the coordinator asset directory AFTER prepare to prove immutable snapshots.
    std::fs::remove_dir_all(&root).unwrap();

    let coord_state = Arc::new(CoordinatorState::new(
        "run-strict-feeders",
        Duration::from_millis(200),
        None,
    ));
    coord_state.register_prepared_assets(&prepared).await;
    let (shutdown_tx, shutdown_rx) = watch::channel(false);
    let (coord_addr, server_handle) = spawn_coordinator_server(
        "127.0.0.1:0".parse().unwrap(),
        Arc::clone(&coord_state),
        None,
        shutdown_rx,
    )
    .await
    .unwrap();

    // Mixed-version worker lacking strict_feeder_bundles is refused at registration.
    let mut legacy_client: ClusterServiceClient<_> = connect_plaintext_client(coord_addr).await;
    let legacy_reg = legacy_client
        .register_worker(RegisterWorkerRequest {
            worker_id: "legacy-w".to_string(),
            join_token: String::new(),
            max_rps_cap: 0,
            max_in_flight_cap: 0,
            client_time_unix_ms: 1,
            features: Some(PbCompiledFeatures {
                feeder_sharding: true,
                per_phase_sharding: true,
                strict_feeder_bundles: false,
                ..Default::default()
            }),
        })
        .await
        .unwrap()
        .into_inner();
    assert!(!legacy_reg.accepted);
    assert!(
        legacy_reg.reason.contains("strict_feeder_bundles"),
        "{}",
        legacy_reg.reason
    );

    let worker_state = Arc::new(WorkerRuntimeState::new("w-1"));
    let (w_tx, w_rx) = watch::channel(false);
    let worker_handle = tokio::spawn({
        let state = Arc::clone(&worker_state);
        async move {
            run_worker_session_with_options(
                &plaintext_sec(coord_addr),
                "w-1".to_string(),
                loopback_worker_ceiling(),
                state,
                w_rx,
                Default::default(),
                WorkerSessionOptions {
                    strict_operator_assets: true,
                    max_bundle_bytes: DEFAULT_MAX_BUNDLE_BYTES,
                    ..WorkerSessionOptions::default()
                },
            )
            .await
        }
    });

    tokio::time::timeout(Duration::from_secs(5), async {
        while coord_state.connected_control_count().await < 1 {
            tokio::time::sleep(Duration::from_millis(15)).await;
        }
    })
    .await
    .unwrap();

    // Verify run_id mismatch returns NotFound on StreamFeederBundle.
    let mismatch = legacy_client
        .stream_feeder_bundle(FeederBundleRequest {
            worker_id: "w-1".to_string(),
            run_id: "wrong-run".to_string(),
            feeder_name: "users_shared".to_string(),
        })
        .await
        .unwrap_err();
    assert_eq!(mismatch.code(), tonic::Code::NotFound);

    // Verify concurrent fanout returns exact verified bytes for multiple readers.
    let meta = prepared
        .feeder_bundle_metas
        .iter()
        .find(|m| m.feeder_name == "users_shared")
        .unwrap()
        .clone();
    let mut fanout = Vec::new();
    for _ in 0..4 {
        let mut c = connect_plaintext_client(coord_addr).await;
        let m = meta.clone();
        fanout.push(tokio::spawn(async move {
            fetch_verified_feeder_bundle_with_session(
                &mut c,
                "w-1",
                "run-strict-feeders",
                &m,
                DEFAULT_MAX_BUNDLE_BYTES,
                None,
            )
            .await
            .unwrap()
        }));
    }
    for task in fanout {
        assert_eq!(task.await.unwrap(), csv_body.as_bytes());
    }

    let delivered = coord_state
        .try_broadcast_start_run(StartRunCommand {
            run_id: "run-strict-feeders".to_string(),
            target_url: spec.target.clone(),
            rate_per_sec: 0,
            vus: 2,
            duration_ms: 350,
            spec_yaml: prepared.worker_spec_json.clone(),
            feeder_secrets: prepared.feeder_secrets.clone(),
            feeder_bundles: prepared.feeder_bundle_metas.clone(),
            ..StartRunCommand::default()
        })
        .await
        .unwrap();
    assert_eq!(delivered, 1);

    tokio::time::timeout(Duration::from_secs(5), async {
        while !coord_state.all_workers_finished().await {
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
    })
    .await
    .unwrap();

    let reqs = seen.lock().await;
    assert!(!reqs.is_empty(), "expected worker to hit HTTP server");
    assert!(
        reqs.iter()
            .any(|r| r.contains("u=alice") || r.contains("u=bob")),
        "expected feeder rows from streamed bundle in requests: {:?}",
        reqs.first()
    );
    drop(reqs);

    // Runner completion drops the active runner (and its runner-scoped feeder Arc<[u8]>).
    assert!(
        worker_state
            .run_completed
            .load(std::sync::atomic::Ordering::SeqCst)
    );
    assert!(worker_state.active_runner.lock().unwrap().is_none());
    let reset = worker_state.reset().await;
    assert!(
        !reset.dropped_runner,
        "runner should already be dropped on completion"
    );
    assert!(
        !worker_state
            .run_completed
            .load(std::sync::atomic::Ordering::SeqCst)
    );

    let _ = w_tx.send(true);
    worker_handle.await.unwrap().unwrap();
    let _ = shutdown_tx.send(true);
    let _ = server_handle.await;
}

#[test]
fn negative_matrix_covers_all_input_classes_and_interpolation_smuggling() {
    let root = temp_dir("negative_matrix");
    let outside = temp_dir("outside_secret");
    std::fs::write(outside.join("secret.txt"), "do-not-read").unwrap();
    std::fs::write(root.join("data/ok.csv"), "id\n1\n").unwrap();
    std::fs::write(root.join("creds/secret.txt"), "secret-value-123456").unwrap();
    #[cfg(unix)]
    std::os::unix::fs::symlink(outside.join("secret.txt"), root.join("data/link.csv")).unwrap();

    let resolver = resolver_for(
        &root,
        &[
            ("data", AssetRefKind::ConfigMap),
            ("creds", AssetRefKind::Secret),
        ],
        DEFAULT_MAX_BUNDLE_BYTES,
    );
    let redactor = Redactor::new();

    let cases: Vec<(&str, String)> = vec![
        // Absolute, traversal, symlink escape, wrong ref kind, missing ref, file://, reserved markers.
        (
            "feeder abs /proc",
            r#"feeders: { f: { path: "/proc/self/environ" } }"#.to_string(),
        ),
        (
            "feeder abs tls",
            r#"feeders: { f: { path: "/etc/loadbench/tls/key.pem" } }"#.to_string(),
        ),
        (
            "feeder traversal",
            r#"feeders: { f: { path: "data/../../etc/passwd" } }"#.to_string(),
        ),
        (
            "feeder secret ref forbidden",
            r#"feeders: { f: { path: "creds/secret.txt" } }"#.to_string(),
        ),
        (
            "feeder missing ref",
            r#"feeders: { f: { path: "missing/ok.csv" } }"#.to_string(),
        ),
        (
            "feeder file:// forbidden",
            r#"feeders: { f: { path: "file:///etc/passwd" } }"#.to_string(),
        ),
        (
            "feeder reserved sentinel",
            r#"feeders: { f: { path: "<preloaded:feeder_bytes>" } }"#.to_string(),
        ),
        #[cfg(unix)]
        (
            "feeder symlink escape",
            r#"feeders: { f: { path: "data/link.csv" } }"#.to_string(),
        ),
        #[cfg(feature = "scripting")]
        (
            "rhai secret ref forbidden",
            r#"hooks: { before_request: { path: "creds/secret.txt" } }"#.to_string(),
        ),
        #[cfg(feature = "scripting")]
        (
            "rhai abs path forbidden",
            r#"hooks: { before_request: { path: "/etc/loadbench/policy/p.yaml" } }"#.to_string(),
        ),
        #[cfg(feature = "wasm-hooks")]
        (
            "wasm secret ref forbidden",
            r#"hooks: { before_request: { wasm_path: "creds/secret.txt" } }"#.to_string(),
        ),
        #[cfg(feature = "wasm-hooks")]
        (
            "wasm tenant sha256 forbidden",
            format!(
                r#"hooks: {{ before_request: {{ wasm_path: "sha256:{}" }} }}"#,
                "a".repeat(64)
            ),
        ),
        #[cfg(feature = "scripting")]
        (
            "inert setup rhai path",
            r#"setup: [{ get: "/", hooks: { before_request: { path: "data/ok.csv" } } }]"#
                .to_string(),
        ),
        #[cfg(feature = "wasm-hooks")]
        (
            "inert teardown wasm path",
            r#"teardown: [{ get: "/", hooks: { after_response: { wasm_path: "data/ok.csv" } } }]"#
                .to_string(),
        ),
        #[cfg(feature = "scripting")]
        (
            "inert auth step rhai path",
            r#"auth: { refresh_interval: "1m", step: { get: "/", hooks: { before_request: { path: "data/ok.csv" } } } }"#
                .to_string(),
        ),
        #[cfg(feature = "object-store")]
        (
            "object store creds ConfigMap forbidden",
            r#"feeders: { f: { path: "gs://bucket/a.csv", object_store: { credentials_file: "data/ok.csv" } } }"#
                .to_string(),
        ),
        #[cfg(feature = "object-store")]
        (
            "object store creds reserved sentinel",
            r#"feeders: { f: { path: "gs://bucket/a.csv", object_store: { credentials_file: "loadbench-feeder-secret://f/credentials_file" } } }"#
                .to_string(),
        ),
        #[cfg(feature = "protocols")]
        (
            "grpc descriptor_set secret ref forbidden",
            r#"grpc: { descriptor_set: "creds/secret.txt" }"#.to_string(),
        ),
        #[cfg(feature = "protocols")]
        (
            "grpc proto_files traversal forbidden",
            r#"grpc: { proto_files: ["data/../creds/secret.txt"] }"#.to_string(),
        ),
        (
            "jwt key ConfigMap forbidden",
            r#"auth: { jwt_assertion: { private_key_path: "data/ok.csv", alg: "RS256", issuer: "i", audience: "a" } }"#
                .to_string(),
        ),
        (
            "mtls cert ConfigMap forbidden",
            r#"auth: { mtls_client_rotation: { client_cert: "data/ok.csv", client_key: "creds/secret.txt" } }"#
                .to_string(),
        ),
        (
            "aws web_identity missing role_arn",
            r#"auth: { aws_sigv4: { region: "us-east-1", service: "s3", credentials: "web_identity", web_identity_token_file: "creds/secret.txt" } }"#
                .to_string(),
        ),
        (
            "aws web_identity ConfigMap forbidden",
            r#"auth: { aws_sigv4: { region: "us-east-1", service: "s3", credentials: "web_identity", role_arn: "arn:aws:iam::1:role/r", web_identity_token_file: "data/ok.csv" } }"#
                .to_string(),
        ),
        (
            "aws web_identity missing token file (no ambient fallback)",
            r#"auth: { aws_sigv4: { region: "us-east-1", service: "s3", credentials: "web_identity", role_arn: "arn:aws:iam::1:role/r" } }"#
                .to_string(),
        ),
    ];

    for (label, fragment) in cases {
        let is_grpc = fragment.starts_with("grpc:");
        let yaml = if is_grpc {
            format!(
                r#"
version: "1"
kind: "grpc"
target: "https://example.com:443"
{fragment}
phases:
  - name: "p1"
    executor: "constant-vus"
    vus: 1
    duration: "1s"
scenarios:
  - name: "s1"
    steps:
      - grpc:
          method: "demo.Echo/Call"
"#
            )
        } else {
            format!(
                r#"
version: "1"
kind: "http"
target: "https://example.com"
{fragment}
phases:
  - name: "p1"
    executor: "constant-vus"
    vus: 1
    duration: "1s"
scenarios:
  - name: "s1"
    steps:
      - get: "/"
"#
            )
        };
        let spec = parse_spec(&yaml);
        assert!(
            PreparedAssetSet::prepare(&spec, &resolver, &redactor).is_err(),
            "case '{label}' must fail closed"
        );
    }

    // Interpolation smuggling: ${SMUGGLED} expands to traversal / file:// after YAML parsing.
    for smuggled in [
        "../../etc/passwd",
        "file:///etc/hosts",
        "/etc/loadbench/spec/a.yaml",
    ] {
        let mut env_map = BTreeMap::new();
        env_map.insert("SMUGGLED".to_string(), smuggled.to_string());
        let yaml = r#"
version: "1"
kind: "http"
target: "https://example.com"
feeders:
  f:
    path: "${SMUGGLED}"
phases:
  - name: "p1"
    executor: "constant-vus"
    vus: 1
    duration: "1s"
scenarios:
  - name: "s1"
    steps:
      - get: "/"
"#;
        let spec = validate_str_with_env(yaml, &env_map, EnvOptions::default())
            .unwrap()
            .spec
            .unwrap();
        assert!(
            PreparedAssetSet::prepare(&spec, &resolver, &redactor).is_err(),
            "smuggled '{smuggled}' must fail closed"
        );
    }

    let _ = std::fs::remove_dir_all(&root);
    let _ = std::fs::remove_dir_all(&outside);
}

#[tokio::test]
async fn strict_auth_mtls_rotation_and_one_shot_jwt_and_web_identity_snapshots() {
    let root = temp_dir("auth_rotation");
    let cert_a = rcgen::generate_simple_self_signed(vec!["localhost".into()]).unwrap();
    let cert_b = rcgen::generate_simple_self_signed(vec!["localhost".into()]).unwrap();
    std::fs::write(root.join("creds/client.crt"), cert_a.cert.pem()).unwrap();
    std::fs::write(
        root.join("creds/client.key"),
        cert_a.signing_key.serialize_pem(),
    )
    .unwrap();
    std::fs::write(root.join("creds/web_id.tok"), "initial-web-id-token-alpha").unwrap();

    let resolver = resolver_for(
        &root,
        &[("creds", AssetRefKind::Secret)],
        DEFAULT_MAX_BUNDLE_BYTES,
    );
    let spec = parse_spec(
        r#"
version: "1"
kind: "http"
target: "https://example.com"
auth:
  mtls_client_rotation:
    client_cert: "creds/client.crt"
    client_key: "creds/client.key"
    refresh_interval: "40ms"
  aws_sigv4:
    region: "us-east-1"
    service: "execute-api"
    credentials: "web_identity"
    role_arn: "arn:aws:iam::123456789012:role/test"
    web_identity_token_file: "creds/web_id.tok"
phases:
  - name: "p1"
    executor: "constant-vus"
    vus: 1
    duration: "1s"
scenarios:
  - name: "s1"
    steps:
      - get: "/"
"#,
    );
    let redactor = Redactor::new();
    let prepared = PreparedAssetSet::prepare(&spec, &resolver, &redactor).unwrap();
    assert!(redactor.is_globally_tainted("initial-web-id-token-alpha"));

    // Mutate web_identity token on disk AFTER capture; one-shot snapshot must remain unchanged.
    std::fs::write(root.join("creds/web_id.tok"), "mutated-web-id-token-beta").unwrap();

    let dns = Arc::new(DnsResolver::new(DnsMode::Cache).unwrap());
    let pool = Arc::new(
        TransportPool::new(TransportConfig::default(), dns, ShutdownController::new()).unwrap(),
    );
    let orchestrator = CoordinatorLifecycleOrchestrator::new(
        spec.target.clone(),
        pool,
        Some(SsrfPolicy::default()),
        redactor.clone(),
    )
    .with_strict_secret_sources(
        prepared.auth_one_shot_secret_files.clone(),
        prepared.auth_mtls_secret_files.clone(),
    );

    let (updates_tx, mut updates_rx) = tokio::sync::mpsc::channel(8);
    let handle = orchestrator
        .start_auth_refresh(spec.auth.as_ref().unwrap(), move |set| {
            let _ = updates_tx.try_send(set);
        })
        .await
        .unwrap();

    let initial = updates_rx.recv().await.unwrap();
    let tok = initial
        .entries
        .iter()
        .find(|e| e.name == SECRET_KEY_AWS_WEB_IDENTITY_TOKEN)
        .unwrap();
    assert_eq!(tok.value, "initial-web-id-token-alpha");
    let cert0 = initial
        .entries
        .iter()
        .find(|e| e.name == SECRET_KEY_MTLS_CLIENT_CERT_PEM)
        .unwrap()
        .value
        .clone();
    assert_eq!(cert0, cert_a.cert.pem());

    // Simulate torn generation (new cert with old key), wait past poll interval, verify retained.
    std::fs::write(root.join("creds/client.crt"), cert_b.cert.pem()).unwrap();
    tokio::time::sleep(Duration::from_millis(80)).await;
    assert!(
        updates_rx.try_recv().is_err(),
        "torn pair must not emit update"
    );

    // Complete rotation with matching key; capability watcher emits rotated PEMs.
    std::fs::write(
        root.join("creds/client.key"),
        cert_b.signing_key.serialize_pem(),
    )
    .unwrap();
    let rotated = tokio::time::timeout(Duration::from_secs(3), updates_rx.recv())
        .await
        .expect("rotation update arrives")
        .unwrap();
    let cert1 = rotated
        .entries
        .iter()
        .find(|e| e.name == SECRET_KEY_MTLS_CLIENT_CERT_PEM)
        .unwrap()
        .value
        .clone();
    let key1 = rotated
        .entries
        .iter()
        .find(|e| e.name == SECRET_KEY_MTLS_CLIENT_KEY_PEM)
        .unwrap()
        .value
        .clone();
    assert_eq!(cert1, cert_b.cert.pem());
    assert_eq!(key1, cert_b.signing_key.serialize_pem());
    assert!(redactor.is_globally_tainted(&key1));

    handle.stop().await;
    let _ = std::fs::remove_dir_all(&root);
}

#[cfg(feature = "protocols")]
#[test]
fn strict_grpc_canonical_imports_and_escape_rejections() {
    let root = temp_dir("grpc_strict");
    std::fs::create_dir_all(root.join("data/protos")).unwrap();
    std::fs::create_dir_all(root.join("data/alt")).unwrap();
    std::fs::write(
        root.join("data/protos/common.proto"),
        "syntax = \"proto3\"; package demo; message Ping { string msg = 1; }",
    )
    .unwrap();
    std::fs::write(
        root.join("data/alt/common.proto"),
        "syntax = \"proto3\"; package demo; message Ping { int64 num = 1; }",
    )
    .unwrap();
    std::fs::write(
        root.join("data/protos/echo.proto"),
        "syntax = \"proto3\"; package demo; import \"common.proto\"; service Echo { rpc Call(Ping) returns (Ping); }",
    )
    .unwrap();

    let resolver = resolver_for(
        &root,
        &[("data", AssetRefKind::ConfigMap)],
        DEFAULT_MAX_BUNDLE_BYTES,
    );
    let redactor = Redactor::new();

    // Positive: empty include_paths derives data/protos and scrubs worker spec.
    let spec = parse_spec(
        r#"
version: "1"
kind: "grpc"
target: "https://example.com:443"
grpc:
  proto_files: ["data/protos/echo.proto"]
phases:
  - name: "p1"
    executor: "constant-vus"
    vus: 1
    duration: "1s"
scenarios:
  - name: "s1"
    steps:
      - grpc:
          method: "demo.Echo/Call"
"#,
    );
    let prepared = PreparedAssetSet::prepare(&spec, &resolver, &redactor).unwrap();
    assert!(prepared.proto_bundle.is_some());
    let wg = prepared.worker_spec.grpc.as_ref().unwrap();
    assert_eq!(
        wg.descriptor_set.as_deref(),
        Some(loadbench_core::config::WORKER_PRELOADED_GRPC_DESCRIPTOR_PATH)
    );
    assert!(wg.proto_files.is_empty() && wg.include_paths.is_empty() && !wg.reflection);

    // First-effective-root wins: data/alt before data/protos selects int64 Ping.
    let first_root_spec = parse_spec(
        r#"
version: "1"
kind: "grpc"
target: "https://example.com:443"
grpc:
  proto_files: ["data/protos/echo.proto"]
  include_paths: ["data/alt", "data/protos"]
phases:
  - name: "p1"
    executor: "constant-vus"
    vus: 1
    duration: "1s"
scenarios:
  - name: "s1"
    steps:
      - grpc:
          method: "demo.Echo/Call"
"#,
    );
    let err = PreparedAssetSet::prepare(&first_root_spec, &resolver, &redactor);
    assert!(err.is_ok(), "first-root resolution should compile: {err:?}");
    let bundle = err.unwrap().proto_bundle.unwrap();
    let pool =
        loadbench_core::protocols::load_descriptor_pool_from_bytes(&bundle.chunks[0]).unwrap();
    let ping = pool.get_message_by_name("demo.Ping").unwrap();
    assert!(ping.get_field_by_name("num").is_some());

    // Duplicate canonical explicit input rejected.
    std::fs::write(
        root.join("data/alt/echo.proto"),
        "syntax = \"proto3\"; package demo; service Alt { }",
    )
    .unwrap();
    let dup_spec = parse_spec(
        r#"
version: "1"
kind: "grpc"
target: "https://example.com:443"
grpc:
  proto_files: ["data/protos/echo.proto", "data/alt/echo.proto"]
  include_paths: ["data/protos", "data/alt"]
phases:
  - name: "p1"
    executor: "constant-vus"
    vus: 1
    duration: "1s"
scenarios:
  - name: "s1"
    steps:
      - grpc:
          method: "demo.Echo/Call"
"#,
    );
    assert!(PreparedAssetSet::prepare(&dup_spec, &resolver, &redactor).is_err());

    let _ = std::fs::remove_dir_all(&root);
}

#[test]
fn strict_rhai_and_bundle_metadata_helpers() {
    #[cfg(feature = "scripting")]
    {
        let root = temp_dir("rhai_pos");
        std::fs::write(
            root.join("data/before.rhai"),
            "fn before_request(req) { req.headers[\"x-strict\"] = \"ok\"; req }",
        )
        .unwrap();
        let resolver = resolver_for(
            &root,
            &[("data", AssetRefKind::ConfigMap)],
            DEFAULT_MAX_BUNDLE_BYTES,
        );
        let spec = parse_spec(
            r#"
version: "1"
kind: "http"
target: "https://example.com"
hooks:
  before_request:
    path: "data/before.rhai"
phases:
  - name: "p1"
    executor: "constant-vus"
    vus: 1
    duration: "1s"
scenarios:
  - name: "s1"
    steps:
      - get: "/"
"#,
        );
        let prepared = PreparedAssetSet::prepare(&spec, &resolver, &Redactor::new()).unwrap();
        let hook = prepared
            .worker_spec
            .hooks
            .as_ref()
            .unwrap()
            .before_request
            .as_ref()
            .unwrap();
        assert!(hook.path.is_none());
        assert!(hook.script.as_deref().unwrap().contains("x-strict"));
        let _ = std::fs::remove_dir_all(&root);
    }

    // Sanity-check FeederBundleMeta matches FeederBundle zero-copy metadata.
    let fb = FeederBundle::from_bytes("f", "f.csv", b"a\n1\n", 1024, false).unwrap();
    let meta = FeederBundleMeta {
        feeder_name: fb.feeder_name.clone(),
        format: "csv".into(),
        total_bytes: fb.total_bytes,
        bundle_sha256: fb.sha256_hex.clone(),
        diagnostic_label: "data/f.csv".into(),
    };
    assert_eq!(meta.total_bytes, 4);
    assert_eq!(meta.bundle_sha256.len(), 64);
}

#[cfg(feature = "wasm-hooks")]
#[test]
fn strict_wasm_hook_snapshot_content_addresses_and_validates_without_disk() {
    let root = temp_dir("wasm_pos");
    // Minimal valid WASM ABI v1 module: `(module (func (export "before_request") (result i32) i32.const 0))`.
    let mut wat_bytes = vec![
        0x00, 0x61, 0x73, 0x6d, 0x01, 0x00, 0x00, 0x00, // header
        0x01, 0x05, 0x01, 0x60, 0x00, 0x01, 0x7f, // type: () -> i32
        0x03, 0x02, 0x01, 0x00, // function 0: type 0
        0x07, 0x12, 0x01, 0x0e, // export section: 1 export, 14-byte name
    ];
    wat_bytes.extend_from_slice(b"before_request");
    wat_bytes.extend_from_slice(&[
        0x00, 0x00, // func 0
        0x0a, 0x06, 0x01, 0x04, 0x00, 0x41, 0x00, 0x0b, // code: i32.const 0; end
    ]);
    std::fs::write(root.join("data/hook.wasm"), &wat_bytes).unwrap();
    let resolver = resolver_for(
        &root,
        &[("data", AssetRefKind::ConfigMap)],
        DEFAULT_MAX_BUNDLE_BYTES,
    );
    let spec = parse_spec(
        r#"
version: "1"
kind: "http"
target: "https://example.com"
hooks:
  before_request:
    wasm_path: "data/hook.wasm"
phases:
  - name: "p1"
    executor: "constant-vus"
    vus: 1
    duration: "1s"
scenarios:
  - name: "s1"
    steps:
      - get: "/"
"#,
    );
    let redactor = Redactor::new();
    let prepared = PreparedAssetSet::prepare(&spec, &resolver, &redactor).unwrap();
    // Delete module on disk before snapshot validation to prove zero reread.
    std::fs::remove_dir_all(&root).unwrap();
    let wp = prepared
        .worker_spec
        .hooks
        .as_ref()
        .unwrap()
        .before_request
        .as_ref()
        .unwrap()
        .wasm_path
        .as_deref()
        .unwrap();
    assert!(wp.starts_with("sha256:"), "{wp}");
    let preloaded = prepared.wasm_bundle.to_preloaded_modules();
    loadbench_core::engine::validate_spec_wasm_hooks_with_preloaded(
        &prepared.validation_spec,
        &redactor,
        Some(&preloaded),
    )
    .expect("snapshot wasm validation succeeds without disk");
}

#[cfg(feature = "protocols")]
#[test]
fn strict_grpc_descriptor_set_and_import_escape_rejection() {
    let root = temp_dir("grpc_desc");
    std::fs::create_dir_all(root.join("data/protos")).unwrap();
    std::fs::write(
        root.join("outside.proto"),
        "syntax = \"proto3\"; package bad; message Leak { string s = 1; }",
    )
    .unwrap();
    std::fs::write(
        root.join("data/protos/escape.proto"),
        "syntax = \"proto3\"; package bad; import \"../outside.proto\"; service Bad { rpc Call(Leak) returns (Leak); }",
    )
    .unwrap();
    let resolver = resolver_for(
        &root,
        &[("data", AssetRefKind::ConfigMap)],
        DEFAULT_MAX_BUNDLE_BYTES,
    );
    let redactor = Redactor::new();
    let escape_spec = parse_spec(
        r#"
version: "1"
kind: "grpc"
target: "https://example.com:443"
grpc:
  proto_files: ["data/protos/escape.proto"]
  include_paths: ["data/protos"]
phases:
  - name: "p1"
    executor: "constant-vus"
    vus: 1
    duration: "1s"
scenarios:
  - name: "s1"
    steps:
      - grpc:
          method: "bad.Bad/Call"
"#,
    );
    assert!(PreparedAssetSet::prepare(&escape_spec, &resolver, &redactor).is_err());

    // Positive: precompiled descriptor_set inside ConfigMap ref.
    let pool = loadbench_core::protocols::load_descriptor_pool_from_proto_source(
        "echo.proto",
        "syntax = \"proto3\"; package d; message M {} service S { rpc C(M) returns (M); }",
    )
    .unwrap();
    let binpb = loadbench_core::protocols::encode_descriptor_pool(&pool);
    std::fs::write(root.join("data/api.binpb"), &binpb).unwrap();
    let desc_spec = parse_spec(
        r#"
version: "1"
kind: "grpc"
target: "https://example.com:443"
grpc:
  descriptor_set: "data/api.binpb"
phases:
  - name: "p1"
    executor: "constant-vus"
    vus: 1
    duration: "1s"
scenarios:
  - name: "s1"
    steps:
      - grpc:
          method: "d.S/C"
"#,
    );
    let prepared = PreparedAssetSet::prepare(&desc_spec, &resolver, &redactor).unwrap();
    assert!(prepared.proto_bundle.is_some());
    assert_eq!(
        prepared
            .worker_spec
            .grpc
            .as_ref()
            .unwrap()
            .descriptor_set
            .as_deref(),
        Some(loadbench_core::config::WORKER_PRELOADED_GRPC_DESCRIPTOR_PATH)
    );
    let _ = std::fs::remove_dir_all(&root);
}

#[test]
fn strict_jwt_and_object_store_credentials_file_and_aws_env_filter() {
    let root = temp_dir("jwt_os");
    let fake_key = ["synthetic", "jwt", "material", "001"].join("-");
    let fake_sa = format!(
        r#"{{"type":"service_account","client_email":"sa@example.test","private_key":"{}"}}"#,
        ["synthetic", "sa", "value", "002"].join("-")
    );
    std::fs::write(root.join("creds/jwt.pem"), &fake_key).unwrap();
    std::fs::write(root.join("creds/sa.json"), &fake_sa).unwrap();

    let resolver = resolver_for(
        &root,
        &[("creds", AssetRefKind::Secret)],
        DEFAULT_MAX_BUNDLE_BYTES,
    );
    let mut spec = parse_spec(
        r#"
version: "1"
kind: "http"
target: "https://example.com"
auth:
  jwt_assertion:
    private_key_path: "creds/jwt.pem"
    alg: "RS256"
    issuer: "iss"
    audience: "aud"
phases:
  - name: "p1"
    executor: "constant-vus"
    vus: 1
    duration: "1s"
scenarios:
  - name: "s1"
    steps:
      - get: "/"
"#,
    );
    spec.feeders.insert(
        "gs".to_string(),
        loadbench_core::config::FeederConfig {
            path: "gs://bucket/rows.csv".to_string(),
            mode: loadbench_core::config::FeederMode::Shared,
            on_exhausted: loadbench_core::config::OnExhausted::Stop,
            sensitive_columns: Vec::new(),
            object_store: Some(loadbench_core::config::FeederObjectStoreConfig {
                endpoint_url: None,
                region: None,
                path_style: None,
                credentials_file: Some("creds/sa.json".to_string()),
                credentials: None,
            }),
        },
    );
    let redactor = Redactor::new();
    let prepared = PreparedAssetSet::prepare(&spec, &resolver, &redactor).unwrap();
    // JWT private key is never propagated to worker spec.
    assert!(prepared.worker_spec.auth.is_none());
    assert!(
        prepared
            .auth_one_shot_secret_files
            .read("creds/jwt.pem")
            .is_ok()
    );
    assert!(redactor.is_globally_tainted(&fake_key));
    // Object-store credentials_file is rewritten to synthetic key and tainted.
    assert_eq!(
        prepared.worker_spec.feeders["gs"]
            .object_store
            .as_ref()
            .unwrap()
            .credentials_file
            .as_deref(),
        Some("loadbench-feeder-secret://gs/credentials_file")
    );
    assert!(prepared.feeder_secret_files.read("creds/sa.json").is_ok());
    assert!(redactor.is_globally_tainted(&fake_sa));
    assert_eq!(prepared.feeder_secrets.len(), 1);

    let env_filter = loadbench_cluster::operator_assets::strict_aws_env_filter();
    assert_eq!(env_filter("AWS_WEB_IDENTITY_TOKEN_FILE"), None);
    assert_eq!(env_filter("AWS_ROLE_ARN"), None);

    let _ = std::fs::remove_dir_all(&root);
}

#[tokio::test]
async fn strict_worker_rejects_forged_start_run_specs_before_runner_construction() {
    let (target_addr, seen) = spawn_recording_http_server().await;
    let cert_a = rcgen::generate_simple_self_signed(vec!["localhost".into()]).unwrap();

    let forged_cases: Vec<(&str, String, Vec<loadbench_cluster::pb::SecretEntry>, bool)> = vec![
        (
            "plain feeder path",
            format!(
                r#"{{"version":"1","kind":"http","target":"http://{target_addr}","safety":{{"allow_hosts":["127.0.0.1"]}},"feeders":{{"f":{{"path":"/etc/passwd"}}}},"phases":[{{"name":"p1","executor":"constant-vus","vus":1,"duration":"200ms"}}],"scenarios":[{{"name":"s1","steps":[{{"get":"/"}}]}}]}}"#
            ),
            Vec::new(),
            false,
        ),
        (
            "unbacked preloaded feeder sentinel",
            format!(
                r#"{{"version":"1","kind":"http","target":"http://{target_addr}","safety":{{"allow_hosts":["127.0.0.1"]}},"feeders":{{"f":{{"path":"<preloaded:feeder_bytes>"}}}},"phases":[{{"name":"p1","executor":"constant-vus","vus":1,"duration":"200ms"}}],"scenarios":[{{"name":"s1","steps":[{{"get":"/"}}]}}]}}"#
            ),
            Vec::new(),
            false,
        ),
        (
            "plain mtls path even with SecretSet PEMs present",
            format!(
                r#"{{"version":"1","kind":"http","target":"http://{target_addr}","safety":{{"allow_hosts":["127.0.0.1"]}},"auth":{{"mtls_client_rotation":{{"client_cert":"/etc/loadbench/tls/c.crt","client_key":"/etc/loadbench/tls/c.key"}}}},"phases":[{{"name":"p1","executor":"constant-vus","vus":1,"duration":"200ms"}}],"scenarios":[{{"name":"s1","steps":[{{"get":"/"}}]}}]}}"#
            ),
            Vec::new(),
            true,
        ),
        #[cfg(feature = "object-store")]
        (
            "plain object_store credentials_file even with feeder_secrets present",
            format!(
                r#"{{"version":"1","kind":"http","target":"http://{target_addr}","safety":{{"allow_hosts":["127.0.0.1"]}},"feeders":{{"gs":{{"path":"gs://bucket/rows.csv","object_store":{{"credentials_file":"/etc/loadbench/secrets/sa.json"}}}}}},"phases":[{{"name":"p1","executor":"constant-vus","vus":1,"duration":"200ms"}}],"scenarios":[{{"name":"s1","steps":[{{"get":"/"}}]}}]}}"#
            ),
            vec![loadbench_cluster::pb::SecretEntry {
                name: "feeders/gs/object_store/credentials_file".to_string(),
                value: "{}".to_string(),
                is_secret: true,
            }],
            false,
        ),
    ];

    for (label, spec_json, feeder_secrets, seed_mtls) in forged_cases {
        let coord_state = Arc::new(
            CoordinatorState::new(
                format!("run-forge-{label}"),
                Duration::from_millis(200),
                None,
            )
            .with_strict_operator_assets(true),
        );
        if seed_mtls {
            coord_state
                .broadcast_secret_set(loadbench_cluster::data_sync::SecretSet::new(
                    1,
                    vec![
                        loadbench_cluster::data_sync::SecretEntry {
                            name: SECRET_KEY_MTLS_CLIENT_CERT_PEM.to_string(),
                            value: cert_a.cert.pem(),
                            is_secret: true,
                        },
                        loadbench_cluster::data_sync::SecretEntry {
                            name: SECRET_KEY_MTLS_CLIENT_KEY_PEM.to_string(),
                            value: cert_a.signing_key.serialize_pem(),
                            is_secret: true,
                        },
                    ],
                ))
                .await;
        }
        let (shutdown_tx, shutdown_rx) = watch::channel(false);
        let (coord_addr, server_handle) = spawn_coordinator_server(
            "127.0.0.1:0".parse().unwrap(),
            Arc::clone(&coord_state),
            None,
            shutdown_rx,
        )
        .await
        .unwrap();

        let worker_state = Arc::new(WorkerRuntimeState::new("w-forge"));
        let (w_tx, w_rx) = watch::channel(false);
        let worker_handle = tokio::spawn({
            let state = Arc::clone(&worker_state);
            async move {
                run_worker_session_with_options(
                    &plaintext_sec(coord_addr),
                    "w-forge".to_string(),
                    loopback_worker_ceiling(),
                    state,
                    w_rx,
                    Default::default(),
                    WorkerSessionOptions {
                        strict_operator_assets: true,
                        max_bundle_bytes: DEFAULT_MAX_BUNDLE_BYTES,
                        ..WorkerSessionOptions::default()
                    },
                )
                .await
            }
        });

        tokio::time::timeout(Duration::from_secs(5), async {
            while coord_state.connected_control_count().await < 1 {
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
        })
        .await
        .unwrap();

        if seed_mtls {
            tokio::time::timeout(Duration::from_secs(5), async {
                while worker_state.secret_store.current_secret_set().version < 1 {
                    tokio::time::sleep(Duration::from_millis(10)).await;
                }
            })
            .await
            .unwrap();
        }

        // Precompute empty shard sources so coordinator dispatches the forged spec verbatim
        // (simulating a compromised or malicious coordinator) to test strict worker defense.
        coord_state.set_precomputed_feeder_shards(Vec::new()).await;
        let delivered = coord_state
            .try_broadcast_start_run(StartRunCommand {
                run_id: format!("run-forge-{label}"),
                target_url: format!("http://{target_addr}"),
                vus: 1,
                duration_ms: 200,
                spec_yaml: spec_json,
                feeder_secrets,
                ..StartRunCommand::default()
            })
            .await
            .unwrap();
        assert_eq!(delivered, 1, "case '{label}' must deliver to worker");

        let res = tokio::time::timeout(Duration::from_secs(5), worker_handle)
            .await
            .expect("worker must fail promptly")
            .unwrap();
        assert!(
            res.is_err(),
            "case '{label}' must return Err from strict worker"
        );
        assert!(
            worker_state.run_error.lock().unwrap().is_some(),
            "case '{label}' must record run_error"
        );
        assert!(
            worker_state.active_runner.lock().unwrap().is_none(),
            "case '{label}' must not construct/install a runner"
        );

        let _ = w_tx.send(true);
        let _ = shutdown_tx.send(true);
        let _ = server_handle.await;
    }

    assert!(
        seen.lock().await.is_empty(),
        "forged specs must send zero HTTP requests"
    );
}

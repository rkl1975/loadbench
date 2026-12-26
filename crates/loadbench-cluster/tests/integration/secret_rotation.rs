//! Worker secret redaction, live mTLS client-cert rotation via SecretSet, and AWS SigV4 rehydration tests.

use crate::common;

use std::sync::Arc;
use std::time::Duration;

use loadbench_cluster::grpc::{
    ConnectRetryConfig, CoordinatorState, WorkerRuntimeState, connect_coordinator_client,
    run_worker_session, spawn_coordinator_server,
};
use loadbench_cluster::pb::StartRunCommand;
use loadbench_cluster::{EndpointSecurityConfig, WorkerPolicyCeiling};
use loadbench_core::safety::OperatorCliOverrides;
use tokio::sync::watch;

#[tokio::test]
async fn worker_redactor_scrubs_interpolated_env_secrets_without_leaking_lifecycle_secrets() {
    use loadbench_cluster::data_sync::{collect_worker_spec_secrets, prepare_worker_spec};
    use loadbench_core::config::{EnvOptions, validate_str_with_env};
    use loadbench_core::engine::ScenarioRunner;
    use loadbench_core::safety::OperatorPolicy;
    use loadbench_core::transport::{DnsMode, DnsResolver, PoolMode, TransportConfig};
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::TcpListener;

    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let target_addr = listener.local_addr().unwrap();
    let server = tokio::spawn(async move {
        while let Ok((mut s, _)) = listener.accept().await {
            tokio::spawn(async move {
                let mut buf = [0u8; 1024];
                let _ = s.read(&mut buf).await;
                let body = "rejected token: super_secret_env_token_xyz";
                let resp = format!(
                    "HTTP/1.1 500 Internal Server Error\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                    body.len(),
                    body
                );
                let _ = s.write_all(resp.as_bytes()).await;
            });
        }
    });

    let yaml = format!(
        r#"
version: "1"
kind: "http"
target: "http://{target_addr}"
setup:
  - post: "/login"
    headers:
      Authorization: "Bearer ${{SETUP_ONLY_SECRET}}"
phases:
  - name: "p1"
    executor: "constant-vus"
    vus: 1
    duration: "200ms"
scenarios:
  - name: "s1"
    steps:
      - name: "hit"
        get: "/items"
        headers:
          Authorization: "Bearer ${{MY_API_SECRET}}"
          X-Custom-Header: "${{MY_API_SECRET}}"
"#
    );
    let env: std::collections::BTreeMap<String, String> = [
        ("MY_API_SECRET", "super_secret_env_token_xyz"),
        ("SETUP_ONLY_SECRET", "setup_only_secret_999"),
    ]
    .into_iter()
    .map(|(k, v)| (k.to_string(), v.to_string()))
    .collect();
    let validated = validate_str_with_env(
        &yaml,
        &env,
        EnvOptions {
            allow_unresolved_env: false,
        },
    )
    .unwrap();
    let spec = validated.spec.unwrap();
    let worker_spec = prepare_worker_spec(&spec).unwrap();
    let worker_env_secrets = collect_worker_spec_secrets(&worker_spec, &validated.resolved_secrets);
    assert_eq!(
        worker_env_secrets,
        vec!["super_secret_env_token_xyz".to_string()]
    );
    assert!(!worker_env_secrets.contains(&"setup_only_secret_999".to_string()));

    let coord_state = Arc::new(CoordinatorState::new(
        "run-worker-redact",
        Duration::from_millis(100),
        None,
    ));
    coord_state.set_env_taint_secrets(worker_env_secrets).await;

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
    let w_state = Arc::new(WorkerRuntimeState::new("w-redact"));
    let (_w_tx, w_rx) = watch::channel(false);
    let w_handle = tokio::spawn({
        let w_state = Arc::clone(&w_state);
        async move { run_worker_session(&sec, "w-redact".to_string(), ceiling, w_state, w_rx).await }
    });

    tokio::time::timeout(Duration::from_secs(3), async {
        while coord_state.connected_control_count().await < 1
            || !w_state
                .secret_store
                .redactor()
                .is_globally_tainted("super_secret_env_token_xyz")
        {
            tokio::time::sleep(Duration::from_millis(15)).await;
        }
    })
    .await
    .unwrap();

    // Coordinator-only setup secret must NOT be pushed to worker SecretSet / Redactor.
    assert!(
        !w_state
            .secret_store
            .redactor()
            .is_globally_tainted("setup_only_secret_999")
    );
    assert!(
        w_state.secret_store.shared_vars().load().iter().count() == 0,
        "env taint secrets must not leak into worker SharedVars"
    );

    // Run worker_spec directly with worker's Redactor and inspect ErrorRingBuffer for zero leaks.
    let op = OperatorPolicy::from_cli(&OperatorCliOverrides {
        allow_loopback: Some(true),
        ..Default::default()
    });
    let eff = op.intersect(&worker_spec.safety);
    let dns = Arc::new(DnsResolver::new(DnsMode::Cache).unwrap());
    let runner = ScenarioRunner::new(
        worker_spec.clone(),
        eff,
        None,
        w_state.secret_store.redactor().clone(),
        TransportConfig {
            pool_mode: PoolMode::PerVu,
            ..Default::default()
        },
        dns,
        16,
    )
    .await
    .unwrap();
    let details = runner.run_with_details(false).await.unwrap();
    assert!(!details.summary.errors.is_empty());
    for rec in &details.summary.errors {
        let serialized = serde_json::to_string(rec).unwrap();
        assert!(
            !serialized.contains("super_secret_env_token_xyz"),
            "worker error record leaked raw env secret: {serialized}"
        );
        assert!(
            serialized.contains("[REDACTED]"),
            "expected [REDACTED] in worker error record: {serialized}"
        );
    }

    // Also run through full coordinator -> worker StartRunCommand path cleanly.
    coord_state
        .broadcast_start_run_scheduled(StartRunCommand {
            run_id: "run-worker-redact".to_string(),
            target_url: worker_spec.target.clone(),
            rate_per_sec: 0,
            vus: 1,
            max_in_flight: 1,
            max_rps: 0,
            duration_ms: 150,
            start_at_unix_ms: 0,
            global_vu_offset: 0,
            spec_yaml: serde_json::to_string(&worker_spec).unwrap(),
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
        })
        .await;
    tokio::time::timeout(Duration::from_secs(5), async {
        while !coord_state.all_workers_finished().await {
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
    })
    .await
    .unwrap();
    assert!(coord_state.total_http_failed() >= 1);

    let _ = coord_state
        .broadcast_stop("run-worker-redact", "done")
        .await;
    let _ = tokio::time::timeout(Duration::from_secs(2), w_handle).await;
    let _ = coord_tx.send(true);
    let _ = coord_handle.await;
    server.abort();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn mtls_client_rotation_streams_pem_via_secret_set_and_reloads_live_mid_run() {
    use loadbench_cluster::data_sync::{CoordinatorLifecycleOrchestrator, prepare_worker_spec};
    use loadbench_cluster::grpc::{WorkerSessionOptions, run_worker_session_with_options};
    use loadbench_core::config::{
        EnvOptions, ProcessEnv, Spec, WORKER_PRELOADED_MTLS_CERT_PATH,
        WORKER_PRELOADED_MTLS_KEY_PATH, validate_str_with_env,
    };
    use loadbench_core::safety::{Redactor, SsrfPolicy};
    use loadbench_core::transport::{
        DnsMode, DnsResolver, ShutdownController, TransportConfig, TransportPool,
    };
    use rustls::server::WebPkiClientVerifier;
    use std::io::{Read, Write};

    loadbench_core::transport::install_rustls_ring_provider();

    let dir = common::temp_certs_dir("h1_mtls_rotation");
    let cert_path = dir.join("client.crt");
    let key_path = dir.join("client.key");

    // Generate CA, server cert, and two distinct client certs (with different sizes so
    // FileStamp change detection triggers immediately regardless of filesystem mtime granularity).
    let mut ca_params = rcgen::CertificateParams::default();
    ca_params.is_ca = rcgen::IsCa::Ca(rcgen::BasicConstraints::Unconstrained);
    let ca_key = rcgen::KeyPair::generate().unwrap();
    let ca_cert = ca_params.self_signed(&ca_key).unwrap();
    let ca_issuer = rcgen::Issuer::new(ca_params, &ca_key);
    let ca_pem = ca_cert.pem().into_bytes();

    let srv_params =
        rcgen::CertificateParams::new(vec!["127.0.0.1".to_string(), "localhost".to_string()])
            .unwrap();
    let srv_key = rcgen::KeyPair::generate().unwrap();
    let srv_cert = srv_params.signed_by(&srv_key, &ca_issuer).unwrap();

    let cli_a_params = rcgen::CertificateParams::new(vec!["client-a.test".to_string()]).unwrap();
    let cli_a_key = rcgen::KeyPair::generate().unwrap();
    let cli_a_cert = cli_a_params.signed_by(&cli_a_key, &ca_issuer).unwrap();
    let cli_a_der = cli_a_cert.der().as_ref().to_vec();
    let cli_a_pem = cli_a_cert.pem();
    let cli_a_key_pem = cli_a_key.serialize_pem();

    let cli_b_params = rcgen::CertificateParams::new(vec![
        "client-b-rotated.test".to_string(),
        "extra-san-for-distinct-pem-length.test".to_string(),
    ])
    .unwrap();
    let cli_b_key = rcgen::KeyPair::generate().unwrap();
    let cli_b_cert = cli_b_params.signed_by(&cli_b_key, &ca_issuer).unwrap();
    let cli_b_der = cli_b_cert.der().as_ref().to_vec();
    let cli_b_pem = cli_b_cert.pem();
    let cli_b_key_pem = cli_b_key.serialize_pem();
    assert_ne!(cli_a_der, cli_b_der);

    std::fs::write(&cert_path, &cli_a_pem).unwrap();
    std::fs::write(&key_path, &cli_a_key_pem).unwrap();

    let mut roots = rustls::RootCertStore::empty();
    roots.add(ca_cert.der().clone()).unwrap();
    let verifier = WebPkiClientVerifier::builder_with_provider(
        Arc::new(roots),
        loadbench_core::transport::rustls_ring_provider(),
    )
    .build()
    .unwrap();
    let srv_key_der = rustls_pki_types::PrivateKeyDer::Pkcs8(
        rustls_pki_types::PrivatePkcs8KeyDer::from(srv_key.serialize_der()),
    );
    let mut tls_cfg = rustls::ServerConfig::builder_with_provider(
        loadbench_core::transport::rustls_ring_provider(),
    )
    .with_safe_default_protocol_versions()
    .unwrap()
    .with_client_cert_verifier(verifier)
    .with_single_cert(vec![srv_cert.der().clone()], srv_key_der)
    .unwrap();
    tls_cfg.alpn_protocols = vec![b"http/1.1".to_vec()];
    let tls_cfg = Arc::new(tls_cfg);

    let seen_ders: Arc<std::sync::Mutex<Vec<Vec<u8>>>> =
        Arc::new(std::sync::Mutex::new(Vec::new()));
    let seen_ders_srv = Arc::clone(&seen_ders);
    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let target_addr = listener.local_addr().unwrap();
    std::thread::spawn(move || {
        for stream in listener.incoming() {
            let Ok(stream) = stream else {
                return;
            };
            let cfg = Arc::clone(&tls_cfg);
            let log = Arc::clone(&seen_ders_srv);
            std::thread::spawn(move || {
                let Ok(server) = rustls::ServerConnection::new(cfg) else {
                    return;
                };
                let mut tls = rustls::StreamOwned::new(server, stream);
                let mut buf = [0u8; 2048];
                if tls.read(&mut buf).is_err() {
                    return;
                }
                if let Some(certs) = tls.conn.peer_certificates()
                    && let Some(leaf) = certs.first()
                {
                    log.lock().unwrap().push(leaf.as_ref().to_vec());
                }
                let _ = tls.write_all(
                    b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok",
                );
                let _ = tls.flush();
            });
        }
    });

    let yaml = format!(
        r#"
version: "1"
kind: "http"
target: "https://127.0.0.1:{}"
auth:
  mtls_client_rotation:
    client_cert: "{}"
    client_key: "{}"
    refresh_interval: "40ms"
phases:
  - name: "p"
    executor: "constant-vus"
    vus: 1
    duration: "5s"
scenarios:
  - name: "s"
    steps:
      - get: "/ping"
        think_time: "25ms"
        checks:
          - status: 200
"#,
        target_addr.port(),
        cert_path.display(),
        key_path.display()
    );
    let spec: Spec = validate_str_with_env(&yaml, &ProcessEnv, EnvOptions::default())
        .unwrap()
        .spec
        .unwrap();
    let worker_spec = prepare_worker_spec(&spec).unwrap();
    let mtls_ws = worker_spec
        .auth
        .as_ref()
        .and_then(|a| a.mtls_client_rotation.as_ref())
        .expect("worker_side keeps mtls_client_rotation");
    assert_eq!(mtls_ws.client_cert, WORKER_PRELOADED_MTLS_CERT_PATH);
    assert_eq!(mtls_ws.client_key, WORKER_PRELOADED_MTLS_KEY_PATH);
    let spec_yaml = serde_json::to_string(&worker_spec).unwrap();
    assert!(!spec_yaml.contains(&cert_path.display().to_string()));
    assert!(!spec_yaml.contains(&key_path.display().to_string()));

    let coord_state = Arc::new(CoordinatorState::new(
        "run-h1-mtls",
        Duration::from_millis(100),
        None,
    ));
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
    let worker_state = Arc::new(WorkerRuntimeState::new("w-mtls"));
    let (w_tx, w_rx) = watch::channel(false);
    let ws_clone = Arc::clone(&worker_state);
    let w_handle = tokio::spawn(async move {
        run_worker_session_with_options(
            &sec,
            "w-mtls".to_string(),
            ceiling,
            ws_clone,
            w_rx,
            ConnectRetryConfig::default(),
            WorkerSessionOptions {
                tls_ca_pem: Some(ca_pem),
                ..WorkerSessionOptions::default()
            },
        )
        .await
    });

    tokio::time::timeout(Duration::from_secs(3), async {
        while coord_state.connected_control_count().await < 1 {
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    })
    .await
    .unwrap();

    let shutdown_ctrl = ShutdownController::new();
    let dns = Arc::new(DnsResolver::new(DnsMode::Cache).unwrap());
    let pool = Arc::new(
        TransportPool::new(TransportConfig::default(), dns, Arc::clone(&shutdown_ctrl)).unwrap(),
    );
    let orchestrator = CoordinatorLifecycleOrchestrator::new(
        spec.target.clone(),
        pool,
        Some(SsrfPolicy {
            allow_loopback: Some(Vec::new()),
            ..Default::default()
        }),
        Redactor::new(),
    );
    let rt_handle = tokio::runtime::Handle::current();
    let coord_cb = Arc::clone(&coord_state);
    let auth_handle = orchestrator
        .start_auth_refresh(spec.auth.as_ref().unwrap(), move |secret_set| {
            let c = Arc::clone(&coord_cb);
            rt_handle.spawn(async move {
                c.broadcast_secret_set(secret_set).await;
            });
        })
        .await
        .unwrap();
    // Ensure initial SecretSet is published synchronously before StartRunCommand.
    coord_state
        .broadcast_secret_set(orchestrator.current_secret_set().await)
        .await;

    let delivered = coord_state
        .try_broadcast_start_run(StartRunCommand {
            run_id: "run-h1-mtls".to_string(),
            target_url: spec.target.clone(),
            rate_per_sec: 0,
            vus: 1,
            max_in_flight: 1,
            max_rps: 0,
            duration_ms: 5_000,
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
        })
        .await
        .unwrap();
    assert_eq!(delivered, 1);

    // Wait for initial client cert A to be presented to the TLS server.
    tokio::time::timeout(Duration::from_secs(5), async {
        loop {
            if seen_ders.lock().unwrap().contains(&cli_a_der) {
                break;
            }
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
    })
    .await
    .expect("worker must present initial client cert A");

    // Rotate cert/key PEM on coordinator disk while the run is active.
    std::fs::write(&cert_path, &cli_b_pem).unwrap();
    std::fs::write(&key_path, &cli_b_key_pem).unwrap();

    // Wait for rotated client cert B to arrive via SecretSetUpdate, reload live, and be presented.
    tokio::time::timeout(Duration::from_secs(5), async {
        loop {
            if seen_ders.lock().unwrap().contains(&cli_b_der) {
                break;
            }
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
    })
    .await
    .expect("worker must reload and present rotated client cert B mid-run");

    assert!(
        worker_state
            .secret_store
            .redactor()
            .is_globally_tainted(&cli_b_key_pem),
        "rotated client private key must be tainted in worker Redactor"
    );

    auth_handle.stop().await;
    let _ = coord_state.broadcast_stop("run-h1-mtls", "done").await;
    let _ = w_tx.send(true);
    let _ = tokio::time::timeout(Duration::from_secs(3), w_handle).await;
    worker_state.reset().await;
    assert!(
        worker_state
            .active_client_cert
            .lock()
            .unwrap()
            .reloader
            .is_none(),
        "reset must clear active_client_cert"
    );
    let _ = coord_tx.send(true);
    let _ = coord_handle.await;
    let _ = std::fs::remove_dir_all(&dir);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn aws_sigv4_static_and_web_identity_rehydrate_via_secret_set_without_spec_leak() {
    use loadbench_cluster::data_sync::{
        SECRET_KEY_AWS_WEB_IDENTITY_TOKEN, collect_aws_sigv4_secret_entries, prepare_worker_spec,
    };
    use loadbench_core::config::{
        AwsCredentialSource, EnvOptions, ProcessEnv, Spec,
        WORKER_PRELOADED_WEB_IDENTITY_TOKEN_PATH, validate_str_with_env,
    };
    use loadbench_core::engine::secret_files::SecretFileSource;
    use loadbench_core::safety::Redactor;
    use loadbench_core::transport::aws_credentials::{
        AwsCredentialEndpoints, AwsCredentialProvider, AwsCredentialProviderOptions,
    };
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::TcpListener;

    const AK: &str = "AKIATESTNOTREAL00000";
    const SK: &str = "super-secret-aws-key-not-real-0001";
    const ST: &str = "super-secret-session-token-not-real";
    const WI_TOKEN: &str = "eyJhbGciOiJSUzI1NiJ9.web-identity-secret-payload.sig";

    // 1. Static SigV4 credentials: stripped from spec_yaml, transported in SecretSet, signed by worker.
    type CapturedAuthHeaders = Arc<std::sync::Mutex<Vec<(String, Option<String>)>>>;
    let captured_headers: CapturedAuthHeaders = Arc::new(std::sync::Mutex::new(Vec::new()));
    let cap_srv = Arc::clone(&captured_headers);
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let target_addr = listener.local_addr().unwrap();
    let srv_handle = tokio::spawn(async move {
        while let Ok((mut tcp, _)) = listener.accept().await {
            let log = Arc::clone(&cap_srv);
            tokio::spawn(async move {
                let mut buf = [0u8; 4096];
                let n = tcp.read(&mut buf).await.unwrap_or(0);
                let head = String::from_utf8_lossy(&buf[..n]);
                let mut auth_hdr = None;
                let mut tok_hdr = None;
                for line in head.lines() {
                    if let Some((k, v)) = line.split_once(':') {
                        if k.eq_ignore_ascii_case("authorization") {
                            auth_hdr = Some(v.trim().to_string());
                        } else if k.eq_ignore_ascii_case("x-amz-security-token") {
                            tok_hdr = Some(v.trim().to_string());
                        }
                    }
                }
                if let Some(a) = auth_hdr {
                    log.lock().unwrap().push((a, tok_hdr));
                }
                let _ = tcp
                    .write_all(
                        b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok",
                    )
                    .await;
            });
        }
    });

    let yaml_static = format!(
        r#"
version: "1"
kind: "http"
target: "http://127.0.0.1:{}"
auth:
  aws_sigv4:
    region: "us-east-1"
    service: "execute-api"
    access_key_id: "{AK}"
    secret_access_key: "{SK}"
    session_token: "{ST}"
phases:
  - name: "p"
    executor: "constant-vus"
    vus: 1
    duration: "300ms"
scenarios:
  - name: "s"
    steps:
      - get: "/signed"
        checks:
          - status: 200
"#,
        target_addr.port()
    );
    let spec_static: Spec = validate_str_with_env(&yaml_static, &ProcessEnv, EnvOptions::default())
        .unwrap()
        .spec
        .unwrap();
    let coord_redactor = Redactor::new();
    let entries = collect_aws_sigv4_secret_entries(
        spec_static.auth.as_ref().unwrap(),
        &SecretFileSource::filesystem(),
        &coord_redactor,
    )
    .unwrap();
    assert_eq!(entries.len(), 3);
    assert!(coord_redactor.is_globally_tainted(SK));
    assert!(coord_redactor.is_globally_tainted(ST));

    let worker_spec = prepare_worker_spec(&spec_static).unwrap();
    let stripped_aws = worker_spec
        .auth
        .as_ref()
        .unwrap()
        .aws_sigv4
        .as_ref()
        .unwrap();
    assert_eq!(stripped_aws.credentials, Some(AwsCredentialSource::Static));
    assert!(stripped_aws.access_key_id.is_none());
    assert!(stripped_aws.secret_access_key.is_none());
    assert!(stripped_aws.session_token.is_none());
    let spec_yaml = serde_json::to_string(&worker_spec).unwrap();
    assert!(!spec_yaml.contains(AK));
    assert!(!spec_yaml.contains(SK));
    assert!(!spec_yaml.contains(ST));

    let cmd = StartRunCommand {
        run_id: "run-h4-static".to_string(),
        target_url: spec_static.target.clone(),
        rate_per_sec: 0,
        vus: 1,
        max_in_flight: 1,
        max_rps: 0,
        duration_ms: 300,
        start_at_unix_ms: 0,
        global_vu_offset: 0,
        spec_yaml: spec_yaml.clone(),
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
    let cmd_dbg = format!("{cmd:?}");
    assert!(
        cmd_dbg.contains(&format!("[REDACTED; {} bytes]", spec_yaml.len())),
        "{cmd_dbg}"
    );
    assert!(!cmd_dbg.contains("/signed"), "{cmd_dbg}");

    let coord_state = Arc::new(CoordinatorState::new(
        "run-h4-static",
        Duration::from_millis(100),
        None,
    ));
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
    let worker_state = Arc::new(WorkerRuntimeState::new("w-sigv4"));
    let (w_tx, w_rx) = watch::channel(false);
    let ws_clone = Arc::clone(&worker_state);
    let w_handle = tokio::spawn(async move {
        run_worker_session(&sec, "w-sigv4".to_string(), ceiling, ws_clone, w_rx).await
    });

    tokio::time::timeout(Duration::from_secs(3), async {
        while coord_state.connected_control_count().await < 1 {
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    })
    .await
    .unwrap();

    coord_state
        .broadcast_secret_set(loadbench_cluster::data_sync::SecretSet::new(1, entries))
        .await;
    assert_eq!(coord_state.try_broadcast_start_run(cmd).await.unwrap(), 1);

    tokio::time::timeout(Duration::from_secs(5), async {
        while !coord_state.all_workers_finished().await {
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
    })
    .await
    .unwrap();

    let seen = captured_headers.lock().unwrap().clone();
    assert!(!seen.is_empty(), "worker must send SigV4-signed requests");
    for (auth, tok) in &seen {
        assert!(
            auth.starts_with(&format!("AWS4-HMAC-SHA256 Credential={AK}/")),
            "{auth}"
        );
        assert_eq!(tok.as_deref(), Some(ST));
    }
    assert!(worker_state.secret_store.redactor().is_globally_tainted(SK));
    assert!(worker_state.secret_store.redactor().is_globally_tainted(ST));

    let _ = coord_state.broadcast_stop("run-h4-static", "done").await;
    let _ = w_tx.send(true);
    let _ = tokio::time::timeout(Duration::from_secs(3), w_handle).await;
    let _ = coord_tx.send(true);
    let _ = coord_handle.await;
    srv_handle.abort();

    // 2. WebIdentity token file: preloaded on coordinator, stripped to sentinel, rehydrated via SecretSet.
    let dir = common::temp_certs_dir("h4_web_identity");
    let token_path = dir.join("oidc.jwt");
    let padded_wi_token = format!("{WI_TOKEN}\n");
    std::fs::write(&token_path, &padded_wi_token).unwrap();
    let yaml_wi = format!(
        r#"
version: "1"
kind: "http"
target: "https://api.example.com"
auth:
  aws_sigv4:
    region: "us-east-1"
    service: "s3"
    credentials: "web_identity"
    role_arn: "arn:aws:iam::123456789012:role/loadbench"
    web_identity_token_file: "{}"
phases:
  - name: "p"
    executor: "constant-vus"
    vus: 1
    duration: "1s"
scenarios:
  - name: "s"
    steps:
      - get: "/"
"#,
        token_path.display()
    );
    let spec_wi: Spec = validate_str_with_env(&yaml_wi, &ProcessEnv, EnvOptions::default())
        .unwrap()
        .spec
        .unwrap();
    let wi_redactor = Redactor::new();
    let wi_entries = collect_aws_sigv4_secret_entries(
        spec_wi.auth.as_ref().unwrap(),
        &SecretFileSource::filesystem(),
        &wi_redactor,
    )
    .unwrap();
    assert_eq!(wi_entries.len(), 1);
    assert_eq!(wi_entries[0].name, SECRET_KEY_AWS_WEB_IDENTITY_TOKEN);
    assert_eq!(wi_entries[0].value, padded_wi_token);
    assert!(wi_redactor.is_globally_tainted(&padded_wi_token));
    assert!(wi_redactor.is_globally_tainted(WI_TOKEN));
    // Delete the coordinator file to prove worker rehydration does not touch host filesystem.
    let _ = std::fs::remove_dir_all(&dir);

    let worker_wi_spec = prepare_worker_spec(&spec_wi).unwrap();
    let worker_wi_aws = worker_wi_spec
        .auth
        .as_ref()
        .unwrap()
        .aws_sigv4
        .as_ref()
        .unwrap();
    assert_eq!(
        worker_wi_aws.web_identity_token_file.as_deref(),
        Some(WORKER_PRELOADED_WEB_IDENTITY_TOKEN_PATH)
    );
    let worker_wi_json = serde_json::to_string(&worker_wi_spec).unwrap();
    assert!(!worker_wi_json.contains(&token_path.display().to_string()));
    assert!(!worker_wi_json.contains(WI_TOKEN));

    // Mock STS server confirming the worker-side preloaded SecretSet token drives AssumeRoleWithWebIdentity.
    let sts_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let sts_addr = sts_listener.local_addr().unwrap();
    let sts_bodies: Arc<std::sync::Mutex<Vec<String>>> =
        Arc::new(std::sync::Mutex::new(Vec::new()));
    let sts_bodies_srv = Arc::clone(&sts_bodies);
    let sts_srv = tokio::spawn(async move {
        while let Ok((mut tcp, _)) = sts_listener.accept().await {
            let bodies = Arc::clone(&sts_bodies_srv);
            tokio::spawn(async move {
                let mut buf = [0u8; 4096];
                let n = tcp.read(&mut buf).await.unwrap_or(0);
                let req_str = String::from_utf8_lossy(&buf[..n]).to_string();
                bodies.lock().unwrap().push(req_str);
                let xml = r#"<AssumeRoleWithWebIdentityResponse><AssumeRoleWithWebIdentityResult><Credentials><AccessKeyId>ASIAEXAMPLE123</AccessKeyId><SecretAccessKey>sts-secret-not-real</SecretAccessKey><SessionToken>sts-session-not-real</SessionToken><Expiration>2099-01-01T00:00:00Z</Expiration></Credentials></AssumeRoleWithWebIdentityResult></AssumeRoleWithWebIdentityResponse>"#;
                let resp = format!(
                    "HTTP/1.1 200 OK\r\nContent-Type: application/xml\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{xml}",
                    xml.len()
                );
                let _ = tcp.write_all(resp.as_bytes()).await;
            });
        }
    });

    let worker_store = loadbench_cluster::data_sync::WorkerSecretStore::default();
    assert!(
        worker_store.apply_secret_set(loadbench_cluster::data_sync::SecretSet::new(1, wi_entries))
    );
    let tok_val = worker_store
        .current_secret_set()
        .entries
        .iter()
        .find(|e| e.name == SECRET_KEY_AWS_WEB_IDENTITY_TOKEN)
        .unwrap()
        .value
        .clone();
    let preloaded_src = SecretFileSource::preloaded(std::collections::BTreeMap::from([(
        WORKER_PRELOADED_WEB_IDENTITY_TOKEN_PATH.to_string(),
        tok_val.into_bytes(),
    )]));
    let provider = AwsCredentialProvider::new(
        worker_wi_aws,
        &preloaded_src,
        Some(&loadbench_core::safety::SsrfPolicy {
            allow_loopback: Some(Vec::new()),
            ..Default::default()
        }),
        AwsCredentialProviderOptions {
            env: Arc::new(|_| None),
            endpoints: AwsCredentialEndpoints {
                sts: Some(format!("http://127.0.0.1:{}", sts_addr.port())),
                imds: None,
            },
            redactor: Some(worker_store.redactor().clone()),
            ..Default::default()
        },
    )
    .unwrap();
    let creds = provider.credentials().await.unwrap();
    assert_eq!(creds.access_key_id, "ASIAEXAMPLE123");
    let sts_seen = sts_bodies.lock().unwrap();
    assert_eq!(sts_seen.len(), 1);
    let wi_header = WI_TOKEN.split('.').next().unwrap();
    let expected_param = format!("WebIdentityToken={wi_header}");
    assert!(sts_seen[0].contains(&expected_param), "{}", sts_seen[0]);
    sts_srv.abort();
}

#[tokio::test]
async fn mtls_reload_ignores_stale_or_out_of_order_secret_set_versions_and_coordinator_does_not_regress()
 {
    use loadbench_cluster::data_sync::{
        SECRET_KEY_MTLS_CLIENT_CERT_PEM, SECRET_KEY_MTLS_CLIENT_KEY_PEM, SecretEntry, SecretSet,
    };
    use loadbench_core::transport::RotatingClientCert;

    let mut ca_params = rcgen::CertificateParams::default();
    ca_params.is_ca = rcgen::IsCa::Ca(rcgen::BasicConstraints::Unconstrained);
    let ca_key = rcgen::KeyPair::generate().unwrap();
    let _ca_cert = ca_params.self_signed(&ca_key).unwrap();
    let ca_issuer = rcgen::Issuer::new(ca_params, &ca_key);

    let mk_client = |cn: &str| {
        let params = rcgen::CertificateParams::new(vec![cn.to_string()]).unwrap();
        let key = rcgen::KeyPair::generate().unwrap();
        let cert = params.signed_by(&key, &ca_issuer).unwrap();
        (
            cert.pem(),
            key.serialize_pem(),
            cert.der().as_ref().to_vec(),
        )
    };
    let (cert_a_pem, key_a_pem, der_a) = mk_client("client-v1.test");
    let (cert_b_pem, key_b_pem, der_b) = mk_client("client-v2.test");
    let (cert_c_pem, key_c_pem, der_c) = mk_client("client-v3.test");

    let mk_set = |version: u64, cert_pem: &str, key_pem: &str| {
        SecretSet::new(
            version,
            vec![
                SecretEntry {
                    name: SECRET_KEY_MTLS_CLIENT_CERT_PEM.to_string(),
                    value: cert_pem.to_string(),
                    is_secret: true,
                },
                SecretEntry {
                    name: SECRET_KEY_MTLS_CLIENT_KEY_PEM.to_string(),
                    value: key_pem.to_string(),
                    is_secret: true,
                },
            ],
        )
    };

    let set_v1 = mk_set(1, &cert_a_pem, &key_a_pem);
    let set_v2 = mk_set(2, &cert_b_pem, &key_b_pem);
    let set_v3 = mk_set(3, &cert_c_pem, &key_c_pem);

    // 1. WorkerRuntimeState serializes reloads by SecretSet.version:
    //    install(V1) -> sync(V3) -> stale sync(V2) is ignored.
    let worker = WorkerRuntimeState::new("w-version-guard");
    let gen1 = worker.begin_run_generation();
    let reloader = Arc::new(
        RotatingClientCert::from_pem(cert_a_pem.as_bytes(), key_a_pem.as_bytes()).unwrap(),
    );
    assert!(worker.secret_store.apply_secret_set(set_v1.clone()));
    worker.install_client_cert_reloader(gen1, Arc::clone(&reloader), 1);
    assert_eq!(
        reloader.current_leaf_der().as_deref(),
        Some(der_a.as_slice())
    );

    assert!(worker.secret_store.apply_secret_set(set_v3.clone()));
    worker.sync_client_cert_from_secret_set(&set_v3);
    assert_eq!(
        reloader.current_leaf_der().as_deref(),
        Some(der_c.as_slice())
    );
    let gen_after_v3 = reloader.generation();

    // Out-of-order / stale V2 must NOT overwrite V3.
    worker.sync_client_cert_from_secret_set(&set_v2);
    assert_eq!(
        reloader.current_leaf_der().as_deref(),
        Some(der_c.as_slice())
    );
    assert_eq!(reloader.generation(), gen_after_v3);

    // 2. Mid-init race: runner initialized with V2, V3 arrived in secret_store before
    //    install_client_cert_reloader(gen2, reloader_v2, 2), and then a late V2 sync arrives.
    worker.reset().await;
    assert_eq!(
        worker
            .active_client_cert
            .lock()
            .unwrap()
            .last_applied_version,
        0
    );
    let gen2 = worker.begin_run_generation();
    let reloader_v2 = Arc::new(
        RotatingClientCert::from_pem(cert_b_pem.as_bytes(), key_b_pem.as_bytes()).unwrap(),
    );
    assert_eq!(
        reloader_v2.current_leaf_der().as_deref(),
        Some(der_b.as_slice())
    );
    assert!(worker.secret_store.apply_secret_set(set_v3.clone()));
    worker.install_client_cert_reloader(gen2, Arc::clone(&reloader_v2), 2);
    assert_eq!(
        reloader_v2.current_leaf_der().as_deref(),
        Some(der_c.as_slice())
    );
    worker.sync_client_cert_from_secret_set(&set_v2);
    assert_eq!(
        reloader_v2.current_leaf_der().as_deref(),
        Some(der_c.as_slice())
    );

    // 3. CoordinatorState::broadcast_secret_set ignores regressive versions (< current).
    let coord = Arc::new(CoordinatorState::new(
        "run-coord-ver",
        Duration::from_millis(100),
        None,
    ));
    let (coord_tx, coord_rx) = watch::channel(false);
    let (addr, coord_handle) = spawn_coordinator_server(
        "127.0.0.1:0".parse().unwrap(),
        Arc::clone(&coord),
        None,
        coord_rx,
    )
    .await
    .unwrap();
    let sec = EndpointSecurityConfig {
        endpoint: format!("http://{addr}"),
        token: None,
        allow_insecure_http: true,
        ca_cert_pem: None,
        client_cert_pem: None,
        client_key_pem: None,
        ca_pin_sha256: None,
    };
    let (mut client, _) = connect_coordinator_client(&sec).await.unwrap();
    client
        .register_worker(loadbench_cluster::pb::RegisterWorkerRequest {
            worker_id: "w-ver".to_string(),
            join_token: String::new(),
            max_rps_cap: 0,
            max_in_flight_cap: 0,
            client_time_unix_ms: 1,
            features: None,
        })
        .await
        .unwrap();
    let mut ctrl = client
        .control_stream(loadbench_cluster::pb::ControlSubscribeRequest {
            worker_id: "w-ver".to_string(),
            join_token: String::new(),
        })
        .await
        .unwrap()
        .into_inner();

    assert_eq!(coord.broadcast_secret_set(set_v3).await, 1);
    assert_eq!(coord.broadcast_secret_set(set_v2).await, 0);
    let msg = tokio::time::timeout(Duration::from_secs(2), ctrl.message())
        .await
        .unwrap()
        .unwrap()
        .unwrap();
    match msg.payload {
        Some(loadbench_cluster::pb::control_command::Payload::SecretSet(s)) => {
            assert_eq!(s.version, 3);
        }
        other => panic!("expected SecretSet v3, got {other:?}"),
    }
    drop((client, ctrl));
    let _ = coord_tx.send(true);
    let _ = coord_handle.await;
}

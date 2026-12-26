//! Cluster mTLS, join-token validation, connect retry, dead-man lease, and worker lifecycle tests.

use crate::common;

use std::sync::Arc;
use std::sync::atomic::Ordering;
use std::time::Duration;

use loadbench_cluster::certs::write_cluster_certs;
use loadbench_cluster::grpc::{
    ConnectRetryConfig, CoordinatorState, CoordinatorTlsConfig, WorkerRuntimeState,
    connect_coordinator_client, connect_coordinator_client_with_retry, is_transient_connect_error,
    run_worker_session, run_worker_session_with_retry, spawn_coordinator_server,
};
use loadbench_cluster::pb::{ScaleRateRequest, StartRunCommand, StopRequest};
use loadbench_cluster::{
    ClusterError, EndpointSecurityConfig, ValidatedTransport, WorkerPolicyCeiling,
    validate_endpoint_security,
};
use loadbench_core::safety::OperatorCliOverrides;
use tokio::sync::watch;

#[test]
fn plaintext_token_rejected_unless_allow_insecure_http() {
    let cfg = EndpointSecurityConfig {
        endpoint: "http://127.0.0.1:50051".to_string(),
        token: Some("my-secret".to_string()),
        allow_insecure_http: false,
        ca_cert_pem: None,
        client_cert_pem: None,
        client_key_pem: None,
        ca_pin_sha256: None,
    };
    let err = validate_endpoint_security(&cfg).unwrap_err();
    assert!(
        matches!(err, ClusterError::PlaintextTokenRejected(_)),
        "expected PlaintextTokenRejected, got {err:?}"
    );

    let allowed = EndpointSecurityConfig {
        allow_insecure_http: true,
        ..cfg
    };
    let validated = validate_endpoint_security(&allowed).unwrap();
    assert!(matches!(
        validated,
        ValidatedTransport::InsecurePlaintext {
            token_secret: Some(_),
            ..
        }
    ));
}

#[test]
fn ca_pinned_join_token_verifies_ca_fingerprint() {
    let dir = common::temp_certs_dir("ca_pin");
    let written = write_cluster_certs(
        &dir,
        &["localhost".to_string(), "127.0.0.1".to_string()],
        &["worker-1".to_string()],
    )
    .expect("write_cluster_certs");

    let ca_pem = std::fs::read(&written.ca_cert).unwrap();
    let worker_cert = std::fs::read(&written.worker_certs[0].1).unwrap();
    let worker_key = std::fs::read(&written.worker_certs[0].2).unwrap();

    let bad_pin = "0".repeat(64);
    let bad_cfg = EndpointSecurityConfig {
        endpoint: "https://localhost:50051".to_string(),
        token: Some(format!("ca256:{bad_pin}:s3cr3t")),
        allow_insecure_http: false,
        ca_cert_pem: Some(ca_pem.clone()),
        client_cert_pem: Some(worker_cert.clone()),
        client_key_pem: Some(worker_key.clone()),
        ca_pin_sha256: None,
    };
    let err = validate_endpoint_security(&bad_cfg).unwrap_err();
    assert!(
        matches!(err, ClusterError::CaPinMismatch { .. }),
        "expected CaPinMismatch, got {err:?}"
    );

    let good_cfg = EndpointSecurityConfig {
        token: Some(format!("ca256:{}:s3cr3t", written.ca_fingerprint_sha256)),
        ca_cert_pem: Some(ca_pem),
        client_cert_pem: Some(worker_cert),
        client_key_pem: Some(worker_key),
        ..bad_cfg
    };
    let validated = validate_endpoint_security(&good_cfg).unwrap();
    match validated {
        ValidatedTransport::Mtls { token_secret, .. } => {
            assert_eq!(token_secret.as_deref(), Some("s3cr3t"));
        }
        other => panic!("expected Mtls, got {other:?}"),
    }

    let _ = std::fs::remove_dir_all(&dir);
}

#[tokio::test]
async fn mtls_join_token_policy_clamping_and_control_rpcs() {
    loadbench_core::transport::install_rustls_ring_provider();

    let dir = common::temp_certs_dir("mtls_control");
    let written = loadbench_cluster::certs::write_cluster_certs_with_operators(
        &dir,
        &["localhost".to_string(), "127.0.0.1".to_string()],
        &["worker-1".to_string()],
        &["operator-1".to_string()],
    )
    .expect("write_cluster_certs");

    let ca_pem = std::fs::read(&written.ca_cert).unwrap();
    let coord_cert = std::fs::read(&written.coordinator_cert).unwrap();
    let coord_key = std::fs::read(&written.coordinator_key).unwrap();
    let worker_cert = std::fs::read(&written.worker_certs[0].1).unwrap();
    let worker_key = std::fs::read(&written.worker_certs[0].2).unwrap();
    let operator_cert = std::fs::read(&written.operator_certs[0].1).unwrap();
    let operator_key = std::fs::read(&written.operator_certs[0].2).unwrap();

    let state = Arc::new(CoordinatorState::new(
        "run-test-1",
        Duration::from_millis(80),
        Some("top-secret".to_string()),
    ));
    let (coord_shutdown_tx, coord_shutdown_rx) = watch::channel(false);
    let (addr, coord_handle) = spawn_coordinator_server(
        "127.0.0.1:0".parse().unwrap(),
        Arc::clone(&state),
        Some(CoordinatorTlsConfig {
            ca_cert_pem: ca_pem.clone(),
            server_cert_pem: coord_cert.clone(),
            server_key_pem: coord_key.clone(),
        }),
        coord_shutdown_rx,
    )
    .await
    .expect("spawn coordinator");

    let endpoint_url = format!("https://localhost:{}", addr.port());

    // Wrong join token must be rejected.
    let bad_worker_sec = EndpointSecurityConfig {
        endpoint: endpoint_url.clone(),
        token: Some("wrong-secret".to_string()),
        allow_insecure_http: false,
        ca_cert_pem: Some(ca_pem.clone()),
        client_cert_pem: Some(worker_cert.clone()),
        client_key_pem: Some(worker_key.clone()),
        ca_pin_sha256: Some(written.ca_fingerprint_sha256.clone()),
    };
    let (_w_tx, w_rx) = watch::channel(false);
    let bad_res = run_worker_session(
        &bad_worker_sec,
        "worker-bad".to_string(),
        WorkerPolicyCeiling::default(),
        Arc::new(WorkerRuntimeState::new("worker-bad")),
        w_rx,
    )
    .await;
    assert!(bad_res.is_err(), "wrong join token should fail");

    // Valid CA-pinned join token + mTLS + policy ceiling.
    let good_worker_sec = EndpointSecurityConfig {
        endpoint: endpoint_url.clone(),
        token: Some(format!(
            "ca256:{}:top-secret",
            written.ca_fingerprint_sha256
        )),
        allow_insecure_http: false,
        ca_cert_pem: Some(ca_pem.clone()),
        client_cert_pem: Some(worker_cert.clone()),
        client_key_pem: Some(worker_key.clone()),
        ca_pin_sha256: None,
    };

    let policy_ceiling = WorkerPolicyCeiling::from_file_and_overrides(
        None,
        &OperatorCliOverrides {
            allow_hosts: Some(vec!["api.example.com".to_string()]),
            max_rps: Some(50),
            max_in_flight: Some(10),
            ..Default::default()
        },
    )
    .unwrap();

    let runtime_state = Arc::new(WorkerRuntimeState::new("worker-1"));
    let (_worker_shutdown_tx, worker_shutdown_rx) = watch::channel(false);
    let worker_sec_for_task = good_worker_sec.clone();
    let worker_state_for_task = Arc::clone(&runtime_state);
    let worker_handle = tokio::spawn(async move {
        run_worker_session(
            &worker_sec_for_task,
            "worker-1".to_string(),
            policy_ceiling,
            worker_state_for_task,
            worker_shutdown_rx,
        )
        .await
    });

    // Wait for worker registration + control stream subscription.
    for _ in 0..50 {
        if state.worker_count().await >= 1 {
            break;
        }
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    assert_eq!(state.worker_count().await, 1);

    // Give ControlStream a moment to subscribe, then broadcast StartRun above worker policy cap.
    tokio::time::sleep(Duration::from_millis(40)).await;
    let delivered = state
        .broadcast_start_run(StartRunCommand {
            run_id: "run-test-1".to_string(),
            target_url: "https://api.example.com/v1/items".to_string(),
            rate_per_sec: 200,
            vus: 20,
            max_in_flight: 40,
            max_rps: 200,
            duration_ms: 5_000,
            start_at_unix_ms: 0,
            global_vu_offset: 0,
            spec_yaml: String::new(),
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
    assert_eq!(delivered, 1);

    for _ in 0..100 {
        if runtime_state.effective_rate_per_sec.load(Ordering::SeqCst) > 0 {
            break;
        }
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    // Worker policy ceiling (max_rps=50, max_in_flight=10) must clamp coordinator assignment.
    assert_eq!(
        runtime_state.effective_rate_per_sec.load(Ordering::SeqCst),
        50
    );
    assert_eq!(
        runtime_state.effective_max_in_flight.load(Ordering::SeqCst),
        10
    );

    // Exercise separate ScaleRate and Stop control RPCs over mTLS.
    // Control RPCs require an operator certificate (OU=loadbench-operator, M8 #135).
    let operator_sec = EndpointSecurityConfig {
        client_cert_pem: Some(operator_cert),
        client_key_pem: Some(operator_key),
        ..good_worker_sec.clone()
    };
    let (mut ctrl_client, _) = connect_coordinator_client(&operator_sec)
        .await
        .expect("connect control client");
    let scale_ack = ctrl_client
        .scale_rate(ScaleRateRequest {
            run_id: "run-test-1".to_string(),
            new_rate_per_sec: 25,
        })
        .await
        .unwrap()
        .into_inner();
    assert!(scale_ack.ok);

    for _ in 0..100 {
        if runtime_state.effective_rate_per_sec.load(Ordering::SeqCst) == 25 {
            break;
        }
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    assert_eq!(
        runtime_state.effective_rate_per_sec.load(Ordering::SeqCst),
        25
    );

    let stop_ack = ctrl_client
        .stop(StopRequest {
            run_id: "run-test-1".to_string(),
            reason: "integration test stop".to_string(),
        })
        .await
        .unwrap()
        .into_inner();
    assert!(stop_ack.ok);

    let worker_res = tokio::time::timeout(Duration::from_secs(3), worker_handle)
        .await
        .expect("worker stopped in time")
        .expect("worker join ok");
    assert!(
        worker_res.is_ok(),
        "expected clean stop, got {worker_res:?}"
    );
    assert!(runtime_state.aborted.load(Ordering::SeqCst));
    assert!(!runtime_state.lease_expired.load(Ordering::SeqCst));

    let _ = coord_shutdown_tx.send(true);
    let _ = coord_handle.await;
    let _ = std::fs::remove_dir_all(&dir);
}

#[tokio::test]
async fn dead_man_lease_expires_at_3x_heartbeat_when_coordinator_stops() {
    loadbench_core::transport::install_rustls_ring_provider();

    let dir = common::temp_certs_dir("dead_man_lease");
    let written = write_cluster_certs(
        &dir,
        &["localhost".to_string(), "127.0.0.1".to_string()],
        &["worker-lease".to_string()],
    )
    .expect("write_cluster_certs");

    let ca_pem = std::fs::read(&written.ca_cert).unwrap();
    let coord_cert = std::fs::read(&written.coordinator_cert).unwrap();
    let coord_key = std::fs::read(&written.coordinator_key).unwrap();
    let worker_cert = std::fs::read(&written.worker_certs[0].1).unwrap();
    let worker_key = std::fs::read(&written.worker_certs[0].2).unwrap();

    // 50ms heartbeat -> 150ms dead-man lease.
    let state = Arc::new(CoordinatorState::new(
        "run-lease-test",
        Duration::from_millis(50),
        None,
    ));
    let (coord_shutdown_tx, coord_shutdown_rx) = watch::channel(false);
    let (addr, coord_handle) = spawn_coordinator_server(
        "127.0.0.1:0".parse().unwrap(),
        Arc::clone(&state),
        Some(CoordinatorTlsConfig {
            ca_cert_pem: ca_pem.clone(),
            server_cert_pem: coord_cert,
            server_key_pem: coord_key,
        }),
        coord_shutdown_rx,
    )
    .await
    .expect("spawn coordinator");

    let worker_sec = EndpointSecurityConfig {
        endpoint: format!("https://localhost:{}", addr.port()),
        token: None,
        allow_insecure_http: false,
        ca_cert_pem: Some(ca_pem),
        client_cert_pem: Some(worker_cert),
        client_key_pem: Some(worker_key),
        ca_pin_sha256: None,
    };

    let runtime_state = Arc::new(WorkerRuntimeState::new("worker-lease"));
    let (_worker_shutdown_tx, worker_shutdown_rx) = watch::channel(false);
    let worker_state_for_task = Arc::clone(&runtime_state);
    let worker_handle = tokio::spawn(async move {
        run_worker_session(
            &worker_sec,
            "worker-lease".to_string(),
            WorkerPolicyCeiling::default(),
            worker_state_for_task,
            worker_shutdown_rx,
        )
        .await
    });

    // Wait for registration and at least one heartbeat cycle.
    for _ in 0..50 {
        if state.worker_count().await >= 1 {
            break;
        }
        tokio::time::sleep(Duration::from_millis(15)).await;
    }
    tokio::time::sleep(Duration::from_millis(90)).await;
    assert!(!runtime_state.aborted.load(Ordering::SeqCst));

    // Kill the coordinator; worker must abort after 3x heartbeat_interval (~150ms).
    let _ = coord_shutdown_tx.send(true);
    coord_handle.abort();

    let worker_res = tokio::time::timeout(Duration::from_secs(3), worker_handle)
        .await
        .expect("worker aborted after dead-man lease expiry")
        .expect("worker join ok");
    assert!(
        matches!(worker_res, Err(ClusterError::LeaseExpired(_))),
        "expected LeaseExpired, got {worker_res:?}"
    );
    assert!(runtime_state.aborted.load(Ordering::SeqCst));
    assert!(runtime_state.lease_expired.load(Ordering::SeqCst));

    let _ = std::fs::remove_dir_all(&dir);
}

#[tokio::test]
async fn worker_connects_cleanly_when_coordinator_starts_after_worker() {
    loadbench_core::transport::install_rustls_ring_provider();

    let dir = common::temp_certs_dir("late_coordinator");
    let written = write_cluster_certs(
        &dir,
        &["localhost".to_string(), "127.0.0.1".to_string()],
        &["worker-1".to_string()],
    )
    .expect("write_cluster_certs");

    let ca_pem = std::fs::read(&written.ca_cert).unwrap();
    let coord_cert = std::fs::read(&written.coordinator_cert).unwrap();
    let coord_key = std::fs::read(&written.coordinator_key).unwrap();
    let worker_cert = std::fs::read(&written.worker_certs[0].1).unwrap();
    let worker_key = std::fs::read(&written.worker_certs[0].2).unwrap();

    // Reserve an ephemeral port and immediately release it so the worker initially hits ECONNREFUSED.
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    drop(listener);

    let worker_sec = EndpointSecurityConfig {
        endpoint: format!("https://localhost:{}", addr.port()),
        token: Some(format!(
            "ca256:{}:startup-secret",
            written.ca_fingerprint_sha256
        )),
        allow_insecure_http: false,
        ca_cert_pem: Some(ca_pem.clone()),
        client_cert_pem: Some(worker_cert),
        client_key_pem: Some(worker_key),
        ca_pin_sha256: None,
    };

    let retry_cfg = ConnectRetryConfig {
        max_attempts: 25,
        initial_backoff: Duration::from_millis(30),
        max_backoff: Duration::from_millis(80),
        max_elapsed: Duration::from_secs(5),
        connect_timeout: Duration::from_secs(2),
    };

    let rt_state = Arc::new(WorkerRuntimeState::new("worker-1"));
    let (_worker_shutdown_tx, worker_shutdown_rx) = watch::channel(false);
    let worker_handle = tokio::spawn({
        let sec = worker_sec.clone();
        let st = Arc::clone(&rt_state);
        async move {
            run_worker_session_with_retry(
                &sec,
                "worker-1".to_string(),
                WorkerPolicyCeiling::default(),
                st,
                worker_shutdown_rx,
                retry_cfg,
            )
            .await
        }
    });

    // Let the worker hit ConnectionRefused a few times before starting the coordinator.
    tokio::time::sleep(Duration::from_millis(150)).await;

    let state = Arc::new(CoordinatorState::new(
        "run-late-coord",
        Duration::from_millis(100),
        Some("startup-secret".to_string()),
    ));
    let (coord_shutdown_tx, coord_shutdown_rx) = watch::channel(false);
    let (_bound_addr, coord_handle) = spawn_coordinator_server(
        addr,
        Arc::clone(&state),
        Some(CoordinatorTlsConfig {
            ca_cert_pem: ca_pem,
            server_cert_pem: coord_cert,
            server_key_pem: coord_key,
        }),
        coord_shutdown_rx,
    )
    .await
    .expect("spawn delayed coordinator");

    for _ in 0..100 {
        if state.connected_control_count().await == 1 {
            break;
        }
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    assert_eq!(state.worker_count().await, 1);
    assert_eq!(state.connected_control_count().await, 1);

    let delivered = state
        .broadcast_stop("run-late-coord", "test complete")
        .await;
    assert_eq!(delivered, 1);

    let worker_res = tokio::time::timeout(Duration::from_secs(3), worker_handle)
        .await
        .expect("worker stops on StopCommand")
        .expect("worker join ok");
    assert!(
        worker_res.is_ok(),
        "expected clean stop, got {worker_res:?}"
    );
    assert!(rt_state.aborted.load(Ordering::SeqCst));

    let _ = coord_shutdown_tx.send(true);
    let _ = coord_handle.await;
    let _ = std::fs::remove_dir_all(&dir);
}

#[tokio::test]
async fn worker_fails_cleanly_when_no_coordinator_starts() {
    loadbench_core::transport::install_rustls_ring_provider();

    let dir = common::temp_certs_dir("no_coordinator");
    let written = write_cluster_certs(
        &dir,
        &["localhost".to_string(), "127.0.0.1".to_string()],
        &["worker-1".to_string()],
    )
    .expect("write_cluster_certs");

    let ca_pem = std::fs::read(&written.ca_cert).unwrap();
    let worker_cert = std::fs::read(&written.worker_certs[0].1).unwrap();
    let worker_key = std::fs::read(&written.worker_certs[0].2).unwrap();

    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    drop(listener);

    let worker_sec = EndpointSecurityConfig {
        endpoint: format!("https://localhost:{}", addr.port()),
        token: Some("secret".to_string()),
        allow_insecure_http: false,
        ca_cert_pem: Some(ca_pem),
        client_cert_pem: Some(worker_cert),
        client_key_pem: Some(worker_key),
        ca_pin_sha256: None,
    };

    let retry_cfg = ConnectRetryConfig {
        max_attempts: 3,
        initial_backoff: Duration::from_millis(20),
        max_backoff: Duration::from_millis(40),
        max_elapsed: Duration::from_millis(500),
        connect_timeout: Duration::from_millis(500),
    };

    let started = std::time::Instant::now();
    let (_tx, rx) = watch::channel(false);
    let res = run_worker_session_with_retry(
        &worker_sec,
        "worker-1".to_string(),
        WorkerPolicyCeiling::default(),
        Arc::new(WorkerRuntimeState::new("worker-1")),
        rx,
        retry_cfg,
    )
    .await;
    let elapsed = started.elapsed();

    assert!(
        elapsed < Duration::from_secs(1),
        "took too long: {elapsed:?}"
    );
    match res {
        Err(ClusterError::Transport(ref err)) => {
            assert!(
                is_transient_connect_error(err),
                "expected ConnectionRefused transport error to be classified transient: {err:?}"
            );
        }
        other => panic!("expected Err(ClusterError::Transport(_)), got {other:?}"),
    }

    // Verify external_shutdown cancels backoff sleep immediately.
    let (shutdown_tx, shutdown_rx) = watch::channel(false);
    let cancel_cfg = ConnectRetryConfig {
        max_attempts: 20,
        initial_backoff: Duration::from_secs(10),
        max_backoff: Duration::from_secs(10),
        max_elapsed: Duration::from_secs(60),
        connect_timeout: Duration::from_secs(2),
    };
    let rt_state = Arc::new(WorkerRuntimeState::new("worker-cancel"));
    let cancel_handle = tokio::spawn({
        let st = Arc::clone(&rt_state);
        async move {
            run_worker_session_with_retry(
                &worker_sec,
                "worker-cancel".to_string(),
                WorkerPolicyCeiling::default(),
                st,
                shutdown_rx,
                cancel_cfg,
            )
            .await
        }
    });
    tokio::time::sleep(Duration::from_millis(50)).await;
    let _ = shutdown_tx.send(true);
    let cancel_res = tokio::time::timeout(Duration::from_millis(500), cancel_handle)
        .await
        .expect("worker cancelled during backoff sleep")
        .expect("join ok");
    assert!(
        cancel_res.is_ok(),
        "expected Ok(()) on shutdown, got {cancel_res:?}"
    );
    assert!(rt_state.aborted.load(Ordering::SeqCst));

    let _ = std::fs::remove_dir_all(&dir);
}

#[tokio::test]
async fn worker_does_not_retry_permanent_tls_or_token_errors() {
    loadbench_core::transport::install_rustls_ring_provider();

    let dir_a = common::temp_certs_dir("tls_perm_a");
    let dir_b = common::temp_certs_dir("tls_perm_b");

    let certs_a = write_cluster_certs(
        &dir_a,
        &["localhost".to_string(), "127.0.0.1".to_string()],
        &["worker-1".to_string()],
    )
    .expect("certs_a");
    let certs_b = write_cluster_certs(
        &dir_b,
        &["localhost".to_string(), "127.0.0.1".to_string()],
        &["worker-1".to_string()],
    )
    .expect("certs_b");

    let ca_a = std::fs::read(&certs_a.ca_cert).unwrap();
    let coord_cert_a = std::fs::read(&certs_a.coordinator_cert).unwrap();
    let coord_key_a = std::fs::read(&certs_a.coordinator_key).unwrap();

    let ca_b = std::fs::read(&certs_b.ca_cert).unwrap();
    let worker_cert_b = std::fs::read(&certs_b.worker_certs[0].1).unwrap();
    let worker_key_b = std::fs::read(&certs_b.worker_certs[0].2).unwrap();

    let worker_cert_a = std::fs::read(&certs_a.worker_certs[0].1).unwrap();
    let worker_key_a = std::fs::read(&certs_a.worker_certs[0].2).unwrap();

    let state = Arc::new(CoordinatorState::new(
        "run-perm-err",
        Duration::from_millis(100),
        Some("expected-secret".to_string()),
    ));
    let (coord_shutdown_tx, coord_shutdown_rx) = watch::channel(false);
    let (addr, coord_handle) = spawn_coordinator_server(
        "127.0.0.1:0".parse().unwrap(),
        Arc::clone(&state),
        Some(CoordinatorTlsConfig {
            ca_cert_pem: ca_a.clone(),
            server_cert_pem: coord_cert_a,
            server_key_pem: coord_key_a,
        }),
        coord_shutdown_rx,
    )
    .await
    .expect("spawn coordinator");

    // Large backoff: any retry would exceed the 1s bound below.
    let slow_retry_cfg = ConnectRetryConfig {
        max_attempts: 5,
        initial_backoff: Duration::from_secs(10),
        max_backoff: Duration::from_secs(10),
        max_elapsed: Duration::from_secs(60),
        connect_timeout: Duration::from_secs(2),
    };

    // 1. Untrusted CA / TLS handshake failure must fail immediately without retrying.
    let untrusted_sec = EndpointSecurityConfig {
        endpoint: format!("https://localhost:{}", addr.port()),
        token: Some("expected-secret".to_string()),
        allow_insecure_http: false,
        ca_cert_pem: Some(ca_b),
        client_cert_pem: Some(worker_cert_b),
        client_key_pem: Some(worker_key_b),
        ca_pin_sha256: None,
    };
    let tls_started = std::time::Instant::now();
    let tls_err = connect_coordinator_client_with_retry(&untrusted_sec, slow_retry_cfg)
        .await
        .unwrap_err();
    assert!(
        tls_started.elapsed() < Duration::from_secs(1),
        "TLS failure must not sleep/retry"
    );
    match tls_err {
        ClusterError::Transport(ref err) => {
            assert!(
                !is_transient_connect_error(err),
                "TLS verification failure must NOT be classified transient: {err:?}"
            );
        }
        other => panic!("expected Transport error for untrusted CA, got {other:?}"),
    }

    // 2. CaPinMismatch must fail immediately in pre-connect validation.
    let bad_pin_sec = EndpointSecurityConfig {
        endpoint: format!("https://localhost:{}", addr.port()),
        token: Some(format!("ca256:{}:expected-secret", "0".repeat(64))),
        allow_insecure_http: false,
        ca_cert_pem: Some(ca_a.clone()),
        client_cert_pem: Some(worker_cert_a.clone()),
        client_key_pem: Some(worker_key_a.clone()),
        ca_pin_sha256: None,
    };
    let pin_started = std::time::Instant::now();
    let (_tx1, rx1) = watch::channel(false);
    let pin_res = run_worker_session_with_retry(
        &bad_pin_sec,
        "worker-pin".to_string(),
        WorkerPolicyCeiling::default(),
        Arc::new(WorkerRuntimeState::new("worker-pin")),
        rx1,
        slow_retry_cfg,
    )
    .await;
    assert!(pin_started.elapsed() < Duration::from_millis(500));
    assert!(matches!(pin_res, Err(ClusterError::CaPinMismatch { .. })));

    // 3. Wrong join token must fail immediately on register_worker without retrying.
    let bad_token_sec = EndpointSecurityConfig {
        endpoint: format!("https://localhost:{}", addr.port()),
        token: Some("wrong-secret".to_string()),
        allow_insecure_http: false,
        ca_cert_pem: Some(ca_a),
        client_cert_pem: Some(worker_cert_a),
        client_key_pem: Some(worker_key_a),
        ca_pin_sha256: Some(certs_a.ca_fingerprint_sha256.clone()),
    };
    let tok_started = std::time::Instant::now();
    let (_tx2, rx2) = watch::channel(false);
    let tok_res = run_worker_session_with_retry(
        &bad_token_sec,
        "worker-tok".to_string(),
        WorkerPolicyCeiling::default(),
        Arc::new(WorkerRuntimeState::new("worker-tok")),
        rx2,
        slow_retry_cfg,
    )
    .await;
    assert!(tok_started.elapsed() < Duration::from_secs(1));
    assert!(
        matches!(
            tok_res,
            Err(ClusterError::RpcStatus(_) | ClusterError::InvalidToken(_))
        ),
        "expected RPC/token rejection, got {tok_res:?}"
    );

    let _ = coord_shutdown_tx.send(true);
    let _ = coord_handle.await;
    let _ = std::fs::remove_dir_all(&dir_a);
    let _ = std::fs::remove_dir_all(&dir_b);
}

#[tokio::test]
async fn reap_dropped_workers_handles_lease_expiry_closed_stream_and_ignores_finished() {
    use loadbench_cluster::coordinator::{OnWorkerDrop, WorkerDropAction};
    use loadbench_cluster::pb::{
        CompiledFeatures as PbCompiledFeatures, ControlSubscribeRequest, MetricsDeltaMsg,
        RegisterWorkerRequest,
    };

    let state = Arc::new(CoordinatorState::with_options(
        "run-reap-unit",
        Duration::from_millis(50),
        None,
        OnWorkerDrop::Continue,
        None,
    ));
    let (shutdown_tx, shutdown_rx) = watch::channel(false);
    let (addr, coord_handle) = spawn_coordinator_server(
        "127.0.0.1:0".parse().unwrap(),
        Arc::clone(&state),
        None,
        shutdown_rx,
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
    let (mut c1, _) = connect_coordinator_client(&sec).await.unwrap();
    let (mut c2, _) = connect_coordinator_client(&sec).await.unwrap();
    let (mut c3, _) = connect_coordinator_client(&sec).await.unwrap();

    for (client, id) in [
        (&mut c1, "w-finished"),
        (&mut c2, "w-closed"),
        (&mut c3, "w-stale"),
    ] {
        client
            .register_worker(RegisterWorkerRequest {
                worker_id: id.to_string(),
                join_token: String::new(),
                max_rps_cap: 0,
                max_in_flight_cap: 0,
                client_time_unix_ms: 1,
                features: Some(PbCompiledFeatures::default()),
            })
            .await
            .unwrap();
    }

    let s1 = c1
        .control_stream(ControlSubscribeRequest {
            worker_id: "w-finished".to_string(),
            join_token: String::new(),
        })
        .await
        .unwrap()
        .into_inner();
    let s2 = c2
        .control_stream(ControlSubscribeRequest {
            worker_id: "w-closed".to_string(),
            join_token: String::new(),
        })
        .await
        .unwrap()
        .into_inner();
    let _s3 = c3
        .control_stream(ControlSubscribeRequest {
            worker_id: "w-stale".to_string(),
            join_token: String::new(),
        })
        .await
        .unwrap()
        .into_inner();

    // w-finished reports is_final = true, then drops its control stream.
    let final_msg = MetricsDeltaMsg {
        worker_id: "w-finished".to_string(),
        run_id: "run-reap-unit".to_string(),
        bucket_seq: 1,
        elapsed_ms: 100,
        http_reqs: 5,
        http_req_failed: 0,
        policy_throttled_total: 0,
        bytes_in: 0,
        bytes_out: 0,
        hdr_histogram_v2_deflate: Vec::new(),
        series_deltas: Vec::new(),
        active_vus: 0,
        in_flight_requests: 0,
        retries_total: 0,
        histogram_overflow_total: 0,
        interrupted_iterations_total: 0,
        is_final: true,
        llm_cost_nano_usd: 0,
        llm_budget_exhausted: false,
        recent_errors: Vec::new(),
    };
    c1.stream_metrics(tokio_stream::iter(vec![final_msg]))
        .await
        .unwrap();
    drop(s1);
    drop(c1);

    // w-closed drops its control stream BEFORE finishing (no is_final).
    drop(s2);
    drop(c2);

    // Wait > 3 * 50ms = 150ms so w-stale expires its heartbeat lease even with _s3 open.
    tokio::time::sleep(Duration::from_millis(220)).await;

    let reaped = state.reap_dropped_workers().await;
    let reaped_ids: Vec<&str> = reaped.iter().map(|(id, _)| id.as_str()).collect();
    assert!(
        reaped_ids.contains(&"w-closed"),
        "expected w-closed to be reaped: {reaped:?}"
    );
    assert!(
        reaped_ids.contains(&"w-stale"),
        "expected w-stale to be reaped on 3x lease expiry: {reaped:?}"
    );
    assert!(
        !reaped_ids.contains(&"w-finished"),
        "finished worker must NOT be reaped: {reaped:?}"
    );
    assert!(
        reaped
            .iter()
            .all(|(_, a)| matches!(a, WorkerDropAction::Continue { .. }))
    );
    assert!(state.all_workers_finished().await);

    let _ = shutdown_tx.send(true);
    let _ = coord_handle.await;
}

#[tokio::test]
async fn prune_prerun_dropped_workers_cleans_closed_and_expired_without_abort() {
    use loadbench_cluster::coordinator::OnWorkerDrop;
    use loadbench_cluster::pb::{
        CompiledFeatures as PbCompiledFeatures, ControlSubscribeRequest, HeartbeatRequest,
        RegisterWorkerRequest, control_command,
    };

    let state = Arc::new(CoordinatorState::with_options(
        "run-prerun-prune",
        Duration::from_millis(50),
        None,
        OnWorkerDrop::Abort,
        None,
    ));
    let (shutdown_tx, shutdown_rx) = watch::channel(false);
    let (addr, coord_handle) = spawn_coordinator_server(
        "127.0.0.1:0".parse().unwrap(),
        Arc::clone(&state),
        None,
        shutdown_rx,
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
    let (mut c_closed, _) = connect_coordinator_client(&sec).await.unwrap();
    let (mut c_stale, _) = connect_coordinator_client(&sec).await.unwrap();
    let (mut c_live_1, _) = connect_coordinator_client(&sec).await.unwrap();
    let (mut c_live_2, _) = connect_coordinator_client(&sec).await.unwrap();

    for (client, id) in [
        (&mut c_closed, "w1-closed"),
        (&mut c_stale, "w2-stale"),
        (&mut c_live_1, "w3-live"),
        (&mut c_live_2, "w4-live"),
    ] {
        client
            .register_worker(RegisterWorkerRequest {
                worker_id: id.to_string(),
                join_token: String::new(),
                max_rps_cap: 0,
                max_in_flight_cap: 0,
                client_time_unix_ms: 1,
                features: Some(PbCompiledFeatures {
                    ceiling_presence: true,
                    ..Default::default()
                }),
            })
            .await
            .unwrap();
    }

    let s_closed = c_closed
        .control_stream(ControlSubscribeRequest {
            worker_id: "w1-closed".to_string(),
            join_token: String::new(),
        })
        .await
        .unwrap()
        .into_inner();
    let _s_stale = c_stale
        .control_stream(ControlSubscribeRequest {
            worker_id: "w2-stale".to_string(),
            join_token: String::new(),
        })
        .await
        .unwrap()
        .into_inner();
    let mut s_live_1 = c_live_1
        .control_stream(ControlSubscribeRequest {
            worker_id: "w3-live".to_string(),
            join_token: String::new(),
        })
        .await
        .unwrap()
        .into_inner();
    let mut s_live_2 = c_live_2
        .control_stream(ControlSubscribeRequest {
            worker_id: "w4-live".to_string(),
            join_token: String::new(),
        })
        .await
        .unwrap()
        .into_inner();

    // Drop w1-closed control stream pre-run.
    drop(s_closed);
    drop(c_closed);

    // Keep w3-live and w4-live fresh with heartbeats across > 3x 50ms = 150ms so only w2-stale expires.
    for seq in 1..=5u64 {
        tokio::time::sleep(Duration::from_millis(45)).await;
        for (client, id) in [(&mut c_live_1, "w3-live"), (&mut c_live_2, "w4-live")] {
            client
                .heartbeat(HeartbeatRequest {
                    worker_id: id.to_string(),
                    run_id: "run-prerun-prune".to_string(),
                    seq,
                    active_vus: 0,
                    sent_requests: 0,
                })
                .await
                .unwrap();
        }
    }

    let pruned = state.prune_prerun_dropped_workers().await;
    assert_eq!(
        pruned,
        vec!["w1-closed".to_string(), "w2-stale".to_string()]
    );
    assert!(
        !state.is_stopped(),
        "pre-run pruning must NOT trigger OnWorkerDrop::Abort"
    );
    assert_eq!(state.worker_count().await, 2);
    assert_eq!(state.connected_control_count().await, 2);

    // Broadcast StartRun: only the 2 live workers should receive sharded 50%/50% slices.
    let (delivered, _sched) = state
        .broadcast_start_run_scheduled(StartRunCommand {
            run_id: "run-prerun-prune".to_string(),
            target_url: "https://api.example.com".to_string(),
            rate_per_sec: 100,
            vus: 4,
            max_in_flight: 10,
            max_rps: 100,
            duration_ms: 1_000,
            start_at_unix_ms: 0,
            global_vu_offset: 0,
            spec_yaml: String::new(),
            proto_bundle: None,
            connections: Some(2),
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
    assert_eq!(delivered, 2);

    for stream in [&mut s_live_1, &mut s_live_2] {
        let cmd = tokio::time::timeout(Duration::from_secs(1), stream.message())
            .await
            .unwrap()
            .unwrap()
            .unwrap();
        match cmd.payload {
            Some(control_command::Payload::StartRun(start)) => {
                assert_eq!(start.rate_per_sec, 50);
                assert_eq!(start.vus, 2);
                assert_eq!(start.connections, Some(1));
            }
            other => panic!("expected StartRun payload, got {other:?}"),
        }
    }

    assert!(
        state.reap_dropped_workers().await.is_empty(),
        "no stale workers should remain for post-start reaper"
    );
    assert!(!state.is_stopped());

    drop(_s_stale);
    drop(c_stale);
    drop(s_live_1);
    drop(c_live_1);
    drop(s_live_2);
    drop(c_live_2);

    let _ = shutdown_tx.send(true);
    let _ = tokio::time::timeout(Duration::from_secs(2), coord_handle)
        .await
        .expect("coordinator server shut down cleanly");
}

#[tokio::test]
async fn half_registered_worker_without_control_stream_is_pruned_and_never_aborts() {
    use loadbench_cluster::coordinator::OnWorkerDrop;
    use loadbench_cluster::pb::{
        CompiledFeatures as PbCompiledFeatures, ControlSubscribeRequest, MetricsDeltaMsg,
        RegisterWorkerRequest, control_command,
    };

    let state = Arc::new(CoordinatorState::with_options(
        "run-half-reg",
        Duration::from_millis(50),
        None,
        OnWorkerDrop::Abort,
        None,
    ));
    let (shutdown_tx, shutdown_rx) = watch::channel(false);
    let (addr, coord_handle) = spawn_coordinator_server(
        "127.0.0.1:0".parse().unwrap(),
        Arc::clone(&state),
        None,
        shutdown_rx,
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

    // 1. w-half calls RegisterWorker and disconnects without ever opening ControlStream.
    let (mut c_half, _) = connect_coordinator_client(&sec).await.unwrap();
    let reg_half = c_half
        .register_worker(RegisterWorkerRequest {
            worker_id: "w-half".to_string(),
            join_token: String::new(),
            max_rps_cap: 0,
            max_in_flight_cap: 0,
            client_time_unix_ms: 1,
            features: Some(PbCompiledFeatures {
                ceiling_presence: true,
                ..Default::default()
            }),
        })
        .await
        .unwrap()
        .into_inner();
    assert!(reg_half.accepted);
    drop(c_half);

    // 2. w-live registers and opens ControlStream.
    let (mut c_live, _) = connect_coordinator_client(&sec).await.unwrap();
    let reg_live = c_live
        .register_worker(RegisterWorkerRequest {
            worker_id: "w-live".to_string(),
            join_token: String::new(),
            max_rps_cap: 0,
            max_in_flight_cap: 0,
            client_time_unix_ms: 2,
            features: Some(PbCompiledFeatures {
                ceiling_presence: true,
                ..Default::default()
            }),
        })
        .await
        .unwrap()
        .into_inner();
    assert!(reg_live.accepted);
    let mut s_live = c_live
        .control_stream(ControlSubscribeRequest {
            worker_id: "w-live".to_string(),
            join_token: String::new(),
        })
        .await
        .unwrap()
        .into_inner();

    assert_eq!(state.connected_control_count().await, 1);

    // 3. StartRun must prune w-half and assign 100% of workload to w-live.
    let (delivered, _sched) = state
        .broadcast_start_run_scheduled(StartRunCommand {
            run_id: "run-half-reg".to_string(),
            target_url: "https://api.example.com".to_string(),
            rate_per_sec: 100,
            vus: 4,
            max_in_flight: 10,
            max_rps: 100,
            duration_ms: 1_000,
            start_at_unix_ms: 0,
            global_vu_offset: 0,
            spec_yaml: String::new(),
            proto_bundle: None,
            connections: Some(2),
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
    assert_eq!(delivered, 1);
    assert_eq!(state.worker_count().await, 1);

    let cmd = tokio::time::timeout(Duration::from_secs(1), s_live.message())
        .await
        .unwrap()
        .unwrap()
        .unwrap();
    match cmd.payload {
        Some(control_command::Payload::StartRun(start)) => {
            assert_eq!(start.rate_per_sec, 100);
            assert_eq!(start.vus, 4);
            assert_eq!(start.connections, Some(2));
        }
        other => panic!("expected StartRun payload, got {other:?}"),
    }

    // 4. Even a post-StartRun half-registered worker expiring past 3x heartbeat must not trigger Abort.
    let (mut c_late_half, _) = connect_coordinator_client(&sec).await.unwrap();
    c_late_half
        .register_worker(RegisterWorkerRequest {
            worker_id: "w-late-half".to_string(),
            join_token: String::new(),
            max_rps_cap: 0,
            max_in_flight_cap: 0,
            client_time_unix_ms: 3,
            features: Some(PbCompiledFeatures {
                ceiling_presence: true,
                ..Default::default()
            }),
        })
        .await
        .unwrap();
    drop(c_late_half);

    // Keep w-live alive past 3x 50ms = 150ms while w-late-half expires.
    for seq in 1..=5u64 {
        tokio::time::sleep(Duration::from_millis(45)).await;
        c_live
            .heartbeat(loadbench_cluster::pb::HeartbeatRequest {
                worker_id: "w-live".to_string(),
                run_id: "run-half-reg".to_string(),
                seq,
                active_vus: 4,
                sent_requests: seq * 10,
            })
            .await
            .unwrap();
    }

    let reaped = state.reap_dropped_workers().await;
    assert!(
        reaped.is_empty(),
        "half-registered workers must not trigger worker-drop actions: {reaped:?}"
    );
    assert!(!state.is_stopped());

    // 5. w-live reports is_final = true; all_workers_finished() must be true immediately.
    let final_msg = MetricsDeltaMsg {
        worker_id: "w-live".to_string(),
        run_id: "run-half-reg".to_string(),
        bucket_seq: 1,
        elapsed_ms: 100,
        http_reqs: 10,
        http_req_failed: 0,
        policy_throttled_total: 0,
        bytes_in: 0,
        bytes_out: 0,
        hdr_histogram_v2_deflate: Vec::new(),
        series_deltas: Vec::new(),
        active_vus: 0,
        in_flight_requests: 0,
        retries_total: 0,
        histogram_overflow_total: 0,
        interrupted_iterations_total: 0,
        is_final: true,
        llm_cost_nano_usd: 0,
        llm_budget_exhausted: false,
        recent_errors: Vec::new(),
    };
    c_live
        .stream_metrics(tokio_stream::iter(vec![final_msg]))
        .await
        .unwrap();
    assert!(state.all_workers_finished().await);

    drop(s_live);
    drop(c_live);
    let _ = shutdown_tx.send(true);
    let _ = tokio::time::timeout(Duration::from_secs(2), coord_handle)
        .await
        .expect("coordinator server shut down cleanly");
}

#[tokio::test]
async fn post_start_run_late_workers_rejected_and_never_stall_or_abort() {
    use loadbench_cluster::coordinator::OnWorkerDrop;
    use loadbench_cluster::pb::{
        CompiledFeatures as PbCompiledFeatures, ControlSubscribeRequest, MetricsDeltaMsg,
        RegisterWorkerRequest, control_command,
    };

    // Use a 1s heartbeat (3s dead-man lease) so any fallback to lease expiry is caught immediately.
    let state = Arc::new(CoordinatorState::with_options(
        "run-post-start-late",
        Duration::from_secs(1),
        None,
        OnWorkerDrop::Abort,
        None,
    ));
    let (shutdown_tx, shutdown_rx) = watch::channel(false);
    let (addr, coord_handle) = spawn_coordinator_server(
        "127.0.0.1:0".parse().unwrap(),
        Arc::clone(&state),
        None,
        shutdown_rx,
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

    let (mut c_live, _) = connect_coordinator_client(&sec).await.unwrap();
    let reg_live = c_live
        .register_worker(RegisterWorkerRequest {
            worker_id: "w-live".to_string(),
            join_token: String::new(),
            max_rps_cap: 0,
            max_in_flight_cap: 0,
            client_time_unix_ms: 1,
            features: Some(PbCompiledFeatures {
                ceiling_presence: true,
                ..Default::default()
            }),
        })
        .await
        .unwrap()
        .into_inner();
    assert!(reg_live.accepted);
    let mut s_live = c_live
        .control_stream(ControlSubscribeRequest {
            worker_id: "w-live".to_string(),
            join_token: String::new(),
        })
        .await
        .unwrap()
        .into_inner();

    assert!(!state.is_run_dispatched());
    let (delivered, _sched) = state
        .broadcast_start_run_scheduled(StartRunCommand {
            run_id: "run-post-start-late".to_string(),
            target_url: "https://api.example.com".to_string(),
            rate_per_sec: 100,
            vus: 2,
            max_in_flight: 4,
            max_rps: 100,
            duration_ms: 500,
            start_at_unix_ms: 0,
            global_vu_offset: 0,
            spec_yaml: String::new(),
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
    assert_eq!(delivered, 1);
    assert!(state.is_run_dispatched());
    assert_eq!(state.worker_count().await, 1);

    let cmd = tokio::time::timeout(Duration::from_secs(1), s_live.message())
        .await
        .unwrap()
        .unwrap()
        .unwrap();
    assert!(matches!(
        cmd.payload,
        Some(control_command::Payload::StartRun(_))
    ));

    // 1. Post-StartRun RegisterWorker (half-registered) must be rejected without modifying state.
    let (mut c_late_half, _) = connect_coordinator_client(&sec).await.unwrap();
    let late_half_resp = c_late_half
        .register_worker(RegisterWorkerRequest {
            worker_id: "w-late-half".to_string(),
            join_token: String::new(),
            max_rps_cap: 0,
            max_in_flight_cap: 0,
            client_time_unix_ms: 2,
            features: Some(PbCompiledFeatures::default()),
        })
        .await
        .unwrap()
        .into_inner();
    assert!(
        !late_half_resp.accepted,
        "late RegisterWorker must be rejected: {late_half_resp:?}"
    );
    assert!(
        late_half_resp.reason.contains("run already started"),
        "unexpected reason: {}",
        late_half_resp.reason
    );
    drop(c_late_half);
    assert_eq!(state.worker_count().await, 1);

    // 2. Post-StartRun direct ControlStream + disconnect must be rejected and never trigger Abort.
    let (mut c_late_ctrl, _) = connect_coordinator_client(&sec).await.unwrap();
    let ctrl_err = c_late_ctrl
        .control_stream(ControlSubscribeRequest {
            worker_id: "w-late-ctrl".to_string(),
            join_token: String::new(),
        })
        .await
        .unwrap_err();
    assert_eq!(ctrl_err.code(), tonic::Code::FailedPrecondition);
    assert!(ctrl_err.message().contains("run already started"));
    drop(c_late_ctrl);

    // 3. Late RegisterWorker attempting to overwrite already-dispatched `w-live` must be rejected.
    let overwrite_resp = c_live
        .register_worker(RegisterWorkerRequest {
            worker_id: "w-live".to_string(),
            join_token: String::new(),
            max_rps_cap: 0,
            max_in_flight_cap: 0,
            client_time_unix_ms: 3,
            features: Some(PbCompiledFeatures::default()),
        })
        .await
        .unwrap()
        .into_inner();
    assert!(!overwrite_resp.accepted);
    assert!(overwrite_resp.reason.contains("run already started"));

    // 4. Real late `run_worker_session` must fail fast with RegistrationRejected and never hang.
    let late_rt = Arc::new(WorkerRuntimeState::new("w2-late"));
    let (_late_stop_tx, late_stop_rx) = watch::channel(false);
    let late_res = tokio::time::timeout(
        Duration::from_secs(2),
        run_worker_session(
            &sec,
            "w2-late".to_string(),
            WorkerPolicyCeiling::default(),
            late_rt,
            late_stop_rx,
        ),
    )
    .await
    .expect("late worker session did not hang");
    assert!(
        matches!(late_res, Err(ClusterError::RegistrationRejected(ref r)) if r.contains("run already started")),
        "expected RegistrationRejected, got {late_res:?}"
    );

    assert!(state.reap_dropped_workers().await.is_empty());
    assert!(!state.is_stopped());

    // 5. Dispatched worker w-live finishes; all_workers_finished() must be true immediately.
    let final_msg = MetricsDeltaMsg {
        worker_id: "w-live".to_string(),
        run_id: "run-post-start-late".to_string(),
        bucket_seq: 1,
        elapsed_ms: 100,
        http_reqs: 10,
        http_req_failed: 0,
        policy_throttled_total: 0,
        bytes_in: 0,
        bytes_out: 0,
        hdr_histogram_v2_deflate: Vec::new(),
        series_deltas: Vec::new(),
        active_vus: 0,
        in_flight_requests: 0,
        retries_total: 0,
        histogram_overflow_total: 0,
        interrupted_iterations_total: 0,
        is_final: true,
        llm_cost_nano_usd: 0,
        llm_budget_exhausted: false,
        recent_errors: Vec::new(),
    };
    c_live
        .stream_metrics(tokio_stream::iter(vec![final_msg]))
        .await
        .unwrap();
    assert!(state.all_workers_finished().await);
    assert!(state.reap_dropped_workers().await.is_empty());
    assert!(!state.is_stopped());

    drop(s_live);
    drop(c_live);
    let _ = shutdown_tx.send(true);
    let _ = tokio::time::timeout(Duration::from_secs(2), coord_handle)
        .await
        .expect("coordinator server shut down cleanly");
}

#[tokio::test]
async fn dispatched_worker_drop_under_continue_removes_from_dispatched_set() {
    use loadbench_cluster::coordinator::{OnWorkerDrop, WorkerDropAction};
    use loadbench_cluster::pb::{
        CompiledFeatures as PbCompiledFeatures, ControlSubscribeRequest, MetricsDeltaMsg,
        RegisterWorkerRequest,
    };

    let state = Arc::new(CoordinatorState::with_options(
        "run-drop-continue",
        Duration::from_secs(1),
        None,
        OnWorkerDrop::Continue,
        None,
    ));
    let (shutdown_tx, shutdown_rx) = watch::channel(false);
    let (addr, coord_handle) = spawn_coordinator_server(
        "127.0.0.1:0".parse().unwrap(),
        Arc::clone(&state),
        None,
        shutdown_rx,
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
    let (mut c1, _) = connect_coordinator_client(&sec).await.unwrap();
    let (mut c2, _) = connect_coordinator_client(&sec).await.unwrap();
    for (c, id) in [(&mut c1, "w1"), (&mut c2, "w2")] {
        assert!(
            c.register_worker(RegisterWorkerRequest {
                worker_id: id.to_string(),
                join_token: String::new(),
                max_rps_cap: 0,
                max_in_flight_cap: 0,
                client_time_unix_ms: 1,
                features: Some(PbCompiledFeatures {
                    ceiling_presence: true,
                    ..Default::default()
                }),
            })
            .await
            .unwrap()
            .into_inner()
            .accepted
        );
    }
    let _s1 = c1
        .control_stream(ControlSubscribeRequest {
            worker_id: "w1".to_string(),
            join_token: String::new(),
        })
        .await
        .unwrap()
        .into_inner();
    let s2 = c2
        .control_stream(ControlSubscribeRequest {
            worker_id: "w2".to_string(),
            join_token: String::new(),
        })
        .await
        .unwrap()
        .into_inner();

    let (delivered, _) = state
        .broadcast_start_run_scheduled(StartRunCommand {
            run_id: "run-drop-continue".to_string(),
            target_url: "https://api.example.com".to_string(),
            rate_per_sec: 100,
            vus: 2,
            max_in_flight: 4,
            max_rps: 100,
            duration_ms: 500,
            start_at_unix_ms: 0,
            global_vu_offset: 0,
            spec_yaml: String::new(),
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
    assert_eq!(delivered, 2);

    // w2 drops its ControlStream mid-run; poll briefly for HTTP/2 stream close propagation.
    drop(s2);
    drop(c2);
    let mut reaped = Vec::new();
    for _ in 0..50 {
        reaped = state.reap_dropped_workers().await;
        if !reaped.is_empty() {
            break;
        }
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    assert_eq!(
        reaped,
        vec![(
            "w2".to_string(),
            WorkerDropAction::Continue {
                remaining_workers: 1
            }
        )]
    );

    // Once w1 finishes, all_workers_finished() must be true immediately (w2 was dropped).
    let final_msg = MetricsDeltaMsg {
        worker_id: "w1".to_string(),
        run_id: "run-drop-continue".to_string(),
        bucket_seq: 1,
        elapsed_ms: 100,
        http_reqs: 5,
        http_req_failed: 0,
        policy_throttled_total: 0,
        bytes_in: 0,
        bytes_out: 0,
        hdr_histogram_v2_deflate: Vec::new(),
        series_deltas: Vec::new(),
        active_vus: 0,
        in_flight_requests: 0,
        retries_total: 0,
        histogram_overflow_total: 0,
        interrupted_iterations_total: 0,
        is_final: true,
        llm_cost_nano_usd: 0,
        llm_budget_exhausted: false,
        recent_errors: Vec::new(),
    };
    c1.stream_metrics(tokio_stream::iter(vec![final_msg]))
        .await
        .unwrap();
    assert!(state.all_workers_finished().await);

    drop(_s1);
    drop(c1);
    let _ = shutdown_tx.send(true);
    let _ = tokio::time::timeout(Duration::from_secs(2), coord_handle)
        .await
        .expect("coordinator server shut down cleanly");
}

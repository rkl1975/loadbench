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

fn temp_certs_dir(label: &str) -> std::path::PathBuf {
    let dir = std::env::temp_dir().join(format!(
        "loadbench_cluster_test_{label}_{}",
        uuid::Uuid::new_v4()
    ));
    std::fs::create_dir_all(&dir).expect("create temp cert dir");
    dir
}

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
    let dir = temp_certs_dir("ca_pin");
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

    let dir = temp_certs_dir("mtls_control");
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

    let dir = temp_certs_dir("dead_man_lease");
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
async fn multi_worker_sharding_rtt_start_scale_and_rebalance() {
    use loadbench_cluster::coordinator::{OnWorkerDrop, WorkerDropAction};

    loadbench_core::transport::install_rustls_ring_provider();

    let dir = temp_certs_dir("multi_worker_rebalance");
    let worker_names = vec![
        "worker-1".to_string(),
        "worker-2".to_string(),
        "worker-3".to_string(),
    ];
    let written = write_cluster_certs(
        &dir,
        &["localhost".to_string(), "127.0.0.1".to_string()],
        &worker_names,
    )
    .expect("write_cluster_certs");

    let ca_pem = std::fs::read(&written.ca_cert).unwrap();
    let coord_cert = std::fs::read(&written.coordinator_cert).unwrap();
    let coord_key = std::fs::read(&written.coordinator_key).unwrap();

    let state = Arc::new(CoordinatorState::with_options(
        "run-multi-1",
        Duration::from_millis(100),
        None,
        OnWorkerDrop::Rebalance,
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

    let endpoint = format!("https://localhost:{}", addr.port());
    let mut worker_states = Vec::new();
    let mut worker_handles = Vec::new();

    for (idx, name) in worker_names.iter().enumerate() {
        let w_cert = std::fs::read(&written.worker_certs[idx].1).unwrap();
        let w_key = std::fs::read(&written.worker_certs[idx].2).unwrap();
        let sec = EndpointSecurityConfig {
            endpoint: endpoint.clone(),
            token: None,
            allow_insecure_http: false,
            ca_cert_pem: Some(ca_pem.clone()),
            client_cert_pem: Some(w_cert),
            client_key_pem: Some(w_key),
            ca_pin_sha256: None,
        };
        let rt_state = Arc::new(WorkerRuntimeState::new(name.clone()));
        let (_tx, rx) = watch::channel(false);
        let rt_clone = Arc::clone(&rt_state);
        let w_name = name.clone();
        let handle = tokio::spawn(async move {
            run_worker_session(&sec, w_name, WorkerPolicyCeiling::default(), rt_clone, rx).await
        });
        worker_states.push(rt_state);
        worker_handles.push(handle);
    }

    for _ in 0..200 {
        if state.connected_control_count().await == 3 {
            break;
        }
        tokio::time::sleep(Duration::from_millis(15)).await;
    }
    assert_eq!(state.worker_count().await, 3);
    assert_eq!(state.connected_control_count().await, 3);

    // Simulate 3 RTT probes per worker during READY with asymmetric RTTs.
    for _ in 0..3 {
        state
            .record_worker_rtt_probe("worker-1", Duration::from_millis(20))
            .await;
        state
            .record_worker_rtt_probe("worker-2", Duration::from_millis(100))
            .await;
        state
            .record_worker_rtt_probe("worker-3", Duration::from_millis(1200))
            .await;
    }

    let (delivered, schedule) = state
        .broadcast_start_run_scheduled(StartRunCommand {
            run_id: "run-multi-1".to_string(),
            target_url: "https://api.example.com/v1/items".to_string(),
            rate_per_sec: 100,
            vus: 10,
            max_in_flight: 50,
            max_rps: 100,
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
            ..StartRunCommand::default()
        })
        .await;
    assert_eq!(delivered, 3);
    assert_eq!(schedule.t_lead, Duration::from_millis(700));

    for _ in 0..200 {
        if worker_states
            .iter()
            .all(|s| s.effective_rate_per_sec.load(Ordering::SeqCst) > 0)
        {
            break;
        }
        tokio::time::sleep(Duration::from_millis(15)).await;
    }

    let rates: Vec<u64> = worker_states
        .iter()
        .map(|s| s.effective_rate_per_sec.load(Ordering::SeqCst))
        .collect();
    assert_eq!(rates, vec![34, 33, 33]);
    assert!(
        worker_states
            .iter()
            .all(|s| s.scheduled_start_at_unix_ms.load(Ordering::SeqCst)
                == schedule.start_at_unix_ms)
    );

    // SCALE_RATE to 61 -> 21 + 20 + 20.
    let scaled_delivered = state.broadcast_scale_rate("run-multi-1", 61).await;
    assert_eq!(scaled_delivered, 3);
    for _ in 0..40 {
        if worker_states[0]
            .effective_rate_per_sec
            .load(Ordering::SeqCst)
            == 21
        {
            break;
        }
        tokio::time::sleep(Duration::from_millis(15)).await;
    }
    let scaled_rates: Vec<u64> = worker_states
        .iter()
        .map(|s| s.effective_rate_per_sec.load(Ordering::SeqCst))
        .collect();
    assert_eq!(scaled_rates, vec![21, 20, 20]);

    // Drop worker-3 with OnWorkerDrop::Rebalance -> worker-1 & worker-2 become 31 + 30.
    let drop_action = state.handle_worker_drop("worker-3").await;
    assert!(matches!(drop_action, WorkerDropAction::Rebalance { .. }));
    for _ in 0..40 {
        if worker_states[0]
            .effective_rate_per_sec
            .load(Ordering::SeqCst)
            == 31
        {
            break;
        }
        tokio::time::sleep(Duration::from_millis(15)).await;
    }
    assert_eq!(
        worker_states[0]
            .effective_rate_per_sec
            .load(Ordering::SeqCst),
        31
    );
    assert_eq!(
        worker_states[1]
            .effective_rate_per_sec
            .load(Ordering::SeqCst),
        30
    );

    let _ = state.broadcast_stop("run-multi-1", "test done").await;
    for h in worker_handles {
        let _ = tokio::time::timeout(Duration::from_secs(2), h).await;
    }
    let _ = coord_shutdown_tx.send(true);
    let _ = coord_handle.await;
    let _ = std::fs::remove_dir_all(&dir);
}

#[tokio::test]
async fn multi_worker_stream_metrics_dedup_and_global_abort_on() {
    use loadbench_cluster::merge::encode_histogram_v2_deflate;
    use loadbench_cluster::pb::MetricsDeltaMsg;
    use loadbench_core::metrics::histogram::new_u32_shard;
    use loadbench_core::thresholds::AbortOnEvaluator;

    loadbench_core::transport::install_rustls_ring_provider();

    let dir = temp_certs_dir("multi_worker_merge_abort");
    let written = write_cluster_certs(
        &dir,
        &["localhost".to_string(), "127.0.0.1".to_string()],
        &["worker-1".to_string(), "worker-2".to_string()],
    )
    .expect("write_cluster_certs");

    let ca_pem = std::fs::read(&written.ca_cert).unwrap();
    let coord_cert = std::fs::read(&written.coordinator_cert).unwrap();
    let coord_key = std::fs::read(&written.coordinator_key).unwrap();
    let worker_cert = std::fs::read(&written.worker_certs[0].1).unwrap();
    let worker_key = std::fs::read(&written.worker_certs[0].2).unwrap();

    let abort_eval = AbortOnEvaluator::new(0.20, Duration::from_secs(10), 20);
    let state = Arc::new(CoordinatorState::with_options(
        "run-merge-abort",
        Duration::from_millis(100),
        None,
        loadbench_cluster::coordinator::OnWorkerDrop::Abort,
        Some(abort_eval),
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

    let sec = EndpointSecurityConfig {
        endpoint: format!("https://localhost:{}", addr.port()),
        token: None,
        allow_insecure_http: false,
        ca_cert_pem: Some(ca_pem),
        client_cert_pem: Some(worker_cert),
        client_key_pem: Some(worker_key),
        ca_pin_sha256: None,
    };

    let (mut client, _) = connect_coordinator_client(&sec).await.unwrap();
    // Per-worker certs: each stream's deltas must come from the worker whose CN matches.
    let sec2 = EndpointSecurityConfig {
        client_cert_pem: Some(std::fs::read(&written.worker_certs[1].1).unwrap()),
        client_key_pem: Some(std::fs::read(&written.worker_certs[1].2).unwrap()),
        ..sec.clone()
    };
    let (mut client2, _) = connect_coordinator_client(&sec2).await.unwrap();

    let mut h1 = new_u32_shard().unwrap();
    h1.record(1_500).unwrap();
    h1.record(2_500).unwrap();
    let enc1 = encode_histogram_v2_deflate(&h1).unwrap();

    let mut h2 = new_u32_shard().unwrap();
    h2.record(3_500).unwrap();
    let enc2 = encode_histogram_v2_deflate(&h2).unwrap();

    let deltas_w1 = vec![
        MetricsDeltaMsg {
            worker_id: "worker-1".to_string(),
            run_id: "run-merge-abort".to_string(),
            bucket_seq: 1,
            elapsed_ms: 1000,
            http_reqs: 10,
            http_req_failed: 0,
            policy_throttled_total: 0,
            bytes_in: 100,
            bytes_out: 50,
            hdr_histogram_v2_deflate: enc1.clone(),
            series_deltas: Vec::new(),
            active_vus: 0,
            in_flight_requests: 0,
            retries_total: 0,
            histogram_overflow_total: 0,
            interrupted_iterations_total: 0,
            is_final: false,
            llm_cost_nano_usd: 0,
            llm_budget_exhausted: false,
            recent_errors: Vec::new(),
        },
        // Duplicate (worker-1, 1) packet
        MetricsDeltaMsg {
            worker_id: "worker-1".to_string(),
            run_id: "run-merge-abort".to_string(),
            bucket_seq: 1,
            elapsed_ms: 1000,
            http_reqs: 10,
            http_req_failed: 0,
            policy_throttled_total: 0,
            bytes_in: 100,
            bytes_out: 50,
            hdr_histogram_v2_deflate: enc1,
            series_deltas: Vec::new(),
            active_vus: 0,
            in_flight_requests: 0,
            retries_total: 0,
            histogram_overflow_total: 0,
            interrupted_iterations_total: 0,
            is_final: false,
            llm_cost_nano_usd: 0,
            llm_budget_exhausted: false,
            recent_errors: Vec::new(),
        },
    ];
    let deltas_w2 = vec![
        // Second worker with high failure count -> trips global abort_on (15/25 = 0.60 > 0.20)
        MetricsDeltaMsg {
            worker_id: "worker-2".to_string(),
            run_id: "run-merge-abort".to_string(),
            bucket_seq: 1,
            elapsed_ms: 1000,
            http_reqs: 15,
            http_req_failed: 15,
            policy_throttled_total: 0,
            bytes_in: 150,
            bytes_out: 75,
            hdr_histogram_v2_deflate: enc2,
            series_deltas: Vec::new(),
            active_vus: 0,
            in_flight_requests: 0,
            retries_total: 0,
            histogram_overflow_total: 0,
            interrupted_iterations_total: 0,
            is_final: false,
            llm_cost_nano_usd: 0,
            llm_budget_exhausted: false,
            recent_errors: Vec::new(),
        },
    ];

    let ack = client
        .stream_metrics(tokio_stream::iter(deltas_w1))
        .await
        .unwrap()
        .into_inner();
    assert!(ack.accepted);
    let ack = client2
        .stream_metrics(tokio_stream::iter(deltas_w2))
        .await
        .unwrap()
        .into_inner();
    assert!(ack.accepted);

    assert_eq!(state.total_http_reqs(), 25);
    assert_eq!(state.total_http_failed(), 15);
    assert_eq!(state.duplicate_bucket_count().await, 1);
    assert_eq!(state.merged_histogram().await.len(), 3);
    assert!(state.is_stopped(), "global abort_on should stop the run");

    let _ = coord_shutdown_tx.send(true);
    let _ = coord_handle.await;
    let _ = std::fs::remove_dir_all(&dir);
}

#[tokio::test]
async fn worker_connects_cleanly_when_coordinator_starts_after_worker() {
    loadbench_core::transport::install_rustls_ring_provider();

    let dir = temp_certs_dir("late_coordinator");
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

    let dir = temp_certs_dir("no_coordinator");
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

    let dir_a = temp_certs_dir("tls_perm_a");
    let dir_b = temp_certs_dir("tls_perm_b");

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
async fn worker_feature_parity_handshake_aborts_preflight_naming_worker_and_feature() {
    use loadbench_cluster::pb::CompiledFeatures as PbCompiledFeatures;
    use loadbench_cluster::pb::RegisterWorkerRequest;
    use loadbench_core::config::{Spec, validate_str};

    loadbench_core::transport::install_rustls_ring_provider();

    let coord_state = Arc::new(CoordinatorState::new(
        "run-parity-test",
        Duration::from_millis(100),
        None,
    ));
    let (shutdown_tx, shutdown_rx) = watch::channel(false);
    let (addr, server_handle) = spawn_coordinator_server(
        "127.0.0.1:0".parse().unwrap(),
        Arc::clone(&coord_state),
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
    let (mut client, _) = connect_coordinator_client(&sec).await.unwrap();

    // Register a slim worker advertising all optional features = false.
    let reg = client
        .register_worker(RegisterWorkerRequest {
            worker_id: "worker-slim-01".to_string(),
            join_token: String::new(),
            max_rps_cap: 0,
            max_in_flight_cap: 0,
            client_time_unix_ms: 1,
            features: Some(PbCompiledFeatures {
                protocols: false,
                http3: false,
                telemetry: false,
                scripting: false,
                ..Default::default()
            }),
        })
        .await
        .unwrap()
        .into_inner();
    assert!(reg.accepted);

    let parse_spec = |yaml: &str| -> Spec {
        let doc = validate_str(yaml).unwrap();
        serde_json::from_value(doc.value).unwrap()
    };

    let grpc_spec = parse_spec(
        r#"
version: "1"
kind: "grpc"
target: "http://127.0.0.1:50051"
grpc:
  reflection: true
phases:
  - name: "p1"
    executor: "constant-vus"
    vus: 1
    duration: "1s"
scenarios:
  - name: "s1"
    steps:
      - grpc:
          method: "test.echo.v1.EchoService/Echo"
"#,
    );

    let err = coord_state
        .check_worker_feature_parity(&grpc_spec)
        .await
        .unwrap_err();
    if cfg!(feature = "protocols") {
        let msg = err.to_string();
        assert!(
            matches!(
                err,
                ClusterError::FeatureParityMismatch {
                    ref worker_id,
                    ref feature,
                    ..
                } if worker_id == "worker-slim-01" && feature == "protocols"
            ),
            "expected FeatureParityMismatch for worker-slim-01/protocols, got: {msg}"
        );
        assert!(msg.contains("worker-slim-01"));
        assert!(msg.contains("protocols"));
    } else {
        assert!(matches!(err, ClusterError::Config(_)));
    }

    // Check remaining 3 features when compiled into coordinator.
    #[cfg(all(feature = "http3", feature = "telemetry", feature = "scripting"))]
    {
        let h3_spec = parse_spec(
            r#"
version: "1"
kind: "http3"
target: "https://127.0.0.1:4433"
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
        let err_h3 = coord_state
            .check_worker_feature_parity(&h3_spec)
            .await
            .unwrap_err();
        assert!(matches!(
            err_h3,
            ClusterError::FeatureParityMismatch {
                ref worker_id,
                ref feature,
                ..
            } if worker_id == "worker-slim-01" && feature == "http3"
        ));

        let tel_spec = parse_spec(
            r#"
version: "1"
kind: "http"
target: "http://127.0.0.1:8080"
telemetry:
  metrics_server:
    bind: "127.0.0.1:9090"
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
        let err_tel = coord_state
            .check_worker_feature_parity(&tel_spec)
            .await
            .unwrap_err();
        assert!(matches!(
            err_tel,
            ClusterError::FeatureParityMismatch {
                ref worker_id,
                ref feature,
                ..
            } if worker_id == "worker-slim-01" && feature == "telemetry"
        ));

        let script_spec = parse_spec(
            r#"
version: "1"
kind: "http"
target: "http://127.0.0.1:8080"
hooks:
  before_request: "fn before_request(req) { req }"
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
        let err_script = coord_state
            .check_worker_feature_parity(&script_spec)
            .await
            .unwrap_err();
        assert!(matches!(
            err_script,
            ClusterError::FeatureParityMismatch {
                ref worker_id,
                ref feature,
                ..
            } if worker_id == "worker-slim-01" && feature == "scripting"
        ));
    }

    let _ = shutdown_tx.send(true);
    let _ = server_handle.await;
}

#[tokio::test]
async fn distributed_http_spec_executes_and_merges_series_in_slim_build() {
    use loadbench_cluster::data_sync::prepare_worker_spec;
    use loadbench_core::config::{EnvOptions, ProcessEnv, validate_str_with_env};
    use loadbench_core::metrics::{MetricKey, StatusClass};
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::TcpListener;

    let target_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let target_addr = target_listener.local_addr().unwrap();
    tokio::spawn(async move {
        loop {
            let Ok((mut stream, _)) = target_listener.accept().await else {
                break;
            };
            tokio::spawn(async move {
                let mut buf = [0u8; 2048];
                let n = stream.read(&mut buf).await.unwrap_or(0);
                let req = String::from_utf8_lossy(&buf[..n]);
                let resp = if req.contains("GET /fail") {
                    "HTTP/1.1 500 Internal Server Error\r\nContent-Length: 4\r\nConnection: close\r\n\r\nfail"
                } else {
                    "HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok"
                };
                let _ = stream.write_all(resp.as_bytes()).await;
            });
        }
    });

    let yaml = format!(
        r#"
version: "1"
kind: "http"
target: "http://{target_addr}"
phases:
  - name: "p1"
    executor: "constant-vus"
    vus: 2
    duration: "350ms"
scenarios:
  - name: "api_flow"
    steps:
      - name: "get_ok"
        get: "/ok"
        checks:
          - status: 200
      - name: "get_fail"
        get: "/fail"
        checks:
          - status: 200
"#
    );
    let spec = validate_str_with_env(
        &yaml,
        &ProcessEnv,
        EnvOptions {
            allow_unresolved_env: false,
        },
    )
    .unwrap()
    .spec
    .unwrap();
    let worker_spec = prepare_worker_spec(&spec).unwrap();
    let spec_yaml = serde_json::to_string(&worker_spec).unwrap();

    let coord_state = Arc::new(CoordinatorState::new(
        "run-slim-http",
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

    let mut handles = Vec::new();
    for id in ["w1", "w2"] {
        let s = sec.clone();
        let c = ceiling.clone();
        let st = Arc::new(WorkerRuntimeState::new(id));
        let (_tx, rx) = watch::channel(false);
        handles.push(tokio::spawn(async move {
            run_worker_session(&s, id.to_string(), c, st, rx).await
        }));
    }

    tokio::time::timeout(Duration::from_secs(3), async {
        while coord_state.connected_control_count().await < 2 {
            tokio::time::sleep(Duration::from_millis(15)).await;
        }
    })
    .await
    .unwrap();

    coord_state
        .check_worker_feature_parity(&spec)
        .await
        .unwrap();

    let (delivered, _sched) = coord_state
        .broadcast_start_run_scheduled(StartRunCommand {
            run_id: "run-slim-http".to_string(),
            target_url: spec.target.clone(),
            rate_per_sec: 0,
            vus: 2,
            max_in_flight: 2,
            max_rps: 0,
            duration_ms: 350,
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
            ..StartRunCommand::default()
        })
        .await;
    assert_eq!(delivered, 2);

    tokio::time::timeout(Duration::from_secs(5), async {
        while !coord_state.all_workers_finished().await {
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
    })
    .await
    .unwrap();

    assert!(coord_state.total_http_reqs() >= 2);
    assert!(coord_state.total_http_failed() >= 1);
    coord_state
        .with_merger(|merger| {
            let agg = merger.histogram_aggregator();
            let ok_key = MetricKey {
                scenario: "api_flow".to_string(),
                step: "get_ok".to_string(),
                status_class: StatusClass::Success2xx,
                phase_id: None,
            };
            let fail_key = MetricKey {
                scenario: "api_flow".to_string(),
                step: "get_fail".to_string(),
                status_class: StatusClass::ServerError5xx,
                phase_id: None,
            };
            assert!(agg.by_key(&ok_key).unwrap().len() >= 2);
            assert!(agg.by_key(&fail_key).unwrap().len() >= 2);
        })
        .await;

    let _ = coord_state.broadcast_stop("run-slim-http", "done").await;
    for h in handles {
        let _ = tokio::time::timeout(Duration::from_secs(2), h).await;
    }
    let _ = coord_tx.send(true);
    let _ = coord_handle.await;
}

#[cfg(feature = "protocols")]
mod protocol_cluster_tests {
    use super::*;
    use loadbench_cluster::data_sync::{
        MAX_FEEDER_CHUNK_BYTES, ProtoBundleData, prepare_worker_spec,
    };
    use loadbench_cluster::grpc::resolve_spec_proto_bundle;
    use loadbench_core::config::{EnvOptions, ProcessEnv, validate_str_with_env};
    use loadbench_core::metrics::{MetricKey, StatusClass};
    use loadbench_core::safety::SsrfPolicy;
    use loadbench_core::transport::{DnsMode, DnsResolver, TlsOptions, TransportTimeouts};
    use std::sync::atomic::AtomicUsize;
    use tokio::net::TcpListener;
    use tonic::codegen::{BoxFuture, Service, http};
    use tonic::transport::Server;

    #[derive(Clone, PartialEq, prost::Message)]
    struct EchoMsg {
        #[prost(string, tag = "1")]
        message: String,
    }

    #[derive(Clone)]
    struct EchoSvc {
        calls: Arc<AtomicUsize>,
    }

    impl tonic::server::NamedService for EchoSvc {
        const NAME: &'static str = "test.echo.v1.EchoService";
    }

    impl Service<http::Request<tonic::body::Body>> for EchoSvc {
        type Response = http::Response<tonic::body::Body>;
        type Error = std::convert::Infallible;
        type Future = BoxFuture<Self::Response, Self::Error>;

        fn poll_ready(
            &mut self,
            _cx: &mut std::task::Context<'_>,
        ) -> std::task::Poll<Result<(), Self::Error>> {
            std::task::Poll::Ready(Ok(()))
        }

        fn call(&mut self, req: http::Request<tonic::body::Body>) -> Self::Future {
            let calls = Arc::clone(&self.calls);
            Box::pin(async move {
                if req.uri().path() == "/test.echo.v1.EchoService/Echo" {
                    #[derive(Clone)]
                    struct UnaryImpl(Arc<AtomicUsize>);
                    impl tonic::server::UnaryService<EchoMsg> for UnaryImpl {
                        type Response = EchoMsg;
                        type Future = BoxFuture<tonic::Response<Self::Response>, tonic::Status>;
                        fn call(&mut self, request: tonic::Request<EchoMsg>) -> Self::Future {
                            let cnt = Arc::clone(&self.0);
                            Box::pin(async move {
                                cnt.fetch_add(1, Ordering::SeqCst);
                                let msg = request.into_inner().message;
                                Ok(tonic::Response::new(EchoMsg {
                                    message: format!("echo:{msg}"),
                                }))
                            })
                        }
                    }
                    let codec = tonic_prost::ProstCodec::<EchoMsg, EchoMsg>::default();
                    let mut grpc = tonic::server::Grpc::new(codec);
                    let resp = grpc.unary(UnaryImpl(calls), req).await;
                    Ok(resp)
                } else {
                    let mut resp = http::Response::new(tonic::body::Body::default());
                    resp.headers_mut().insert(
                        tonic::Status::GRPC_STATUS,
                        (tonic::Code::Unimplemented as i32).into(),
                    );
                    Ok(resp)
                }
            })
        }
    }

    async fn spawn_echo_grpc_server() -> (
        std::net::SocketAddr,
        Arc<AtomicUsize>,
        Arc<AtomicUsize>,
        watch::Sender<bool>,
    ) {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let calls = Arc::new(AtomicUsize::new(0));
        let tcp_conns = Arc::new(AtomicUsize::new(0));
        let calls_c = Arc::clone(&calls);
        let conns_c = Arc::clone(&tcp_conns);

        let (tx, mut rx) = watch::channel(false);
        let stream = async_stream_tcp_counter(listener, conns_c);
        tokio::spawn(async move {
            let _ = Server::builder()
                .add_service(EchoSvc { calls: calls_c })
                .serve_with_incoming_shutdown(stream, async move {
                    while !*rx.borrow() {
                        if rx.changed().await.is_err() {
                            break;
                        }
                    }
                })
                .await;
        });
        (addr, calls, tcp_conns, tx)
    }

    fn async_stream_tcp_counter(
        listener: TcpListener,
        counter: Arc<AtomicUsize>,
    ) -> tokio_stream::wrappers::ReceiverStream<Result<tokio::net::TcpStream, std::io::Error>> {
        let (tx, rx) = tokio::sync::mpsc::channel(64);
        tokio::spawn(async move {
            while let Ok((stream, _)) = listener.accept().await {
                counter.fetch_add(1, Ordering::SeqCst);
                if tx.send(Ok(stream)).await.is_err() {
                    break;
                }
            }
        });
        tokio_stream::wrappers::ReceiverStream::new(rx)
    }

    fn write_echo_proto(dir: &std::path::Path) -> std::path::PathBuf {
        let proto_path = dir.join("echo.proto");
        std::fs::write(
            &proto_path,
            r#"syntax = "proto3";
package test.echo.v1;

service EchoService {
  rpc Echo(EchoMsg) returns (EchoMsg);
}

message EchoMsg {
  string message = 1;
}
"#,
        )
        .unwrap();
        proto_path
    }

    #[tokio::test]
    async fn distributed_grpc_proto_bundle_inline_and_streamed_without_worker_proto_fs() {
        let (grpc_addr, calls, _conns, grpc_stop) = spawn_echo_grpc_server().await;

        let proto_dir = temp_certs_dir("coord_only_proto");
        let proto_path = write_echo_proto(&proto_dir);

        let yaml = format!(
            r#"
version: "1"
kind: "grpc"
target: "http://{grpc_addr}"
grpc:
  proto_files:
    - "{}"
phases:
  - name: "p1"
    executor: "constant-vus"
    vus: 2
    duration: "350ms"
scenarios:
  - name: "grpc_flow"
    steps:
      - name: "echo"
        grpc:
          method: "test.echo.v1.EchoService/Echo"
          json:
            message: "hello-cluster"
        checks:
          - grpc_status: 0
"#,
            proto_path.display()
        );

        let spec = validate_str_with_env(
            &yaml,
            &ProcessEnv,
            EnvOptions {
                allow_unresolved_env: false,
            },
        )
        .unwrap()
        .spec
        .unwrap();

        let dns = Arc::new(DnsResolver::new(DnsMode::Cache).unwrap());
        let ssrf = SsrfPolicy {
            allow_loopback: Some(Vec::new()),
            ..Default::default()
        };
        let inline_bundle = resolve_spec_proto_bundle(
            &spec,
            ssrf,
            TransportTimeouts::default(),
            dns,
            &TlsOptions::default(),
            50 * 1024 * 1024,
        )
        .await
        .unwrap()
        .expect("proto bundle resolved");

        // Delete the .proto directory completely BEFORE starting workers:
        // proves workers rely strictly on ProtoBundle, never local disk .proto files.
        std::fs::remove_dir_all(&proto_dir).unwrap();

        let worker_spec = prepare_worker_spec(&spec).unwrap();
        let spec_yaml = serde_json::to_string(&worker_spec).unwrap();

        let coord_state = Arc::new(CoordinatorState::new(
            "run-grpc-proto",
            Duration::from_millis(100),
            None,
        ));
        coord_state
            .register_proto_bundle(inline_bundle.clone())
            .await;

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

        // 1. Test inline ProtoBundle (<= 1 MiB) across 2 workers.
        let mut w_handles = Vec::new();
        for id in ["w1", "w2"] {
            let s = sec.clone();
            let c = ceiling.clone();
            let st = Arc::new(WorkerRuntimeState::new(id));
            let (_tx, rx) = watch::channel(false);
            w_handles.push(tokio::spawn(async move {
                run_worker_session(&s, id.to_string(), c, st, rx).await
            }));
        }

        tokio::time::timeout(Duration::from_secs(3), async {
            while coord_state.connected_control_count().await < 2 {
                tokio::time::sleep(Duration::from_millis(15)).await;
            }
        })
        .await
        .unwrap();

        coord_state
            .check_worker_feature_parity(&spec)
            .await
            .unwrap();

        let pb_inline = inline_bundle.to_proto_bundle();
        assert!(!pb_inline.streamed);

        coord_state
            .broadcast_start_run_scheduled(StartRunCommand {
                run_id: "run-grpc-proto".to_string(),
                target_url: spec.target.clone(),
                rate_per_sec: 0,
                vus: 2,
                max_in_flight: 2,
                max_rps: 0,
                duration_ms: 350,
                start_at_unix_ms: 0,
                global_vu_offset: 0,
                spec_yaml: spec_yaml.clone(),
                proto_bundle: Some(pb_inline),
                connections: Some(2),
                max_estimated_cost_nano_usd: None,
                llm_operator_managed: false,
                llm_operator_pricing: Vec::new(),
                feeder_shards: Vec::new(),
                feeder_secrets: Vec::new(),
                phase_allocations: Vec::new(),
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

        assert!(calls.load(Ordering::SeqCst) >= 2);
        coord_state
            .with_merger(|m| {
                let key = MetricKey {
                    scenario: "grpc_flow".to_string(),
                    step: "echo".to_string(),
                    status_class: StatusClass::Success2xx,
                    phase_id: None,
                };
                assert!(m.histogram_aggregator().by_key(&key).unwrap().len() >= 2);
            })
            .await;

        let _ = coord_state.broadcast_stop("run-grpc-proto", "done").await;
        for h in w_handles {
            let _ = tokio::time::timeout(Duration::from_secs(2), h).await;
        }
        let _ = coord_tx.send(true);
        let _ = coord_handle.await;

        // 2. Test chunked StreamProtoBundle (> 1 MiB) using a valid FileDescriptorSet padded with
        // an additional > 1 MiB FileDescriptorProto so streamed=true is triggered end-to-end.
        #[derive(Clone, PartialEq, prost::Message)]
        struct RawFileDescriptorSet {
            #[prost(bytes = "vec", repeated, tag = "1")]
            file: Vec<Vec<u8>>,
        }
        #[derive(Clone, PartialEq, prost::Message)]
        struct RawFileDescriptorProto {
            #[prost(string, optional, tag = "1")]
            name: Option<String>,
            #[prost(string, optional, tag = "2")]
            package: Option<String>,
            #[prost(message, repeated, tag = "4")]
            message_type: Vec<RawDescriptorProto>,
            #[prost(string, optional, tag = "12")]
            syntax: Option<String>,
        }
        #[derive(Clone, PartialEq, prost::Message)]
        struct RawDescriptorProto {
            #[prost(string, optional, tag = "1")]
            name: Option<String>,
            #[prost(string, repeated, tag = "10")]
            reserved_name: Vec<String>,
        }

        let mut fds =
            <RawFileDescriptorSet as prost::Message>::decode(inline_bundle.chunks[0].as_slice())
                .unwrap();
        let pad_file = RawFileDescriptorProto {
            name: Some("padding_large.proto".to_string()),
            package: Some("test.padding.v1".to_string()),
            syntax: Some("proto3".to_string()),
            message_type: vec![RawDescriptorProto {
                name: Some("PadMsg".to_string()),
                reserved_name: (0..120)
                    .map(|i| format!("pad_{i:03}_{}", "x".repeat(10_000)))
                    .collect(),
            }],
        };
        fds.file.push(prost::Message::encode_to_vec(&pad_file));
        let large_bytes = prost::Message::encode_to_vec(&fds);
        assert!(large_bytes.len() > MAX_FEEDER_CHUNK_BYTES);

        let streamed_bundle =
            ProtoBundleData::from_bytes("grpc-descriptors-large", &large_bytes, 50 * 1024 * 1024)
                .unwrap();
        let pb_streamed = streamed_bundle.to_proto_bundle();
        assert!(pb_streamed.streamed);
        assert!(pb_streamed.descriptor_set_bytes.is_empty());

        let coord2 = Arc::new(CoordinatorState::new(
            "run-grpc-streamed",
            Duration::from_millis(100),
            None,
        ));
        coord2.register_proto_bundle(streamed_bundle).await;
        let (c2_tx, c2_rx) = watch::channel(false);
        let (c2_addr, c2_handle) = spawn_coordinator_server(
            "127.0.0.1:0".parse().unwrap(),
            Arc::clone(&coord2),
            None,
            c2_rx,
        )
        .await
        .unwrap();

        let sec2 = EndpointSecurityConfig {
            endpoint: format!("http://{c2_addr}"),
            ..sec
        };
        let w_st = Arc::new(WorkerRuntimeState::new("w-stream"));
        let w_st_check = Arc::clone(&w_st);
        let (_wt, wr) = watch::channel(false);
        let wh = tokio::spawn(async move {
            run_worker_session(&sec2, "w-stream".to_string(), ceiling, w_st, wr).await
        });
        tokio::time::timeout(Duration::from_secs(3), async {
            while coord2.connected_control_count().await < 1 {
                tokio::time::sleep(Duration::from_millis(15)).await;
            }
        })
        .await
        .unwrap();

        let before_calls = calls.load(Ordering::SeqCst);
        coord2
            .broadcast_start_run_scheduled(StartRunCommand {
                run_id: "run-grpc-streamed".to_string(),
                target_url: spec.target.clone(),
                rate_per_sec: 0,
                vus: 1,
                max_in_flight: 1,
                max_rps: 0,
                duration_ms: 250,
                start_at_unix_ms: 0,
                global_vu_offset: 0,
                spec_yaml,
                proto_bundle: Some(pb_streamed),
                connections: Some(1),
                max_estimated_cost_nano_usd: None,
                llm_operator_managed: false,
                llm_operator_pricing: Vec::new(),
                feeder_shards: Vec::new(),
                feeder_secrets: Vec::new(),
                phase_allocations: Vec::new(),
                ..StartRunCommand::default()
            })
            .await;

        tokio::time::timeout(Duration::from_secs(5), async {
            while !coord2.all_workers_finished().await {
                if let Some(err) = w_st_check.run_error.lock().unwrap().clone() {
                    panic!("streamed worker failed: {err}");
                }
                tokio::time::sleep(Duration::from_millis(20)).await;
            }
        })
        .await
        .unwrap();
        assert!(calls.load(Ordering::SeqCst) > before_calls);

        let _ = coord2.broadcast_stop("run-grpc-streamed", "done").await;
        let _ = tokio::time::timeout(Duration::from_secs(2), wh).await;
        let _ = c2_tx.send(true);
        let _ = c2_handle.await;
        let _ = grpc_stop.send(true);
    }

    #[tokio::test]
    async fn cluster_workload_connections_sharding_zero_slice_and_calls_per_connection() {
        let (grpc_addr, calls, tcp_conns, grpc_stop) = spawn_echo_grpc_server().await;

        let proto_dir = temp_certs_dir("conn_sharding_proto");
        let proto_path = write_echo_proto(&proto_dir);
        let yaml = format!(
            r#"
version: "1"
kind: "grpc"
target: "http://{grpc_addr}"
grpc:
  proto_files:
    - "{}"
phases:
  - name: "p1"
    executor: "constant-vus"
    vus: 2
    duration: "350ms"
scenarios:
  - name: "grpc_flow"
    steps:
      - name: "echo"
        grpc:
          method: "test.echo.v1.EchoService/Echo"
          calls_per_connection: 2
          json:
            message: "conn-test"
        checks:
          - grpc_status: 0
"#,
            proto_path.display()
        );
        let spec = validate_str_with_env(
            &yaml,
            &ProcessEnv,
            EnvOptions {
                allow_unresolved_env: false,
            },
        )
        .unwrap()
        .spec
        .unwrap();

        let dns = Arc::new(DnsResolver::new(DnsMode::Cache).unwrap());
        let ssrf = SsrfPolicy {
            allow_loopback: Some(Vec::new()),
            ..Default::default()
        };
        let bundle = resolve_spec_proto_bundle(
            &spec,
            ssrf,
            TransportTimeouts::default(),
            dns,
            &TlsOptions::default(),
            50 * 1024 * 1024,
        )
        .await
        .unwrap()
        .unwrap();
        let _ = std::fs::remove_dir_all(&proto_dir);

        let spec_yaml = serde_json::to_string(&prepare_worker_spec(&spec).unwrap()).unwrap();

        let coord_state = Arc::new(CoordinatorState::new(
            "run-conn-shard",
            Duration::from_millis(100),
            None,
        ));
        coord_state.register_proto_bundle(bundle.clone()).await;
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
            handles.push(tokio::spawn(async move {
                run_worker_session(&s, id.to_string(), c, st, rx).await
            }));
        }

        tokio::time::timeout(Duration::from_secs(3), async {
            while coord_state.connected_control_count().await < 3 {
                tokio::time::sleep(Duration::from_millis(15)).await;
            }
        })
        .await
        .unwrap();

        // 2 VUs and 2 connections across 3 workers => [1, 1, 0]; w3 gets 0 VUs & 0 connections!
        coord_state
            .broadcast_start_run_scheduled(StartRunCommand {
                run_id: "run-conn-shard".to_string(),
                target_url: spec.target.clone(),
                rate_per_sec: 0,
                vus: 2,
                max_in_flight: 2,
                max_rps: 0,
                duration_ms: 350,
                start_at_unix_ms: 0,
                global_vu_offset: 0,
                spec_yaml,
                proto_bundle: Some(bundle.to_proto_bundle()),
                connections: Some(2),
                max_estimated_cost_nano_usd: None,
                llm_operator_managed: false,
                llm_operator_pricing: Vec::new(),
                feeder_shards: Vec::new(),
                feeder_secrets: Vec::new(),
                phase_allocations: Vec::new(),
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

        assert_eq!(states[0].effective_vus.load(Ordering::SeqCst), 1);
        assert_eq!(states[1].effective_vus.load(Ordering::SeqCst), 1);
        assert_eq!(states[2].effective_vus.load(Ordering::SeqCst), 0);
        assert_eq!(states[0].effective_connections.load(Ordering::SeqCst), 1);
        assert_eq!(states[1].effective_connections.load(Ordering::SeqCst), 1);
        assert_eq!(states[2].effective_connections.load(Ordering::SeqCst), 0);

        let total_calls = calls.load(Ordering::SeqCst);
        let total_tcp_conns = tcp_conns.load(Ordering::SeqCst);
        assert!(total_calls >= 4);
        // With calls_per_connection=2 preserved on active workers, multiple connections are recycled
        // across the 350ms run rather than 1 connection forever or 1 per call.
        assert!(total_tcp_conns >= 2);
        assert!(total_tcp_conns < total_calls);

        let _ = coord_state.broadcast_stop("run-conn-shard", "done").await;
        for h in handles {
            let _ = tokio::time::timeout(Duration::from_secs(2), h).await;
        }
        let _ = coord_tx.send(true);
        let _ = coord_handle.await;
        let _ = grpc_stop.send(true);
    }

    fn base64_encode_std(input: &[u8]) -> String {
        const TABLE: &[u8; 64] =
            b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
        let mut out = String::with_capacity(input.len().div_ceil(3) * 4);
        for chunk in input.chunks(3) {
            let b0 = u32::from(chunk[0]);
            let b1 = chunk.get(1).copied().map_or(0, u32::from);
            let b2 = chunk.get(2).copied().map_or(0, u32::from);
            let triple = (b0 << 16) | (b1 << 8) | b2;
            out.push(TABLE[((triple >> 18) & 0x3F) as usize] as char);
            out.push(TABLE[((triple >> 12) & 0x3F) as usize] as char);
            if chunk.len() > 1 {
                out.push(TABLE[((triple >> 6) & 0x3F) as usize] as char);
            } else {
                out.push('=');
            }
            if chunk.len() > 2 {
                out.push(TABLE[(triple & 0x3F) as usize] as char);
            } else {
                out.push('=');
            }
        }
        out
    }

    async fn spawn_echo_ws_server() -> (
        std::net::SocketAddr,
        Arc<AtomicUsize>,
        Arc<AtomicUsize>,
        watch::Sender<bool>,
    ) {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};

        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let ws_conns = Arc::new(AtomicUsize::new(0));
        let ws_frames = Arc::new(AtomicUsize::new(0));
        let conns_c = Arc::clone(&ws_conns);
        let frames_c = Arc::clone(&ws_frames);
        let (stop_tx, mut stop_rx) = watch::channel(false);

        tokio::spawn(async move {
            loop {
                tokio::select! {
                    _ = stop_rx.changed() => {
                        if *stop_rx.borrow() {
                            break;
                        }
                    }
                    accept_res = listener.accept() => {
                        let Ok((mut stream, _)) = accept_res else {
                            break;
                        };
                        let conns_c = Arc::clone(&conns_c);
                        let frames_c = Arc::clone(&frames_c);
                        tokio::spawn(async move {
                            let mut buf = Vec::with_capacity(1024);
                            let mut tmp = [0u8; 512];
                            let header_end = loop {
                                let Ok(n) = stream.read(&mut tmp).await else {
                                    return;
                                };
                                if n == 0 {
                                    return;
                                }
                                buf.extend_from_slice(&tmp[..n]);
                                if let Some(pos) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
                                    break pos + 4;
                                }
                            };
                            let req_str = String::from_utf8_lossy(&buf[..header_end]);
                            let key = req_str
                                .lines()
                                .find_map(|line| {
                                    let (k, v) = line.split_once(':')?;
                                    if k.trim().eq_ignore_ascii_case("sec-websocket-key") {
                                        Some(v.trim().to_string())
                                    } else {
                                        None
                                    }
                                })
                                .unwrap_or_default();
                            let accept_input = format!("{key}258EAFA5-E914-47DA-95CA-C5AB0DC85B11");
                            let digest = ring::digest::digest(
                                &ring::digest::SHA1_FOR_LEGACY_USE_ONLY,
                                accept_input.as_bytes(),
                            );
                            let accept = base64_encode_std(digest.as_ref());
                            let resp = format!(
                                "HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Accept: {accept}\r\n\r\n"
                            );
                            if stream.write_all(resp.as_bytes()).await.is_err() {
                                return;
                            }
                            conns_c.fetch_add(1, Ordering::SeqCst);

                            let mut extra = buf.split_off(header_end);
                            let mut read_exact_ws = |n: usize| {
                                let _ = n;
                            };
                            let _ = &mut read_exact_ws;
                            loop {
                                while extra.len() < 2 {
                                    let Ok(n) = stream.read(&mut tmp).await else {
                                        return;
                                    };
                                    if n == 0 {
                                        return;
                                    }
                                    extra.extend_from_slice(&tmp[..n]);
                                }
                                let opcode = extra[0] & 0x0F;
                                let masked = (extra[1] & 0x80) != 0;
                                let mut len = (extra[1] & 0x7F) as usize;
                                let mut offset = 2usize;
                                if len == 126 {
                                    while extra.len() < offset + 2 {
                                        let Ok(n) = stream.read(&mut tmp).await else {
                                            return;
                                        };
                                        if n == 0 {
                                            return;
                                        }
                                        extra.extend_from_slice(&tmp[..n]);
                                    }
                                    len = u16::from_be_bytes([extra[offset], extra[offset + 1]])
                                        as usize;
                                    offset += 2;
                                }
                                let mask_len = if masked { 4 } else { 0 };
                                while extra.len() < offset + mask_len + len {
                                    let Ok(n) = stream.read(&mut tmp).await else {
                                        return;
                                    };
                                    if n == 0 {
                                        return;
                                    }
                                    extra.extend_from_slice(&tmp[..n]);
                                }
                                let mut payload =
                                    extra[offset + mask_len..offset + mask_len + len].to_vec();
                                if masked {
                                    let mask = &extra[offset..offset + 4];
                                    for (i, b) in payload.iter_mut().enumerate() {
                                        *b ^= mask[i % 4];
                                    }
                                }
                                extra.drain(..offset + mask_len + len);

                                match opcode {
                                    0x1 | 0x2 => {
                                        frames_c.fetch_add(1, Ordering::SeqCst);
                                        let mut out = Vec::with_capacity(4 + payload.len());
                                        out.push(0x80 | opcode);
                                        if payload.len() < 126 {
                                            out.push(payload.len() as u8);
                                        } else {
                                            out.push(126);
                                            out.extend_from_slice(&(payload.len() as u16).to_be_bytes());
                                        }
                                        out.extend_from_slice(&payload);
                                        if stream.write_all(&out).await.is_err() {
                                            return;
                                        }
                                    }
                                    0x9 => {
                                        let mut out = Vec::with_capacity(2 + payload.len());
                                        out.push(0x8A);
                                        out.push(payload.len() as u8);
                                        out.extend_from_slice(&payload);
                                        let _ = stream.write_all(&out).await;
                                    }
                                    0x8 => {
                                        let _ = stream.write_all(&[0x88, 0x00]).await;
                                        return;
                                    }
                                    _ => {}
                                }
                            }
                        });
                    }
                }
            }
        });
        (addr, ws_conns, ws_frames, stop_tx)
    }

    #[tokio::test]
    async fn grpc_connections_sharding_skips_zero_connection_workers_with_vus_gt_zero() {
        let (grpc_addr, calls, tcp_conns, grpc_stop) = spawn_echo_grpc_server().await;
        let proto_dir = temp_certs_dir("grpc_zero_conn_vus");
        let proto_path = write_echo_proto(&proto_dir);

        let yaml = format!(
            r#"
version: "1"
kind: "grpc"
target: "http://{grpc_addr}"
grpc:
  proto_files:
    - "{}"
phases:
  - name: "p1"
    executor: "constant-vus"
    vus: 4
    duration: "300ms"
scenarios:
  - name: "grpc_flow"
    steps:
      - name: "echo"
        grpc:
          method: "test.echo.v1.EchoService/Echo"
          json:
            message: "vus4-conn1"
        checks:
          - grpc_status: 0
"#,
            proto_path.display()
        );
        let spec = validate_str_with_env(&yaml, &ProcessEnv, EnvOptions::default())
            .unwrap()
            .spec
            .unwrap();
        let dns = Arc::new(DnsResolver::new(DnsMode::Cache).unwrap());
        let ssrf = SsrfPolicy {
            allow_loopback: Some(Vec::new()),
            ..Default::default()
        };
        let bundle = resolve_spec_proto_bundle(
            &spec,
            ssrf,
            TransportTimeouts::default(),
            dns,
            &TlsOptions::default(),
            50 * 1024 * 1024,
        )
        .await
        .unwrap()
        .unwrap();
        std::fs::remove_dir_all(&proto_dir).unwrap();

        let spec_yaml = serde_json::to_string(&prepare_worker_spec(&spec).unwrap()).unwrap();
        let coord_state = Arc::new(CoordinatorState::new(
            "run-grpc-conn1-w2",
            Duration::from_millis(100),
            None,
        ));
        coord_state.register_proto_bundle(bundle.clone()).await;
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
        let mut states = Vec::new();
        for id in ["w1", "w2"] {
            let s = sec.clone();
            let c = ceiling.clone();
            let st = Arc::new(WorkerRuntimeState::new(id));
            states.push(Arc::clone(&st));
            let (_tx, rx) = watch::channel(false);
            handles.push(tokio::spawn(async move {
                run_worker_session(&s, id.to_string(), c, st, rx).await
            }));
        }

        tokio::time::timeout(Duration::from_secs(3), async {
            while coord_state.connected_control_count().await < 2 {
                tokio::time::sleep(Duration::from_millis(15)).await;
            }
        })
        .await
        .unwrap();

        coord_state
            .check_and_bind_feature_parity(&spec)
            .await
            .unwrap();

        // vus: 4, connections: Some(1) across W = 2 => w1 gets (vus=4, conns=1), w2 gets (vus=0, conns=0).
        coord_state
            .broadcast_start_run_scheduled(StartRunCommand {
                run_id: "run-grpc-conn1-w2".to_string(),
                target_url: spec.target.clone(),
                rate_per_sec: 0,
                vus: 4,
                max_in_flight: 4,
                max_rps: 0,
                duration_ms: 300,
                start_at_unix_ms: 0,
                global_vu_offset: 0,
                spec_yaml,
                proto_bundle: Some(bundle.to_proto_bundle()),
                connections: Some(1),
                max_estimated_cost_nano_usd: None,
                llm_operator_managed: false,
                llm_operator_pricing: Vec::new(),
                feeder_shards: Vec::new(),
                feeder_secrets: Vec::new(),
                phase_allocations: Vec::new(),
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

        assert_eq!(states[0].effective_vus.load(Ordering::SeqCst), 4);
        assert_eq!(states[0].effective_connections.load(Ordering::SeqCst), 1);
        assert_eq!(states[1].effective_vus.load(Ordering::SeqCst), 0);
        assert_eq!(states[1].effective_connections.load(Ordering::SeqCst), 0);
        assert_eq!(tcp_conns.load(Ordering::SeqCst), 1);
        assert!(calls.load(Ordering::SeqCst) >= 4);

        let _ = coord_state
            .broadcast_stop("run-grpc-conn1-w2", "done")
            .await;
        for h in handles {
            let _ = tokio::time::timeout(Duration::from_secs(2), h).await;
        }
        let _ = coord_tx.send(true);
        let _ = coord_handle.await;
        let _ = grpc_stop.send(true);
    }

    #[tokio::test]
    async fn mixed_spec_forwards_proto_bundle_and_shards_grpc_connections() {
        let (grpc_addr, calls, tcp_conns, grpc_stop) = spawn_echo_grpc_server().await;
        let proto_dir = temp_certs_dir("mixed_conn");
        let proto_path = write_echo_proto(&proto_dir);

        let yaml = format!(
            r#"
version: "1"
kind: "mixed"
target: "http://127.0.0.1:1"
grpc:
  proto_files:
    - "{}"
phases:
  - name: "p1"
    executor: "constant-vus"
    vus: 4
    duration: "300ms"
scenarios:
  - name: "grpc_flow"
    steps:
      - name: "echo"
        target: "http://{grpc_addr}"
        grpc:
          method: "test.echo.v1.EchoService/Echo"
          json:
            message: "vus4-conn1"
        checks:
          - grpc_status: 0
"#,
            proto_path.display()
        );
        let spec = validate_str_with_env(&yaml, &ProcessEnv, EnvOptions::default())
            .unwrap()
            .spec
            .unwrap();
        let dns = Arc::new(DnsResolver::new(DnsMode::Cache).unwrap());
        let ssrf = SsrfPolicy {
            allow_loopback: Some(Vec::new()),
            ..Default::default()
        };
        let bundle = resolve_spec_proto_bundle(
            &spec,
            ssrf,
            TransportTimeouts::default(),
            dns,
            &TlsOptions::default(),
            50 * 1024 * 1024,
        )
        .await
        .unwrap()
        .unwrap();
        std::fs::remove_dir_all(&proto_dir).unwrap();

        let worker_spec = prepare_worker_spec(&spec).unwrap();
        assert_eq!(worker_spec.scenarios, spec.scenarios);
        let spec_yaml = serde_json::to_string(&worker_spec).unwrap();
        let coord_state = Arc::new(CoordinatorState::new(
            "run-mixed-conn1-w2",
            Duration::from_millis(100),
            None,
        ));
        coord_state.register_proto_bundle(bundle.clone()).await;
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
        let mut states = Vec::new();
        for id in ["w1", "w2"] {
            let s = sec.clone();
            let c = ceiling.clone();
            let st = Arc::new(WorkerRuntimeState::new(id));
            states.push(Arc::clone(&st));
            let (_tx, rx) = watch::channel(false);
            handles.push(tokio::spawn(async move {
                run_worker_session(&s, id.to_string(), c, st, rx).await
            }));
        }

        tokio::time::timeout(Duration::from_secs(3), async {
            while coord_state.connected_control_count().await < 2 {
                tokio::time::sleep(Duration::from_millis(15)).await;
            }
        })
        .await
        .unwrap();

        coord_state
            .check_and_bind_feature_parity(&spec)
            .await
            .unwrap();

        // vus: 4, connections: Some(1) across W = 2 => w1 gets (vus=4, conns=1), w2 gets (vus=0, conns=0).
        coord_state
            .broadcast_start_run_scheduled(StartRunCommand {
                run_id: "run-mixed-conn1-w2".to_string(),
                target_url: spec.target.clone(),
                rate_per_sec: 0,
                vus: 4,
                max_in_flight: 4,
                max_rps: 0,
                duration_ms: 300,
                start_at_unix_ms: 0,
                global_vu_offset: 0,
                spec_yaml,
                proto_bundle: Some(bundle.to_proto_bundle()),
                connections: Some(1),
                max_estimated_cost_nano_usd: None,
                llm_operator_managed: false,
                llm_operator_pricing: Vec::new(),
                feeder_shards: Vec::new(),
                feeder_secrets: Vec::new(),
                phase_allocations: Vec::new(),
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

        assert_eq!(states[0].effective_vus.load(Ordering::SeqCst), 4);
        assert_eq!(states[0].effective_connections.load(Ordering::SeqCst), 1);
        assert_eq!(states[1].effective_vus.load(Ordering::SeqCst), 0);
        assert_eq!(states[1].effective_connections.load(Ordering::SeqCst), 0);
        assert_eq!(tcp_conns.load(Ordering::SeqCst), 1);
        assert!(calls.load(Ordering::SeqCst) >= 4);

        let _ = coord_state
            .broadcast_stop("run-mixed-conn1-w2", "done")
            .await;
        for h in handles {
            let _ = tokio::time::timeout(Duration::from_secs(2), h).await;
        }
        let _ = coord_tx.send(true);
        let _ = coord_handle.await;
        let _ = grpc_stop.send(true);
    }

    /// Start a coordinator and `workers`, bind `spec`, dispatch one run, and wait for the worker
    /// sessions to end.
    async fn run_mixed_cluster(
        spec: &loadbench_core::config::Spec,
        ceiling: WorkerPolicyCeiling,
        workers: &[&str],
        vus: u64,
        connections: Option<u64>,
    ) -> (Vec<Result<(), ClusterError>>, Vec<Arc<WorkerRuntimeState>>) {
        let spec_yaml = serde_json::to_string(&prepare_worker_spec(spec).unwrap()).unwrap();
        let coord_state = Arc::new(CoordinatorState::new(
            "run-mixed-cluster",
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
        let mut handles = Vec::new();
        let mut states = Vec::new();
        for id in workers {
            let (s, c) = (sec.clone(), ceiling.clone());
            let st = Arc::new(WorkerRuntimeState::new(*id));
            states.push(Arc::clone(&st));
            let (_tx, rx) = watch::channel(false);
            let id = (*id).to_string();
            handles.push(tokio::spawn(async move {
                let _keep_open = _tx;
                run_worker_session(&s, id, c, st, rx).await
            }));
        }
        tokio::time::timeout(Duration::from_secs(5), async {
            while coord_state.connected_control_count().await < workers.len() {
                tokio::time::sleep(Duration::from_millis(15)).await;
            }
        })
        .await
        .unwrap();
        coord_state
            .check_and_bind_feature_parity(spec)
            .await
            .unwrap();
        coord_state
            .broadcast_start_run_scheduled(StartRunCommand {
                run_id: "run-mixed-cluster".to_string(),
                target_url: spec.target.clone(),
                rate_per_sec: 0,
                vus,
                max_in_flight: vus,
                max_rps: 0,
                duration_ms: 300,
                start_at_unix_ms: 0,
                global_vu_offset: 0,
                spec_yaml,
                proto_bundle: None,
                connections,
                max_estimated_cost_nano_usd: None,
                llm_operator_managed: false,
                llm_operator_pricing: Vec::new(),
                feeder_shards: Vec::new(),
                feeder_secrets: Vec::new(),
                phase_allocations: Vec::new(),
                ..StartRunCommand::default()
            })
            .await;
        let _ = tokio::time::timeout(Duration::from_secs(5), async {
            while !coord_state.all_workers_finished().await {
                tokio::time::sleep(Duration::from_millis(20)).await;
            }
        })
        .await;
        let _ = coord_state
            .broadcast_stop("run-mixed-cluster", "done")
            .await;
        let mut results = Vec::new();
        for h in handles {
            let joined = tokio::time::timeout(Duration::from_secs(5), h).await;
            results.push(joined.expect("worker session ends").expect("no panic"));
        }
        let _ = coord_tx.send(true);
        let _ = coord_handle.await;
        (results, states)
    }

    fn mixed_spec(steps: &str) -> loadbench_core::config::Spec {
        let yaml = format!(
            "version: \"1\"\nkind: mixed\ntarget: \"http://127.0.0.1:1\"\nphases:\n  - {{ name: p, executor: constant-vus, vus: 4, duration: 300ms }}\nscenarios:\n  - name: s\n    steps:\n{steps}"
        );
        validate_str_with_env(&yaml, &ProcessEnv, EnvOptions::default())
            .unwrap()
            .spec
            .unwrap()
    }

    #[tokio::test]
    async fn worker_rejects_mixed_step_target_outside_its_allow_hosts() {
        let ceiling = WorkerPolicyCeiling::from_file_and_overrides(
            None,
            &OperatorCliOverrides {
                allow_hosts: Some(vec!["127.0.0.1".to_string()]),
                allow_loopback: Some(true),
                ..Default::default()
            },
        )
        .unwrap();
        // The spec-level target is allowed; only the per-step target is not.
        let spec = mixed_spec("      - get: /\n        target: \"http://evil.example.net\"\n");
        let (results, _) = run_mixed_cluster(&spec, ceiling, &["w1"], 1, None).await;
        match &results[0] {
            Err(ClusterError::PolicyViolation(url)) => assert!(url.contains("evil.example.net")),
            other => panic!("expected PolicyViolation, got {other:?}"),
        }
    }

    #[tokio::test]
    async fn mixed_ws_steps_shard_connections_through_workers() {
        use futures_util::{SinkExt, StreamExt};

        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let ws_addr = listener.local_addr().unwrap();
        let conns = Arc::new(AtomicUsize::new(0));
        let frames = Arc::new(AtomicUsize::new(0));
        let (c, f) = (Arc::clone(&conns), Arc::clone(&frames));
        let server = tokio::spawn(async move {
            while let Ok((sock, _)) = listener.accept().await {
                c.fetch_add(1, Ordering::SeqCst);
                let f = Arc::clone(&f);
                tokio::spawn(async move {
                    let Ok(mut ws) = tokio_tungstenite::accept_async(sock).await else {
                        return;
                    };
                    while let Some(Ok(msg)) = ws.next().await {
                        if msg.is_text() {
                            f.fetch_add(1, Ordering::SeqCst);
                            if ws.send(msg).await.is_err() {
                                break;
                            }
                        }
                    }
                });
            }
        });
        let ceiling = WorkerPolicyCeiling::from_file_and_overrides(
            None,
            &OperatorCliOverrides {
                allow_loopback: Some(true),
                ..Default::default()
            },
        )
        .unwrap();
        let spec = mixed_spec(&format!(
            "      - target: \"ws://{ws_addr}\"\n        ws: {{ send_text: hi }}\n"
        ));
        // vus 4 and one connection across two workers: w1 gets the connection, w2 idles.
        let (results, states) = run_mixed_cluster(&spec, ceiling, &["w1", "w2"], 4, Some(1)).await;
        assert!(results.iter().all(Result::is_ok), "{results:?}");
        assert_eq!(states[0].effective_connections.load(Ordering::SeqCst), 1);
        assert_eq!(states[1].effective_connections.load(Ordering::SeqCst), 0);
        assert_eq!(conns.load(Ordering::SeqCst), 1);
        assert!(frames.load(Ordering::SeqCst) >= 4);
        server.abort();
    }

    #[tokio::test]
    async fn isolated_zero_connection_grpc_and_ws_workers_skip_execution_even_with_vus() {
        let (grpc_addr, grpc_calls, grpc_conns, grpc_stop) = spawn_echo_grpc_server().await;
        let (ws_addr, ws_conns, ws_frames, ws_stop) = spawn_echo_ws_server().await;

        let proto_dir = temp_certs_dir("isolated_zero_conn");
        let proto_path = write_echo_proto(&proto_dir);
        let grpc_yaml = format!(
            r#"
version: "1"
kind: "grpc"
target: "http://{grpc_addr}"
grpc:
  proto_files:
    - "{}"
phases:
  - name: "p1"
    executor: "constant-vus"
    vus: 2
    duration: "150ms"
scenarios:
  - name: "s1"
    steps:
      - name: "echo"
        grpc:
          method: "test.echo.v1.EchoService/Echo"
          json:
            message: "should-not-send"
"#,
            proto_path.display()
        );
        let grpc_spec = validate_str_with_env(&grpc_yaml, &ProcessEnv, EnvOptions::default())
            .unwrap()
            .spec
            .unwrap();
        let dns = Arc::new(DnsResolver::new(DnsMode::Cache).unwrap());
        let ssrf = SsrfPolicy {
            allow_loopback: Some(Vec::new()),
            ..Default::default()
        };
        let bundle = resolve_spec_proto_bundle(
            &grpc_spec,
            ssrf,
            TransportTimeouts::default(),
            dns,
            &TlsOptions::default(),
            50 * 1024 * 1024,
        )
        .await
        .unwrap()
        .unwrap();
        std::fs::remove_dir_all(&proto_dir).unwrap();

        let ws_yaml = format!(
            r#"
version: "1"
kind: "ws"
target: "ws://{ws_addr}"
phases:
  - name: "p1"
    executor: "constant-vus"
    vus: 2
    duration: "150ms"
scenarios:
  - name: "s1"
    steps:
      - name: "ws_echo"
        ws:
          path: "/ws"
          send_text: "should-not-send"
          frames: 1
"#
        );
        let ws_spec = validate_str_with_env(&ws_yaml, &ProcessEnv, EnvOptions::default())
            .unwrap()
            .spec
            .unwrap();

        let ceiling = WorkerPolicyCeiling::from_file_and_overrides(
            None,
            &OperatorCliOverrides {
                allow_loopback: Some(true),
                ..Default::default()
            },
        )
        .unwrap();

        // Test isolated gRPC worker receiving vus: 2, connections: Some(0) directly.
        {
            let coord = Arc::new(CoordinatorState::new(
                "run-iso-grpc-0",
                Duration::from_millis(100),
                None,
            ));
            coord.register_proto_bundle(bundle.clone()).await;
            let (tx, rx) = watch::channel(false);
            let (addr, ch) = spawn_coordinator_server(
                "127.0.0.1:0".parse().unwrap(),
                Arc::clone(&coord),
                None,
                rx,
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
            let st = Arc::new(WorkerRuntimeState::new("w-zero-grpc"));
            let (_wtx, wrx) = watch::channel(false);
            let wh = tokio::spawn({
                let st = Arc::clone(&st);
                let c = ceiling.clone();
                async move { run_worker_session(&sec, "w-zero-grpc".to_string(), c, st, wrx).await }
            });
            tokio::time::timeout(Duration::from_secs(3), async {
                while coord.connected_control_count().await < 1 {
                    tokio::time::sleep(Duration::from_millis(10)).await;
                }
            })
            .await
            .unwrap();

            coord
                .broadcast_start_run(StartRunCommand {
                    run_id: "run-iso-grpc-0".to_string(),
                    target_url: grpc_spec.target.clone(),
                    rate_per_sec: 0,
                    vus: 2,
                    max_in_flight: 2,
                    max_rps: 0,
                    duration_ms: 150,
                    start_at_unix_ms: 0,
                    global_vu_offset: 0,
                    spec_yaml: serde_json::to_string(&prepare_worker_spec(&grpc_spec).unwrap())
                        .unwrap(),
                    proto_bundle: Some(bundle.to_proto_bundle()),
                    connections: Some(0),
                    max_estimated_cost_nano_usd: None,
                    llm_operator_managed: false,
                    llm_operator_pricing: Vec::new(),
                    feeder_shards: Vec::new(),
                    feeder_secrets: Vec::new(),
                    phase_allocations: Vec::new(),
                    ..StartRunCommand::default()
                })
                .await;
            tokio::time::timeout(Duration::from_secs(5), async {
                while !coord.all_workers_finished().await {
                    tokio::time::sleep(Duration::from_millis(15)).await;
                }
            })
            .await
            .unwrap();
            assert_eq!(grpc_conns.load(Ordering::SeqCst), 0);
            assert_eq!(grpc_calls.load(Ordering::SeqCst), 0);
            let _ = coord.broadcast_stop("run-iso-grpc-0", "done").await;
            let _ = tokio::time::timeout(Duration::from_secs(2), wh).await;
            let _ = tx.send(true);
            let _ = ch.await;
        }

        // Test isolated WS worker receiving vus: 2, connections: Some(0) directly.
        {
            let coord = Arc::new(CoordinatorState::new(
                "run-iso-ws-0",
                Duration::from_millis(100),
                None,
            ));
            let (tx, rx) = watch::channel(false);
            let (addr, ch) = spawn_coordinator_server(
                "127.0.0.1:0".parse().unwrap(),
                Arc::clone(&coord),
                None,
                rx,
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
            let st = Arc::new(WorkerRuntimeState::new("w-zero-ws"));
            let (_wtx, wrx) = watch::channel(false);
            let wh = tokio::spawn({
                let st = Arc::clone(&st);
                async move { run_worker_session(&sec, "w-zero-ws".to_string(), ceiling, st, wrx).await }
            });
            tokio::time::timeout(Duration::from_secs(3), async {
                while coord.connected_control_count().await < 1 {
                    tokio::time::sleep(Duration::from_millis(10)).await;
                }
            })
            .await
            .unwrap();

            coord
                .broadcast_start_run(StartRunCommand {
                    run_id: "run-iso-ws-0".to_string(),
                    target_url: ws_spec.target.clone(),
                    rate_per_sec: 20,
                    vus: 2,
                    max_in_flight: 2,
                    max_rps: 20,
                    duration_ms: 150,
                    start_at_unix_ms: 0,
                    global_vu_offset: 0,
                    spec_yaml: serde_json::to_string(&prepare_worker_spec(&ws_spec).unwrap())
                        .unwrap(),
                    proto_bundle: None,
                    connections: Some(0),
                    max_estimated_cost_nano_usd: None,
                    llm_operator_managed: false,
                    llm_operator_pricing: Vec::new(),
                    feeder_shards: Vec::new(),
                    feeder_secrets: Vec::new(),
                    phase_allocations: Vec::new(),
                    ..StartRunCommand::default()
                })
                .await;
            tokio::time::timeout(Duration::from_secs(5), async {
                while !coord.all_workers_finished().await {
                    tokio::time::sleep(Duration::from_millis(15)).await;
                }
            })
            .await
            .unwrap();
            assert_eq!(ws_conns.load(Ordering::SeqCst), 0);
            assert_eq!(ws_frames.load(Ordering::SeqCst), 0);
            let _ = coord.broadcast_stop("run-iso-ws-0", "done").await;
            let _ = tokio::time::timeout(Duration::from_secs(2), wh).await;
            let _ = tx.send(true);
            let _ = ch.await;
        }

        let _ = grpc_stop.send(true);
        let _ = ws_stop.send(true);
    }

    #[tokio::test]
    async fn grpc_constant_arrival_rate_connections_less_than_workers_conserves_rps() {
        let (grpc_addr, calls, tcp_conns, grpc_stop) = spawn_echo_grpc_server().await;
        let proto_dir = temp_certs_dir("grpc_arrival_conserve");
        let proto_path = write_echo_proto(&proto_dir);

        let yaml = format!(
            r#"
version: "1"
kind: "grpc"
target: "http://{grpc_addr}"
grpc:
  proto_files:
    - "{}"
phases:
  - name: "p1"
    executor: "constant-arrival-rate"
    rate: 40
    duration: "500ms"
    max_in_flight: 20
scenarios:
  - name: "grpc_flow"
    steps:
      - name: "echo"
        grpc:
          method: "test.echo.v1.EchoService/Echo"
          json:
            message: "arrival"
        checks:
          - grpc_status: 0
"#,
            proto_path.display()
        );
        let spec = validate_str_with_env(&yaml, &ProcessEnv, EnvOptions::default())
            .unwrap()
            .spec
            .unwrap();
        let dns = Arc::new(DnsResolver::new(DnsMode::Cache).unwrap());
        let ssrf = SsrfPolicy {
            allow_loopback: Some(Vec::new()),
            ..Default::default()
        };
        let bundle = resolve_spec_proto_bundle(
            &spec,
            ssrf,
            TransportTimeouts::default(),
            dns,
            &TlsOptions::default(),
            50 * 1024 * 1024,
        )
        .await
        .unwrap()
        .unwrap();
        std::fs::remove_dir_all(&proto_dir).unwrap();

        let spec_yaml = serde_json::to_string(&prepare_worker_spec(&spec).unwrap()).unwrap();
        let coord_state = Arc::new(CoordinatorState::new(
            "run-arrival-conserve",
            Duration::from_millis(100),
            None,
        ));
        coord_state.register_proto_bundle(bundle.clone()).await;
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
        let mut states = Vec::new();
        for id in ["w1", "w2", "w3"] {
            let s = sec.clone();
            let c = ceiling.clone();
            let st = Arc::new(WorkerRuntimeState::new(id));
            states.push(Arc::clone(&st));
            let (_tx, rx) = watch::channel(false);
            handles.push(tokio::spawn(async move {
                run_worker_session(&s, id.to_string(), c, st, rx).await
            }));
        }
        tokio::time::timeout(Duration::from_secs(3), async {
            while coord_state.connected_control_count().await < 3 {
                tokio::time::sleep(Duration::from_millis(15)).await;
            }
        })
        .await
        .unwrap();

        // rate: 40, connections: Some(2) across W = 3 => w1,w2 get rate 20 & conns 1; w3 gets 0.
        coord_state
            .broadcast_start_run_scheduled(StartRunCommand {
                run_id: "run-arrival-conserve".to_string(),
                target_url: spec.target.clone(),
                rate_per_sec: 40,
                vus: 0,
                max_in_flight: 20,
                max_rps: 40,
                duration_ms: 500,
                start_at_unix_ms: 0,
                global_vu_offset: 0,
                spec_yaml,
                proto_bundle: Some(bundle.to_proto_bundle()),
                connections: Some(2),
                max_estimated_cost_nano_usd: None,
                llm_operator_managed: false,
                llm_operator_pricing: Vec::new(),
                feeder_shards: Vec::new(),
                feeder_secrets: Vec::new(),
                phase_allocations: Vec::new(),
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

        assert_eq!(states[0].effective_rate_per_sec.load(Ordering::SeqCst), 20);
        assert_eq!(states[1].effective_rate_per_sec.load(Ordering::SeqCst), 20);
        assert_eq!(states[2].effective_rate_per_sec.load(Ordering::SeqCst), 0);
        assert_eq!(states[0].effective_connections.load(Ordering::SeqCst), 1);
        assert_eq!(states[1].effective_connections.load(Ordering::SeqCst), 1);
        assert_eq!(states[2].effective_connections.load(Ordering::SeqCst), 0);
        assert_eq!(tcp_conns.load(Ordering::SeqCst), 2);
        // 40 RPS for 500ms => ~20 requests (with >=16 allowing pacer startup tolerance, well above 33%-dropped ~13).
        let total_calls = calls.load(Ordering::SeqCst);
        assert!(
            total_calls >= 16,
            "expected conserved ~40 RPS over 500ms (>= 16 calls), got {total_calls}"
        );

        let _ = coord_state
            .broadcast_stop("run-arrival-conserve", "done")
            .await;
        for h in handles {
            let _ = tokio::time::timeout(Duration::from_secs(2), h).await;
        }
        let _ = coord_tx.send(true);
        let _ = coord_handle.await;
        let _ = grpc_stop.send(true);
    }

    #[tokio::test]
    async fn ws_connection_pooling_and_sharding_across_workers() {
        let (ws_addr, ws_conns, ws_frames, ws_stop) = spawn_echo_ws_server().await;
        let yaml = format!(
            r#"
version: "1"
kind: "ws"
target: "ws://{ws_addr}"
phases:
  - name: "p1"
    executor: "constant-vus"
    vus: 4
    duration: "300ms"
scenarios:
  - name: "ws_flow"
    steps:
      - name: "echo"
        ws:
          path: "/ws"
          send_text: "hello-ws"
          frames: 1
"#
        );
        let spec = validate_str_with_env(&yaml, &ProcessEnv, EnvOptions::default())
            .unwrap()
            .spec
            .unwrap();
        let spec_yaml = serde_json::to_string(&prepare_worker_spec(&spec).unwrap()).unwrap();

        let coord_state = Arc::new(CoordinatorState::new(
            "run-ws-pool",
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

        let mut handles = Vec::new();
        let mut states = Vec::new();
        for id in ["w1", "w2"] {
            let s = sec.clone();
            let c = ceiling.clone();
            let st = Arc::new(WorkerRuntimeState::new(id));
            states.push(Arc::clone(&st));
            let (_tx, rx) = watch::channel(false);
            handles.push(tokio::spawn(async move {
                run_worker_session(&s, id.to_string(), c, st, rx).await
            }));
        }
        tokio::time::timeout(Duration::from_secs(3), async {
            while coord_state.connected_control_count().await < 2 {
                tokio::time::sleep(Duration::from_millis(15)).await;
            }
        })
        .await
        .unwrap();

        coord_state
            .check_and_bind_feature_parity(&spec)
            .await
            .unwrap();

        // vus: 4, connections: Some(1) across W = 2 => w1 pools 1 WS connection, w2 opens 0.
        coord_state
            .broadcast_start_run_scheduled(StartRunCommand {
                run_id: "run-ws-pool".to_string(),
                target_url: spec.target.clone(),
                rate_per_sec: 0,
                vus: 4,
                max_in_flight: 4,
                max_rps: 0,
                duration_ms: 300,
                start_at_unix_ms: 0,
                global_vu_offset: 0,
                spec_yaml,
                proto_bundle: None,
                connections: Some(1),
                max_estimated_cost_nano_usd: None,
                llm_operator_managed: false,
                llm_operator_pricing: Vec::new(),
                feeder_shards: Vec::new(),
                feeder_secrets: Vec::new(),
                phase_allocations: Vec::new(),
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

        assert_eq!(states[0].effective_vus.load(Ordering::SeqCst), 4);
        assert_eq!(states[0].effective_connections.load(Ordering::SeqCst), 1);
        assert_eq!(states[1].effective_vus.load(Ordering::SeqCst), 0);
        assert_eq!(states[1].effective_connections.load(Ordering::SeqCst), 0);
        assert_eq!(ws_conns.load(Ordering::SeqCst), 1);
        assert!(
            ws_frames.load(Ordering::SeqCst) >= 4,
            "expected >= 4 WS frames over single pooled socket, got {}",
            ws_frames.load(Ordering::SeqCst)
        );

        let _ = coord_state.broadcast_stop("run-ws-pool", "done").await;
        for h in handles {
            let _ = tokio::time::timeout(Duration::from_secs(2), h).await;
        }
        let _ = coord_tx.send(true);
        let _ = coord_handle.await;
        let _ = ws_stop.send(true);
    }
}

#[cfg(feature = "telemetry")]
mod telemetry_cluster_tests {
    use super::*;
    use loadbench_cluster::data_sync::prepare_worker_spec;
    use loadbench_cluster::grpc::{CompiledCoordinatorTelemetry, CoordinatorTelemetryConfig};
    use loadbench_core::config::{EnvOptions, ProcessEnv, validate_str_with_env};
    use loadbench_core::metrics::StatusClass;
    use loadbench_core::safety::{OperatorPolicy, Redactor};
    use loadbench_core::transport::{DnsMode, DnsResolver, TlsOptions};
    use std::sync::atomic::AtomicUsize;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::TcpListener;

    #[tokio::test]
    async fn coordinator_merged_telemetry_single_export_zero_duplicate_writes_and_final_flush() {
        // 1. Target HTTP server
        let target_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let target_addr = target_listener.local_addr().unwrap();
        tokio::spawn(async move {
            loop {
                let Ok((mut stream, _)) = target_listener.accept().await else {
                    break;
                };
                tokio::spawn(async move {
                    let mut buf = [0u8; 2048];
                    let _ = stream.read(&mut buf).await;
                    let _ = stream
                        .write_all(
                            b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok",
                        )
                        .await;
                });
            }
        });

        // 2. Mock telemetry collector recording Remote Write & OTLP POST requests
        let collector_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let collector_addr = collector_listener.local_addr().unwrap();
        let rw_posts = Arc::new(AtomicUsize::new(0));
        let otlp_posts = Arc::new(AtomicUsize::new(0));
        let rw_posts_c = Arc::clone(&rw_posts);
        let otlp_posts_c = Arc::clone(&otlp_posts);
        tokio::spawn(async move {
            loop {
                let Ok((mut stream, _)) = collector_listener.accept().await else {
                    break;
                };
                let rw_c = Arc::clone(&rw_posts_c);
                let otlp_c = Arc::clone(&otlp_posts_c);
                tokio::spawn(async move {
                    let mut buf = vec![0u8; 65536];
                    let n = stream.read(&mut buf).await.unwrap_or(0);
                    let req = String::from_utf8_lossy(&buf[..n]);
                    if req.starts_with("POST /api/v1/write") {
                        rw_c.fetch_add(1, Ordering::SeqCst);
                    } else if req.starts_with("POST /v1/metrics") {
                        otlp_c.fetch_add(1, Ordering::SeqCst);
                    }
                    let _ = stream
                        .write_all(
                            b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
                        )
                        .await;
                });
            }
        });

        let yaml = format!(
            r#"
version: "1"
kind: "http"
target: "http://{target_addr}"
telemetry:
  region: "us-west-2"
  prometheus_remote_write:
    endpoint: "http://{collector_addr}/api/v1/write"
    interval: "150ms"
    timeout: "2s"
    headers:
      Authorization: "Bearer prom-coord-secret"
  otlp:
    endpoint: "http://{collector_addr}/v1/metrics"
    interval: "150ms"
    timeout: "2s"
    headers:
      x-otlp-key: "otlp-coord-secret"
  metrics_server:
    bind: "127.0.0.1:0"
    auth_token: "scrape-secret-tok"
phases:
  - name: "p1"
    executor: "constant-vus"
    vus: 2
    duration: "400ms"
scenarios:
  - name: "checkout"
    steps:
      - name: "ping"
        get: "/ping"
        checks:
          - status: 200
"#
        );
        let spec = validate_str_with_env(
            &yaml,
            &ProcessEnv,
            EnvOptions {
                allow_unresolved_env: false,
            },
        )
        .unwrap()
        .spec
        .unwrap();

        let dns = Arc::new(DnsResolver::new(DnsMode::Cache).unwrap());
        let tel_cfg = spec.telemetry.clone().unwrap();

        // SSRF check: default OperatorPolicy (allow_loopback = false) must reject loopback collector!
        let blocked_res = CompiledCoordinatorTelemetry::compile(CoordinatorTelemetryConfig {
            telemetry: tel_cfg.clone(),
            operator_policy: OperatorPolicy::default(),
            allow_non_loopback_metrics: false,
            redactor: Redactor::new(),
            dns: Arc::clone(&dns),
            tls: TlsOptions::default(),
        });
        assert!(matches!(blocked_res, Err(ClusterError::Telemetry(_))));

        // Permitted loopback OperatorPolicy compiles cleanly.
        let op_policy = OperatorPolicy::from_cli(&OperatorCliOverrides {
            allow_loopback: Some(true),
            ..Default::default()
        });
        let compiled_tel = CompiledCoordinatorTelemetry::compile(CoordinatorTelemetryConfig {
            telemetry: tel_cfg,
            operator_policy: op_policy,
            allow_non_loopback_metrics: false,
            redactor: Redactor::new(),
            dns,
            tls: TlsOptions::default(),
        })
        .unwrap();

        // Prepare sanitized worker spec: telemetry and collector secrets are stripped!
        let worker_spec = prepare_worker_spec(&spec).unwrap();
        assert!(worker_spec.telemetry.is_none());
        let spec_yaml = serde_json::to_string(&worker_spec).unwrap();
        assert!(!spec_yaml.contains("prom-coord-secret"));
        assert!(!spec_yaml.contains("otlp-coord-secret"));

        let coord_state = Arc::new(CoordinatorState::new(
            "run-coord-tel",
            Duration::from_millis(100),
            None,
        ));
        let tel_handle = compiled_tel.start(Arc::clone(&coord_state)).await.unwrap();
        let metrics_addr = coord_state.metrics_server_addr().expect("/metrics bound");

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
        for id in ["w1", "w2"] {
            let s = sec.clone();
            let c = ceiling.clone();
            let st = Arc::new(WorkerRuntimeState::new(id));
            let (_tx, rx) = watch::channel(false);
            handles.push(tokio::spawn(async move {
                run_worker_session(&s, id.to_string(), c, st, rx).await
            }));
        }

        tokio::time::timeout(Duration::from_secs(3), async {
            while coord_state.connected_control_count().await < 2 {
                tokio::time::sleep(Duration::from_millis(15)).await;
            }
        })
        .await
        .unwrap();

        coord_state
            .check_worker_feature_parity(&spec)
            .await
            .unwrap();

        coord_state
            .broadcast_start_run_scheduled(StartRunCommand {
                run_id: "run-coord-tel".to_string(),
                target_url: spec.target.clone(),
                rate_per_sec: 0,
                vus: 2,
                max_in_flight: 2,
                max_rps: 0,
                duration_ms: 400,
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

        // Wait briefly for /metrics 100ms refresh tick and scrape with & without auth.
        tokio::time::sleep(Duration::from_millis(150)).await;
        {
            let mut s = tokio::net::TcpStream::connect(metrics_addr).await.unwrap();
            s.write_all(b"GET /metrics HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n")
                .await
                .unwrap();
            let mut resp = String::new();
            s.read_to_string(&mut resp).await.unwrap();
            assert!(resp.starts_with("HTTP/1.1 401"));
        }
        {
            let mut s = tokio::net::TcpStream::connect(metrics_addr).await.unwrap();
            s.write_all(b"GET /metrics HTTP/1.1\r\nHost: localhost\r\nAuthorization: Bearer scrape-secret-tok\r\nConnection: close\r\n\r\n")
                .await
                .unwrap();
            let mut resp = String::new();
            s.read_to_string(&mut resp).await.unwrap();
            assert!(resp.starts_with("HTTP/1.1 200"));
            assert!(resp.contains("loadbench_http_requests_total{scenario=\"checkout\",step=\"ping\",status_class=\"2xx\",region=\"us-west-2\"}"));
        }

        let rw_before_finish = rw_posts.load(Ordering::SeqCst);
        let otlp_before_finish = otlp_posts.load(Ordering::SeqCst);

        // Final graceful_stop flush must emit exactly 1 final export per configured sink.
        tel_handle
            .finish(&coord_state, Duration::from_secs(2))
            .await;

        assert_eq!(rw_posts.load(Ordering::SeqCst), rw_before_finish + 1);
        assert_eq!(otlp_posts.load(Ordering::SeqCst), otlp_before_finish + 1);
        assert_eq!(coord_state.telemetry_export_errors_total(), 0);

        let snap = coord_state.build_telemetry_snapshot("us-west-2").await;
        assert_eq!(snap.series.len(), 1);
        assert_eq!(snap.series[0].scenario, "checkout");
        assert_eq!(snap.series[0].step, "ping");
        assert_eq!(snap.series[0].status_class, StatusClass::Success2xx);
        assert_eq!(snap.series[0].requests_total, coord_state.total_http_reqs());
        assert!(snap.series[0].requests_total >= 2);

        let _ = coord_state.broadcast_stop("run-coord-tel", "done").await;
        for h in handles {
            let _ = tokio::time::timeout(Duration::from_secs(2), h).await;
        }
        let _ = coord_tx.send(true);
        let _ = coord_handle.await;
    }
}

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

#[tokio::test]
async fn truncated_proto_bundle_stream_returns_incomplete_bundle_error() {
    use loadbench_cluster::data_sync::{DataSyncError, sha256_hex};
    use loadbench_cluster::grpc::fetch_verified_proto_bundle;
    use loadbench_cluster::pb::cluster_service_client::ClusterServiceClient;
    use loadbench_cluster::pb::cluster_service_server::{ClusterService, ClusterServiceServer};
    use loadbench_cluster::pb::{
        AckUniqueBatchRequest, AckUniqueBatchResponse, ControlAck, ControlCommand,
        ControlSubscribeRequest, FeederBundleChunk, FeederBundleRequest, HeartbeatRequest,
        HeartbeatResponse, LeaseUniqueBatchRequest, LeaseUniqueBatchResponse, MetricsAck,
        MetricsDeltaMsg, ProtoBundle, ProtoBundleChunk, ProtoBundleRequest, RegisterWorkerRequest,
        RegisterWorkerResponse, ScaleRateRequest, StopRequest,
    };
    use loadbench_cluster::pb::{
        ClusterLiveEvent, ObserveClusterRequest, PauseRequest, ResumeRequest,
    };
    use tokio::net::TcpListener;
    use tokio_stream::wrappers::ReceiverStream;

    #[derive(Clone)]
    struct TruncatedProtoServer {
        sha: String,
    }

    #[tonic::async_trait]
    impl ClusterService for TruncatedProtoServer {
        async fn register_worker(
            &self,
            _: tonic::Request<RegisterWorkerRequest>,
        ) -> Result<tonic::Response<RegisterWorkerResponse>, tonic::Status> {
            Err(tonic::Status::unimplemented("unused"))
        }
        async fn heartbeat(
            &self,
            _: tonic::Request<HeartbeatRequest>,
        ) -> Result<tonic::Response<HeartbeatResponse>, tonic::Status> {
            Err(tonic::Status::unimplemented("unused"))
        }
        type ControlStreamStream = ReceiverStream<Result<ControlCommand, tonic::Status>>;
        async fn control_stream(
            &self,
            _: tonic::Request<ControlSubscribeRequest>,
        ) -> Result<tonic::Response<Self::ControlStreamStream>, tonic::Status> {
            Err(tonic::Status::unimplemented("unused"))
        }
        async fn stream_metrics(
            &self,
            _: tonic::Request<tonic::Streaming<MetricsDeltaMsg>>,
        ) -> Result<tonic::Response<MetricsAck>, tonic::Status> {
            Err(tonic::Status::unimplemented("unused"))
        }
        async fn scale_rate(
            &self,
            _: tonic::Request<ScaleRateRequest>,
        ) -> Result<tonic::Response<ControlAck>, tonic::Status> {
            Err(tonic::Status::unimplemented("unused"))
        }
        async fn stop(
            &self,
            _: tonic::Request<StopRequest>,
        ) -> Result<tonic::Response<ControlAck>, tonic::Status> {
            Err(tonic::Status::unimplemented("unused"))
        }
        async fn force_stop(
            &self,
            _: tonic::Request<StopRequest>,
        ) -> Result<tonic::Response<ControlAck>, tonic::Status> {
            Err(tonic::Status::unimplemented("unused"))
        }
        type StreamFeederBundleStream = ReceiverStream<Result<FeederBundleChunk, tonic::Status>>;
        async fn stream_feeder_bundle(
            &self,
            _: tonic::Request<FeederBundleRequest>,
        ) -> Result<tonic::Response<Self::StreamFeederBundleStream>, tonic::Status> {
            Err(tonic::Status::unimplemented("unused"))
        }
        type StreamWasmBundleStream =
            ReceiverStream<Result<loadbench_cluster::pb::WasmBundleChunk, tonic::Status>>;
        async fn stream_wasm_bundle(
            &self,
            _: tonic::Request<loadbench_cluster::pb::WasmBundleRequest>,
        ) -> Result<tonic::Response<Self::StreamWasmBundleStream>, tonic::Status> {
            Err(tonic::Status::unimplemented("unused"))
        }
        type StreamProtoBundleStream = ReceiverStream<Result<ProtoBundleChunk, tonic::Status>>;
        async fn stream_proto_bundle(
            &self,
            req: tonic::Request<ProtoBundleRequest>,
        ) -> Result<tonic::Response<Self::StreamProtoBundleStream>, tonic::Status> {
            let bundle_id = req.into_inner().bundle_id;
            let (tx, rx) = tokio::sync::mpsc::channel(4);
            if bundle_id != "empty-eof" {
                let _ = tx
                    .send(Ok(ProtoBundleChunk {
                        run_id: "r1".to_string(),
                        bundle_id,
                        chunk_index: 0,
                        total_chunks: 2,
                        total_bytes: 128,
                        bundle_sha256: self.sha.clone(),
                        data: vec![7u8; 64],
                        is_last: false,
                    }))
                    .await;
            }
            // Drop tx immediately => EOF without final is_last chunk.
            Ok(tonic::Response::new(ReceiverStream::new(rx)))
        }
        async fn lease_unique_batch(
            &self,
            _: tonic::Request<LeaseUniqueBatchRequest>,
        ) -> Result<tonic::Response<LeaseUniqueBatchResponse>, tonic::Status> {
            Err(tonic::Status::unimplemented("unused"))
        }
        async fn ack_unique_batch(
            &self,
            _: tonic::Request<AckUniqueBatchRequest>,
        ) -> Result<tonic::Response<AckUniqueBatchResponse>, tonic::Status> {
            Err(tonic::Status::unimplemented("unused"))
        }
        async fn pause(
            &self,
            _: tonic::Request<PauseRequest>,
        ) -> Result<tonic::Response<ControlAck>, tonic::Status> {
            Err(tonic::Status::unimplemented("unused"))
        }
        async fn resume(
            &self,
            _: tonic::Request<ResumeRequest>,
        ) -> Result<tonic::Response<ControlAck>, tonic::Status> {
            Err(tonic::Status::unimplemented("unused"))
        }
        type ObserveClusterStream = ReceiverStream<Result<ClusterLiveEvent, tonic::Status>>;
        async fn observe_cluster(
            &self,
            _: tonic::Request<ObserveClusterRequest>,
        ) -> Result<tonic::Response<Self::ObserveClusterStream>, tonic::Status> {
            Err(tonic::Status::unimplemented("unused"))
        }
    }

    let expected_sha = sha256_hex(&[7u8; 128]);
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let (stop_tx, mut stop_rx) = watch::channel(false);
    let svc = TruncatedProtoServer {
        sha: expected_sha.clone(),
    };
    tokio::spawn(async move {
        let incoming = tokio_stream::wrappers::TcpListenerStream::new(listener);
        let _ = tonic::transport::Server::builder()
            .add_service(ClusterServiceServer::new(svc))
            .serve_with_incoming_shutdown(incoming, async move {
                while !*stop_rx.borrow() {
                    if stop_rx.changed().await.is_err() {
                        break;
                    }
                }
            })
            .await;
    });

    let mut client = ClusterServiceClient::connect(format!("http://{addr}"))
        .await
        .unwrap();

    // 1. Mid-stream EOF after 64/128 bytes.
    let err_mid = fetch_verified_proto_bundle(
        &mut client,
        "w1",
        "r1",
        &ProtoBundle {
            bundle_id: "mid-eof".to_string(),
            total_bytes: 128,
            bundle_sha256: expected_sha.clone(),
            descriptor_set_bytes: Vec::new(),
            streamed: true,
        },
    )
    .await
    .unwrap_err();
    assert!(
        matches!(
            err_mid,
            ClusterError::DataSync(DataSyncError::IncompleteBundle {
                received: 64,
                expected: 128
            })
        ),
        "expected IncompleteBundle(64/128), got {err_mid:?}"
    );

    // 2. Zero-chunk EOF (0/128 bytes).
    let err_empty = fetch_verified_proto_bundle(
        &mut client,
        "w1",
        "r1",
        &ProtoBundle {
            bundle_id: "empty-eof".to_string(),
            total_bytes: 128,
            bundle_sha256: expected_sha,
            descriptor_set_bytes: Vec::new(),
            streamed: true,
        },
    )
    .await
    .unwrap_err();
    assert!(
        matches!(
            err_empty,
            ClusterError::DataSync(DataSyncError::IncompleteBundle {
                received: 0,
                expected: 128
            })
        ),
        "expected IncompleteBundle(0/128), got {err_empty:?}"
    );

    let _ = stop_tx.send(true);
}

#[cfg(feature = "protocols")]
#[tokio::test]
async fn feature_parity_toctou_rejects_late_slim_worker_after_bind() {
    use loadbench_cluster::pb::{
        CompiledFeatures as PbCompiledFeatures, ControlSubscribeRequest, RegisterWorkerRequest,
    };
    use loadbench_core::config::{EnvOptions, ProcessEnv, validate_str_with_env};

    let dir = temp_certs_dir("toctou_parity");
    let proto_path = dir.join("echo.proto");
    std::fs::write(
        &proto_path,
        r#"syntax = "proto3";
package test.echo.v1;
service EchoService { rpc Echo(EchoMsg) returns (EchoMsg); }
message EchoMsg { string message = 1; }
"#,
    )
    .unwrap();
    let yaml = format!(
        r#"
version: "1"
kind: "grpc"
target: "http://127.0.0.1:50051"
grpc:
  proto_files:
    - "{}"
phases:
  - name: "p1"
    executor: "constant-vus"
    vus: 1
    duration: "1s"
scenarios:
  - name: "s1"
    steps:
      - grpc:
          method: "test.echo.v1.EchoService/Echo"
"#,
        proto_path.display()
    );
    let spec = validate_str_with_env(&yaml, &ProcessEnv, EnvOptions::default())
        .unwrap()
        .spec
        .unwrap();
    let _ = std::fs::remove_dir_all(&dir);

    let coord_state = Arc::new(CoordinatorState::new(
        "run-toctou",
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
    let (mut client, _) = connect_coordinator_client(&sec).await.unwrap();

    // 1. w-full registers with all features and binds parity for the gRPC spec.
    let reg_full = client
        .register_worker(RegisterWorkerRequest {
            worker_id: "w-full".to_string(),
            join_token: String::new(),
            max_rps_cap: 0,
            max_in_flight_cap: 0,
            client_time_unix_ms: 1,
            features: Some(PbCompiledFeatures {
                protocols: true,
                http3: false,
                telemetry: false,
                scripting: false,
                ..Default::default()
            }),
        })
        .await
        .unwrap()
        .into_inner();
    assert!(reg_full.accepted);

    coord_state
        .check_and_bind_feature_parity(&spec)
        .await
        .unwrap();

    // 2. Late slim worker missing `protocols` must be rejected by register_worker (accepted: false).
    let reg_late_slim = client
        .register_worker(RegisterWorkerRequest {
            worker_id: "w-late-slim".to_string(),
            join_token: String::new(),
            max_rps_cap: 0,
            max_in_flight_cap: 0,
            client_time_unix_ms: 2,
            features: Some(PbCompiledFeatures {
                protocols: false,
                http3: false,
                telemetry: false,
                scripting: false,
                ..Default::default()
            }),
        })
        .await
        .unwrap()
        .into_inner();
    assert!(!reg_late_slim.accepted);
    assert!(reg_late_slim.reason.contains("protocols"));
    assert_eq!(coord_state.worker_count().await, 1);

    // 3. Unregistered worker attempting to open ControlStream directly is rejected.
    let err_ctrl = client
        .control_stream(ControlSubscribeRequest {
            worker_id: "w-unregistered".to_string(),
            join_token: String::new(),
        })
        .await
        .unwrap_err();
    assert_eq!(err_ctrl.code(), tonic::Code::FailedPrecondition);

    let _ = coord_tx.send(true);
    let _ = coord_handle.await;
}

#[tokio::test]
async fn on_worker_drop_rebalance_with_connections_sharding_redistributes_zero_connection_worker() {
    use loadbench_cluster::coordinator::{OnWorkerDrop, WorkerDropAction};

    loadbench_core::transport::install_rustls_ring_provider();

    let dir = temp_certs_dir("rebalance_conns");
    let worker_names = vec!["w-1".to_string(), "w-2".to_string(), "w-3".to_string()];
    let written = write_cluster_certs(
        &dir,
        &["localhost".to_string(), "127.0.0.1".to_string()],
        &worker_names,
    )
    .expect("write_cluster_certs");

    let ca_pem = std::fs::read(&written.ca_cert).unwrap();
    let coord_cert = std::fs::read(&written.coordinator_cert).unwrap();
    let coord_key = std::fs::read(&written.coordinator_key).unwrap();

    let state = Arc::new(CoordinatorState::with_options(
        "run-rebal-conn-1",
        Duration::from_millis(100),
        None,
        OnWorkerDrop::Rebalance,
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

    let endpoint = format!("https://localhost:{}", addr.port());
    let mut worker_states = Vec::new();
    let mut worker_handles = Vec::new();
    for (idx, name) in worker_names.iter().enumerate() {
        let w_cert = std::fs::read(&written.worker_certs[idx].1).unwrap();
        let w_key = std::fs::read(&written.worker_certs[idx].2).unwrap();
        let sec = EndpointSecurityConfig {
            endpoint: endpoint.clone(),
            token: None,
            allow_insecure_http: false,
            ca_cert_pem: Some(ca_pem.clone()),
            client_cert_pem: Some(w_cert),
            client_key_pem: Some(w_key),
            ca_pin_sha256: None,
        };
        let rt_state = Arc::new(WorkerRuntimeState::new(name.clone()));
        let (_tx, rx) = watch::channel(false);
        let rt_clone = Arc::clone(&rt_state);
        let w_name = name.clone();
        let handle = tokio::spawn(async move {
            run_worker_session(&sec, w_name, WorkerPolicyCeiling::default(), rt_clone, rx).await
        });
        worker_states.push(rt_state);
        worker_handles.push(handle);
    }

    tokio::time::timeout(Duration::from_secs(5), async {
        while state.connected_control_count().await < 3 {
            tokio::time::sleep(Duration::from_millis(15)).await;
        }
    })
    .await
    .unwrap();

    // Start with 2 connections across 3 workers -> w-1: (rate=20, conns=1), w-2: (rate=20, conns=1), w-3: (rate=0, conns=0).
    let delivered = state
        .broadcast_start_run(StartRunCommand {
            run_id: "run-rebal-conn-1".to_string(),
            target_url: "https://api.example.com".to_string(),
            rate_per_sec: 40,
            vus: 6,
            max_in_flight: 10,
            max_rps: 40,
            duration_ms: 5_000,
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
            ..StartRunCommand::default()
        })
        .await;
    assert_eq!(delivered, 3);

    tokio::time::timeout(Duration::from_secs(3), async {
        while worker_states[0]
            .effective_rate_per_sec
            .load(Ordering::SeqCst)
            == 0
            || worker_states[1]
                .effective_rate_per_sec
                .load(Ordering::SeqCst)
                == 0
        {
            tokio::time::sleep(Duration::from_millis(15)).await;
        }
    })
    .await
    .unwrap();
    assert_eq!(
        worker_states[0]
            .effective_connections
            .load(Ordering::SeqCst),
        1
    );
    assert_eq!(
        worker_states[1]
            .effective_connections
            .load(Ordering::SeqCst),
        1
    );
    assert_eq!(
        worker_states[2]
            .effective_connections
            .load(Ordering::SeqCst),
        0
    );
    assert_eq!(
        worker_states[2]
            .effective_rate_per_sec
            .load(Ordering::SeqCst),
        0
    );

    // Drop connection-holding worker w-1 mid-run -> Rebalance redistributes connections=2 across w-2 and w-3!
    let action = state.handle_worker_drop("w-1").await;
    match action {
        WorkerDropAction::Rebalance { updated_slices } => {
            assert_eq!(updated_slices.len(), 2);
            assert_eq!(updated_slices[0].worker_id, "w-2");
            assert_eq!(updated_slices[0].connections, Some(1));
            assert_eq!(updated_slices[0].rate_per_sec, 20);
            assert_eq!(updated_slices[1].worker_id, "w-3");
            assert_eq!(updated_slices[1].connections, Some(1));
            assert_eq!(updated_slices[1].rate_per_sec, 20);
        }
        other => panic!("expected Rebalance action, got {other:?}"),
    }

    tokio::time::timeout(Duration::from_secs(3), async {
        while worker_states[2]
            .effective_rate_per_sec
            .load(Ordering::SeqCst)
            != 20
        {
            tokio::time::sleep(Duration::from_millis(15)).await;
        }
    })
    .await
    .unwrap();
    assert_eq!(
        worker_states[1]
            .effective_rate_per_sec
            .load(Ordering::SeqCst),
        20
    );
    assert_eq!(
        worker_states[2]
            .effective_rate_per_sec
            .load(Ordering::SeqCst),
        20
    );

    let _ = state.broadcast_stop("run-rebal-conn-1", "test done").await;
    for h in worker_handles {
        let _ = tokio::time::timeout(Duration::from_secs(2), h).await;
    }
    let _ = coord_shutdown_tx.send(true);
    let _ = coord_handle.await;
    let _ = std::fs::remove_dir_all(&dir);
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

#[tokio::test]
async fn pre_v05_workers_are_refused_for_specs_using_v05_fields() {
    use loadbench_cluster::pb::CompiledFeatures as PbCompiledFeatures;
    use loadbench_cluster::pb::RegisterWorkerRequest;
    use loadbench_core::config::{Spec, validate_str};

    loadbench_core::transport::install_rustls_ring_provider();
    let coord_state = Arc::new(CoordinatorState::new(
        "run-m5-parity",
        Duration::from_millis(100),
        None,
    ));
    let (_shutdown_tx, shutdown_rx) = watch::channel(false);
    let (addr, _server) = spawn_coordinator_server(
        "127.0.0.1:0".parse().unwrap(),
        Arc::clone(&coord_state),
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
    let (mut client, _) = connect_coordinator_client(&sec).await.unwrap();
    // A v0.4 worker: every Cargo feature, but no `m5_spec` (it predates the field).
    let reg = client
        .register_worker(RegisterWorkerRequest {
            worker_id: "worker-v04".to_string(),
            join_token: String::new(),
            max_rps_cap: 0,
            max_in_flight_cap: 0,
            client_time_unix_ms: 1,
            features: Some(PbCompiledFeatures {
                protocols: true,
                http3: true,
                telemetry: true,
                scripting: true,
                ..Default::default()
            }),
        })
        .await
        .unwrap()
        .into_inner();
    assert!(reg.accepted);

    let spec = |steps: &str| -> Spec {
        let yaml = format!(
            "version: \"1\"\nkind: http\ntarget: \"http://127.0.0.1:8080\"\nphases:\n  - {{ name: p, executor: constant-vus, vus: 1, duration: 1s }}\nscenarios:\n  - name: s\n    steps:\n{steps}"
        );
        serde_json::from_value(validate_str(&yaml).unwrap().value).unwrap()
    };
    // Plain v0.4 specs still run on the old worker.
    coord_state
        .check_worker_feature_parity(&spec("      - get: /\n"))
        .await
        .unwrap();
    for steps in [
        "      - get: /\n        checks: [{ graphql_no_errors: true }]\n",
        "      - get: /\n        extract: { s: { header: x-session } }\n",
    ] {
        let err = coord_state
            .check_worker_feature_parity(&spec(steps))
            .await
            .unwrap_err();
        assert!(
            matches!(
                err,
                ClusterError::FeatureParityMismatch { ref worker_id, ref feature, .. }
                    if worker_id == "worker-v04" && feature == "m5-spec"
            ),
            "{steps}: {err}"
        );
    }
    let mut mixed = spec("      - get: /\n");
    mixed.kind = loadbench_core::config::SpecKind::Mixed;
    assert!(
        coord_state
            .check_worker_feature_parity(&mixed)
            .await
            .is_err()
    );
}

// The coordinator itself needs the `llm` feature to accept an LLM spec; a slim coordinator
// refuses it earlier with `UnsupportedFeature`, before any worker parity check.
#[cfg(feature = "llm")]
#[tokio::test]
async fn workers_without_llm_are_refused_for_llm_specs() {
    use loadbench_cluster::pb::CompiledFeatures as PbCompiledFeatures;
    use loadbench_cluster::pb::RegisterWorkerRequest;
    use loadbench_core::config::{Spec, validate_str};

    loadbench_core::transport::install_rustls_ring_provider();
    let coord_state = Arc::new(CoordinatorState::new(
        "run-llm-parity",
        Duration::from_millis(100),
        None,
    ));
    let (_shutdown_tx, shutdown_rx) = watch::channel(false);
    let (addr, _server) = spawn_coordinator_server(
        "127.0.0.1:0".parse().unwrap(),
        Arc::clone(&coord_state),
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
    let (mut client, _) = connect_coordinator_client(&sec).await.unwrap();
    // Every feature except `llm`.
    let reg = client
        .register_worker(RegisterWorkerRequest {
            worker_id: "worker-no-llm".to_string(),
            join_token: String::new(),
            max_rps_cap: 0,
            max_in_flight_cap: 0,
            client_time_unix_ms: 1,
            features: Some(PbCompiledFeatures {
                protocols: true,
                http3: true,
                telemetry: true,
                scripting: true,
                m5_spec: true,
                wasm_hooks: false,
                llm: false,
                feeder_sharding: true,
                object_store: false,
                ceiling_presence: true,
                per_phase_sharding: true,
            }),
        })
        .await
        .unwrap()
        .into_inner();
    assert!(reg.accepted);

    let llm_spec: Spec = serde_json::from_value(
        validate_str(
            "version: \"1\"\nkind: llm\ntarget: \"http://127.0.0.1:8080\"\nphases:\n  - { name: p, executor: constant-vus, vus: 1, duration: 1s }\nscenarios:\n  - name: s\n    steps:\n      - sse: { path: /v1/chat/completions, json: { model: test-model } }\n",
        )
        .unwrap()
        .value,
    )
    .unwrap();
    let err = coord_state
        .check_worker_feature_parity(&llm_spec)
        .await
        .unwrap_err();
    assert!(
        matches!(
            err,
            ClusterError::FeatureParityMismatch { ref worker_id, ref feature, .. }
                if worker_id == "worker-no-llm" && feature == "llm"
        ),
        "{err}"
    );
}

#[cfg(feature = "llm")]
#[tokio::test]
async fn required_spec_features_and_policy_parity_enforce_llm_for_cost_controls() {
    use loadbench_cluster::pb::CompiledFeatures as PbCompiledFeatures;
    use loadbench_cluster::pb::{ControlSubscribeRequest, RegisterWorkerRequest};
    use loadbench_core::config::{Spec, required_spec_features, validate_str};
    use loadbench_core::safety::{EffectivePolicy, ModelPricing};

    let parse_spec =
        |yaml: &str| -> Spec { serde_json::from_value(validate_str(yaml).unwrap().value).unwrap() };

    let plain_spec = parse_spec(
        "version: \"1\"\nkind: http\ntarget: \"http://127.0.0.1:8080\"\nphases:\n  - { name: p, executor: constant-vus, vus: 1, duration: 1s }\nscenarios:\n  - name: s\n    steps:\n      - get: /\n",
    );
    let cost_spec = parse_spec(
        "version: \"1\"\nkind: http\ntarget: \"http://127.0.0.1:8080\"\nsafety:\n  max_estimated_cost_usd: 1.0\nphases:\n  - { name: p, executor: constant-vus, vus: 1, duration: 1s }\nscenarios:\n  - name: s\n    steps:\n      - get: /\n",
    );
    let priced_spec = parse_spec(
        "version: \"1\"\nkind: http\ntarget: \"http://127.0.0.1:8080\"\npricing:\n  test-model: { input_per_1m: 1, output_per_1m: 2 }\nphases:\n  - { name: p, executor: constant-vus, vus: 1, duration: 1s }\nscenarios:\n  - name: s\n    steps:\n      - get: /\n",
    );

    assert!(required_spec_features(&plain_spec).is_empty());
    assert!(
        required_spec_features(&cost_spec)
            .iter()
            .any(|(f, _, _)| *f == "llm")
    );
    assert!(
        required_spec_features(&priced_spec)
            .iter()
            .any(|(f, _, _)| *f == "llm")
    );

    let coord_state = Arc::new(CoordinatorState::new(
        "run-policy-parity",
        Duration::from_millis(100),
        None,
    ));
    let (shutdown_tx, shutdown_rx) = watch::channel(false);
    let (addr, server) = spawn_coordinator_server(
        "127.0.0.1:0".parse().unwrap(),
        Arc::clone(&coord_state),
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
    let (mut client, _) = connect_coordinator_client(&sec).await.unwrap();
    let reg = client
        .register_worker(RegisterWorkerRequest {
            worker_id: "worker-no-llm".to_string(),
            join_token: String::new(),
            max_rps_cap: 0,
            max_in_flight_cap: 0,
            client_time_unix_ms: 1,
            features: Some(PbCompiledFeatures {
                protocols: true,
                http3: true,
                telemetry: true,
                scripting: true,
                m5_spec: true,
                wasm_hooks: false,
                llm: false,
                feeder_sharding: true,
                object_store: false,
                ceiling_presence: true,
                per_phase_sharding: true,
            }),
        })
        .await
        .unwrap()
        .into_inner();
    assert!(reg.accepted);

    for spec in [&cost_spec, &priced_spec] {
        let err = coord_state
            .check_worker_feature_parity(spec)
            .await
            .unwrap_err();
        assert!(
            matches!(
                err,
                ClusterError::FeatureParityMismatch { ref worker_id, ref feature, .. }
                    if worker_id == "worker-no-llm" && feature == "llm"
            ),
            "{err}"
        );
    }

    coord_state
        .check_worker_feature_parity(&plain_spec)
        .await
        .unwrap();

    let cap_policy = EffectivePolicy {
        max_estimated_cost_usd: Some(1_000),
        ..Default::default()
    };
    let err = coord_state
        .check_worker_feature_parity_with_policy(&plain_spec, &cap_policy)
        .await
        .unwrap_err();
    assert!(matches!(
        err,
        ClusterError::FeatureParityMismatch { ref worker_id, ref feature, .. }
            if worker_id == "worker-no-llm" && feature == "llm"
    ));

    let mut pricing_policy = EffectivePolicy::default();
    pricing_policy.pricing.insert(
        "test-model".to_string(),
        ModelPricing {
            input_per_1m: 1_000,
            output_per_1m: 2_000,
            cached_per_1m: None,
            reasoning_per_1m: None,
        },
    );
    let err = coord_state
        .check_and_bind_feature_parity_with_policy(&plain_spec, &pricing_policy)
        .await
        .unwrap_err();
    assert!(matches!(
        err,
        ClusterError::FeatureParityMismatch { ref worker_id, ref feature, .. }
            if worker_id == "worker-no-llm" && feature == "llm"
    ));

    // ControlStream rejects unregistered workers even before any non-empty feature binding.
    let err_unreg = client
        .control_stream(ControlSubscribeRequest {
            worker_id: "never-registered".to_string(),
            join_token: String::new(),
        })
        .await
        .unwrap_err();
    assert_eq!(err_unreg.code(), tonic::Code::FailedPrecondition);

    let _ = shutdown_tx.send(true);
    let _ = server.await;
}

#[cfg(feature = "object-store")]
#[tokio::test]
async fn object_store_feature_parity_rejects_slim_worker_at_preflight_and_bind() {
    use loadbench_cluster::pb::CompiledFeatures as PbCompiledFeatures;
    use loadbench_cluster::pb::RegisterWorkerRequest;
    use loadbench_core::config::{Spec, required_spec_features, validate_str};

    let spec: Spec = serde_json::from_value(
        validate_str(
            r#"
version: "1"
kind: "http"
target: "http://127.0.0.1:8080"
feeders:
  users:
    path: "s3://bucket/users.csv"
    mode: "shared"
phases:
  - { name: "p", executor: "constant-vus", vus: 1, duration: "1s" }
scenarios:
  - name: "s"
    steps:
      - get: "/"
"#,
        )
        .unwrap()
        .value,
    )
    .unwrap();
    assert!(
        required_spec_features(&spec)
            .iter()
            .any(|(f, _, _)| *f == "object-store")
    );

    let coord_state = Arc::new(CoordinatorState::new(
        "run-obj-parity",
        Duration::from_millis(100),
        None,
    ));
    let (shutdown_tx, shutdown_rx) = watch::channel(false);
    let (addr, server) = spawn_coordinator_server(
        "127.0.0.1:0".parse().unwrap(),
        Arc::clone(&coord_state),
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
    let (mut client, _) = connect_coordinator_client(&sec).await.unwrap();

    // Slim worker lacking `object_store`.
    let reg_slim = client
        .register_worker(RegisterWorkerRequest {
            worker_id: "worker-no-obj".to_string(),
            join_token: String::new(),
            max_rps_cap: 0,
            max_in_flight_cap: 0,
            client_time_unix_ms: 1,
            features: Some(PbCompiledFeatures {
                protocols: true,
                http3: true,
                telemetry: true,
                scripting: true,
                llm: true,
                m5_spec: true,
                wasm_hooks: true,
                feeder_sharding: true,
                object_store: false,
                ceiling_presence: true,
                per_phase_sharding: true,
            }),
        })
        .await
        .unwrap()
        .into_inner();
    assert!(reg_slim.accepted);

    let err = coord_state
        .check_worker_feature_parity(&spec)
        .await
        .unwrap_err();
    assert!(
        matches!(
            err,
            ClusterError::FeatureParityMismatch { ref worker_id, ref feature, .. }
                if worker_id == "worker-no-obj" && feature == "object-store"
        ),
        "{err}"
    );

    // Late slim worker is also refused after parity is bound with a full worker.
    let coord2 = Arc::new(CoordinatorState::new(
        "run-obj-bind",
        Duration::from_millis(100),
        None,
    ));
    let (tx2, rx2) = watch::channel(false);
    let (addr2, srv2) = spawn_coordinator_server(
        "127.0.0.1:0".parse().unwrap(),
        Arc::clone(&coord2),
        None,
        rx2,
    )
    .await
    .unwrap();
    let (mut c2, _) = connect_coordinator_client(&EndpointSecurityConfig {
        endpoint: format!("http://{addr2}"),
        ..sec
    })
    .await
    .unwrap();
    let reg_full = c2
        .register_worker(RegisterWorkerRequest {
            worker_id: "worker-full".to_string(),
            join_token: String::new(),
            max_rps_cap: 0,
            max_in_flight_cap: 0,
            client_time_unix_ms: 1,
            features: Some(PbCompiledFeatures {
                protocols: true,
                http3: true,
                telemetry: true,
                scripting: true,
                llm: true,
                m5_spec: true,
                wasm_hooks: true,
                feeder_sharding: true,
                object_store: true,
                ceiling_presence: true,
                per_phase_sharding: true,
            }),
        })
        .await
        .unwrap()
        .into_inner();
    assert!(reg_full.accepted);
    coord2.check_and_bind_feature_parity(&spec).await.unwrap();

    let reg_late_slim = c2
        .register_worker(RegisterWorkerRequest {
            worker_id: "worker-late-no-obj".to_string(),
            join_token: String::new(),
            max_rps_cap: 0,
            max_in_flight_cap: 0,
            client_time_unix_ms: 2,
            features: Some(PbCompiledFeatures {
                object_store: false,
                ..Default::default()
            }),
        })
        .await
        .unwrap()
        .into_inner();
    assert!(!reg_late_slim.accepted);
    assert!(
        reg_late_slim.reason.contains("object-store"),
        "{reg_late_slim:?}"
    );

    let _ = shutdown_tx.send(true);
    let _ = server.await;
    let _ = tx2.send(true);
    let _ = srv2.await;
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

    let dir = temp_certs_dir("h1_mtls_rotation");
    let cert_path = dir.join("client.crt");
    let key_path = dir.join("client.key");

    // Generate CA, server cert, and two distinct client certs (with different sizes so
    // FileStamp change detection triggers immediately regardless of filesystem mtime granularity).
    let mut ca_params = rcgen::CertificateParams::default();
    ca_params.is_ca = rcgen::IsCa::Ca(rcgen::BasicConstraints::Unconstrained);
    let ca_key = rcgen::KeyPair::generate().unwrap();
    let ca_cert = ca_params.self_signed(&ca_key).unwrap();
    let ca_pem = ca_cert.pem().into_bytes();

    let srv_params =
        rcgen::CertificateParams::new(vec!["127.0.0.1".to_string(), "localhost".to_string()])
            .unwrap();
    let srv_key = rcgen::KeyPair::generate().unwrap();
    let srv_cert = srv_params.signed_by(&srv_key, &ca_cert, &ca_key).unwrap();

    let cli_a_params = rcgen::CertificateParams::new(vec!["client-a.test".to_string()]).unwrap();
    let cli_a_key = rcgen::KeyPair::generate().unwrap();
    let cli_a_cert = cli_a_params
        .signed_by(&cli_a_key, &ca_cert, &ca_key)
        .unwrap();
    let cli_a_der = cli_a_cert.der().as_ref().to_vec();
    let cli_a_pem = cli_a_cert.pem();
    let cli_a_key_pem = cli_a_key.serialize_pem();

    let cli_b_params = rcgen::CertificateParams::new(vec![
        "client-b-rotated.test".to_string(),
        "extra-san-for-distinct-pem-length.test".to_string(),
    ])
    .unwrap();
    let cli_b_key = rcgen::KeyPair::generate().unwrap();
    let cli_b_cert = cli_b_params
        .signed_by(&cli_b_key, &ca_cert, &ca_key)
        .unwrap();
    let cli_b_der = cli_b_cert.der().as_ref().to_vec();
    let cli_b_pem = cli_b_cert.pem();
    let cli_b_key_pem = cli_b_key.serialize_pem();
    assert_ne!(cli_a_der, cli_b_der);

    std::fs::write(&cert_path, &cli_a_pem).unwrap();
    std::fs::write(&key_path, &cli_a_key_pem).unwrap();

    let mut roots = rustls::RootCertStore::empty();
    roots.add(ca_cert.der().clone()).unwrap();
    let verifier = WebPkiClientVerifier::builder(Arc::new(roots))
        .build()
        .unwrap();
    let srv_key_der = rustls_pki_types::PrivateKeyDer::Pkcs8(
        rustls_pki_types::PrivatePkcs8KeyDer::from(srv_key.serialize_der()),
    );
    let mut tls_cfg = rustls::ServerConfig::builder_with_provider(Arc::new(
        rustls::crypto::ring::default_provider(),
    ))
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
    let dir = temp_certs_dir("h4_web_identity");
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
    assert!(
        sts_seen[0].contains("WebIdentityToken=eyJhbGciOiJSUzI1NiJ9"),
        "{}",
        sts_seen[0]
    );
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
    let ca_cert = ca_params.self_signed(&ca_key).unwrap();

    let mk_client = |cn: &str| {
        let params = rcgen::CertificateParams::new(vec![cn.to_string()]).unwrap();
        let key = rcgen::KeyPair::generate().unwrap();
        let cert = params.signed_by(&key, &ca_cert, &ca_key).unwrap();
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

#[tokio::test]
async fn cross_worker_redacted_error_tails_stream_into_live_event_and_snapshot() {
    use loadbench_cluster::observe::live_event_to_snapshot;
    use loadbench_cluster::pb::{
        ErrorTailEntry as PbErrorTailEntry, MetricsDeltaMsg, RegisterWorkerRequest,
    };

    let coord_state = Arc::new(CoordinatorState::new(
        "run-err-tail",
        Duration::from_millis(100),
        None,
    ));
    coord_state
        .set_env_taint_secrets(vec!["cluster_super_secret_token_42".to_string()])
        .await;

    let (coord_tx, coord_rx) = watch::channel(false);
    let (addr, coord_handle) = spawn_coordinator_server(
        "127.0.0.1:0".parse().unwrap(),
        Arc::clone(&coord_state),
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
    let (mut c1, _) = connect_coordinator_client(&sec).await.unwrap();
    let (mut c2, _) = connect_coordinator_client(&sec).await.unwrap();
    for (c, id) in [(&mut c1, "w-tail-1"), (&mut c2, "w-tail-2")] {
        assert!(
            c.register_worker(RegisterWorkerRequest {
                worker_id: id.to_string(),
                join_token: String::new(),
                max_rps_cap: 0,
                max_in_flight_cap: 0,
                client_time_unix_ms: 1,
                features: None,
            })
            .await
            .unwrap()
            .into_inner()
            .accepted
        );
    }

    let delta_1 = MetricsDeltaMsg {
        worker_id: "w-tail-1".to_string(),
        run_id: "run-err-tail".to_string(),
        bucket_seq: 1,
        elapsed_ms: 100,
        http_reqs: 1,
        http_req_failed: 1,
        recent_errors: vec![PbErrorTailEntry {
            timestamp_unix_ms: 1_001,
            scenario: "checkout".to_string(),
            step: "pay?token=cluster_super_secret_token_42".to_string(),
            status: Some(502),
            error: "gateway rejected cluster_super_secret_token_42".to_string(),
            worker_id: String::new(),
        }],
        ..Default::default()
    };
    let delta_2 = MetricsDeltaMsg {
        worker_id: "w-tail-2".to_string(),
        run_id: "run-err-tail".to_string(),
        bucket_seq: 1,
        elapsed_ms: 120,
        http_reqs: 1,
        http_req_failed: 1,
        recent_errors: vec![PbErrorTailEntry {
            timestamp_unix_ms: 1_002,
            scenario: "browse".to_string(),
            step: "list".to_string(),
            status: Some(503),
            error: "upstream busy".to_string(),
            worker_id: "w-tail-2".to_string(),
        }],
        ..Default::default()
    };

    c1.stream_metrics(tokio_stream::iter(vec![delta_1]))
        .await
        .unwrap();
    c2.stream_metrics(tokio_stream::iter(vec![delta_2]))
        .await
        .unwrap();

    let ev = coord_state.live_event().await;
    assert_eq!(ev.recent_errors.len(), 2);
    assert_eq!(ev.recent_errors[0].worker_id, "w-tail-1");
    assert!(
        !ev.recent_errors[0]
            .step
            .contains("cluster_super_secret_token_42")
    );
    assert!(ev.recent_errors[0].step.contains("[REDACTED]"));
    assert!(
        !ev.recent_errors[0]
            .error
            .contains("cluster_super_secret_token_42")
    );
    assert!(ev.recent_errors[0].error.contains("[REDACTED]"));
    assert_eq!(ev.recent_errors[1].worker_id, "w-tail-2");
    assert_eq!(ev.recent_errors[1].error, "upstream busy");

    let snap = live_event_to_snapshot(&ev);
    assert_eq!(snap.recent_errors.len(), 2);
    assert_eq!(snap.recent_errors[0].status, Some(502));
    assert!(snap.recent_errors[0].error.contains("[REDACTED]"));
    assert!(
        !snap.recent_errors[0]
            .error
            .contains("cluster_super_secret_token_42")
    );
    assert_eq!(snap.recent_errors[1].status, Some(503));
    assert_eq!(snap.recent_errors[1].error, "upstream busy");

    drop((c1, c2));
    let _ = coord_tx.send(true);
    let _ = coord_handle.await;
}

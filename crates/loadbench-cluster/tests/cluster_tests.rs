use std::sync::Arc;
use std::sync::atomic::Ordering;
use std::time::Duration;

use loadbench_cluster::certs::write_cluster_certs;
use loadbench_cluster::grpc::{
    CoordinatorState, CoordinatorTlsConfig, WorkerRuntimeState, connect_coordinator_client,
    run_worker_session, spawn_coordinator_server,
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
        })
        .await;
    assert_eq!(delivered, 1);

    for _ in 0..40 {
        if runtime_state.effective_rate_per_sec.load(Ordering::SeqCst) > 0 {
            break;
        }
        tokio::time::sleep(Duration::from_millis(15)).await;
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
    let (mut ctrl_client, _) = connect_coordinator_client(&good_worker_sec)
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

    for _ in 0..40 {
        if runtime_state.effective_rate_per_sec.load(Ordering::SeqCst) == 25 {
            break;
        }
        tokio::time::sleep(Duration::from_millis(15)).await;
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
        &["worker-1".to_string()],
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
        &["worker-1".to_string()],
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

    let mut h1 = new_u32_shard().unwrap();
    h1.record(1_500).unwrap();
    h1.record(2_500).unwrap();
    let enc1 = encode_histogram_v2_deflate(&h1).unwrap();

    let mut h2 = new_u32_shard().unwrap();
    h2.record(3_500).unwrap();
    let enc2 = encode_histogram_v2_deflate(&h2).unwrap();

    let deltas = vec![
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
        },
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
        },
    ];

    let ack = client
        .stream_metrics(tokio_stream::iter(deltas))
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

//! Multi-worker sharding, RTT start synchronization, dynamic scaling, rebalancing, and metrics dedup tests.

use crate::common;

use std::sync::Arc;
use std::sync::atomic::Ordering;
use std::time::{Duration, Instant};

use loadbench_cluster::certs::write_cluster_certs;
use loadbench_cluster::coordinator::{ClusterWorkload, CoordinatorClusterPlanner};
use loadbench_cluster::grpc::{
    CoordinatorState, CoordinatorTlsConfig, WorkerRuntimeState, connect_coordinator_client,
    run_worker_session, spawn_coordinator_server,
};
use loadbench_cluster::pb::StartRunCommand;
use loadbench_cluster::{EndpointSecurityConfig, WorkerPolicyCeiling};
use loadbench_core::safety::OperatorCliOverrides;
use tokio::sync::watch;

#[tokio::test]
async fn multi_worker_sharding_rtt_start_scale_and_rebalance() {
    use loadbench_cluster::coordinator::{OnWorkerDrop, WorkerDropAction};

    loadbench_core::transport::install_rustls_ring_provider();

    let dir = common::temp_certs_dir("multi_worker_rebalance");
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
            feeder_bundles: Vec::new(),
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

fn abort_planner(error_rate: f64, min_samples: u64) -> CoordinatorClusterPlanner {
    let mut planner = CoordinatorClusterPlanner::new(
        ClusterWorkload::default(),
        loadbench_cluster::coordinator::OnWorkerDrop::Continue,
    );
    planner.set_abort_on(loadbench_core::thresholds::AbortOnEvaluator::new(
        error_rate,
        Duration::from_secs(10),
        min_samples,
    ));
    planner
}

#[test]
fn global_abort_on_counts_mixed_batch_totals() {
    let mut planner = abort_planner(0.20, 10);
    let decision = planner
        .evaluate_global_abort_on(Instant::now(), 10, 3)
        .expect("abort_on configured");

    assert!(decision.tripped);
    assert_eq!(decision.sample_count, 10);
    assert_eq!(decision.error_count, 3);
    assert!((decision.error_rate - 0.30).abs() < 1e-9);
    assert!(planner.is_aborted());
    assert!(
        planner
            .abort_reason()
            .is_some_and(|reason| reason.contains("global abort_on tripped"))
    );
}

#[test]
fn global_abort_on_exact_threshold_batch_does_not_trip() {
    let mut planner = abort_planner(0.25, 4);
    let decision = planner
        .evaluate_global_abort_on(Instant::now(), 4, 1)
        .expect("abort_on configured");

    assert!(!decision.tripped);
    assert_eq!(decision.sample_count, 4);
    assert_eq!(decision.error_count, 1);
    assert!((decision.error_rate - 0.25).abs() < 1e-9);
    assert!(!planner.is_aborted());
}

#[test]
fn global_abort_on_clamps_failed_count_to_batch_total() {
    let mut planner = abort_planner(0.20, 3);
    let decision = planner
        .evaluate_global_abort_on(Instant::now(), 3, 99)
        .expect("abort_on configured");

    assert!(decision.tripped);
    assert_eq!(decision.sample_count, 3);
    assert_eq!(decision.error_count, 3);
    assert!((decision.error_rate - 1.0).abs() < f64::EPSILON);
}

#[test]
fn global_abort_on_evaluates_metrics_batch_atomically() {
    let mut planner = abort_planner(0.25, 4);
    let decision = planner
        .evaluate_global_abort_on(Instant::now(), 16, 4)
        .expect("abort_on configured");

    assert_eq!(decision.sample_count, 16);
    assert_eq!(decision.error_count, 4);
    assert!((decision.error_rate - 0.25).abs() < 1e-9);
    assert!(!decision.tripped);
    assert!(!planner.is_aborted());
}

#[tokio::test]
async fn multi_worker_stream_metrics_dedup_and_global_abort_on() {
    use loadbench_cluster::merge::encode_histogram_v2_deflate;
    use loadbench_cluster::pb::MetricsDeltaMsg;
    use loadbench_core::metrics::histogram::new_u32_shard;
    use loadbench_core::thresholds::AbortOnEvaluator;

    loadbench_core::transport::install_rustls_ring_provider();

    let dir = common::temp_certs_dir("multi_worker_merge_abort");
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
            feeder_bundles: Vec::new(),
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

#[tokio::test]
async fn on_worker_drop_rebalance_with_connections_sharding_redistributes_zero_connection_worker() {
    use loadbench_cluster::coordinator::{OnWorkerDrop, WorkerDropAction};

    loadbench_core::transport::install_rustls_ring_provider();

    let dir = common::temp_certs_dir("rebalance_conns");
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
            feeder_bundles: Vec::new(),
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

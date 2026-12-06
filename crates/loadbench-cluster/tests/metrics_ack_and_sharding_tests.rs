//! End-to-end tests for #232 (final MetricsAck before worker completion & coordinator
//! shutdown flush) and #235 (deterministic per-phase coordinator sharding + zero-work phase
//! timeline sleep).

use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::{Duration, Instant};

use loadbench_cluster::WorkerPolicyCeiling;
use loadbench_cluster::data_sync::prepare_worker_spec;
use loadbench_cluster::grpc::{
    CoordinatorState, WorkerRuntimeState, run_worker_session, spawn_coordinator_server,
};
use loadbench_cluster::pb::StartRunCommand;
use loadbench_core::config::{EnvOptions, ProcessEnv, validate_str_with_env};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;
use tokio::sync::watch;

async fn spawn_counting_http_server() -> (std::net::SocketAddr, Arc<AtomicUsize>) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let hits = Arc::new(AtomicUsize::new(0));
    let hits_srv = Arc::clone(&hits);
    tokio::spawn(async move {
        loop {
            let Ok((mut stream, _)) = listener.accept().await else {
                break;
            };
            let hits = Arc::clone(&hits_srv);
            tokio::spawn(async move {
                let mut buf = [0u8; 1024];
                let _ = stream.read(&mut buf).await;
                hits.fetch_add(1, Ordering::SeqCst);
                let resp = "HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok";
                let _ = stream.write_all(resp.as_bytes()).await;
            });
        }
    });
    (addr, hits)
}

fn plaintext_sec(addr: std::net::SocketAddr) -> loadbench_cluster::EndpointSecurityConfig {
    loadbench_cluster::EndpointSecurityConfig {
        endpoint: format!("http://{addr}"),
        allow_insecure_http: true,
        token: None,
        ca_cert_pem: None,
        client_cert_pem: None,
        client_key_pem: None,
        ca_pin_sha256: None,
    }
}

#[tokio::test]
async fn multi_worker_coordinator_flushes_metrics_ack_before_shutdown_and_synchronizes_zero_work_phase()
 {
    let (target_addr, hits) = spawn_counting_http_server().await;
    let yaml = format!(
        r#"
version: "1"
kind: "http"
target: "http://{target_addr}"
phases:
  - name: "p1-single-vu"
    executor: "constant-vus"
    vus: 1
    duration: "150ms"
  - name: "p2-both-vus"
    executor: "constant-vus"
    vus: 2
    duration: "100ms"
scenarios:
  - name: "s1"
    steps:
      - get: "/"
"#
    );
    let spec = validate_str_with_env(&yaml, &ProcessEnv, EnvOptions::default())
        .unwrap()
        .spec
        .unwrap();
    let target_url = spec.target.clone();
    let worker_spec = prepare_worker_spec(&spec).unwrap();
    let spec_yaml = serde_json::to_string(&worker_spec).unwrap();

    let state = Arc::new(CoordinatorState::new(
        "run-m1-e2e",
        Duration::from_secs(5),
        None,
    ));
    let (shutdown_tx, shutdown_rx) = watch::channel(false);
    let (coord_addr, server_handle) = spawn_coordinator_server(
        "127.0.0.1:0".parse().unwrap(),
        Arc::clone(&state),
        None,
        shutdown_rx,
    )
    .await
    .unwrap();

    let sec = plaintext_sec(coord_addr);
    let (w1_shut_tx, w1_shut_rx) = watch::channel(false);
    let (w2_shut_tx, w2_shut_rx) = watch::channel(false);
    let w1_state = Arc::new(WorkerRuntimeState::new("w1"));
    let w2_state = Arc::new(WorkerRuntimeState::new("w2"));

    let ceiling = WorkerPolicyCeiling::from_file_and_overrides(
        None,
        &loadbench_core::safety::OperatorCliOverrides {
            allow_loopback: Some(true),
            ..Default::default()
        },
    )
    .unwrap();
    let w1_handle = tokio::spawn({
        let sec = sec.clone();
        let w1_state = Arc::clone(&w1_state);
        let ceiling = ceiling.clone();
        async move { run_worker_session(&sec, "w1".to_string(), ceiling, w1_state, w1_shut_rx).await }
    });
    let w2_handle = tokio::spawn({
        let sec = sec.clone();
        let w2_state = Arc::clone(&w2_state);
        async move { run_worker_session(&sec, "w2".to_string(), ceiling, w2_state, w2_shut_rx).await }
    });

    // Wait for both workers to subscribe on ControlStream.
    let wait_start = Instant::now();
    while state.connected_control_count().await < 2 {
        assert!(
            wait_start.elapsed() < Duration::from_secs(5),
            "workers failed to subscribe in time"
        );
        tokio::time::sleep(Duration::from_millis(10)).await;
    }

    let run_start = Instant::now();
    let (delivered, _schedule) = state
        .try_broadcast_start_run_scheduled(StartRunCommand {
            run_id: "run-m1-e2e".to_string(),
            target_url,
            rate_per_sec: 0,
            vus: 2,
            max_in_flight: 0,
            max_rps: 0,
            max_in_flight_limit: None,
            max_rps_limit: None,
            duration_ms: 250,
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
        })
        .await
        .unwrap();
    assert_eq!(delivered, 2);

    let deadline = Instant::now() + Duration::from_secs(10);
    while !state.all_workers_finished().await {
        assert!(
            Instant::now() < deadline,
            "timed out waiting for all_workers_finished"
        );
        tokio::time::sleep(Duration::from_millis(10)).await;
    }

    // Signal workers to exit their session loop cleanly, then drain and shut down coordinator.
    let _ = w1_shut_tx.send(true);
    let _ = w2_shut_tx.send(true);
    let w1_res = tokio::time::timeout(Duration::from_secs(5), w1_handle)
        .await
        .expect("w1 exit timeout")
        .unwrap();
    let w2_res = tokio::time::timeout(Duration::from_secs(5), w2_handle)
        .await
        .expect("w2 exit timeout")
        .unwrap();
    state
        .wait_for_control_drain(Duration::from_millis(500))
        .await;
    let _ = shutdown_tx.send(true);
    let _ = tokio::time::timeout(Duration::from_secs(2), server_handle).await;
    assert!(w1_res.is_ok(), "worker 1 failed: {w1_res:?}");
    assert!(w2_res.is_ok(), "worker 2 failed: {w2_res:?}");
    assert!(
        w1_state.run_completed.load(Ordering::SeqCst),
        "worker 1 must record run_completed after MetricsAck"
    );
    assert!(
        w2_state.run_completed.load(Ordering::SeqCst),
        "worker 2 must record run_completed after MetricsAck"
    );
    assert!(
        hits.load(Ordering::SeqCst) > 0,
        "expected HTTP requests from multi-phase cluster run"
    );
    assert!(
        run_start.elapsed() >= Duration::from_millis(200),
        "expected synchronized multi-phase run to last at least ~250ms, took {:?}",
        run_start.elapsed()
    );
}

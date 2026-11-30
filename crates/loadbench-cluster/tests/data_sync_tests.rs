use std::collections::BTreeMap;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::Duration;

use loadbench_cluster::data_sync::{
    CoordinatorLifecycleOrchestrator, DEFAULT_MAX_BUNDLE_BYTES, FeederBundle,
    MAX_FEEDER_CHUNK_BYTES, UniqueBatchLeaser,
};
use loadbench_cluster::grpc::{
    CoordinatorState, WorkerRuntimeState, connect_coordinator_client, fetch_feeder_bundle,
    run_worker_session, spawn_coordinator_server,
};
use loadbench_cluster::pb::{AckUniqueBatchRequest, LeaseUniqueBatchRequest, StartRunCommand};
use loadbench_cluster::{EndpointSecurityConfig, WorkerPolicyCeiling};
use loadbench_core::config::{AuthConfig, ExtractConfig, StepConfig};
use loadbench_core::engine::lifecycle::ShutdownSignal;
use loadbench_core::safety::{OperatorCliOverrides, Redactor, SsrfPolicy};
use loadbench_core::transport::{
    DnsMode, DnsResolver, ShutdownController, TransportConfig, TransportPool,
};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;
use tokio::sync::watch;

async fn spawn_mock_auth_server() -> (String, Arc<AtomicUsize>, Arc<AtomicUsize>, Arc<AtomicUsize>)
{
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let setup_calls = Arc::new(AtomicUsize::new(0));
    let auth_calls = Arc::new(AtomicUsize::new(0));
    let teardown_calls = Arc::new(AtomicUsize::new(0));

    let s_cnt = Arc::clone(&setup_calls);
    let a_cnt = Arc::clone(&auth_calls);
    let t_cnt = Arc::clone(&teardown_calls);

    tokio::spawn(async move {
        loop {
            let Ok((mut stream, _)) = listener.accept().await else {
                break;
            };
            let s_cnt = Arc::clone(&s_cnt);
            let a_cnt = Arc::clone(&a_cnt);
            let t_cnt = Arc::clone(&t_cnt);
            tokio::spawn(async move {
                let mut buf = [0u8; 2048];
                let n = stream.read(&mut buf).await.unwrap_or(0);
                let req = String::from_utf8_lossy(&buf[..n]);
                let body = if req.contains("POST /setup") {
                    s_cnt.fetch_add(1, Ordering::SeqCst);
                    r#"{"session_secret":"setup_secret_12345"}"#.to_string()
                } else if req.contains("POST /auth") {
                    let count = a_cnt.fetch_add(1, Ordering::SeqCst) + 1;
                    format!(r#"{{"auth_token":"auth_token_round_{count}"}}"#)
                } else if req.contains("POST /teardown") {
                    t_cnt.fetch_add(1, Ordering::SeqCst);
                    r#"{"ok":true}"#.to_string()
                } else {
                    r#"{"ok":false}"#.to_string()
                };
                let resp = format!(
                    "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                    body.len(),
                    body
                );
                let _ = stream.write_all(resp.as_bytes()).await;
            });
        }
    });

    (
        format!("http://{addr}"),
        setup_calls,
        auth_calls,
        teardown_calls,
    )
}

fn make_step(name: &str, path: &str, extract_var: &str) -> StepConfig {
    let mut extract = BTreeMap::new();
    extract.insert(
        extract_var.to_string(),
        ExtractConfig {
            path: format!("$.{extract_var}"),
            secret: true,
        },
    );
    StepConfig {
        name: Some(name.to_string()),
        get: None,
        post: Some(path.to_string()),
        put: None,
        delete: None,
        patch: None,
        head: None,
        headers: BTreeMap::new(),
        body: None,
        json: None,
        extract,
        checks: Vec::new(),
        think_time: None,
        ..Default::default()
    }
}

#[tokio::test]
async fn coordinator_setup_auth_teardown_and_secret_set_propagate_to_workers() {
    let (target_base, setup_calls, auth_calls, teardown_calls) = spawn_mock_auth_server().await;

    let coord_state = Arc::new(CoordinatorState::new(
        "run-s6-3a-auth",
        Duration::from_millis(200),
        Some("join-secret".to_string()),
    ));
    let (shutdown_tx, shutdown_rx) = watch::channel(false);
    let (bound_addr, server_handle) = spawn_coordinator_server(
        "127.0.0.1:0".parse().unwrap(),
        Arc::clone(&coord_state),
        None,
        shutdown_rx,
    )
    .await
    .unwrap();

    let sec = EndpointSecurityConfig {
        endpoint: format!("http://{bound_addr}"),
        token: Some("join-secret".to_string()),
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

    let (w_stop_tx, w_stop_rx) = watch::channel(false);
    let w1_state = Arc::new(WorkerRuntimeState::new("worker-1"));
    let w2_state = Arc::new(WorkerRuntimeState::new("worker-2"));

    let sec1 = sec.clone();
    let ceiling1 = ceiling.clone();
    let w1_state_task = Arc::clone(&w1_state);
    let w1_rx = w_stop_rx.clone();
    let w1_handle = tokio::spawn(async move {
        run_worker_session(
            &sec1,
            "worker-1".to_string(),
            ceiling1,
            w1_state_task,
            w1_rx,
        )
        .await
    });
    let sec2 = sec;
    let w2_state_task = Arc::clone(&w2_state);
    let w2_handle = tokio::spawn(async move {
        run_worker_session(
            &sec2,
            "worker-2".to_string(),
            ceiling,
            w2_state_task,
            w_stop_rx,
        )
        .await
    });

    tokio::time::timeout(Duration::from_secs(3), async {
        while coord_state.connected_control_count().await < 2 {
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
    })
    .await
    .expect("workers connect to control stream");

    let shutdown_ctrl = ShutdownController::new();
    let dns = Arc::new(DnsResolver::with_static_records(
        DnsMode::Cache,
        std::collections::HashMap::new(),
    ));
    let pool = Arc::new(
        TransportPool::new(TransportConfig::default(), dns, Arc::clone(&shutdown_ctrl)).unwrap(),
    );
    let ssrf = SsrfPolicy {
        allow_loopback: Some(Vec::new()),
        ..Default::default()
    };
    let orchestrator =
        CoordinatorLifecycleOrchestrator::new(target_base, pool, Some(ssrf), Redactor::new());

    let setup_steps = vec![make_step("setup", "/setup", "session_secret")];
    let initial_set = orchestrator.run_setup_once(&setup_steps).await.unwrap();
    coord_state.broadcast_secret_set(initial_set).await;

    let auth_cfg = AuthConfig {
        refresh_interval: "80ms".to_string(),
        step: make_step("auth", "/auth", "auth_token"),
    };
    let rt_handle = tokio::runtime::Handle::current();
    let coord_for_cb = Arc::clone(&coord_state);
    let auth_handle = orchestrator
        .start_auth_refresh(&auth_cfg, move |secret_set| {
            let coord = Arc::clone(&coord_for_cb);
            rt_handle.spawn(async move {
                coord.broadcast_secret_set(secret_set).await;
            });
        })
        .await
        .unwrap();

    // Wait for at least one auth refresh tick beyond the initial auth call.
    tokio::time::timeout(Duration::from_secs(3), async {
        loop {
            let w1_has_token = w1_state
                .secret_store
                .current_taints()
                .contains("auth_token_round_2");
            let w2_has_token = w2_state
                .secret_store
                .current_taints()
                .contains("auth_token_round_2");
            if w1_has_token && w2_has_token {
                break;
            }
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
    })
    .await
    .expect("workers receive refreshed auth token in arc-swap taint set");

    assert_eq!(setup_calls.load(Ordering::SeqCst), 1);
    assert!(auth_calls.load(Ordering::SeqCst) >= 2);
    assert!(
        w1_state
            .secret_store
            .redactor()
            .is_globally_tainted("setup_secret_12345")
    );
    assert!(
        w2_state
            .secret_store
            .redactor()
            .is_globally_tainted("auth_token_round_2")
    );

    // Broadcast StartRun and verify disjoint global_vu_offset values across workers.
    coord_state
        .broadcast_start_run(StartRunCommand {
            run_id: "run-s6-3a-auth".to_string(),
            target_url: "http://127.0.0.1:8080".to_string(),
            rate_per_sec: 100,
            vus: 10,
            max_in_flight: 10,
            max_rps: 100,
            duration_ms: 1000,
            start_at_unix_ms: 0,
            global_vu_offset: 0,
        })
        .await;

    tokio::time::timeout(Duration::from_secs(2), async {
        while w1_state.effective_vus.load(Ordering::SeqCst) == 0
            || w2_state.effective_vus.load(Ordering::SeqCst) == 0
        {
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    })
    .await
    .unwrap();

    assert_eq!(w1_state.global_vu_offset.load(Ordering::SeqCst), 0);
    assert_eq!(w2_state.global_vu_offset.load(Ordering::SeqCst), 5);

    auth_handle.stop().await;
    let teardown_steps = vec![make_step("teardown", "/teardown", "ok")];
    let signal = ShutdownSignal::new(Arc::clone(&shutdown_ctrl), shutdown_ctrl);
    let report = orchestrator
        .run_teardown_once(&teardown_steps, Duration::from_secs(2), &signal)
        .await;
    assert_eq!(report.succeeded_steps, 1);
    assert_eq!(teardown_calls.load(Ordering::SeqCst), 1);

    let _ = w_stop_tx.send(true);
    let _ = w1_handle.await;
    let _ = w2_handle.await;
    let _ = shutdown_tx.send(true);
    let _ = server_handle.await;
}

#[tokio::test]
async fn grpc_feeder_bundle_streaming_and_unique_batch_leasing_work_end_to_end() {
    let coord_state = Arc::new(CoordinatorState::new(
        "run-s6-3a-bundle",
        Duration::from_millis(200),
        None,
    ));

    let payload: Vec<u8> = (0..(2 * MAX_FEEDER_CHUNK_BYTES + 42_000))
        .map(|i| (i % 253) as u8)
        .collect();
    let bundle = FeederBundle::from_bytes(
        "accounts",
        "accounts.csv",
        &payload,
        DEFAULT_MAX_BUNDLE_BYTES,
        false,
    )
    .unwrap();
    coord_state.register_feeder_bundle(bundle).await;

    let leaser = UniqueBatchLeaser::new("accounts", 15, 5, Duration::from_secs(30));
    coord_state.register_unique_leaser(leaser, "accounts").await;

    let (shutdown_tx, shutdown_rx) = watch::channel(false);
    let (bound_addr, server_handle) = spawn_coordinator_server(
        "127.0.0.1:0".parse().unwrap(),
        Arc::clone(&coord_state),
        None,
        shutdown_rx,
    )
    .await
    .unwrap();

    let sec = EndpointSecurityConfig {
        endpoint: format!("http://{bound_addr}"),
        token: None,
        allow_insecure_http: true,
        ca_cert_pem: None,
        client_cert_pem: None,
        client_key_pem: None,
        ca_pin_sha256: None,
    };
    let (mut client, _) = connect_coordinator_client(&sec).await.unwrap();

    let downloaded = fetch_feeder_bundle(&mut client, "w1", "run-s6-3a-bundle", "accounts")
        .await
        .unwrap();
    assert_eq!(downloaded, payload);

    // Worker 1 leases [0, 5) and [5, 10), acks 2 rows of [0, 5), then drops.
    let l1 = client
        .lease_unique_batch(LeaseUniqueBatchRequest {
            worker_id: "w1".to_string(),
            run_id: "run-s6-3a-bundle".to_string(),
            feeder_name: "accounts".to_string(),
            requested_rows: 5,
        })
        .await
        .unwrap()
        .into_inner();
    assert!(l1.granted);
    assert_eq!((l1.start_row, l1.end_row), (0, 5));

    let l2 = client
        .lease_unique_batch(LeaseUniqueBatchRequest {
            worker_id: "w1".to_string(),
            run_id: "run-s6-3a-bundle".to_string(),
            feeder_name: "accounts".to_string(),
            requested_rows: 5,
        })
        .await
        .unwrap()
        .into_inner();
    assert_eq!((l2.start_row, l2.end_row), (5, 10));

    let ack = client
        .ack_unique_batch(AckUniqueBatchRequest {
            worker_id: "w1".to_string(),
            run_id: "run-s6-3a-bundle".to_string(),
            feeder_name: "accounts".to_string(),
            lease_id: l1.lease_id,
            consumed_rows: 2,
            completed: false,
        })
        .await
        .unwrap()
        .into_inner();
    assert!(ack.ok);

    // Simulate worker-1 drop: in-flight [2, 5) is quarantined, unstarted [5, 10) is re-leased to w2.
    coord_state.handle_worker_drop("w1").await;

    let w2_first = client
        .lease_unique_batch(LeaseUniqueBatchRequest {
            worker_id: "w2".to_string(),
            run_id: "run-s6-3a-bundle".to_string(),
            feeder_name: "accounts".to_string(),
            requested_rows: 5,
        })
        .await
        .unwrap()
        .into_inner();
    assert_eq!((w2_first.start_row, w2_first.end_row), (5, 10));

    let w2_second = client
        .lease_unique_batch(LeaseUniqueBatchRequest {
            worker_id: "w2".to_string(),
            run_id: "run-s6-3a-bundle".to_string(),
            feeder_name: "accounts".to_string(),
            requested_rows: 5,
        })
        .await
        .unwrap()
        .into_inner();
    assert_eq!((w2_second.start_row, w2_second.end_row), (10, 15));

    let _ = shutdown_tx.send(true);
    let _ = server_handle.await;
}

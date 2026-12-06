//! End-to-end cluster tests for issue #229: preserving zero (`Some(0)`) vs absent (`None`)
//! `max_rps` and `max_in_flight` ceilings across coordinator and worker, and failing closed
//! when older workers (`ceiling_presence: false`) join a run with an active ceiling.

use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::Duration;

use loadbench_cluster::ClusterError;
use loadbench_cluster::WorkerPolicyCeiling;
use loadbench_cluster::data_sync::prepare_worker_spec;
use loadbench_cluster::grpc::{
    CoordinatorState, WorkerRuntimeState, connect_coordinator_client, run_worker_session,
    spawn_coordinator_server,
};
use loadbench_cluster::pb::{
    CompiledFeatures as PbCompiledFeatures, ControlSubscribeRequest, RegisterWorkerRequest,
    StartRunCommand, control_command,
};
use loadbench_core::config::{EnvOptions, ProcessEnv, validate_str_with_env};
use loadbench_core::safety::{OperatorCliOverrides, OperatorPolicy};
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

fn build_plain_http_spec_json(
    target_addr: std::net::SocketAddr,
    vus: u64,
    duration: &str,
) -> (String, String) {
    let yaml = format!(
        r#"
version: "1"
kind: "http"
target: "http://{target_addr}"
phases:
  - name: "p1"
    executor: "constant-vus"
    vus: {vus}
    duration: "{duration}"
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
    let target = spec.target.clone();
    let worker_spec = prepare_worker_spec(&spec).unwrap();
    let spec_yaml = serde_json::to_string(&worker_spec).unwrap();
    (target, spec_yaml)
}

fn plaintext_sec(addr: std::net::SocketAddr) -> loadbench_cluster::EndpointSecurityConfig {
    loadbench_cluster::EndpointSecurityConfig {
        endpoint: format!("http://{addr}"),
        token: None,
        allow_insecure_http: true,
        ca_cert_pem: None,
        client_cert_pem: None,
        client_key_pem: None,
        ca_pin_sha256: None,
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn e2e_coordinator_zero_ceilings_preserve_some_zero_on_workers_and_block_requests() {
    let (target_addr, hits) = spawn_counting_http_server().await;
    let (target_url, spec_yaml) = build_plain_http_spec_json(target_addr, 2, "250ms");

    // Case A: coordinator sends Some(0) for both max_in_flight_limit and max_rps_limit while
    // spec has no ceilings and workers have no local policy ceiling.
    let coord_state = Arc::new(CoordinatorState::new(
        "run-zero-both",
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
    let sec = plaintext_sec(coord_addr);
    let ceiling = WorkerPolicyCeiling::from_file_and_overrides(
        None,
        &OperatorCliOverrides {
            allow_loopback: Some(true),
            ..Default::default()
        },
    )
    .unwrap();

    let mut worker_states = Vec::new();
    let mut worker_handles = Vec::new();
    for id in ["w1", "w2"] {
        let s = sec.clone();
        let c = ceiling.clone();
        let st = Arc::new(WorkerRuntimeState::new(id));
        let (_tx, rx) = watch::channel(false);
        worker_states.push(Arc::clone(&st));
        worker_handles.push(tokio::spawn(async move {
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

    let (delivered, _sched) = coord_state
        .try_broadcast_start_run_scheduled(StartRunCommand {
            run_id: "run-zero-both".to_string(),
            target_url: target_url.clone(),
            rate_per_sec: 0,
            vus: 2,
            max_in_flight: 0,
            max_rps: 0,
            max_in_flight_limit: Some(0),
            max_rps_limit: Some(0),
            duration_ms: 250,
            spec_yaml: spec_yaml.clone(),
            ..StartRunCommand::default()
        })
        .await
        .unwrap();
    assert_eq!(delivered, 2);

    tokio::time::timeout(Duration::from_secs(5), async {
        while !coord_state.all_workers_finished().await {
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
    })
    .await
    .unwrap();

    assert_eq!(hits.load(Ordering::SeqCst), 0);
    assert_eq!(coord_state.total_http_reqs(), 0);
    for st in &worker_states {
        assert_eq!(st.effective_max_in_flight.load(Ordering::SeqCst), 0);
        assert_eq!(st.effective_max_rps.load(Ordering::SeqCst), 0);
    }

    let _ = coord_state.broadcast_stop("run-zero-both", "done").await;
    for h in worker_handles {
        let _ = tokio::time::timeout(Duration::from_secs(2), h).await;
    }
    let _ = coord_tx.send(true);
    let _ = coord_handle.await;

    // Case B: coordinator sends max_rps_limit = Some(0) with max_in_flight_limit = None.
    // Phases run, and MaxRpsLimiter::new(Some(0)) on workers must shed every request.
    let coord_state_rps = Arc::new(CoordinatorState::new(
        "run-zero-rps",
        Duration::from_millis(100),
        None,
    ));
    let (coord_tx2, coord_rx2) = watch::channel(false);
    let (coord_addr2, coord_handle2) = spawn_coordinator_server(
        "127.0.0.1:0".parse().unwrap(),
        Arc::clone(&coord_state_rps),
        None,
        coord_rx2,
    )
    .await
    .unwrap();
    let sec2 = plaintext_sec(coord_addr2);

    let mut worker_handles2 = Vec::new();
    for id in ["w1", "w2"] {
        let s = sec2.clone();
        let c = ceiling.clone();
        let st = Arc::new(WorkerRuntimeState::new(id));
        let (_tx, rx) = watch::channel(false);
        worker_handles2.push(tokio::spawn(async move {
            run_worker_session(&s, id.to_string(), c, st, rx).await
        }));
    }

    tokio::time::timeout(Duration::from_secs(3), async {
        while coord_state_rps.connected_control_count().await < 2 {
            tokio::time::sleep(Duration::from_millis(15)).await;
        }
    })
    .await
    .unwrap();

    let (delivered2, _) = coord_state_rps
        .try_broadcast_start_run_scheduled(StartRunCommand {
            run_id: "run-zero-rps".to_string(),
            target_url,
            rate_per_sec: 0,
            vus: 2,
            max_in_flight: 0,
            max_rps: 0,
            max_in_flight_limit: None,
            max_rps_limit: Some(0),
            duration_ms: 200,
            spec_yaml,
            ..StartRunCommand::default()
        })
        .await
        .unwrap();
    assert_eq!(delivered2, 2);

    tokio::time::timeout(Duration::from_secs(5), async {
        while !coord_state_rps.all_workers_finished().await {
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
    })
    .await
    .unwrap();

    assert_eq!(hits.load(Ordering::SeqCst), 0);
    assert_eq!(coord_state_rps.total_http_reqs(), 0);
    let throttled = coord_state_rps
        .with_merger(|m| m.total_policy_throttled())
        .await;
    assert!(
        throttled > 0,
        "expected MaxRpsLimiter(Some(0)) to shed requests, got throttled={throttled}"
    );

    let _ = coord_state_rps.broadcast_stop("run-zero-rps", "done").await;
    for h in worker_handles2 {
        let _ = tokio::time::timeout(Duration::from_secs(2), h).await;
    }
    let _ = coord_tx2.send(true);
    let _ = coord_handle2.await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn e2e_sub_worker_ceilings_conserve_sum_and_zero_remainder_worker_enforces_zero() {
    // Part 1: Inspect sharded StartRunCommand payloads for max_in_flight = Some(1), max_rps = Some(1)
    // across 2 workers, verifying exact sum conservation and explicit Some(0) on w2.
    let coord_wire = Arc::new(CoordinatorState::new(
        "run-sub-wire",
        Duration::from_millis(100),
        None,
    ));
    let (wire_tx, wire_rx) = watch::channel(false);
    let (wire_addr, wire_handle) = spawn_coordinator_server(
        "127.0.0.1:0".parse().unwrap(),
        Arc::clone(&coord_wire),
        None,
        wire_rx,
    )
    .await
    .unwrap();
    let (mut client, _) = connect_coordinator_client(&plaintext_sec(wire_addr))
        .await
        .unwrap();
    let mut streams = Vec::new();
    for id in ["w1", "w2"] {
        let reg = client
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
            .unwrap()
            .into_inner();
        assert!(reg.accepted);
        streams.push(
            client
                .control_stream(ControlSubscribeRequest {
                    worker_id: id.to_string(),
                    join_token: String::new(),
                })
                .await
                .unwrap()
                .into_inner(),
        );
    }

    let (delivered, _) = coord_wire
        .try_broadcast_start_run_scheduled(StartRunCommand {
            run_id: "run-sub-wire".to_string(),
            target_url: "http://127.0.0.1:8080".to_string(),
            rate_per_sec: 0,
            vus: 4,
            max_in_flight: 1,
            max_rps: 1,
            max_in_flight_limit: Some(1),
            max_rps_limit: Some(1),
            duration_ms: 500,
            ..StartRunCommand::default()
        })
        .await
        .unwrap();
    assert_eq!(delivered, 2);

    let mut received = Vec::new();
    for stream in &mut streams {
        let msg = tokio::time::timeout(Duration::from_secs(2), stream.message())
            .await
            .unwrap()
            .unwrap()
            .unwrap();
        match msg.payload {
            Some(control_command::Payload::StartRun(cmd)) => received.push(cmd),
            other => panic!("expected StartRun, got {other:?}"),
        }
    }
    assert_eq!(received[0].max_in_flight_limit, Some(1));
    assert_eq!(received[0].max_rps_limit, Some(1));
    assert_eq!(received[1].max_in_flight_limit, Some(0));
    assert_eq!(received[1].max_rps_limit, Some(0));
    assert_eq!(
        received
            .iter()
            .map(|c| c.max_in_flight_limit.unwrap())
            .sum::<u64>(),
        1
    );
    assert_eq!(
        received
            .iter()
            .map(|c| c.max_rps_limit.unwrap())
            .sum::<u64>(),
        1
    );
    drop(streams);
    drop(client);
    let _ = wire_tx.send(true);
    let _ = tokio::time::timeout(Duration::from_secs(2), wire_handle).await;

    // Part 2: Real workers where w1 is policy-capped to 0 while w2 has NO local policy ceiling
    // and receives the Some(0) remainder slice from coordinator for max_in_flight=1, max_rps=1.
    // w2 must enforce zero ceiling and send zero requests instead of running uncapped.
    let (target_addr, hits) = spawn_counting_http_server().await;
    let (target_url, spec_yaml) = build_plain_http_spec_json(target_addr, 4, "250ms");

    let coord_state = Arc::new(CoordinatorState::new(
        "run-sub-e2e",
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
    let sec = plaintext_sec(coord_addr);

    let w1_ceiling = WorkerPolicyCeiling {
        policy: OperatorPolicy::from_cli(&OperatorCliOverrides {
            allow_loopback: Some(true),
            max_in_flight: Some(0),
            max_rps: Some(0),
            ..Default::default()
        }),
    };
    let w2_ceiling = WorkerPolicyCeiling {
        policy: OperatorPolicy::from_cli(&OperatorCliOverrides {
            allow_loopback: Some(true),
            ..Default::default()
        }),
    };

    let w1_state = Arc::new(WorkerRuntimeState::new("w1"));
    let w2_state = Arc::new(WorkerRuntimeState::new("w2"));
    let (_tx1, rx1) = watch::channel(false);
    let (_tx2, rx2) = watch::channel(false);
    let s1 = sec.clone();
    let st1 = Arc::clone(&w1_state);
    let h1 = tokio::spawn(async move {
        run_worker_session(&s1, "w1".to_string(), w1_ceiling, st1, rx1).await
    });
    let s2 = sec.clone();
    let st2 = Arc::clone(&w2_state);
    let h2 = tokio::spawn(async move {
        run_worker_session(&s2, "w2".to_string(), w2_ceiling, st2, rx2).await
    });

    tokio::time::timeout(Duration::from_secs(3), async {
        while coord_state.connected_control_count().await < 2 {
            tokio::time::sleep(Duration::from_millis(15)).await;
        }
    })
    .await
    .unwrap();

    let (delivered, _) = coord_state
        .try_broadcast_start_run_scheduled(StartRunCommand {
            run_id: "run-sub-e2e".to_string(),
            target_url,
            rate_per_sec: 0,
            vus: 4,
            max_in_flight: 1,
            max_rps: 1,
            max_in_flight_limit: Some(1),
            max_rps_limit: Some(1),
            duration_ms: 250,
            spec_yaml,
            ..StartRunCommand::default()
        })
        .await
        .unwrap();
    assert_eq!(delivered, 2);

    tokio::time::timeout(Duration::from_secs(5), async {
        while !coord_state.all_workers_finished().await {
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
    })
    .await
    .unwrap();

    assert_eq!(w1_state.effective_max_in_flight.load(Ordering::SeqCst), 0);
    assert_eq!(w1_state.effective_max_rps.load(Ordering::SeqCst), 0);
    assert_eq!(w2_state.effective_max_in_flight.load(Ordering::SeqCst), 0);
    assert_eq!(w2_state.effective_max_rps.load(Ordering::SeqCst), 0);
    assert_eq!(
        hits.load(Ordering::SeqCst),
        0,
        "worker receiving Some(0) remainder slice must enforce zero ceiling"
    );
    assert_eq!(coord_state.total_http_reqs(), 0);

    let _ = coord_state.broadcast_stop("run-sub-e2e", "done").await;
    let _ = tokio::time::timeout(Duration::from_secs(2), h1).await;
    let _ = tokio::time::timeout(Duration::from_secs(2), h2).await;
    let _ = coord_tx.send(true);
    let _ = coord_handle.await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn e2e_absent_ceilings_remain_none_and_run_uncapped() {
    // Verify wire preserves None on StartRunCommand and real workers run uncapped.
    let (target_addr, hits) = spawn_counting_http_server().await;
    let (target_url, spec_yaml) = build_plain_http_spec_json(target_addr, 2, "250ms");

    let coord_state = Arc::new(CoordinatorState::new(
        "run-absent-ceilings",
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
    let sec = plaintext_sec(coord_addr);
    let ceiling = WorkerPolicyCeiling::from_file_and_overrides(
        None,
        &OperatorCliOverrides {
            allow_loopback: Some(true),
            ..Default::default()
        },
    )
    .unwrap();

    let mut worker_handles = Vec::new();
    for id in ["w1", "w2"] {
        let s = sec.clone();
        let c = ceiling.clone();
        let st = Arc::new(WorkerRuntimeState::new(id));
        let (_tx, rx) = watch::channel(false);
        worker_handles.push(tokio::spawn(async move {
            run_worker_session(&s, id.to_string(), c, st, rx).await
        }));
    }

    // Also attach a wire inspector to verify None is preserved on StartRunCommand.
    let (mut wire_client, _) = connect_coordinator_client(&sec).await.unwrap();
    let reg = wire_client
        .register_worker(RegisterWorkerRequest {
            worker_id: "w3-inspect".to_string(),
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
    assert!(reg.accepted);
    let mut inspect_stream = wire_client
        .control_stream(ControlSubscribeRequest {
            worker_id: "w3-inspect".to_string(),
            join_token: String::new(),
        })
        .await
        .unwrap()
        .into_inner();

    tokio::time::timeout(Duration::from_secs(3), async {
        while coord_state.connected_control_count().await < 3 {
            tokio::time::sleep(Duration::from_millis(15)).await;
        }
    })
    .await
    .unwrap();

    let (delivered, _) = coord_state
        .try_broadcast_start_run_scheduled(StartRunCommand {
            run_id: "run-absent-ceilings".to_string(),
            target_url,
            rate_per_sec: 0,
            vus: 3,
            max_in_flight: 0,
            max_rps: 0,
            max_in_flight_limit: None,
            max_rps_limit: None,
            duration_ms: 250,
            spec_yaml,
            ..StartRunCommand::default()
        })
        .await
        .unwrap();
    assert_eq!(delivered, 3);

    let msg = tokio::time::timeout(Duration::from_secs(2), inspect_stream.message())
        .await
        .unwrap()
        .unwrap()
        .unwrap();
    match msg.payload {
        Some(control_command::Payload::StartRun(cmd)) => {
            assert_eq!(cmd.max_in_flight_limit, None);
            assert_eq!(cmd.max_rps_limit, None);
            assert_eq!(cmd.max_in_flight, 0);
            assert_eq!(cmd.max_rps, 0);
        }
        other => panic!("expected StartRun, got {other:?}"),
    }

    // Complete w3-inspect via final empty metrics delta so w1/w2 finish cleanly.
    wire_client
        .stream_metrics(tokio_stream::iter(vec![
            loadbench_cluster::pb::MetricsDeltaMsg {
                worker_id: "w3-inspect".to_string(),
                run_id: "run-absent-ceilings".to_string(),
                bucket_seq: 1,
                elapsed_ms: 10,
                is_final: true,
                ..Default::default()
            },
        ]))
        .await
        .unwrap();

    tokio::time::timeout(Duration::from_secs(5), async {
        while !coord_state.all_workers_finished().await {
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
    })
    .await
    .unwrap();

    assert!(
        hits.load(Ordering::SeqCst) >= 2,
        "absent ceilings must run uncapped, hits={}",
        hits.load(Ordering::SeqCst)
    );
    assert!(coord_state.total_http_reqs() >= 2);
    assert_eq!(
        coord_state
            .with_merger(|m| m.total_policy_throttled())
            .await,
        0
    );

    let _ = coord_state
        .broadcast_stop("run-absent-ceilings", "done")
        .await;
    drop(inspect_stream);
    drop(wire_client);
    for h in worker_handles {
        let _ = tokio::time::timeout(Duration::from_secs(2), h).await;
    }
    let _ = coord_tx.send(true);
    let _ = tokio::time::timeout(Duration::from_secs(2), coord_handle).await;
}

#[tokio::test]
async fn e2e_older_worker_without_ceiling_presence_fails_closed_when_active_and_succeeds_when_absent()
 {
    let coord_state = Arc::new(CoordinatorState::new(
        "run-legacy-parity",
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
    let sec = plaintext_sec(coord_addr);
    let (mut client, _) = connect_coordinator_client(&sec).await.unwrap();

    let reg = client
        .register_worker(RegisterWorkerRequest {
            worker_id: "legacy-worker".to_string(),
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
                ceiling_presence: false,
                ..Default::default()
            }),
        })
        .await
        .unwrap()
        .into_inner();
    assert!(reg.accepted);

    let mut stream = client
        .control_stream(ControlSubscribeRequest {
            worker_id: "legacy-worker".to_string(),
            join_token: String::new(),
        })
        .await
        .unwrap()
        .into_inner();

    let active_cases = [
        ("zero_in_flight", Some(0), None, 0, 0),
        ("zero_rps", None, Some(0), 0, 0),
        ("zero_both", Some(0), Some(0), 0, 0),
        ("positive_in_flight", Some(4), None, 4, 0),
        ("positive_rps", None, Some(10), 0, 10),
        ("legacy_nonzero_in_flight", None, None, 4, 0),
    ];

    for (label, mif_lim, rps_lim, mif, rps) in active_cases {
        let cmd = StartRunCommand {
            run_id: "run-legacy-parity".to_string(),
            target_url: "http://127.0.0.1:8080".to_string(),
            rate_per_sec: 0,
            vus: 2,
            max_in_flight: mif,
            max_rps: rps,
            max_in_flight_limit: mif_lim,
            max_rps_limit: rps_lim,
            duration_ms: 500,
            ..StartRunCommand::default()
        };
        let err = coord_state
            .try_broadcast_start_run(cmd.clone())
            .await
            .expect_err("legacy worker without ceiling_presence must be refused");
        assert!(
            matches!(
                err,
                ClusterError::FeatureParityMismatch {
                    ref worker_id,
                    ref feature,
                    ..
                } if worker_id == "legacy-worker" && feature == "ceiling-presence"
            ),
            "{label}: expected ceiling-presence mismatch, got {err:?}"
        );
        let err_sched = coord_state
            .try_broadcast_start_run_scheduled(cmd)
            .await
            .expect_err("scheduled dispatch must also fail closed");
        assert!(matches!(
            err_sched,
            ClusterError::FeatureParityMismatch { ref feature, .. } if feature == "ceiling-presence"
        ));
        assert!(!coord_state.is_run_dispatched());
    }

    // Confirm nothing was sent over ControlStream during failed attempts.
    assert!(
        tokio::time::timeout(Duration::from_millis(60), stream.message())
            .await
            .is_err(),
        "no StartRunCommand may be dispatched on parity failure"
    );

    // Absent ceilings (`None` for both) must SUCCEED on the legacy worker.
    let (delivered, _) = coord_state
        .try_broadcast_start_run_scheduled(StartRunCommand {
            run_id: "run-legacy-parity".to_string(),
            target_url: "http://127.0.0.1:8080".to_string(),
            rate_per_sec: 0,
            vus: 2,
            max_in_flight: 0,
            max_rps: 0,
            max_in_flight_limit: None,
            max_rps_limit: None,
            duration_ms: 500,
            ..StartRunCommand::default()
        })
        .await
        .expect("uncapped run without ceilings should succeed on legacy worker");
    assert_eq!(delivered, 1);
    assert!(coord_state.is_run_dispatched());

    let msg = tokio::time::timeout(Duration::from_secs(2), stream.message())
        .await
        .unwrap()
        .unwrap()
        .unwrap();
    assert!(matches!(
        msg.payload,
        Some(control_command::Payload::StartRun(_))
    ));

    drop(stream);
    drop(client);
    let _ = coord_tx.send(true);
    let _ = tokio::time::timeout(Duration::from_secs(2), coord_handle).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn e2e_sub_worker_ceilings_active_worker_completes_requests_while_remainder_sends_zero() {
    use loadbench_core::safety::OperatorPolicy;

    let (target_addr, hits) = spawn_counting_http_server().await;
    let yaml = format!(
        r#"
version: "1"
kind: "http"
target: "http://{target_addr}"
safety:
  max_in_flight: 1
  max_rps: 1
phases:
  - name: "p1"
    executor: "constant-vus"
    vus: 4
    duration: "350ms"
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
    let effective = OperatorPolicy::from_cli(&OperatorCliOverrides {
        allow_loopback: Some(true),
        ..Default::default()
    })
    .intersect(&spec.safety);
    let target_url = spec.target.clone();
    let worker_spec = prepare_worker_spec(&spec).unwrap();
    let spec_yaml = serde_json::to_string(&worker_spec).unwrap();

    let coord_state = Arc::new(CoordinatorState::new(
        "run-sub-active-e2e",
        Duration::from_millis(50),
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
    let sec = plaintext_sec(coord_addr);

    // Neither worker has a local policy ceiling; w1 receives Some(1)/Some(1) and executes
    // requests against the local HTTP server, while w2 receives Some(0)/Some(0) and sends 0.
    let unthrottled_local_ceiling = WorkerPolicyCeiling::from_file_and_overrides(
        None,
        &OperatorCliOverrides {
            allow_loopback: Some(true),
            ..Default::default()
        },
    )
    .unwrap();

    let w1_state = Arc::new(WorkerRuntimeState::new("w1"));
    let w2_state = Arc::new(WorkerRuntimeState::new("w2"));
    let (_tx1, rx1) = watch::channel(false);
    let (_tx2, rx2) = watch::channel(false);
    let s1 = sec.clone();
    let c1 = unthrottled_local_ceiling.clone();
    let st1 = Arc::clone(&w1_state);
    let h1 =
        tokio::spawn(async move { run_worker_session(&s1, "w1".to_string(), c1, st1, rx1).await });
    let s2 = sec.clone();
    let c2 = unthrottled_local_ceiling;
    let st2 = Arc::clone(&w2_state);
    let h2 =
        tokio::spawn(async move { run_worker_session(&s2, "w2".to_string(), c2, st2, rx2).await });

    tokio::time::timeout(Duration::from_secs(3), async {
        while coord_state.connected_control_count().await < 2 {
            tokio::time::sleep(Duration::from_millis(15)).await;
        }
    })
    .await
    .unwrap();

    coord_state
        .check_and_bind_feature_parity_with_workload(&spec, &effective, true)
        .await
        .unwrap();

    let (delivered, _) = coord_state
        .try_broadcast_start_run_scheduled(StartRunCommand {
            run_id: "run-sub-active-e2e".to_string(),
            target_url,
            rate_per_sec: 0,
            vus: 4,
            max_in_flight: effective.max_in_flight.unwrap_or(0),
            max_rps: effective.max_rps.unwrap_or(0),
            max_in_flight_limit: effective.max_in_flight,
            max_rps_limit: effective.max_rps,
            duration_ms: 350,
            spec_yaml,
            ..StartRunCommand::default()
        })
        .await
        .unwrap();
    assert_eq!(delivered, 2);

    tokio::time::timeout(Duration::from_secs(5), async {
        while !coord_state.all_workers_finished().await {
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
    })
    .await
    .unwrap();

    assert_eq!(w1_state.effective_max_in_flight.load(Ordering::SeqCst), 1);
    assert_eq!(w1_state.effective_max_rps.load(Ordering::SeqCst), 1);
    assert_eq!(w2_state.effective_max_in_flight.load(Ordering::SeqCst), 0);
    assert_eq!(w2_state.effective_max_rps.load(Ordering::SeqCst), 0);

    let total_hits = hits.load(Ordering::SeqCst);
    assert!(
        total_hits >= 1,
        "w1 receiving Some(1)/Some(1) must complete >0 HTTP requests, got hits={total_hits}"
    );
    assert!(coord_state.total_http_reqs() >= 1);

    let live = coord_state.live_event().await;
    let w2_live = live
        .workers
        .iter()
        .find(|w| w.worker_id == "w2")
        .expect("w2 live status present");
    assert_eq!(
        w2_live.sent_requests, 0,
        "w2 receiving Some(0) slice must send 0 requests"
    );

    let _ = coord_state
        .broadcast_stop("run-sub-active-e2e", "done")
        .await;
    let _ = tokio::time::timeout(Duration::from_secs(2), h1).await;
    let _ = tokio::time::timeout(Duration::from_secs(2), h2).await;
    let _ = coord_tx.send(true);
    let _ = tokio::time::timeout(Duration::from_secs(2), coord_handle).await;
}

#[tokio::test]
async fn e2e_bind_feature_parity_with_workload_enforces_ceiling_presence_for_registered_and_late_workers()
 {
    use loadbench_core::safety::EffectivePolicy;

    let yaml = r#"
version: "1"
kind: "http"
target: "http://127.0.0.1:8080"
phases:
  - name: "p1"
    executor: "constant-vus"
    vus: 4
    duration: "1s"
scenarios:
  - name: "s1"
    steps:
      - get: "/"
"#;
    let spec = validate_str_with_env(yaml, &ProcessEnv, EnvOptions::default())
        .unwrap()
        .spec
        .unwrap();
    let effective = EffectivePolicy::default();

    let coord_state = Arc::new(CoordinatorState::new(
        "run-bind-ceiling",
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
    let sec = plaintext_sec(coord_addr);
    let (mut client, _) = connect_coordinator_client(&sec).await.unwrap();

    // 1. Register an already-connected worker without ceiling_presence.
    let reg_legacy = client
        .register_worker(RegisterWorkerRequest {
            worker_id: "legacy-early".to_string(),
            join_token: String::new(),
            max_rps_cap: 0,
            max_in_flight_cap: 0,
            client_time_unix_ms: 1,
            features: Some(PbCompiledFeatures {
                ceiling_presence: false,
                ..Default::default()
            }),
        })
        .await
        .unwrap()
        .into_inner();
    assert!(reg_legacy.accepted);
    let stream_legacy = client
        .control_stream(ControlSubscribeRequest {
            worker_id: "legacy-early".to_string(),
            join_token: String::new(),
        })
        .await
        .unwrap()
        .into_inner();

    // When require_ceiling_presence == false, the legacy worker is allowed.
    coord_state
        .check_and_bind_feature_parity_with_workload(&spec, &effective, false)
        .await
        .expect("uncapped parity bind must allow ceiling_presence=false worker");

    // When require_ceiling_presence == true, the registered legacy worker is rejected.
    let err = coord_state
        .check_and_bind_feature_parity_with_workload(&spec, &effective, true)
        .await
        .expect_err("capped parity bind must reject registered ceiling_presence=false worker");
    assert!(
        matches!(
            err,
            ClusterError::FeatureParityMismatch {
                ref worker_id,
                ref feature,
                ..
            } if worker_id == "legacy-early" && feature == "ceiling-presence"
        ),
        "unexpected error: {err:?}"
    );

    // 2. Drop legacy-early, register a compliant worker, and bind with require_ceiling_presence=true.
    drop(stream_legacy);
    tokio::time::timeout(Duration::from_secs(2), async {
        loop {
            let _ = coord_state.prune_prerun_dropped_workers().await;
            if coord_state.worker_count().await == 0 {
                break;
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    })
    .await
    .unwrap();

    let reg_modern = client
        .register_worker(RegisterWorkerRequest {
            worker_id: "modern-w1".to_string(),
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
    assert!(reg_modern.accepted);
    let _stream_modern = client
        .control_stream(ControlSubscribeRequest {
            worker_id: "modern-w1".to_string(),
            join_token: String::new(),
        })
        .await
        .unwrap()
        .into_inner();

    coord_state
        .check_and_bind_feature_parity_with_workload(&spec, &effective, true)
        .await
        .expect("modern worker with ceiling_presence=true must bind cleanly");

    // 3. A late-joining worker missing ceiling_presence must now be rejected at register_worker
    // and control_stream.
    let reg_late = client
        .register_worker(RegisterWorkerRequest {
            worker_id: "legacy-late".to_string(),
            join_token: String::new(),
            max_rps_cap: 0,
            max_in_flight_cap: 0,
            client_time_unix_ms: 3,
            features: Some(PbCompiledFeatures {
                ceiling_presence: false,
                ..Default::default()
            }),
        })
        .await
        .unwrap()
        .into_inner();
    assert!(!reg_late.accepted);
    assert!(
        reg_late.reason.contains("ceiling-presence"),
        "expected ceiling-presence rejection reason, got: {}",
        reg_late.reason
    );

    let err_ctrl = client
        .control_stream(ControlSubscribeRequest {
            worker_id: "legacy-late".to_string(),
            join_token: String::new(),
        })
        .await
        .unwrap_err();
    assert_eq!(err_ctrl.code(), tonic::Code::FailedPrecondition);

    drop(client);
    let _ = coord_tx.send(true);
    let _ = tokio::time::timeout(Duration::from_secs(2), coord_handle).await;
}

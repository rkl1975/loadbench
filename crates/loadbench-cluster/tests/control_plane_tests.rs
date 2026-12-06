//! M8 #135 control-plane tests: `Pause` / `Resume` / `ObserveCluster`, policy-clamped
//! `ScaleRate`, worker pause/resume handling, and authz enforcement on a plaintext server
//! (every peer is `PeerAuth::Insecure`). mTLS identity tests live at the bottom and
//! depend on the `authz`/`certs` bodies (B2).

use std::sync::Arc;
use std::time::{Duration, Instant};

use loadbench_cluster::grpc::{
    CoordinatorService, CoordinatorState, CoordinatorTlsConfig, WorkerRuntimeState,
    connect_coordinator_client, run_worker_session, spawn_coordinator_server,
};
use loadbench_cluster::observe::{live_event_to_snapshot, observe_cluster};
use loadbench_cluster::pb::cluster_service_client::ClusterServiceClient;
use loadbench_cluster::pb::{
    CompiledFeatures as PbCompiledFeatures, ControlSubscribeRequest, PauseRequest,
    RegisterWorkerRequest, ResumeRequest, ScaleRateRequest, StartRunCommand, StopRequest,
    control_command,
};
use loadbench_cluster::{EndpointSecurityConfig, WorkerPolicyCeiling};
use loadbench_core::safety::{OperatorCliOverrides, OperatorPolicy};
use tokio::sync::watch;
use tonic::Code;
use tonic::transport::Channel;

fn plaintext_security(addr: std::net::SocketAddr) -> EndpointSecurityConfig {
    EndpointSecurityConfig {
        endpoint: format!("http://{addr}"),
        token: None,
        allow_insecure_http: true,
        ca_cert_pem: None,
        client_cert_pem: None,
        client_key_pem: None,
        ca_pin_sha256: None,
    }
}

struct Harness {
    state: Arc<CoordinatorState>,
    addr: std::net::SocketAddr,
    shutdown: watch::Sender<bool>,
}

async fn start_coordinator(state: CoordinatorState) -> Harness {
    loadbench_core::transport::install_rustls_ring_provider();
    let state = Arc::new(state);
    let (shutdown, rx) = watch::channel(false);
    let (addr, _handle) =
        spawn_coordinator_server("127.0.0.1:0".parse().unwrap(), Arc::clone(&state), None, rx)
            .await
            .unwrap();
    Harness {
        state,
        addr,
        shutdown,
    }
}

async fn client(h: &Harness) -> ClusterServiceClient<Channel> {
    connect_coordinator_client(&plaintext_security(h.addr))
        .await
        .unwrap()
        .0
}

async fn register_and_subscribe(
    c: &mut ClusterServiceClient<Channel>,
    worker_id: &str,
) -> tonic::Streaming<loadbench_cluster::pb::ControlCommand> {
    let reg = c
        .register_worker(RegisterWorkerRequest {
            worker_id: worker_id.to_string(),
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
    assert!(
        reg.worker_session_token.is_empty(),
        "plaintext registration must not mint a session token"
    );
    c.control_stream(ControlSubscribeRequest {
        worker_id: worker_id.to_string(),
        join_token: String::new(),
    })
    .await
    .unwrap()
    .into_inner()
}

async fn next_command(
    stream: &mut tonic::Streaming<loadbench_cluster::pb::ControlCommand>,
) -> control_command::Payload {
    tokio::time::timeout(Duration::from_secs(3), stream.message())
        .await
        .expect("control command timeout")
        .expect("control stream error")
        .expect("control stream closed")
        .payload
        .expect("payload")
}

fn start_cmd(run_id: &str) -> StartRunCommand {
    StartRunCommand {
        run_id: run_id.to_string(),
        target_url: "http://127.0.0.1:1".to_string(),
        rate_per_sec: 10,
        vus: 1,
        max_in_flight: 1,
        max_rps: 0,
        max_in_flight_limit: Some(1),
        max_rps_limit: None,
        duration_ms: 1000,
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
    }
}

#[tokio::test]
async fn scale_rate_is_clamped_server_side_to_operator_policy_max_rps() {
    let policy = OperatorPolicy::from_cli(&OperatorCliOverrides {
        max_rps: Some(100),
        ..Default::default()
    });
    let state = CoordinatorState::new("run-clamp", Duration::from_millis(100), None)
        .with_operator_policy(policy);
    assert_eq!(state.clamp_rate(1_000), (100, true));
    assert_eq!(state.clamp_rate(50), (50, false));

    let h = start_coordinator(state).await;
    let mut c = client(&h).await;
    let mut stream = register_and_subscribe(&mut c, "w-clamp").await;

    let ack = c
        .scale_rate(ScaleRateRequest {
            run_id: String::new(),
            new_rate_per_sec: 1_000,
        })
        .await
        .unwrap()
        .into_inner();
    assert!(ack.ok);
    assert_eq!(ack.delivered_workers, 1);
    assert!(
        ack.message.contains("100") && ack.message.contains("clamped"),
        "ack must report the clamp: {}",
        ack.message
    );
    match next_command(&mut stream).await {
        control_command::Payload::ScaleRate(cmd) => assert_eq!(cmd.new_rate_per_sec, 100),
        other => panic!("expected ScaleRate, got {other:?}"),
    }

    // Below the cap passes through untouched.
    c.scale_rate(ScaleRateRequest {
        run_id: String::new(),
        new_rate_per_sec: 40,
    })
    .await
    .unwrap();
    match next_command(&mut stream).await {
        control_command::Payload::ScaleRate(cmd) => assert_eq!(cmd.new_rate_per_sec, 40),
        other => panic!("expected ScaleRate, got {other:?}"),
    }
    let _ = h.shutdown.send(true);
}

#[tokio::test]
async fn pause_resume_require_active_run_then_reach_workers_and_flip_live_status() {
    let h = start_coordinator(CoordinatorState::new(
        "run-pause",
        Duration::from_millis(100),
        None,
    ))
    .await;
    let mut c = client(&h).await;
    let mut stream = register_and_subscribe(&mut c, "w-pause").await;

    let err = c
        .pause(PauseRequest {
            run_id: String::new(),
            reason: "too early".to_string(),
        })
        .await
        .unwrap_err();
    assert_eq!(err.code(), Code::FailedPrecondition, "{err:?}");
    let err = c
        .resume(ResumeRequest {
            run_id: String::new(),
        })
        .await
        .unwrap_err();
    assert_eq!(err.code(), Code::FailedPrecondition, "{err:?}");
    assert_eq!(h.state.live_event().await.status, "pending");

    let delivered = h.state.broadcast_start_run(start_cmd("run-pause")).await;
    assert_eq!(delivered, 1);
    assert!(matches!(
        next_command(&mut stream).await,
        control_command::Payload::StartRun(_)
    ));
    assert_eq!(h.state.live_event().await.status, "running");

    let ack = c
        .pause(PauseRequest {
            run_id: String::new(),
            reason: "maintenance".to_string(),
        })
        .await
        .unwrap()
        .into_inner();
    assert!(ack.ok);
    assert_eq!(ack.delivered_workers, 1);
    match next_command(&mut stream).await {
        control_command::Payload::PauseRun(p) => {
            assert_eq!(p.run_id, "run-pause");
            assert_eq!(p.reason, "maintenance");
        }
        other => panic!("expected PauseRun, got {other:?}"),
    }
    assert!(h.state.is_paused());
    let ev = h.state.live_event().await;
    assert!(ev.paused);
    assert_eq!(ev.status, "paused");
    assert_eq!(ev.workers.len(), 1);
    assert_eq!(ev.workers[0].state, "paused");

    let ack = c
        .resume(ResumeRequest {
            run_id: String::new(),
        })
        .await
        .unwrap()
        .into_inner();
    assert_eq!(ack.delivered_workers, 1);
    assert!(matches!(
        next_command(&mut stream).await,
        control_command::Payload::ResumeRun(_)
    ));
    assert!(!h.state.is_paused());
    assert_eq!(h.state.live_event().await.status, "running");

    // After Stop, further Pause/Resume are rejected.
    c.stop(StopRequest {
        run_id: String::new(),
        reason: "done".to_string(),
    })
    .await
    .unwrap();
    let err = c
        .pause(PauseRequest {
            run_id: String::new(),
            reason: String::new(),
        })
        .await
        .unwrap_err();
    assert_eq!(err.code(), Code::FailedPrecondition);
    assert_eq!(h.state.live_event().await.status, "stopping");
    let _ = h.shutdown.send(true);
}

#[tokio::test]
async fn observe_cluster_streams_live_events_at_clamped_interval() {
    let policy = OperatorPolicy::from_cli(&OperatorCliOverrides {
        max_rps: Some(77),
        ..Default::default()
    });
    let h = start_coordinator(
        CoordinatorState::new("run-observe", Duration::from_millis(100), None)
            .with_operator_policy(policy),
    )
    .await;
    let mut c = client(&h).await;
    let _stream = register_and_subscribe(&mut c, "w-observe").await;

    // interval_ms = 1 is clamped up to 100ms.
    let mut obs = observe_cluster(&mut c, "", Duration::from_millis(1))
        .await
        .unwrap();
    let first = tokio::time::timeout(Duration::from_secs(2), obs.message())
        .await
        .unwrap()
        .unwrap()
        .unwrap();
    let second = tokio::time::timeout(Duration::from_secs(2), obs.message())
        .await
        .unwrap()
        .unwrap()
        .unwrap();
    // Measure steady-state cadence once initial HTTP/2 response delayed-ACK settles.
    let t0 = Instant::now();
    let third = tokio::time::timeout(Duration::from_secs(2), obs.message())
        .await
        .unwrap()
        .unwrap()
        .unwrap();
    assert!(
        t0.elapsed() >= Duration::from_millis(80),
        "interval below 100ms must be clamped, got {:?}",
        t0.elapsed()
    );
    assert!(
        third
            .timestamp_unix_ms
            .saturating_sub(first.timestamp_unix_ms)
            >= 180,
        "two clamped 100ms server intervals must span >= 180ms (first={}, third={})",
        first.timestamp_unix_ms,
        third.timestamp_unix_ms
    );
    assert_eq!(first.run_id, "run-observe");
    assert_eq!(first.status, "pending");
    assert_eq!(first.policy_max_rps, Some(77));
    assert_eq!(second.workers.len(), 1);
    assert_eq!(second.workers[0].worker_id, "w-observe");

    let snap = live_event_to_snapshot(&second);
    assert_eq!(snap.max_rps, Some(77));
    assert!(!snap.paused);

    // Unknown run ids are rejected.
    let err = observe_cluster(&mut c, "some-other-run", Duration::from_millis(100))
        .await
        .expect_err("unknown run must be rejected");
    assert!(
        err.to_string().to_ascii_lowercase().contains("unknown run"),
        "{err}"
    );
    let _ = h.shutdown.send(true);
}

#[tokio::test]
async fn live_event_reports_merged_metrics_steps_rps_and_breaker_margins() {
    use loadbench_cluster::merge::encode_histogram_v2_deflate;
    use loadbench_cluster::pb::{MetricsDeltaMsg, SeriesMetricsDelta};
    use loadbench_core::metrics::histogram::new_u64_aggregate as new_u64_aggregate_for_tests;
    use loadbench_core::thresholds::AbortOnEvaluator;

    let h = start_coordinator(
        CoordinatorState::with_options(
            "run-live",
            Duration::from_millis(100),
            None,
            loadbench_cluster::coordinator::OnWorkerDrop::Abort,
            Some(AbortOnEvaluator::new(0.9, Duration::from_secs(30), 100)),
        )
        .with_abort_on_limit(0.9),
    )
    .await;
    let mut c = client(&h).await;
    let _stream = register_and_subscribe(&mut c, "w-live").await;

    let mut ok_hist = new_u64_aggregate_for_tests().unwrap();
    ok_hist.record(10_000).unwrap(); // 10ms
    ok_hist.record(20_000).unwrap();
    let mut err_hist = new_u64_aggregate_for_tests().unwrap();
    err_hist.record(50_000).unwrap();
    let flat = {
        let mut f = new_u64_aggregate_for_tests().unwrap();
        f.add(&ok_hist).unwrap();
        f.add(&err_hist).unwrap();
        f
    };
    let delta = |seq: u64, is_final: bool| MetricsDeltaMsg {
        worker_id: "w-live".to_string(),
        run_id: "run-live".to_string(),
        bucket_seq: seq,
        elapsed_ms: 1_500 * seq,
        http_reqs: 3,
        http_req_failed: 1,
        hdr_histogram_v2_deflate: encode_histogram_v2_deflate(&flat).unwrap(),
        series_deltas: vec![
            SeriesMetricsDelta {
                scenario: "s1".to_string(),
                step: "hit".to_string(),
                status_class: "2xx".to_string(),
                hdr_histogram_v2_deflate: encode_histogram_v2_deflate(&ok_hist).unwrap(),
                overflow_count: 0,
            },
            SeriesMetricsDelta {
                scenario: "s1".to_string(),
                step: "hit".to_string(),
                status_class: "5xx".to_string(),
                hdr_histogram_v2_deflate: encode_histogram_v2_deflate(&err_hist).unwrap(),
                overflow_count: 0,
            },
        ],
        active_vus: 4,
        in_flight_requests: 2,
        is_final,
        ..Default::default()
    };
    c.stream_metrics(tokio_stream::iter(vec![delta(1, false), delta(2, false)]))
        .await
        .unwrap();

    let ev = h.state.live_event().await;
    assert_eq!(ev.http_reqs_total, 6);
    assert_eq!(ev.http_req_failed, 2);
    assert!((ev.error_rate - 2.0 / 6.0).abs() < 1e-9);
    assert_eq!(ev.elapsed_ms, 3_000);
    assert_eq!(ev.active_vus, 4);
    assert_eq!(ev.in_flight_requests, 2);
    assert!(ev.p50_ms > 0.0 && ev.p99_ms >= ev.p50_ms && ev.max_ms >= 49.0);
    assert!(ev.rps > 0.0, "recent rps must be positive after merges");
    assert_eq!(ev.steps.len(), 1);
    let step = &ev.steps[0];
    assert_eq!((step.scenario.as_str(), step.step.as_str()), ("s1", "hit"));
    assert_eq!(step.count, 6);
    assert_eq!(step.errors, 2);
    assert_eq!(ev.workers.len(), 1);
    assert_eq!(ev.workers[0].active_vus, 4);
    let margin = ev
        .breaker_margins
        .iter()
        .find(|b| b.name == "abort_on_error_rate")
        .expect("abort_on margin reported");
    assert!((margin.limit - 0.9).abs() < 1e-9);
    assert!((margin.current - 2.0 / 6.0).abs() < 1e-9);
    assert!((margin.margin - (0.9 - 2.0 / 6.0)).abs() < 1e-9);
    assert!(!margin.tripped);
    let _ = h.shutdown.send(true);
}

#[tokio::test]
async fn worker_session_applies_pause_and_resume_to_active_runner() {
    use loadbench_cluster::data_sync::prepare_worker_spec;
    use loadbench_core::config::{EnvOptions, validate_str_with_env};

    let yaml = r#"
version: "1"
kind: "http"
target: "http://127.0.0.1:9"
phases:
  - name: "p1"
    executor: "constant-vus"
    vus: 1
    duration: "30s"
scenarios:
  - name: "s1"
    steps:
      - name: "hit"
        get: "/"
"#;
    let validated = validate_str_with_env(
        yaml,
        &std::collections::BTreeMap::<String, String>::new(),
        EnvOptions {
            allow_unresolved_env: false,
        },
    )
    .unwrap();
    let worker_spec = prepare_worker_spec(&validated.spec.unwrap()).unwrap();

    let h = start_coordinator(CoordinatorState::new(
        "run-worker-pause",
        Duration::from_millis(100),
        None,
    ))
    .await;
    let ceiling = WorkerPolicyCeiling::from_file_and_overrides(
        None,
        &OperatorCliOverrides {
            allow_loopback: Some(true),
            ..Default::default()
        },
    )
    .unwrap();
    let w_state = Arc::new(WorkerRuntimeState::new("w-pr"));
    let (w_tx, w_rx) = watch::channel(false);
    let sec = plaintext_security(h.addr);
    let w_handle = tokio::spawn({
        let w_state = Arc::clone(&w_state);
        async move { run_worker_session(&sec, "w-pr".to_string(), ceiling, w_state, w_rx).await }
    });
    tokio::time::timeout(Duration::from_secs(3), async {
        while h.state.connected_control_count().await < 1 {
            tokio::time::sleep(Duration::from_millis(15)).await;
        }
    })
    .await
    .unwrap();

    let mut cmd = start_cmd("run-worker-pause");
    cmd.spec_yaml = serde_json::to_string(&worker_spec).unwrap();
    cmd.target_url = worker_spec.target.clone();
    cmd.duration_ms = 30_000;
    h.state.broadcast_start_run(cmd).await;

    let runner_paused = |w: &Arc<WorkerRuntimeState>| {
        w.active_runner
            .lock()
            .unwrap()
            .as_ref()
            .map(|r| r.is_paused())
    };
    tokio::time::timeout(Duration::from_secs(5), async {
        while runner_paused(&w_state).is_none() {
            tokio::time::sleep(Duration::from_millis(15)).await;
        }
    })
    .await
    .expect("worker runner started");
    assert_eq!(runner_paused(&w_state), Some(false));

    let mut c = client(&h).await;
    c.pause(PauseRequest {
        run_id: String::new(),
        reason: "test".to_string(),
    })
    .await
    .unwrap();
    tokio::time::timeout(Duration::from_secs(3), async {
        while runner_paused(&w_state) != Some(true) {
            tokio::time::sleep(Duration::from_millis(15)).await;
        }
    })
    .await
    .expect("worker runner paused");

    c.resume(ResumeRequest {
        run_id: String::new(),
    })
    .await
    .unwrap();
    tokio::time::timeout(Duration::from_secs(3), async {
        while runner_paused(&w_state) != Some(false) {
            tokio::time::sleep(Duration::from_millis(15)).await;
        }
    })
    .await
    .expect("worker runner resumed");

    c.stop(StopRequest {
        run_id: String::new(),
        reason: "done".to_string(),
    })
    .await
    .unwrap();
    let _ = w_tx.send(true);
    let _ = tokio::time::timeout(Duration::from_secs(5), w_handle).await;
    let _ = h.shutdown.send(true);
}

#[tokio::test]
async fn plaintext_service_treats_peers_as_insecure_and_allows_all_rpc_classes() {
    // `CoordinatorService::new` == `with_mtls(_, false)`: control and worker RPCs both work
    // without certificates (opt-in `--allow-insecure-http` local development only).
    let state = Arc::new(CoordinatorState::new(
        "run-insecure",
        Duration::from_millis(100),
        None,
    ));
    let _svc_new = CoordinatorService::new(Arc::clone(&state));
    let _svc_plain = CoordinatorService::with_mtls(Arc::clone(&state), false);

    let h = start_coordinator(CoordinatorState::new(
        "run-insecure",
        Duration::from_millis(100),
        None,
    ))
    .await;
    let mut c = client(&h).await;
    let _stream = register_and_subscribe(&mut c, "any-worker-name").await;
    c.scale_rate(ScaleRateRequest {
        run_id: String::new(),
        new_rate_per_sec: 5,
    })
    .await
    .unwrap();
    let _ = h.shutdown.send(true);
}

// ---------------------------------------------------------------------------------------------
// mTLS identity tests. These need B2's `parse_peer_identity` / `mint_session_token` /
// `verify_session_token` bodies and OU-stamped certs (`write_cluster_certs_with_operators`).
// ---------------------------------------------------------------------------------------------

struct MtlsHarness {
    harness: Harness,
    ca: Vec<u8>,
    worker_cert: Vec<u8>,
    worker_key: Vec<u8>,
    operator_cert: Vec<u8>,
    operator_key: Vec<u8>,
    dir: std::path::PathBuf,
}

async fn mtls_harness(worker_names: &[&str], state: CoordinatorState) -> MtlsHarness {
    use loadbench_cluster::certs::write_cluster_certs_with_operators;
    let dir = std::env::temp_dir().join(format!("loadbench_cp_{}", uuid::Uuid::new_v4()));
    std::fs::create_dir_all(&dir).unwrap();
    let names: Vec<String> = worker_names.iter().map(|s| (*s).to_string()).collect();
    let written = write_cluster_certs_with_operators(
        &dir,
        &["127.0.0.1".to_string(), "localhost".to_string()],
        &names,
        &["op1".to_string()],
    )
    .unwrap();
    let ca = std::fs::read(&written.ca_cert).unwrap();
    let (_, wc, wk) = &written.worker_certs[0];
    let (_, oc, ok) = &written.operator_certs[0];
    let (worker_cert, worker_key) = (std::fs::read(wc).unwrap(), std::fs::read(wk).unwrap());
    let (operator_cert, operator_key) = (std::fs::read(oc).unwrap(), std::fs::read(ok).unwrap());
    loadbench_core::transport::install_rustls_ring_provider();
    let state = Arc::new(state);
    let (shutdown, rx) = watch::channel(false);
    let (addr, _h) = spawn_coordinator_server(
        "127.0.0.1:0".parse().unwrap(),
        Arc::clone(&state),
        Some(CoordinatorTlsConfig {
            ca_cert_pem: ca.clone(),
            server_cert_pem: std::fs::read(&written.coordinator_cert).unwrap(),
            server_key_pem: std::fs::read(&written.coordinator_key).unwrap(),
        }),
        rx,
    )
    .await
    .unwrap();
    MtlsHarness {
        harness: Harness {
            state,
            addr,
            shutdown,
        },
        ca,
        worker_cert,
        worker_key,
        operator_cert,
        operator_key,
        dir,
    }
}

impl MtlsHarness {
    async fn connect(&self, cert: &[u8], key: &[u8]) -> ClusterServiceClient<Channel> {
        let sec = EndpointSecurityConfig {
            endpoint: format!("https://127.0.0.1:{}", self.harness.addr.port()),
            token: None,
            allow_insecure_http: false,
            ca_cert_pem: Some(self.ca.clone()),
            client_cert_pem: Some(cert.to_vec()),
            client_key_pem: Some(key.to_vec()),
            ca_pin_sha256: None,
        };
        connect_coordinator_client(&sec).await.unwrap().0
    }
}

impl Drop for MtlsHarness {
    fn drop(&mut self) {
        let _ = self.harness.shutdown.send(true);
        let _ = std::fs::remove_dir_all(&self.dir);
    }
}

#[tokio::test]
async fn mtls_operator_ou_gates_control_rpcs_and_worker_ou_gates_worker_rpcs() {
    let m = mtls_harness(
        &["w-ou"],
        CoordinatorState::new("run-ou", Duration::from_millis(100), None),
    )
    .await;

    // Worker cert: worker RPCs ok, every control RPC permission_denied.
    let mut w = m.connect(&m.worker_cert, &m.worker_key).await;
    let _s = register_and_subscribe(&mut w, "w-ou").await;
    let denied = [
        w.scale_rate(ScaleRateRequest {
            run_id: String::new(),
            new_rate_per_sec: 1,
        })
        .await
        .unwrap_err(),
        w.stop(StopRequest {
            run_id: String::new(),
            reason: String::new(),
        })
        .await
        .unwrap_err(),
        w.pause(PauseRequest {
            run_id: String::new(),
            reason: String::new(),
        })
        .await
        .unwrap_err(),
        w.resume(ResumeRequest {
            run_id: String::new(),
        })
        .await
        .unwrap_err(),
        w.observe_cluster(loadbench_cluster::pb::ObserveClusterRequest {
            run_id: String::new(),
            interval_ms: 0,
        })
        .await
        .unwrap_err(),
    ];
    for e in denied {
        assert_eq!(e.code(), Code::PermissionDenied, "{e:?}");
    }

    // Operator cert: control RPCs ok, worker RPCs permission_denied.
    let mut op = m.connect(&m.operator_cert, &m.operator_key).await;
    op.scale_rate(ScaleRateRequest {
        run_id: String::new(),
        new_rate_per_sec: 1,
    })
    .await
    .unwrap();
    let mut obs = observe_cluster(&mut op, "", Duration::from_millis(100))
        .await
        .unwrap();
    assert!(obs.message().await.unwrap().is_some());
    let err = op
        .register_worker(RegisterWorkerRequest {
            worker_id: "w-ou".to_string(),
            join_token: String::new(),
            max_rps_cap: 0,
            max_in_flight_cap: 0,
            client_time_unix_ms: 1,
            features: None,
        })
        .await
        .unwrap_err();
    assert_eq!(err.code(), Code::PermissionDenied, "{err:?}");
}

#[tokio::test]
async fn mtls_per_worker_cert_cn_must_match_worker_id() {
    let m = mtls_harness(
        &["w-cn"],
        CoordinatorState::new("run-cn", Duration::from_millis(100), None),
    )
    .await;
    let mut w = m.connect(&m.worker_cert, &m.worker_key).await;
    let err = w
        .register_worker(RegisterWorkerRequest {
            worker_id: "someone-else".to_string(),
            join_token: String::new(),
            max_rps_cap: 0,
            max_in_flight_cap: 0,
            client_time_unix_ms: 1,
            features: None,
        })
        .await
        .unwrap_err();
    assert_eq!(err.code(), Code::PermissionDenied, "{err:?}");
    let reg = w
        .register_worker(RegisterWorkerRequest {
            worker_id: "w-cn".to_string(),
            join_token: String::new(),
            max_rps_cap: 0,
            max_in_flight_cap: 0,
            client_time_unix_ms: 1,
            features: None,
        })
        .await
        .unwrap()
        .into_inner();
    assert!(reg.accepted);
    assert!(
        reg.worker_session_token.is_empty(),
        "per-worker certs get no session token"
    );
}

#[tokio::test]
async fn mtls_pool_cert_requires_session_token_on_later_worker_rpcs() {
    use loadbench_cluster::authz::{SESSION_TOKEN_METADATA, WORKER_POOL_CN};
    let m = mtls_harness(
        &[WORKER_POOL_CN],
        CoordinatorState::new("run-pool", Duration::from_millis(100), None),
    )
    .await;
    let mut w = m.connect(&m.worker_cert, &m.worker_key).await;
    let reg = w
        .register_worker(RegisterWorkerRequest {
            worker_id: "pool-pod-1".to_string(),
            join_token: String::new(),
            max_rps_cap: 0,
            max_in_flight_cap: 0,
            client_time_unix_ms: 1,
            features: None,
        })
        .await
        .unwrap()
        .into_inner();
    assert!(reg.accepted);
    assert_eq!(reg.worker_session_token.len(), 64, "32 random bytes, hex");

    let hb = |seq: u64| loadbench_cluster::pb::HeartbeatRequest {
        worker_id: "pool-pod-1".to_string(),
        run_id: String::new(),
        seq,
        active_vus: 0,
        sent_requests: 0,
    };
    let err = w.heartbeat(hb(1)).await.unwrap_err();
    assert_eq!(err.code(), Code::Unauthenticated, "{err:?}");

    let mut bad = tonic::Request::new(hb(2));
    bad.metadata_mut()
        .insert(SESSION_TOKEN_METADATA, "00".repeat(32).parse().unwrap());
    assert_eq!(
        w.heartbeat(bad).await.unwrap_err().code(),
        Code::Unauthenticated
    );

    let mut good = tonic::Request::new(hb(3));
    good.metadata_mut().insert(
        SESSION_TOKEN_METADATA,
        reg.worker_session_token.parse().unwrap(),
    );
    assert!(w.heartbeat(good).await.is_ok());

    // The token is bound to its worker_id: another pod name cannot reuse it.
    let mut other = tonic::Request::new(loadbench_cluster::pb::HeartbeatRequest {
        worker_id: "pool-pod-2".to_string(),
        ..hb(4)
    });
    other.metadata_mut().insert(
        SESSION_TOKEN_METADATA,
        reg.worker_session_token.parse().unwrap(),
    );
    assert!(w.heartbeat(other).await.is_err());
}

#[tokio::test]
async fn mtls_pool_cert_cannot_hijack_live_worker_session() {
    use loadbench_cluster::authz::{SESSION_TOKEN_METADATA, WORKER_POOL_CN};
    // 100ms heartbeat -> 300ms lease.
    let m = mtls_harness(
        &[WORKER_POOL_CN],
        CoordinatorState::new("run-hijack", Duration::from_millis(100), None),
    )
    .await;
    let reg_req = || RegisterWorkerRequest {
        worker_id: "pool-pod-1".to_string(),
        join_token: String::new(),
        max_rps_cap: 0,
        max_in_flight_cap: 0,
        client_time_unix_ms: 1,
        features: None,
    };
    let mut victim = m.connect(&m.worker_cert, &m.worker_key).await;
    let first = victim
        .register_worker(reg_req())
        .await
        .unwrap()
        .into_inner();
    assert!(first.accepted);

    // Another holder of the shared pool cert tries to take over the live worker_id.
    let mut attacker = m.connect(&m.worker_cert, &m.worker_key).await;
    let err = attacker.register_worker(reg_req()).await.unwrap_err();
    assert_eq!(err.code(), Code::AlreadyExists, "{err:?}");
    let mut wrong = tonic::Request::new(reg_req());
    wrong
        .metadata_mut()
        .insert(SESSION_TOKEN_METADATA, "00".repeat(32).parse().unwrap());
    assert_eq!(
        attacker.register_worker(wrong).await.unwrap_err().code(),
        Code::AlreadyExists
    );

    // The victim's session is untouched.
    let mut hb = tonic::Request::new(loadbench_cluster::pb::HeartbeatRequest {
        worker_id: "pool-pod-1".to_string(),
        run_id: String::new(),
        seq: 1,
        active_vus: 0,
        sent_requests: 0,
    });
    hb.metadata_mut().insert(
        SESSION_TOKEN_METADATA,
        first.worker_session_token.parse().unwrap(),
    );
    assert!(victim.heartbeat(hb).await.is_ok());

    // The legitimate holder may re-register by presenting its current session token.
    let mut again = tonic::Request::new(reg_req());
    again.metadata_mut().insert(
        SESSION_TOKEN_METADATA,
        first.worker_session_token.parse().unwrap(),
    );
    let second = victim.register_worker(again).await.unwrap().into_inner();
    assert!(second.accepted);
    assert_ne!(second.worker_session_token, first.worker_session_token);

    // Once the binding's lease expires (no heartbeats), the id may be claimed afresh.
    tokio::time::sleep(Duration::from_millis(450)).await;
    let third = attacker
        .register_worker(reg_req())
        .await
        .unwrap()
        .into_inner();
    assert!(third.accepted);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn live_scale_rate_shifts_throughput_up_and_down_without_throttling() {
    use std::sync::atomic::{AtomicUsize, Ordering};

    use loadbench_cluster::data_sync::prepare_worker_spec;
    use loadbench_core::config::{EnvOptions, validate_str_with_env};
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let target_addr = listener.local_addr().unwrap();
    let hits = Arc::new(AtomicUsize::new(0));
    let server_hits = Arc::clone(&hits);
    let server_task = tokio::spawn(async move {
        loop {
            let Ok((mut sock, _)) = listener.accept().await else {
                break;
            };
            let conn_hits = Arc::clone(&server_hits);
            tokio::spawn(async move {
                let mut buf = [0u8; 4096];
                let mut filled = 0usize;
                while let Ok(n) = sock.read(&mut buf[filled..]).await {
                    if n == 0 {
                        break;
                    }
                    filled += n;
                    while let Some(pos) = buf[..filled].windows(4).position(|w| w == b"\r\n\r\n") {
                        conn_hits.fetch_add(1, Ordering::SeqCst);
                        if sock
                            .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok")
                            .await
                            .is_err()
                        {
                            break;
                        }
                        let rem = filled - (pos + 4);
                        buf.copy_within(pos + 4..filled, 0);
                        filled = rem;
                    }
                    if filled == buf.len() {
                        filled = 0;
                    }
                }
            });
        }
    });

    let yaml = format!(
        r#"
version: "1"
kind: "http"
target: "http://{target_addr}"
timeouts:
  graceful_stop: "500ms"
phases:
  - name: "p1"
    executor: "constant-arrival-rate"
    rate: 20
    duration: "10s"
    max_in_flight: 16
scenarios:
  - name: "s1"
    steps:
      - name: "hit"
        get: "/ok"
        checks:
          - status: 200
"#
    );
    let validated = validate_str_with_env(
        &yaml,
        &std::collections::BTreeMap::<String, String>::new(),
        EnvOptions {
            allow_unresolved_env: false,
        },
    )
    .unwrap();
    let worker_spec = prepare_worker_spec(&validated.spec.unwrap()).unwrap();

    let h = start_coordinator(CoordinatorState::new(
        "run-scale-live",
        Duration::from_millis(100),
        None,
    ))
    .await;
    let ceiling = WorkerPolicyCeiling::from_file_and_overrides(
        None,
        &OperatorCliOverrides {
            allow_loopback: Some(true),
            ..Default::default()
        },
    )
    .unwrap();
    let w_state = Arc::new(WorkerRuntimeState::new("w-scale"));
    let (w_tx, w_rx) = watch::channel(false);
    let sec = plaintext_security(h.addr);
    let w_handle = tokio::spawn({
        let w_state = Arc::clone(&w_state);
        async move { run_worker_session(&sec, "w-scale".to_string(), ceiling, w_state, w_rx).await }
    });
    tokio::time::timeout(Duration::from_secs(3), async {
        while h.state.connected_control_count().await < 1 {
            tokio::time::sleep(Duration::from_millis(15)).await;
        }
    })
    .await
    .unwrap();

    let mut cmd = start_cmd("run-scale-live");
    cmd.spec_yaml = serde_json::to_string(&worker_spec).unwrap();
    cmd.target_url = worker_spec.target.clone();
    cmd.rate_per_sec = 20;
    cmd.vus = 0;
    cmd.max_in_flight = 16;
    cmd.max_rps = 0;
    cmd.duration_ms = 10_000;
    h.state.broadcast_start_run(cmd).await;

    tokio::time::timeout(Duration::from_secs(5), async {
        loop {
            let has_runner = w_state.active_runner.lock().unwrap().is_some();
            if has_runner && hits.load(Ordering::SeqCst) >= 3 {
                break;
            }
            tokio::time::sleep(Duration::from_millis(15)).await;
        }
    })
    .await
    .expect("worker runner warmed up");

    // Baseline window at 20 rps (500ms -> ~10 hits).
    let h0 = hits.load(Ordering::SeqCst);
    tokio::time::sleep(Duration::from_millis(500)).await;
    let baseline = hits.load(Ordering::SeqCst) - h0;
    assert!(
        (5..=16).contains(&baseline),
        "expected ~10 hits in 500ms at 20 rps, got {baseline}"
    );

    let mut c = client(&h).await;
    let current_rate_override = |w: &Arc<WorkerRuntimeState>| {
        w.active_runner
            .lock()
            .unwrap()
            .as_ref()
            .and_then(|r| r.pacer_control().rate_override)
    };

    // Scale UP to 80 rps (500ms -> ~40 hits).
    c.scale_rate(ScaleRateRequest {
        run_id: String::new(),
        new_rate_per_sec: 80,
    })
    .await
    .unwrap();
    tokio::time::timeout(Duration::from_secs(3), async {
        while current_rate_override(&w_state) != Some(80.0) {
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    })
    .await
    .expect("scale up applied to pacer");
    tokio::time::sleep(Duration::from_millis(50)).await;
    let u0 = hits.load(Ordering::SeqCst);
    tokio::time::sleep(Duration::from_millis(500)).await;
    let scaled_up = hits.load(Ordering::SeqCst) - u0;
    assert!(
        scaled_up >= baseline * 2 && scaled_up >= 24,
        "expected scale-up >= 2x baseline ({baseline}) and >= 24, got {scaled_up}"
    );

    // Scale DOWN to 5 rps (600ms -> ~3 hits).
    c.scale_rate(ScaleRateRequest {
        run_id: String::new(),
        new_rate_per_sec: 5,
    })
    .await
    .unwrap();
    tokio::time::timeout(Duration::from_secs(3), async {
        while current_rate_override(&w_state) != Some(5.0) {
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    })
    .await
    .expect("scale down applied to pacer");
    tokio::time::sleep(Duration::from_millis(50)).await;
    let d0 = hits.load(Ordering::SeqCst);
    tokio::time::sleep(Duration::from_millis(600)).await;
    let scaled_down = hits.load(Ordering::SeqCst) - d0;
    assert!(
        scaled_down <= 7 && scaled_down < baseline,
        "expected scale-down <= 7 and < baseline ({baseline}), got {scaled_down}"
    );

    c.stop(StopRequest {
        run_id: String::new(),
        reason: "done".to_string(),
    })
    .await
    .unwrap();
    tokio::time::timeout(Duration::from_secs(5), w_handle)
        .await
        .expect("worker exited cleanly")
        .unwrap()
        .unwrap();

    let throttled = h.state.with_merger(|m| m.total_policy_throttled()).await;
    assert_eq!(
        throttled, 0,
        "ScaleRate must not trigger policy_throttled_total"
    );
    assert_eq!(h.state.total_http_failed(), 0);

    let _ = w_tx.send(true);
    server_task.abort();
    let _ = h.shutdown.send(true);
}

#[tokio::test]
async fn mtls_stream_metrics_rejects_non_worker_missing_pool_token_and_empty_streams() {
    use loadbench_cluster::authz::{SESSION_TOKEN_METADATA, WORKER_POOL_CN};
    use loadbench_cluster::pb::MetricsDeltaMsg;

    // 1. Operator cert & pool cert (0-frame and 1-frame behavior).
    let m_pool = mtls_harness(
        &[WORKER_POOL_CN],
        CoordinatorState::new("run-sm-pool", Duration::from_millis(100), None),
    )
    .await;

    let mut op = m_pool
        .connect(&m_pool.operator_cert, &m_pool.operator_key)
        .await;
    let err = op
        .stream_metrics(tokio_stream::empty::<MetricsDeltaMsg>())
        .await
        .unwrap_err();
    assert_eq!(err.code(), Code::PermissionDenied, "{err:?}");

    let mut pool = m_pool
        .connect(&m_pool.worker_cert, &m_pool.worker_key)
        .await;
    let err = pool
        .stream_metrics(tokio_stream::empty::<MetricsDeltaMsg>())
        .await
        .unwrap_err();
    assert_eq!(err.code(), Code::Unauthenticated, "{err:?}");

    let mut bad_tok = tonic::Request::new(tokio_stream::empty::<MetricsDeltaMsg>());
    bad_tok
        .metadata_mut()
        .insert(SESSION_TOKEN_METADATA, "00".repeat(32).parse().unwrap());
    assert_eq!(
        pool.stream_metrics(bad_tok).await.unwrap_err().code(),
        Code::Unauthenticated
    );

    let reg = pool
        .register_worker(RegisterWorkerRequest {
            worker_id: "pool-1".to_string(),
            join_token: String::new(),
            max_rps_cap: 0,
            max_in_flight_cap: 0,
            client_time_unix_ms: 1,
            features: None,
        })
        .await
        .unwrap()
        .into_inner();
    assert!(reg.accepted);

    let mut empty_valid = tonic::Request::new(tokio_stream::empty::<MetricsDeltaMsg>());
    empty_valid.metadata_mut().insert(
        SESSION_TOKEN_METADATA,
        reg.worker_session_token.parse().unwrap(),
    );
    assert_eq!(
        pool.stream_metrics(empty_valid).await.unwrap_err().code(),
        Code::InvalidArgument
    );

    let one_msg = MetricsDeltaMsg {
        worker_id: "pool-1".to_string(),
        run_id: "run-sm-pool".to_string(),
        bucket_seq: 1,
        elapsed_ms: 100,
        is_final: true,
        ..Default::default()
    };
    let mut one_valid = tonic::Request::new(tokio_stream::iter(vec![one_msg]));
    one_valid.metadata_mut().insert(
        SESSION_TOKEN_METADATA,
        reg.worker_session_token.parse().unwrap(),
    );
    let ack = pool.stream_metrics(one_valid).await.unwrap().into_inner();
    assert!(ack.accepted);
    assert_eq!(ack.last_bucket_seq, 1);

    // 2. Per-worker cert rejects 0-frame streams with InvalidArgument.
    let m_worker = mtls_harness(
        &["w-sm"],
        CoordinatorState::new("run-sm-pw", Duration::from_millis(100), None),
    )
    .await;
    let mut w = m_worker
        .connect(&m_worker.worker_cert, &m_worker.worker_key)
        .await;
    let err = w
        .stream_metrics(tokio_stream::empty::<MetricsDeltaMsg>())
        .await
        .unwrap_err();
    assert_eq!(err.code(), Code::InvalidArgument, "{err:?}");
}

#[tokio::test]
async fn mtls_pool_session_binding_is_pruned_on_worker_drop_and_prerun_prune() {
    use loadbench_cluster::authz::{SESSION_TOKEN_METADATA, WORKER_POOL_CN};
    use loadbench_cluster::pb::{HeartbeatRequest, LeaseUniqueBatchRequest, MetricsDeltaMsg};

    let m = mtls_harness(
        &[WORKER_POOL_CN],
        CoordinatorState::new("run-prune", Duration::from_millis(50), None),
    )
    .await;
    let mut pool = m.connect(&m.worker_cert, &m.worker_key).await;

    async fn register_pool_worker(c: &mut ClusterServiceClient<Channel>, id: &str) -> String {
        let reg = c
            .register_worker(RegisterWorkerRequest {
                worker_id: id.to_string(),
                join_token: String::new(),
                max_rps_cap: 0,
                max_in_flight_cap: 0,
                client_time_unix_ms: 1,
                features: None,
            })
            .await
            .unwrap()
            .into_inner();
        assert!(reg.accepted);
        reg.worker_session_token
    }

    async fn assert_rejected_unauth(c: &mut ClusterServiceClient<Channel>, id: &str, tok: &str) {
        let mut hb = tonic::Request::new(HeartbeatRequest {
            worker_id: id.to_string(),
            run_id: String::new(),
            seq: 99,
            active_vus: 0,
            sent_requests: 0,
        });
        hb.metadata_mut()
            .insert(SESSION_TOKEN_METADATA, tok.parse().unwrap());
        assert_eq!(
            c.heartbeat(hb).await.unwrap_err().code(),
            Code::Unauthenticated,
            "heartbeat must fail with Unauthenticated after session_bindings prune"
        );

        let mut sm0 = tonic::Request::new(tokio_stream::empty::<MetricsDeltaMsg>());
        sm0.metadata_mut()
            .insert(SESSION_TOKEN_METADATA, tok.parse().unwrap());
        assert_eq!(
            c.stream_metrics(sm0).await.unwrap_err().code(),
            Code::Unauthenticated
        );

        let mut sm1 = tonic::Request::new(tokio_stream::iter(vec![MetricsDeltaMsg {
            worker_id: id.to_string(),
            run_id: "run-prune".to_string(),
            bucket_seq: 1,
            elapsed_ms: 50,
            is_final: true,
            ..Default::default()
        }]));
        sm1.metadata_mut()
            .insert(SESSION_TOKEN_METADATA, tok.parse().unwrap());
        assert_eq!(
            c.stream_metrics(sm1).await.unwrap_err().code(),
            Code::Unauthenticated
        );

        let mut lease = tonic::Request::new(LeaseUniqueBatchRequest {
            worker_id: id.to_string(),
            run_id: "run-prune".to_string(),
            feeder_name: "src".to_string(),
            requested_rows: 1,
        });
        lease
            .metadata_mut()
            .insert(SESSION_TOKEN_METADATA, tok.parse().unwrap());
        assert_eq!(
            c.lease_unique_batch(lease).await.unwrap_err().code(),
            Code::Unauthenticated
        );
    }

    // 1. handle_worker_drop prunes session_bindings.
    let tok_drop = register_pool_worker(&mut pool, "pool-drop").await;
    let mut hb_ok = tonic::Request::new(HeartbeatRequest {
        worker_id: "pool-drop".to_string(),
        run_id: String::new(),
        seq: 1,
        active_vus: 0,
        sent_requests: 0,
    });
    hb_ok
        .metadata_mut()
        .insert(SESSION_TOKEN_METADATA, tok_drop.parse().unwrap());
    assert!(pool.heartbeat(hb_ok).await.is_ok());

    m.harness.state.handle_worker_drop("pool-drop").await;
    assert_rejected_unauth(&mut pool, "pool-drop", &tok_drop).await;

    // 2. prune_prerun_dropped_workers prunes session_bindings (lease = 3 * 50ms = 150ms).
    let tok_prerun = register_pool_worker(&mut pool, "pool-prerun").await;
    tokio::time::sleep(Duration::from_millis(200)).await;
    let pruned = m.harness.state.prune_prerun_dropped_workers().await;
    assert_eq!(pruned, vec!["pool-prerun"]);
    assert_rejected_unauth(&mut pool, "pool-prerun", &tok_prerun).await;

    // 3. prepare_start_run_slices_checked (stale_ids) prunes session_bindings.
    let tok_stale = register_pool_worker(&mut pool, "pool-stale").await;
    let mut sub_req = tonic::Request::new(ControlSubscribeRequest {
        worker_id: "pool-stale".to_string(),
        join_token: String::new(),
    });
    sub_req
        .metadata_mut()
        .insert(SESSION_TOKEN_METADATA, tok_stale.parse().unwrap());
    let stream = pool.control_stream(sub_req).await.unwrap().into_inner();
    drop(stream);
    tokio::time::timeout(Duration::from_secs(2), async {
        while m.harness.state.connected_control_count().await > 0 {
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    })
    .await
    .expect("control stream closed");

    m.harness
        .state
        .try_broadcast_start_run(start_cmd("run-prune"))
        .await
        .unwrap();
    assert_rejected_unauth(&mut pool, "pool-stale", &tok_stale).await;
}

#[tokio::test]
async fn force_stop_rpc_broadcasts_force_true_and_escalates_draining_worker() {
    use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};

    use loadbench_cluster::data_sync::prepare_worker_spec;
    use loadbench_cluster::pb::cluster_service_server::{ClusterService, ClusterServiceServer};
    use loadbench_cluster::pb::{
        AckUniqueBatchRequest, AckUniqueBatchResponse, ClusterLiveEvent, ControlAck,
        ControlCommand, FeederBundleChunk, FeederBundleRequest, HeartbeatRequest,
        HeartbeatResponse, LeaseUniqueBatchRequest, LeaseUniqueBatchResponse, MetricsAck,
        MetricsDeltaMsg, ObserveClusterRequest, ProtoBundleChunk, ProtoBundleRequest,
        RegisterWorkerResponse, WasmBundleChunk, WasmBundleRequest,
    };
    use loadbench_core::config::{EnvOptions, validate_str_with_env};
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::sync::{Notify, mpsc};
    use tokio_stream::wrappers::{ReceiverStream, TcpListenerStream};

    // 1. Direct ForceStop RPC sets StopCommand { force: true } (and Stop sets force: false).
    let h_rpc = start_coordinator(CoordinatorState::new(
        "run-force-rpc",
        Duration::from_millis(100),
        None,
    ))
    .await;
    let mut c_rpc = client(&h_rpc).await;
    let mut ctrl_stream = register_and_subscribe(&mut c_rpc, "w-rpc").await;

    let stop_ack = c_rpc
        .stop(StopRequest {
            run_id: String::new(),
            reason: "graceful".to_string(),
        })
        .await
        .unwrap()
        .into_inner();
    assert!(stop_ack.ok);
    assert_eq!(stop_ack.delivered_workers, 1);
    match next_command(&mut ctrl_stream).await {
        control_command::Payload::Stop(cmd) => {
            assert!(!cmd.force, "Stop must emit force=false");
            assert_eq!(cmd.reason, "graceful");
        }
        other => panic!("expected Stop, got {other:?}"),
    }

    let force_ack = c_rpc
        .force_stop(StopRequest {
            run_id: String::new(),
            reason: "immediate".to_string(),
        })
        .await
        .unwrap()
        .into_inner();
    assert!(force_ack.ok);
    assert_eq!(force_ack.delivered_workers, 1);
    assert!(force_ack.message.contains("force stopped"));
    match next_command(&mut ctrl_stream).await {
        control_command::Payload::Stop(cmd) => {
            assert!(cmd.force, "ForceStop must emit force=true");
            assert_eq!(cmd.reason, "immediate");
        }
        other => panic!("expected ForceStop, got {other:?}"),
    }
    let _ = h_rpc.shutdown.send(true);

    // 2. Live worker session (works in all feature builds, including --no-default-features):
    //    `Stop { force: false }` triggers stage 1 while keeping `control_stream` open during the
    //    active run task's drain window; a subsequent `Stop { force: true }` arrives on
    //    `control_stream` and calls `trigger_hard_stop()` (stage == 2).
    struct DrainMockCoordinator {
        ctrl_tx: std::sync::Mutex<Option<mpsc::Sender<Result<ControlCommand, tonic::Status>>>>,
        ctrl_ready: Arc<Notify>,
        metrics_draining: Arc<AtomicBool>,
        release_metrics: Arc<Notify>,
        heartbeat_calls: Arc<AtomicUsize>,
    }

    #[tonic::async_trait]
    impl ClusterService for DrainMockCoordinator {
        async fn register_worker(
            &self,
            _: tonic::Request<RegisterWorkerRequest>,
        ) -> Result<tonic::Response<RegisterWorkerResponse>, tonic::Status> {
            Ok(tonic::Response::new(RegisterWorkerResponse {
                accepted: true,
                reason: "ok".to_string(),
                run_id: "run-drain".to_string(),
                heartbeat_interval_ms: 30,
                lease_timeout_ms: 5_000,
                server_time_unix_ms: 1,
                worker_session_token: String::new(),
            }))
        }

        async fn heartbeat(
            &self,
            _: tonic::Request<HeartbeatRequest>,
        ) -> Result<tonic::Response<HeartbeatResponse>, tonic::Status> {
            self.heartbeat_calls.fetch_add(1, Ordering::SeqCst);
            Ok(tonic::Response::new(HeartbeatResponse {
                ok: true,
                server_time_unix_ms: 1,
                lease_extended: true,
                abort: false,
                abort_reason: String::new(),
            }))
        }

        type ControlStreamStream = ReceiverStream<Result<ControlCommand, tonic::Status>>;
        async fn control_stream(
            &self,
            _: tonic::Request<ControlSubscribeRequest>,
        ) -> Result<tonic::Response<Self::ControlStreamStream>, tonic::Status> {
            let (tx, rx) = mpsc::channel(16);
            *self.ctrl_tx.lock().unwrap() = Some(tx);
            self.ctrl_ready.notify_one();
            Ok(tonic::Response::new(ReceiverStream::new(rx)))
        }

        async fn stream_metrics(
            &self,
            request: tonic::Request<tonic::Streaming<MetricsDeltaMsg>>,
        ) -> Result<tonic::Response<MetricsAck>, tonic::Status> {
            let mut stream = request.into_inner();
            let mut last_seq = 0;
            while let Some(msg) = stream.message().await? {
                last_seq = msg.bucket_seq;
                if msg.is_final {
                    self.metrics_draining.store(true, Ordering::SeqCst);
                    let _ = tokio::time::timeout(
                        Duration::from_secs(3),
                        self.release_metrics.notified(),
                    )
                    .await;
                }
            }
            Ok(tonic::Response::new(MetricsAck {
                last_bucket_seq: last_seq,
                accepted: true,
            }))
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
        type StreamProtoBundleStream = ReceiverStream<Result<ProtoBundleChunk, tonic::Status>>;
        async fn stream_proto_bundle(
            &self,
            _: tonic::Request<ProtoBundleRequest>,
        ) -> Result<tonic::Response<Self::StreamProtoBundleStream>, tonic::Status> {
            Err(tonic::Status::unimplemented("unused"))
        }
        type StreamWasmBundleStream = ReceiverStream<Result<WasmBundleChunk, tonic::Status>>;
        async fn stream_wasm_bundle(
            &self,
            _: tonic::Request<WasmBundleRequest>,
        ) -> Result<tonic::Response<Self::StreamWasmBundleStream>, tonic::Status> {
            Err(tonic::Status::unimplemented("unused"))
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

    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let target_addr = listener.local_addr().unwrap();
    let target_task = tokio::spawn(async move {
        loop {
            let Ok((mut sock, _)) = listener.accept().await else {
                break;
            };
            tokio::spawn(async move {
                let mut buf = [0u8; 4096];
                while let Ok(n) = sock.read(&mut buf).await {
                    if n == 0 {
                        break;
                    }
                    if sock
                        .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok")
                        .await
                        .is_err()
                    {
                        break;
                    }
                }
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
    vus: 1
    duration: "30s"
scenarios:
  - name: "s1"
    steps:
      - name: "hit"
        get: "/ok"
"#
    );
    let validated = validate_str_with_env(
        &yaml,
        &std::collections::BTreeMap::<String, String>::new(),
        EnvOptions {
            allow_unresolved_env: false,
        },
    )
    .unwrap();
    let worker_spec = prepare_worker_spec(&validated.spec.unwrap()).unwrap();

    let mock_listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let mock_addr = mock_listener.local_addr().unwrap();
    let ctrl_ready = Arc::new(Notify::new());
    let metrics_draining = Arc::new(AtomicBool::new(false));
    let release_metrics = Arc::new(Notify::new());
    let heartbeat_calls = Arc::new(AtomicUsize::new(0));
    let mock_svc = Arc::new(DrainMockCoordinator {
        ctrl_tx: std::sync::Mutex::new(None),
        ctrl_ready: Arc::clone(&ctrl_ready),
        metrics_draining: Arc::clone(&metrics_draining),
        release_metrics: Arc::clone(&release_metrics),
        heartbeat_calls: Arc::clone(&heartbeat_calls),
    });
    let (mock_tx, mut mock_rx) = watch::channel(false);
    let svc_clone = Arc::clone(&mock_svc);
    let mock_server = tokio::spawn(async move {
        let incoming = TcpListenerStream::new(mock_listener);
        let _ = tonic::transport::Server::builder()
            .add_service(ClusterServiceServer::from_arc(svc_clone))
            .serve_with_incoming_shutdown(incoming, async move {
                while !*mock_rx.borrow() {
                    if mock_rx.changed().await.is_err() {
                        break;
                    }
                }
            })
            .await;
    });

    let ceiling = WorkerPolicyCeiling::from_file_and_overrides(
        None,
        &OperatorCliOverrides {
            allow_loopback: Some(true),
            ..Default::default()
        },
    )
    .unwrap();
    let w_state = Arc::new(WorkerRuntimeState::new("w-drain"));
    let (w_tx, w_rx) = watch::channel(false);
    let mock_sec = plaintext_security(mock_addr);
    let w_handle = tokio::spawn({
        let w_state = Arc::clone(&w_state);
        async move { run_worker_session(&mock_sec, "w-drain".to_string(), ceiling, w_state, w_rx).await }
    });

    tokio::time::timeout(Duration::from_secs(3), ctrl_ready.notified())
        .await
        .expect("worker subscribed to control_stream");
    let ctrl_tx = mock_svc.ctrl_tx.lock().unwrap().take().unwrap();

    let mut cmd = start_cmd("run-drain");
    cmd.spec_yaml = serde_json::to_string(&worker_spec).unwrap();
    cmd.target_url = worker_spec.target.clone();
    cmd.rate_per_sec = 0;
    cmd.vus = 1;
    cmd.max_in_flight = 4;
    cmd.max_rps = 0;
    cmd.duration_ms = 30_000;
    ctrl_tx
        .send(Ok(loadbench_cluster::pb::ControlCommand {
            command_seq: 1,
            payload: Some(control_command::Payload::StartRun(cmd)),
        }))
        .await
        .unwrap();

    let shutdown_signal = tokio::time::timeout(Duration::from_secs(5), async {
        loop {
            if let Some(sig) = w_state
                .active_runner
                .lock()
                .unwrap()
                .as_ref()
                .map(|r| Arc::clone(r.shutdown_signal()))
            {
                break sig;
            }
            tokio::time::sleep(Duration::from_millis(15)).await;
        }
    })
    .await
    .expect("active runner installed");

    tokio::time::sleep(Duration::from_millis(120)).await;
    // Send graceful Stop { force: false }.
    ctrl_tx
        .send(Ok(loadbench_cluster::pb::ControlCommand {
            command_seq: 2,
            payload: Some(control_command::Payload::Stop(
                loadbench_cluster::pb::StopCommand {
                    run_id: "run-drain".to_string(),
                    reason: "graceful".to_string(),
                    force: false,
                },
            )),
        }))
        .await
        .unwrap();

    tokio::time::timeout(Duration::from_secs(2), async {
        while shutdown_signal.stage() < 1 || !metrics_draining.load(Ordering::SeqCst) {
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    })
    .await
    .expect("graceful stop reached stage 1 while run task is draining");

    tokio::time::sleep(Duration::from_millis(150)).await;
    assert_eq!(shutdown_signal.stage(), 1);
    assert!(
        !w_handle.is_finished(),
        "control_stream must remain open while active_run_task drains within 5s grace window"
    );

    // Send ForceStop { force: true } on the still-open control_stream.
    ctrl_tx
        .send(Ok(loadbench_cluster::pb::ControlCommand {
            command_seq: 3,
            payload: Some(control_command::Payload::Stop(
                loadbench_cluster::pb::StopCommand {
                    run_id: "run-drain".to_string(),
                    reason: "force".to_string(),
                    force: true,
                },
            )),
        }))
        .await
        .unwrap();

    tokio::time::timeout(Duration::from_secs(2), async {
        while shutdown_signal.stage() < 2 {
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    })
    .await
    .expect("StopCommand { force: true } must call trigger_hard_stop() (stage 2)");

    release_metrics.notify_waiters();
    tokio::time::timeout(Duration::from_secs(2), w_handle)
        .await
        .expect("worker exited cleanly after ForceStop")
        .unwrap()
        .unwrap();

    let _ = w_tx.send(true);
    let _ = mock_tx.send(true);
    let _ = mock_server.await;
    target_task.abort();
}

use std::net::SocketAddr;
use std::path::PathBuf;
use std::process::ExitCode;
use std::sync::Arc;
use std::time::Duration;

use loadbench_cluster::data_sync::DEFAULT_MAX_BUNDLE_BYTES;
use loadbench_cluster::grpc::{CoordinatorState, WorkerRuntimeState, spawn_coordinator_server};
use loadbench_cluster::pb::StartRunCommand;
use loadbench_cluster::{ClusterError, EndpointSecurityConfig, WorkerPolicyCeiling};
use loadbench_core::config::{self, EnvOptions, ProcessEnv, Spec};
use loadbench_core::safety::{OperatorCliOverrides, OperatorPolicy};
use tokio::sync::watch;

use super::console::CoordinatorUiArgs;
use super::coordinator::{
    CoordinatorLoopOutcome, MinWorkersWait, coordinator_exit_code, derive_cluster_workload,
    finalize_coordinator_outcome, min_workers_wait_exit_code, run_coordinator_completion_loop,
    setup_or_auth_error_exit_code, shutdown_coordinator_server, wait_for_pruned_min_workers,
};
use super::{
    CoordinatorArgs, WorkerArgs, execute_coordinator, execute_worker, exit_code_for_cluster_error,
};
use crate::exit_codes::SigintLatch;

fn base_coordinator_args(listen: SocketAddr, spec: Option<PathBuf>) -> CoordinatorArgs {
    CoordinatorArgs {
        listen,
        ca: None,
        cert: None,
        key: None,
        token: None,
        heartbeat_interval: "1s".to_string(),
        allow_insecure_http: true,
        run_id: Some("cli-test-run".to_string()),
        on_worker_drop: "abort".to_string(),
        max_bundle_bytes: DEFAULT_MAX_BUNDLE_BYTES,
        spec,
        policy: None,
        allow_hosts: None,
        allow_loopback: false,
        allow_private_cidrs: false,
        allow_non_loopback_metrics: false,
        min_workers: 1,
        connections: None,
        tls_ca: None,
        max_cost_nano_usd: None,
        ui: CoordinatorUiArgs::default(),
    }
}

#[test]
fn coordinator_max_cost_usd_parses_to_exact_nano_usd_and_rejects_invalid_values() {
    use clap::Parser;

    #[derive(Parser)]
    struct Cli {
        #[command(flatten)]
        args: CoordinatorArgs,
    }

    let cli = Cli::try_parse_from(["coordinator", "--max-cost-usd", "0.5"]).unwrap();
    assert_eq!(cli.args.max_cost_nano_usd, Some(500_000_000));
    let cli = Cli::try_parse_from(["coordinator"]).unwrap();
    assert_eq!(cli.args.max_cost_nano_usd, None);
    for bad in ["0", "-2", "NaN", "inf", "abc"] {
        assert!(
            Cli::try_parse_from(["coordinator", "--max-cost-usd", bad]).is_err(),
            "--max-cost-usd {bad} must be rejected"
        );
    }
}

#[test]
fn mixed_specs_shard_connections_only_for_grpc_or_ws_steps() {
    let workload = |steps: &str, connections| {
        let yaml = format!(
            "version: \"1\"\nkind: mixed\ntarget: \"https://api.example.com\"\nphases:\n  - {{ name: p, executor: constant-vus, vus: 6, duration: 1s }}\nscenarios:\n  - name: s\n    steps:\n{steps}"
        );
        let doc = config::validate_str(&yaml).unwrap();
        let spec: Spec = serde_json::from_value(doc.value).unwrap();
        derive_cluster_workload(
            &spec,
            &OperatorPolicy::default().intersect(&spec.safety),
            connections,
        )
        .4
    };
    assert_eq!(workload("      - get: \"/\"\n", Some(2)), None);
    assert_eq!(workload("      - ws: {}\n", Some(2)), Some(2));
    assert_eq!(workload("      - grpc: { method: a.B/C }\n", None), Some(6));
}

#[test]
fn cli_coordinator_and_worker_invalid_tls_ca_exit_3() {
    let mut c_args = base_coordinator_args("127.0.0.1:0".parse().unwrap(), None);
    c_args.tls_ca = Some(PathBuf::from("/nonexistent_loadbench_ca_12345.pem"));
    assert_eq!(execute_coordinator(&c_args), ExitCode::from(3));

    let w_args = WorkerArgs {
        connect: "http://127.0.0.1:50051".to_string(),
        ca: None,
        cert: None,
        key: None,
        token: None,
        ca_pin: None,
        max_runs: None,
        worker_id: Some("w1".to_string()),
        allow_insecure_http: true,
        policy: None,
        max_rps: None,
        max_in_flight: None,
        allow_hosts: None,
        allow_loopback: false,
        allow_private_cidrs: false,
        tls_ca: Some(PathBuf::from("/nonexistent_loadbench_ca_12345.pem")),
    };
    assert_eq!(execute_worker(&w_args), ExitCode::from(3));
}

#[cfg(feature = "telemetry")]
#[test]
fn cli_coordinator_telemetry_ssrf_and_non_loopback_metrics_exit_3() {
    let dir = std::env::temp_dir().join(format!("lb_cli_coord_tel_{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();

    let ssrf_spec = dir.join("ssrf_tel.yaml");
    std::fs::write(
        &ssrf_spec,
        r#"
version: "1"
kind: "http"
target: "https://api.example.com"
telemetry:
  prometheus_remote_write:
    endpoint: "http://127.0.0.1:9999/api/v1/write"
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
    )
    .unwrap();
    let args_ssrf = base_coordinator_args("127.0.0.1:0".parse().unwrap(), Some(ssrf_spec));
    assert_eq!(execute_coordinator(&args_ssrf), ExitCode::from(3));

    let non_loopback_spec = dir.join("non_loopback_ms.yaml");
    std::fs::write(
        &non_loopback_spec,
        r#"
version: "1"
kind: "http"
target: "https://api.example.com"
telemetry:
  metrics_server:
    bind: "0.0.0.0:9090"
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
    )
    .unwrap();
    let args_nl = base_coordinator_args("127.0.0.1:0".parse().unwrap(), Some(non_loopback_spec));
    assert_eq!(execute_coordinator(&args_nl), ExitCode::from(3));

    let _ = std::fs::remove_dir_all(&dir);
}

#[cfg(feature = "protocols")]
#[test]
fn cli_coordinator_feature_parity_mismatch_exits_3() {
    use loadbench_cluster::grpc::{ConnectRetryConfig, connect_coordinator_client_with_retry};
    use loadbench_cluster::pb::{
        CompiledFeatures as PbCompiledFeatures, ControlSubscribeRequest, RegisterWorkerRequest,
    };

    let dir = std::env::temp_dir().join(format!("lb_cli_coord_parity_{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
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

    let spec_path = dir.join("grpc.yaml");
    std::fs::write(
        &spec_path,
        format!(
            r#"
version: "1"
kind: "grpc"
target: "http://127.0.0.1:50055"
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
        ),
    )
    .unwrap();

    // Pick a free ephemeral port for the coordinator CLI invocation.
    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = listener.local_addr().unwrap();
    drop(listener);

    let mut args = base_coordinator_args(addr, Some(spec_path));
    args.allow_loopback = true;

    let worker_thread = std::thread::spawn(move || {
        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        rt.block_on(async move {
            let sec = EndpointSecurityConfig {
                endpoint: format!("http://{addr}"),
                token: None,
                allow_insecure_http: true,
                ca_cert_pem: None,
                client_cert_pem: None,
                client_key_pem: None,
                ca_pin_sha256: None,
            };
            let retry_cfg = ConnectRetryConfig {
                max_attempts: 40,
                initial_backoff: Duration::from_millis(25),
                max_backoff: Duration::from_millis(100),
                max_elapsed: Duration::from_secs(5),
                connect_timeout: Duration::from_secs(1),
            };
            let (mut client, _) = connect_coordinator_client_with_retry(&sec, retry_cfg)
                .await
                .unwrap();
            client
                .register_worker(RegisterWorkerRequest {
                    worker_id: "slim-worker-cli".to_string(),
                    join_token: String::new(),
                    max_rps_cap: 0,
                    max_in_flight_cap: 0,
                    client_time_unix_ms: 1,
                    features: Some(PbCompiledFeatures {
                        protocols: false,
                        http3: false,
                        telemetry: false,
                        scripting: false,
                        object_store: false,
                        ..Default::default()
                    }),
                })
                .await
                .unwrap();
            let mut stream = client
                .control_stream(ControlSubscribeRequest {
                    worker_id: "slim-worker-cli".to_string(),
                    join_token: String::new(),
                })
                .await
                .unwrap()
                .into_inner();
            let _ = tokio::time::timeout(Duration::from_secs(3), stream.message()).await;
        });
    });

    let code = execute_coordinator(&args);
    let _ = worker_thread.join();
    assert_eq!(code, ExitCode::from(3));

    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn setup_or_auth_error_exit_code_gives_sigint_precedence() {
    assert_eq!(
        setup_or_auth_error_exit_code(true, crate::exit_codes::CONFIG),
        crate::exit_codes::SIGINT
    );
    assert_eq!(
        setup_or_auth_error_exit_code(true, crate::exit_codes::INTERNAL),
        crate::exit_codes::SIGINT
    );
    assert_eq!(
        setup_or_auth_error_exit_code(false, crate::exit_codes::CONFIG),
        crate::exit_codes::CONFIG
    );
    assert_eq!(
        setup_or_auth_error_exit_code(false, crate::exit_codes::INTERNAL),
        crate::exit_codes::INTERNAL
    );
}

#[test]
fn coordinator_exit_code_distinguishes_ctrl_c_130_from_breaker_2() {
    // (sigint, safety_aborted, cluster_internal_error)
    // Normal finish or operator stop (`Stop` RPC, dashboard, TUI `q`/`x`): 0.
    assert_eq!(coordinator_exit_code(false, false, false), 0);
    // Breaker / cost cap / `--on-worker-drop abort`: 2 (beats cluster internal error 4).
    assert_eq!(coordinator_exit_code(false, true, false), 2);
    assert_eq!(coordinator_exit_code(false, true, true), 2);
    // All workers lost or completion deadline timeout without a safety abort: 4.
    assert_eq!(coordinator_exit_code(false, false, true), 4);
    // SIGINT (incl. the TUI's Ctrl+C key) wins over everything (130 > 2 > 4).
    assert_eq!(coordinator_exit_code(true, false, false), 130);
    assert_eq!(coordinator_exit_code(true, true, false), 130);
    assert_eq!(coordinator_exit_code(true, false, true), 130);
    assert_eq!(coordinator_exit_code(true, true, true), 130);
    // D2: the superseded safety abort is reported on stderr.
    assert_eq!(
        crate::exit_codes::sigint_supersedes_abort_note(true, true),
        Some(crate::exit_codes::SIGINT_SUPERSEDES_ABORT_NOTE)
    );
}

#[tokio::test]
async fn finalize_coordinator_outcome_maps_stop_deadline_safety_and_sigint_precedence() {
    // 1. Operator stop before completion exits 0 without overwriting the stop reason.
    let op_state = CoordinatorState::new("run-op-stop", Duration::from_secs(5), None);
    let _ = op_state
        .broadcast_stop("run-op-stop", "operator stop")
        .await;
    let code = finalize_coordinator_outcome(
        &op_state,
        "run-op-stop",
        CoordinatorLoopOutcome::CompletedOrStopped {
            worker_drop_aborted: false,
        },
        false,
    )
    .await;
    assert_eq!(code, 0);
    assert_eq!(op_state.live_event().await.abort_reason, "operator stop");

    // 2. All workers lost exits 4 and emits aborted live event.
    let lost_state = CoordinatorState::new("run-lost", Duration::from_secs(5), None);
    let _ = lost_state
        .broadcast_stop("run-lost", "all workers dropped")
        .await;
    let code = finalize_coordinator_outcome(
        &lost_state,
        "run-lost",
        CoordinatorLoopOutcome::AllWorkersLost {
            worker_drop_aborted: false,
        },
        false,
    )
    .await;
    assert_eq!(code, 4);
    let lost_ev = lost_state.live_event().await;
    assert_eq!(lost_ev.status, "aborted");
    assert_eq!(lost_ev.abort_reason, "all workers dropped");

    // 3. Completion deadline timeout with safety abort (worker_drop_aborted) gives 2 > 4.
    let safety_deadline_state =
        CoordinatorState::new("run-safety-dl", Duration::from_secs(5), None);
    let code = finalize_coordinator_outcome(
        &safety_deadline_state,
        "run-safety-dl",
        CoordinatorLoopOutcome::CompletionDeadlineExceeded {
            missing_final_frames: 1,
            worker_drop_aborted: true,
        },
        false,
    )
    .await;
    assert_eq!(code, 2);

    // 4. Completion deadline timeout with SIGINT gives 130 > 4 and broadcasts ctrl-c stop.
    let sigint_deadline_state =
        CoordinatorState::new("run-sigint-dl", Duration::from_secs(5), None);
    let code = finalize_coordinator_outcome(
        &sigint_deadline_state,
        "run-sigint-dl",
        CoordinatorLoopOutcome::CompletionDeadlineExceeded {
            missing_final_frames: 2,
            worker_drop_aborted: false,
        },
        true,
    )
    .await;
    assert_eq!(code, 130);
    assert_eq!(
        sigint_deadline_state.live_event().await.abort_reason,
        "operator ctrl-c"
    );

    // 5. Completion deadline coinciding with an LLM cost cap safety abort returns 2 and
    // preserves the existing safety abort_reason rather than overwriting with deadline text.
    let cost_deadline_state = CoordinatorState::new("run-cost-dl", Duration::from_secs(5), None);
    let reason = cost_deadline_state
        .record_worker_llm_cost("w-1", 0, true)
        .expect("worker budget exhausted triggers cost cap");
    assert!(cost_deadline_state.safety_aborted().await);
    let _ = cost_deadline_state
        .broadcast_stop("run-cost-dl", &reason)
        .await;
    let code = finalize_coordinator_outcome(
        &cost_deadline_state,
        "run-cost-dl",
        CoordinatorLoopOutcome::CompletionDeadlineExceeded {
            missing_final_frames: 1,
            worker_drop_aborted: false,
        },
        false,
    )
    .await;
    assert_eq!(code, 2);
    assert_eq!(cost_deadline_state.live_event().await.abort_reason, reason);
}

#[tokio::test]
async fn coordinator_completion_deadline_exits_4_and_broadcasts_aborted_stop() {
    use loadbench_cluster::grpc::{ConnectRetryConfig, connect_coordinator_client_with_retry};
    use loadbench_cluster::pb::{
        CompiledFeatures as PbCompiledFeatures, ControlSubscribeRequest, RegisterWorkerRequest,
        control_command::Payload,
    };

    let run_id = "run-deadline-test";
    let state = Arc::new(CoordinatorState::new(run_id, Duration::from_secs(5), None));
    let (shutdown_tx, shutdown_rx) = watch::channel(false);
    let (addr, server_handle) = spawn_coordinator_server(
        "127.0.0.1:0".parse().expect("valid addr"),
        Arc::clone(&state),
        None,
        shutdown_rx,
    )
    .await
    .expect("spawn coordinator");

    let sec = EndpointSecurityConfig {
        endpoint: format!("http://{addr}"),
        token: None,
        allow_insecure_http: true,
        ca_cert_pem: None,
        client_cert_pem: None,
        client_key_pem: None,
        ca_pin_sha256: None,
    };
    let retry_cfg = ConnectRetryConfig {
        max_attempts: 20,
        initial_backoff: Duration::from_millis(10),
        max_backoff: Duration::from_millis(50),
        max_elapsed: Duration::from_secs(2),
        connect_timeout: Duration::from_secs(1),
    };
    let (mut client, _) = connect_coordinator_client_with_retry(&sec, retry_cfg)
        .await
        .expect("connect coordinator");
    client
        .register_worker(RegisterWorkerRequest {
            worker_id: "w-silent".to_string(),
            join_token: String::new(),
            max_rps_cap: 0,
            max_in_flight_cap: 0,
            client_time_unix_ms: 1,
            features: Some(PbCompiledFeatures::default()),
        })
        .await
        .expect("register worker");

    let mut control_stream = client
        .control_stream(ControlSubscribeRequest {
            worker_id: "w-silent".to_string(),
            join_token: String::new(),
        })
        .await
        .expect("subscribe control stream")
        .into_inner();

    tokio::time::timeout(Duration::from_secs(2), async {
        while state.connected_control_count().await < 1 {
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    })
    .await
    .expect("worker connected");

    let delivered = state
        .try_broadcast_start_run(StartRunCommand {
            run_id: run_id.to_string(),
            target_url: "http://127.0.0.1:8080".to_string(),
            rate_per_sec: 0,
            vus: 1,
            max_in_flight: 0,
            max_rps: 0,
            max_in_flight_limit: None,
            max_rps_limit: None,
            duration_ms: 100,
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
        })
        .await
        .expect("dispatch start run");
    assert_eq!(delivered, 1);

    let first_cmd = tokio::time::timeout(Duration::from_secs(2), control_stream.message())
        .await
        .expect("receive StartRun")
        .expect("stream ok")
        .expect("StartRun present");
    assert!(matches!(first_cmd.payload, Some(Payload::StartRun(_))));

    // Worker never sends `is_final = true` metrics; run completion loop with a short deadline.
    let sigint_latch = SigintLatch::spawn();
    let deadline = tokio::time::Instant::now() + Duration::from_millis(80);
    let outcome = tokio::time::timeout(
        Duration::from_secs(2),
        run_coordinator_completion_loop(&state, run_id, deadline, &sigint_latch),
    )
    .await
    .expect("completion loop ends at deadline");
    assert_eq!(
        outcome,
        CoordinatorLoopOutcome::CompletionDeadlineExceeded {
            missing_final_frames: 1,
            worker_drop_aborted: false,
        }
    );

    let exit_code = finalize_coordinator_outcome(&state, run_id, outcome, false).await;
    assert_eq!(exit_code, crate::exit_codes::INTERNAL);
    assert_eq!(exit_code, 4);

    let live = state.live_event().await;
    assert_eq!(live.status, "aborted");
    assert!(
        live.abort_reason
            .contains("1 worker(s) missing final metrics"),
        "unexpected abort_reason: {}",
        live.abort_reason
    );

    let stop_cmd = tokio::time::timeout(Duration::from_secs(2), control_stream.message())
        .await
        .expect("receive StopCommand")
        .expect("stream ok")
        .expect("StopCommand present");
    match stop_cmd.payload {
        Some(Payload::Stop(stop)) => {
            assert_ne!(stop.reason, "run completed");
            assert_eq!(stop.reason, live.abort_reason);
        }
        other => panic!("expected StopCommand, got {other:?}"),
    }

    drop(control_stream);
    shutdown_coordinator_server(shutdown_tx, server_handle).await;
}

#[test]
fn min_workers_wait_maps_operator_stop_to_0_and_sigint_to_130() {
    assert_eq!(
        min_workers_wait_exit_code(MinWorkersWait::Ready, false),
        None
    );
    assert_eq!(
        min_workers_wait_exit_code(MinWorkersWait::Ready, true),
        None
    );
    assert_eq!(
        min_workers_wait_exit_code(MinWorkersWait::Sigint, false),
        Some(130)
    );
    // Operator stop (RPC / dashboard / TUI `q`/`x`) before dispatch: nothing ran, exit 0.
    assert_eq!(
        min_workers_wait_exit_code(MinWorkersWait::Stopped, false),
        Some(0)
    );
    // The TUI's Ctrl+C key stops the run as a SIGINT (D1): 130.
    assert_eq!(
        min_workers_wait_exit_code(MinWorkersWait::Stopped, true),
        Some(130)
    );
}

#[tokio::test]
async fn min_workers_wait_reports_sigint_operator_stop_and_ready() {
    // Operator stop while waiting.
    let state = CoordinatorState::new("run-wait", Duration::from_millis(100), None);
    let latch = SigintLatch::spawn();
    let _ = state.broadcast_stop("run-wait", "operator stop").await;
    assert_eq!(
        wait_for_pruned_min_workers(&state, 1, "run-wait", &latch).await,
        MinWorkersWait::Stopped
    );
    assert!(
        !state.safety_aborted().await,
        "operator stop is no safety abort"
    );

    // A SIGINT received before the wait (e.g. during setup) is not missed.
    let state = CoordinatorState::new("run-wait", Duration::from_millis(100), None);
    let latch = SigintLatch::spawn();
    latch.signal().handle_sigint();
    assert_eq!(
        wait_for_pruned_min_workers(&state, 1, "run-wait", &latch).await,
        MinWorkersWait::Sigint
    );
    assert!(state.is_stopped(), "SIGINT broadcasts a stop");

    // A SIGINT arriving while waiting wakes the wait promptly.
    let state = CoordinatorState::new("run-wait", Duration::from_millis(100), None);
    let latch = SigintLatch::spawn();
    let signal = Arc::clone(latch.signal());
    let trigger = tokio::spawn(async move {
        tokio::time::sleep(Duration::from_millis(50)).await;
        signal.handle_sigint();
    });
    let wait = tokio::time::timeout(
        Duration::from_secs(5),
        wait_for_pruned_min_workers(&state, 1, "run-wait", &latch),
    )
    .await
    .expect("SIGINT ends the wait");
    assert_eq!(wait, MinWorkersWait::Sigint);
    trigger.await.expect("trigger task");

    // Enough workers (trivially: none required) and no stop: ready to dispatch.
    let state = CoordinatorState::new("run-wait", Duration::from_millis(100), None);
    let latch = SigintLatch::spawn();
    assert_eq!(
        wait_for_pruned_min_workers(&state, 0, "run-wait", &latch).await,
        MinWorkersWait::Ready
    );
}

#[cfg(feature = "http3")]
#[test]
fn cli_distributed_http3_merges_step_and_quic_handshake_series() {
    use std::net::{IpAddr, Ipv4Addr};
    use std::sync::atomic::{AtomicUsize, Ordering};

    use crate::commands::common::load_tls_ca_pem;
    use bytes::Bytes;
    use http::{Response, StatusCode};
    use loadbench_cluster::data_sync::prepare_worker_spec;
    use loadbench_cluster::grpc::{
        ConnectRetryConfig, CoordinatorState, WorkerRuntimeState, WorkerSessionOptions,
        run_worker_session_with_options, spawn_coordinator_server,
    };
    use loadbench_cluster::pb::StartRunCommand;
    use loadbench_cluster::{EndpointSecurityConfig, WorkerPolicyCeiling};
    use loadbench_core::config::{EnvOptions, ProcessEnv, validate_str_with_env};
    use loadbench_core::metrics::{MetricKey, StatusClass};
    use loadbench_core::safety::OperatorCliOverrides;
    use loadbench_core::transport::install_rustls_ring_provider;
    use quinn::crypto::rustls::QuicServerConfig;
    use rustls::pki_types::pem::PemObject;
    use rustls::pki_types::{CertificateDer, PrivateKeyDer};

    let rt = tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()
        .unwrap();

    rt.block_on(async move {
        install_rustls_ring_provider();
        let cert = rcgen::generate_simple_self_signed(vec![
            "127.0.0.1".to_owned(),
            "localhost".to_owned(),
        ])
        .expect("generate self-signed h3 cert");
        let cert_pem = cert.cert.pem();
        let key_pem = cert.signing_key.serialize_pem();
        let certs: Vec<CertificateDer<'static>> =
            CertificateDer::pem_slice_iter(cert_pem.as_bytes())
                .collect::<Result<Vec<_>, _>>()
                .expect("parse cert pem");
        let key = PrivateKeyDer::from_pem_slice(key_pem.as_bytes()).expect("parse key pem");

        let mut server_tls = rustls::ServerConfig::builder_with_provider(
            loadbench_core::transport::rustls_ring_provider(),
        )
        .with_safe_default_protocol_versions()
        .expect("tls protocol versions")
        .with_no_client_auth()
        .with_single_cert(certs, key)
        .expect("server tls config");
        server_tls.alpn_protocols = vec![b"h3".to_vec()];
        let quic_server_cfg = QuicServerConfig::try_from(server_tls).expect("quic server config");
        let server_cfg = quinn::ServerConfig::with_crypto(Arc::new(quic_server_cfg));

        let bind_addr = SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0);
        let server_endpoint =
            quinn::Endpoint::server(server_cfg, bind_addr).expect("bind h3 server");
        let h3_addr = server_endpoint.local_addr().expect("local addr");
        let h3_hits = Arc::new(AtomicUsize::new(0));
        let h3_hits_srv = Arc::clone(&h3_hits);
        let server_handle = tokio::spawn(async move {
            while let Some(incoming) = server_endpoint.accept().await {
                let hits = Arc::clone(&h3_hits_srv);
                tokio::spawn(async move {
                    let Ok(conn) = incoming.await else {
                        return;
                    };
                    let Ok(mut h3_conn) =
                        h3::server::Connection::new(h3_quinn::Connection::new(conn)).await
                    else {
                        return;
                    };
                    while let Ok(Some(resolver)) = h3_conn.accept().await {
                        let Ok((_req, mut stream)) = resolver.resolve_request().await else {
                            break;
                        };
                        hits.fetch_add(1, Ordering::SeqCst);
                        let resp = Response::builder()
                            .status(StatusCode::OK)
                            .header("content-type", "application/json")
                            .body(())
                            .unwrap();
                        if stream.send_response(resp).await.is_err() {
                            break;
                        }
                        if stream
                            .send_data(Bytes::from_static(br#"{"ok":true}"#))
                            .await
                            .is_err()
                        {
                            break;
                        }
                        let _ = stream.finish().await;
                    }
                });
            }
        });

        let dir = std::env::temp_dir().join(format!("lb_cli_h3_cluster_{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let ca_path = dir.join("h3_ca.pem");
        std::fs::write(&ca_path, cert_pem.as_bytes()).unwrap();
        let tls_ca_pem = load_tls_ca_pem(&ca_path).unwrap();

        let yaml = format!(
            r#"
version: "1"
kind: "http3"
target: "https://{h3_addr}"
phases:
  - name: "p1"
    executor: "constant-vus"
    vus: 2
    duration: "350ms"
scenarios:
  - name: "h3_flow"
    steps:
      - name: "ping"
        get: "/ping"
        checks:
          - status: 200
"#
        );
        let spec = validate_str_with_env(&yaml, &ProcessEnv, EnvOptions::default())
            .unwrap()
            .spec
            .unwrap();
        let worker_spec = prepare_worker_spec(&spec).unwrap();
        let spec_yaml = serde_json::to_string(&worker_spec).unwrap();

        let coord_state = Arc::new(CoordinatorState::new(
            "run-cli-h3",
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

        let mut w_handles = Vec::new();
        for id in ["w1", "w2"] {
            let s = sec.clone();
            let c = ceiling.clone();
            let st = Arc::new(WorkerRuntimeState::new(id));
            let (_tx, rx) = watch::channel(false);
            let opts = WorkerSessionOptions {
                tls_ca_pem: Some(tls_ca_pem.clone()),
                metrics_flush_interval: Some(Duration::from_millis(50)),
                ..WorkerSessionOptions::default()
            };
            w_handles.push(tokio::spawn(async move {
                run_worker_session_with_options(
                    &s,
                    id.to_string(),
                    c,
                    st,
                    rx,
                    ConnectRetryConfig::default(),
                    opts,
                )
                .await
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

        coord_state
            .broadcast_start_run_scheduled(StartRunCommand {
                run_id: "run-cli-h3".to_string(),
                target_url: spec.target.clone(),
                rate_per_sec: 0,
                vus: 2,
                max_in_flight: 2,
                max_rps: 0,
                max_in_flight_limit: Some(2),
                max_rps_limit: None,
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
            })
            .await;

        tokio::time::timeout(Duration::from_secs(5), async {
            while !coord_state.all_workers_finished().await {
                tokio::time::sleep(Duration::from_millis(20)).await;
            }
        })
        .await
        .unwrap();

        assert!(h3_hits.load(Ordering::SeqCst) >= 2);
        assert!(coord_state.total_http_reqs() >= 2);
        assert_eq!(coord_state.total_http_failed(), 0);

        let (step_count, handshake_count) = coord_state
            .with_merger(|merger| {
                let agg = merger.histogram_aggregator();
                let step_len = agg
                    .by_key(&MetricKey {
                        scenario: "h3_flow".to_string(),
                        step: "ping".to_string(),
                        status_class: StatusClass::Success2xx,
                        phase_id: None,
                    })
                    .map_or(0, |h| h.len());
                let hs_len = agg
                    .by_key(&MetricKey {
                        scenario: "h3_flow".to_string(),
                        step: "ping:quic_handshake".to_string(),
                        status_class: StatusClass::Success2xx,
                        phase_id: None,
                    })
                    .map_or(0, |h| h.len());
                (step_len, hs_len)
            })
            .await;
        assert!(
            step_count >= 2,
            "expected >= 2 h3 step samples, got {step_count}"
        );
        assert!(
            handshake_count >= 2,
            "expected >= 2 h3 quic_handshake samples, got {handshake_count}"
        );

        let _ = coord_state.broadcast_stop("run-cli-h3", "done").await;
        for h in w_handles {
            let _ = tokio::time::timeout(Duration::from_secs(2), h).await;
        }
        let _ = coord_tx.send(true);
        let _ = coord_handle.await;
        server_handle.abort();
        let _ = std::fs::remove_dir_all(&dir);
    });
}

#[test]
fn derive_cluster_workload_arrival_rate_computes_non_zero_max_in_flight() {
    let yaml = r#"
version: "1"
kind: "http"
target: "https://api.example.com"
phases:
  - name: "const_arr"
    executor: "constant-arrival-rate"
    rate: 12
    duration: "1s"
  - name: "ramp_arr"
    executor: "ramping-arrival-rate"
    start_rate: 5
    end_rate: 25
    duration: "1s"
scenarios:
  - name: "s1"
    steps:
      - get: "/"
"#;
    let doc = config::validate_str(yaml).unwrap();
    let spec: Spec = serde_json::from_value(doc.value).unwrap();
    let effective = OperatorPolicy::default().intersect(&spec.safety);
    let (rate, vus, max_in_flight, max_rps, _, _) =
        derive_cluster_workload(&spec, &effective, None);
    assert_eq!(rate, 25);
    assert_eq!(vus, 0);
    assert_eq!(max_in_flight, Some(64));
    assert_eq!(max_rps, None);
}

#[test]
fn derive_cluster_workload_preserves_none_zero_and_positive_ceilings() {
    let parse_spec = |yaml: &str| -> Spec {
        let doc = config::validate_str(yaml).unwrap();
        serde_json::from_value(doc.value).unwrap()
    };

    // 1. Plain constant-vus with no ceilings produces None for both max_in_flight and max_rps.
    let vu_spec = parse_spec(
        r#"
version: "1"
kind: "http"
target: "https://api.example.com"
phases:
  - name: "p1"
    executor: "constant-vus"
    vus: 4
    duration: "1s"
scenarios:
  - name: "s1"
    steps:
      - get: "/"
"#,
    );
    let uncapped = OperatorPolicy::default().intersect(&vu_spec.safety);
    let (rate, vus, mif, mrps, conns, _) = derive_cluster_workload(&vu_spec, &uncapped, None);
    assert_eq!((rate, vus, mif, mrps, conns), (0, 4, None, None, None));

    // 2. Policy/CLI Some(0) ceilings on constant-vus preserve Some(0).
    let zero_policy = OperatorPolicy {
        max_in_flight: Some(0),
        max_rps: Some(0),
        ..OperatorPolicy::default()
    }
    .intersect(&vu_spec.safety);
    let (_, _, mif_zero, mrps_zero, _, _) = derive_cluster_workload(&vu_spec, &zero_policy, None);
    assert_eq!(mif_zero, Some(0));
    assert_eq!(mrps_zero, Some(0));

    // 3. Policy Some(n) caps constant-vus demand cleanly.
    let capped_policy = OperatorPolicy {
        max_in_flight: Some(2),
        max_rps: Some(50),
        ..OperatorPolicy::default()
    }
    .intersect(&vu_spec.safety);
    let (_, _, mif_cap, mrps_cap, _, _) = derive_cluster_workload(&vu_spec, &capped_policy, None);
    assert_eq!(mif_cap, Some(2));
    assert_eq!(mrps_cap, Some(50));

    // 4. Phase-level explicit max_in_flight: 0 on VU or arrival-rate phase preserves Some(0).
    let phase_zero_spec = parse_spec(
        r#"
version: "1"
kind: "http"
target: "https://api.example.com"
phases:
  - name: "p1"
    executor: "constant-vus"
    vus: 4
    max_in_flight: 0
    duration: "1s"
scenarios:
  - name: "s1"
    steps:
      - get: "/"
"#,
    );
    let eff_phase_zero = OperatorPolicy::default().intersect(&phase_zero_spec.safety);
    let (_, _, mif_pz, mrps_pz, _, _) =
        derive_cluster_workload(&phase_zero_spec, &eff_phase_zero, None);
    assert_eq!(mif_pz, Some(0));
    assert_eq!(mrps_pz, None);

    // 5. Arrival-rate spec clamped by policy Some(0) and Some(10).
    let arr_spec = parse_spec(
        r#"
version: "1"
kind: "http"
target: "https://api.example.com"
phases:
  - name: "p1"
    executor: "constant-arrival-rate"
    rate: 20
    duration: "1s"
scenarios:
  - name: "s1"
    steps:
      - get: "/"
"#,
    );
    let eff_arr_zero = OperatorPolicy {
        max_in_flight: Some(0),
        max_rps: Some(0),
        ..OperatorPolicy::default()
    }
    .intersect(&arr_spec.safety);
    let (_, _, arr_mif0, arr_rps0, _, _) = derive_cluster_workload(&arr_spec, &eff_arr_zero, None);
    assert_eq!(arr_mif0, Some(0));
    assert_eq!(arr_rps0, Some(0));

    let eff_arr_10 = OperatorPolicy {
        max_in_flight: Some(10),
        max_rps: Some(15),
        ..OperatorPolicy::default()
    }
    .intersect(&arr_spec.safety);
    let (_, _, arr_mif10, arr_rps15, _, _) = derive_cluster_workload(&arr_spec, &eff_arr_10, None);
    assert_eq!(arr_mif10, Some(10));
    assert_eq!(arr_rps15, Some(15));
}

#[test]
fn derive_cluster_workload_multiphase_preserves_uncapped_vu_demand_and_phase_zero_cap() {
    use loadbench_cluster::grpc::apply_slice_to_worker_spec;

    let parse_spec = |yaml: &str| -> Spec {
        let doc = config::validate_str(yaml).unwrap();
        serde_json::from_value(doc.value).unwrap()
    };

    // 1. Uncapped constant-vus (10) + constant-vus (4, max_in_flight: 0).
    let vu_mixed = parse_spec(
        r#"
version: "1"
kind: "http"
target: "https://api.example.com"
phases:
  - name: "uncapped_vu"
    executor: "constant-vus"
    vus: 10
    duration: "1s"
  - name: "zero_vu"
    executor: "constant-vus"
    vus: 4
    max_in_flight: 0
    duration: "1s"
scenarios:
  - name: "s1"
    steps:
      - get: "/"
"#,
    );
    let uncapped = OperatorPolicy::default().intersect(&vu_mixed.safety);
    let (rate, vus, mif, mrps, conns, dur) = derive_cluster_workload(&vu_mixed, &uncapped, None);
    assert_eq!(
        (rate, vus, mif, mrps, conns, dur),
        (0, 10, Some(10), None, None, 2000)
    );

    let mut worker_vu_mixed = vu_mixed.clone();
    apply_slice_to_worker_spec(&mut worker_vu_mixed, 0, 5, Some(5), None);
    assert_eq!(worker_vu_mixed.phases[0].vus, Some(5));
    assert_eq!(worker_vu_mixed.phases[0].max_in_flight, Some(5));
    assert_eq!(worker_vu_mixed.phases[1].vus, Some(2));
    assert_eq!(worker_vu_mixed.phases[1].max_in_flight, Some(0));

    // 2. Uncapped constant-vus (10) + constant-arrival-rate (rate: 5, max_in_flight: 0).
    let vu_plus_arr_zero = parse_spec(
        r#"
version: "1"
kind: "http"
target: "https://api.example.com"
phases:
  - name: "uncapped_vu"
    executor: "constant-vus"
    vus: 10
    duration: "1s"
  - name: "zero_arr"
    executor: "constant-arrival-rate"
    rate: 5
    max_in_flight: 0
    duration: "1s"
scenarios:
  - name: "s1"
    steps:
      - get: "/"
"#,
    );
    let eff_arr_zero = OperatorPolicy::default().intersect(&vu_plus_arr_zero.safety);
    let (rate2, vus2, mif2, mrps2, conns2, dur2) =
        derive_cluster_workload(&vu_plus_arr_zero, &eff_arr_zero, None);
    assert_eq!(
        (rate2, vus2, mif2, mrps2, conns2, dur2),
        (5, 10, Some(10), None, None, 2000)
    );

    let mut worker_vu_arr = vu_plus_arr_zero.clone();
    apply_slice_to_worker_spec(&mut worker_vu_arr, 3, 5, Some(5), None);
    assert_eq!(worker_vu_arr.phases[0].vus, Some(5));
    assert_eq!(worker_vu_arr.phases[0].max_in_flight, Some(5));
    assert_eq!(worker_vu_arr.phases[1].rate, Some(3));
    assert_eq!(worker_vu_arr.phases[1].max_in_flight, Some(0));

    // 3. Uncapped constant-vus (10) + constant-vus (4, max_in_flight: 2).
    let vu_plus_capped_vu = parse_spec(
        r#"
version: "1"
kind: "http"
target: "https://api.example.com"
phases:
  - name: "uncapped_vu"
    executor: "constant-vus"
    vus: 10
    duration: "1s"
  - name: "capped_vu"
    executor: "constant-vus"
    vus: 4
    max_in_flight: 2
    duration: "1s"
scenarios:
  - name: "s1"
    steps:
      - get: "/"
"#,
    );
    let eff_capped = OperatorPolicy::default().intersect(&vu_plus_capped_vu.safety);
    let (_, vus3, mif3, _, _, _) = derive_cluster_workload(&vu_plus_capped_vu, &eff_capped, None);
    assert_eq!((vus3, mif3), (10, Some(10)));

    let mut worker_capped = vu_plus_capped_vu;
    apply_slice_to_worker_spec(&mut worker_capped, 0, 5, Some(5), None);
    assert_eq!(worker_capped.phases[0].max_in_flight, Some(5));
    assert_eq!(worker_capped.phases[1].max_in_flight, Some(2));
}

#[test]
fn derive_cluster_workload_multiphase_e2e_dispatch_and_worker_execution() {
    use loadbench_cluster::data_sync::prepare_worker_spec;
    use loadbench_cluster::grpc::{
        connect_coordinator_client, run_worker_session, spawn_coordinator_server,
    };
    use loadbench_cluster::pb::{
        CompiledFeatures as PbCompiledFeatures, ControlSubscribeRequest, RegisterWorkerRequest,
    };
    use std::sync::atomic::{AtomicUsize, Ordering};
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    let rt = tokio::runtime::Builder::new_multi_thread()
        .worker_threads(2)
        .enable_all()
        .build()
        .unwrap();

    rt.block_on(async move {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let target_addr = listener.local_addr().unwrap();
        let hits = Arc::new(AtomicUsize::new(0));
        let hits_srv = Arc::clone(&hits);
        let srv_handle = tokio::spawn(async move {
            loop {
                let Ok((mut stream, _)) = listener.accept().await else {
                    break;
                };
                let hits = Arc::clone(&hits_srv);
                tokio::spawn(async move {
                    let mut buf = [0u8; 1024];
                    let _ = stream.read(&mut buf).await;
                    hits.fetch_add(1, Ordering::SeqCst);
                    let resp =
                        "HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok";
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
  - name: "active_vu"
    executor: "constant-vus"
    vus: 4
    duration: "150ms"
  - name: "zero_arr"
    executor: "constant-arrival-rate"
    rate: 5
    max_in_flight: 0
    duration: "100ms"
scenarios:
  - name: "s1"
    steps:
      - get: "/"
"#
        );
        let spec = config::validate_str_with_env(&yaml, &ProcessEnv, EnvOptions::default())
            .unwrap()
            .spec
            .unwrap();
        let effective = OperatorPolicy::from_cli(&OperatorCliOverrides {
            allow_loopback: Some(true),
            ..Default::default()
        })
        .intersect(&spec.safety);
        let (rate_per_sec, vus, max_in_flight, max_rps, connections, total_duration_ms) =
            derive_cluster_workload(&spec, &effective, None);
        assert_eq!(rate_per_sec, 5);
        assert_eq!(vus, 4);
        assert_eq!(max_in_flight, Some(4));
        assert_eq!(max_rps, None);

        let worker_spec = prepare_worker_spec(&spec).unwrap();
        let spec_yaml = serde_json::to_string(&worker_spec).unwrap();

        let coord_state = Arc::new(CoordinatorState::new(
            "run-cli-multiphase-e2e",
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

        let w_state = Arc::new(WorkerRuntimeState::new("w1"));
        let (_w_tx, w_rx) = watch::channel(false);
        let w_sec = sec.clone();
        let w_st = Arc::clone(&w_state);
        let w_handle = tokio::spawn(async move {
            run_worker_session(&w_sec, "w1".to_string(), ceiling, w_st, w_rx).await
        });

        tokio::time::timeout(Duration::from_secs(3), async {
            while coord_state.connected_control_count().await < 1 {
                tokio::time::sleep(Duration::from_millis(15)).await;
            }
        })
        .await
        .unwrap();

        let require_ceiling_presence = max_in_flight.is_some() || max_rps.is_some();
        assert!(require_ceiling_presence);
        coord_state
            .check_and_bind_feature_parity_with_workload(
                &spec,
                &effective,
                require_ceiling_presence,
            )
            .await
            .unwrap();

        // Late-joining worker missing ceiling_presence must be rejected at register_worker
        // and control_stream once bound.
        let (mut legacy_client, _) = connect_coordinator_client(&sec).await.unwrap();
        let reg = legacy_client
            .register_worker(RegisterWorkerRequest {
                worker_id: "legacy-late".to_string(),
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
        assert!(!reg.accepted);
        assert!(reg.reason.contains("ceiling-presence"), "{}", reg.reason);
        let ctrl_err = legacy_client
            .control_stream(ControlSubscribeRequest {
                worker_id: "legacy-late".to_string(),
                join_token: String::new(),
            })
            .await
            .unwrap_err();
        assert_eq!(ctrl_err.code(), tonic::Code::FailedPrecondition);

        let (delivered, _) = coord_state
            .try_broadcast_start_run_scheduled(StartRunCommand {
                run_id: "run-cli-multiphase-e2e".to_string(),
                target_url: spec.target.clone(),
                rate_per_sec,
                vus,
                max_in_flight: max_in_flight.unwrap_or(0),
                max_rps: max_rps.unwrap_or(0),
                max_in_flight_limit: max_in_flight,
                max_rps_limit: max_rps,
                duration_ms: total_duration_ms,
                spec_yaml,
                connections,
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

        assert!(
            hits.load(Ordering::SeqCst) >= 1,
            "active VU phase must execute HTTP requests when another phase has max_in_flight=0"
        );
        assert!(coord_state.total_http_reqs() >= 1);
        assert_eq!(w_state.effective_max_in_flight.load(Ordering::SeqCst), 4);

        let _ = coord_state
            .broadcast_stop("run-cli-multiphase-e2e", "done")
            .await;
        drop(legacy_client);
        let _ = tokio::time::timeout(Duration::from_secs(2), w_handle).await;
        let _ = coord_tx.send(true);
        let _ = coord_handle.await;
        srv_handle.abort();
    });
}

#[test]
fn cli_coordinator_arrival_rate_per_vu_zero_max_in_flight_exits_3() {
    let dir = std::env::temp_dir().join(format!("lb_cli_h7_zero_{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let csv_path = dir.join("users.csv");
    std::fs::write(&csv_path, "id\n1\n2\n3\n").unwrap();
    let spec_path = dir.join("arr_zero.yaml");
    std::fs::write(
        &spec_path,
        format!(
            r#"
version: "1"
kind: "http"
target: "http://127.0.0.1:8080"
feeders:
  users:
    path: "{}"
    mode: "per_vu"
phases:
  - name: "p1"
    executor: "constant-arrival-rate"
    rate: 5
    max_in_flight: 0
    duration: "1s"
scenarios:
  - name: "s1"
    steps:
      - get: "/{{{{users.id}}}}"
"#,
            csv_path.display()
        ),
    )
    .unwrap();

    // Bind a port first; upfront validation must fail with exit 3 before binding.
    let occupied = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let occupied_addr = occupied.local_addr().unwrap();
    let args = base_coordinator_args(occupied_addr, Some(spec_path));
    assert_eq!(execute_coordinator(&args), ExitCode::from(3));

    drop(occupied);
    let _ = std::fs::remove_dir_all(&dir);
}

#[cfg(feature = "wasm-hooks")]
#[test]
fn cli_coordinator_invalid_wasm_hook_exits_3_without_binding_socket() {
    let dir = std::env::temp_dir().join(format!("lb_cli_h8_wasm_{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();

    // Case 1: missing .wasm file
    let missing_spec = dir.join("missing_wasm.yaml");
    std::fs::write(
        &missing_spec,
        r#"
version: "1"
kind: "http"
target: "http://127.0.0.1:8080"
hooks:
  before_request:
    wasm_path: "/nonexistent/loadbench_missing_hook.wasm"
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
    )
    .unwrap();

    // Keep the target socket bound: coordinator must exit 3 before attempting bind.
    let occupied = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let occupied_addr = occupied.local_addr().unwrap();
    let args_missing = base_coordinator_args(occupied_addr, Some(missing_spec));
    assert_eq!(execute_coordinator(&args_missing), ExitCode::from(3));

    // Case 2: invalid / non-module .wasm bytes
    let bad_wasm = dir.join("bad.wasm");
    std::fs::write(&bad_wasm, b"not-a-valid-wasm-binary").unwrap();
    let bad_spec = dir.join("bad_wasm.yaml");
    std::fs::write(
        &bad_spec,
        format!(
            r#"
version: "1"
kind: "http"
target: "http://127.0.0.1:8080"
hooks:
  before_request:
    wasm_path: "{}"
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
            bad_wasm.display()
        ),
    )
    .unwrap();
    let args_bad = base_coordinator_args(occupied_addr, Some(bad_spec));
    assert_eq!(execute_coordinator(&args_bad), ExitCode::from(3));

    drop(occupied);
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn exit_code_for_cluster_error_maps_wasm_hook_and_invalid_config_to_3() {
    let ds_err = ClusterError::DataSync(
        loadbench_cluster::data_sync::DataSyncError::InvalidConfig("bad wasm bundle".to_string()),
    );
    assert_eq!(exit_code_for_cluster_error(&ds_err), ExitCode::from(3));

    #[cfg(feature = "wasm-hooks")]
    {
        let wasm_err = ClusterError::Runner(loadbench_core::engine::RunnerError::WasmHook(
            loadbench_core::scripting::WasmHookError::Trap("trap".to_string()),
        ));
        assert_eq!(exit_code_for_cluster_error(&wasm_err), ExitCode::from(3));
    }
}

#[test]
fn cli_coordinator_unreadable_auth_secret_files_exit_3_before_binding() {
    let dir = std::env::temp_dir().join(format!("lb_cli_h1_h4_{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let occupied = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let occupied_addr = occupied.local_addr().unwrap();

    // H4: unreadable web_identity_token_file fails fast with exit 3 before binding.
    let web_id_spec = dir.join("web_id.yaml");
    std::fs::write(
        &web_id_spec,
        r#"
version: "1"
kind: "http"
target: "https://s3.us-east-1.amazonaws.com"
auth:
  aws_sigv4:
    service: "s3"
    region: "us-east-1"
    credentials: "web_identity"
    role_arn: "arn:aws:iam::123456789012:role/test"
    web_identity_token_file: "/nonexistent/loadbench_web_id_token"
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
    )
    .unwrap();
    assert_eq!(
        execute_coordinator(&base_coordinator_args(occupied_addr, Some(web_id_spec))),
        ExitCode::from(3)
    );

    // H1: unreadable mtls_client_rotation files fail fast with exit 3 before binding.
    let mtls_spec = dir.join("mtls.yaml");
    std::fs::write(
        &mtls_spec,
        r#"
version: "1"
kind: "http"
target: "https://api.example.com"
auth:
  mtls_client_rotation:
    client_cert: "/nonexistent/loadbench_client.crt"
    client_key: "/nonexistent/loadbench_client.key"
    refresh_interval: "1s"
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
    )
    .unwrap();
    assert_eq!(
        execute_coordinator(&base_coordinator_args(occupied_addr, Some(mtls_spec))),
        ExitCode::from(3)
    );

    drop(occupied);
    let _ = std::fs::remove_dir_all(&dir);
}

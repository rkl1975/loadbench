use std::process::ExitCode;
use std::sync::Arc;
use std::time::Duration;

use loadbench_cluster::grpc::{CoordinatorState, spawn_coordinator_server};
use loadbench_cluster::pb::StartRunCommand;
use loadbench_cluster::{ClusterError, EndpointSecurityConfig};
use tokio::sync::watch;

use super::super::coordinator::{
    CoordinatorLoopOutcome, MinWorkersWait, coordinator_exit_code, finalize_coordinator_outcome,
    min_workers_wait_exit_code, run_coordinator_completion_loop, setup_or_auth_error_exit_code,
    shutdown_coordinator_server, wait_for_pruned_min_workers,
};
use super::super::exit_code_for_cluster_error;
use crate::exit_codes::SigintLatch;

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
            feeder_bundles: Vec::new(),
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

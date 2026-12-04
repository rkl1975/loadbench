//! Warm-pool worker reset (M8 #176): a reused worker must start every run clean.

use std::sync::Arc;
use std::sync::atomic::Ordering;

#[cfg(feature = "llm")]
use loadbench_cluster::data_sync::{SecretEntry, SecretSet};
use loadbench_cluster::grpc::WorkerRuntimeState;
use loadbench_cluster::worker_reset::WorkerResetReport;
#[cfg(feature = "llm")]
use loadbench_cluster::worker_reset::WorkerRunState;
use loadbench_core::config::{Spec, validate_str};
use loadbench_core::engine::{RunnerOptions, ScenarioRunner};
use loadbench_core::safety::{CostLedger, OperatorCliOverrides, OperatorPolicy};
use loadbench_core::transport::{DnsMode, DnsResolver, TransportConfig};

const SPEC: &str = r#"
version: "1"
kind: "http"
target: "http://127.0.0.1:9"
phases:
  - name: "p1"
    executor: "constant-vus"
    vus: 1
    duration: "1s"
scenarios:
  - name: "s1"
    steps:
      - get: "/"
"#;

/// Attach `ledger` when the `llm` feature (which owns `with_cost_ledger`) is enabled.
fn runner_options(ledger: Arc<CostLedger>) -> RunnerOptions {
    #[cfg(feature = "llm")]
    {
        RunnerOptions::default().with_cost_ledger(ledger)
    }
    #[cfg(not(feature = "llm"))]
    {
        drop(ledger);
        RunnerOptions::default()
    }
}

async fn runner_with_ledger(state: &WorkerRuntimeState, ledger: Arc<CostLedger>) {
    let doc = validate_str(SPEC).unwrap();
    let spec: Spec = serde_json::from_value(doc.value).unwrap();
    let op = OperatorPolicy::from_cli(&OperatorCliOverrides {
        allow_loopback: Some(true),
        ..Default::default()
    });
    let eff = op.intersect(&spec.safety);
    let dns = Arc::new(DnsResolver::new(DnsMode::Cache).unwrap());
    let runner = ScenarioRunner::new_with_options(
        spec,
        eff,
        None,
        state.secret_store.redactor().clone(),
        TransportConfig::default(),
        dns,
        16,
        runner_options(ledger),
    )
    .await
    .unwrap();
    *state.active_runner.lock().unwrap() = Some(Arc::new(runner));
}

// The ledger is only wired into the runner with the `llm` feature.
#[cfg(feature = "llm")]
#[tokio::test]
async fn reset_after_exhausted_cost_cap_yields_fresh_state() {
    let state: Arc<WorkerRunState> = Arc::new(WorkerRuntimeState::new("w1"));
    let ledger = Arc::new(CostLedger::new(Some(1_000)));
    runner_with_ledger(&state, Arc::clone(&ledger)).await;

    // Exhaust the budget and trip every per-run flag.
    assert!(ledger.reserve(10_000).is_err());
    assert!(ledger.is_tripped());
    state.set_stopped("llm budget exhausted", true);
    state.local_abort_tripped.store(true, Ordering::SeqCst);
    state.partitioned.store(true, Ordering::SeqCst);
    state.run_completed.store(true, Ordering::SeqCst);
    state.pause_requested.store(true, Ordering::SeqCst);
    *state.session_token.lock().unwrap() = Some("dummy-session-token".to_string());
    state.effective_rate_per_sec.store(500, Ordering::SeqCst);
    *state.run_error.lock().unwrap() = Some("boom".to_string());
    assert!(
        state.secret_store.apply_secret_set(
            SecretSet::new(
                1,
                vec![SecretEntry {
                    name: "API_KEY".to_string(),
                    value: "super_secret_value_123".to_string(),
                    is_secret: true,
                }],
            )
            .with_taint_secrets(vec!["super_secret_value_123".to_string()])
        )
    );
    assert!(
        state
            .secret_store
            .redactor()
            .is_globally_tainted("super_secret_value_123")
    );
    // Runner holds a second reference to the ledger.
    assert!(Arc::strong_count(&ledger) >= 2);

    let report = state.reset().await;
    assert_eq!(
        report,
        WorkerResetReport {
            dropped_runner: true,
            secrets_cleared: 1,
            wasm_modules_cleared: 0,
        }
    );

    // Runner (and its CostLedger / ShutdownSignal) released.
    assert!(state.active_runner.lock().unwrap().is_none());
    assert_eq!(Arc::strong_count(&ledger), 1);
    for flag in [
        &state.aborted,
        &state.lease_expired,
        &state.local_abort_tripped,
        &state.partitioned,
        &state.run_completed,
        &state.pause_requested,
    ] {
        assert!(!flag.load(Ordering::SeqCst));
    }
    assert!(state.session_token().is_none());
    assert_eq!(state.effective_rate_per_sec.load(Ordering::SeqCst), 0);
    assert!(state.stop_reason.lock().unwrap().is_none());
    assert!(state.run_error.lock().unwrap().is_none());
    assert!(state.secret_store.current_secret_set().entries.is_empty());
    assert!(state.secret_store.current_taints().is_empty());
    assert!(
        !state
            .secret_store
            .redactor()
            .is_globally_tainted("super_secret_value_123")
    );

    // The next run gets a brand-new, untripped ledger on the same state.
    let fresh = Arc::new(CostLedger::new(Some(1_000)));
    runner_with_ledger(&state, Arc::clone(&fresh)).await;
    assert!(!fresh.is_tripped());
    assert!(fresh.reserve(500).is_ok());
}

#[tokio::test]
async fn reset_on_idle_state_is_a_noop_report() {
    let state = WorkerRuntimeState::new("w2");
    assert_eq!(state.reset().await, WorkerResetReport::default());
    // Idempotent.
    assert_eq!(state.reset().await, WorkerResetReport::default());
}

#[tokio::test]
async fn stale_run_generation_cannot_touch_next_run_state() {
    let state = Arc::new(WorkerRuntimeState::new("w-gen"));
    // Build a runner, then detach it from the state to drive installs by hand.
    runner_with_ledger(&state, Arc::new(CostLedger::new(None))).await;
    let runner = state.active_runner.lock().unwrap().take().unwrap();

    // Run 1 starts, then the session is reset (warm-pool reuse) while its task straggles.
    let g1 = state.begin_run_generation();
    assert!(state.install_runner(g1, Some(Arc::clone(&runner))));
    state.reset().await;
    assert!(!state.is_current_run(g1));

    // Run 2 starts on the same state.
    let g2 = state.begin_run_generation();
    assert!(state.install_runner(g2, Some(Arc::clone(&runner))));

    // The stale run-1 task finishing late must not clear run 2's runner or mark it complete,
    // nor record its error.
    assert!(!state.complete_run(g1));
    assert!(!state.install_runner(g1, None));
    state.record_run_error(g1, "stale".to_string());
    assert!(state.active_runner.lock().unwrap().is_some());
    assert!(!state.run_completed.load(Ordering::SeqCst));
    assert!(state.run_error.lock().unwrap().is_none());

    // The current run's own completion works.
    assert!(state.complete_run(g2));
    assert!(state.active_runner.lock().unwrap().is_none());
    assert!(state.run_completed.load(Ordering::SeqCst));
}

#[tokio::test]
async fn pending_pause_and_resume_are_serialized_with_runner_install() {
    let state = Arc::new(WorkerRuntimeState::new("w-pause"));
    runner_with_ledger(&state, Arc::new(CostLedger::new(None))).await;
    let runner = state.active_runner.lock().unwrap().take().unwrap();
    let g = state.begin_run_generation();

    // Pause before the runner exists is applied at install.
    state.set_paused(true);
    assert!(state.install_runner(g, Some(Arc::clone(&runner))));
    assert!(runner.is_paused());
    // Resume after install reaches the runner and clears the request.
    state.set_paused(false);
    assert!(!runner.is_paused());
    assert!(!state.pause_requested.load(Ordering::SeqCst));

    // Resume racing ahead of install: a cleared request means the new runner is not paused.
    let g2 = state.begin_run_generation();
    state.set_paused(true);
    state.set_paused(false);
    assert!(state.install_runner(g2, Some(Arc::clone(&runner))));
    assert!(!runner.is_paused());

    // Concurrent pause/resume storms always end consistent with the last request.
    for _ in 0..50 {
        let g = state.begin_run_generation();
        let s1 = Arc::clone(&state);
        let t = std::thread::spawn(move || {
            s1.set_paused(true);
            s1.set_paused(false);
        });
        state.install_runner(g, Some(Arc::clone(&runner)));
        t.join().unwrap();
        assert!(!state.pause_requested.load(Ordering::SeqCst));
        assert!(!runner.is_paused(), "resume lost to a late pending-pause");
    }
}

#[tokio::test]
async fn pending_scale_rate_is_applied_on_install_and_cleared_on_reset() {
    let state = Arc::new(WorkerRuntimeState::new("w-scale-reset"));
    runner_with_ledger(&state, Arc::new(CostLedger::new(None))).await;
    let runner = state.active_runner.lock().unwrap().take().unwrap();

    // Pre-install ScaleRate is recorded and applied when the runner is installed.
    let g1 = state.begin_run_generation();
    state.set_rate_override(42);
    assert!(state.rate_override_requested.load(Ordering::SeqCst));
    assert_eq!(state.effective_rate_per_sec.load(Ordering::SeqCst), 42);
    assert!(state.install_runner(g1, Some(Arc::clone(&runner))));
    assert_eq!(runner.pacer_control().rate_override, Some(42.0));

    // Live 0 -> > 0 transition sets zero max_rps ceiling then restores baseline_max_rps.
    state.set_rate_override(0);
    assert_eq!(
        runner.pacer_control().rate_override,
        Some(loadbench_core::engine::pacer::MIN_RATE_OVERRIDE_RPS)
    );
    assert_eq!(runner.live_metrics().max_rps, Some(0));

    state.set_rate_override(15);
    assert_eq!(runner.pacer_control().rate_override, Some(15.0));
    assert_eq!(runner.live_metrics().max_rps, None);

    // Reset clears rate_override_requested and baseline_max_rps so the next run starts clean.
    state.reset().await;
    assert!(!state.rate_override_requested.load(Ordering::SeqCst));
    assert_eq!(state.effective_rate_per_sec.load(Ordering::SeqCst), 0);

    runner_with_ledger(&state, Arc::new(CostLedger::new(None))).await;
    let runner2 = state.active_runner.lock().unwrap().take().unwrap();
    let g2 = state.begin_run_generation();
    assert!(state.install_runner(g2, Some(Arc::clone(&runner2))));
    assert_eq!(runner2.pacer_control().rate_override, None);
}

#[test]
fn warm_loop_error_classification() {
    use loadbench_cluster::ClusterError;
    use loadbench_cluster::worker_reset::is_recoverable_session_error;
    use std::time::Duration;
    for e in [
        ClusterError::LeaseExpired(Duration::from_secs(15)),
        ClusterError::Io(std::io::Error::from(std::io::ErrorKind::ConnectionRefused)),
        ClusterError::RegistrationRejected("run already started".to_string()),
        ClusterError::from(tonic::Status::unavailable("down")),
        ClusterError::from(tonic::Status::already_exists("live session")),
        ClusterError::from(tonic::Status::deadline_exceeded("slow")),
    ] {
        assert!(is_recoverable_session_error(&e), "{e}");
    }
    for e in [
        ClusterError::from(tonic::Status::unauthenticated("bad token")),
        ClusterError::from(tonic::Status::permission_denied("bad ou")),
        ClusterError::InvalidToken("bad".to_string()),
        ClusterError::CaPinMismatch {
            expected: "a".to_string(),
            actual: "b".to_string(),
        },
        ClusterError::PolicyViolation("http://x".to_string()),
    ] {
        assert!(!is_recoverable_session_error(&e), "{e}");
    }
}

#[tokio::test]
async fn warm_loop_survives_connect_errors_until_shutdown() {
    use loadbench_cluster::EndpointSecurityConfig;
    use loadbench_cluster::grpc::{ConnectRetryConfig, WorkerSessionOptions};
    use loadbench_cluster::worker_reset::run_warm_worker_loop;
    use std::time::Duration;

    // A port with nothing listening: every session fails to connect.
    let addr = std::net::TcpListener::bind("127.0.0.1:0")
        .unwrap()
        .local_addr()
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
    let retry = ConnectRetryConfig {
        max_attempts: 1,
        initial_backoff: Duration::from_millis(5),
        max_backoff: Duration::from_millis(5),
        max_elapsed: Duration::from_millis(200),
        connect_timeout: Duration::from_millis(200),
    };
    let state = Arc::new(WorkerRuntimeState::new("w-warm"));
    let (tx, rx) = tokio::sync::watch::channel(false);
    let loop_task = tokio::spawn(async move {
        run_warm_worker_loop(
            &sec,
            "w-warm".to_string(),
            loadbench_cluster::WorkerPolicyCeiling::default(),
            state,
            rx,
            retry,
            WorkerSessionOptions::default(),
            Some(3),
        )
        .await
    });
    tokio::time::sleep(Duration::from_millis(600)).await;
    assert!(
        !loop_task.is_finished(),
        "a connect error must not end the warm loop"
    );
    tx.send(true).unwrap();
    let res = tokio::time::timeout(Duration::from_secs(10), loop_task)
        .await
        .expect("loop exits promptly on shutdown")
        .unwrap();
    assert_eq!(res.unwrap(), 0);
}

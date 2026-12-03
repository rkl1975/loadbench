//! Warm-pool worker reset (M8 #176): a reused worker must start every run clean.

use std::sync::Arc;
use std::sync::atomic::Ordering;

use loadbench_cluster::data_sync::{SecretEntry, SecretSet};
use loadbench_cluster::grpc::WorkerRuntimeState;
use loadbench_cluster::worker_reset::{WorkerResetReport, WorkerRunState};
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
        RunnerOptions::default().with_cost_ledger(ledger),
    )
    .await
    .unwrap();
    *state.active_runner.lock().unwrap() = Some(Arc::new(runner));
}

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
            secrets_cleared: 1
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

//! Regression tests for `#338`: redaction before 200-byte error truncation,
//! mutex poison propagation, and paired permit/slot release in `replay_runner`.

use std::collections::HashMap;
use std::path::PathBuf;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};

use loadbench_core::safety::{MaxRpsLimiter, Redactor, SsrfPolicy};
use loadbench_core::transport::{
    DnsMode, DnsResolver, ShutdownController, TransportConfig, TransportPool,
};
use tokio::sync::Semaphore;
use tokio::task::JoinSet;

use super::{
    Accum, ReplayError, ReplayOptions, ReplaySummary, SlotGuard, allocate_slot,
    format_scrubbed_error, observe_replay_task_result, run_replay,
};
use crate::replay::ReplayFormat;

struct TempTrace(PathBuf);
impl Drop for TempTrace {
    fn drop(&mut self) {
        let _ = std::fs::remove_file(&self.0);
    }
}

#[test]
fn format_scrubbed_error_redacts_secret_crossing_200_byte_boundary() {
    let redactor = Redactor::new();
    let marker = "demo-replay-boundary-000000000000000000000";
    assert!(redactor.add_global_secret(marker));

    let prefix = "p".repeat(185);
    let raw = format!("{prefix} {marker} trailing context after boundary");
    assert!(raw.len() > 200);

    let formatted = format_scrubbed_error(&raw, &redactor);
    assert!(formatted.len() <= 200);
    assert!(formatted.contains("[REDACTED]"));
    assert!(!formatted.contains(marker));
    assert!(!formatted.contains(&marker[..8]));
}

#[test]
fn format_scrubbed_error_scrubs_inline_query_secret_crossing_200_bytes() {
    let redactor = Redactor::new();
    let marker = "demo-query-boundary-000000000000000000000";
    let prefix = format!(
        "transport failed for http://api.example.invalid/{}?",
        "a".repeat(130)
    );
    let raw = format!("{prefix}token={marker}&ok=1");
    assert!(prefix.len() + "token=".len() < 200);
    assert!(raw.len() > 200);

    let formatted = format_scrubbed_error(&raw, &redactor);
    assert!(formatted.len() <= 200);
    assert!(!formatted.contains(marker));
    assert!(!formatted.contains(&marker[..8]));
}

#[test]
fn format_scrubbed_error_preserves_short_non_secret_errors() {
    let redactor = Redactor::new();
    assert!(redactor.add_global_secret("demo-replay-boundary-000000000000000000000"));
    assert_eq!(
        format_scrubbed_error("connection refused", &redactor),
        "connection refused"
    );
}

#[test]
fn allocate_slot_rejects_empty_pool_and_poisoned_mutex() {
    let empty = Mutex::new(Vec::<usize>::new());
    let err = allocate_slot(&empty).expect_err("empty slot pool must fail instead of returning 0");
    assert!(matches!(err, ReplayError::Internal(ref m) if m.contains("exhausted")));

    let poisoned = Arc::new(Mutex::new(vec![0usize]));
    let poisoned_clone = Arc::clone(&poisoned);
    let _ = std::thread::spawn(move || {
        let _guard = poisoned_clone.lock().unwrap();
        panic!("poison slot mutex");
    })
    .join();

    let err =
        allocate_slot(&poisoned).expect_err("poisoned slot mutex must fail instead of returning 0");
    assert!(matches!(err, ReplayError::Internal(ref m) if m.contains("poisoned")));
}

#[tokio::test]
async fn observe_replay_task_result_propagates_internal_and_poison_errors() {
    let redactor = Redactor::new();
    let marker = "demo-panic-boundary-000000000000000000000";
    assert!(redactor.add_global_secret(marker));

    let accum = Arc::new(Mutex::new(Accum::default()));
    let mut summary = ReplaySummary::default();
    let mut internal_error = None;

    // 1. Task returning Internal error propagates directly.
    let mut tasks: JoinSet<Result<(), ReplayError>> = JoinSet::new();
    tasks.spawn(async move { Err(ReplayError::Internal("accum lock poisoned".to_string())) });
    let res = tasks.join_next().await.unwrap();
    observe_replay_task_result(res, &accum, &redactor, &mut summary, &mut internal_error);
    assert!(matches!(
        internal_error,
        Some(ReplayError::Internal(ref m)) if m.contains("accum lock poisoned")
    ));

    // 2. Task panic with secret crossing byte 200 scrubs before 200-byte key truncation.
    let mut internal_error = None;
    let mut tasks: JoinSet<Result<(), ReplayError>> = JoinSet::new();
    let panic_payload = format!("{} {marker} suffix", "e".repeat(130));
    tasks.spawn(async move {
        panic!("{panic_payload}");
    });
    let res = tasks.join_next().await.unwrap();
    observe_replay_task_result(res, &accum, &redactor, &mut summary, &mut internal_error);
    assert!(internal_error.is_none());
    assert_eq!(summary.task_panics, 1);
    {
        let guard = accum.lock().unwrap();
        let key = guard.error_counts.keys().next().unwrap();
        assert!(key.len() <= 200);
        assert!(key.contains("[REDACTED]"));
        assert!(!key.contains(&marker[..8]));
    }

    // 3. Poisoned accumulator mutex surfaces Internal error on subsequent task panic.
    let accum_clone = Arc::clone(&accum);
    let _ = std::thread::spawn(move || {
        let _guard = accum_clone.lock().unwrap();
        panic!("poison accum mutex");
    })
    .join();

    let mut internal_error = None;
    let mut tasks: JoinSet<Result<(), ReplayError>> = JoinSet::new();
    tasks.spawn(async move {
        panic!("boom with {marker}");
    });
    let res = tasks.join_next().await.unwrap();
    observe_replay_task_result(res, &accum, &redactor, &mut summary, &mut internal_error);
    match internal_error {
        Some(ReplayError::Internal(msg)) => {
            assert!(msg.contains("poisoned"));
            assert!(!msg.contains(&marker[..8]));
        }
        other => panic!("expected Internal error on poisoned accum, got {other:?}"),
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn slot_guard_returns_slot_before_releasing_semaphore_permit() {
    let permits = Arc::new(Semaphore::new(1));
    let free_slots = Arc::new(Mutex::new(vec![0usize]));

    for _ in 0..50 {
        let permit = Arc::clone(&permits).acquire_owned().await.unwrap();
        let slot =
            allocate_slot(&free_slots).expect("slot must always be pushed before permit drops");
        let free_slots_c = Arc::clone(&free_slots);
        tokio::spawn(async move {
            let _guard = SlotGuard {
                slot,
                free_slots: free_slots_c,
                _permit: permit,
            };
        });
    }

    let final_permit = permits.acquire_owned().await.unwrap();
    let slot = allocate_slot(&free_slots).unwrap();
    assert_eq!(slot, 0);
    drop(final_permit);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn join_set_reaping_surfaces_task_panics_and_frees_slots() {
    let accum = Arc::new(Mutex::new(Accum::default()));
    let free_slots = Arc::new(Mutex::new(vec![0usize]));
    let permits = Arc::new(Semaphore::new(1));
    let redactor = Redactor::new();
    let mut summary = ReplaySummary::default();
    let mut internal_error = None;
    let mut tasks: JoinSet<Result<(), ReplayError>> = JoinSet::new();

    for i in 0..3 {
        let permit = Arc::clone(&permits).acquire_owned().await.unwrap();
        let slot = allocate_slot(&free_slots).unwrap();
        let free_slots_c = Arc::clone(&free_slots);
        tasks.spawn(async move {
            let _guard = SlotGuard {
                slot,
                free_slots: free_slots_c,
                _permit: permit,
            };
            if i == 1 {
                panic!("synthetic worker panic");
            }
            Ok(())
        });
        let ie = &mut internal_error;
        while let Some(res) = tasks.try_join_next() {
            observe_replay_task_result(res, &accum, &redactor, &mut summary, ie);
        }
    }
    let ie = &mut internal_error;
    while let Some(res) = tasks.join_next().await {
        observe_replay_task_result(res, &accum, &redactor, &mut summary, ie);
    }

    assert!(internal_error.is_none());
    assert_eq!(summary.task_panics, 1);
    let acc = accum.lock().unwrap();
    assert_eq!(acc.failed, 1);
    assert_eq!(acc.error_counts.len(), 1);
    assert!(
        acc.error_counts
            .keys()
            .next()
            .unwrap()
            .contains("replay task failed:"),
        "expected panic error message, got {:?}",
        acc.error_counts
    );
    assert_eq!(free_slots.lock().unwrap().len(), 1);
    assert_eq!(permits.available_permits(), 1);
}

#[tokio::test]
async fn run_replay_scrubs_transport_error_with_secret_crossing_200_bytes() {
    static SEQ: AtomicUsize = AtomicUsize::new(0);

    let secret = "sec0val0boundary0cross01";
    let redactor = Redactor::new();
    assert!(redactor.add_global_secret(secret));

    // Build an RFC-valid multi-label hostname so `err.to_string()` spans byte 200 inside `secret`:
    // "DNS error: DNS lookup failed for host '" is 39 bytes.
    let label60 = "a".repeat(60);
    let pad26 = "b".repeat(26);
    let host = format!("{label60}.{label60}.{pad26}.{secret}.example");
    assert_eq!(
        39 + label60.len() + 1 + label60.len() + 1 + pad26.len() + 1,
        188
    );
    assert!(188 + secret.len() > 200);

    let trace_path = std::env::temp_dir().join(format!(
        "loadbench-replay-redact-{}-{}.ndjson",
        std::process::id(),
        SEQ.fetch_add(1, Ordering::SeqCst)
    ));
    std::fs::write(
        &trace_path,
        format!("{{\"time_iso8601\":\"2024-03-01T12:00:00+00:00\",\"request\":\"GET http://{host}/ping HTTP/1.1\"}}\n"),
    )
    .unwrap();
    let trace = TempTrace(trace_path);

    let mut options = ReplayOptions::new(None).unwrap();
    options.replay_recorded_hosts = true;
    let ssrf = SsrfPolicy {
        allow_hosts: vec![host.clone()],
        ..SsrfPolicy::default()
    };
    let dns = Arc::new(DnsResolver::with_static_records(
        DnsMode::Cache,
        HashMap::new(),
    ));
    let pool = Arc::new(
        TransportPool::new(TransportConfig::default(), dns, ShutdownController::new())
            .unwrap()
            .with_ssrf_policy(ssrf.clone()),
    );
    let limiter = MaxRpsLimiter::new(None);

    let summary = run_replay(
        &trace.0,
        ReplayFormat::Ndjson,
        &options,
        pool,
        &ssrf,
        &limiter,
        &redactor,
    )
    .await
    .unwrap();

    assert_eq!(summary.requests_sent, 1);
    assert_eq!(summary.failed, 1);
    assert!(!summary.error_counts.is_empty());
    for key in summary.error_counts.keys() {
        assert!(key.len() <= 200, "key exceeded 200 bytes: {key}");
        assert!(
            !key.contains(secret),
            "full secret leaked in error key: {key}"
        );
        assert!(
            !key.contains(&secret[..8]),
            "truncated secret prefix leaked in error key: {key}"
        );
    }
}

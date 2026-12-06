//! Library-level `find-limit` integration (#123/#125): drives [`run_find_limit`] with the real
//! [`RunnerProbeExecutor`] against a local mock server, without the CLI (the API the MCP
//! `find_limit` tool reuses).

use std::net::SocketAddr;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::{Duration, Instant};

use loadbench_core::config::{EnvOptions, ProcessEnv, Spec, validate_str_with_env};
use loadbench_core::engine::ScenarioRunner;
use loadbench_core::engine::find_limit::{
    FailureClass, FindLimitConfig, FindLimitStopReason, ProbeExecutor, ProbeRequest, RunnerFuture,
    RunnerProbeExecutor, run_find_limit,
};
use loadbench_core::safety::{OperatorCliOverrides, OperatorPolicy, Redactor, SsrfPolicy};
use loadbench_core::transport::{DnsMode, DnsResolver, TransportConfig};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;

/// Minimal keep-alive HTTP/1.1 server answering every request with `200` and counting hits.
async fn spawn_server(hits: Arc<AtomicUsize>) -> SocketAddr {
    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
    let addr = listener.local_addr().expect("addr");
    tokio::spawn(async move {
        while let Ok((mut sock, _)) = listener.accept().await {
            let hits = Arc::clone(&hits);
            tokio::spawn(async move {
                let mut buf = vec![0u8; 8192];
                let mut pending = Vec::new();
                loop {
                    let n = match sock.read(&mut buf).await {
                        Ok(0) | Err(_) => break,
                        Ok(n) => n,
                    };
                    pending.extend_from_slice(&buf[..n]);
                    while let Some(end) = pending.windows(4).position(|w| w == b"\r\n\r\n") {
                        pending.drain(..end + 4);
                        hits.fetch_add(1, Ordering::SeqCst);
                        if sock
                            .write_all(b"HTTP/1.1 200 OK\r\ncontent-length: 2\r\n\r\nok")
                            .await
                            .is_err()
                        {
                            return;
                        }
                    }
                }
            });
        }
    });
    addr
}

fn spec_for(addr: SocketAddr) -> Spec {
    let yaml = format!(
        "version: \"1\"\nkind: \"http\"\ntarget: \"http://{addr}\"\ntimeouts:\n  graceful_stop: \"1s\"\nphases:\n  - name: \"p\"\n    executor: \"constant-vus\"\n    vus: 1\n    duration: \"1s\"\nthresholds:\n  - \"http_req_failed < 0.01\"\nscenarios:\n  - name: \"s\"\n    steps:\n      - get: \"/\"\n"
    );
    validate_str_with_env(
        &yaml,
        &ProcessEnv,
        EnvOptions {
            allow_unresolved_env: false,
        },
    )
    .expect("valid spec")
    .spec
    .expect("typed spec")
}

fn factory(max_rps: Option<u64>) -> impl FnMut(Spec) -> RunnerFuture + Send + 'static {
    let effective_for = move |spec: &Spec| {
        OperatorPolicy::from_cli(&OperatorCliOverrides {
            allow_loopback: Some(true),
            max_rps,
            ..Default::default()
        })
        .intersect(&spec.safety)
    };
    let dns = Arc::new(DnsResolver::new(DnsMode::Cache).expect("dns"));
    move |spec: Spec| -> RunnerFuture {
        let effective = effective_for(&spec);
        let dns = Arc::clone(&dns);
        Box::pin(async move {
            ScenarioRunner::new(
                spec,
                effective,
                Some(SsrfPolicy {
                    allow_loopback: Some(vec![]),
                    ..SsrfPolicy::default()
                }),
                Redactor::new(),
                TransportConfig::default(),
                dns,
                64,
            )
            .await
        })
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn runner_executor_ramps_to_policy_ceiling_with_real_probes() {
    let hits = Arc::new(AtomicUsize::new(0));
    let addr = spawn_server(Arc::clone(&hits)).await;
    let config = FindLimitConfig {
        start_rate: 10,
        max_rate: 1_000,
        policy_max_rps: Some(40),
        step_duration: Duration::from_millis(400),
        warmup: Duration::from_millis(100),
        cooldown: Duration::from_millis(50),
        max_total_duration: Duration::from_secs(30),
        health: loadbench_core::engine::find_limit::GeneratorHealthGate {
            // Loaded CI hosts: keep the lag gate from masking the policy-ceiling behaviour.
            max_dispatch_lag_p99_ms: 500.0,
            ..Default::default()
        },
        ..FindLimitConfig::default()
    };
    let mut executor = RunnerProbeExecutor::new(spec_for(addr), factory(Some(40)), false);
    let outcome = run_find_limit(&config, &mut executor)
        .await
        .expect("search runs");

    let rates: Vec<u64> = outcome.probes.iter().map(|p| p.target_rps).collect();
    assert_eq!(rates.first().copied(), Some(10), "{outcome:#?}");
    assert_eq!(rates.last().copied(), Some(40), "{outcome:#?}");
    assert!(
        rates.windows(2).all(|w| w[1] > w[0] && w[1] <= 40),
        "{rates:?}"
    );
    assert!(
        (3..=6).contains(&rates.len()),
        "expected 3..=6 probes, got {rates:?}"
    );
    assert_eq!(outcome.stop_reason, FindLimitStopReason::PolicyCeiling);
    assert_eq!(outcome.max_sustainable_rps, Some(40));
    assert_eq!(outcome.best_probe, Some(outcome.probes.len() - 1));
    assert_eq!(outcome.rate_ceiling, 40);

    let details = executor.details();
    assert_eq!(details.len(), outcome.probes.len());
    for (probe, detail) in outcome.probes.iter().zip(details) {
        let obs = &probe.observation;
        assert!(probe.verdict.passed, "{probe:#?}");
        assert!(obs.thresholds_passed);
        assert_eq!(obs.error_rate, 0.0);
        assert!(obs.scheduled_iterations > 0);
        assert!(
            obs.achieved_rps > 0.0 && obs.achieved_rps <= probe.target_rps as f64 * 1.5,
            "{probe:#?} {:?}",
            detail.summary.completed_iterations
        );
        // Open-loop probes aggregate IterationClock::dispatch_lag into RunSummary.
        assert!(obs.dispatch_lag_p99_ms > 0.0);
        assert_eq!(obs.dispatch_lag_p99_ms, detail.summary.dispatch_lag_p99_ms);
        assert!(detail.service_latency.samples > 0);
    }
    // Total requests ≈ Σ rate × (warmup + step), where each probe runs for 0.5 s nominal.
    let expected_hits: f64 = rates.iter().map(|&r| r as f64 * 0.5).sum();
    let min_hits = (expected_hits * 0.5).floor() as usize;
    let max_hits = (expected_hits * 1.75).ceil() as usize;
    let total = hits.load(Ordering::SeqCst);
    assert!(
        (min_hits..=max_hits).contains(&total),
        "hits={total} expected≈{expected_hits} ({min_hits}..={max_hits})"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn runner_executor_enforces_probe_deadline() {
    let hits = Arc::new(AtomicUsize::new(0));
    let addr = spawn_server(Arc::clone(&hits)).await;
    let mut executor = RunnerProbeExecutor::new(spec_for(addr), factory(None), false);
    let started = Instant::now();
    let obs = executor
        .run_probe(&ProbeRequest {
            index: 0,
            target_rps: 20,
            warmup: Duration::ZERO,
            step_duration: Duration::from_secs(20),
            deadline: Duration::from_millis(500),
        })
        .await
        .expect("probe runs");
    let took = started.elapsed();
    // Graceful stop at 0.5 s; hard stop at most graceful_stop (1 s) later.
    assert!(took < Duration::from_secs(5), "took {took:?}");
    assert!(obs.elapsed < Duration::from_secs(5));
    assert!(hits.load(Ordering::SeqCst) < 100);
    assert_eq!(executor.details().len(), 1);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn runner_executor_zero_measured_load_fails_without_promoting_lo() {
    let hits = Arc::new(AtomicUsize::new(0));
    let addr = spawn_server(Arc::clone(&hits)).await;
    let config = FindLimitConfig {
        start_rate: 10,
        max_rate: 100,
        policy_max_rps: None,
        step_duration: Duration::from_millis(300),
        warmup: Duration::from_millis(100),
        cooldown: Duration::from_millis(20),
        max_total_duration: Duration::from_secs(10),
        ..FindLimitConfig::default()
    };
    // Enforce max_rps = 0 at the runner policy layer so all iterations are shed
    // even though completed_iterations increments.
    let mut executor = RunnerProbeExecutor::new(spec_for(addr), factory(Some(0)), false);
    let outcome = run_find_limit(&config, &mut executor)
        .await
        .expect("search runs");

    assert_eq!(outcome.max_sustainable_rps, None);
    assert_eq!(outcome.stop_reason, FindLimitStopReason::FailedAtStart);
    assert_eq!(outcome.bottleneck, Some(FailureClass::GeneratorSaturation));
    assert_eq!(outcome.probes.len(), 1);
    assert!(!outcome.probes[0].verdict.passed);
    assert_eq!(outcome.probes[0].observation.measured_requests, 0);
    assert_eq!(outcome.probes[0].observation.achieved_rps, 0.0);
    assert_eq!(hits.load(Ordering::SeqCst), 0);
}

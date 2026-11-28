//! Loopback benchmark harness integration tests (Issue #79).

use std::time::Duration;

use loadbench_core::metrics::bench::{
    BenchmarkConfig, read_process_rss_bytes, run_loopback_benchmark,
};

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn loopback_smoke_benchmark_reports_throughput_lag_and_rss() {
    let rss_before = read_process_rss_bytes().expect("RSS readable");
    assert!(rss_before > 0);

    let config = BenchmarkConfig {
        target_rps: 1_000.0,
        duration: Duration::from_millis(400),
        max_in_flight: 128,
        pool_connections: 8,
    };

    let result = run_loopback_benchmark(config)
        .await
        .expect("loopback smoke benchmark should succeed");

    assert!(
        result.completed_requests >= 200,
        "expected >= 200 completed requests in 400ms at 1000 RPS, got {}",
        result.completed_requests
    );
    assert_eq!(
        result.failed_requests, 0,
        "expected 0 failed requests in loopback smoke benchmark, got {}",
        result.failed_requests
    );
    assert!(result.achieved_rps > 0.0, "achieved_rps must be positive");
    assert!(
        result.rss_after_bytes > 0,
        "rss_after_bytes must be positive"
    );
    assert!(
        result.p99_timer_lag_us < 50_000,
        "p99 timer lag unexpectedly high in smoke test: {} us",
        result.p99_timer_lag_us
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "full high-RPS stress benchmark; run explicitly with --ignored in release mode"]
async fn loopback_high_rps_stress_benchmark() {
    let config = BenchmarkConfig {
        target_rps: 50_000.0,
        duration: Duration::from_secs(3),
        max_in_flight: 1024,
        pool_connections: 32,
    };

    let result = run_loopback_benchmark(config)
        .await
        .expect("loopback high-RPS stress benchmark should succeed");

    let json = serde_json::to_string_pretty(&result).expect("serialize benchmark result");
    println!("{json}");

    assert!(
        result.completed_requests > 10_000,
        "expected > 10,000 completed requests, got {}",
        result.completed_requests
    );
    assert_eq!(result.failed_requests, 0);
}

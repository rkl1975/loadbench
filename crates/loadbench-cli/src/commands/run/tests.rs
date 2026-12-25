use std::path::PathBuf;

#[cfg(not(feature = "http3"))]
use h3_quinn as _;
use loadbench_core::config::{self, EnvOptions, ProcessEnv, Spec};
#[cfg(not(feature = "http3"))]
use rcgen as _;

use super::RunArgs;

mod cli_flags;
mod feature_gates;
#[cfg(any(feature = "protocols", feature = "http3"))]
mod protocols;
mod report;

fn build_run_report(
    spec: &Spec,
    summary: &loadbench_core::engine::RunSummary,
    elapsed_secs: f64,
) -> loadbench_report::RunReport {
    let stats = loadbench_report::LatencyStats {
        samples: summary.http_reqs_total,
        min: 0.0,
        mean: summary.p50_service_ms,
        p50: summary.p50_service_ms,
        p90: summary.p95_service_ms,
        p95: summary.p95_service_ms,
        p99: summary.p99_service_ms,
        max: summary.p99_service_ms,
    };
    let (_, threshold_outcomes) =
        loadbench_core::engine::evaluate_run_thresholds_detailed(&spec.thresholds, summary);
    loadbench_report::assemble_run_report(
        loadbench_report::RunReportMetadata {
            run_id: loadbench_report::generate_run_id(),
            timestamp: loadbench_report::current_utc_timestamp(),
            target: spec.target.clone(),
            duration_secs: elapsed_secs,
        },
        summary,
        stats,
        &threshold_outcomes,
    )
}

fn minimal_spec(thresholds: Vec<String>) -> Spec {
    let mut yaml = String::from(
        "version: \"1\"\nkind: \"http\"\ntarget: \"https://staging.example.com\"\nphases:\n  - name: \"p1\"\n    executor: \"constant-arrival-rate\"\n    rate: 10\n    duration: \"1s\"\nscenarios:\n  - name: \"s1\"\n    steps:\n      - get: \"/\"\n",
    );
    if !thresholds.is_empty() {
        yaml.push_str("thresholds:\n");
        for t in thresholds {
            yaml.push_str(&format!("  - \"{t}\"\n"));
        }
    }
    config::validate_str_with_env(
        &yaml,
        &ProcessEnv,
        EnvOptions {
            allow_unresolved_env: false,
        },
    )
    .expect("valid spec")
    .spec
    .expect("materialized spec")
}

fn make_summary(p50_ms: f64, p95_ms: f64, p99_ms: f64) -> loadbench_core::engine::RunSummary {
    loadbench_core::engine::RunSummary {
        http_reqs_total: 200,
        http_req_failed: 0,
        error_rate: 0.0,
        retries_total: 0,
        check_failures_total: 0,
        extract_failures_total: 0,
        policy_throttled_total: 0,
        dropped_iterations: 0,
        interrupted_iterations: 0,
        completed_iterations: 200,
        p50_service_ms: p50_ms,
        p95_service_ms: p95_ms,
        p99_service_ms: p99_ms,
        p95_co_ms: p95_ms,
        aborted_by_circuit_breaker: false,
        aborted_by_sigint: false,
        feeder_exhausted_error: false,
        teardown: Default::default(),
        errors: Vec::new(),
        dispatch_lag_p99_ms: 0.0,
        ..Default::default()
    }
}

fn default_run_args(spec: PathBuf) -> RunArgs {
    RunArgs {
        max_cost_nano_usd: None,
        spec,
        dry_run: false,
        smoke: false,
        policy: None,
        allow_loopback: false,
        allow_private_cidrs: false,
        allow_hosts: None,
        max_rps: None,
        max_in_flight: None,
        output_json: None,
        baseline: None,
        min_samples: 100,
        diff_format: "markdown".to_string(),
        tui: false,
        no_tui: true,
        tls_ca: None,
        allow_non_loopback_metrics: false,
        repeat: 1,
        cooldown: "0s".to_string(),
        runs_dir: None,
        tags: Vec::new(),
    }
}

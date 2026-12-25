use std::collections::BTreeMap;
use std::net::SocketAddr;
use std::path::PathBuf;

use loadbench_core::safety::OperatorPolicy;
use loadbench_report::{
    EnvironmentFingerprint, GeneratorHealth, LatencyStats, RunReport, RunSummary, SCHEMA_VERSION,
};

use super::server::{DashboardConfig, DashboardState};

mod auth;
mod history_and_assets;
mod routes_control;

fn sample_report(run_id: &str, ts: &str, rps: f64, p95: f64) -> RunReport {
    RunReport {
        schema_version: SCHEMA_VERSION.to_string(),
        run_id: run_id.to_string(),
        timestamp: ts.to_string(),
        target: "https://api.example.com".to_string(),
        duration_secs: 10.0,
        environment: EnvironmentFingerprint::default(),
        generator_health: GeneratorHealth::default(),
        summary: RunSummary {
            http_reqs_total: 1000,
            http_req_failed: 5,
            error_rate: 0.005,
            rps,
            iterations_total: 1000,
            retries_total: 0,
            http_req_duration_ms: LatencyStats {
                samples: 1000,
                min: 2.0,
                mean: 18.0,
                p50: 12.0,
                p90: 40.0,
                p95,
                p99: p95 * 1.5,
                max: 120.0,
            },
            metrics: BTreeMap::new(),
            ..Default::default()
        },
        thresholds: Vec::new(),
        errors: Vec::new(),
        series: Vec::new(),
        repeat_runs: Vec::new(),
        capacity: None,
    }
}

fn loopback_state(runs_dir: PathBuf, max_rps: Option<u64>) -> DashboardState {
    let bind: SocketAddr = "127.0.0.1:9090".parse().unwrap();
    let cfg = DashboardConfig {
        bind,
        runs_dir,
        bearer_token: None,
        allowed_hosts: DashboardConfig::default_hosts(bind),
        allowed_origins: DashboardConfig::default_origins(bind, false),
        policy: OperatorPolicy {
            max_rps,
            ..OperatorPolicy::default()
        },
        tls: None,
        allow_insecure_http: false,
        oidc: None,
    };
    DashboardState::try_new(cfg).expect("loopback DashboardState::try_new")
}

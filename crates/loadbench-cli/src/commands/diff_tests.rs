use std::collections::BTreeMap;

use super::*;
use loadbench_report::{
    EnvironmentFingerprint, GeneratorHealth, LatencyStats, RunSummary, SCHEMA_VERSION,
};

fn write_fixture(path: &Path, run_id: &str, p95: f64, samples: u64, cpu_pct: f64, dropped: u64) {
    let report = RunReport {
        schema_version: SCHEMA_VERSION.to_string(),
        run_id: run_id.to_string(),
        timestamp: "2026-11-27T23:00:00Z".to_string(),
        target: "https://api.example.com".to_string(),
        duration_secs: 60.0,
        environment: EnvironmentFingerprint::default(),
        generator_health: GeneratorHealth {
            worker_cpu_pct: cpu_pct,
            dropped_iterations: dropped,
            ..Default::default()
        },
        summary: RunSummary {
            http_reqs_total: samples,
            http_req_failed: 0,
            error_rate: 0.0,
            rps: 100.0,
            iterations_total: samples,
            retries_total: 0,
            http_req_duration_ms: LatencyStats {
                samples,
                min: 5.0,
                mean: 25.0,
                p50: 20.0,
                p90: 40.0,
                p95,
                p99: p95 * 1.5,
                max: p95 * 2.0,
            },
            metrics: BTreeMap::new(),
            ..Default::default()
        },
        thresholds: vec![],
        errors: vec![],
        series: vec![],
        repeat_runs: vec![],
        capacity: None,
    };
    let mut f = std::fs::File::create(path).unwrap();
    report.write_json(&mut f, &Redactor::new()).unwrap();
}

#[test]
fn cli_diff_outputs_markdown_summary_and_exits_1_on_22pct_p95_regression() {
    let dir = std::env::temp_dir();
    let baseline_path = dir.join("loadbench_test_diff_baseline.json");
    let current_path = dir.join("loadbench_test_diff_current.json");

    write_fixture(&baseline_path, "baseline-1", 100.0, 200, 35.0, 0);
    write_fixture(&current_path, "current-1", 122.0, 200, 92.0, 3);

    let (md, code) = execute_diff(
        &baseline_path,
        &current_path,
        vec!["baseline_diff{metric:http_req_duration,quantile:p95} < +15%".to_string()],
        100,
        DiffFormat::Markdown,
    )
    .unwrap();

    assert_eq!(code, ExitCode::from(1));
    assert!(md.contains("+22.0%"));
    assert!(md.contains("FAIL"));
    assert!(md.contains("worker_cpu_pct=92.0%"));
    assert!(md.contains("dropped_iterations=3"));

    let _ = std::fs::remove_file(baseline_path);
    let _ = std::fs::remove_file(current_path);
}

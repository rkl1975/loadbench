//! `loadbench report` command implementation.

use std::path::Path;
use std::process::ExitCode;

use loadbench_core::safety::Redactor;
use loadbench_report::{DiffOptions, RunReport, diff_reports, render_html_report_with_baseline};

/// Execute `loadbench report <results.json> [-o report.html] [--baseline <baseline.json>]`.
pub fn execute_report(
    input_path: &Path,
    output_path: Option<&Path>,
    baseline_path: Option<&Path>,
) -> Result<String, String> {
    let report = RunReport::from_json_file(input_path)
        .map_err(|e| format!("failed to load report '{}': {e}", input_path.display()))?;

    let baseline = match baseline_path {
        Some(path) => Some(
            RunReport::from_json_file(path)
                .map_err(|e| format!("failed to load baseline '{}': {e}", path.display()))?,
        ),
        None => None,
    };

    let diff = match baseline.as_ref() {
        Some(base) => Some(
            diff_reports(base, &report, &DiffOptions::default())
                .map_err(|e| format!("failed to diff baseline: {e}"))?,
        ),
        None => None,
    };

    let redactor = Redactor::new();
    let html =
        render_html_report_with_baseline(&report, baseline.as_ref(), diff.as_ref(), &redactor)
            .map_err(|e| format!("failed to render HTML report: {e}"))?;

    if let Some(out) = output_path {
        std::fs::write(out, &html)
            .map_err(|e| format!("failed to write '{}': {e}", out.display()))?;
    }

    Ok(html)
}

/// CLI wrapper for `loadbench report`.
pub fn run_report(
    input_path: &Path,
    output_path: Option<&Path>,
    baseline_path: Option<&Path>,
) -> ExitCode {
    match execute_report(input_path, output_path, baseline_path) {
        Ok(html) => {
            if let Some(out) = output_path {
                println!("wrote: {}", out.display());
            } else {
                print!("{html}");
            }
            ExitCode::SUCCESS
        }
        Err(err) => {
            eprintln!("error: {err}");
            ExitCode::from(3)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use loadbench_report::{
        EnvironmentFingerprint, ErrorSample, GeneratorHealth, LatencyStats, RunSummary,
        SCHEMA_VERSION,
    };

    #[test]
    fn cli_report_renders_offline_html_with_redacted_secrets() {
        let dir = std::env::temp_dir();
        let results_path = dir.join("loadbench_test_results.json");
        let html_path = dir.join("loadbench_test_report.html");

        let report = RunReport {
            schema_version: SCHEMA_VERSION.to_string(),
            run_id: "cli-report-1".to_string(),
            timestamp: "2026-11-27T23:30:00Z".to_string(),
            target: "https://api.example.com/v1?api_key=leak_me_not".to_string(),
            duration_secs: 10.0,
            environment: EnvironmentFingerprint::capture(),
            generator_health: GeneratorHealth::default(),
            summary: RunSummary {
                http_reqs_total: 100,
                http_req_failed: 1,
                error_rate: 0.01,
                rps: 10.0,
                iterations_total: 100,
                retries_total: 0,
                http_req_duration_ms: LatencyStats {
                    samples: 100,
                    min: 2.0,
                    mean: 12.0,
                    p50: 10.0,
                    p90: 20.0,
                    p95: 25.0,
                    p99: 40.0,
                    max: 60.0,
                },
                metrics: Default::default(),
                ..Default::default()
            },
            thresholds: vec![],
            errors: vec![ErrorSample {
                scenario: "default".to_string(),
                step: "step_1".to_string(),
                status: Some(401),
                count: 1,
                message: "Authorization: Bearer cli_secret_token_987".to_string(),
            }],
            series: vec![],
            repeat_runs: vec![],
            capacity: None,
        };

        let json = report.to_json_string(&Redactor::new()).unwrap();
        std::fs::write(&results_path, json).unwrap();

        assert_eq!(
            run_report(&results_path, Some(&html_path), None),
            ExitCode::SUCCESS
        );
        let html = std::fs::read_to_string(&html_path).unwrap();
        assert!(html.contains("<!DOCTYPE html>"));
        assert!(!html.contains("cli_secret_token_987"));
        assert!(!html.contains("leak_me_not"));
        assert!(html.contains("[REDACTED]"));

        let _ = std::fs::remove_file(results_path);
        let _ = std::fs::remove_file(html_path);
    }
}

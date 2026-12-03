//! `loadbench diff` command implementation.

use std::path::Path;
use std::process::ExitCode;

use loadbench_core::safety::Redactor;
use loadbench_report::{
    DiffOptions, RunReport, diff_reports, diff_to_junit_xml, render_diff_summary,
};

/// Output format for `loadbench diff`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DiffFormat {
    Markdown,
    Json,
    Junit,
}

impl DiffFormat {
    /// Parse `--format` flag (`markdown`, `json`, `junit`).
    pub fn parse(raw: &str) -> Result<Self, String> {
        match raw.trim().to_ascii_lowercase().as_str() {
            "markdown" | "md" => Ok(Self::Markdown),
            "json" => Ok(Self::Json),
            "junit" | "xml" => Ok(Self::Junit),
            other => Err(format!(
                "unsupported diff format '{other}' (expected markdown, json, or junit)"
            )),
        }
    }
}

/// Execute `loadbench diff --baseline <baseline> <current>` and return the rendered report
/// along with the process [`ExitCode`] (`0` on pass, `1` on regression, `3` on input error).
pub fn execute_diff(
    baseline_path: &Path,
    current_path: &Path,
    thresholds: Vec<String>,
    min_samples: u64,
    format: DiffFormat,
) -> Result<(String, ExitCode), String> {
    let baseline = RunReport::from_json_file(baseline_path)
        .map_err(|e| format!("failed to load baseline '{}': {e}", baseline_path.display()))?;
    let current = RunReport::from_json_file(current_path)
        .map_err(|e| format!("failed to load current '{}': {e}", current_path.display()))?;

    let options = DiffOptions {
        min_samples,
        thresholds,
        ..Default::default()
    };

    let diff = diff_reports(&baseline, &current, &options)
        .map_err(|e| format!("failed to diff reports: {e}"))?;

    let redactor = Redactor::new();
    let rendered = match format {
        DiffFormat::Markdown => render_diff_summary(&diff, &redactor),
        DiffFormat::Json => diff
            .to_json_string(&redactor)
            .map_err(|e| format!("failed to serialize diff JSON: {e}"))?,
        DiffFormat::Junit => diff_to_junit_xml(&diff, &redactor),
    };

    Ok((rendered, ExitCode::from(diff.exit_code())))
}

/// CLI entrypoint for `loadbench diff`.
pub fn run_diff(
    baseline_path: &Path,
    current_path: &Path,
    thresholds: Vec<String>,
    min_samples: u64,
    format: &str,
) -> ExitCode {
    let parsed_format = match DiffFormat::parse(format) {
        Ok(f) => f,
        Err(msg) => {
            eprintln!("error: {msg}");
            return ExitCode::from(3);
        }
    };

    match execute_diff(
        baseline_path,
        current_path,
        thresholds,
        min_samples,
        parsed_format,
    ) {
        Ok((output, code)) => {
            print!("{output}");
            code
        }
        Err(err) => {
            eprintln!("error: {err}");
            ExitCode::from(3)
        }
    }
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeMap;

    use super::*;
    use loadbench_report::{
        EnvironmentFingerprint, GeneratorHealth, LatencyStats, RunSummary, SCHEMA_VERSION,
    };

    fn write_fixture(
        path: &Path,
        run_id: &str,
        p95: f64,
        samples: u64,
        cpu_pct: f64,
        dropped: u64,
    ) {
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
}

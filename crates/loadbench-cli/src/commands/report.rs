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
#[path = "report_tests.rs"]
mod tests;

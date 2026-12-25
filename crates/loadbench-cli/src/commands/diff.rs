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
#[path = "diff_tests.rs"]
mod tests;

//! `loadbench compare` subcommand handler (ADR-0013, #129).
//!
//! Statistically compares a current sample (repeat runs) against a baseline window and exits
//! `1` on a significant regression, `0` on pass or inconclusive, `3` on usage errors and `4`
//! on I/O errors.

use std::path::PathBuf;
use std::process::ExitCode;

use clap::Args;
use loadbench_core::safety::Redactor;
use loadbench_report::compare::{
    CompareOptions, CompareReport, CompareTest, DEFAULT_ALPHA, DEFAULT_COMPARE_MIN_SAMPLES,
    DEFAULT_MIN_EFFECT_PCT, compare_runs,
};
use loadbench_report::markdown::render_compare_summary;
use loadbench_report::stats::DEFAULT_MAD_THRESHOLD;
use loadbench_report::{LatencyStats, RunHistoryStore, RunReport};

/// Arguments for `loadbench compare`.
#[derive(Debug, Clone, Args)]
pub struct CompareArgs {
    /// Run-history directory holding runs persisted by `loadbench run --runs-dir`
    #[arg(long, value_name = "DIR")]
    pub runs_dir: Option<PathBuf>,
    /// Select the baseline window from runs carrying this tag (requires --runs-dir)
    #[arg(long, value_name = "TAG")]
    pub baseline_tag: Option<String>,
    /// Use only the most recent N runs of the baseline tag
    #[arg(long, default_value_t = 10, value_name = "N")]
    pub last_n: usize,
    /// Explicit baseline run JSON file (repeatable; combined with the tag window)
    #[arg(long, value_name = "PATH")]
    pub baseline: Vec<PathBuf>,
    /// Current run JSON file (repeatable)
    #[arg(long, value_name = "PATH")]
    pub current: Vec<PathBuf>,
    /// Take the current sample from the most recent runs with this tag (requires --runs-dir)
    #[arg(long, value_name = "TAG")]
    pub current_tag: Option<String>,
    /// Number of most recent runs of --current-tag to use as the current sample
    #[arg(long, default_value_t = 1, value_name = "N")]
    pub current_last_n: usize,
    /// Metric to compare (repeatable): http_req_duration, error_rate, or a named custom metric
    #[arg(long = "metric", value_name = "NAME")]
    pub metrics: Vec<String>,
    /// Quantile to compare (repeatable): min, mean, p50, p90, p95, p99, max (or value for error_rate)
    #[arg(long = "quantile", value_name = "Q")]
    pub quantiles: Vec<String>,
    /// Hypothesis test: welch or mann-whitney
    #[arg(long, default_value = "mann-whitney")]
    pub test: String,
    /// Family-wise significance level (Holm-Bonferroni)
    #[arg(long, default_value_t = DEFAULT_ALPHA)]
    pub alpha: f64,
    /// Minimum relative effect in percent for a significant difference to count as a regression
    #[arg(long, default_value_t = DEFAULT_MIN_EFFECT_PCT, value_name = "PERCENT")]
    pub min_effect: f64,
    /// Minimum samples per group (after MAD trimming) before a verdict is reached
    #[arg(long, default_value_t = DEFAULT_COMPARE_MIN_SAMPLES)]
    pub min_samples: usize,
    /// MAD outlier-trim threshold (robust z-score)
    #[arg(long, default_value_t = DEFAULT_MAD_THRESHOLD)]
    pub mad_threshold: f64,
    /// Output format (markdown, json, junit)
    #[arg(long, default_value = "markdown")]
    pub format: String,
    /// Write the rendered report to this path instead of stdout
    #[arg(long, value_name = "PATH")]
    pub output: Option<PathBuf>,
}

#[derive(Debug, Clone, Copy)]
enum Format {
    Markdown,
    Json,
    Junit,
}

fn parse_format(raw: &str) -> Result<Format, String> {
    match raw.trim().to_ascii_lowercase().as_str() {
        "markdown" | "md" => Ok(Format::Markdown),
        "json" => Ok(Format::Json),
        "junit" | "xml" => Ok(Format::Junit),
        other => Err(format!(
            "unsupported compare format '{other}' (expected markdown, json, or junit)"
        )),
    }
}

fn validate(args: &CompareArgs) -> Result<(CompareOptions, Format), String> {
    let format = parse_format(&args.format)?;
    let test = CompareTest::parse(&args.test)?;
    if !(args.alpha > 0.0 && args.alpha < 1.0) {
        return Err(format!("--alpha must be in (0, 1), got {}", args.alpha));
    }
    if !args.min_effect.is_finite() || args.min_effect < 0.0 {
        return Err("--min-effect must be a non-negative percentage".to_string());
    }
    if !args.mad_threshold.is_finite() || args.mad_threshold <= 0.0 {
        return Err("--mad-threshold must be greater than 0".to_string());
    }
    if args.min_samples < 2 {
        return Err("--min-samples must be at least 2".to_string());
    }
    if args.last_n == 0 || args.current_last_n == 0 {
        return Err("--last-n and --current-last-n must be at least 1".to_string());
    }
    if args.baseline_tag.is_none() && args.baseline.is_empty() {
        return Err("a baseline is required: pass --baseline-tag (with --runs-dir) and/or --baseline <run.json>".to_string());
    }
    if args.current_tag.is_none() && args.current.is_empty() {
        return Err("a current sample is required: pass --current <run.json> and/or --current-tag (with --runs-dir)".to_string());
    }
    if (args.baseline_tag.is_some() || args.current_tag.is_some()) && args.runs_dir.is_none() {
        return Err("--baseline-tag/--current-tag require --runs-dir".to_string());
    }
    let metrics = if args.metrics.is_empty() {
        vec!["http_req_duration".to_string()]
    } else {
        args.metrics.clone()
    };
    let quantiles = if args.quantiles.is_empty() {
        vec!["p95".to_string()]
    } else {
        args.quantiles.clone()
    };
    let error_rate_only = metrics.iter().all(|m| m == "error_rate");
    for q in &quantiles {
        let is_value = q.trim().eq_ignore_ascii_case("value");
        if (is_value && !error_rate_only)
            || (!is_value && LatencyStats::default().quantile(q).is_none())
        {
            return Err(format!(
                "unsupported --quantile '{q}' (expected min, mean, p50, p90, p95, p99, max, or value for error_rate)"
            ));
        }
    }
    Ok((
        CompareOptions {
            metrics,
            quantiles,
            test,
            alpha: args.alpha,
            min_effect_pct: args.min_effect,
            min_samples: args.min_samples,
            mad_threshold: args.mad_threshold,
        },
        format,
    ))
}

fn load_file(path: &std::path::Path, what: &str) -> Result<RunReport, String> {
    RunReport::from_json_file(path)
        .map_err(|e| format!("failed to load {what} '{}': {e}", path.display()))
}

/// Resolve the baseline window and current sample, then compare.
fn run_compare(
    args: &CompareArgs,
    options: &CompareOptions,
    redactor: &Redactor,
) -> Result<CompareReport, String> {
    let store = match &args.runs_dir {
        Some(dir) if args.baseline_tag.is_some() || args.current_tag.is_some() => Some(
            RunHistoryStore::open(dir, redactor)
                .map_err(|e| format!("failed to open runs dir '{}': {e}", dir.display()))?,
        ),
        _ => None,
    };

    let mut current: Vec<RunReport> = Vec::new();
    for path in &args.current {
        current.push(load_file(path, "current run")?);
    }
    if let (Some(tag), Some(store)) = (&args.current_tag, &store) {
        for entry in store.baseline_window(tag, args.current_last_n, &[]) {
            let report = store
                .load_report(&entry.run_id, redactor)
                .map_err(|e| format!("failed to load run '{}': {e}", entry.run_id))?;
            if !current.iter().any(|r| r.run_id == report.run_id) {
                current.push(report);
            }
        }
    }
    let current_ids: Vec<String> = current.iter().map(|r| r.run_id.clone()).collect();

    let mut baseline: Vec<RunReport> = Vec::new();
    for path in &args.baseline {
        baseline.push(load_file(path, "baseline run")?);
    }
    if let (Some(tag), Some(store)) = (&args.baseline_tag, &store) {
        // The current runs never count towards their own baseline.
        for entry in store.baseline_window(tag, args.last_n, &current_ids) {
            let report = store
                .load_report(&entry.run_id, redactor)
                .map_err(|e| format!("failed to load run '{}': {e}", entry.run_id))?;
            if !baseline.iter().any(|r| r.run_id == report.run_id) {
                baseline.push(report);
            }
        }
    }
    baseline.retain(|b| !current_ids.contains(&b.run_id));

    if baseline.is_empty() {
        eprintln!("warning: baseline window is empty; the comparison will be inconclusive");
    }
    if current.is_empty() {
        eprintln!("warning: current sample is empty; the comparison will be inconclusive");
    }

    Ok(compare_runs(&baseline, &current, options))
}

/// Execute `loadbench compare`.
pub fn execute_compare(args: &CompareArgs) -> ExitCode {
    let (options, format) = match validate(args) {
        Ok(v) => v,
        Err(msg) => {
            eprintln!("error: {msg}");
            return ExitCode::from(3);
        }
    };

    let redactor = Redactor::new();
    redactor.add_env_secrets(std::env::vars());

    let report = match run_compare(args, &options, &redactor) {
        Ok(r) => r,
        Err(msg) => {
            eprintln!("error: {}", redactor.scrub_str(&msg));
            return ExitCode::from(4);
        }
    };

    let rendered = match format {
        Format::Markdown => render_compare_summary(&report, &redactor),
        Format::Json => match report.to_json_string(&redactor) {
            Ok(j) => j,
            Err(e) => {
                eprintln!("error: failed to serialize compare JSON: {e}");
                return ExitCode::from(4);
            }
        },
        Format::Junit => loadbench_report::junit::compare_to_junit_xml(&report, &redactor),
    };

    for w in report.scrubbed(&redactor).inconclusive_warnings() {
        eprintln!("warning: {w}");
    }

    match &args.output {
        Some(path) => {
            if let Err(e) = std::fs::write(path, &rendered) {
                eprintln!("error: failed to write '{}': {e}", path.display());
                return ExitCode::from(4);
            }
        }
        None => {
            print!("{rendered}");
            if !rendered.ends_with('\n') {
                println!();
            }
        }
    }

    ExitCode::from(report.exit_code())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn base_args() -> CompareArgs {
        CompareArgs {
            runs_dir: None,
            baseline_tag: None,
            last_n: 10,
            baseline: vec![PathBuf::from("b.json")],
            current: vec![PathBuf::from("c.json")],
            current_tag: None,
            current_last_n: 1,
            metrics: vec![],
            quantiles: vec![],
            test: "mann-whitney".to_string(),
            alpha: 0.05,
            min_effect: 5.0,
            min_samples: 3,
            mad_threshold: 3.5,
            format: "markdown".to_string(),
            output: None,
        }
    }

    #[test]
    fn validate_accepts_defaults_and_rejects_bad_usage() {
        assert!(validate(&base_args()).is_ok());

        let mut a = base_args();
        a.baseline.clear();
        assert!(validate(&a).unwrap_err().contains("baseline is required"));

        let mut a = base_args();
        a.current.clear();
        assert!(validate(&a).unwrap_err().contains("current sample"));

        let mut a = base_args();
        a.baseline_tag = Some("main".into());
        assert!(validate(&a).unwrap_err().contains("--runs-dir"));

        let mut a = base_args();
        a.alpha = 1.5;
        assert!(validate(&a).is_err());

        let mut a = base_args();
        a.quantiles = vec!["p42".into()];
        assert!(validate(&a).unwrap_err().contains("--quantile"));

        let mut a = base_args();
        a.metrics = vec!["error_rate".into()];
        a.quantiles = vec!["value".into()];
        assert!(validate(&a).is_ok());

        let mut a = base_args();
        a.metrics = vec!["error_rate".into()];
        a.quantiles = vec!["VALUE".into()];
        assert!(validate(&a).is_ok());

        let mut a = base_args();
        a.metrics = vec!["http_req_duration".into()];
        a.quantiles = vec!["value".into()];
        assert!(validate(&a).unwrap_err().contains("--quantile"));

        let mut a = base_args();
        a.metrics = vec!["error_rate".into(), "http_req_duration".into()];
        a.quantiles = vec!["value".into()];
        assert!(validate(&a).unwrap_err().contains("--quantile"));

        let mut a = base_args();
        a.test = "anova".into();
        assert!(validate(&a).is_err());

        let mut a = base_args();
        a.format = "yaml".into();
        assert!(validate(&a).is_err());

        let mut a = base_args();
        a.min_samples = 1;
        assert!(validate(&a).is_err());
    }
}

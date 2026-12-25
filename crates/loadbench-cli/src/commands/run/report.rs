//! Report assembly, history persistence, LLM summary formatting, and baseline diffing.

use loadbench_core::config::Spec;
use loadbench_core::engine::DetailedRunSummary;
use loadbench_core::safety::Redactor;

/// Persist `report` into the run-history store at `dir`, applying `tags` when non-empty.
pub(super) fn persist_to_history(
    dir: &std::path::Path,
    report: &loadbench_report::RunReport,
    tags: &[String],
    redactor: &Redactor,
) -> Result<(), String> {
    let mut store = loadbench_report::RunHistoryStore::open(dir, redactor)
        .map_err(|e| format!("failed to open runs dir '{}': {e}", dir.display()))?;
    let entry = store
        .upsert_run(report, redactor)
        .map_err(|e| format!("failed to persist run to '{}': {e}", dir.display()))?;
    if !tags.is_empty() {
        store
            .tag_run(&entry.run_id, tags.to_vec())
            .map_err(|e| format!("failed to tag run '{}': {e}", entry.run_id))?;
    }
    eprintln!("persisted run {} to {}", entry.run_id, dir.display());
    Ok(())
}

pub(crate) fn build_run_report_with_details(
    spec: &Spec,
    detailed: &DetailedRunSummary,
    elapsed_secs: f64,
) -> loadbench_report::RunReport {
    loadbench_report::build_run_report_from_details(
        loadbench_report::RunReportMetadata {
            run_id: loadbench_report::generate_run_id(),
            timestamp: loadbench_report::current_utc_timestamp(),
            target: spec.target.clone(),
            duration_secs: elapsed_secs,
        },
        detailed,
    )
}

/// One-line console summary of the run's LLM telemetry (#113).
pub(super) fn format_llm_summary_line(
    llm: &loadbench_core::metrics::LlmTelemetrySummary,
) -> String {
    let finish = llm
        .finish_reasons
        .iter()
        .map(|(k, v)| format!("{k}:{v}"))
        .collect::<Vec<_>>()
        .join(",");
    let valid = llm
        .tool_call_valid_rate()
        .map_or_else(|| "-".to_string(), |r| format!("{:.2}%", r * 100.0));
    format!(
        "llm: requests={} ttft_p95={:.2}ms itl_p95={:.2}ms tpot_p95={:.2}ms \
         tok/s(in={:.1} out={:.1} cached={:.1}) rate_limited={} tool_call_valid={} finish={{{}}}",
        llm.calls,
        llm.ttft.p95_ms,
        llm.itl.p95_ms,
        llm.tpot.p95_ms,
        llm.input_tokens_per_sec,
        llm.output_tokens_per_sec,
        llm.cached_tokens_per_sec,
        llm.rate_limited,
        valid,
        finish,
    )
}

pub(crate) fn evaluate_baseline_diff(
    baseline_path: &std::path::Path,
    current: &loadbench_report::RunReport,
    spec_thresholds: &[String],
    min_samples: u64,
    format: crate::commands::diff::DiffFormat,
    redactor: &Redactor,
) -> Result<(String, bool), String> {
    let baseline = loadbench_report::RunReport::from_json_file(baseline_path)
        .map_err(|e| format!("failed to load baseline '{}': {e}", baseline_path.display()))?;

    let baseline_thresholds: Vec<String> = spec_thresholds
        .iter()
        .filter(|t| t.trim_start().starts_with("baseline_diff"))
        .cloned()
        .collect();

    let options = loadbench_report::DiffOptions {
        min_samples,
        thresholds: baseline_thresholds,
        ..Default::default()
    };

    let diff = loadbench_report::diff_reports(&baseline, current, &options)
        .map_err(|e| format!("failed to diff reports: {e}"))?;

    let rendered = match format {
        crate::commands::diff::DiffFormat::Markdown => {
            loadbench_report::render_diff_summary(&diff, redactor)
        }
        crate::commands::diff::DiffFormat::Json => diff
            .to_json_string(redactor)
            .map_err(|e| format!("failed to serialize diff JSON: {e}"))?,
        crate::commands::diff::DiffFormat::Junit => {
            loadbench_report::diff_to_junit_xml(&diff, redactor)
        }
    };

    Ok((rendered, diff.exit_code() != 0))
}

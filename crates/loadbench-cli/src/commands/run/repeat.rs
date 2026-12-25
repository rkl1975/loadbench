//! Repeat-run ceiling checks, sample aggregation, and representative selection.

use loadbench_core::config::Spec;
use loadbench_core::engine::DetailedRunSummary;

use super::report::build_run_report_with_details;

/// `true` once the elapsed repeat-loop time has reached the operator wall-clock ceiling.
pub(super) fn repeat_ceiling_reached(
    started: std::time::Instant,
    max_duration_secs: Option<u64>,
) -> bool {
    max_duration_secs.is_some_and(|secs| started.elapsed() >= std::time::Duration::from_secs(secs))
}

/// `true` if sleeping `cooldown` would reach or exceed the operator wall-clock ceiling.
pub(super) fn cooldown_exceeds_repeat_ceiling(
    started: std::time::Instant,
    cooldown: std::time::Duration,
    max_duration_secs: Option<u64>,
) -> bool {
    max_duration_secs.is_some_and(|secs| {
        started.elapsed().saturating_add(cooldown) >= std::time::Duration::from_secs(secs)
    })
}

pub(super) fn build_repeat_run_samples(
    spec: &Spec,
    runs: &[(DetailedRunSummary, f64)],
) -> Vec<loadbench_report::RepeatRunSample> {
    runs.iter()
        .enumerate()
        .map(|(i, (d, _))| {
            let run_summary = build_run_report_with_details(spec, d, 0.001).summary;
            loadbench_report::RepeatRunSample {
                run_index: i,
                http_req_duration_ms: run_summary.http_req_duration_ms,
                metrics: run_summary.metrics,
                error_rate: Some(run_summary.error_rate),
                http_reqs_total: Some(run_summary.http_reqs_total),
            }
        })
        .collect()
}

/// Index of the run with the median p95 (lower median for even counts), ties by position.
pub(super) fn representative_run_index(runs: &[(DetailedRunSummary, f64)]) -> usize {
    let mut order: Vec<usize> = (0..runs.len()).collect();
    order.sort_by(|&a, &b| {
        runs[a]
            .0
            .service_latency
            .p95_ms
            .total_cmp(&runs[b].0.service_latency.p95_ms)
            .then(a.cmp(&b))
    });
    order[(order.len() - 1) / 2]
}

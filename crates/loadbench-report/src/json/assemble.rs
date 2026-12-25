use std::collections::BTreeMap;

use crate::SCHEMA_VERSION;

use super::llm_metrics::{agentic_report_metrics, llm_report_metrics};
use super::schema::{
    EnvironmentFingerprint, ErrorSample, GeneratorHealth, LatencyStats, MetricSummary, RunReport,
    RunSummary, ThresholdOutcome,
};

/// Caller-supplied metadata for assembling a [`RunReport`] from engine run outputs.
#[derive(Debug, Clone)]
pub struct RunReportMetadata {
    pub run_id: String,
    pub timestamp: String,
    pub target: String,
    pub duration_secs: f64,
}

/// Assemble a [`RunReport`] from a [`loadbench_core::engine::DetailedRunSummary`]
/// and caller-supplied metadata, preserving generator health (`dispatch_lag_p99_ms`)
/// and coordinated-omission (`iteration_co_duration`) metrics identically across CLI and MCP.
#[must_use]
pub fn build_run_report_from_details(
    meta: RunReportMetadata,
    detailed: &loadbench_core::engine::DetailedRunSummary,
) -> RunReport {
    let stats = LatencyStats {
        samples: detailed.service_latency.samples,
        min: detailed.service_latency.min_ms,
        mean: detailed.service_latency.mean_ms,
        p50: detailed.service_latency.p50_ms,
        p90: detailed.service_latency.p90_ms,
        p95: detailed.service_latency.p95_ms,
        p99: detailed.service_latency.p99_ms,
        max: detailed.service_latency.max_ms,
    };
    let mut report =
        assemble_run_report(meta, &detailed.summary, stats, &detailed.threshold_outcomes);
    if detailed.co_latency.samples > 0 {
        report.summary.metrics.insert(
            "iteration_co_duration".to_string(),
            MetricSummary {
                unit: "ms".to_string(),
                stats: LatencyStats {
                    samples: detailed.co_latency.samples,
                    min: detailed.co_latency.min_ms,
                    mean: detailed.co_latency.mean_ms,
                    p50: detailed.co_latency.p50_ms,
                    p90: detailed.co_latency.p90_ms,
                    p95: detailed.co_latency.p95_ms,
                    p99: detailed.co_latency.p99_ms,
                    max: detailed.co_latency.max_ms,
                },
            },
        );
    }
    report
}

/// Assemble a [`RunReport`] from a [`loadbench_core::engine::RunSummary`], precomputed
/// [`LatencyStats`], and threshold outcomes.
#[must_use]
pub fn assemble_run_report(
    meta: RunReportMetadata,
    summary: &loadbench_core::engine::RunSummary,
    stats: LatencyStats,
    threshold_outcomes: &[loadbench_core::engine::RunThresholdOutcome],
) -> RunReport {
    let mut env = EnvironmentFingerprint::capture();
    env.target_host = Some(meta.target.clone());

    let thresholds = threshold_outcomes
        .iter()
        .map(|o| ThresholdOutcome {
            expression: o.expression.clone(),
            passed: o.passed,
            actual: o.actual.clone(),
            message: o.message.clone(),
        })
        .collect();

    let errors = summary
        .errors
        .iter()
        .map(|e| ErrorSample {
            scenario: e.scenario.clone(),
            step: e.step.clone(),
            status: e.status,
            count: 1,
            message: e.error.clone(),
        })
        .collect();

    let mut metrics = BTreeMap::new();
    if let Some(llm) = &summary.llm {
        metrics.extend(llm_report_metrics(llm));
    }
    if let Some(agentic) = &summary.agentic {
        metrics.extend(agentic_report_metrics(agentic));
    }

    RunReport {
        schema_version: SCHEMA_VERSION.to_string(),
        run_id: meta.run_id,
        timestamp: meta.timestamp,
        target: meta.target,
        duration_secs: meta.duration_secs,
        environment: env,
        generator_health: GeneratorHealth {
            worker_cpu_pct: 0.0,
            dropped_iterations: summary.dropped_iterations,
            policy_throttled_total: summary.policy_throttled_total,
            histogram_overflow_count: 0,
            dispatch_lag_p99_ms: summary.dispatch_lag_p99_ms,
        },
        summary: RunSummary {
            http_reqs_total: summary.http_reqs_total,
            http_req_failed: summary.http_req_failed,
            error_rate: summary.error_rate,
            rps: summary.http_reqs_total as f64 / meta.duration_secs.max(0.001),
            iterations_total: summary
                .completed_iterations
                .saturating_add(summary.interrupted_iterations),
            retries_total: summary.retries_total,
            http_req_duration_ms: stats,
            metrics,
            llm_cost: summary.llm_cost.clone(),
        },
        thresholds,
        errors,
        series: Vec::new(),
        repeat_runs: Vec::new(),
        capacity: None,
    }
}

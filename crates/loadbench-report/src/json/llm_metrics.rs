use std::collections::BTreeMap;

use super::schema::{LatencyStats, MetricSummary};

/// `llm_*` entries of `RunReport.summary.metrics` built from the run's LLM telemetry (#113):
/// latency distributions (`llm_ttft`, `llm_itl`, `llm_tpot`, `llm_e2e`, unit `ms`, only when they
/// have samples), token rates and totals, request / rate-limit / timeout / abort counts,
/// `llm_tool_call_valid_rate` (when tool calls were made) and `llm_finish_reason:<reason>` counts.
/// Scalar entries repeat the value in every stat field.
#[must_use]
pub fn llm_report_metrics(
    llm: &loadbench_core::metrics::LlmTelemetrySummary,
) -> BTreeMap<String, MetricSummary> {
    let mut out = BTreeMap::new();
    for (name, s) in [
        ("llm_ttft", &llm.ttft),
        ("llm_itl", &llm.itl),
        ("llm_tpot", &llm.tpot),
        ("llm_e2e", &llm.e2e),
    ] {
        if s.samples == 0 {
            continue;
        }
        out.insert(
            name.to_string(),
            MetricSummary {
                unit: "ms".to_string(),
                stats: LatencyStats {
                    samples: s.samples,
                    min: s.min_ms,
                    mean: s.mean_ms,
                    p50: s.p50_ms,
                    p90: s.p90_ms,
                    p95: s.p95_ms,
                    p99: s.p99_ms,
                    max: s.max_ms,
                },
            },
        );
    }
    let calls = llm.calls;
    for (name, unit, value) in [
        ("llm_tokens_per_sec", "tok/s", llm.output_tokens_per_sec),
        (
            "llm_output_tokens_per_sec",
            "tok/s",
            llm.output_tokens_per_sec,
        ),
        (
            "llm_input_tokens_per_sec",
            "tok/s",
            llm.input_tokens_per_sec,
        ),
        (
            "llm_cached_tokens_per_sec",
            "tok/s",
            llm.cached_tokens_per_sec,
        ),
        ("llm_input_tokens", "tokens", llm.input_tokens as f64),
        ("llm_output_tokens", "tokens", llm.output_tokens as f64),
        ("llm_cached_tokens", "tokens", llm.cached_tokens as f64),
        (
            "llm_reasoning_tokens",
            "tokens",
            llm.reasoning_tokens as f64,
        ),
        ("llm_requests", "count", calls as f64),
        ("llm_rate_limited", "count", llm.rate_limited as f64),
        ("llm_timed_out", "count", llm.timed_out as f64),
        ("llm_aborted", "count", llm.aborted as f64),
    ] {
        out.insert(name.to_string(), MetricSummary::scalar(unit, calls, value));
    }
    if let Some(rate) = llm.tool_call_valid_rate() {
        out.insert(
            "llm_tool_call_valid_rate".to_string(),
            MetricSummary::scalar("ratio", llm.tool_calls_total, rate),
        );
    }
    for (reason, count) in &llm.finish_reasons {
        out.insert(
            format!("llm_finish_reason:{reason}"),
            MetricSummary::scalar("count", calls, *count as f64),
        );
    }
    out
}

/// `summary.metrics` entries for a run's `agentic_loop` aggregate (M6 #118):
///
/// - `agent_turns` (unit `turns`): distribution of LLM requests per finished agent task;
///   `samples` = finished tasks.
/// - `agent_task_success_rate` (unit `ratio`): tasks that ended with `finish_reason == "stop"`
///   divided by finished tasks, repeated in every stat field; `samples` = finished tasks.
#[must_use]
pub fn agentic_report_metrics(
    agentic: &loadbench_core::metrics::AgenticSummary,
) -> Vec<(String, MetricSummary)> {
    let t = &agentic.turns_per_task;
    let rate = agentic.task_success_rate();
    vec![
        (
            loadbench_core::metrics::AGENT_TURNS_METRIC.to_string(),
            MetricSummary {
                unit: "turns".to_string(),
                stats: LatencyStats {
                    samples: t.samples,
                    min: t.min,
                    mean: t.mean,
                    p50: t.p50,
                    p90: t.p90,
                    p95: t.p95,
                    p99: t.p99,
                    max: t.max,
                },
            },
        ),
        (
            loadbench_core::metrics::AGENT_TASK_SUCCESS_RATE_METRIC.to_string(),
            MetricSummary {
                unit: "ratio".to_string(),
                stats: LatencyStats {
                    samples: agentic.tasks_finished,
                    min: rate,
                    mean: rate,
                    p50: rate,
                    p90: rate,
                    p95: rate,
                    p99: rate,
                    max: rate,
                },
            },
        ),
    ]
}

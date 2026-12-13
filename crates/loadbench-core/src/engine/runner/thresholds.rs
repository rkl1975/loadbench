//! Run-level threshold expression evaluation against [`RunSummary`] and
//! histogram-derived [`LatencyStatsMs`] / per-scenario [`ScenarioRunStats`].

use std::collections::BTreeMap;

use crate::thresholds::{ThresholdExpr, ThresholdMetric, ThresholdValue};

use super::types::{LatencyStatsMs, RunSummary, RunThresholdOutcome, ScenarioRunStats};

enum LatencySource<'a> {
    Full(&'a LatencyStatsMs),
    SummaryOnly {
        p50_ms: Option<f64>,
        p95_ms: f64,
        p99_ms: Option<f64>,
    },
}

impl LatencySource<'_> {
    fn quantile_us(&self, quantile: &str) -> Result<f64, String> {
        match self {
            Self::Full(stats) => stats
                .quantile_ms(quantile)
                .map(|ms| ms * 1000.0)
                .ok_or_else(|| format!("unsupported quantile '{quantile}'")),
            Self::SummaryOnly {
                p50_ms,
                p95_ms,
                p99_ms,
            } => match quantile.trim().to_ascii_lowercase().as_str() {
                "p50" | "0.5" | "0.50" => p50_ms
                    .map(|ms| ms * 1000.0)
                    .ok_or_else(|| format!("quantile '{quantile}' requires histogram stats")),
                "p95" | "0.95" => Ok(p95_ms * 1000.0),
                "p99" | "0.99" => p99_ms
                    .map(|ms| ms * 1000.0)
                    .ok_or_else(|| format!("quantile '{quantile}' requires histogram stats")),
                "min" | "mean" | "avg" | "p90" | "0.9" | "0.90" | "p99.9" | "p999" | "0.999"
                | "max" => Err(format!("quantile '{quantile}' requires histogram stats")),
                other => Err(format!("unsupported quantile '{other}'")),
            },
        }
    }
}

/// Evaluate `thresholds` strings against a [`RunSummary`], returning overall pass status
/// and per-expression [`RunThresholdOutcome`]s.
///
/// Fails closed (`passed = false`) on invalid syntax, unparseable RHS values, unknown
/// metrics/quantiles/scenarios, or incompatible units. Skips `baseline_diff{...}` (which
/// is evaluated separately with `--baseline`).
#[must_use]
pub fn evaluate_run_thresholds_detailed(
    thresholds: &[String],
    summary: &RunSummary,
) -> (bool, Vec<RunThresholdOutcome>) {
    evaluate_thresholds_inner(thresholds, summary, None, None, None)
}

/// Evaluate `thresholds` strings using genuine [`LatencyStatsMs`] and optional per-scenario
/// [`ScenarioRunStats`], returning overall pass status and per-expression outcomes.
#[must_use]
pub fn evaluate_thresholds_with_stats(
    thresholds: &[String],
    summary: &RunSummary,
    service_latency: &LatencyStatsMs,
    co_latency: Option<&LatencyStatsMs>,
    scenario_stats: Option<&BTreeMap<String, ScenarioRunStats>>,
) -> (bool, Vec<RunThresholdOutcome>) {
    evaluate_thresholds_inner(
        thresholds,
        summary,
        Some(service_latency),
        co_latency,
        scenario_stats,
    )
}

/// Evaluate `thresholds` strings against a [`RunSummary`].
///
/// Delegates to [`evaluate_run_thresholds_detailed`] and returns whether all evaluated
/// thresholds passed.
#[must_use]
pub fn evaluate_run_thresholds(thresholds: &[String], summary: &RunSummary) -> bool {
    evaluate_run_thresholds_detailed(thresholds, summary).0
}

fn evaluate_thresholds_inner(
    thresholds: &[String],
    summary: &RunSummary,
    service_latency: Option<&LatencyStatsMs>,
    co_latency: Option<&LatencyStatsMs>,
    scenario_stats: Option<&BTreeMap<String, ScenarioRunStats>>,
) -> (bool, Vec<RunThresholdOutcome>) {
    let mut outcomes = Vec::with_capacity(thresholds.len());
    let mut all_passed = true;

    for raw_expr in thresholds {
        let parsed = match ThresholdExpr::parse(raw_expr) {
            Ok(expr) => expr,
            Err(err) => {
                all_passed = false;
                outcomes.push(RunThresholdOutcome {
                    expression: raw_expr.clone(),
                    passed: false,
                    actual: None,
                    message: Some(err.to_string()),
                });
                continue;
            }
        };

        if parsed.metric == ThresholdMetric::BaselineDiff {
            continue;
        }

        let outcome = evaluate_parsed_run_threshold(
            &parsed,
            summary,
            service_latency,
            co_latency,
            scenario_stats,
        );
        if !outcome.passed {
            all_passed = false;
        }
        outcomes.push(outcome);
    }

    (all_passed, outcomes)
}

fn evaluate_parsed_run_threshold(
    expr: &ThresholdExpr,
    summary: &RunSummary,
    service_latency: Option<&LatencyStatsMs>,
    co_latency: Option<&LatencyStatsMs>,
    scenario_stats: Option<&BTreeMap<String, ScenarioRunStats>>,
) -> RunThresholdOutcome {
    let fail = |msg: String, actual: Option<String>| RunThresholdOutcome {
        expression: expr.raw.clone(),
        passed: false,
        actual,
        message: Some(msg),
    };

    match expr.metric {
        ThresholdMetric::HttpReqDuration
        | ThresholdMetric::HttpReqServiceDuration
        | ThresholdMetric::IterationCoDuration => {
            for key in expr.tags.keys() {
                if key != "quantile" && key != "scenario" {
                    return fail(
                        format!("unsupported tag '{key}' in threshold '{}'", expr.raw),
                        None,
                    );
                }
            }

            let source = if let Some(scenario_name) = expr.tags.get("scenario") {
                let Some(map) = scenario_stats else {
                    return fail(
                        format!("scenario filter '{scenario_name}' requires per-scenario stats"),
                        None,
                    );
                };
                let Some(sc) = map.get(scenario_name) else {
                    return fail(
                        format!("unknown scenario '{scenario_name}' in threshold"),
                        None,
                    );
                };
                match expr.metric {
                    ThresholdMetric::IterationCoDuration => LatencySource::Full(&sc.co_latency),
                    _ => LatencySource::Full(&sc.service_latency),
                }
            } else {
                match expr.metric {
                    ThresholdMetric::IterationCoDuration => match co_latency {
                        Some(stats) => LatencySource::Full(stats),
                        None => LatencySource::SummaryOnly {
                            p50_ms: None,
                            p95_ms: summary.p95_co_ms,
                            p99_ms: None,
                        },
                    },
                    _ => match service_latency {
                        Some(stats) => LatencySource::Full(stats),
                        None => LatencySource::SummaryOnly {
                            p50_ms: Some(summary.p50_service_ms),
                            p95_ms: summary.p95_service_ms,
                            p99_ms: Some(summary.p99_service_ms),
                        },
                    },
                }
            };

            let quantile = expr
                .tags
                .get("quantile")
                .map(String::as_str)
                .unwrap_or("p95");
            let actual_us = match source.quantile_us(quantile) {
                Ok(v) => v,
                Err(msg) => return fail(msg, None),
            };
            let actual_str = format!("{:.3}ms", actual_us / 1000.0);

            let target_us = match expr.value {
                ThresholdValue::DurationMicros(us) => us,
                ThresholdValue::Number(ms) => ms * 1_000.0,
                ThresholdValue::Percent(_) => {
                    return fail(
                        format!(
                            "incompatible percentage unit for duration metric '{}'",
                            expr.raw
                        ),
                        Some(actual_str),
                    );
                }
            };

            let passed = expr.op.evaluate(actual_us, target_us);
            RunThresholdOutcome {
                expression: expr.raw.clone(),
                passed,
                actual: Some(actual_str),
                message: None,
            }
        }
        ThresholdMetric::HttpReqFailed => {
            for key in expr.tags.keys() {
                if key != "scenario" {
                    return fail(
                        format!(
                            "unsupported tag '{key}' for http_req_failed in '{}'",
                            expr.raw
                        ),
                        None,
                    );
                }
            }
            let ratio = if let Some(scenario_name) = expr.tags.get("scenario") {
                let Some(map) = scenario_stats else {
                    return fail(
                        format!("scenario filter '{scenario_name}' requires per-scenario stats"),
                        None,
                    );
                };
                let Some(sc) = map.get(scenario_name) else {
                    return fail(
                        format!("unknown scenario '{scenario_name}' in threshold"),
                        None,
                    );
                };
                sc.error_rate
            } else {
                summary.error_rate
            };

            let (actual, target, actual_str) = match expr.value {
                ThresholdValue::Number(n) => (ratio, n, format!("{ratio:.6}")),
                ThresholdValue::Percent(pct) => {
                    (ratio * 100.0, pct, format!("{:.4}%", ratio * 100.0))
                }
                ThresholdValue::DurationMicros(_) => {
                    return fail(
                        format!(
                            "incompatible duration unit for http_req_failed '{}'",
                            expr.raw
                        ),
                        Some(format!("{ratio:.6}")),
                    );
                }
            };

            RunThresholdOutcome {
                expression: expr.raw.clone(),
                passed: expr.op.evaluate(actual, target),
                actual: Some(actual_str),
                message: None,
            }
        }
        ThresholdMetric::DroppedIterations => {
            if !expr.tags.is_empty() {
                return fail(
                    format!(
                        "unsupported tag filter for dropped_iterations in '{}'",
                        expr.raw
                    ),
                    None,
                );
            }
            let actual = summary.dropped_iterations as f64;
            let actual_str = summary.dropped_iterations.to_string();
            let ThresholdValue::Number(target) = expr.value else {
                return fail(
                    format!("incompatible unit for dropped_iterations '{}'", expr.raw),
                    Some(actual_str),
                );
            };
            RunThresholdOutcome {
                expression: expr.raw.clone(),
                passed: expr.op.evaluate(actual, target),
                actual: Some(actual_str),
                message: None,
            }
        }
        ThresholdMetric::PolicyThrottledTotal => {
            if !expr.tags.is_empty() {
                return fail(
                    format!(
                        "unsupported tag filter for policy_throttled_total in '{}'",
                        expr.raw
                    ),
                    None,
                );
            }
            let actual = summary.policy_throttled_total as f64;
            let actual_str = summary.policy_throttled_total.to_string();
            let ThresholdValue::Number(target) = expr.value else {
                return fail(
                    format!(
                        "incompatible unit for policy_throttled_total '{}'",
                        expr.raw
                    ),
                    Some(actual_str),
                );
            };
            RunThresholdOutcome {
                expression: expr.raw.clone(),
                passed: expr.op.evaluate(actual, target),
                actual: Some(actual_str),
                message: None,
            }
        }
        ThresholdMetric::BaselineDiff => RunThresholdOutcome {
            expression: expr.raw.clone(),
            passed: true,
            actual: None,
            message: None,
        },
        ThresholdMetric::LlmTtft
        | ThresholdMetric::LlmItl
        | ThresholdMetric::LlmTpot
        | ThresholdMetric::LlmTokensPerSec
        | ThresholdMetric::LlmToolCallValidRate
        | ThresholdMetric::LlmRateLimited => {
            match crate::thresholds::evaluate_llm_threshold(expr, summary.llm.as_ref()) {
                Ok(r) => RunThresholdOutcome {
                    expression: expr.raw.clone(),
                    passed: r.passed,
                    actual: Some(r.display),
                    message: None,
                },
                Err(msg) => fail(msg, None),
            }
        }
    }
}

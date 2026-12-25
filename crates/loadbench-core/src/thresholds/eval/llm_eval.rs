//! Evaluation helpers for `llm_*` threshold metrics.

use super::ast::{ThresholdExpr, ThresholdMetric, ThresholdValue};

/// Result of evaluating one `llm_*` threshold.
#[derive(Debug, Clone, PartialEq)]
pub struct LlmThresholdEval {
    /// Measured value: microseconds for `llm_ttft`/`llm_itl`/`llm_tpot`, tokens/sec for
    /// `llm_tokens_per_sec`, a `0.0..=1.0` ratio (or percent when the RHS is `%`) for
    /// `llm_tool_call_valid_rate`, a count for `llm_rate_limited`.
    pub actual: f64,
    /// Human-readable measured value for reports (e.g. `412.000ms`, `85.20tok/s`).
    pub display: String,
    pub passed: bool,
}

fn check_llm_tags(expr: &ThresholdExpr, allowed: &[&str]) -> Result<(), String> {
    match expr.tags.keys().find(|k| !allowed.contains(&k.as_str())) {
        Some(key) => Err(format!(
            "unsupported tag '{key}' for {} in '{}'",
            expr.metric, expr.raw
        )),
        None => Ok(()),
    }
}

/// Measured value of an `llm_*` metric in its native unit (microseconds, tokens/sec, ratio,
/// count), honouring the `quantile` / `type` tags. Used by thresholds and `baseline_diff`.
pub fn llm_metric_value(
    expr: &ThresholdExpr,
    metric: ThresholdMetric,
    llm: Option<&crate::metrics::LlmTelemetrySummary>,
) -> Result<f64, String> {
    let missing = || {
        format!(
            "no LLM telemetry recorded for {metric} in '{}' (the run made no LLM calls)",
            expr.raw
        )
    };
    match metric {
        ThresholdMetric::LlmTtft | ThresholdMetric::LlmItl | ThresholdMetric::LlmTpot => {
            let llm = llm.ok_or_else(missing)?;
            let stats = match metric {
                ThresholdMetric::LlmTtft => &llm.ttft,
                ThresholdMetric::LlmItl => &llm.itl,
                _ => &llm.tpot,
            };
            if stats.samples == 0 {
                return Err(format!(
                    "no {metric} samples recorded for '{}'{}",
                    expr.raw,
                    if metric == ThresholdMetric::LlmTpot {
                        " (TPOT needs completed streams with more than one output token)"
                    } else {
                        ""
                    }
                ));
            }
            let quantile = expr
                .tags
                .get("quantile")
                .map(String::as_str)
                .unwrap_or("p95");
            stats
                .quantile_ms(quantile)
                .map(|ms| ms * 1000.0)
                .ok_or_else(|| format!("unsupported quantile '{quantile}' in '{}'", expr.raw))
        }
        ThresholdMetric::LlmTokensPerSec => {
            let llm = llm.ok_or_else(missing)?;
            let kind = expr
                .tags
                .get("type")
                .map(String::as_str)
                .unwrap_or("output");
            llm.tokens_per_sec(kind).ok_or_else(|| {
                format!(
                    "unsupported type '{kind}' in '{}' (expected output, input or cached)",
                    expr.raw
                )
            })
        }
        ThresholdMetric::LlmToolCallValidRate => {
            let llm = llm.ok_or_else(missing)?;
            llm.tool_call_valid_rate()
                .ok_or_else(|| format!("no tool calls recorded for '{}'", expr.raw))
        }
        ThresholdMetric::LlmRateLimited => Ok(llm.map_or(0, |l| l.rate_limited) as f64),
        _ => Err(format!("'{}' is not an llm_* metric", expr.raw)),
    }
}

/// Evaluate an `llm_*` threshold expression (`llm_ttft`, `llm_itl`, `llm_tpot`,
/// `llm_tokens_per_sec`, `llm_tool_call_valid_rate`, `llm_rate_limited`) against the run's LLM
/// telemetry. Fails closed (returns `Err`) on unknown tags, incompatible units, or when the
/// metric has no samples.
pub fn evaluate_llm_threshold(
    expr: &ThresholdExpr,
    llm: Option<&crate::metrics::LlmTelemetrySummary>,
) -> Result<LlmThresholdEval, String> {
    let incompatible = |unit: &str| {
        format!(
            "incompatible {unit} unit for {} in '{}'",
            expr.metric, expr.raw
        )
    };
    match expr.metric {
        ThresholdMetric::LlmTtft | ThresholdMetric::LlmItl | ThresholdMetric::LlmTpot => {
            check_llm_tags(expr, &["quantile"])?;
            let target_us = match expr.value {
                ThresholdValue::DurationMicros(us) => us,
                ThresholdValue::Number(ms) => ms * 1_000.0,
                ThresholdValue::Percent(_) => return Err(incompatible("percentage")),
            };
            let actual = llm_metric_value(expr, expr.metric, llm)?;
            Ok(LlmThresholdEval {
                actual,
                display: format!("{:.3}ms", actual / 1000.0),
                passed: expr.op.evaluate(actual, target_us),
            })
        }
        ThresholdMetric::LlmTokensPerSec => {
            check_llm_tags(expr, &["type"])?;
            let ThresholdValue::Number(target) = expr.value else {
                return Err(incompatible("non-numeric"));
            };
            let actual = llm_metric_value(expr, expr.metric, llm)?;
            Ok(LlmThresholdEval {
                actual,
                display: format!("{actual:.2}tok/s"),
                passed: expr.op.evaluate(actual, target),
            })
        }
        ThresholdMetric::LlmToolCallValidRate => {
            check_llm_tags(expr, &[])?;
            let ratio = llm_metric_value(expr, expr.metric, llm)?;
            let (actual, target, display) = match expr.value {
                ThresholdValue::Number(n) => (ratio, n, format!("{ratio:.6}")),
                ThresholdValue::Percent(p) => (ratio * 100.0, p, format!("{:.4}%", ratio * 100.0)),
                ThresholdValue::DurationMicros(_) => return Err(incompatible("duration")),
            };
            Ok(LlmThresholdEval {
                actual,
                display,
                passed: expr.op.evaluate(actual, target),
            })
        }
        ThresholdMetric::LlmRateLimited => {
            check_llm_tags(expr, &[])?;
            let ThresholdValue::Number(target) = expr.value else {
                return Err(incompatible("non-numeric"));
            };
            let actual = llm_metric_value(expr, expr.metric, llm)?;
            Ok(LlmThresholdEval {
                actual,
                display: format!("{actual}"),
                passed: expr.op.evaluate(actual, target),
            })
        }
        _ => Err(format!("'{}' is not an llm_* metric", expr.raw)),
    }
}

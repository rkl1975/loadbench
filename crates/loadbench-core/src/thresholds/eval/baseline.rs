//! Evaluation of `baseline_diff{...}` regression threshold expressions.

use super::ast::{ThresholdExpr, ThresholdMetric, ThresholdValue};
use super::eval::{MetricsSnapshot, ThresholdEvalError, ThresholdResult, extract_duration_us};
use super::llm_eval::llm_metric_value;

pub(super) fn evaluate_baseline_diff(
    expr: &ThresholdExpr,
    snapshot: &MetricsSnapshot,
) -> Result<ThresholdResult, ThresholdEvalError> {
    let baseline = snapshot
        .baseline
        .as_deref()
        .ok_or_else(|| ThresholdEvalError::MissingBaseline(expr.raw.clone()))?;
    let target_metric_name = expr
        .tags
        .get("metric")
        .ok_or_else(|| ThresholdEvalError::MissingBaselineMetricTag(expr.raw.clone()))?;
    let target_metric = ThresholdMetric::parse(target_metric_name)
        .map_err(|_| ThresholdEvalError::MissingSeries(expr.raw.clone()))?;

    let (curr_val, base_val) = match target_metric {
        ThresholdMetric::HttpReqDuration
        | ThresholdMetric::HttpReqServiceDuration
        | ThresholdMetric::IterationCoDuration => (
            extract_duration_us(expr, target_metric, snapshot)?,
            extract_duration_us(expr, target_metric, baseline)?,
        ),
        ThresholdMetric::HttpReqFailed => (snapshot.failed_ratio(), baseline.failed_ratio()),
        ThresholdMetric::DroppedIterations => (
            snapshot.dropped_iterations as f64,
            baseline.dropped_iterations as f64,
        ),
        ThresholdMetric::PolicyThrottledTotal => (
            snapshot.policy_throttled_total as f64,
            baseline.policy_throttled_total as f64,
        ),
        ThresholdMetric::BaselineDiff => {
            return Err(ThresholdEvalError::IncompatibleUnit(expr.raw.clone()));
        }
        llm_metric => (
            llm_metric_value(expr, llm_metric, snapshot.llm.as_ref())
                .map_err(ThresholdEvalError::Llm)?,
            llm_metric_value(expr, llm_metric, baseline.llm.as_ref())
                .map_err(ThresholdEvalError::Llm)?,
        ),
    };

    let pct_diff = if base_val == 0.0 {
        if curr_val == 0.0 { 0.0 } else { f64::INFINITY }
    } else {
        ((curr_val - base_val) / base_val) * 100.0
    };

    let target_pct = match expr.value {
        ThresholdValue::Percent(pct) => pct,
        ThresholdValue::Number(n) => n,
        ThresholdValue::DurationMicros(_) => {
            return Err(ThresholdEvalError::IncompatibleUnit(expr.raw.clone()));
        }
    };

    Ok(ThresholdResult {
        expr: expr.raw.clone(),
        actual: pct_diff,
        passed: expr.op.evaluate(pct_diff, target_pct),
    })
}

//! Core threshold evaluation types and single/batch evaluator functions.

use std::collections::BTreeMap;

use thiserror::Error;

use crate::thresholds::ExitCode;

use super::ast::{ThresholdExpr, ThresholdMetric, ThresholdValue};
use super::baseline::evaluate_baseline_diff;
use super::llm_eval::evaluate_llm_threshold;

/// Summary statistics for a single tagged latency series (in microseconds).
#[derive(Debug, Clone, Default, PartialEq)]
pub struct MetricSeries {
    pub tags: BTreeMap<String, String>,
    pub min_us: f64,
    pub mean_us: f64,
    pub p50_us: f64,
    pub p90_us: f64,
    pub p95_us: f64,
    pub p99_us: f64,
    pub p999_us: f64,
    pub max_us: f64,
}

impl MetricSeries {
    /// Look up a quantile/aggregation value by name (e.g. `p99`, `p95`, `mean`, `max`).
    pub fn quantile_us(&self, quantile: &str) -> Option<f64> {
        match quantile.trim().to_ascii_lowercase().as_str() {
            "min" => Some(self.min_us),
            "mean" | "avg" => Some(self.mean_us),
            "p50" | "0.5" | "0.50" => Some(self.p50_us),
            "p90" | "0.9" | "0.90" => Some(self.p90_us),
            "p95" | "0.95" => Some(self.p95_us),
            "p99" | "0.99" => Some(self.p99_us),
            "p99.9" | "p999" | "0.999" => Some(self.p999_us),
            "max" => Some(self.max_us),
            _ => None,
        }
    }

    fn matches_tags(&self, filter: &BTreeMap<String, String>) -> bool {
        filter
            .iter()
            .filter(|(k, _)| k.as_str() != "quantile" && k.as_str() != "metric")
            .all(|(k, v)| self.tags.get(k).is_some_and(|actual| actual == v))
    }
}

/// Run-level metrics snapshot used for unified threshold evaluation.
#[derive(Debug, Clone, Default, PartialEq)]
pub struct MetricsSnapshot {
    pub http_req_duration: Vec<MetricSeries>,
    pub http_req_service_duration: Vec<MetricSeries>,
    pub iteration_co_duration: Vec<MetricSeries>,
    pub http_reqs_total: u64,
    pub http_req_failed_total: u64,
    pub dropped_iterations: u64,
    pub policy_throttled_total: u64,
    /// LLM telemetry (`llm_*` metrics); `None` when the run made no LLM calls.
    pub llm: Option<crate::metrics::LlmTelemetrySummary>,
    /// Optional baseline snapshot used when evaluating `baseline_diff{...}`.
    pub baseline: Option<Box<MetricsSnapshot>>,
}

impl MetricsSnapshot {
    /// Compute `http_req_failed` ratio (`0.0..=1.0`). Returns `0.0` when `http_reqs_total == 0`.
    #[must_use]
    pub fn failed_ratio(&self) -> f64 {
        if self.http_reqs_total == 0 {
            0.0
        } else {
            (self.http_req_failed_total as f64) / (self.http_reqs_total as f64)
        }
    }

    fn duration_series(&self, metric: ThresholdMetric) -> &[MetricSeries] {
        match metric {
            ThresholdMetric::HttpReqDuration => &self.http_req_duration,
            ThresholdMetric::HttpReqServiceDuration => &self.http_req_service_duration,
            ThresholdMetric::IterationCoDuration => &self.iteration_co_duration,
            _ => &[],
        }
    }
}

/// Errors raised when evaluating a parsed threshold against a [`MetricsSnapshot`].
#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum ThresholdEvalError {
    #[error("no matching series for threshold '{0}'")]
    MissingSeries(String),
    #[error("unsupported quantile '{quantile}' in threshold '{expr}'")]
    UnsupportedQuantile { expr: String, quantile: String },
    #[error("incompatible value unit in threshold '{0}'")]
    IncompatibleUnit(String),
    #[error("baseline_diff threshold '{0}' requires a baseline snapshot")]
    MissingBaseline(String),
    #[error("baseline_diff threshold '{0}' requires a 'metric' tag")]
    MissingBaselineMetricTag(String),
    #[error("{0}")]
    Llm(String),
}

/// Evaluation outcome for a single threshold expression.
#[derive(Debug, Clone, PartialEq)]
pub struct ThresholdResult {
    pub expr: String,
    pub actual: f64,
    pub passed: bool,
}

/// Aggregate evaluation outcome for all thresholds in a run.
#[derive(Debug, Clone, PartialEq)]
pub struct ThresholdReport {
    pub passed: bool,
    pub results: Vec<ThresholdResult>,
}

impl ThresholdReport {
    /// Resolve the deterministic [`ExitCode`] for this threshold report.
    #[must_use]
    pub const fn exit_code(&self, aborted: bool, feeder_exhausted_error: bool) -> ExitCode {
        ExitCode::from_run_outcome(aborted, self.passed, feeder_exhausted_error)
    }
}

/// Evaluate all parsed threshold expressions against a [`MetricsSnapshot`].
pub fn evaluate_thresholds(
    exprs: &[ThresholdExpr],
    snapshot: &MetricsSnapshot,
) -> Result<ThresholdReport, ThresholdEvalError> {
    let mut results = Vec::with_capacity(exprs.len());
    let mut all_passed = true;

    for expr in exprs {
        let res = evaluate_single_threshold(expr, snapshot)?;
        if !res.passed {
            all_passed = false;
        }
        results.push(res);
    }

    Ok(ThresholdReport {
        passed: all_passed,
        results,
    })
}

fn evaluate_single_threshold(
    expr: &ThresholdExpr,
    snapshot: &MetricsSnapshot,
) -> Result<ThresholdResult, ThresholdEvalError> {
    match expr.metric {
        ThresholdMetric::HttpReqDuration
        | ThresholdMetric::HttpReqServiceDuration
        | ThresholdMetric::IterationCoDuration => {
            let actual_us = extract_duration_us(expr, expr.metric, snapshot)?;
            let target_us = match expr.value {
                ThresholdValue::DurationMicros(us) => us,
                ThresholdValue::Number(ms) => ms * 1_000.0,
                ThresholdValue::Percent(_) => {
                    return Err(ThresholdEvalError::IncompatibleUnit(expr.raw.clone()));
                }
            };
            Ok(ThresholdResult {
                expr: expr.raw.clone(),
                actual: actual_us,
                passed: expr.op.evaluate(actual_us, target_us),
            })
        }
        ThresholdMetric::HttpReqFailed => {
            let ratio = snapshot.failed_ratio();
            let (actual, target) = match expr.value {
                ThresholdValue::Number(n) => (ratio, n),
                ThresholdValue::Percent(pct) => (ratio * 100.0, pct),
                ThresholdValue::DurationMicros(_) => {
                    return Err(ThresholdEvalError::IncompatibleUnit(expr.raw.clone()));
                }
            };
            Ok(ThresholdResult {
                expr: expr.raw.clone(),
                actual,
                passed: expr.op.evaluate(actual, target),
            })
        }
        ThresholdMetric::DroppedIterations => {
            let actual = snapshot.dropped_iterations as f64;
            let ThresholdValue::Number(target) = expr.value else {
                return Err(ThresholdEvalError::IncompatibleUnit(expr.raw.clone()));
            };
            Ok(ThresholdResult {
                expr: expr.raw.clone(),
                actual,
                passed: expr.op.evaluate(actual, target),
            })
        }
        ThresholdMetric::PolicyThrottledTotal => {
            let actual = snapshot.policy_throttled_total as f64;
            let ThresholdValue::Number(target) = expr.value else {
                return Err(ThresholdEvalError::IncompatibleUnit(expr.raw.clone()));
            };
            Ok(ThresholdResult {
                expr: expr.raw.clone(),
                actual,
                passed: expr.op.evaluate(actual, target),
            })
        }
        ThresholdMetric::BaselineDiff => evaluate_baseline_diff(expr, snapshot),
        ThresholdMetric::LlmTtft
        | ThresholdMetric::LlmItl
        | ThresholdMetric::LlmTpot
        | ThresholdMetric::LlmTokensPerSec
        | ThresholdMetric::LlmToolCallValidRate
        | ThresholdMetric::LlmRateLimited => {
            let r = evaluate_llm_threshold(expr, snapshot.llm.as_ref())
                .map_err(ThresholdEvalError::Llm)?;
            Ok(ThresholdResult {
                expr: expr.raw.clone(),
                actual: r.actual,
                passed: r.passed,
            })
        }
    }
}

pub(super) fn extract_duration_us(
    expr: &ThresholdExpr,
    metric: ThresholdMetric,
    snapshot: &MetricsSnapshot,
) -> Result<f64, ThresholdEvalError> {
    let quantile = expr
        .tags
        .get("quantile")
        .map(String::as_str)
        .unwrap_or("p95");
    let matching: Vec<&MetricSeries> = snapshot
        .duration_series(metric)
        .iter()
        .filter(|s| s.matches_tags(&expr.tags))
        .collect();

    if matching.is_empty() {
        return Err(ThresholdEvalError::MissingSeries(expr.raw.clone()));
    }

    // Use the worst-case (max) across matching series when multiple match without a narrower filter.
    let mut selected: Option<f64> = None;
    for series in matching {
        let val = series.quantile_us(quantile).ok_or_else(|| {
            ThresholdEvalError::UnsupportedQuantile {
                expr: expr.raw.clone(),
                quantile: quantile.to_string(),
            }
        })?;
        selected = Some(match selected {
            Some(prev) => prev.max(val),
            None => val,
        });
    }

    Ok(selected.expect("matching is non-empty"))
}

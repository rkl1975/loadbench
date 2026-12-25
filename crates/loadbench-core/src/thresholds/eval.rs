//! Unified threshold parser, evaluator, and `abort_on` sliding-window circuit breaker.

mod abort_on;
mod ast;
mod baseline;
#[allow(clippy::module_inception)]
mod eval;
mod llm_eval;
mod parser;

pub use abort_on::{AbortOnDecision, AbortOnEvaluator, DEFAULT_ABORT_ON_MIN_SAMPLES};
pub use ast::{ThresholdExpr, ThresholdMetric, ThresholdOp, ThresholdParseError, ThresholdValue};
pub use eval::{
    MetricSeries, MetricsSnapshot, ThresholdEvalError, ThresholdReport, ThresholdResult,
    evaluate_thresholds,
};
pub use llm_eval::{LlmThresholdEval, evaluate_llm_threshold, llm_metric_value};

#[cfg(test)]
#[path = "eval_tests.rs"]
mod tests;

//! Unified threshold grammar (`<metric>{<tag_filter>} <op> <value>`),
//! deterministic exit codes (`0..=4`), and `abort_on` sliding-window evaluator.

pub mod eval;

use std::fmt;

pub use eval::{
    AbortOnDecision, AbortOnEvaluator, LlmThresholdEval, MetricSeries, MetricsSnapshot,
    ThresholdEvalError, ThresholdExpr, ThresholdMetric, ThresholdOp, ThresholdParseError,
    ThresholdReport, ThresholdResult, ThresholdValue, evaluate_llm_threshold, evaluate_thresholds,
    llm_metric_value,
};

/// Deterministic process exit codes for `loadbench` (§3.5).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[repr(u8)]
pub enum ExitCode {
    /// All thresholds and checks passed.
    Pass = 0,
    /// One or more thresholds, baseline regression gates, or `on_exhausted: error` failed.
    ThresholdFail = 1,
    /// `abort_on` circuit breaker tripped (takes precedence over `ThresholdFail`).
    AbortOn = 2,
    /// Configuration, schema, operator policy, or strict pre-flight error.
    ConfigOrPolicyError = 3,
    /// Internal engine or distributed cluster error.
    InternalOrClusterError = 4,
}

impl ExitCode {
    /// Return the numeric exit code (`0..=4`).
    #[must_use]
    pub const fn as_u8(self) -> u8 {
        self as u8
    }

    /// Resolve the deterministic run exit code with `AbortOn` (`2`) taking
    /// precedence over `ThresholdFail` (`1`).
    #[must_use]
    pub const fn from_run_outcome(
        aborted: bool,
        thresholds_passed: bool,
        feeder_exhausted_error: bool,
    ) -> Self {
        if aborted {
            Self::AbortOn
        } else if !thresholds_passed || feeder_exhausted_error {
            Self::ThresholdFail
        } else {
            Self::Pass
        }
    }
}

impl From<ExitCode> for u8 {
    fn from(code: ExitCode) -> Self {
        code.as_u8()
    }
}

impl From<ExitCode> for std::process::ExitCode {
    fn from(code: ExitCode) -> Self {
        Self::from(code.as_u8())
    }
}

impl fmt::Display for ExitCode {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Pass => write!(f, "0 (pass)"),
            Self::ThresholdFail => write!(f, "1 (threshold/regression fail)"),
            Self::AbortOn => write!(f, "2 (abort_on circuit breaker)"),
            Self::ConfigOrPolicyError => write!(f, "3 (config/policy error)"),
            Self::InternalOrClusterError => write!(f, "4 (internal/cluster error)"),
        }
    }
}

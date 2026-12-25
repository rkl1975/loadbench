//! Baseline diffing engine with `min_samples` guard, environment fingerprint comparison,
//! repeat-run bootstrap confidence intervals, and generator-health warnings.

mod bootstrap;
mod compare;
mod threshold;

pub use bootstrap::{
    BootstrapCi, DEFAULT_BOOTSTRAP_CONFIDENCE, DEFAULT_BOOTSTRAP_ITERATIONS, compute_bootstrap_ci,
};
#[cfg(test)]
use compare::repeat_values_for;
pub use compare::{
    DEFAULT_MIN_SAMPLES, DiffOptions, DiffReport, DiffThresholdResult, EnvMismatch,
    MetricComparison, compare_environments, diff_reports,
};
pub use threshold::{DiffThreshold, ThresholdOp, parse_diff_threshold};

#[cfg(test)]
use crate::json::{EnvironmentFingerprint, RunReport};

#[cfg(test)]
#[path = "diff_tests.rs"]
mod tests;

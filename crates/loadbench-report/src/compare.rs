//! Statistical multi-run regression gate behind `loadbench compare` (ADR-0013).
//!
//! A baseline window and a current sample are compared per `(metric, quantile)` hypothesis:
//! MAD outlier trimming, a Welch t-test or Mann-Whitney U test, Holm-Bonferroni correction
//! across all hypotheses, and a minimum relative effect size. Too little data yields an
//! `inconclusive` verdict, never a failure.

mod runner;
mod types;

pub use runner::{compare_runs, run_samples};
pub use types::{
    CompareOptions, CompareReport, CompareTest, CompareVerdict, DEFAULT_ALPHA,
    DEFAULT_COMPARE_MIN_SAMPLES, DEFAULT_MIN_EFFECT_PCT, HypothesisResult, HypothesisStatus,
};

#[cfg(test)]
use loadbench_core::safety::Redactor;

#[cfg(test)]
use crate::json::RunReport;

#[cfg(test)]
#[path = "compare_tests.rs"]
mod tests;

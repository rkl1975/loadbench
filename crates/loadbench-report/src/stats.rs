//! Pure-Rust statistical primitives for multi-run regression gating (ADR-0013).
//!
//! Provides MAD outlier trimming, Welch's unequal-variance t-test, the Mann-Whitney U
//! rank-sum test (exact and tie-corrected asymptotic), and Holm-Bonferroni step-down
//! multiple-comparison adjustment without pulling in `statrs`, `nalgebra`, or any C library.
//!
//! Special functions (`ln_gamma`, the regularized incomplete beta and gamma functions) are
//! implemented in-crate using the Lanczos approximation and Lentz's continued-fraction
//! method, giving ~1e-12 accuracy for the parameter ranges exercised by load-test samples.
//! Results are verified against SciPy 1.18.1 reference vectors in the unit tests below.

mod descriptive;
mod hypothesis;
mod special_fn;

pub use descriptive::{
    DEFAULT_MAD_THRESHOLD, MAD_NORMAL_SCALE, MadTrim, mad_trim, mean, median, median_abs_deviation,
    sample_variance,
};
#[cfg(test)]
use hypothesis::mann_whitney_exact_sf;
pub use hypothesis::{
    HolmAdjusted, MANN_WHITNEY_EXACT_MAX, MannWhitneyMethod, MannWhitneyResult, TTestResult,
    holm_bonferroni, mann_whitney_u, welch_t_test,
};
#[cfg(test)]
pub(crate) use special_fn::student_t_sf;
pub use special_fn::{
    erfc, ln_gamma, normal_sf, regularized_gamma_q, regularized_incomplete_beta,
    student_t_two_sided_p,
};

#[cfg(test)]
#[path = "stats_tests.rs"]
mod tests;

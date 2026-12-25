use rand::rngs::StdRng;
use rand::{RngExt, SeedableRng};
use serde::{Deserialize, Serialize};

/// Default number of bootstrap resamples when repeat-run data is available.
pub const DEFAULT_BOOTSTRAP_ITERATIONS: usize = 1_000;

/// Default confidence level for bootstrap intervals (95%).
pub const DEFAULT_BOOTSTRAP_CONFIDENCE: f64 = 0.95;

pub(super) const DEFAULT_BOOTSTRAP_SEED: u64 = 0x5EED_B007_57A9;

/// Bootstrap confidence interval for the percentage change `(current - baseline) / baseline * 100`.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct BootstrapCi {
    pub lower_pct: f64,
    pub upper_pct: f64,
    pub confidence: f64,
    pub iterations: usize,
}

pub(super) fn pct_change(baseline: f64, current: f64) -> f64 {
    if baseline == 0.0 {
        if current == 0.0 { 0.0 } else { f64::INFINITY }
    } else {
        ((current - baseline) / baseline) * 100.0
    }
}

/// Compute a percentile bootstrap confidence interval for `% change` from repeat-run samples.
#[must_use]
pub fn compute_bootstrap_ci(
    baseline_samples: &[f64],
    current_samples: &[f64],
    iterations: usize,
    confidence: f64,
    seed: u64,
) -> Option<BootstrapCi> {
    if baseline_samples.len() < 2
        || current_samples.len() < 2
        || iterations == 0
        || !(0.0..1.0).contains(&confidence)
    {
        return None;
    }

    let mut rng = StdRng::seed_from_u64(seed);
    let mut deltas = Vec::with_capacity(iterations);
    let nb = baseline_samples.len();
    let nc = current_samples.len();

    for _ in 0..iterations {
        let mut b_sum = 0.0;
        for _ in 0..nb {
            b_sum += baseline_samples[rng.random_range(0..nb)];
        }
        let b_mean = b_sum / nb as f64;

        let mut c_sum = 0.0;
        for _ in 0..nc {
            c_sum += current_samples[rng.random_range(0..nc)];
        }
        let c_mean = c_sum / nc as f64;

        deltas.push(pct_change(b_mean, c_mean));
    }

    deltas.sort_by(f64::total_cmp);
    let alpha = (1.0 - confidence) / 2.0;
    let low_idx = ((alpha * iterations as f64).floor() as usize).min(iterations - 1);
    let high_idx = (((1.0 - alpha) * iterations as f64).ceil() as usize)
        .saturating_sub(1)
        .min(iterations - 1);

    Some(BootstrapCi {
        lower_pct: deltas[low_idx],
        upper_pct: deltas[high_idx],
        confidence,
        iterations,
    })
}

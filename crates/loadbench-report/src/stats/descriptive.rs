/// Consistency constant that scales the raw MAD into a standard-deviation estimate for
/// normally distributed data (`1 / Φ⁻¹(3/4)`), identical to SciPy's `scale='normal'`.
pub const MAD_NORMAL_SCALE: f64 = 1.482_602_218_505_602;

/// Default robust z-score cut-off used by [`mad_trim`] when callers do not supply one.
pub const DEFAULT_MAD_THRESHOLD: f64 = 3.5;

/// Returns the median of `values` (ignoring non-finite entries), or `None` if empty.
#[must_use]
pub fn median(values: &[f64]) -> Option<f64> {
    let mut sorted: Vec<f64> = values.iter().copied().filter(|v| v.is_finite()).collect();
    if sorted.is_empty() {
        return None;
    }
    sorted.sort_by(f64::total_cmp);
    let n = sorted.len();
    Some(if n % 2 == 1 {
        sorted[n / 2]
    } else {
        (sorted[n / 2 - 1] + sorted[n / 2]) / 2.0
    })
}

/// Returns the raw (unscaled) median absolute deviation of `values`.
#[must_use]
pub fn median_abs_deviation(values: &[f64]) -> Option<f64> {
    let med = median(values)?;
    let deviations: Vec<f64> = values
        .iter()
        .filter(|v| v.is_finite())
        .map(|v| (v - med).abs())
        .collect();
    median(&deviations)
}

/// Arithmetic mean of `values`, or `None` if empty.
#[must_use]
pub fn mean(values: &[f64]) -> Option<f64> {
    if values.is_empty() {
        return None;
    }
    Some(values.iter().sum::<f64>() / values.len() as f64)
}

/// Unbiased sample variance (`n - 1` denominator), or `None` when `n < 2`.
#[must_use]
pub fn sample_variance(values: &[f64]) -> Option<f64> {
    if values.len() < 2 {
        return None;
    }
    let m = mean(values)?;
    let ss: f64 = values.iter().map(|v| (v - m).powi(2)).sum();
    Some(ss / (values.len() - 1) as f64)
}

/// Outcome of [`mad_trim`]: retained samples plus the outliers that were removed.
#[derive(Debug, Clone, PartialEq)]
pub struct MadTrim {
    pub kept: Vec<f64>,
    pub removed: Vec<f64>,
    pub median: f64,
    /// Normal-scaled MAD (`raw MAD × 1.4826`).
    pub scaled_mad: f64,
}

/// Remove samples whose robust z-score `|x - median| / (1.4826 × MAD)` exceeds `threshold`.
///
/// Non-finite inputs are always discarded. When the MAD is zero (more than half the samples
/// are identical) no robust scale exists, so every finite sample is kept rather than
/// discarding all non-median values. Returns `None` if no finite sample exists.
#[must_use]
pub fn mad_trim(values: &[f64], threshold: f64) -> Option<MadTrim> {
    let med = median(values)?;
    let scaled_mad = median_abs_deviation(values)? * MAD_NORMAL_SCALE;
    let mut kept = Vec::with_capacity(values.len());
    let mut removed = Vec::new();
    for &v in values {
        let is_outlier = scaled_mad > 0.0 && (v - med).abs() / scaled_mad > threshold;
        if !v.is_finite() || is_outlier {
            removed.push(v);
        } else {
            kept.push(v);
        }
    }
    Some(MadTrim {
        kept,
        removed,
        median: med,
        scaled_mad,
    })
}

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

/// Consistency constant that scales the raw MAD into a standard-deviation estimate for
/// normally distributed data (`1 / Φ⁻¹(3/4)`), identical to SciPy's `scale='normal'`.
pub const MAD_NORMAL_SCALE: f64 = 1.482_602_218_505_602;

/// Default robust z-score cut-off used by [`mad_trim`] when callers do not supply one.
pub const DEFAULT_MAD_THRESHOLD: f64 = 3.5;

/// Largest per-group sample size for which [`mann_whitney_u`] uses the exact null
/// distribution (when there are no ties), matching SciPy's `method='auto'`.
pub const MANN_WHITNEY_EXACT_MAX: usize = 8;

const EPS: f64 = 1e-15;
const FPMIN: f64 = 1e-300;
const MAX_ITER: usize = 500;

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

/// Two-sided Welch's t-test result.
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct TTestResult {
    /// `t = (mean(a) - mean(b)) / sqrt(var(a)/n_a + var(b)/n_b)`.
    pub statistic: f64,
    /// Welch–Satterthwaite degrees of freedom.
    pub df: f64,
    pub p_value: f64,
}

/// Two-sided Welch's unequal-variance t-test of `a` vs `b`
/// (equivalent to SciPy `ttest_ind(a, b, equal_var=False)`).
///
/// Returns `None` if either group has fewer than two samples or both variances are zero.
#[must_use]
pub fn welch_t_test(a: &[f64], b: &[f64]) -> Option<TTestResult> {
    let (na, nb) = (a.len() as f64, b.len() as f64);
    let (va, vb) = (sample_variance(a)?, sample_variance(b)?);
    let (sa, sb) = (va / na, vb / nb);
    let se2 = sa + sb;
    if se2 <= 0.0 || !se2.is_finite() {
        return None;
    }
    let statistic = (mean(a)? - mean(b)?) / se2.sqrt();
    let df = se2 * se2 / (sa * sa / (na - 1.0) + sb * sb / (nb - 1.0));
    if !df.is_finite() || df <= 0.0 {
        return None;
    }
    let p_value = student_t_two_sided_p(statistic, df);
    Some(TTestResult {
        statistic,
        df,
        p_value,
    })
}

/// Which null distribution produced a [`MannWhitneyResult`] p-value.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum MannWhitneyMethod {
    Exact,
    Asymptotic,
}

/// Two-sided Mann-Whitney U test result.
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct MannWhitneyResult {
    /// `U` statistic of the first sample (`U₁ = R₁ - n₁(n₁+1)/2`).
    pub statistic: f64,
    pub p_value: f64,
    pub method: MannWhitneyMethod,
}

/// Two-sided Mann-Whitney U test of `a` vs `b`, matching SciPy `mannwhitneyu(a, b,
/// alternative='two-sided')` with its default `method='auto'`: the exact distribution when
/// either sample has at most [`MANN_WHITNEY_EXACT_MAX`] values, `n1 * n2 <= 4096`, and there
/// are no ties, otherwise the tie-corrected normal approximation with continuity correction.
#[must_use]
pub fn mann_whitney_u(a: &[f64], b: &[f64]) -> Option<MannWhitneyResult> {
    let (n1, n2) = (a.len(), b.len());
    if n1 == 0 || n2 == 0 || a.iter().chain(b).any(|v| !v.is_finite()) {
        return None;
    }
    let (ranks, tie_sizes) = rank_with_ties(a.iter().chain(b).copied());
    let r1: f64 = ranks[..n1].iter().sum();
    let (n1f, n2f) = (n1 as f64, n2 as f64);
    let u1 = r1 - n1f * (n1f + 1.0) / 2.0;
    let u2 = n1f * n2f - u1;
    let u_max = u1.max(u2);
    let has_ties = tie_sizes.iter().any(|&t| t > 1);

    if n1.min(n2) <= MANN_WHITNEY_EXACT_MAX && n1.saturating_mul(n2) <= 4096 && !has_ties {
        let p = mann_whitney_exact_sf(n1, n2, u_max.round() as usize);
        return Some(MannWhitneyResult {
            statistic: u1,
            p_value: (2.0 * p).min(1.0),
            method: MannWhitneyMethod::Exact,
        });
    }

    let n = n1f + n2f;
    let tie_term: f64 = tie_sizes
        .iter()
        .map(|&t| {
            let t = t as f64;
            t * t * t - t
        })
        .sum();
    let variance = n1f * n2f / 12.0 * ((n + 1.0) - tie_term / (n * (n - 1.0)));
    let p_value = if variance <= 0.0 {
        1.0
    } else {
        let z = (u_max - n1f * n2f / 2.0 - 0.5) / variance.sqrt();
        (2.0 * normal_sf(z)).clamp(0.0, 1.0)
    };
    Some(MannWhitneyResult {
        statistic: u1,
        p_value,
        method: MannWhitneyMethod::Asymptotic,
    })
}

/// Assign average ranks (1-based) and return them in input order plus each tie group's size.
fn rank_with_ties(values: impl Iterator<Item = f64>) -> (Vec<f64>, Vec<usize>) {
    let mut indexed: Vec<(usize, f64)> = values.enumerate().collect();
    indexed.sort_by(|x, y| x.1.total_cmp(&y.1));
    let mut ranks = vec![0.0; indexed.len()];
    let mut ties = Vec::new();
    let mut i = 0;
    while i < indexed.len() {
        let mut j = i + 1;
        while j < indexed.len() && indexed[j].1 == indexed[i].1 {
            j += 1;
        }
        // Positions i..j share the average of ranks i+1..=j.
        let avg = (i + 1 + j) as f64 / 2.0;
        for item in &indexed[i..j] {
            ranks[item.0] = avg;
        }
        ties.push(j - i);
        i = j;
    }
    (ranks, ties)
}

/// `P(U ≥ u)` under the exact Mann-Whitney null distribution for sample sizes `n1`, `n2`.
fn mann_whitney_exact_sf(n1: usize, n2: usize, u: usize) -> f64 {
    let (small, large) = if n1 <= n2 { (n1, n2) } else { (n2, n1) };
    let max_u = small * large;
    if u == 0 {
        return 1.0;
    }
    if u > max_u {
        return 0.0;
    }
    let complement = u <= max_u / 2;
    let cap = if complement { u - 1 } else { max_u - u };
    // counts[i][k] = number of arrangements of (i, j) with U = k, rolled over j in 1..=large
    // and capped at k <= cap (<= u.min(small * large)).
    // Recurrence: f(i, j, k) = f(i-1, j, k-j) + f(i, j-1, k).
    let mut prev: Vec<Vec<f64>> = (0..=small).map(|_| vec![1.0]).collect(); // j = 0
    for j in 1..=large {
        let mut cur: Vec<Vec<f64>> = Vec::with_capacity(small + 1);
        cur.push(vec![1.0]); // i = 0
        for i in 1..=small {
            let len = (i * j + 1).min(cap + 1);
            let mut row = vec![0.0; len];
            for (k, slot) in row.iter_mut().enumerate() {
                let from_prev_i = if k >= j {
                    cur[i - 1].get(k - j).copied().unwrap_or(0.0)
                } else {
                    0.0
                };
                let from_prev_j = prev[i].get(k).copied().unwrap_or(0.0);
                *slot = from_prev_i + from_prev_j;
            }
            cur.push(row);
        }
        prev = cur;
    }
    let mut total = 1.0_f64;
    for t in 1..=small {
        total = total * (large + t) as f64 / t as f64;
    }
    let sum: f64 = prev[small].iter().sum();
    if complement {
        (1.0 - sum / total).clamp(0.0, 1.0)
    } else {
        (sum / total).clamp(0.0, 1.0)
    }
}

/// Holm-Bonferroni adjustment of a single hypothesis.
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct HolmAdjusted {
    pub raw_p: f64,
    /// Step-down adjusted p-value (monotone, clipped to `1.0`), identical to R's
    /// `p.adjust(p, method = "holm")`.
    pub adjusted_p: f64,
    /// `true` when the null hypothesis is rejected at family-wise error rate `alpha`.
    pub reject: bool,
}

/// Apply Holm-Bonferroni step-down correction to `p_values` at family-wise level `alpha`,
/// returning results in the input order.
#[must_use]
pub fn holm_bonferroni(p_values: &[f64], alpha: f64) -> Vec<HolmAdjusted> {
    let m = p_values.len();
    let mut order: Vec<usize> = (0..m).collect();
    order.sort_by(
        |&x, &y| match (p_values[x].is_nan(), p_values[y].is_nan()) {
            (true, true) => std::cmp::Ordering::Equal,
            (true, false) => std::cmp::Ordering::Greater,
            (false, true) => std::cmp::Ordering::Less,
            (false, false) => p_values[x].total_cmp(&p_values[y]),
        },
    );
    let mut out = vec![
        HolmAdjusted {
            raw_p: f64::NAN,
            adjusted_p: 1.0,
            reject: false,
        };
        m
    ];
    let mut running_max = 0.0_f64;
    for (rank, &idx) in order.iter().enumerate() {
        let raw = p_values[idx];
        let scaled = if raw.is_nan() {
            1.0
        } else {
            ((m - rank) as f64 * raw).min(1.0)
        };
        running_max = running_max.max(scaled);
        out[idx] = HolmAdjusted {
            raw_p: raw,
            adjusted_p: running_max,
            reject: running_max <= alpha,
        };
    }
    out
}

/// Two-sided p-value `2·P(T > |t|)` for Student's t distribution with `df` degrees of freedom.
#[must_use]
pub fn student_t_two_sided_p(t: f64, df: f64) -> f64 {
    if !t.is_finite() {
        return if t.is_nan() { f64::NAN } else { 0.0 };
    }
    if df <= 0.0 || !df.is_finite() {
        return f64::NAN;
    }
    let x = df / (df + t * t);
    regularized_incomplete_beta(x, df / 2.0, 0.5).clamp(0.0, 1.0)
}

/// Upper-tail probability `P(T > t)` for Student's t distribution.
#[cfg(test)]
#[must_use]
pub(crate) fn student_t_sf(t: f64, df: f64) -> f64 {
    let half = student_t_two_sided_p(t, df) / 2.0;
    if t >= 0.0 { half } else { 1.0 - half }
}

/// Standard normal upper-tail probability `P(Z > z)`.
#[must_use]
pub fn normal_sf(z: f64) -> f64 {
    0.5 * erfc(z / std::f64::consts::SQRT_2)
}

/// Complementary error function via the regularized incomplete gamma function.
#[must_use]
pub fn erfc(x: f64) -> f64 {
    if x.is_nan() {
        return f64::NAN;
    }
    if x < 0.0 {
        return 2.0 - erfc(-x);
    }
    regularized_gamma_q(0.5, x * x)
}

/// Natural log of the gamma function (Lanczos approximation, g = 7, n = 9).
#[must_use]
pub fn ln_gamma(x: f64) -> f64 {
    const G: f64 = 7.0;
    const COEF: [f64; 9] = [
        0.999_999_999_999_809_9,
        676.520_368_121_885_1,
        -1_259.139_216_722_402_8,
        771.323_428_777_653_1,
        -176.615_029_162_140_6,
        12.507_343_278_686_905,
        -0.138_571_095_265_720_12,
        9.984_369_578_019_572e-6,
        1.505_632_735_149_311_6e-7,
    ];
    if x < 0.5 {
        // Reflection formula.
        let pi = std::f64::consts::PI;
        return (pi / (pi * x).sin()).ln() - ln_gamma(1.0 - x);
    }
    let x = x - 1.0;
    let mut acc = COEF[0];
    for (i, c) in COEF.iter().enumerate().skip(1) {
        acc += c / (x + i as f64);
    }
    let t = x + G + 0.5;
    0.5 * (2.0 * std::f64::consts::PI).ln() + (x + 0.5) * t.ln() - t + acc.ln()
}

/// Regularized incomplete beta function `I_x(a, b)`.
#[must_use]
pub fn regularized_incomplete_beta(x: f64, a: f64, b: f64) -> f64 {
    if x <= 0.0 {
        return 0.0;
    }
    if x >= 1.0 {
        return 1.0;
    }
    let ln_front = ln_gamma(a + b) - ln_gamma(a) - ln_gamma(b) + a * x.ln() + b * (1.0 - x).ln();
    let front = ln_front.exp();
    if x < (a + 1.0) / (a + b + 2.0) {
        front * beta_continued_fraction(x, a, b) / a
    } else {
        1.0 - front * beta_continued_fraction(1.0 - x, b, a) / b
    }
}

/// Lentz's method for the incomplete-beta continued fraction.
fn beta_continued_fraction(x: f64, a: f64, b: f64) -> f64 {
    let qab = a + b;
    let qap = a + 1.0;
    let qam = a - 1.0;
    let mut c = 1.0;
    let mut d = 1.0 - qab * x / qap;
    if d.abs() < FPMIN {
        d = FPMIN;
    }
    d = 1.0 / d;
    let mut h = d;
    for m in 1..=MAX_ITER {
        let m = m as f64;
        let m2 = 2.0 * m;
        let aa = m * (b - m) * x / ((qam + m2) * (a + m2));
        d = 1.0 + aa * d;
        if d.abs() < FPMIN {
            d = FPMIN;
        }
        c = 1.0 + aa / c;
        if c.abs() < FPMIN {
            c = FPMIN;
        }
        d = 1.0 / d;
        h *= d * c;
        let aa = -(a + m) * (qab + m) * x / ((a + m2) * (qap + m2));
        d = 1.0 + aa * d;
        if d.abs() < FPMIN {
            d = FPMIN;
        }
        c = 1.0 + aa / c;
        if c.abs() < FPMIN {
            c = FPMIN;
        }
        d = 1.0 / d;
        let delta = d * c;
        h *= delta;
        if (delta - 1.0).abs() < EPS {
            break;
        }
    }
    h
}

/// Upper regularized incomplete gamma function `Q(a, x)`.
#[must_use]
pub fn regularized_gamma_q(a: f64, x: f64) -> f64 {
    if x <= 0.0 {
        return 1.0;
    }
    if x < a + 1.0 {
        1.0 - gamma_series(a, x)
    } else {
        gamma_continued_fraction(a, x)
    }
}

fn gamma_series(a: f64, x: f64) -> f64 {
    let mut ap = a;
    let mut sum = 1.0 / a;
    let mut del = sum;
    for _ in 0..MAX_ITER {
        ap += 1.0;
        del *= x / ap;
        sum += del;
        if del.abs() < sum.abs() * EPS {
            break;
        }
    }
    sum * (-x + a * x.ln() - ln_gamma(a)).exp()
}

fn gamma_continued_fraction(a: f64, x: f64) -> f64 {
    let mut b = x + 1.0 - a;
    let mut c = 1.0 / FPMIN;
    let mut d = 1.0 / b;
    let mut h = d;
    for i in 1..=MAX_ITER {
        let i = i as f64;
        let an = -i * (i - a);
        b += 2.0;
        d = an * d + b;
        if d.abs() < FPMIN {
            d = FPMIN;
        }
        c = b + an / c;
        if c.abs() < FPMIN {
            c = FPMIN;
        }
        d = 1.0 / d;
        let delta = d * c;
        h *= delta;
        if (delta - 1.0).abs() < EPS {
            break;
        }
    }
    (-x + a * x.ln() - ln_gamma(a)).exp() * h
}

#[cfg(test)]
#[path = "stats_tests.rs"]
mod tests;

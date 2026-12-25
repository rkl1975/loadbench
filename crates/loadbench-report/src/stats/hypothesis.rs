use super::descriptive::{mean, sample_variance};
use super::special_fn::{normal_sf, student_t_two_sided_p};

/// Largest per-group sample size for which [`mann_whitney_u`] uses the exact null
/// distribution (when there are no ties), matching SciPy's `method='auto'`.
pub const MANN_WHITNEY_EXACT_MAX: usize = 8;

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
pub(super) fn mann_whitney_exact_sf(n1: usize, n2: usize, u: usize) -> f64 {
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

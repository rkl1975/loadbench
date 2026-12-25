//! Reference values generated with SciPy 1.18.1 (`scipy.stats.ttest_ind(equal_var=False)`,
//! `scipy.stats.mannwhitneyu(alternative='two-sided')`, `scipy.stats.median_abs_deviation`)
//! and the R `p.adjust(method = "holm")` formula.
use super::*;

const TOL: f64 = 1e-6;

const A: [f64; 8] = [12.1, 14.3, 13.8, 15.2, 12.9, 14.7, 13.3, 16.1];
const B: [f64; 9] = [15.8, 17.2, 16.4, 18.9, 16.0, 17.7, 19.3, 16.6, 17.1];
const G: [f64; 10] = [
    101.2, 98.7, 103.4, 99.9, 100.8, 102.1, 97.6, 101.7, 100.3, 99.1,
];
const H: [f64; 10] = [
    102.0, 100.9, 104.1, 101.3, 99.8, 103.0, 101.9, 102.6, 100.4, 103.3,
];
const C: [f64; 12] = [1., 2., 2., 3., 4., 4., 5., 6., 7., 8., 9., 10.];
const D: [f64; 12] = [3., 4., 4., 5., 6., 7., 8., 8., 9., 11., 12., 13.];
const E: [f64; 5] = [1.1, 2.2, 3.3, 4.4, 5.5];
const F: [f64; 6] = [3.0, 4.1, 6.2, 7.3, 8.4, 9.5];

fn close(actual: f64, expected: f64) {
    assert!(
        (actual - expected).abs() < TOL,
        "actual={actual:.12e} expected={expected:.12e}"
    );
}

#[test]
fn welch_matches_scipy_strong_effect() {
    let r = welch_t_test(&A, &B).unwrap();
    close(r.statistic, -5.172_984_332_802_443);
    close(r.df, 14.509_046_049_577_297);
    close(r.p_value, 0.000_126_161_496_821_769_18);
}

#[test]
fn welch_matches_scipy_borderline_effect() {
    let r = welch_t_test(&G, &H).unwrap();
    close(r.statistic, -2.085_257_937_068_727_4);
    close(r.df, 17.014_172_349_874_983);
    close(r.p_value, 0.052_419_884_792_135_496);
}

#[test]
fn welch_rejects_degenerate_inputs() {
    assert!(welch_t_test(&[1.0], &B).is_none());
    assert!(welch_t_test(&[2.0, 2.0, 2.0], &[2.0, 2.0]).is_none());
    assert!(welch_t_test(&[1.0, 1.0 + 1e-160], &[2.0, 2.0 + 1e-160]).is_none());
    // Subnormal variances where se2^2 underflows or sa^2/df underflows to +Inf/NaN must return None.
    assert!(welch_t_test(&[0.0, 1e-160], &[1.0, 1.0]).is_none());
    let mut tiny_a = [0.0; 10];
    tiny_a[9] = 1e-160;
    assert!(welch_t_test(&tiny_a, &[1.0, 1.0]).is_none());
}

#[test]
fn mann_whitney_exact_matches_scipy() {
    let r = mann_whitney_u(&A, &B).unwrap();
    assert_eq!(r.method, MannWhitneyMethod::Exact);
    close(r.statistic, 2.0);
    close(r.p_value, 0.000_329_082_682_023_858_47);

    let r = mann_whitney_u(&E, &F).unwrap();
    assert_eq!(r.method, MannWhitneyMethod::Exact);
    close(r.statistic, 5.0);
    close(r.p_value, 0.082_251_082_251_082_26);
}

#[test]
fn mann_whitney_asymmetric_uses_asymptotic_without_oom() {
    let small: Vec<f64> = (0..5).map(f64::from).collect();
    let large: Vec<f64> = (10..10_010).map(f64::from).collect();
    let r = mann_whitney_u(&small, &large).unwrap();
    assert_eq!(r.method, MannWhitneyMethod::Asymptotic);
    close(r.statistic, 0.0);
    assert!(r.p_value.is_finite() && (0.0..=1.0).contains(&r.p_value));
}

#[test]
fn mann_whitney_exact_sf_is_symmetric_across_sample_order() {
    for u in 0..=41 {
        assert_eq!(
            mann_whitney_exact_sf(5, 8, u),
            mann_whitney_exact_sf(8, 5, u),
            "asymmetric exact sf mismatch at u={u}"
        );
    }
}

#[test]
fn mann_whitney_asymptotic_with_ties_matches_scipy() {
    let r = mann_whitney_u(&C, &D).unwrap();
    assert_eq!(r.method, MannWhitneyMethod::Asymptotic);
    close(r.statistic, 42.5);
    close(r.p_value, 0.092_638_041_122_517_89);
}

#[test]
fn mann_whitney_asymptotic_large_sample_matches_scipy() {
    let r = mann_whitney_u(&G, &H).unwrap();
    assert_eq!(r.method, MannWhitneyMethod::Asymptotic);
    close(r.statistic, 26.0);
    close(r.p_value, 0.075_661_572_143_887_01);
}

#[test]
fn mann_whitney_rejects_empty_or_non_finite() {
    assert!(mann_whitney_u(&[], &B).is_none());
    assert!(mann_whitney_u(&[1.0, f64::NAN], &B).is_none());
}

#[test]
fn mad_matches_scipy_and_trims_outliers() {
    let m = [10.0, 11.0, 12.0, 11.0, 10.0, 12.0, 11.0, 50.0, -30.0];
    close(median(&m).unwrap(), 11.0);
    close(median_abs_deviation(&m).unwrap(), 1.0);
    let trim = mad_trim(&m, DEFAULT_MAD_THRESHOLD).unwrap();
    close(trim.scaled_mad, 1.482_602_218_505_602);
    assert_eq!(trim.removed, vec![50.0, -30.0]);
    assert_eq!(trim.kept.len(), 7);
}

#[test]
fn mad_trim_keeps_everything_when_mad_is_zero() {
    let trim = mad_trim(&[5.0, 5.0, 5.0, 9.0], 3.5).unwrap();
    assert_eq!(trim.kept.len(), 4);
    assert!(trim.removed.is_empty());
    assert!(mad_trim(&[], 3.5).is_none());
}

#[test]
fn holm_matches_r_p_adjust() {
    let p = [0.01, 0.04, 0.03, 0.005, 0.2];
    let adj = holm_bonferroni(&p, 0.05);
    let expected = [0.04, 0.09, 0.09, 0.025, 0.2];
    for (a, e) in adj.iter().zip(expected) {
        close(a.adjusted_p, e);
    }
    let rejects: Vec<bool> = adj.iter().map(|a| a.reject).collect();
    assert_eq!(rejects, vec![true, false, false, true, false]);
    assert!(holm_bonferroni(&[], 0.05).is_empty());
}

#[test]
fn holm_bonferroni_partitions_negative_nan_after_valid_p_values() {
    let neg_nan = f64::from_bits(0xfff8_0000_0000_0000);
    assert!(neg_nan.is_nan() && neg_nan.is_sign_negative());
    let adj = holm_bonferroni(&[neg_nan, 0.001, 0.2], 0.05);
    assert!(adj[0].raw_p.is_nan());
    close(adj[0].adjusted_p, 1.0);
    assert!(!adj[0].reject);

    close(adj[1].adjusted_p, 0.003);
    assert!(adj[1].reject);

    close(adj[2].adjusted_p, 0.4);
    assert!(!adj[2].reject);
}

#[test]
fn distribution_tails_match_scipy() {
    close(normal_sf(1.96), 0.024_997_895_148_220_435);
    close(student_t_sf(2.5, 7.3), 0.019_825_117_332_800_214);
    close(student_t_sf(-2.5, 7.3), 1.0 - 0.019_825_117_332_800_214);
    close(erfc(0.0), 1.0);
    close(ln_gamma(5.0), 24.0_f64.ln());
}

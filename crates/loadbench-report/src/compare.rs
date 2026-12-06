//! Statistical multi-run regression gate behind `loadbench compare` (ADR-0013).
//!
//! A baseline window and a current sample are compared per `(metric, quantile)` hypothesis:
//! MAD outlier trimming, a Welch t-test or Mann-Whitney U test, Holm-Bonferroni correction
//! across all hypotheses, and a minimum relative effect size. Too little data yields an
//! `inconclusive` verdict, never a failure.

use serde::{Deserialize, Serialize};

use loadbench_core::safety::Redactor;

use crate::ReportError;
use crate::json::RunReport;
use crate::stats::{self, DEFAULT_MAD_THRESHOLD};

/// Default family-wise significance level.
pub const DEFAULT_ALPHA: f64 = 0.05;
/// Default minimum relative effect (percent) for a significant difference to count as a regression.
pub const DEFAULT_MIN_EFFECT_PCT: f64 = 5.0;
/// Default minimum samples per group (after MAD trimming).
pub const DEFAULT_COMPARE_MIN_SAMPLES: usize = 3;

/// Hypothesis test used per group pair.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum CompareTest {
    Welch,
    MannWhitney,
}

impl CompareTest {
    /// Parse `welch` or `mann-whitney`.
    pub fn parse(raw: &str) -> Result<Self, String> {
        match raw.trim().to_ascii_lowercase().as_str() {
            "welch" | "t-test" => Ok(Self::Welch),
            "mann-whitney" | "mann_whitney" | "mwu" => Ok(Self::MannWhitney),
            other => Err(format!(
                "unsupported test '{other}' (expected welch or mann-whitney)"
            )),
        }
    }

    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Welch => "welch",
            Self::MannWhitney => "mann-whitney",
        }
    }
}

/// Tunables for [`compare_runs`].
#[derive(Debug, Clone, PartialEq)]
pub struct CompareOptions {
    pub metrics: Vec<String>,
    pub quantiles: Vec<String>,
    pub test: CompareTest,
    pub alpha: f64,
    /// Minimum relative effect in percent (`5.0` = 5%).
    pub min_effect_pct: f64,
    pub min_samples: usize,
    pub mad_threshold: f64,
}

impl Default for CompareOptions {
    fn default() -> Self {
        Self {
            metrics: vec!["http_req_duration".to_string()],
            quantiles: vec!["p95".to_string()],
            test: CompareTest::MannWhitney,
            alpha: DEFAULT_ALPHA,
            min_effect_pct: DEFAULT_MIN_EFFECT_PCT,
            min_samples: DEFAULT_COMPARE_MIN_SAMPLES,
            mad_threshold: DEFAULT_MAD_THRESHOLD,
        }
    }
}

/// Outcome of one `(metric, quantile)` hypothesis.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum HypothesisStatus {
    Regression,
    Improvement,
    Pass,
    Inconclusive,
}

/// Overall verdict of a comparison.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CompareVerdict {
    Regression,
    Inconclusive,
    Pass,
}

/// Result for one `(metric, quantile)` hypothesis.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct HypothesisResult {
    pub metric: String,
    pub quantile: String,
    pub status: HypothesisStatus,
    pub baseline_samples: usize,
    pub current_samples: usize,
    pub baseline_outliers_removed: usize,
    pub current_outliers_removed: usize,
    pub baseline_median: Option<f64>,
    pub current_median: Option<f64>,
    /// Relative change of the current median vs the baseline median in percent; `None` when the
    /// baseline median is zero or a median is unavailable.
    pub effect_pct: Option<f64>,
    pub raw_p: Option<f64>,
    pub adjusted_p: Option<f64>,
    /// Why the hypothesis was inconclusive, if it was.
    pub reason: Option<String>,
}

/// Full result of [`compare_runs`].
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct CompareReport {
    pub verdict: CompareVerdict,
    pub test: CompareTest,
    pub alpha: f64,
    pub min_effect_pct: f64,
    pub min_samples: usize,
    pub mad_threshold: f64,
    pub baseline_run_ids: Vec<String>,
    pub current_run_ids: Vec<String>,
    pub results: Vec<HypothesisResult>,
}

impl CompareReport {
    /// Process exit code: `1` (`ThresholdFail`) on a significant regression, otherwise `0`
    /// (including inconclusive).
    #[must_use]
    pub const fn exit_code(&self) -> u8 {
        match self.verdict {
            CompareVerdict::Regression => 1,
            CompareVerdict::Inconclusive | CompareVerdict::Pass => 0,
        }
    }

    /// Cloned report with all strings scrubbed through `redactor`.
    #[must_use]
    pub fn scrubbed(&self, redactor: &Redactor) -> Self {
        let mut c = self.clone();
        for id in c.baseline_run_ids.iter_mut().chain(&mut c.current_run_ids) {
            *id = redactor.scrub_str(id);
        }
        for r in &mut c.results {
            r.metric = redactor.scrub_str(&r.metric);
            r.quantile = redactor.scrub_str(&r.quantile);
            r.reason = r.reason.as_deref().map(|s| redactor.scrub_str(s));
        }
        c
    }

    /// Pretty-printed JSON after scrubbing.
    pub fn to_json_string(&self, redactor: &Redactor) -> Result<String, ReportError> {
        Ok(serde_json::to_string_pretty(&self.scrubbed(redactor))?)
    }

    /// Human-readable one-line inconclusive warnings (one per inconclusive hypothesis).
    #[must_use]
    pub fn inconclusive_warnings(&self) -> Vec<String> {
        self.results
            .iter()
            .filter(|r| r.status == HypothesisStatus::Inconclusive)
            .map(|r| {
                format!(
                    "inconclusive: {} {}: {}",
                    r.metric,
                    r.quantile,
                    r.reason.as_deref().unwrap_or("insufficient data")
                )
            })
            .collect()
    }
}

/// The common value of `values` if every element is equal (and there is at least one).
fn constant_value(values: &[f64]) -> Option<f64> {
    let first = *values.first()?;
    values.iter().all(|v| *v == first).then_some(first)
}

/// Extract the per-run samples of `(metric, quantile)` from `report`: its repeat runs when
/// present, otherwise its summary value.
#[must_use]
pub fn run_samples(report: &RunReport, metric: &str, quantile: &str) -> Vec<f64> {
    if metric == "error_rate" {
        // Per-repeat error rates when every repeat run carries one (v0.7.0+ reports).
        if !report.repeat_runs.is_empty()
            && report.repeat_runs.iter().all(|r| r.error_rate.is_some())
        {
            return report
                .repeat_runs
                .iter()
                .filter(|r| r.http_reqs_total.unwrap_or(1) > 0)
                .filter_map(|r| r.error_rate)
                .collect();
        }
        return vec![report.summary.error_rate];
    }
    if !report.repeat_runs.is_empty() {
        return report
            .repeat_runs
            .iter()
            .filter_map(|r| {
                let stats = r.metric_stats(metric)?;
                (stats.samples > 0)
                    .then(|| stats.quantile(quantile))
                    .flatten()
            })
            .collect();
    }
    let stats = if metric == "http_req_duration" {
        Some(report.summary.http_req_duration_ms.clone())
    } else {
        report.summary.metrics.get(metric).map(|m| m.stats.clone())
    };
    stats
        .filter(|s| s.samples > 0)
        .and_then(|s| s.quantile(quantile))
        .into_iter()
        .collect()
}

/// Smallest attainable two-sided Mann-Whitney p-value without ties: `2 / C(n1+n2, n1)`.
fn min_possible_mann_whitney_p(n1: usize, n2: usize) -> f64 {
    let k = n1.min(n2);
    let n = n1 + n2;
    let mut c = 1.0_f64;
    for i in 0..k {
        c = c * (n - i) as f64 / (i + 1) as f64;
    }
    (2.0 / c).min(1.0)
}

struct Prepared {
    metric: String,
    quantile: String,
    base_kept: Vec<f64>,
    cur_kept: Vec<f64>,
    base_removed: usize,
    cur_removed: usize,
}

/// Compare a baseline window against a current sample.
///
/// Every `(metric, quantile)` pair is one hypothesis; Holm-Bonferroni is applied across all
/// testable hypotheses at `options.alpha`.
#[must_use]
pub fn compare_runs(
    baseline: &[RunReport],
    current: &[RunReport],
    options: &CompareOptions,
) -> CompareReport {
    let mut prepared = Vec::new();
    for metric in &options.metrics {
        let quantiles: Vec<String> = if metric == "error_rate" {
            vec!["value".to_string()]
        } else {
            options.quantiles.clone()
        };
        for quantile in quantiles {
            let collect = |runs: &[RunReport]| -> Vec<f64> {
                runs.iter()
                    .flat_map(|r| run_samples(r, metric, &quantile))
                    .collect()
            };
            let trim = |vals: Vec<f64>| -> (Vec<f64>, usize) {
                match stats::mad_trim(&vals, options.mad_threshold) {
                    Some(t) => (t.kept, t.removed.len()),
                    None => (Vec::new(), vals.len()),
                }
            };
            let (base_kept, base_removed) = trim(collect(baseline));
            let (cur_kept, cur_removed) = trim(collect(current));
            prepared.push(Prepared {
                metric: metric.clone(),
                quantile,
                base_kept,
                cur_kept,
                base_removed,
                cur_removed,
            });
        }
    }

    let hypotheses = prepared.len().max(1);
    let mut results: Vec<HypothesisResult> = Vec::with_capacity(prepared.len());
    // (index into results, raw p)
    let mut testable: Vec<(usize, f64)> = Vec::new();

    for p in &prepared {
        let base_med = stats::median(&p.base_kept);
        let cur_med = stats::median(&p.cur_kept);
        let effect_pct = match (base_med, cur_med) {
            (Some(b), Some(c)) if b != 0.0 => Some((c - b) / b.abs() * 100.0),
            _ => None,
        };
        let mut result = HypothesisResult {
            metric: p.metric.clone(),
            quantile: p.quantile.clone(),
            status: HypothesisStatus::Inconclusive,
            baseline_samples: p.base_kept.len(),
            current_samples: p.cur_kept.len(),
            baseline_outliers_removed: p.base_removed,
            current_outliers_removed: p.cur_removed,
            baseline_median: base_med,
            current_median: cur_med,
            effect_pct,
            raw_p: None,
            adjusted_p: None,
            reason: None,
        };

        let too_few = p.base_kept.len() < options.min_samples
            || p.cur_kept.len() < options.min_samples
            || p.base_kept.is_empty()
            || p.cur_kept.is_empty();
        if too_few {
            result.reason = Some(format!(
                "not enough samples (baseline={}, current={}, min_samples={})",
                p.base_kept.len(),
                p.cur_kept.len(),
                options.min_samples
            ));
            results.push(result);
            continue;
        }

        if options.test == CompareTest::MannWhitney {
            let min_p = min_possible_mann_whitney_p(p.cur_kept.len(), p.base_kept.len());
            if min_p > options.alpha / hypotheses as f64 {
                result.reason = Some(format!(
                    "insufficient statistical power (smallest attainable p={min_p:.4} exceeds alpha/{hypotheses}); collect more repeat runs"
                ));
                results.push(result);
                continue;
            }
        }

        let raw_p = match options.test {
            CompareTest::Welch => stats::welch_t_test(&p.cur_kept, &p.base_kept).map(|r| r.p_value),
            CompareTest::MannWhitney => {
                stats::mann_whitney_u(&p.cur_kept, &p.base_kept).map(|r| r.p_value)
            }
        }
        // Both groups constant (zero spread): the test statistic is undefined, but the outcome is
        // deterministic. Different constants are a certain shift (p = 0); equal constants are
        // no change (p = 1). Without this, `[0,0,0]` vs `[0.5,0.5,0.5]` would be inconclusive.
        .or_else(
            || match (constant_value(&p.cur_kept), constant_value(&p.base_kept)) {
                (Some(c), Some(b)) => Some(if c == b { 1.0 } else { 0.0 }),
                _ => None,
            },
        );
        match raw_p {
            Some(raw) => {
                result.raw_p = Some(raw);
                testable.push((results.len(), raw));
            }
            None => {
                result.reason = Some(format!(
                    "{} test is undefined for these samples (e.g. zero variance)",
                    options.test.as_str()
                ));
            }
        }
        results.push(result);
    }

    let raws: Vec<f64> = testable.iter().map(|(_, p)| *p).collect();
    let adjusted = stats::holm_bonferroni(&raws, options.alpha);
    for ((idx, _), adj) in testable.iter().zip(adjusted) {
        let r = &mut results[*idx];
        r.adjusted_p = Some(adj.adjusted_p);
        let significant = adj.reject;
        let (Some(b), Some(c)) = (r.baseline_median, r.current_median) else {
            continue;
        };
        // Higher is worse for latency and error metrics.
        let worse = c > b;
        let exceeds = match r.effect_pct {
            Some(e) => e.abs() > options.min_effect_pct,
            None => c != b,
        };
        r.status = if significant && exceeds && worse {
            HypothesisStatus::Regression
        } else if significant && exceeds && !worse {
            HypothesisStatus::Improvement
        } else {
            HypothesisStatus::Pass
        };
    }

    let verdict = if results
        .iter()
        .any(|r| r.status == HypothesisStatus::Regression)
    {
        CompareVerdict::Regression
    } else if results
        .iter()
        .any(|r| r.status == HypothesisStatus::Inconclusive)
    {
        CompareVerdict::Inconclusive
    } else {
        CompareVerdict::Pass
    };

    CompareReport {
        verdict,
        test: options.test,
        alpha: options.alpha,
        min_effect_pct: options.min_effect_pct,
        min_samples: options.min_samples,
        mad_threshold: options.mad_threshold,
        baseline_run_ids: baseline.iter().map(|r| r.run_id.clone()).collect(),
        current_run_ids: current.iter().map(|r| r.run_id.clone()).collect(),
        results,
    }
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeMap;

    use super::*;
    use crate::SCHEMA_VERSION;
    use crate::json::{
        EnvironmentFingerprint, GeneratorHealth, LatencyStats, RepeatRunSample, RunSummary,
    };

    fn lat(p95: f64) -> LatencyStats {
        LatencyStats {
            samples: 100,
            p50: p95 * 0.5,
            p95,
            p99: p95 * 1.2,
            ..Default::default()
        }
    }

    fn report(id: &str, p95s: &[f64]) -> RunReport {
        RunReport {
            schema_version: SCHEMA_VERSION.to_string(),
            run_id: id.to_string(),
            timestamp: "2026-11-27T23:00:00Z".to_string(),
            target: "https://api.example.com".to_string(),
            duration_secs: 10.0,
            environment: EnvironmentFingerprint::default(),
            generator_health: GeneratorHealth::default(),
            summary: RunSummary {
                http_reqs_total: 100,
                http_req_failed: 0,
                error_rate: 0.0,
                rps: 10.0,
                iterations_total: 100,
                retries_total: 0,
                http_req_duration_ms: lat(p95s.first().copied().unwrap_or(0.0)),
                metrics: BTreeMap::new(),
                ..Default::default()
            },
            thresholds: vec![],
            errors: vec![],
            series: vec![],
            repeat_runs: if p95s.len() > 1 {
                p95s.iter()
                    .enumerate()
                    .map(|(i, v)| RepeatRunSample {
                        run_index: i,
                        http_req_duration_ms: lat(*v),
                        metrics: BTreeMap::new(),
                        error_rate: None,
                        http_reqs_total: None,
                    })
                    .collect()
            } else {
                vec![]
            },
            capacity: None,
        }
    }

    fn base_window() -> Vec<RunReport> {
        vec![
            report("b1", &[100.0, 102.0, 98.0, 101.0, 99.0]),
            report("b2", &[103.0, 97.0, 100.5, 99.5, 101.5]),
        ]
    }

    #[test]
    fn clear_regression_exits_1() {
        let cur = vec![report("c1", &[130.0, 128.0, 133.0, 131.0, 129.0])];
        let r = compare_runs(&base_window(), &cur, &CompareOptions::default());
        assert_eq!(r.verdict, CompareVerdict::Regression, "{r:?}");
        assert_eq!(r.exit_code(), 1);
        assert_eq!(r.results[0].status, HypothesisStatus::Regression);
        assert!(r.results[0].effect_pct.unwrap() > 25.0);
        assert!(r.results[0].adjusted_p.unwrap() < 0.05);
    }

    fn with_error_rates(mut r: RunReport, rates: &[f64]) -> RunReport {
        r.repeat_runs = rates
            .iter()
            .enumerate()
            .map(|(i, e)| RepeatRunSample {
                run_index: i,
                http_req_duration_ms: lat(100.0),
                metrics: BTreeMap::new(),
                error_rate: Some(*e),
                http_reqs_total: None,
            })
            .collect();
        r
    }

    fn error_rate_options(test: CompareTest) -> CompareOptions {
        CompareOptions {
            metrics: vec!["error_rate".to_string()],
            test,
            ..Default::default()
        }
    }

    #[test]
    fn error_rate_regression_from_repeat_runs_is_detected() {
        let base = vec![
            with_error_rates(report("b1", &[100.0]), &[0.0, 0.0, 0.0]),
            with_error_rates(report("b2", &[100.0]), &[0.0, 0.0, 0.0]),
        ];
        let cur = vec![with_error_rates(
            report("c1", &[100.0]),
            &[0.5, 0.5, 0.5, 0.5, 0.5],
        )];
        assert_eq!(run_samples(&cur[0], "error_rate", "value").len(), 5);
        for test in [CompareTest::MannWhitney, CompareTest::Welch] {
            let r = compare_runs(&base, &cur, &error_rate_options(test));
            assert_eq!(r.verdict, CompareVerdict::Regression, "{test:?}: {r:?}");
            assert_eq!(r.exit_code(), 1);
        }
    }

    #[test]
    fn constant_equal_groups_pass_under_welch() {
        let base = vec![with_error_rates(report("b1", &[100.0]), &[0.0, 0.0, 0.0])];
        let cur = vec![with_error_rates(report("c1", &[100.0]), &[0.0, 0.0, 0.0])];
        let r = compare_runs(&base, &cur, &error_rate_options(CompareTest::Welch));
        assert_eq!(r.verdict, CompareVerdict::Pass, "{r:?}");
    }

    #[test]
    fn pre_v07_reports_without_per_run_error_rate_use_summary() {
        let mut r = report("old", &[100.0, 101.0, 99.0]);
        r.summary.error_rate = 0.25;
        assert_eq!(run_samples(&r, "error_rate", "value"), vec![0.25]);
        let json = serde_json::to_string(&r).unwrap();
        assert!(!json.contains("\"error_rate\":null"));
        let back: RunReport = serde_json::from_str(&json).unwrap();
        assert!(back.repeat_runs.iter().all(|s| s.error_rate.is_none()));
    }

    #[test]
    fn welch_regression_also_detected() {
        let cur = vec![report("c1", &[130.0, 128.0, 133.0, 131.0, 129.0])];
        let opts = CompareOptions {
            test: CompareTest::Welch,
            ..Default::default()
        };
        let r = compare_runs(&base_window(), &cur, &opts);
        assert_eq!(r.exit_code(), 1);
    }

    #[test]
    fn no_regression_exits_0_pass() {
        let cur = vec![report("c1", &[100.5, 99.0, 101.0, 100.0, 102.0])];
        let r = compare_runs(&base_window(), &cur, &CompareOptions::default());
        assert_eq!(r.verdict, CompareVerdict::Pass, "{r:?}");
        assert_eq!(r.exit_code(), 0);
    }

    #[test]
    fn significant_but_small_effect_is_not_a_regression() {
        let cur = vec![report("c1", &[102.5, 103.0, 102.0, 103.5, 102.8])];
        let r = compare_runs(&base_window(), &cur, &CompareOptions::default());
        assert_eq!(r.exit_code(), 0);
        assert_ne!(r.results[0].status, HypothesisStatus::Regression);
    }

    #[test]
    fn improvement_is_not_a_regression() {
        let cur = vec![report("c1", &[70.0, 71.0, 69.0, 72.0, 70.5])];
        let r = compare_runs(&base_window(), &cur, &CompareOptions::default());
        assert_eq!(r.results[0].status, HypothesisStatus::Improvement);
        assert_eq!(r.exit_code(), 0);
    }

    #[test]
    fn too_few_samples_is_inconclusive_exit_0() {
        let base = vec![report("b1", &[100.0]), report("b2", &[101.0])];
        let cur = vec![report("c1", &[200.0])];
        let r = compare_runs(&base, &cur, &CompareOptions::default());
        assert_eq!(r.verdict, CompareVerdict::Inconclusive);
        assert_eq!(r.exit_code(), 0);
        let w = r.inconclusive_warnings();
        assert_eq!(w.len(), 1);
        assert!(w[0].contains("inconclusive"));
    }

    #[test]
    fn min_samples_three_vs_three_lacks_power_for_mann_whitney() {
        let base = vec![report("b", &[100.0, 101.0, 99.0])];
        let cur = vec![report("c", &[200.0, 201.0, 199.0])];
        let r = compare_runs(&base, &cur, &CompareOptions::default());
        assert_eq!(r.verdict, CompareVerdict::Inconclusive);
        assert!(r.results[0].reason.as_deref().unwrap().contains("power"));
    }

    #[test]
    fn zero_variance_welch_is_decided_deterministically() {
        let opts = CompareOptions {
            test: CompareTest::Welch,
            ..Default::default()
        };
        let base = vec![report("b", &[100.0, 100.0, 100.0, 100.0])];
        let same = vec![report("c", &[100.0, 100.0, 100.0, 100.0])];
        let r = compare_runs(&base, &same, &opts);
        assert_eq!(r.verdict, CompareVerdict::Pass, "{r:?}");
        assert_eq!(r.results[0].raw_p, Some(1.0));

        let slower = vec![report("c", &[150.0, 150.0, 150.0, 150.0])];
        let r = compare_runs(&base, &slower, &opts);
        assert_eq!(r.verdict, CompareVerdict::Regression, "{r:?}");
        assert_eq!(r.results[0].raw_p, Some(0.0));
    }

    #[test]
    fn holm_correction_applies_across_hypotheses() {
        // p50 and p95 and p99 are all regressed; with three hypotheses all still reject.
        let cur = vec![report("c1", &[130.0, 128.0, 133.0, 131.0, 129.0])];
        let opts = CompareOptions {
            quantiles: vec!["p50".into(), "p95".into(), "p99".into()],
            ..Default::default()
        };
        let r = compare_runs(&base_window(), &cur, &opts);
        assert_eq!(r.results.len(), 3);
        assert!(
            r.results
                .iter()
                .all(|h| h.adjusted_p.unwrap() >= h.raw_p.unwrap())
        );
        assert_eq!(r.exit_code(), 1);
    }

    #[test]
    fn mad_trim_discards_outlier_samples() {
        let mut vals = vec![100.0, 101.0, 99.0, 100.5, 99.5, 100.2];
        vals.push(5000.0);
        let base = vec![report("b", &vals)];
        let cur = vec![report("c", &[100.0, 100.4, 99.8, 100.1, 99.9, 100.3])];
        let r = compare_runs(&base, &cur, &CompareOptions::default());
        assert_eq!(r.results[0].baseline_outliers_removed, 1);
        assert_eq!(r.exit_code(), 0);
    }

    #[test]
    fn summary_value_used_when_no_repeat_runs_and_scrub_round_trips() {
        let a = report("only", &[50.0]);
        assert_eq!(run_samples(&a, "http_req_duration", "p95"), vec![50.0]);
        assert!(run_samples(&a, "nope", "p95").is_empty());
        let r = compare_runs(&[a], &[], &CompareOptions::default());
        let json = r.to_json_string(&Redactor::new()).unwrap();
        let back: CompareReport = serde_json::from_str(&json).unwrap();
        assert_eq!(back.verdict, CompareVerdict::Inconclusive);
    }

    #[test]
    fn parse_test_names() {
        assert_eq!(CompareTest::parse("welch").unwrap(), CompareTest::Welch);
        assert_eq!(
            CompareTest::parse("Mann-Whitney").unwrap(),
            CompareTest::MannWhitney
        );
        assert!(CompareTest::parse("x").is_err());
    }

    #[test]
    fn adjusted_p_equal_to_alpha_rejects_consistently_with_holm_bonferroni() {
        // 3 vs 4 separated samples produce exact two-sided Mann-Whitney p = 2 / C(7, 3) = 2 / 35.
        let alpha = 2.0 / 35.0;
        let base = vec![report("b", &[10.0, 11.0, 12.0])];
        let cur = vec![report("c", &[100.0, 101.0, 102.0, 103.0])];
        let opts = CompareOptions {
            alpha,
            min_samples: 3,
            ..Default::default()
        };
        let r = compare_runs(&base, &cur, &opts);
        assert_eq!(r.results[0].adjusted_p, Some(alpha));
        assert_eq!(r.results[0].status, HypothesisStatus::Regression);
        assert_eq!(r.verdict, CompareVerdict::Regression);
    }

    #[test]
    fn zero_sample_repeats_return_empty_and_inconclusive_without_summary_fallback() {
        let mut r = report("empty-lat", &[55.0]);
        r.repeat_runs = (0..3)
            .map(|i| RepeatRunSample {
                run_index: i,
                http_req_duration_ms: LatencyStats::default(),
                metrics: BTreeMap::new(),
                error_rate: Some(0.0),
                http_reqs_total: Some(0),
            })
            .collect();
        assert!(run_samples(&r, "http_req_duration", "p95").is_empty());
        assert!(run_samples(&r, "error_rate", "value").is_empty());

        let mut empty_summary = report("empty-summary", &[]);
        empty_summary.summary.http_req_duration_ms = LatencyStats::default();
        assert!(run_samples(&empty_summary, "http_req_duration", "p95").is_empty());

        let cmp = compare_runs(&base_window(), &[r], &CompareOptions::default());
        assert_eq!(cmp.verdict, CompareVerdict::Inconclusive);
        assert!(
            cmp.results
                .iter()
                .all(|h| h.status == HypothesisStatus::Inconclusive)
        );
    }

    #[test]
    fn positive_sample_zero_latency_is_preserved() {
        let mut r = report("zero-lat", &[0.0]);
        r.repeat_runs = (0..3)
            .map(|i| RepeatRunSample {
                run_index: i,
                http_req_duration_ms: LatencyStats {
                    samples: 10,
                    p95: 0.0,
                    ..Default::default()
                },
                metrics: BTreeMap::new(),
                error_rate: Some(0.0),
                http_reqs_total: Some(10),
            })
            .collect();
        assert_eq!(
            run_samples(&r, "http_req_duration", "p95"),
            vec![0.0, 0.0, 0.0]
        );
    }

    #[test]
    fn transport_error_repeat_keeps_error_rate_while_zero_request_repeat_excluded() {
        let mut r = report("transport-err", &[100.0]);
        r.repeat_runs = vec![
            RepeatRunSample {
                run_index: 0,
                http_req_duration_ms: LatencyStats::default(),
                metrics: BTreeMap::new(),
                error_rate: Some(1.0),
                http_reqs_total: Some(50),
            },
            RepeatRunSample {
                run_index: 1,
                http_req_duration_ms: LatencyStats::default(),
                metrics: BTreeMap::new(),
                error_rate: Some(0.0),
                http_reqs_total: Some(0),
            },
        ];
        assert_eq!(run_samples(&r, "error_rate", "value"), vec![1.0]);
        assert!(run_samples(&r, "http_req_duration", "p95").is_empty());

        // Legacy v1.0 JSON without http_reqs_total deserializes to None and keeps error_rate.
        let legacy_json = r#"{"run_index":0,"http_req_duration_ms":{"samples":0,"min":0.0,"mean":0.0,"p50":0.0,"p90":0.0,"p95":0.0,"p99":0.0,"max":0.0},"error_rate":0.75}"#;
        let legacy: RepeatRunSample = serde_json::from_str(legacy_json).unwrap();
        assert_eq!(legacy.http_reqs_total, None);
        r.repeat_runs = vec![legacy];
        assert_eq!(run_samples(&r, "error_rate", "value"), vec![0.75]);
    }
}

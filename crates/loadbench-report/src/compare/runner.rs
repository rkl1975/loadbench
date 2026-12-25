use crate::json::RunReport;
use crate::stats;

use super::types::{
    CompareOptions, CompareReport, CompareTest, CompareVerdict, HypothesisResult, HypothesisStatus,
};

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

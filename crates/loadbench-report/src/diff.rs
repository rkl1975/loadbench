//! Baseline diffing engine with `min_samples` guard, environment fingerprint comparison,
//! repeat-run bootstrap confidence intervals, and generator-health warnings.

use rand::rngs::StdRng;
use rand::{RngExt, SeedableRng};
use serde::{Deserialize, Serialize};

use crate::ReportError;
use crate::json::{EnvironmentFingerprint, RunReport};

/// Default minimum sample count required before evaluating regression thresholds.
pub const DEFAULT_MIN_SAMPLES: u64 = 100;

/// Default number of bootstrap resamples when repeat-run data is available.
pub const DEFAULT_BOOTSTRAP_ITERATIONS: usize = 1_000;

/// Default confidence level for bootstrap intervals (95%).
pub const DEFAULT_BOOTSTRAP_CONFIDENCE: f64 = 0.95;

const DEFAULT_BOOTSTRAP_SEED: u64 = 0x5EED_B007_57A9;

/// Comparison operator in a `baseline_diff{...}` threshold expression.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum ThresholdOp {
    Lt,
    Le,
    Gt,
    Ge,
}

impl ThresholdOp {
    fn as_str(self) -> &'static str {
        match self {
            Self::Lt => "<",
            Self::Le => "<=",
            Self::Gt => ">",
            Self::Ge => ">=",
        }
    }

    fn evaluate(self, actual: f64, limit: f64) -> bool {
        match self {
            Self::Lt => actual < limit,
            Self::Le => actual <= limit,
            Self::Gt => actual > limit,
            Self::Ge => actual >= limit,
        }
    }
}

/// Parsed `baseline_diff{metric:<name>,quantile:<q>} <op> <pct>%` threshold.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct DiffThreshold {
    pub raw: String,
    pub metric: String,
    pub quantile: String,
    pub op: ThresholdOp,
    pub limit_pct: f64,
}

/// Parse a threshold expression such as
/// `baseline_diff{metric:http_req_duration,quantile:p95} < +15%`.
pub fn parse_diff_threshold(expr: &str) -> Result<DiffThreshold, ReportError> {
    let trimmed = expr.trim();
    let rest = trimmed
        .strip_prefix("baseline_diff")
        .ok_or_else(|| ReportError::InvalidThreshold(expr.to_string()))?
        .trim_start();

    let open_brace = rest
        .strip_prefix('{')
        .ok_or_else(|| ReportError::InvalidThreshold(expr.to_string()))?;
    let (selectors_str, after_brace) = open_brace
        .split_once('}')
        .ok_or_else(|| ReportError::InvalidThreshold(expr.to_string()))?;

    let mut metric: Option<String> = None;
    let mut quantile: Option<String> = None;

    for part in selectors_str.split(',') {
        let part = part.trim();
        if part.is_empty() {
            continue;
        }
        let (k, v) = part
            .split_once(':')
            .ok_or_else(|| ReportError::InvalidThreshold(expr.to_string()))?;
        match k.trim() {
            "metric" => metric = Some(v.trim().to_string()),
            "quantile" => quantile = Some(v.trim().to_string()),
            _ => return Err(ReportError::InvalidThreshold(expr.to_string())),
        }
    }

    let metric = metric
        .filter(|m| !m.is_empty())
        .ok_or_else(|| ReportError::InvalidThreshold(expr.to_string()))?;
    let quantile = quantile
        .filter(|q| !q.is_empty())
        .ok_or_else(|| ReportError::InvalidThreshold(expr.to_string()))?;

    let rhs = after_brace.trim();
    let (op, val_str) = if let Some(s) = rhs.strip_prefix("<=") {
        (ThresholdOp::Le, s.trim())
    } else if let Some(s) = rhs.strip_prefix(">=") {
        (ThresholdOp::Ge, s.trim())
    } else if let Some(s) = rhs.strip_prefix('<') {
        (ThresholdOp::Lt, s.trim())
    } else if let Some(s) = rhs.strip_prefix('>') {
        (ThresholdOp::Gt, s.trim())
    } else {
        return Err(ReportError::InvalidThreshold(expr.to_string()));
    };

    let num_str = val_str.strip_suffix('%').unwrap_or(val_str).trim();
    let limit_pct: f64 = num_str
        .parse()
        .map_err(|_| ReportError::InvalidThreshold(expr.to_string()))?;

    Ok(DiffThreshold {
        raw: trimmed.to_string(),
        metric,
        quantile,
        op,
        limit_pct,
    })
}

/// Configuration for [`diff_reports`].
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct DiffOptions {
    pub min_samples: u64,
    pub thresholds: Vec<String>,
    pub bootstrap_iterations: usize,
    pub bootstrap_confidence: f64,
    pub bootstrap_seed: u64,
}

impl Default for DiffOptions {
    fn default() -> Self {
        Self {
            min_samples: DEFAULT_MIN_SAMPLES,
            thresholds: Vec::new(),
            bootstrap_iterations: DEFAULT_BOOTSTRAP_ITERATIONS,
            bootstrap_confidence: DEFAULT_BOOTSTRAP_CONFIDENCE,
            bootstrap_seed: DEFAULT_BOOTSTRAP_SEED,
        }
    }
}

/// Environment fingerprint difference between baseline and current runs.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct EnvMismatch {
    pub field: String,
    pub baseline_value: String,
    pub current_value: String,
}

/// Bootstrap confidence interval for the percentage change `(current - baseline) / baseline * 100`.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct BootstrapCi {
    pub lower_pct: f64,
    pub upper_pct: f64,
    pub confidence: f64,
    pub iterations: usize,
}

/// Quantitative comparison of a single `(metric, quantile)` pair.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct MetricComparison {
    pub metric: String,
    pub quantile: String,
    pub baseline_value: f64,
    pub current_value: f64,
    pub delta_pct: f64,
    pub baseline_samples: u64,
    pub current_samples: u64,
    pub sufficient_samples: bool,
    pub bootstrap_ci: Option<BootstrapCi>,
}

/// Outcome of evaluating a single `baseline_diff` threshold.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct DiffThresholdResult {
    pub expression: String,
    pub metric: String,
    pub quantile: String,
    pub passed: bool,
    pub skipped: bool,
    pub skip_reason: Option<String>,
    pub delta_pct: f64,
    pub limit_pct: f64,
    pub op: ThresholdOp,
    pub message: String,
}

/// Full result of [`diff_reports`].
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct DiffReport {
    pub baseline_run_id: String,
    pub current_run_id: String,
    pub min_samples: u64,
    pub passed: bool,
    pub comparisons: Vec<MetricComparison>,
    pub threshold_results: Vec<DiffThresholdResult>,
    pub env_mismatches: Vec<EnvMismatch>,
    pub health_warnings: Vec<String>,
}

impl DiffReport {
    /// Process exit code: `0` when all evaluated thresholds pass, `1` on regression failure.
    #[must_use]
    pub const fn exit_code(&self) -> u8 {
        if self.passed { 0 } else { 1 }
    }

    /// Return a cloned [`DiffReport`] with all string fields scrubbed through `redactor`.
    #[must_use]
    pub fn scrubbed(&self, redactor: &loadbench_core::safety::Redactor) -> Self {
        let mut scrubbed = self.clone();
        scrubbed.baseline_run_id = redactor.scrub_str(&scrubbed.baseline_run_id);
        scrubbed.current_run_id = redactor.scrub_str(&scrubbed.current_run_id);
        for w in &mut scrubbed.health_warnings {
            *w = redactor.scrub_str(w);
        }
        for m in &mut scrubbed.env_mismatches {
            m.field = redactor.scrub_str(&m.field);
            m.baseline_value = redactor.scrub_str(&m.baseline_value);
            m.current_value = redactor.scrub_str(&m.current_value);
        }
        for tr in &mut scrubbed.threshold_results {
            tr.expression = redactor.scrub_str(&tr.expression);
            tr.message = redactor.scrub_str(&tr.message);
            tr.skip_reason = tr.skip_reason.as_deref().map(|s| redactor.scrub_str(s));
        }
        scrubbed
    }

    /// Serialize this [`DiffReport`] as pretty-printed JSON after scrubbing strings
    /// through `redactor`.
    pub fn to_json_string(
        &self,
        redactor: &loadbench_core::safety::Redactor,
    ) -> Result<String, ReportError> {
        let scrubbed = self.scrubbed(redactor);
        Ok(serde_json::to_string_pretty(&scrubbed)?)
    }
}

fn pct_change(baseline: f64, current: f64) -> f64 {
    if baseline == 0.0 {
        if current == 0.0 { 0.0 } else { f64::INFINITY }
    } else {
        ((current - baseline) / baseline) * 100.0
    }
}

fn push_if_diff(mismatches: &mut Vec<EnvMismatch>, field: &str, b: &str, c: &str) {
    if !b.is_empty() && !c.is_empty() && b != c {
        mismatches.push(EnvMismatch {
            field: field.to_string(),
            baseline_value: b.to_string(),
            current_value: c.to_string(),
        });
    }
}

/// Compare two [`EnvironmentFingerprint`]s and return any mismatched fields.
#[must_use]
pub fn compare_environments(
    baseline: &EnvironmentFingerprint,
    current: &EnvironmentFingerprint,
) -> Vec<EnvMismatch> {
    let mut mismatches = Vec::new();

    push_if_diff(&mut mismatches, "os", &baseline.os, &current.os);
    push_if_diff(&mut mismatches, "arch", &baseline.arch, &current.arch);
    if baseline.cpu_cores > 0 && current.cpu_cores > 0 && baseline.cpu_cores != current.cpu_cores {
        mismatches.push(EnvMismatch {
            field: "cpu_cores".to_string(),
            baseline_value: baseline.cpu_cores.to_string(),
            current_value: current.cpu_cores.to_string(),
        });
    }
    push_if_diff(
        &mut mismatches,
        "loadbench_version",
        &baseline.loadbench_version,
        &current.loadbench_version,
    );
    if let (Some(b), Some(c)) = (&baseline.target_host, &current.target_host) {
        push_if_diff(&mut mismatches, "target_host", b, c);
    }
    for (k, bv) in &baseline.extra {
        if let Some(cv) = current.extra.get(k) {
            push_if_diff(&mut mismatches, &format!("extra.{k}"), bv, cv);
        }
    }
    mismatches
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

fn repeat_values_for(report: &RunReport, metric: &str, quantile: &str) -> Vec<f64> {
    report
        .repeat_runs
        .iter()
        .filter_map(|r| {
            let stats = r.metric_stats(metric)?;
            (stats.samples > 0)
                .then(|| stats.quantile(quantile))
                .flatten()
        })
        .collect()
}

fn compare_metric_quantile(
    baseline: &RunReport,
    current: &RunReport,
    metric: &str,
    quantile: &str,
    options: &DiffOptions,
) -> Result<MetricComparison, ReportError> {
    let b_stats = baseline
        .metric_stats(metric)
        .ok_or_else(|| ReportError::MissingMetric(metric.to_string()))?;
    let c_stats = current
        .metric_stats(metric)
        .ok_or_else(|| ReportError::MissingMetric(metric.to_string()))?;

    let b_val = b_stats
        .quantile(quantile)
        .ok_or_else(|| ReportError::InvalidThreshold(format!("{metric}:{quantile}")))?;
    let c_val = c_stats
        .quantile(quantile)
        .ok_or_else(|| ReportError::InvalidThreshold(format!("{metric}:{quantile}")))?;

    let sufficient_samples =
        b_stats.samples >= options.min_samples && c_stats.samples >= options.min_samples;

    let b_rep = repeat_values_for(baseline, metric, quantile);
    let c_rep = repeat_values_for(current, metric, quantile);
    let bootstrap_ci = compute_bootstrap_ci(
        &b_rep,
        &c_rep,
        options.bootstrap_iterations,
        options.bootstrap_confidence,
        options.bootstrap_seed,
    );

    Ok(MetricComparison {
        metric: metric.to_string(),
        quantile: quantile.to_string(),
        baseline_value: b_val,
        current_value: c_val,
        delta_pct: pct_change(b_val, c_val),
        baseline_samples: b_stats.samples,
        current_samples: c_stats.samples,
        sufficient_samples,
        bootstrap_ci,
    })
}

/// Diff `current` against `baseline` using `options`.
///
/// Evaluates `min_samples` guards, environment fingerprint mismatches, generator-health warnings,
/// optional repeat-run bootstrap confidence intervals, and all `baseline_diff{...}` thresholds.
pub fn diff_reports(
    baseline: &RunReport,
    current: &RunReport,
    options: &DiffOptions,
) -> Result<DiffReport, ReportError> {
    let env_mismatches = compare_environments(&baseline.environment, &current.environment);

    let mut health_warnings = current.generator_health.warnings("current");
    health_warnings.extend(baseline.generator_health.warnings("baseline"));

    let parsed_thresholds: Vec<DiffThreshold> = options
        .thresholds
        .iter()
        .map(|expr| parse_diff_threshold(expr))
        .collect::<Result<_, _>>()?;

    let mut comparisons = Vec::new();
    let mut threshold_results = Vec::new();
    let mut all_passed = true;

    if parsed_thresholds.is_empty() {
        for q in ["p50", "p90", "p95", "p99"] {
            comparisons.push(compare_metric_quantile(
                baseline,
                current,
                "http_req_duration",
                q,
                options,
            )?);
        }
    } else {
        for th in &parsed_thresholds {
            let cmp =
                compare_metric_quantile(baseline, current, &th.metric, &th.quantile, options)?;

            if !cmp.sufficient_samples {
                let reason = format!(
                    "insufficient samples (baseline={}, current={}, min_samples={})",
                    cmp.baseline_samples, cmp.current_samples, options.min_samples
                );
                threshold_results.push(DiffThresholdResult {
                    expression: th.raw.clone(),
                    metric: th.metric.clone(),
                    quantile: th.quantile.clone(),
                    passed: true,
                    skipped: true,
                    skip_reason: Some(reason.clone()),
                    delta_pct: cmp.delta_pct,
                    limit_pct: th.limit_pct,
                    op: th.op,
                    message: format!("SKIPPED: {reason}"),
                });
            } else {
                let passed = th.op.evaluate(cmp.delta_pct, th.limit_pct);
                if !passed {
                    all_passed = false;
                }
                let message = if passed {
                    format!(
                        "PASS: {delta:+.1}% {op} {limit:+.1}%",
                        delta = cmp.delta_pct,
                        op = th.op.as_str(),
                        limit = th.limit_pct
                    )
                } else {
                    format!(
                        "FAIL: {delta:+.1}% violates {op} {limit:+.1}%",
                        delta = cmp.delta_pct,
                        op = th.op.as_str(),
                        limit = th.limit_pct
                    )
                };
                threshold_results.push(DiffThresholdResult {
                    expression: th.raw.clone(),
                    metric: th.metric.clone(),
                    quantile: th.quantile.clone(),
                    passed,
                    skipped: false,
                    skip_reason: None,
                    delta_pct: cmp.delta_pct,
                    limit_pct: th.limit_pct,
                    op: th.op,
                    message,
                });
            }

            if !comparisons
                .iter()
                .any(|c| c.metric == cmp.metric && c.quantile == cmp.quantile)
            {
                comparisons.push(cmp);
            }
        }
    }

    Ok(DiffReport {
        baseline_run_id: baseline.run_id.clone(),
        current_run_id: current.run_id.clone(),
        min_samples: options.min_samples,
        passed: all_passed,
        comparisons,
        threshold_results,
        env_mismatches,
        health_warnings,
    })
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeMap;

    use super::*;
    use crate::SCHEMA_VERSION;
    use crate::json::{GeneratorHealth, LatencyStats, RepeatRunSample, RunSummary};

    fn make_report(run_id: &str, p95: f64, samples: u64, cpu_pct: f64, dropped: u64) -> RunReport {
        RunReport {
            schema_version: SCHEMA_VERSION.to_string(),
            run_id: run_id.to_string(),
            timestamp: "2026-11-27T23:00:00Z".to_string(),
            target: "https://api.example.com".to_string(),
            duration_secs: 60.0,
            environment: EnvironmentFingerprint {
                os: "linux".to_string(),
                arch: "x86_64".to_string(),
                cpu_cores: 8,
                loadbench_version: "0.1.0".to_string(),
                ..Default::default()
            },
            generator_health: GeneratorHealth {
                worker_cpu_pct: cpu_pct,
                dropped_iterations: dropped,
                ..Default::default()
            },
            summary: RunSummary {
                http_reqs_total: samples,
                http_req_failed: 0,
                error_rate: 0.0,
                rps: 100.0,
                iterations_total: samples,
                retries_total: 0,
                http_req_duration_ms: LatencyStats {
                    samples,
                    min: 5.0,
                    mean: 25.0,
                    p50: 20.0,
                    p90: 40.0,
                    p95,
                    p99: p95 * 1.5,
                    max: p95 * 2.0,
                },
                metrics: BTreeMap::new(),
                ..Default::default()
            },
            thresholds: vec![],
            errors: vec![],
            series: vec![],
            repeat_runs: vec![],
            capacity: None,
        }
    }

    #[test]
    fn regression_over_threshold_with_sufficient_samples_fails_with_exit_1() {
        let baseline = make_report("base", 100.0, 200, 40.0, 0);
        let current = make_report("curr", 122.0, 250, 45.0, 0);

        let opts = DiffOptions {
            thresholds: vec!["baseline_diff{metric:http_req_duration,quantile:p95} < +15%".into()],
            ..Default::default()
        };

        let diff = diff_reports(&baseline, &current, &opts).unwrap();
        assert!(!diff.passed);
        assert_eq!(diff.exit_code(), 1);
        assert_eq!(diff.threshold_results.len(), 1);
        assert!(!diff.threshold_results[0].passed);
        assert!(!diff.threshold_results[0].skipped);
        assert!((diff.threshold_results[0].delta_pct - 22.0).abs() < 1e-6);
    }

    #[test]
    fn min_samples_guard_skips_threshold_when_samples_below_100() {
        let baseline = make_report("base", 100.0, 150, 40.0, 0);
        let current = make_report("curr", 150.0, 50, 40.0, 0);

        let opts = DiffOptions {
            thresholds: vec!["baseline_diff{metric:http_req_duration,quantile:p95} < +15%".into()],
            ..Default::default()
        };

        let diff = diff_reports(&baseline, &current, &opts).unwrap();
        assert!(diff.passed);
        assert_eq!(diff.exit_code(), 0);
        assert!(diff.threshold_results[0].skipped);
    }

    #[test]
    fn generator_health_and_env_mismatch_warnings_are_emitted() {
        let baseline = make_report("base", 100.0, 200, 40.0, 0);
        let mut current = make_report("curr", 105.0, 200, 91.5, 4);
        current.environment.cpu_cores = 16;

        let diff = diff_reports(&baseline, &current, &DiffOptions::default()).unwrap();
        assert_eq!(diff.env_mismatches.len(), 1);
        assert_eq!(diff.env_mismatches[0].field, "cpu_cores");
        assert_eq!(diff.health_warnings.len(), 2);
        assert!(diff.health_warnings[0].contains("91.5%"));
        assert!(diff.health_warnings[1].contains("dropped_iterations=4"));
    }

    #[test]
    fn bootstrap_ci_computed_from_repeat_runs() {
        let mut baseline = make_report("base", 100.0, 200, 30.0, 0);
        let mut current = make_report("curr", 120.0, 200, 30.0, 0);

        baseline.repeat_runs = [98.0, 100.0, 102.0]
            .into_iter()
            .enumerate()
            .map(|(i, p95)| RepeatRunSample {
                run_index: i,
                http_req_duration_ms: LatencyStats {
                    samples: 200,
                    p95,
                    ..Default::default()
                },
                metrics: BTreeMap::new(),
                error_rate: None,
                http_reqs_total: Some(200),
            })
            .collect();

        current.repeat_runs = [118.0, 120.0, 122.0]
            .into_iter()
            .enumerate()
            .map(|(i, p95)| RepeatRunSample {
                run_index: i,
                http_req_duration_ms: LatencyStats {
                    samples: 200,
                    p95,
                    ..Default::default()
                },
                metrics: BTreeMap::new(),
                error_rate: None,
                http_reqs_total: Some(200),
            })
            .collect();

        let opts = DiffOptions {
            thresholds: vec!["baseline_diff{metric:http_req_duration,quantile:p95} < +15%".into()],
            ..Default::default()
        };

        let diff = diff_reports(&baseline, &current, &opts).unwrap();
        let ci = diff.comparisons[0].bootstrap_ci.as_ref().unwrap();
        assert!(ci.lower_pct > 10.0 && ci.upper_pct < 30.0);
        assert!(ci.lower_pct <= ci.upper_pct);
    }

    #[test]
    fn repeat_values_for_excludes_zero_sample_entries() {
        let mut report = make_report("rep", 100.0, 200, 30.0, 0);
        report.repeat_runs = vec![
            RepeatRunSample {
                run_index: 0,
                http_req_duration_ms: LatencyStats::default(),
                metrics: BTreeMap::new(),
                error_rate: None,
                http_reqs_total: Some(0),
            },
            RepeatRunSample {
                run_index: 1,
                http_req_duration_ms: LatencyStats {
                    samples: 50,
                    p95: 99.0,
                    ..Default::default()
                },
                metrics: BTreeMap::new(),
                error_rate: None,
                http_reqs_total: Some(50),
            },
            RepeatRunSample {
                run_index: 2,
                http_req_duration_ms: LatencyStats {
                    samples: 50,
                    p95: 0.0,
                    ..Default::default()
                },
                metrics: BTreeMap::new(),
                error_rate: None,
                http_reqs_total: Some(50),
            },
        ];
        assert_eq!(
            repeat_values_for(&report, "http_req_duration", "p95"),
            vec![99.0, 0.0]
        );
    }
}

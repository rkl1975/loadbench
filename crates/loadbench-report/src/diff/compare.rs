use serde::{Deserialize, Serialize};

use crate::ReportError;
use crate::json::{EnvironmentFingerprint, RunReport};

use super::bootstrap::{
    BootstrapCi, DEFAULT_BOOTSTRAP_CONFIDENCE, DEFAULT_BOOTSTRAP_ITERATIONS,
    DEFAULT_BOOTSTRAP_SEED, compute_bootstrap_ci, pct_change,
};
use super::threshold::{DiffThreshold, ThresholdOp, parse_diff_threshold};

/// Default minimum sample count required before evaluating regression thresholds.
pub const DEFAULT_MIN_SAMPLES: u64 = 100;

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

pub(super) fn repeat_values_for(report: &RunReport, metric: &str, quantile: &str) -> Vec<f64> {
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

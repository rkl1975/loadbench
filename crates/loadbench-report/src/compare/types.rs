use loadbench_core::safety::Redactor;
use serde::{Deserialize, Serialize};

use crate::ReportError;
use crate::stats::DEFAULT_MAD_THRESHOLD;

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

/// Tunables for [`compare_runs`](crate::compare::compare_runs).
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

/// Full result of [`compare_runs`](crate::compare::compare_runs).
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

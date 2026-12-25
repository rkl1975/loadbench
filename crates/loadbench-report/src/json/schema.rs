use std::collections::BTreeMap;
use std::io::Write;
use std::path::Path;

use loadbench_core::safety::Redactor;
use serde::{Deserialize, Serialize};

use crate::{ReportError, SCHEMA_VERSION};

fn default_schema_version() -> String {
    SCHEMA_VERSION.to_string()
}

/// Versioned JSON run report (`schema_version: "1.0"`).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct RunReport {
    #[serde(default = "default_schema_version")]
    pub schema_version: String,
    pub run_id: String,
    pub timestamp: String,
    pub target: String,
    pub duration_secs: f64,
    #[serde(default)]
    pub environment: EnvironmentFingerprint,
    #[serde(default)]
    pub generator_health: GeneratorHealth,
    pub summary: RunSummary,
    #[serde(default)]
    pub thresholds: Vec<ThresholdOutcome>,
    #[serde(default)]
    pub errors: Vec<ErrorSample>,
    #[serde(default)]
    pub series: Vec<TimeSeriesBucket>,
    #[serde(default)]
    pub repeat_runs: Vec<RepeatRunSample>,
    /// Capacity-discovery result embedded by `loadbench find-limit` (ADR-0013). Omitted from
    /// JSON when absent so v1.0 reports round-trip unchanged.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub capacity: Option<CapacityReport>,
}

impl RunReport {
    /// Return a cloned [`RunReport`] with all string fields, URLs, and error snippets
    /// scrubbed through `redactor`.
    #[must_use]
    pub fn scrubbed(&self, redactor: &Redactor) -> Self {
        let mut cloned = self.clone();
        cloned.scrub_in_place(redactor);
        cloned
    }

    /// Scrub all string fields, URLs, and error snippets in-place using `redactor`.
    pub fn scrub_in_place(&mut self, redactor: &Redactor) {
        self.run_id = redactor.scrub_str(&self.run_id);
        self.target = redactor.scrub_url(&self.target);
        self.environment.scrub_in_place(redactor);
        for threshold in &mut self.thresholds {
            threshold.expression = redactor.scrub_str(&threshold.expression);
            threshold.actual = threshold.actual.as_deref().map(|s| redactor.scrub_str(s));
            threshold.message = threshold.message.as_deref().map(|s| redactor.scrub_str(s));
        }
        for err in &mut self.errors {
            err.scenario = redactor.scrub_str(&err.scenario);
            err.step = redactor.scrub_str(&err.step);
            err.message = redactor.scrub_str(&err.message);
        }
        for bucket in &mut self.series {
            bucket.error_snippet = bucket
                .error_snippet
                .as_deref()
                .map(|s| redactor.scrub_str(s));
        }
        if let Some(capacity) = &mut self.capacity {
            for probe in &mut capacity.probes {
                for reason in &mut probe.failure_reasons {
                    *reason = redactor.scrub_str(reason);
                }
            }
        }
    }

    /// Scrub through `redactor` and serialize as pretty-printed JSON.
    pub fn to_json_string(&self, redactor: &Redactor) -> Result<String, ReportError> {
        let scrubbed = self.scrubbed(redactor);
        Ok(serde_json::to_string_pretty(&scrubbed)?)
    }

    /// Scrub through `redactor` and write pretty-printed JSON to `writer`.
    // allow-public-api: crate library API used by loadbench-cli diff_tests
    pub fn write_json<W: Write>(
        &self,
        mut writer: W,
        redactor: &Redactor,
    ) -> Result<(), ReportError> {
        let json = self.to_json_string(redactor)?;
        writer.write_all(json.as_bytes())?;
        writer.write_all(b"\n")?;
        Ok(())
    }

    /// Parse a [`RunReport`] from a JSON string and validate `schema_version == "1.0"`.
    pub fn from_json_str(input: &str) -> Result<Self, ReportError> {
        let report: Self = serde_json::from_str(input)?;
        if report.schema_version != SCHEMA_VERSION {
            return Err(ReportError::UnsupportedSchemaVersion(report.schema_version));
        }
        Ok(report)
    }

    /// Load and validate a [`RunReport`] from a JSON file on disk.
    pub fn from_json_file(path: &Path) -> Result<Self, ReportError> {
        let contents = std::fs::read_to_string(path)?;
        Self::from_json_str(&contents)
    }

    /// Look up a named metric's [`LatencyStats`], falling back to `summary.http_req_duration_ms`
    /// when `metric == "http_req_duration"`.
    #[must_use]
    pub fn metric_stats(&self, metric: &str) -> Option<LatencyStats> {
        if let Some(m) = self.summary.metrics.get(metric) {
            return Some(m.stats.clone());
        }
        if metric == "http_req_duration" {
            return Some(self.summary.http_req_duration_ms.clone());
        }
        None
    }
}

/// Environment metadata used to detect apples-to-oranges baseline comparisons.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct EnvironmentFingerprint {
    #[serde(default)]
    pub os: String,
    #[serde(default)]
    pub arch: String,
    #[serde(default)]
    pub cpu_cores: usize,
    #[serde(default)]
    pub hostname: Option<String>,
    #[serde(default)]
    pub loadbench_version: String,
    #[serde(default)]
    pub target_host: Option<String>,
    #[serde(default)]
    pub git_sha: Option<String>,
    #[serde(default)]
    pub extra: BTreeMap<String, String>,
}

impl EnvironmentFingerprint {
    /// Capture the current host environment fingerprint.
    #[must_use]
    pub fn capture() -> Self {
        let cpu_cores = std::thread::available_parallelism()
            .map(|n| n.get())
            .unwrap_or(1);
        Self {
            os: std::env::consts::OS.to_string(),
            arch: std::env::consts::ARCH.to_string(),
            cpu_cores,
            hostname: std::env::var("HOSTNAME").ok(),
            loadbench_version: env!("CARGO_PKG_VERSION").to_string(),
            target_host: None,
            git_sha: None,
            extra: BTreeMap::new(),
        }
    }

    fn scrub_in_place(&mut self, redactor: &Redactor) {
        self.hostname = self.hostname.as_deref().map(|s| redactor.scrub_str(s));
        self.target_host = self.target_host.as_deref().map(|s| redactor.scrub_str(s));
        for val in self.extra.values_mut() {
            *val = redactor.scrub_str(val);
        }
    }
}

/// Load-generator saturation and pacing health indicators.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
pub struct GeneratorHealth {
    /// Peak or average load-generator worker CPU utilization percentage (`0.0..=100.0`).
    #[serde(default)]
    pub worker_cpu_pct: f64,
    /// Number of scheduled open-loop iterations dropped due to worker saturation.
    #[serde(default)]
    pub dropped_iterations: u64,
    /// Number of requests throttled by safety policy (`max_rps`).
    #[serde(default)]
    pub policy_throttled_total: u64,
    /// Number of latency samples clamped at the histogram ceiling.
    #[serde(default)]
    pub histogram_overflow_count: u64,
    /// p99 open-loop dispatch lag in milliseconds (scheduled vs actual iteration start).
    /// Defaults to `0.0` for reports written before v0.7.0.
    #[serde(default)]
    pub dispatch_lag_p99_ms: f64,
}

impl GeneratorHealth {
    /// CPU utilization threshold above which generator-health warnings are emitted.
    pub const CPU_WARN_THRESHOLD_PCT: f64 = 85.0;

    /// p99 dispatch-lag threshold (ms) above which the generator is considered saturated.
    pub const DISPATCH_LAG_WARN_P99_MS: f64 = 50.0;

    /// Return explicit human-readable generator-health warnings.
    #[must_use]
    pub fn warnings(&self, label: &str) -> Vec<String> {
        let mut out = Vec::new();
        if self.worker_cpu_pct > Self::CPU_WARN_THRESHOLD_PCT {
            out.push(format!(
                "Generator health warning ({label}): worker_cpu_pct={:.1}% exceeds {:.1}% threshold; results may reflect generator saturation",
                self.worker_cpu_pct,
                Self::CPU_WARN_THRESHOLD_PCT
            ));
        }
        if self.dropped_iterations > 0 {
            out.push(format!(
                "Generator health warning ({label}): dropped_iterations={} (> 0); open-loop pacing could not sustain target arrival rate",
                self.dropped_iterations
            ));
        }
        if self.dispatch_lag_p99_ms > Self::DISPATCH_LAG_WARN_P99_MS {
            out.push(format!(
                "Generator health warning ({label}): dispatch_lag_p99_ms={:.1} exceeds {:.1} ms; the generator fell behind its arrival schedule",
                self.dispatch_lag_p99_ms,
                Self::DISPATCH_LAG_WARN_P99_MS
            ));
        }
        out
    }
}

/// Aggregate run counters and latency distributions.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
pub struct RunSummary {
    pub http_reqs_total: u64,
    pub http_req_failed: u64,
    pub error_rate: f64,
    pub rps: f64,
    #[serde(default)]
    pub iterations_total: u64,
    #[serde(default)]
    pub retries_total: u64,
    pub http_req_duration_ms: LatencyStats,
    #[serde(default)]
    pub metrics: BTreeMap<String, MetricSummary>,
    /// Estimated LLM spend (exact nano-USD + display USD) and cost-cap state (M6, #120).
    /// Omitted when the run had no LLM steps and no cost cap, so v1.0 reports round-trip unchanged.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub llm_cost: Option<loadbench_core::safety::LlmCostSummary>,
}

/// Latency distribution summary in milliseconds.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
pub struct LatencyStats {
    pub samples: u64,
    pub min: f64,
    pub mean: f64,
    pub p50: f64,
    pub p90: f64,
    pub p95: f64,
    pub p99: f64,
    pub max: f64,
}

impl LatencyStats {
    /// Extract a quantile/stat value by canonical name (`min`, `mean`, `p50`, `p90`, `p95`, `p99`, `max`).
    #[must_use]
    pub fn quantile(&self, name: &str) -> Option<f64> {
        match name.trim().to_ascii_lowercase().as_str() {
            "min" => Some(self.min),
            "mean" | "avg" => Some(self.mean),
            "p50" | "med" | "median" => Some(self.p50),
            "p90" => Some(self.p90),
            "p95" => Some(self.p95),
            "p99" => Some(self.p99),
            "max" => Some(self.max),
            _ => None,
        }
    }
}

/// Named metric summary with unit and latency stats.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
pub struct MetricSummary {
    #[serde(default = "default_ms_unit")]
    pub unit: String,
    #[serde(flatten)]
    pub stats: LatencyStats,
}

impl MetricSummary {
    /// A single-valued metric (a rate, ratio or count): every stat field (`min` ..= `max`) is
    /// `value`, so quantile lookups in `compare` / `baseline_diff` resolve to it. `samples` is the
    /// number of observations the value was derived from.
    #[must_use]
    pub fn scalar(unit: &str, samples: u64, value: f64) -> Self {
        Self {
            unit: unit.to_string(),
            stats: LatencyStats {
                samples,
                min: value,
                mean: value,
                p50: value,
                p90: value,
                p95: value,
                p99: value,
                max: value,
            },
        }
    }
}

fn default_ms_unit() -> String {
    "ms".to_string()
}

/// Result of evaluating a spec threshold during a run.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ThresholdOutcome {
    pub expression: String,
    pub passed: bool,
    #[serde(default)]
    pub actual: Option<String>,
    #[serde(default)]
    pub message: Option<String>,
}

/// Bounded error snippet recorded during a run.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ErrorSample {
    pub scenario: String,
    pub step: String,
    #[serde(default)]
    pub status: Option<u16>,
    pub count: u64,
    pub message: String,
}

/// Single time-series bucket for NDJSON streaming or JSON embedding.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
pub struct TimeSeriesBucket {
    pub timestamp_ms: u64,
    pub timestamp: String,
    pub http_reqs: u64,
    pub http_req_failed: u64,
    pub rps: f64,
    pub p50_ms: f64,
    pub p95_ms: f64,
    pub p99_ms: f64,
    pub active_vus: u64,
    #[serde(default)]
    pub dropped_iterations: u64,
    #[serde(default)]
    pub worker_cpu_pct: Option<f64>,
    #[serde(default)]
    pub error_snippet: Option<String>,
}

/// Why a `find-limit` capacity search stopped. Serialized as `snake_case` strings.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CapacityStopReason {
    /// Upper and lower bounds converged within the configured tolerance.
    Converged,
    /// `--max-probes` budget exhausted.
    MaxProbes,
    /// `--max-total-duration` / `OperatorPolicy.max_duration` budget exhausted.
    MaxDuration,
    /// Search reached the operator `max_rps` ceiling without failing.
    PolicyCeiling,
    /// Search reached `--max-rps` without failing.
    SearchCeiling,
    /// Even the starting rate failed thresholds or generator health.
    FailedAtStart,
    /// Interrupted by SIGINT or an abort condition.
    Aborted,
}

/// What limited throughput at the discovered capacity (ADR-0013 bottleneck classification).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CapacityBottleneck {
    /// The target breached an SLO threshold (latency / error rate): a genuine service limit.
    TargetSlo,
    /// The load generator saturated (`dropped_iterations` or `dispatch_lag_p99_ms`), so the
    /// measured limit is a lower bound on the target's real capacity.
    GeneratorSaturation,
    /// No failing probe was observed (search stopped on a budget or ceiling).
    Unknown,
}

/// One fixed-rate probe executed by `loadbench find-limit`.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
pub struct CapacityProbe {
    pub index: usize,
    /// Requested arrival rate (already clamped to the operator `max_rps`).
    pub target_rps: f64,
    pub achieved_rps: f64,
    pub p99_ms: f64,
    pub error_rate: f64,
    #[serde(default)]
    pub dropped_iterations: u64,
    #[serde(default)]
    pub dispatch_lag_p99_ms: f64,
    pub duration_secs: f64,
    /// `true` when thresholds and generator health all passed at this rate.
    pub passed: bool,
    #[serde(default)]
    pub failure_reasons: Vec<String>,
}

/// Capacity-discovery result (`RunReport.capacity`) produced by `loadbench find-limit`.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct CapacityReport {
    /// Highest probed rate that passed every threshold and generator-health check.
    pub max_sustainable_rps: f64,
    /// Rate at the knee (maximum curvature) of the `(rate, p99)` curve, when determinable.
    #[serde(default)]
    pub knee_rps: Option<f64>,
    /// p99 latency (ms) observed at `knee_rps`.
    #[serde(default)]
    pub knee_p99_ms: Option<f64>,
    pub stop_reason: CapacityStopReason,
    pub bottleneck: CapacityBottleneck,
    /// Operator `max_rps` ceiling applied to every probe, if any.
    #[serde(default)]
    pub policy_max_rps: Option<u64>,
    pub probes: Vec<CapacityProbe>,
}

/// Individual repeat-run sample used to compute bootstrap confidence intervals.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
pub struct RepeatRunSample {
    pub run_index: usize,
    pub http_req_duration_ms: LatencyStats,
    #[serde(default)]
    pub metrics: BTreeMap<String, MetricSummary>,
    /// This repeat run's error rate (absent in reports written before v0.7.0).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub error_rate: Option<f64>,
    /// Total HTTP/protocol requests recorded in this repeat run (absent in legacy reports).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub http_reqs_total: Option<u64>,
}

impl RepeatRunSample {
    /// Look up a named metric's [`LatencyStats`] for this repeat run.
    #[must_use]
    pub fn metric_stats(&self, metric: &str) -> Option<LatencyStats> {
        if let Some(m) = self.metrics.get(metric) {
            return Some(m.stats.clone());
        }
        if metric == "http_req_duration" {
            return Some(self.http_req_duration_ms.clone());
        }
        None
    }
}

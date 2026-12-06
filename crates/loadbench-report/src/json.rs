//! Versioned `RunReport` JSON schema (`schema_version: "1.0"`) with mandatory
//! [`Redactor`] scrubbing before serialization.

use std::collections::BTreeMap;
use std::io::Write;
use std::path::Path;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{SystemTime, UNIX_EPOCH};

use loadbench_core::safety::Redactor;
use serde::{Deserialize, Serialize};

use crate::{ReportError, SCHEMA_VERSION};

static RUN_ID_SEQ: AtomicU64 = AtomicU64::new(0);

/// Format UTC Unix seconds as an ISO-8601 / RFC 3339 timestamp (`YYYY-MM-DDTHH:MM:SSZ`)
/// using Howard Hinnant's `civil_from_days` algorithm with zero external dependencies.
#[must_use]
pub fn format_unix_secs_iso8601(unix_secs: u64) -> String {
    let days = (unix_secs / 86_400) as i64;
    let rem = (unix_secs % 86_400) as u32;
    let hour = rem / 3_600;
    let minute = (rem % 3_600) / 60;
    let second = rem % 60;

    let z = days + 719_468;
    let era = if z >= 0 { z } else { z - 146_096 } / 146_097;
    let doe = (z - era * 146_097) as u64; // [0, 146096]
    let yoe = (doe - doe / 1460 + doe / 36524 - doe / 146_096) / 365; // [0, 399]
    let y = (yoe as i64) + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100); // [0, 365]
    let mp = (5 * doy + 2) / 153; // [0, 11]
    let d = doy - (153 * mp + 2) / 5 + 1; // [1, 31]
    let m = if mp < 10 { mp + 3 } else { mp - 9 }; // [1, 12]
    let year = y + if m <= 2 { 1 } else { 0 };

    format!("{year:04}-{m:02}-{d:02}T{hour:02}:{minute:02}:{second:02}Z")
}

/// Format a [`SystemTime`] as an ISO-8601 UTC timestamp (`YYYY-MM-DDTHH:MM:SSZ`).
#[must_use]
pub fn format_utc_timestamp(time: SystemTime) -> String {
    let unix_secs = time
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0);
    format_unix_secs_iso8601(unix_secs)
}

/// Return the current UTC wall-clock time formatted as ISO-8601 (`YYYY-MM-DDTHH:MM:SSZ`).
#[must_use]
pub fn current_utc_timestamp() -> String {
    format_utc_timestamp(SystemTime::now())
}

/// Generate a collision-free, filesystem-safe run identifier valid under
/// [`RunHistoryStore`](crate::RunHistoryStore) without requiring `uuid`.
#[must_use]
pub fn generate_run_id() -> String {
    let unix_secs = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0);
    let pid = std::process::id();
    let seq = RUN_ID_SEQ.fetch_add(1, Ordering::Relaxed);
    let rand_bits = rand::random::<u32>();
    format!("run-{unix_secs}-{pid}-{seq}-{rand_bits:08x}")
}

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

    /// Returns `true` if `worker_cpu_pct > 85.0` or `dropped_iterations > 0`.
    #[must_use]
    pub fn has_warnings(&self) -> bool {
        self.worker_cpu_pct > Self::CPU_WARN_THRESHOLD_PCT
            || self.dropped_iterations > 0
            || self.dispatch_lag_p99_ms > Self::DISPATCH_LAG_WARN_P99_MS
    }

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

/// `llm_*` entries of `RunReport.summary.metrics` built from the run's LLM telemetry (#113):
/// latency distributions (`llm_ttft`, `llm_itl`, `llm_tpot`, `llm_e2e`, unit `ms`, only when they
/// have samples), token rates and totals, request / rate-limit / timeout / abort counts,
/// `llm_tool_call_valid_rate` (when tool calls were made) and `llm_finish_reason:<reason>` counts.
/// Scalar entries repeat the value in every stat field.
#[must_use]
pub fn llm_report_metrics(
    llm: &loadbench_core::metrics::LlmTelemetrySummary,
) -> std::collections::BTreeMap<String, MetricSummary> {
    let mut out = std::collections::BTreeMap::new();
    for (name, s) in [
        ("llm_ttft", &llm.ttft),
        ("llm_itl", &llm.itl),
        ("llm_tpot", &llm.tpot),
        ("llm_e2e", &llm.e2e),
    ] {
        if s.samples == 0 {
            continue;
        }
        out.insert(
            name.to_string(),
            MetricSummary {
                unit: "ms".to_string(),
                stats: LatencyStats {
                    samples: s.samples,
                    min: s.min_ms,
                    mean: s.mean_ms,
                    p50: s.p50_ms,
                    p90: s.p90_ms,
                    p95: s.p95_ms,
                    p99: s.p99_ms,
                    max: s.max_ms,
                },
            },
        );
    }
    let calls = llm.calls;
    for (name, unit, value) in [
        ("llm_tokens_per_sec", "tok/s", llm.output_tokens_per_sec),
        (
            "llm_output_tokens_per_sec",
            "tok/s",
            llm.output_tokens_per_sec,
        ),
        (
            "llm_input_tokens_per_sec",
            "tok/s",
            llm.input_tokens_per_sec,
        ),
        (
            "llm_cached_tokens_per_sec",
            "tok/s",
            llm.cached_tokens_per_sec,
        ),
        ("llm_input_tokens", "tokens", llm.input_tokens as f64),
        ("llm_output_tokens", "tokens", llm.output_tokens as f64),
        ("llm_cached_tokens", "tokens", llm.cached_tokens as f64),
        (
            "llm_reasoning_tokens",
            "tokens",
            llm.reasoning_tokens as f64,
        ),
        ("llm_requests", "count", calls as f64),
        ("llm_rate_limited", "count", llm.rate_limited as f64),
        ("llm_timed_out", "count", llm.timed_out as f64),
        ("llm_aborted", "count", llm.aborted as f64),
    ] {
        out.insert(name.to_string(), MetricSummary::scalar(unit, calls, value));
    }
    if let Some(rate) = llm.tool_call_valid_rate() {
        out.insert(
            "llm_tool_call_valid_rate".to_string(),
            MetricSummary::scalar("ratio", llm.tool_calls_total, rate),
        );
    }
    for (reason, count) in &llm.finish_reasons {
        out.insert(
            format!("llm_finish_reason:{reason}"),
            MetricSummary::scalar("count", calls, *count as f64),
        );
    }
    out
}

/// `summary.metrics` entries for a run's `agentic_loop` aggregate (M6 #118):
///
/// - `agent_turns` (unit `turns`): distribution of LLM requests per finished agent task;
///   `samples` = finished tasks.
/// - `agent_task_success_rate` (unit `ratio`): tasks that ended with `finish_reason == "stop"`
///   divided by finished tasks, repeated in every stat field; `samples` = finished tasks.
#[must_use]
pub fn agentic_report_metrics(
    agentic: &loadbench_core::metrics::AgenticSummary,
) -> Vec<(String, MetricSummary)> {
    let t = &agentic.turns_per_task;
    let rate = agentic.task_success_rate();
    vec![
        (
            loadbench_core::metrics::AGENT_TURNS_METRIC.to_string(),
            MetricSummary {
                unit: "turns".to_string(),
                stats: LatencyStats {
                    samples: t.samples,
                    min: t.min,
                    mean: t.mean,
                    p50: t.p50,
                    p90: t.p90,
                    p95: t.p95,
                    p99: t.p99,
                    max: t.max,
                },
            },
        ),
        (
            loadbench_core::metrics::AGENT_TASK_SUCCESS_RATE_METRIC.to_string(),
            MetricSummary {
                unit: "ratio".to_string(),
                stats: LatencyStats {
                    samples: agentic.tasks_finished,
                    min: rate,
                    mean: rate,
                    p50: rate,
                    p90: rate,
                    p95: rate,
                    p99: rate,
                    max: rate,
                },
            },
        ),
    ]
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

/// Caller-supplied metadata for assembling a [`RunReport`] from engine run outputs.
#[derive(Debug, Clone)]
pub struct RunReportMetadata {
    pub run_id: String,
    pub timestamp: String,
    pub target: String,
    pub duration_secs: f64,
}

/// Assemble a [`RunReport`] from a [`loadbench_core::engine::DetailedRunSummary`]
/// and caller-supplied metadata, preserving generator health (`dispatch_lag_p99_ms`)
/// and coordinated-omission (`iteration_co_duration`) metrics identically across CLI and MCP.
#[must_use]
pub fn build_run_report_from_details(
    meta: RunReportMetadata,
    detailed: &loadbench_core::engine::DetailedRunSummary,
) -> RunReport {
    let stats = LatencyStats {
        samples: detailed.service_latency.samples,
        min: detailed.service_latency.min_ms,
        mean: detailed.service_latency.mean_ms,
        p50: detailed.service_latency.p50_ms,
        p90: detailed.service_latency.p90_ms,
        p95: detailed.service_latency.p95_ms,
        p99: detailed.service_latency.p99_ms,
        max: detailed.service_latency.max_ms,
    };
    let mut report =
        assemble_run_report(meta, &detailed.summary, stats, &detailed.threshold_outcomes);
    if detailed.co_latency.samples > 0 {
        report.summary.metrics.insert(
            "iteration_co_duration".to_string(),
            MetricSummary {
                unit: "ms".to_string(),
                stats: LatencyStats {
                    samples: detailed.co_latency.samples,
                    min: detailed.co_latency.min_ms,
                    mean: detailed.co_latency.mean_ms,
                    p50: detailed.co_latency.p50_ms,
                    p90: detailed.co_latency.p90_ms,
                    p95: detailed.co_latency.p95_ms,
                    p99: detailed.co_latency.p99_ms,
                    max: detailed.co_latency.max_ms,
                },
            },
        );
    }
    report
}

/// Assemble a [`RunReport`] from a [`loadbench_core::engine::RunSummary`], precomputed
/// [`LatencyStats`], and threshold outcomes.
#[must_use]
pub fn assemble_run_report(
    meta: RunReportMetadata,
    summary: &loadbench_core::engine::RunSummary,
    stats: LatencyStats,
    threshold_outcomes: &[loadbench_core::engine::RunThresholdOutcome],
) -> RunReport {
    let mut env = EnvironmentFingerprint::capture();
    env.target_host = Some(meta.target.clone());

    let thresholds = threshold_outcomes
        .iter()
        .map(|o| ThresholdOutcome {
            expression: o.expression.clone(),
            passed: o.passed,
            actual: o.actual.clone(),
            message: o.message.clone(),
        })
        .collect();

    let errors = summary
        .errors
        .iter()
        .map(|e| ErrorSample {
            scenario: e.scenario.clone(),
            step: e.step.clone(),
            status: e.status,
            count: 1,
            message: e.error.clone(),
        })
        .collect();

    let mut metrics = BTreeMap::new();
    if let Some(llm) = &summary.llm {
        metrics.extend(llm_report_metrics(llm));
    }
    if let Some(agentic) = &summary.agentic {
        metrics.extend(agentic_report_metrics(agentic));
    }

    RunReport {
        schema_version: SCHEMA_VERSION.to_string(),
        run_id: meta.run_id,
        timestamp: meta.timestamp,
        target: meta.target,
        duration_secs: meta.duration_secs,
        environment: env,
        generator_health: GeneratorHealth {
            worker_cpu_pct: 0.0,
            dropped_iterations: summary.dropped_iterations,
            policy_throttled_total: summary.policy_throttled_total,
            histogram_overflow_count: 0,
            dispatch_lag_p99_ms: summary.dispatch_lag_p99_ms,
        },
        summary: RunSummary {
            http_reqs_total: summary.http_reqs_total,
            http_req_failed: summary.http_req_failed,
            error_rate: summary.error_rate,
            rps: summary.http_reqs_total as f64 / meta.duration_secs.max(0.001),
            iterations_total: summary
                .completed_iterations
                .saturating_add(summary.interrupted_iterations),
            retries_total: summary.retries_total,
            http_req_duration_ms: stats,
            metrics,
            llm_cost: summary.llm_cost.clone(),
        },
        thresholds,
        errors,
        series: Vec::new(),
        repeat_runs: Vec::new(),
        capacity: None,
    }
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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn agentic_metrics_are_named_and_scalar_rate_is_repeated() {
        let agentic = loadbench_core::metrics::AgenticSummary {
            tasks_started: 5,
            tasks_finished: 4,
            tasks_succeeded: 3,
            turns_per_task: loadbench_core::metrics::AgentTurnStats::from_histogram(&[
                0, 1, 2, 0, 1,
            ]),
            ..Default::default()
        };
        let metrics: BTreeMap<String, MetricSummary> =
            agentic_report_metrics(&agentic).into_iter().collect();
        let turns = &metrics["agent_turns"];
        assert_eq!(turns.unit, "turns");
        assert_eq!(turns.stats.samples, 4);
        assert_eq!(turns.stats.min, 1.0);
        assert_eq!(turns.stats.p50, 2.0);
        assert_eq!(turns.stats.max, 4.0);
        let rate = &metrics["agent_task_success_rate"];
        assert_eq!(rate.unit, "ratio");
        assert_eq!(rate.stats.samples, 4);
        for v in [
            rate.stats.min,
            rate.stats.mean,
            rate.stats.p50,
            rate.stats.p95,
            rate.stats.max,
        ] {
            assert!((v - 0.75).abs() < 1e-12);
        }
        // Survives a JSON round trip as ordinary summary.metrics entries.
        let mut report = sample_report();
        report.summary.metrics.extend(metrics);
        let back: RunReport =
            serde_json::from_str(&serde_json::to_string(&report).unwrap()).unwrap();
        assert_eq!(
            back.summary.metrics["agent_task_success_rate"].unit,
            "ratio"
        );
        assert_eq!(back.summary.metrics["agent_turns"].stats.p50, 2.0);
    }

    fn sample_report() -> RunReport {
        RunReport {
            schema_version: SCHEMA_VERSION.to_string(),
            run_id: "run-1".to_string(),
            timestamp: "2026-11-27T23:00:00Z".to_string(),
            target: "https://api.example.com/v1?token=secret_tok_999".to_string(),
            duration_secs: 60.0,
            environment: EnvironmentFingerprint::capture(),
            generator_health: GeneratorHealth {
                worker_cpu_pct: 42.0,
                dropped_iterations: 0,
                policy_throttled_total: 0,
                histogram_overflow_count: 0,
                dispatch_lag_p99_ms: 0.0,
            },
            summary: RunSummary {
                http_reqs_total: 1000,
                http_req_failed: 2,
                error_rate: 0.002,
                rps: 16.6,
                iterations_total: 1000,
                retries_total: 1,
                http_req_duration_ms: LatencyStats {
                    samples: 1000,
                    min: 4.0,
                    mean: 20.0,
                    p50: 18.0,
                    p90: 35.0,
                    p95: 45.0,
                    p99: 80.0,
                    max: 120.0,
                },
                metrics: BTreeMap::new(),
                ..Default::default()
            },
            thresholds: vec![ThresholdOutcome {
                expression: "http_req_duration{p95} < 100ms".to_string(),
                passed: true,
                actual: Some("45.0ms".to_string()),
                message: None,
            }],
            errors: vec![ErrorSample {
                scenario: "checkout".to_string(),
                step: "pay".to_string(),
                status: Some(500),
                count: 2,
                message: "upstream failed with Bearer super_secret_token_xyz".to_string(),
            }],
            series: vec![],
            repeat_runs: vec![],
            capacity: None,
        }
    }

    #[test]
    fn json_roundtrip_scrubs_secrets_and_validates_schema_version() {
        let redactor = Redactor::new();
        redactor.add_global_secret("super_secret_token_xyz");

        let report = sample_report();
        let json = report.to_json_string(&redactor).unwrap();
        assert!(!json.contains("secret_tok_999"));
        assert!(!json.contains("super_secret_token_xyz"));
        assert!(json.contains("[REDACTED]"));
        assert!(json.contains("\"schema_version\": \"1.0\""));

        let parsed = RunReport::from_json_str(&json).unwrap();
        assert_eq!(parsed.schema_version, "1.0");
        assert_eq!(parsed.summary.http_req_duration_ms.p95, 45.0);

        let bad_version = json.replace("\"1.0\"", "\"2.0\"");
        let err = RunReport::from_json_str(&bad_version).unwrap_err();
        assert!(matches!(err, ReportError::UnsupportedSchemaVersion(v) if v == "2.0"));
    }

    #[test]
    fn json_report_scrubs_llm_provider_credential_headers() {
        let redactor = Redactor::new();
        let mut report = sample_report();
        report.errors[0].message = "provider rejected request\nx-api-key: test-key-not-real-a\nanthropic-api-key: test-key-not-real-b\nx-goog-api-key: test-key-not-real-g\nOpenAI-Organization: org-test-not-real\nContent-Type: application/json".to_string();
        report.thresholds[0].message = Some("openai-organization: org-test-not-real".to_string());

        let json = report.to_json_string(&redactor).unwrap();
        for secret in [
            "test-key-not-real-a",
            "test-key-not-real-b",
            "test-key-not-real-g",
            "org-test-not-real",
        ] {
            assert!(!json.contains(secret), "{secret} leaked: {json}");
        }
        assert!(json.contains("Content-Type: application/json"), "{json}");
    }

    #[test]
    fn json_roundtrip_scrubs_capacity_probe_failure_reasons() {
        let redactor = Redactor::new();
        redactor.add_global_secret("super_secret_cap_token");

        let mut report = sample_report();
        report.capacity = Some(CapacityReport {
            max_sustainable_rps: 100.0,
            knee_rps: Some(90.0),
            knee_p99_ms: Some(40.0),
            stop_reason: CapacityStopReason::Converged,
            bottleneck: CapacityBottleneck::TargetSlo,
            policy_max_rps: None,
            probes: vec![CapacityProbe {
                index: 0,
                target_rps: 120.0,
                achieved_rps: 115.0,
                p99_ms: 250.0,
                error_rate: 0.1,
                dropped_iterations: 0,
                dispatch_lag_p99_ms: 1.0,
                duration_secs: 5.0,
                passed: false,
                failure_reasons: vec![
                    "probe failed against https://api.example.com?token=cap_query_secret"
                        .to_string(),
                    "Bearer super_secret_cap_token rejected".to_string(),
                ],
            }],
        });

        let json = report.to_json_string(&redactor).unwrap();
        assert!(!json.contains("cap_query_secret"), "{json}");
        assert!(!json.contains("super_secret_cap_token"), "{json}");
        assert!(json.contains("[REDACTED]"), "{json}");
    }

    #[test]
    fn format_unix_secs_iso8601_handles_epoch_leap_day_and_modern_dates() {
        assert_eq!(format_unix_secs_iso8601(0), "1970-01-01T00:00:00Z");
        assert_eq!(
            format_unix_secs_iso8601(1_709_251_199),
            "2024-02-29T23:59:59Z"
        );
        assert_eq!(
            format_unix_secs_iso8601(1_795_843_811),
            "2026-11-28T05:30:11Z"
        );

        let ts = format_utc_timestamp(UNIX_EPOCH + std::time::Duration::from_secs(1_709_251_199));
        assert_eq!(ts, "2024-02-29T23:59:59Z");

        let now = current_utc_timestamp();
        assert_eq!(now.len(), 20);
        assert!(now.ends_with('Z'));
    }

    #[test]
    fn generate_run_id_is_unique_and_passes_store_validation() {
        let mut ids = std::collections::BTreeSet::new();
        for _ in 0..200 {
            let id = generate_run_id();
            assert!(!id.contains(':'));
            assert!(crate::store::validate_run_id(&id).is_ok());
            assert!(ids.insert(id), "duplicate run_id generated");
        }
    }
}

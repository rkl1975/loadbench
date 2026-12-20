//! Unified threshold parser, evaluator, and `abort_on` sliding-window circuit breaker.

use std::collections::{BTreeMap, VecDeque};
use std::fmt;
use std::time::{Duration, Instant};

use thiserror::Error;

use super::ExitCode;
use crate::config::{AbortOnConfig, parse_duration};

/// Default `min_samples` for `abort_on` when omitted in `loadbench.yaml`.
pub const DEFAULT_ABORT_ON_MIN_SAMPLES: u64 = 20;

/// Supported threshold metrics in `<metric>{<tag_filter>} <op> <value>`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum ThresholdMetric {
    HttpReqDuration,
    HttpReqServiceDuration,
    IterationCoDuration,
    HttpReqFailed,
    DroppedIterations,
    PolicyThrottledTotal,
    BaselineDiff,
    /// LLM time to first token (`quantile` tag, default `p95`).
    LlmTtft,
    /// LLM inter-token latency (`quantile` tag, default `p95`).
    LlmItl,
    /// LLM time per output token (`quantile` tag, default `p95`).
    LlmTpot,
    /// LLM token throughput in tokens/sec (`type` tag: `output` (default), `input`, `cached`).
    LlmTokensPerSec,
    /// Fraction of tool calls whose arguments validated against the declared JSON Schemas.
    LlmToolCallValidRate,
    /// Count of HTTP 429 responses to LLM requests (decision D6).
    LlmRateLimited,
}

impl ThresholdMetric {
    /// Parse a canonical metric name.
    pub fn parse(name: &str) -> Result<Self, ThresholdParseError> {
        match name.trim() {
            "http_req_duration" => Ok(Self::HttpReqDuration),
            "http_req_service_duration" => Ok(Self::HttpReqServiceDuration),
            "iteration_co_duration" => Ok(Self::IterationCoDuration),
            "http_req_failed" => Ok(Self::HttpReqFailed),
            "dropped_iterations" => Ok(Self::DroppedIterations),
            "policy_throttled_total" => Ok(Self::PolicyThrottledTotal),
            "baseline_diff" => Ok(Self::BaselineDiff),
            "llm_ttft" => Ok(Self::LlmTtft),
            "llm_itl" => Ok(Self::LlmItl),
            "llm_tpot" => Ok(Self::LlmTpot),
            "llm_tokens_per_sec" => Ok(Self::LlmTokensPerSec),
            "llm_tool_call_valid_rate" => Ok(Self::LlmToolCallValidRate),
            "llm_rate_limited" => Ok(Self::LlmRateLimited),
            other => Err(ThresholdParseError::UnknownMetric(other.to_string())),
        }
    }

    /// Return the canonical metric name.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::HttpReqDuration => "http_req_duration",
            Self::HttpReqServiceDuration => "http_req_service_duration",
            Self::IterationCoDuration => "iteration_co_duration",
            Self::HttpReqFailed => "http_req_failed",
            Self::DroppedIterations => "dropped_iterations",
            Self::PolicyThrottledTotal => "policy_throttled_total",
            Self::BaselineDiff => "baseline_diff",
            Self::LlmTtft => "llm_ttft",
            Self::LlmItl => "llm_itl",
            Self::LlmTpot => "llm_tpot",
            Self::LlmTokensPerSec => "llm_tokens_per_sec",
            Self::LlmToolCallValidRate => "llm_tool_call_valid_rate",
            Self::LlmRateLimited => "llm_rate_limited",
        }
    }

    /// Whether this metric represents a latency duration.
    #[must_use]
    pub const fn is_duration(self) -> bool {
        matches!(
            self,
            Self::HttpReqDuration
                | Self::HttpReqServiceDuration
                | Self::IterationCoDuration
                | Self::LlmTtft
                | Self::LlmItl
                | Self::LlmTpot
        )
    }

    /// Whether this is one of the LLM telemetry metrics (`llm_*`, #113).
    #[must_use]
    pub const fn is_llm(self) -> bool {
        matches!(
            self,
            Self::LlmTtft
                | Self::LlmItl
                | Self::LlmTpot
                | Self::LlmTokensPerSec
                | Self::LlmToolCallValidRate
                | Self::LlmRateLimited
        )
    }
}

impl fmt::Display for ThresholdMetric {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Comparison operators supported in threshold expressions.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum ThresholdOp {
    Lt,
    Le,
    Gt,
    Ge,
    Eq,
    Ne,
}

impl ThresholdOp {
    /// Return the canonical operator string.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Lt => "<",
            Self::Le => "<=",
            Self::Gt => ">",
            Self::Ge => ">=",
            Self::Eq => "==",
            Self::Ne => "!=",
        }
    }

    /// Evaluate `lhs <op> rhs` for finite floating-point values.
    #[must_use]
    pub fn evaluate(self, lhs: f64, rhs: f64) -> bool {
        match self {
            Self::Lt => lhs < rhs,
            Self::Le => lhs <= rhs,
            Self::Gt => lhs > rhs,
            Self::Ge => lhs >= rhs,
            Self::Eq => (lhs - rhs).abs() <= f64::EPSILON,
            Self::Ne => (lhs - rhs).abs() > f64::EPSILON,
        }
    }
}

impl fmt::Display for ThresholdOp {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Right-hand-side threshold value.
#[derive(Debug, Clone, Copy, PartialEq)]
pub enum ThresholdValue {
    /// Duration normalized to microseconds (`us`, `ms`, `s`, `m`, `h`).
    DurationMicros(f64),
    /// Percentage value (e.g. `+15%` -> `15.0`, `0.5%` -> `0.5`).
    Percent(f64),
    /// Unitless scalar (rate `0.01`, integer count `0`, etc.).
    Number(f64),
}

impl fmt::Display for ThresholdValue {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::DurationMicros(us) => write!(f, "{us}us"),
            Self::Percent(pct) => write!(f, "{pct}%"),
            Self::Number(n) => write!(f, "{n}"),
        }
    }
}

/// Errors raised when parsing a threshold expression.
#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum ThresholdParseError {
    #[error("empty threshold expression")]
    Empty,
    #[error("unknown threshold metric '{0}'")]
    UnknownMetric(String),
    #[error("malformed tag filter in '{0}': {1}")]
    MalformedTags(String, &'static str),
    #[error("missing or unsupported comparison operator in '{0}'")]
    InvalidOperator(String),
    #[error("invalid threshold value '{0}'")]
    InvalidValue(String),
}

/// Parsed threshold expression: `<metric>{<tag_filter>} <op> <value>`.
#[derive(Debug, Clone, PartialEq)]
pub struct ThresholdExpr {
    pub raw: String,
    pub metric: ThresholdMetric,
    pub tags: BTreeMap<String, String>,
    pub op: ThresholdOp,
    pub value: ThresholdValue,
}

impl ThresholdExpr {
    /// Parse a unified threshold expression such as:
    /// - `http_req_duration{scenario:checkout,quantile:p99} < 250ms`
    /// - `http_req_failed < 0.01`
    /// - `baseline_diff{metric:http_req_duration,quantile:p95} < +15%`
    pub fn parse(input: &str) -> Result<Self, ThresholdParseError> {
        let trimmed = input.trim();
        if trimmed.is_empty() {
            return Err(ThresholdParseError::Empty);
        }

        let (metric_part, after_metric) = split_metric_and_rest(trimmed)?;
        let metric = ThresholdMetric::parse(metric_part)?;

        let (tags, after_tags) = if let Some(rest) = after_metric.strip_prefix('{') {
            let Some(close_idx) = rest.find('}') else {
                return Err(ThresholdParseError::MalformedTags(
                    trimmed.to_string(),
                    "unclosed '{'",
                ));
            };
            let tag_str = &rest[..close_idx];
            let tags = parse_tag_filter(tag_str, trimmed)?;
            (tags, rest[close_idx + 1..].trim_start())
        } else {
            (BTreeMap::new(), after_metric.trim_start())
        };

        let (op, rhs_str) = parse_operator(after_tags, trimmed)?;
        let value = parse_threshold_value(rhs_str)?;

        Ok(Self {
            raw: trimmed.to_string(),
            metric,
            tags,
            op,
            value,
        })
    }
}

fn split_metric_and_rest(input: &str) -> Result<(&str, &str), ThresholdParseError> {
    let split_idx = input
        .find(|c: char| c == '{' || c.is_whitespace() || matches!(c, '<' | '>' | '=' | '!'))
        .unwrap_or(input.len());
    let metric = &input[..split_idx];
    if metric.is_empty() {
        return Err(ThresholdParseError::UnknownMetric(String::new()));
    }
    Ok((metric, input[split_idx..].trim_start()))
}

fn parse_tag_filter(
    tag_str: &str,
    full_expr: &str,
) -> Result<BTreeMap<String, String>, ThresholdParseError> {
    let mut tags = BTreeMap::new();
    let trimmed = tag_str.trim();
    if trimmed.is_empty() {
        return Ok(tags);
    }

    for pair in trimmed.split(',') {
        let pair = pair.trim();
        if pair.is_empty() {
            return Err(ThresholdParseError::MalformedTags(
                full_expr.to_string(),
                "empty tag entry",
            ));
        }
        let Some((k, v)) = pair.split_once(':') else {
            return Err(ThresholdParseError::MalformedTags(
                full_expr.to_string(),
                "expected key:value pair",
            ));
        };
        let key = k.trim();
        let val = strip_optional_quotes(v.trim());
        if key.is_empty() || val.is_empty() {
            return Err(ThresholdParseError::MalformedTags(
                full_expr.to_string(),
                "empty tag key or value",
            ));
        }
        tags.insert(key.to_string(), val.to_string());
    }

    Ok(tags)
}

fn strip_optional_quotes(s: &str) -> &str {
    if s.len() >= 2
        && ((s.starts_with('"') && s.ends_with('"')) || (s.starts_with('\'') && s.ends_with('\'')))
    {
        &s[1..s.len() - 1]
    } else {
        s
    }
}

fn parse_operator<'a>(
    rest: &'a str,
    full_expr: &str,
) -> Result<(ThresholdOp, &'a str), ThresholdParseError> {
    let ops = [
        ("<=", ThresholdOp::Le),
        (">=", ThresholdOp::Ge),
        ("==", ThresholdOp::Eq),
        ("!=", ThresholdOp::Ne),
        ("<", ThresholdOp::Lt),
        (">", ThresholdOp::Gt),
    ];
    for (prefix, op) in ops {
        if let Some(after) = rest.strip_prefix(prefix) {
            return Ok((op, after.trim()));
        }
    }
    Err(ThresholdParseError::InvalidOperator(full_expr.to_string()))
}

fn parse_threshold_value(raw: &str) -> Result<ThresholdValue, ThresholdParseError> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Err(ThresholdParseError::InvalidValue(raw.to_string()));
    }

    if let Some(pct) = trimmed.strip_suffix('%') {
        let num: f64 = pct
            .trim()
            .parse()
            .map_err(|_| ThresholdParseError::InvalidValue(raw.to_string()))?;
        if !num.is_finite() {
            return Err(ThresholdParseError::InvalidValue(raw.to_string()));
        }
        return Ok(ThresholdValue::Percent(num));
    }

    for (suffix, mult_us) in [
        ("ns", 0.001_f64),
        ("us", 1.0_f64),
        ("µs", 1.0_f64),
        ("ms", 1_000.0_f64),
        ("s", 1_000_000.0_f64),
        ("m", 60_000_000.0_f64),
        ("h", 3_600_000_000.0_f64),
    ] {
        if let Some(num_part) = trimmed.strip_suffix(suffix) {
            let num: f64 = num_part
                .trim()
                .parse()
                .map_err(|_| ThresholdParseError::InvalidValue(raw.to_string()))?;
            if !num.is_finite() || num < 0.0 {
                return Err(ThresholdParseError::InvalidValue(raw.to_string()));
            }
            return Ok(ThresholdValue::DurationMicros(num * mult_us));
        }
    }

    let num: f64 = trimmed
        .parse()
        .map_err(|_| ThresholdParseError::InvalidValue(raw.to_string()))?;
    if !num.is_finite() {
        return Err(ThresholdParseError::InvalidValue(raw.to_string()));
    }
    Ok(ThresholdValue::Number(num))
}

/// Summary statistics for a single tagged latency series (in microseconds).
#[derive(Debug, Clone, Default, PartialEq)]
pub struct MetricSeries {
    pub tags: BTreeMap<String, String>,
    pub min_us: f64,
    pub mean_us: f64,
    pub p50_us: f64,
    pub p90_us: f64,
    pub p95_us: f64,
    pub p99_us: f64,
    pub p999_us: f64,
    pub max_us: f64,
}

impl MetricSeries {
    /// Look up a quantile/aggregation value by name (e.g. `p99`, `p95`, `mean`, `max`).
    pub fn quantile_us(&self, quantile: &str) -> Option<f64> {
        match quantile.trim().to_ascii_lowercase().as_str() {
            "min" => Some(self.min_us),
            "mean" | "avg" => Some(self.mean_us),
            "p50" | "0.5" | "0.50" => Some(self.p50_us),
            "p90" | "0.9" | "0.90" => Some(self.p90_us),
            "p95" | "0.95" => Some(self.p95_us),
            "p99" | "0.99" => Some(self.p99_us),
            "p99.9" | "p999" | "0.999" => Some(self.p999_us),
            "max" => Some(self.max_us),
            _ => None,
        }
    }

    fn matches_tags(&self, filter: &BTreeMap<String, String>) -> bool {
        filter
            .iter()
            .filter(|(k, _)| k.as_str() != "quantile" && k.as_str() != "metric")
            .all(|(k, v)| self.tags.get(k).is_some_and(|actual| actual == v))
    }
}

/// Run-level metrics snapshot used for unified threshold evaluation.
#[derive(Debug, Clone, Default, PartialEq)]
pub struct MetricsSnapshot {
    pub http_req_duration: Vec<MetricSeries>,
    pub http_req_service_duration: Vec<MetricSeries>,
    pub iteration_co_duration: Vec<MetricSeries>,
    pub http_reqs_total: u64,
    pub http_req_failed_total: u64,
    pub dropped_iterations: u64,
    pub policy_throttled_total: u64,
    /// LLM telemetry (`llm_*` metrics); `None` when the run made no LLM calls.
    pub llm: Option<crate::metrics::LlmTelemetrySummary>,
    /// Optional baseline snapshot used when evaluating `baseline_diff{...}`.
    pub baseline: Option<Box<MetricsSnapshot>>,
}

impl MetricsSnapshot {
    /// Compute `http_req_failed` ratio (`0.0..=1.0`). Returns `0.0` when `http_reqs_total == 0`.
    #[must_use]
    pub fn failed_ratio(&self) -> f64 {
        if self.http_reqs_total == 0 {
            0.0
        } else {
            (self.http_req_failed_total as f64) / (self.http_reqs_total as f64)
        }
    }

    fn duration_series(&self, metric: ThresholdMetric) -> &[MetricSeries] {
        match metric {
            ThresholdMetric::HttpReqDuration => &self.http_req_duration,
            ThresholdMetric::HttpReqServiceDuration => &self.http_req_service_duration,
            ThresholdMetric::IterationCoDuration => &self.iteration_co_duration,
            _ => &[],
        }
    }
}

/// Errors raised when evaluating a parsed threshold against a [`MetricsSnapshot`].
#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum ThresholdEvalError {
    #[error("no matching series for threshold '{0}'")]
    MissingSeries(String),
    #[error("unsupported quantile '{quantile}' in threshold '{expr}'")]
    UnsupportedQuantile { expr: String, quantile: String },
    #[error("incompatible value unit in threshold '{0}'")]
    IncompatibleUnit(String),
    #[error("baseline_diff threshold '{0}' requires a baseline snapshot")]
    MissingBaseline(String),
    #[error("baseline_diff threshold '{0}' requires a 'metric' tag")]
    MissingBaselineMetricTag(String),
    #[error("{0}")]
    Llm(String),
}

/// Evaluation outcome for a single threshold expression.
#[derive(Debug, Clone, PartialEq)]
pub struct ThresholdResult {
    pub expr: String,
    pub actual: f64,
    pub passed: bool,
}

/// Aggregate evaluation outcome for all thresholds in a run.
#[derive(Debug, Clone, PartialEq)]
pub struct ThresholdReport {
    pub passed: bool,
    pub results: Vec<ThresholdResult>,
}

impl ThresholdReport {
    /// Resolve the deterministic [`ExitCode`] for this threshold report.
    #[must_use]
    pub const fn exit_code(&self, aborted: bool, feeder_exhausted_error: bool) -> ExitCode {
        ExitCode::from_run_outcome(aborted, self.passed, feeder_exhausted_error)
    }
}

/// Evaluate all parsed threshold expressions against a [`MetricsSnapshot`].
pub fn evaluate_thresholds(
    exprs: &[ThresholdExpr],
    snapshot: &MetricsSnapshot,
) -> Result<ThresholdReport, ThresholdEvalError> {
    let mut results = Vec::with_capacity(exprs.len());
    let mut all_passed = true;

    for expr in exprs {
        let res = evaluate_single_threshold(expr, snapshot)?;
        if !res.passed {
            all_passed = false;
        }
        results.push(res);
    }

    Ok(ThresholdReport {
        passed: all_passed,
        results,
    })
}

fn evaluate_single_threshold(
    expr: &ThresholdExpr,
    snapshot: &MetricsSnapshot,
) -> Result<ThresholdResult, ThresholdEvalError> {
    match expr.metric {
        ThresholdMetric::HttpReqDuration
        | ThresholdMetric::HttpReqServiceDuration
        | ThresholdMetric::IterationCoDuration => {
            let actual_us = extract_duration_us(expr, expr.metric, snapshot)?;
            let target_us = match expr.value {
                ThresholdValue::DurationMicros(us) => us,
                ThresholdValue::Number(ms) => ms * 1_000.0,
                ThresholdValue::Percent(_) => {
                    return Err(ThresholdEvalError::IncompatibleUnit(expr.raw.clone()));
                }
            };
            Ok(ThresholdResult {
                expr: expr.raw.clone(),
                actual: actual_us,
                passed: expr.op.evaluate(actual_us, target_us),
            })
        }
        ThresholdMetric::HttpReqFailed => {
            let ratio = snapshot.failed_ratio();
            let (actual, target) = match expr.value {
                ThresholdValue::Number(n) => (ratio, n),
                ThresholdValue::Percent(pct) => (ratio * 100.0, pct),
                ThresholdValue::DurationMicros(_) => {
                    return Err(ThresholdEvalError::IncompatibleUnit(expr.raw.clone()));
                }
            };
            Ok(ThresholdResult {
                expr: expr.raw.clone(),
                actual,
                passed: expr.op.evaluate(actual, target),
            })
        }
        ThresholdMetric::DroppedIterations => {
            let actual = snapshot.dropped_iterations as f64;
            let ThresholdValue::Number(target) = expr.value else {
                return Err(ThresholdEvalError::IncompatibleUnit(expr.raw.clone()));
            };
            Ok(ThresholdResult {
                expr: expr.raw.clone(),
                actual,
                passed: expr.op.evaluate(actual, target),
            })
        }
        ThresholdMetric::PolicyThrottledTotal => {
            let actual = snapshot.policy_throttled_total as f64;
            let ThresholdValue::Number(target) = expr.value else {
                return Err(ThresholdEvalError::IncompatibleUnit(expr.raw.clone()));
            };
            Ok(ThresholdResult {
                expr: expr.raw.clone(),
                actual,
                passed: expr.op.evaluate(actual, target),
            })
        }
        ThresholdMetric::BaselineDiff => evaluate_baseline_diff(expr, snapshot),
        ThresholdMetric::LlmTtft
        | ThresholdMetric::LlmItl
        | ThresholdMetric::LlmTpot
        | ThresholdMetric::LlmTokensPerSec
        | ThresholdMetric::LlmToolCallValidRate
        | ThresholdMetric::LlmRateLimited => {
            let r = evaluate_llm_threshold(expr, snapshot.llm.as_ref())
                .map_err(ThresholdEvalError::Llm)?;
            Ok(ThresholdResult {
                expr: expr.raw.clone(),
                actual: r.actual,
                passed: r.passed,
            })
        }
    }
}

/// Result of evaluating one `llm_*` threshold.
#[derive(Debug, Clone, PartialEq)]
pub struct LlmThresholdEval {
    /// Measured value: microseconds for `llm_ttft`/`llm_itl`/`llm_tpot`, tokens/sec for
    /// `llm_tokens_per_sec`, a `0.0..=1.0` ratio (or percent when the RHS is `%`) for
    /// `llm_tool_call_valid_rate`, a count for `llm_rate_limited`.
    pub actual: f64,
    /// Human-readable measured value for reports (e.g. `412.000ms`, `85.20tok/s`).
    pub display: String,
    pub passed: bool,
}

fn check_llm_tags(expr: &ThresholdExpr, allowed: &[&str]) -> Result<(), String> {
    match expr.tags.keys().find(|k| !allowed.contains(&k.as_str())) {
        Some(key) => Err(format!(
            "unsupported tag '{key}' for {} in '{}'",
            expr.metric, expr.raw
        )),
        None => Ok(()),
    }
}

/// Measured value of an `llm_*` metric in its native unit (microseconds, tokens/sec, ratio,
/// count), honouring the `quantile` / `type` tags. Used by thresholds and `baseline_diff`.
pub fn llm_metric_value(
    expr: &ThresholdExpr,
    metric: ThresholdMetric,
    llm: Option<&crate::metrics::LlmTelemetrySummary>,
) -> Result<f64, String> {
    let missing = || {
        format!(
            "no LLM telemetry recorded for {metric} in '{}' (the run made no LLM calls)",
            expr.raw
        )
    };
    match metric {
        ThresholdMetric::LlmTtft | ThresholdMetric::LlmItl | ThresholdMetric::LlmTpot => {
            let llm = llm.ok_or_else(missing)?;
            let stats = match metric {
                ThresholdMetric::LlmTtft => &llm.ttft,
                ThresholdMetric::LlmItl => &llm.itl,
                _ => &llm.tpot,
            };
            if stats.samples == 0 {
                return Err(format!(
                    "no {metric} samples recorded for '{}'{}",
                    expr.raw,
                    if metric == ThresholdMetric::LlmTpot {
                        " (TPOT needs completed streams with more than one output token)"
                    } else {
                        ""
                    }
                ));
            }
            let quantile = expr
                .tags
                .get("quantile")
                .map(String::as_str)
                .unwrap_or("p95");
            stats
                .quantile_ms(quantile)
                .map(|ms| ms * 1000.0)
                .ok_or_else(|| format!("unsupported quantile '{quantile}' in '{}'", expr.raw))
        }
        ThresholdMetric::LlmTokensPerSec => {
            let llm = llm.ok_or_else(missing)?;
            let kind = expr
                .tags
                .get("type")
                .map(String::as_str)
                .unwrap_or("output");
            llm.tokens_per_sec(kind).ok_or_else(|| {
                format!(
                    "unsupported type '{kind}' in '{}' (expected output, input or cached)",
                    expr.raw
                )
            })
        }
        ThresholdMetric::LlmToolCallValidRate => {
            let llm = llm.ok_or_else(missing)?;
            llm.tool_call_valid_rate()
                .ok_or_else(|| format!("no tool calls recorded for '{}'", expr.raw))
        }
        ThresholdMetric::LlmRateLimited => Ok(llm.map_or(0, |l| l.rate_limited) as f64),
        _ => Err(format!("'{}' is not an llm_* metric", expr.raw)),
    }
}

/// Evaluate an `llm_*` threshold expression (`llm_ttft`, `llm_itl`, `llm_tpot`,
/// `llm_tokens_per_sec`, `llm_tool_call_valid_rate`, `llm_rate_limited`) against the run's LLM
/// telemetry. Fails closed (returns `Err`) on unknown tags, incompatible units, or when the
/// metric has no samples.
pub fn evaluate_llm_threshold(
    expr: &ThresholdExpr,
    llm: Option<&crate::metrics::LlmTelemetrySummary>,
) -> Result<LlmThresholdEval, String> {
    let incompatible = |unit: &str| {
        format!(
            "incompatible {unit} unit for {} in '{}'",
            expr.metric, expr.raw
        )
    };
    match expr.metric {
        ThresholdMetric::LlmTtft | ThresholdMetric::LlmItl | ThresholdMetric::LlmTpot => {
            check_llm_tags(expr, &["quantile"])?;
            let target_us = match expr.value {
                ThresholdValue::DurationMicros(us) => us,
                ThresholdValue::Number(ms) => ms * 1_000.0,
                ThresholdValue::Percent(_) => return Err(incompatible("percentage")),
            };
            let actual = llm_metric_value(expr, expr.metric, llm)?;
            Ok(LlmThresholdEval {
                actual,
                display: format!("{:.3}ms", actual / 1000.0),
                passed: expr.op.evaluate(actual, target_us),
            })
        }
        ThresholdMetric::LlmTokensPerSec => {
            check_llm_tags(expr, &["type"])?;
            let ThresholdValue::Number(target) = expr.value else {
                return Err(incompatible("non-numeric"));
            };
            let actual = llm_metric_value(expr, expr.metric, llm)?;
            Ok(LlmThresholdEval {
                actual,
                display: format!("{actual:.2}tok/s"),
                passed: expr.op.evaluate(actual, target),
            })
        }
        ThresholdMetric::LlmToolCallValidRate => {
            check_llm_tags(expr, &[])?;
            let ratio = llm_metric_value(expr, expr.metric, llm)?;
            let (actual, target, display) = match expr.value {
                ThresholdValue::Number(n) => (ratio, n, format!("{ratio:.6}")),
                ThresholdValue::Percent(p) => (ratio * 100.0, p, format!("{:.4}%", ratio * 100.0)),
                ThresholdValue::DurationMicros(_) => return Err(incompatible("duration")),
            };
            Ok(LlmThresholdEval {
                actual,
                display,
                passed: expr.op.evaluate(actual, target),
            })
        }
        ThresholdMetric::LlmRateLimited => {
            check_llm_tags(expr, &[])?;
            let ThresholdValue::Number(target) = expr.value else {
                return Err(incompatible("non-numeric"));
            };
            let actual = llm_metric_value(expr, expr.metric, llm)?;
            Ok(LlmThresholdEval {
                actual,
                display: format!("{actual}"),
                passed: expr.op.evaluate(actual, target),
            })
        }
        _ => Err(format!("'{}' is not an llm_* metric", expr.raw)),
    }
}

fn extract_duration_us(
    expr: &ThresholdExpr,
    metric: ThresholdMetric,
    snapshot: &MetricsSnapshot,
) -> Result<f64, ThresholdEvalError> {
    let quantile = expr
        .tags
        .get("quantile")
        .map(String::as_str)
        .unwrap_or("p95");
    let matching: Vec<&MetricSeries> = snapshot
        .duration_series(metric)
        .iter()
        .filter(|s| s.matches_tags(&expr.tags))
        .collect();

    if matching.is_empty() {
        return Err(ThresholdEvalError::MissingSeries(expr.raw.clone()));
    }

    // Use the worst-case (max) across matching series when multiple match without a narrower filter.
    let mut selected: Option<f64> = None;
    for series in matching {
        let val = series.quantile_us(quantile).ok_or_else(|| {
            ThresholdEvalError::UnsupportedQuantile {
                expr: expr.raw.clone(),
                quantile: quantile.to_string(),
            }
        })?;
        selected = Some(match selected {
            Some(prev) => prev.max(val),
            None => val,
        });
    }

    Ok(selected.expect("matching is non-empty"))
}

fn evaluate_baseline_diff(
    expr: &ThresholdExpr,
    snapshot: &MetricsSnapshot,
) -> Result<ThresholdResult, ThresholdEvalError> {
    let baseline = snapshot
        .baseline
        .as_deref()
        .ok_or_else(|| ThresholdEvalError::MissingBaseline(expr.raw.clone()))?;
    let target_metric_name = expr
        .tags
        .get("metric")
        .ok_or_else(|| ThresholdEvalError::MissingBaselineMetricTag(expr.raw.clone()))?;
    let target_metric = ThresholdMetric::parse(target_metric_name)
        .map_err(|_| ThresholdEvalError::MissingSeries(expr.raw.clone()))?;

    let (curr_val, base_val) = match target_metric {
        ThresholdMetric::HttpReqDuration
        | ThresholdMetric::HttpReqServiceDuration
        | ThresholdMetric::IterationCoDuration => (
            extract_duration_us(expr, target_metric, snapshot)?,
            extract_duration_us(expr, target_metric, baseline)?,
        ),
        ThresholdMetric::HttpReqFailed => (snapshot.failed_ratio(), baseline.failed_ratio()),
        ThresholdMetric::DroppedIterations => (
            snapshot.dropped_iterations as f64,
            baseline.dropped_iterations as f64,
        ),
        ThresholdMetric::PolicyThrottledTotal => (
            snapshot.policy_throttled_total as f64,
            baseline.policy_throttled_total as f64,
        ),
        ThresholdMetric::BaselineDiff => {
            return Err(ThresholdEvalError::IncompatibleUnit(expr.raw.clone()));
        }
        llm_metric => (
            llm_metric_value(expr, llm_metric, snapshot.llm.as_ref())
                .map_err(ThresholdEvalError::Llm)?,
            llm_metric_value(expr, llm_metric, baseline.llm.as_ref())
                .map_err(ThresholdEvalError::Llm)?,
        ),
    };

    let pct_diff = if base_val == 0.0 {
        if curr_val == 0.0 { 0.0 } else { f64::INFINITY }
    } else {
        ((curr_val - base_val) / base_val) * 100.0
    };

    let target_pct = match expr.value {
        ThresholdValue::Percent(pct) => pct,
        ThresholdValue::Number(n) => n,
        ThresholdValue::DurationMicros(_) => {
            return Err(ThresholdEvalError::IncompatibleUnit(expr.raw.clone()));
        }
    };

    Ok(ThresholdResult {
        expr: expr.raw.clone(),
        actual: pct_diff,
        passed: expr.op.evaluate(pct_diff, target_pct),
    })
}

/// Decision returned by [`AbortOnEvaluator`].
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct AbortOnDecision {
    pub tripped: bool,
    pub sample_count: u64,
    pub error_count: u64,
    pub error_rate: f64,
}

/// Sliding-window circuit-breaker evaluator for `safety.abort_on`.
///
/// Does not trip when fewer than `min_samples` (default `20`) are present in the
/// active `window`, and trips with exit code `2` once `sample_count >= min_samples`
/// and `error_rate > threshold`.
#[derive(Debug, Clone)]
pub struct AbortOnEvaluator {
    error_rate_threshold: f64,
    window: Duration,
    min_samples: u64,
    samples: VecDeque<(Instant, bool)>,
    error_count: u64,
    tripped: bool,
}

impl AbortOnEvaluator {
    /// Create a new [`AbortOnEvaluator`] with explicit parameters.
    #[must_use]
    pub fn new(error_rate_threshold: f64, window: Duration, min_samples: u64) -> Self {
        Self {
            error_rate_threshold,
            window,
            min_samples,
            samples: VecDeque::new(),
            error_count: 0,
            tripped: false,
        }
    }

    /// Construct from [`AbortOnConfig`], defaulting `min_samples` to `20`.
    pub fn from_config(cfg: &AbortOnConfig) -> Result<Self, crate::config::ConfigError> {
        let window = parse_duration(&cfg.window, "/safety/abort_on/window")?;
        let min_samples = cfg.min_samples.unwrap_or(DEFAULT_ABORT_ON_MIN_SAMPLES);
        Ok(Self::new(cfg.error_rate, window, min_samples))
    }

    /// Record a final request outcome at `now` and evaluate the sliding window.
    pub fn record(&mut self, now: Instant, is_error: bool) -> AbortOnDecision {
        self.samples.push_back((now, is_error));
        if is_error {
            self.error_count = self.error_count.saturating_add(1);
        }
        self.evaluate(now)
    }

    /// Record an unordered batch of final request outcomes at `now` and evaluate once after
    /// the complete batch is present.
    pub fn record_batch(
        &mut self,
        now: Instant,
        error_count: u64,
        success_count: u64,
    ) -> AbortOnDecision {
        for _ in 0..error_count {
            self.samples.push_back((now, true));
        }
        self.error_count = self.error_count.saturating_add(error_count);
        for _ in 0..success_count {
            self.samples.push_back((now, false));
        }
        self.evaluate(now)
    }

    /// Prune expired samples relative to `now` and evaluate whether `abort_on` has tripped.
    pub fn evaluate(&mut self, now: Instant) -> AbortOnDecision {
        while let Some(&(ts, is_err)) = self.samples.front() {
            if now.saturating_duration_since(ts) > self.window {
                self.samples.pop_front();
                if is_err {
                    self.error_count = self.error_count.saturating_sub(1);
                }
            } else {
                break;
            }
        }

        let sample_count = self.samples.len() as u64;
        let error_rate = if sample_count == 0 {
            0.0
        } else {
            (self.error_count as f64) / (sample_count as f64)
        };

        if sample_count >= self.min_samples && error_rate > self.error_rate_threshold {
            self.tripped = true;
        }

        AbortOnDecision {
            tripped: self.tripped,
            sample_count,
            error_count: self.error_count,
            error_rate,
        }
    }

    /// Whether the circuit breaker has tripped.
    #[must_use]
    pub const fn is_tripped(&self) -> bool {
        self.tripped
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_and_evaluates_all_supported_metrics() {
        let exprs = vec![
            ThresholdExpr::parse("http_req_duration{scenario:checkout,quantile:p99} < 250ms")
                .unwrap(),
            ThresholdExpr::parse("http_req_service_duration{quantile:p95} <= 180ms").unwrap(),
            ThresholdExpr::parse("iteration_co_duration{quantile:p99} < 1s").unwrap(),
            ThresholdExpr::parse("http_req_failed < 0.01").unwrap(),
            ThresholdExpr::parse("dropped_iterations == 0").unwrap(),
            ThresholdExpr::parse("policy_throttled_total <= 2").unwrap(),
            ThresholdExpr::parse("baseline_diff{metric:http_req_duration,quantile:p95} < +15%")
                .unwrap(),
        ];

        let mut tags = BTreeMap::new();
        tags.insert("scenario".to_string(), "checkout".to_string());

        let baseline = MetricsSnapshot {
            http_req_duration: vec![MetricSeries {
                tags: tags.clone(),
                p95_us: 100_000.0,
                p99_us: 200_000.0,
                ..Default::default()
            }],
            ..Default::default()
        };

        let snapshot = MetricsSnapshot {
            http_req_duration: vec![MetricSeries {
                tags,
                p95_us: 110_000.0, // +10% vs baseline (< +15%)
                p99_us: 240_000.0, // 240ms < 250ms
                ..Default::default()
            }],
            http_req_service_duration: vec![MetricSeries {
                p95_us: 180_000.0, // 180ms <= 180ms
                ..Default::default()
            }],
            iteration_co_duration: vec![MetricSeries {
                p99_us: 500_000.0, // 500ms < 1s
                ..Default::default()
            }],
            http_reqs_total: 1000,
            http_req_failed_total: 5, // 0.005 < 0.01
            dropped_iterations: 0,
            policy_throttled_total: 2,
            llm: None,
            baseline: Some(Box::new(baseline)),
        };

        let report = evaluate_thresholds(&exprs, &snapshot).unwrap();
        assert!(report.passed);
        assert_eq!(report.exit_code(false, false), ExitCode::Pass);
    }

    #[test]
    fn abort_on_min_samples_does_not_trip_below_20_and_overrides_exit_1() {
        let cfg = AbortOnConfig {
            error_rate: 0.10,
            window: "10s".to_string(),
            min_samples: None, // defaults to 20
        };
        let mut eval = AbortOnEvaluator::from_config(&cfg).unwrap();
        let t0 = Instant::now();

        // 5 consecutive 500 responses (< 20 min_samples): must NOT trip.
        for i in 0..5 {
            let decision = eval.record(t0 + Duration::from_millis(i * 10), true);
            assert!(!decision.tripped);
            assert_eq!(decision.sample_count, i + 1);
        }

        // Add 14 successes (19 total, 5/19 = 26.3% > 10%, still < 20 min_samples).
        for i in 5..19 {
            let decision = eval.record(t0 + Duration::from_millis(i * 10), false);
            assert!(!decision.tripped);
        }

        // 20th sample pushes sample_count >= 20 with error_rate = 5/20 = 0.25 > 0.10 -> trips!
        let decision = eval.record(t0 + Duration::from_millis(200), false);
        assert!(decision.tripped);
        assert_eq!(decision.sample_count, 20);
        assert!((decision.error_rate - 0.25).abs() < 1e-9);

        // Exit code 2 overrides threshold failure exit code 1.
        assert_eq!(
            ExitCode::from_run_outcome(true, false, false),
            ExitCode::AbortOn
        );
        assert_eq!(ExitCode::AbortOn.as_u8(), 2);
        assert_eq!(
            ExitCode::from_run_outcome(false, false, false),
            ExitCode::ThresholdFail
        );
        assert_eq!(ExitCode::ThresholdFail.as_u8(), 1);
        assert_eq!(ExitCode::ConfigOrPolicyError.as_u8(), 3);
        assert_eq!(ExitCode::InternalOrClusterError.as_u8(), 4);
    }

    #[test]
    fn abort_on_sliding_window_expires_old_errors() {
        let mut eval = AbortOnEvaluator::new(0.10, Duration::from_secs(10), 20);
        let t0 = Instant::now();

        // 5 errors at t0
        for i in 0..5 {
            assert!(!eval.record(t0 + Duration::from_millis(i), true).tripped);
        }
        // Advance past 10s window, then record 20 successes -> old errors pruned, 0% error rate.
        let t1 = t0 + Duration::from_secs(11);
        for i in 0..20 {
            let d = eval.record(t1 + Duration::from_millis(i), false);
            assert!(!d.tripped);
        }
        assert!(!eval.is_tripped());
    }

    #[test]
    fn baseline_diff_regression_fails_with_exit_code_1() {
        let expr =
            ThresholdExpr::parse("baseline_diff{metric:http_req_duration,quantile:p95} < +15%")
                .unwrap();
        let baseline = MetricsSnapshot {
            http_req_duration: vec![MetricSeries {
                p95_us: 100_000.0,
                ..Default::default()
            }],
            ..Default::default()
        };
        let current = MetricsSnapshot {
            http_req_duration: vec![MetricSeries {
                p95_us: 120_000.0, // +20% >= +15%
                ..Default::default()
            }],
            baseline: Some(Box::new(baseline)),
            ..Default::default()
        };

        let report = evaluate_thresholds(&[expr], &current).unwrap();
        assert!(!report.passed);
        assert_eq!(report.exit_code(false, false), ExitCode::ThresholdFail);
    }

    fn llm_summary() -> crate::metrics::LlmTelemetrySummary {
        let ms = |v: f64| crate::engine::LatencyStatsMs {
            samples: 10,
            min_ms: v / 2.0,
            mean_ms: v,
            p50_ms: v,
            p90_ms: v,
            p95_ms: v * 1.5,
            p99_ms: v * 2.0,
            p999_ms: v * 2.0,
            max_ms: v * 2.0,
        };
        crate::metrics::LlmTelemetrySummary {
            calls: 10,
            rate_limited: 1,
            ttft: ms(200.0),
            itl: ms(20.0),
            tpot: ms(25.0),
            output_tokens_per_sec: 120.0,
            input_tokens_per_sec: 400.0,
            cached_tokens_per_sec: 50.0,
            tool_calls_total: 4,
            tool_calls_valid: 3,
            ..Default::default()
        }
    }

    #[test]
    fn llm_thresholds_parse_and_evaluate_against_telemetry() {
        let snapshot = MetricsSnapshot {
            llm: Some(llm_summary()),
            ..Default::default()
        };
        let cases = [
            ("llm_ttft < 400ms", true, 300_000.0),
            ("llm_ttft{quantile:p50} < 150ms", false, 200_000.0),
            ("llm_itl{quantile:p99} <= 40", true, 40_000.0),
            ("llm_tpot{quantile:mean} < 30ms", true, 25_000.0),
            ("llm_tokens_per_sec > 100", true, 120.0),
            ("llm_tokens_per_sec{type:input} >= 500", false, 400.0),
            ("llm_tokens_per_sec{type:cached} > 10", true, 50.0),
            ("llm_tool_call_valid_rate >= 0.75", true, 0.75),
            ("llm_tool_call_valid_rate > 90%", false, 75.0),
            ("llm_rate_limited == 0", false, 1.0),
        ];
        for (raw, passed, actual) in cases {
            let expr = ThresholdExpr::parse(raw).unwrap();
            assert!(expr.metric.is_llm(), "{raw}");
            let report = evaluate_thresholds(&[expr], &snapshot).unwrap();
            assert_eq!(report.passed, passed, "{raw}");
            assert!(
                (report.results[0].actual - actual).abs() < 1e-6,
                "{raw}: {}",
                report.results[0].actual
            );
        }
        assert!(ThresholdMetric::LlmTpot.is_duration());
        assert!(!ThresholdMetric::LlmTokensPerSec.is_duration());
        assert_eq!(
            ThresholdMetric::parse("llm_tool_call_valid_rate")
                .unwrap()
                .as_str(),
            "llm_tool_call_valid_rate"
        );
    }

    #[test]
    fn llm_thresholds_fail_closed_on_missing_data_tags_and_units() {
        let empty = MetricsSnapshot::default();
        for raw in [
            "llm_ttft < 1s",
            "llm_tokens_per_sec > 1",
            "llm_tool_call_valid_rate > 0.9",
        ] {
            let expr = ThresholdExpr::parse(raw).unwrap();
            assert!(
                matches!(
                    evaluate_thresholds(&[expr], &empty),
                    Err(ThresholdEvalError::Llm(_))
                ),
                "{raw}"
            );
        }
        // A counter with no LLM calls is simply zero.
        let expr = ThresholdExpr::parse("llm_rate_limited == 0").unwrap();
        assert!(evaluate_thresholds(&[expr], &empty).unwrap().passed);

        let mut no_tpot = llm_summary();
        no_tpot.tpot = crate::engine::LatencyStatsMs::default();
        no_tpot.tool_calls_total = 0;
        no_tpot.tool_calls_valid = 0;
        let snap = MetricsSnapshot {
            llm: Some(no_tpot),
            ..Default::default()
        };
        for raw in [
            "llm_tpot < 1s",
            "llm_tool_call_valid_rate > 0.9",
            "llm_ttft{scenario:x} < 1s",
            "llm_ttft{quantile:p42} < 1s",
            "llm_ttft < 5%",
            "llm_tokens_per_sec{type:weird} > 1",
            "llm_tokens_per_sec > 10ms",
            "llm_rate_limited{type:x} == 0",
        ] {
            let expr = ThresholdExpr::parse(raw).unwrap();
            let err = evaluate_llm_threshold(&expr, snap.llm.as_ref()).unwrap_err();
            assert!(!err.is_empty(), "{raw}");
        }
    }

    #[test]
    fn baseline_diff_supports_llm_metrics() {
        let mut base = llm_summary();
        base.ttft.p95_ms = 100.0;
        let mut curr = llm_summary();
        curr.ttft.p95_ms = 130.0;
        let current = MetricsSnapshot {
            llm: Some(curr),
            baseline: Some(Box::new(MetricsSnapshot {
                llm: Some(base),
                ..Default::default()
            })),
            ..Default::default()
        };
        let expr =
            ThresholdExpr::parse("baseline_diff{metric:llm_ttft,quantile:p95} < +15%").unwrap();
        let report = evaluate_thresholds(&[expr], &current).unwrap();
        assert!(!report.passed);
        assert!((report.results[0].actual - 30.0).abs() < 1e-6);
    }
}

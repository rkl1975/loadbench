//! Threshold expression AST types: metrics, operators, values, and parse errors.

use std::collections::BTreeMap;
use std::fmt;

use thiserror::Error;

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
    #[cfg(test)]
    #[must_use]
    pub(crate) const fn is_duration(self) -> bool {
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

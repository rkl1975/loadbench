use serde::{Deserialize, Serialize};

use crate::ReportError;

/// Comparison operator in a `baseline_diff{...}` threshold expression.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum ThresholdOp {
    Lt,
    Le,
    Gt,
    Ge,
}

impl ThresholdOp {
    pub(super) fn as_str(self) -> &'static str {
        match self {
            Self::Lt => "<",
            Self::Le => "<=",
            Self::Gt => ">",
            Self::Ge => ">=",
        }
    }

    pub(super) fn evaluate(self, actual: f64, limit: f64) -> bool {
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

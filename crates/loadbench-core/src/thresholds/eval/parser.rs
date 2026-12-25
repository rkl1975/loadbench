//! Parser for `<metric>{<tag_filter>} <op> <value>` threshold expressions.

use std::collections::BTreeMap;

use super::ast::{
    ThresholdExpr, ThresholdMetric, ThresholdOp, ThresholdParseError, ThresholdValue,
};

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

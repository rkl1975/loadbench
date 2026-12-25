//! Cron expression parser, next-run scheduler, and SSRF-pinned SLO regression alert dispatcher.

use std::collections::BTreeSet;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use bytes::Bytes;
use http::header::{CONTENT_TYPE, USER_AGENT};
use http::{HeaderMap, HeaderValue, Method, Uri};
use serde::{Deserialize, Serialize};
use thiserror::Error;

use crate::safety::Redactor;
use crate::transport::{RequestBody, TransportError, TransportPool, TransportRequest};

/// Errors produced by cron parsing, scheduling, or alert dispatching.
#[derive(Debug, Error)]
pub enum ScheduleError {
    #[error("invalid cron expression '{expr}': {reason}")]
    InvalidCron { expr: String, reason: String },
    #[error("cron expression '{expr}' has no upcoming run within 8 years")]
    NoNextRun { expr: String },
    #[error("system clock error: {0}")]
    Clock(String),
    #[error("unsupported alert format '{0}' (expected generic, slack, or pagerduty)")]
    UnsupportedAlertFormat(String),
    #[error("invalid webhook URL '{url}': {reason}")]
    InvalidWebhookUrl { url: String, reason: String },
    #[error("webhook serialization failed: {0}")]
    Serialization(#[from] serde_json::Error),
    #[error("webhook transport error: {0}")]
    Transport(#[from] TransportError),
    #[error("webhook returned non-success status {status}: {body}")]
    WebhookHttpStatus { status: u16, body: String },
}

/// Supported webhook alert payload formats.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum AlertFormat {
    #[default]
    Generic,
    Slack,
    PagerDuty,
}

impl AlertFormat {
    /// Parse `--alert-format` (`generic`, `slack`, `pagerduty`).
    pub fn parse(raw: &str) -> Result<Self, ScheduleError> {
        match raw.trim().to_ascii_lowercase().as_str() {
            "generic" => Ok(Self::Generic),
            "slack" => Ok(Self::Slack),
            "pagerduty" | "pager-duty" | "pd" => Ok(Self::PagerDuty),
            other => Err(ScheduleError::UnsupportedAlertFormat(other.to_string())),
        }
    }
}

/// Parsed 5-field cron expression (`minute hour dom month dow`) evaluated in UTC.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CronExpr {
    raw: String,
    minutes: BTreeSet<u32>,
    hours: BTreeSet<u32>,
    doms: BTreeSet<u32>,
    dom_wildcard: bool,
    months: BTreeSet<u32>,
    dows: BTreeSet<u32>,
    dow_wildcard: bool,
}

impl CronExpr {
    /// Parse a standard 5-field cron expression: `minute hour dom month dow`.
    ///
    /// Supports `*`, `*/n`, single values, `a-b` ranges, `a-b/n` stepped ranges,
    /// `a/n` stepped values, and comma-separated lists.
    /// Day-of-week accepts `0..=7` where both `0` and `7` denote Sunday.
    pub fn parse(expr: &str) -> Result<Self, ScheduleError> {
        let fields: Vec<&str> = expr.split_whitespace().collect();
        if fields.len() != 5 {
            return Err(ScheduleError::InvalidCron {
                expr: expr.to_string(),
                reason: format!("expected 5 fields, got {}", fields.len()),
            });
        }

        let (minutes, _) = parse_field(expr, fields[0], 0, 59, false)?;
        let (hours, _) = parse_field(expr, fields[1], 0, 23, false)?;
        let (doms, dom_wildcard) = parse_field(expr, fields[2], 1, 31, false)?;
        let (months, _) = parse_field(expr, fields[3], 1, 12, false)?;
        let (dows, dow_wildcard) = parse_field(expr, fields[4], 0, 7, true)?;

        Ok(Self {
            raw: expr.trim().to_string(),
            minutes,
            hours,
            doms,
            dom_wildcard,
            months,
            dows,
            dow_wildcard,
        })
    }

    /// Return the original trimmed cron expression string.
    pub fn as_str(&self) -> &str {
        &self.raw
    }

    /// Return `true` if the given UTC Unix timestamp (seconds) matches this cron expression.
    /// Seconds are ignored (minute granularity).
    pub fn matches_utc(&self, unix_secs: u64) -> bool {
        let dt = UtcDateTime::from_unix_secs(unix_secs);
        self.matches_date(dt.year, dt.month, dt.day, dt.dow)
            && self.hours.contains(&dt.hour)
            && self.minutes.contains(&dt.minute)
    }

    fn matches_date(&self, _year: i64, month: u32, day: u32, dow: u32) -> bool {
        if !self.months.contains(&month) {
            return false;
        }
        let dom_match = self.doms.contains(&day);
        let dow_match = self.dows.contains(&dow);
        match (self.dom_wildcard, self.dow_wildcard) {
            (true, true) => true,
            (true, false) => dow_match,
            (false, true) => dom_match,
            // Standard Vixie cron semantics: when both dom and dow are restricted, either matches.
            (false, false) => dom_match || dow_match,
        }
    }

    /// Compute the next UTC Unix timestamp strictly after `now_unix_secs` (aligned to `:00` seconds).
    pub fn next_timestamp_after(&self, now_unix_secs: u64) -> Result<u64, ScheduleError> {
        let mut candidate = (now_unix_secs / 60 + 1) * 60;
        // Search up to 8 years ahead (covers leap-year cycles including century boundaries).
        let max_ts = now_unix_secs.saturating_add(8 * 366 * 86_400);

        while candidate <= max_ts {
            let dt = UtcDateTime::from_unix_secs(candidate);

            if !self.matches_date(dt.year, dt.month, dt.day, dt.dow) {
                // Skip to 00:00 of the next UTC day.
                let day_start = candidate - (dt.hour as u64 * 3600 + dt.minute as u64 * 60);
                candidate = day_start + 86_400;
                continue;
            }

            if !self.hours.contains(&dt.hour) {
                // Skip to the start of the next UTC hour.
                let hour_start = candidate - (dt.minute as u64 * 60);
                candidate = hour_start + 3_600;
                continue;
            }

            if !self.minutes.contains(&dt.minute) {
                candidate += 60;
                continue;
            }

            return Ok(candidate);
        }

        Err(ScheduleError::NoNextRun {
            expr: self.raw.clone(),
        })
    }

    /// Compute the [`Duration`] to wait from `now` until the next scheduled run.
    pub fn next_duration_after(&self, now: SystemTime) -> Result<Duration, ScheduleError> {
        let elapsed = now
            .duration_since(UNIX_EPOCH)
            .map_err(|e| ScheduleError::Clock(e.to_string()))?;
        let now_secs = elapsed.as_secs();
        let next_secs = self.next_timestamp_after(now_secs)?;
        let next_time = UNIX_EPOCH + Duration::from_secs(next_secs);
        next_time
            .duration_since(now)
            .map_err(|e| ScheduleError::Clock(e.to_string()))
    }
}

fn parse_field(
    expr: &str,
    field: &str,
    min: u32,
    max: u32,
    is_dow: bool,
) -> Result<(BTreeSet<u32>, bool), ScheduleError> {
    if field.is_empty() {
        return Err(ScheduleError::InvalidCron {
            expr: expr.to_string(),
            reason: "empty cron field".to_string(),
        });
    }

    let is_wildcard = field == "*";
    let mut values = BTreeSet::new();

    for part in field.split(',') {
        if part.is_empty() {
            return Err(ScheduleError::InvalidCron {
                expr: expr.to_string(),
                reason: format!("empty list item in field '{field}'"),
            });
        }

        let (range_part, step) = if let Some((lhs, rhs)) = part.split_once('/') {
            let step: u32 = rhs.parse().map_err(|_| ScheduleError::InvalidCron {
                expr: expr.to_string(),
                reason: format!("invalid step '{rhs}' in '{part}'"),
            })?;
            if step == 0 {
                return Err(ScheduleError::InvalidCron {
                    expr: expr.to_string(),
                    reason: format!("step must be >= 1 in '{part}'"),
                });
            }
            (lhs, step)
        } else {
            (part, 1)
        };

        let (start, end) = if range_part == "*" {
            (min, max)
        } else if let Some((a_str, b_str)) = range_part.split_once('-') {
            let a = parse_bound(expr, a_str, min, max)?;
            let b = parse_bound(expr, b_str, min, max)?;
            if a > b {
                return Err(ScheduleError::InvalidCron {
                    expr: expr.to_string(),
                    reason: format!("range start {a} > end {b} in '{part}'"),
                });
            }
            (a, b)
        } else {
            let v = parse_bound(expr, range_part, min, max)?;
            let end = if part.contains('/') { max } else { v };
            (v, end)
        };

        let mut cur = start;
        while cur <= end {
            let normalized = if is_dow && cur == 7 { 0 } else { cur };
            values.insert(normalized);
            cur += step;
        }
    }

    Ok((values, is_wildcard))
}

fn parse_bound(expr: &str, raw: &str, min: u32, max: u32) -> Result<u32, ScheduleError> {
    let val: u32 = raw.parse().map_err(|_| ScheduleError::InvalidCron {
        expr: expr.to_string(),
        reason: format!("invalid integer '{raw}'"),
    })?;
    if val < min || val > max {
        return Err(ScheduleError::InvalidCron {
            expr: expr.to_string(),
            reason: format!("value {val} out of range [{min}, {max}]"),
        });
    }
    Ok(val)
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct UtcDateTime {
    year: i64,
    month: u32,
    day: u32,
    hour: u32,
    minute: u32,
    dow: u32,
}

impl UtcDateTime {
    /// Decompose UTC Unix seconds using Howard Hinnant's `civil_from_days` algorithm.
    fn from_unix_secs(unix_secs: u64) -> Self {
        let days = (unix_secs / 86_400) as i64;
        let rem = (unix_secs % 86_400) as u32;
        let hour = rem / 3_600;
        let minute = (rem % 3_600) / 60;
        // 1970-01-01 was Thursday (4, with 0 = Sunday).
        let dow = (days + 4).rem_euclid(7) as u32;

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

        Self {
            year,
            month: m as u32,
            day: d as u32,
            hour,
            minute,
            dow,
        }
    }
}

/// Structured SLO regression alert payload input.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AlertEvent {
    pub run_id: String,
    pub target: String,
    pub timestamp: String,
    pub severity: String,
    pub reason: String,
    pub summary: String,
    pub details: serde_json::Value,
}

/// Result of dispatching a webhook alert.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct AlertDispatchResult {
    pub status: u16,
}

/// SSRF-pinned webhook alert dispatcher backed by [`TransportPool`] and [`Redactor`].
pub struct AlertDispatcher {
    pool: TransportPool,
    redactor: Redactor,
}

impl AlertDispatcher {
    /// Create a new [`AlertDispatcher`] using a [`TransportPool`] (which enforces [`crate::safety::SsrfPolicy`])
    /// and a [`Redactor`] to scrub secrets before serialization.
    pub fn new(pool: TransportPool, redactor: Redactor) -> Self {
        Self { pool, redactor }
    }

    /// Build and redact the JSON payload for `format`.
    pub fn build_payload(
        &self,
        format: AlertFormat,
        alert: &AlertEvent,
    ) -> Result<serde_json::Value, ScheduleError> {
        let raw = match format {
            AlertFormat::Generic => serde_json::json!({
                "source": "loadbench",
                "event": "slo_regression",
                "severity": alert.severity,
                "run_id": alert.run_id,
                "target": alert.target,
                "timestamp": alert.timestamp,
                "reason": alert.reason,
                "summary": alert.summary,
                "details": alert.details,
            }),
            AlertFormat::Slack => {
                let header = format!("[loadbench] SLO regression detected for {}", alert.target);
                let body = format!(
                    "*Target:* {}\n*Run ID:* {}\n*Severity:* {}\n*Reason:* {}\n*Summary:* {}",
                    alert.target, alert.run_id, alert.severity, alert.reason, alert.summary
                );
                serde_json::json!({
                    "text": header,
                    "blocks": [
                        {
                            "type": "header",
                            "text": {
                                "type": "plain_text",
                                "text": "loadbench SLO Regression Alert"
                            }
                        },
                        {
                            "type": "section",
                            "text": {
                                "type": "mrkdwn",
                                "text": body
                            }
                        }
                    ]
                })
            }
            AlertFormat::PagerDuty => serde_json::json!({
                "event_action": "trigger",
                "dedup_key": format!("loadbench-{}", alert.run_id),
                "payload": {
                    "summary": format!("[loadbench] SLO regression: {}", alert.reason),
                    "source": alert.target,
                    "severity": alert.severity,
                    "timestamp": alert.timestamp,
                    "custom_details": {
                        "run_id": alert.run_id,
                        "summary": alert.summary,
                        "details": alert.details,
                    }
                }
            }),
        };

        Ok(self.redactor.scrub_json(&raw))
    }

    /// Dispatch a redacted SLO regression alert to `webhook_url` using [`TransportPool`].
    pub async fn send_alert(
        &self,
        webhook_url: &str,
        format: AlertFormat,
        alert: &AlertEvent,
    ) -> Result<AlertDispatchResult, ScheduleError> {
        let uri: Uri = webhook_url
            .parse()
            .map_err(|e| ScheduleError::InvalidWebhookUrl {
                url: self.redactor.scrub_url(webhook_url),
                reason: format!("{e}"),
            })?;

        match uri.scheme_str() {
            Some("http") | Some("https") => {}
            other => {
                return Err(ScheduleError::InvalidWebhookUrl {
                    url: self.redactor.scrub_url(webhook_url),
                    reason: format!("unsupported scheme '{}'", other.unwrap_or("<none>")),
                });
            }
        }

        let payload = self.build_payload(format, alert)?;
        let body_bytes = Bytes::from(serde_json::to_vec(&payload)?);

        let mut headers = HeaderMap::new();
        headers.insert(CONTENT_TYPE, HeaderValue::from_static("application/json"));
        headers.insert(
            USER_AGENT,
            HeaderValue::from_static("loadbench-schedule/0.1"),
        );

        let req = TransportRequest {
            method: Method::POST,
            uri,
            headers,
            body: RequestBody::Bytes(body_bytes),
        };

        let resp = self.pool.execute(0, 0, req, None).await?;
        let status = resp.status.as_u16();
        if !resp.status.is_success() {
            let body = self
                .redactor
                .scrub_str(&String::from_utf8_lossy(&resp.body));
            return Err(ScheduleError::WebhookHttpStatus { status, body });
        }

        Ok(AlertDispatchResult { status })
    }
}

#[cfg(test)]
mod tests;

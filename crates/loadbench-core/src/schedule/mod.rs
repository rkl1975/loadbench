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
mod tests {
    use std::pin::Pin;
    use std::sync::Arc;
    use std::task::{Context, Poll};

    use http_body_util::{BodyExt, Full};
    use hyper::rt::{Read, ReadBufCursor, Write};
    use hyper::server::conn::http1;
    use hyper::service::service_fn;
    use hyper::{Request, Response, StatusCode};
    use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
    use tokio::net::{TcpListener, TcpStream};
    use tokio::sync::Mutex;

    use super::*;
    use crate::safety::SsrfPolicy;
    use crate::transport::{DnsMode, DnsResolver, ShutdownController, TransportConfig};

    struct TokioIo(TcpStream);

    impl Read for TokioIo {
        fn poll_read(
            mut self: Pin<&mut Self>,
            cx: &mut Context<'_>,
            mut buf: ReadBufCursor<'_>,
        ) -> Poll<std::io::Result<()>> {
            let n = unsafe {
                let mut tbuf = ReadBuf::uninit(buf.as_mut());
                match Pin::new(&mut self.0).poll_read(cx, &mut tbuf) {
                    Poll::Ready(Ok(())) => tbuf.filled().len(),
                    other => return other,
                }
            };
            unsafe { buf.advance(n) };
            Poll::Ready(Ok(()))
        }
    }

    impl Write for TokioIo {
        fn poll_write(
            mut self: Pin<&mut Self>,
            cx: &mut Context<'_>,
            buf: &[u8],
        ) -> Poll<std::io::Result<usize>> {
            Pin::new(&mut self.0).poll_write(cx, buf)
        }

        fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
            Pin::new(&mut self.0).poll_flush(cx)
        }

        fn poll_shutdown(
            mut self: Pin<&mut Self>,
            cx: &mut Context<'_>,
        ) -> Poll<std::io::Result<()>> {
            Pin::new(&mut self.0).poll_shutdown(cx)
        }
    }

    #[test]
    fn cron_parses_wildcards_steps_ranges_lists_and_dow_sunday() {
        let expr = CronExpr::parse("*/15 9-17 1,15 * 0,7").expect("valid cron");
        // 2026-11-29 is Sunday; 09:30 UTC
        // Days from 1970-01-01 to 2026-11-29: let's verify via UtcDateTime
        let ts_match = 1_795_944_600; // 2026-11-29 09:30:00 UTC? Let's check UtcDateTime directly
        let dt = UtcDateTime::from_unix_secs(ts_match);
        assert_eq!(
            (dt.year, dt.month, dt.day, dt.hour, dt.minute),
            (2026, 11, 29, 9, 30)
        );
        assert_eq!(dt.dow, 0); // Sunday
        assert!(expr.matches_utc(ts_match));

        // 09:31 does not match */15
        assert!(!expr.matches_utc(ts_match + 60));
        // 18:00 does not match 9-17
        assert!(!expr.matches_utc(ts_match + 9 * 3600));
    }

    #[test]
    fn cron_next_timestamp_and_duration_advance_accurately() {
        let expr = CronExpr::parse("30 14 * * *").expect("valid cron");
        // 2026-11-29 14:29:15 UTC -> next is 2026-11-29 14:30:00 UTC (45s later)
        let now_secs = 1_795_962_555;
        let dt = UtcDateTime::from_unix_secs(now_secs);
        assert_eq!((dt.hour, dt.minute), (14, 29));
        let next = expr.next_timestamp_after(now_secs).expect("next");
        assert_eq!(next, now_secs + 45);

        let now = UNIX_EPOCH + Duration::from_secs(now_secs);
        let dur = expr.next_duration_after(now).expect("duration");
        assert_eq!(dur, Duration::from_secs(45));

        // If already at 14:30:00, next run is 24h later.
        let next2 = expr.next_timestamp_after(next).expect("next2");
        assert_eq!(next2, next + 86_400);
    }

    #[test]
    fn cron_handles_leap_day_and_rejects_impossible_date() {
        let leap = CronExpr::parse("0 0 29 2 *").expect("valid leap cron");
        // 2026-11-29 00:00:00 UTC -> next Feb 29 is 2028-02-29 00:00:00 UTC
        let next = leap.next_timestamp_after(1_795_910_400).expect("leap next");
        let dt = UtcDateTime::from_unix_secs(next);
        assert_eq!(
            (dt.year, dt.month, dt.day, dt.hour, dt.minute),
            (2028, 2, 29, 0, 0)
        );

        let impossible = CronExpr::parse("0 0 31 2 *").expect("syntactically valid");
        let err = impossible
            .next_timestamp_after(1_795_910_400)
            .expect_err("Feb 31 never exists");
        assert!(matches!(err, ScheduleError::NoNextRun { .. }));
    }

    #[test]
    fn cron_rejects_invalid_expressions() {
        for bad in [
            "",
            "* * * *",
            "* * * * * *",
            "60 * * * *",
            "*/0 * * * *",
            "10-5 * * * *",
            "abc * * * *",
        ] {
            assert!(
                matches!(CronExpr::parse(bad), Err(ScheduleError::InvalidCron { .. })),
                "expected InvalidCron for '{bad}'"
            );
        }
    }

    #[test]
    fn alert_payload_scrubs_secrets_across_formats() {
        let dns = Arc::new(DnsResolver::new(DnsMode::Cache).unwrap());
        let pool =
            TransportPool::new(TransportConfig::default(), dns, ShutdownController::new()).unwrap();
        let redactor = Redactor::new();
        redactor.add_global_secret("super_secret_token_999");
        let dispatcher = AlertDispatcher::new(pool, redactor);

        let event = AlertEvent {
            run_id: "run-1".to_string(),
            target: "https://api.example.com?api_key=abc123secret".to_string(),
            timestamp: "2026-11-28T00:00:00Z".to_string(),
            severity: "critical".to_string(),
            reason: "p95 regressed with token super_secret_token_999".to_string(),
            summary: "reqs=100 failed=5".to_string(),
            details: serde_json::json!({
                "Authorization": "Bearer super_secret_token_999",
                "p95_ms": 250.0
            }),
        };

        for fmt in [
            AlertFormat::Generic,
            AlertFormat::Slack,
            AlertFormat::PagerDuty,
        ] {
            let payload = dispatcher.build_payload(fmt, &event).unwrap();
            let serialized = serde_json::to_string(&payload).unwrap();
            assert!(
                !serialized.contains("super_secret_token_999"),
                "secret leaked in {fmt:?}: {serialized}"
            );
            assert!(
                !serialized.contains("abc123secret"),
                "api_key leaked in {fmt:?}: {serialized}"
            );
            assert!(serialized.contains("[REDACTED]"));
        }
    }

    #[tokio::test]
    async fn webhook_dispatcher_posts_to_local_mock_and_blocks_metadata_ssrf() {
        let received: Arc<Mutex<Vec<serde_json::Value>>> = Arc::new(Mutex::new(Vec::new()));
        let received_srv = Arc::clone(&received);

        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();

        let server_task = tokio::spawn(async move {
            loop {
                let Ok((stream, _)) = listener.accept().await else {
                    break;
                };
                let received_conn = Arc::clone(&received_srv);
                tokio::spawn(async move {
                    let svc = service_fn(move |req: Request<hyper::body::Incoming>| {
                        let received_req = Arc::clone(&received_conn);
                        async move {
                            let bytes = req.into_body().collect().await.unwrap().to_bytes();
                            let json: serde_json::Value = serde_json::from_slice(&bytes).unwrap();
                            received_req.lock().await.push(json);
                            Ok::<_, hyper::Error>(
                                Response::builder()
                                    .status(StatusCode::OK)
                                    .body(Full::new(Bytes::from_static(b"ok")))
                                    .unwrap(),
                            )
                        }
                    });
                    let _ = http1::Builder::new()
                        .serve_connection(TokioIo(stream), svc)
                        .await;
                });
            }
        });

        let dns = Arc::new(DnsResolver::new(DnsMode::Cache).unwrap());
        let policy = SsrfPolicy {
            allow_loopback: Some(vec![addr.port()]),
            ..SsrfPolicy::default()
        };
        let pool = TransportPool::new(TransportConfig::default(), dns, ShutdownController::new())
            .unwrap()
            .with_ssrf_policy(policy);
        let redactor = Redactor::new();
        redactor.add_global_secret("leaked_secret_value_xyz");
        let dispatcher = AlertDispatcher::new(pool, redactor);

        let event = AlertEvent {
            run_id: "run-42".to_string(),
            target: "https://staging.example.com".to_string(),
            timestamp: "2026-11-28T00:00:00Z".to_string(),
            severity: "critical".to_string(),
            reason: "threshold failed: leaked_secret_value_xyz".to_string(),
            summary: "reqs=200 failed=10 err_rate=5.00% p95=120.00ms".to_string(),
            details: serde_json::json!({"p95_ms": 120.0}),
        };

        let url = format!("http://127.0.0.1:{}/hook", addr.port());
        let res = dispatcher
            .send_alert(&url, AlertFormat::Slack, &event)
            .await
            .expect("loopback webhook succeeds");
        assert_eq!(res.status, 200);

        let payloads = received.lock().await;
        assert_eq!(payloads.len(), 1);
        let body_str = serde_json::to_string(&payloads[0]).unwrap();
        assert!(body_str.contains("loadbench SLO Regression Alert"));
        assert!(!body_str.contains("leaked_secret_value_xyz"));
        assert!(body_str.contains("[REDACTED]"));
        drop(payloads);

        // SSRF denial on cloud metadata IP 169.254.169.254
        let ssrf_err = dispatcher
            .send_alert(
                "http://169.254.169.254/latest/meta-data/",
                AlertFormat::Generic,
                &event,
            )
            .await
            .expect_err("metadata CIDR must be blocked by SSRF policy");
        assert!(
            matches!(ssrf_err, ScheduleError::Transport(TransportError::Ssrf(_))),
            "expected TransportError::Ssrf, got {ssrf_err:?}"
        );

        server_task.abort();
    }
}

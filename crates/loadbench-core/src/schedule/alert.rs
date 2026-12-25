//! SSRF-pinned webhook alert formatter and dispatcher.

use bytes::Bytes;
use http::header::{CONTENT_TYPE, USER_AGENT};
use http::{HeaderMap, HeaderValue, Method, Uri};
use serde::{Deserialize, Serialize};

use crate::safety::Redactor;
use crate::transport::{RequestBody, TransportPool, TransportRequest};

use super::ScheduleError;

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

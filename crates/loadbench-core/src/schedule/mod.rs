//! Cron expression parser, next-run scheduler, and SSRF-pinned SLO regression alert dispatcher.

mod alert;
mod cron;
mod utc;

use thiserror::Error;

use crate::transport::TransportError;

pub use alert::{AlertDispatchResult, AlertDispatcher, AlertEvent, AlertFormat};
pub use cron::CronExpr;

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

#[cfg(test)]
mod tests;

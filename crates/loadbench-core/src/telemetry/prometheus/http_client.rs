//! Collector URL validation and shared telemetry exporter HTTP transport/redaction helpers.

use std::time::Duration;

use http::{HeaderMap, HeaderName, HeaderValue};
use url::Url;

use crate::safety::{Redactor, SsrfPolicy};
use crate::transport::{
    PoolMode, SharedDnsResolver, ShutdownController, TlsOptions, TransportConfig, TransportPool,
    TransportTimeouts,
};
use crate::util::text::truncate_utf8_with_ellipsis;

use super::types::{MAX_COLLECTOR_ERROR_BODY_BYTES, TelemetryError};

const MAX_COLLECTOR_SCRUB_INPUT_BYTES: usize = 64 * 1024;

/// Validate a telemetry collector URL against an [`SsrfPolicy`] before DNS/connect.
pub fn validate_collector_url(raw_url: &str, policy: &SsrfPolicy) -> Result<Url, TelemetryError> {
    let parsed = Url::parse(raw_url).map_err(|err| TelemetryError::InvalidUrl {
        url: raw_url.to_string(),
        reason: err.to_string(),
    })?;
    match parsed.scheme() {
        "http" | "https" => {}
        other => {
            return Err(TelemetryError::InvalidUrl {
                url: raw_url.to_string(),
                reason: format!("unsupported scheme '{other}' (expected http or https)"),
            });
        }
    }
    policy.validate_url_pre_dns(&parsed)?;
    Ok(parsed)
}

pub(crate) fn scrub_telemetry_error(err: TelemetryError, redactor: &Redactor) -> TelemetryError {
    match err {
        TelemetryError::InvalidUrl { url, reason } => TelemetryError::InvalidUrl {
            url: redactor.scrub_url(&url),
            reason: redactor.scrub_str(&reason),
        },
        other => other,
    }
}

pub(crate) fn format_collector_error_body(body: &[u8], redactor: &Redactor) -> String {
    if body.is_empty() {
        return String::new();
    }
    let slice = &body[..body.len().min(MAX_COLLECTOR_SCRUB_INPUT_BYTES)];
    let raw = String::from_utf8_lossy(slice);
    let scrubbed = if body.len() > MAX_COLLECTOR_SCRUB_INPUT_BYTES {
        redactor.scrub_truncated_str(&raw)
    } else {
        redactor.scrub_str(&raw)
    };
    let truncated = truncate_utf8_with_ellipsis(&scrubbed, MAX_COLLECTOR_ERROR_BODY_BYTES, true);
    if body.len() > MAX_COLLECTOR_SCRUB_INPUT_BYTES && !truncated.ends_with("...") {
        truncate_utf8_with_ellipsis(
            &format!("{truncated}..."),
            MAX_COLLECTOR_ERROR_BODY_BYTES,
            true,
        )
    } else {
        truncated
    }
}

pub(crate) fn build_custom_headers(
    pairs: &[(String, String)],
    redactor: &Redactor,
) -> Result<HeaderMap, TelemetryError> {
    let mut headers = HeaderMap::new();
    for (name, value) in pairs {
        let header_name = HeaderName::from_bytes(name.as_bytes()).map_err(|err| {
            TelemetryError::InvalidHeader {
                name: name.clone(),
                reason: redactor.scrub_str(&err.to_string()),
            }
        })?;
        let header_value =
            HeaderValue::from_str(value).map_err(|err| TelemetryError::InvalidHeader {
                name: name.clone(),
                reason: redactor.scrub_str(&err.to_string()),
            })?;
        headers.insert(header_name, header_value);
    }
    Ok(headers)
}

pub(crate) fn build_telemetry_pool_with_transport(
    timeout: Duration,
    ssrf_policy: SsrfPolicy,
    dns: SharedDnsResolver,
    tls: TlsOptions,
) -> Result<TransportPool, TelemetryError> {
    let shutdown = ShutdownController::new();
    let config = TransportConfig {
        pool_mode: PoolMode::Pooled {
            h2_connections_per_host: 1,
        },
        tls,
        timeouts: TransportTimeouts {
            request: timeout,
            ..TransportTimeouts::default()
        },
        ..TransportConfig::default()
    };
    let pool = TransportPool::new(config, dns, shutdown)?.with_ssrf_policy(ssrf_policy);
    Ok(pool)
}

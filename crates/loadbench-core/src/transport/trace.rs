//! W3C `traceparent` (`00-<32hex>-<16hex>-01`) and `X-Request-Id` generation & injection.

use std::fmt::Write as _;
use std::time::{SystemTime, UNIX_EPOCH};

use http::{HeaderMap, HeaderName, HeaderValue};
use rand::RngExt;
use uuid::Uuid;

/// Canonical W3C `traceparent` header name.
pub static TRACEPARENT_HEADER: HeaderName = HeaderName::from_static("traceparent");

/// Canonical `X-Request-Id` header name.
pub static X_REQUEST_ID_HEADER: HeaderName = HeaderName::from_static("x-request-id");

/// Generated correlation headers for an outgoing request.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TraceContext {
    pub traceparent: String,
    pub request_id: String,
}

impl TraceContext {
    /// Generate a fresh wall-clock-anchored W3C `traceparent` and UUIDv4 `X-Request-Id`.
    #[must_use]
    pub fn generate() -> Self {
        Self {
            traceparent: generate_traceparent(),
            request_id: generate_request_id(),
        }
    }
}

/// Generate a wall-clock-anchored W3C `traceparent` (`00-<32hex>-<16hex>-01`).
///
/// The 16-byte `trace-id` embeds a 48-bit Unix epoch millisecond prefix followed by
/// 10 random bytes; the 8-byte `parent-id` is random and guaranteed non-zero.
#[must_use]
pub fn generate_traceparent() -> String {
    let mut rng = rand::rng();
    let now_ms = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_millis() as u64;
    let prefix = now_ms.to_be_bytes();

    let mut trace_id = [0u8; 16];
    trace_id[..6].copy_from_slice(&prefix[2..8]);
    rng.fill(&mut trace_id[6..]);
    if trace_id == [0u8; 16] {
        trace_id[15] = 1;
    }

    let mut parent_id = [0u8; 8];
    rng.fill(&mut parent_id);
    if parent_id == [0u8; 8] {
        parent_id[7] = 1;
    }

    let mut out = String::with_capacity(55);
    out.push_str("00-");
    for b in trace_id {
        let _ = write!(out, "{b:02x}");
    }
    out.push('-');
    for b in parent_id {
        let _ = write!(out, "{b:02x}");
    }
    out.push_str("-01");
    out
}

/// Generate a UUIDv4 `X-Request-Id`.
#[must_use]
pub fn generate_request_id() -> String {
    Uuid::new_v4().to_string()
}

/// Inject W3C `traceparent` and `X-Request-Id` headers into `headers` when absent,
/// returning the effective [`TraceContext`].
pub fn inject_trace_headers(headers: &mut HeaderMap) -> TraceContext {
    let traceparent = match headers
        .get(&TRACEPARENT_HEADER)
        .and_then(|v| v.to_str().ok())
    {
        Some(existing) if !existing.trim().is_empty() => existing.to_string(),
        _ => {
            let generated = generate_traceparent();
            if let Ok(val) = HeaderValue::from_str(&generated) {
                headers.insert(TRACEPARENT_HEADER.clone(), val);
            }
            generated
        }
    };

    let request_id = match headers
        .get(&X_REQUEST_ID_HEADER)
        .and_then(|v| v.to_str().ok())
    {
        Some(existing) if !existing.trim().is_empty() => existing.to_string(),
        _ => {
            let generated = generate_request_id();
            if let Ok(val) = HeaderValue::from_str(&generated) {
                headers.insert(X_REQUEST_ID_HEADER.clone(), val);
            }
            generated
        }
    };

    TraceContext {
        traceparent,
        request_id,
    }
}

/// Validate that `value` conforms to W3C `traceparent` (`00-<32hex>-<16hex>-<2hex>`)
/// with non-zero `trace-id` and `parent-id`.
#[must_use]
pub fn is_valid_traceparent(value: &str) -> bool {
    let parts: Vec<&str> = value.split('-').collect();
    if parts.len() != 4 {
        return false;
    }
    let (ver, trace_id, parent_id, flags) = (parts[0], parts[1], parts[2], parts[3]);
    ver == "00"
        && trace_id.len() == 32
        && parent_id.len() == 16
        && flags.len() == 2
        && is_lower_hex(trace_id)
        && is_lower_hex(parent_id)
        && is_lower_hex(flags)
        && trace_id.bytes().any(|b| b != b'0')
        && parent_id.bytes().any(|b| b != b'0')
}

fn is_lower_hex(s: &str) -> bool {
    s.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn generates_valid_w3c_traceparent_and_x_request_id() {
        let mut headers = HeaderMap::new();
        let ctx = inject_trace_headers(&mut headers);

        assert!(is_valid_traceparent(&ctx.traceparent));
        assert!(ctx.traceparent.starts_with("00-"));
        assert!(ctx.traceparent.ends_with("-01"));
        assert_eq!(ctx.traceparent.len(), 55);
        assert!(Uuid::parse_str(&ctx.request_id).is_ok());

        assert_eq!(
            headers.get(&TRACEPARENT_HEADER).unwrap().to_str().unwrap(),
            ctx.traceparent
        );
        assert_eq!(
            headers.get(&X_REQUEST_ID_HEADER).unwrap().to_str().unwrap(),
            ctx.request_id
        );
    }

    #[test]
    fn preserves_existing_trace_headers_when_present() {
        let mut headers = HeaderMap::new();
        let custom_tp = "00-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-01";
        headers.insert(
            TRACEPARENT_HEADER.clone(),
            HeaderValue::from_static(custom_tp),
        );
        headers.insert(
            X_REQUEST_ID_HEADER.clone(),
            HeaderValue::from_static("req-custom-123"),
        );

        let ctx = inject_trace_headers(&mut headers);
        assert_eq!(ctx.traceparent, custom_tp);
        assert_eq!(ctx.request_id, "req-custom-123");
    }
}

//! Sensitive header, query-parameter, and field-name classifiers.

/// Replacement token emitted for all scrubbed secrets, headers, and query parameters.
pub const REDACTED: &str = "[REDACTED]";

/// Minimum secret length (in Unicode scalar values) required to enter a taint set.
pub const MIN_TAINT_LEN: usize = 6;

const SENSITIVE_HEADERS: &[&str] = &[
    "authorization",
    "proxy-authorization",
    "cookie",
    "set-cookie",
    "x-api-key",
    "x-auth-token",
    "x-otlp-key",
    "anthropic-api-key",
    "x-goog-api-key",
    "openai-organization",
    "private-token",
    "x-csrf-token",
    "x-xsrf-token",
];

/// Header-name prefixes (lowercase) whose entire family carries cloud credentials or signed
/// request metadata (`x-amz-security-token`, `x-amz-date`, `x-ms-...`).
const SENSITIVE_HEADER_PREFIXES: &[&str] = &["x-amz-", "x-ms-"];

const SENSITIVE_QUERY_PARAMS: &[&str] = &[
    "key",
    "api_key",
    "apikey",
    "token",
    "access_token",
    "id_token",
    "refresh_token",
    "client_secret",
    "password",
    "sig",
    "signature",
    "webidentitytoken",
    // AWS SigV4 presigned-URL parameters.
    "x-amz-signature",
    "x-amz-credential",
    "x-amz-security-token",
    // GCS V4 signed-URL parameters.
    "x-goog-signature",
    "x-goog-credential",
];

const SENSITIVE_FIELD_SUBSTRINGS: &[&str] =
    &["token", "jwt", "secret", "password", "key", "cookie"];

/// Returns `true` if `name` is a sensitive HTTP header whose value must always be scrubbed.
pub fn is_sensitive_header_name(name: &str) -> bool {
    let lower = name.trim().to_ascii_lowercase();
    SENSITIVE_HEADERS.contains(&lower.as_str())
        || SENSITIVE_HEADER_PREFIXES
            .iter()
            .any(|prefix| lower.starts_with(prefix))
}

/// Returns `true` if `name` is a sensitive URL query parameter whose value must be scrubbed.
pub fn is_sensitive_query_param(name: &str) -> bool {
    let lower = name.trim().to_ascii_lowercase();
    SENSITIVE_QUERY_PARAMS.contains(&lower.as_str())
}

/// Returns `true` if an extracted field name matches a sensitive pattern
/// (`token|jwt|secret|password|key|cookie`, case-insensitive).
pub fn is_sensitive_field_name(name: &str) -> bool {
    let lower = name.to_ascii_lowercase();
    SENSITIVE_FIELD_SUBSTRINGS
        .iter()
        .any(|pat| lower.contains(pat))
}

//! Streamable HTTP authentication (bearer token / mTLS) and `Host` / `Origin` validation.

mod config;
mod layer;
mod mtls;

/// Placeholder printed instead of secrets in `Debug` output.
const REDACTED_DEBUG: &str = "[REDACTED]";

pub use config::HttpAuthConfig;
pub use layer::{HttpAuthLayer, HttpAuthService};
pub use mtls::{HttpAuthError, MtlsConfig, MtlsPeerVerified};

#[cfg(test)]
#[path = "http_auth_tests.rs"]
mod m9_redaction_tests;

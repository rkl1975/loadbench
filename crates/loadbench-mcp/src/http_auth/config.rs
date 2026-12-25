use std::net::SocketAddr;

use loadbench_core::util::crypto::constant_time_eq;

use super::REDACTED_DEBUG;
use super::mtls::HttpAuthError;

/// Configuration for Streamable HTTP authentication and `Host` / `Origin` validation.
///
/// `Debug` redacts `bearer_token`; all fields are zeroized on drop (ADR-0015).
#[derive(Clone, zeroize::Zeroize, zeroize::ZeroizeOnDrop)]
pub struct HttpAuthConfig {
    /// Required bearer token (`Authorization: Bearer <token>`), when configured.
    pub bearer_token: Option<String>,
    /// Whether mTLS client-certificate verification is active on the listener.
    pub require_mtls: bool,
    /// Allowed `Host` header values (case-insensitive).
    pub allowed_hosts: Vec<String>,
    /// Allowed `Origin` header values. When empty, any request carrying an `Origin`
    /// header is rejected with `403 Forbidden`.
    pub allowed_origins: Vec<String>,
}

impl std::fmt::Debug for HttpAuthConfig {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("HttpAuthConfig")
            .field(
                "bearer_token",
                &self.bearer_token.as_ref().map(|_| REDACTED_DEBUG),
            )
            .field("require_mtls", &self.require_mtls)
            .field("allowed_hosts", &self.allowed_hosts)
            .field("allowed_origins", &self.allowed_origins)
            .finish()
    }
}

impl HttpAuthConfig {
    /// Construct a default loopback `Host` allowlist for the given bind address.
    pub fn default_loopback_hosts(addr: SocketAddr) -> Vec<String> {
        let port = addr.port();
        let mut hosts = vec![
            "127.0.0.1".to_string(),
            format!("127.0.0.1:{port}"),
            "localhost".to_string(),
            format!("localhost:{port}"),
            "[::1]".to_string(),
            format!("[::1]:{port}"),
        ];
        let ip = addr.ip();
        if !ip.is_loopback() && !ip.is_unspecified() {
            let ip_str = match ip {
                std::net::IpAddr::V4(v4) => v4.to_string(),
                std::net::IpAddr::V6(v6) => format!("[{v6}]"),
            };
            hosts.push(ip_str.clone());
            hosts.push(format!("{ip_str}:{port}"));
        }
        hosts
    }

    /// Replace `:0` placeholder port entries in `allowed_hosts` with the resolved bound `port`.
    pub fn resolve_ephemeral_port(&mut self, actual_port: u16) {
        if actual_port == 0 {
            return;
        }
        let mut updated = Vec::with_capacity(self.allowed_hosts.len());
        for host in self.allowed_hosts.drain(..) {
            let candidate = if let Some(prefix) = host.strip_suffix(":0") {
                format!("{prefix}:{actual_port}")
            } else {
                host
            };
            if !updated
                .iter()
                .any(|existing: &String| existing.eq_ignore_ascii_case(&candidate))
            {
                updated.push(candidate);
            }
        }
        self.allowed_hosts = updated;
    }

    /// Ensure at least one authentication mechanism (bearer token or mTLS) is enabled.
    pub fn validate(&self) -> Result<(), HttpAuthError> {
        let has_token = self
            .bearer_token
            .as_deref()
            .is_some_and(|t| !t.trim().is_empty());
        if !has_token && !self.require_mtls {
            return Err(HttpAuthError::NoAuthConfigured);
        }
        Ok(())
    }

    pub(super) fn host_allowed(&self, host: &str) -> bool {
        let host = host.trim();
        self.allowed_hosts
            .iter()
            .any(|allowed| allowed.eq_ignore_ascii_case(host))
    }

    pub(super) fn origin_allowed(&self, origin: &str) -> bool {
        if self.allowed_origins.is_empty() {
            return false;
        }
        let origin = origin.trim();
        self.allowed_origins
            .iter()
            .any(|allowed| allowed.eq_ignore_ascii_case(origin))
    }

    pub(super) fn bearer_matches(&self, auth_header: &str) -> bool {
        let Some(expected) = self.bearer_token.as_deref() else {
            return false;
        };
        let Some(provided) = auth_header.strip_prefix("Bearer ") else {
            return false;
        };
        constant_time_eq(expected.as_bytes(), provided.as_bytes())
    }
}

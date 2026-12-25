//! Operator-enforced SSRF policy types, validation entrypoints, and proxy-env lookup.

use std::net::{IpAddr, SocketAddr};

use thiserror::Error;
use url::Url;

use super::ip_match::{canonicalize_ip, classify_blocked_ip, is_host_allowed_by};

/// Reason an IP address was blocked by [`SsrfPolicy`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SsrfBlockReason {
    Unspecified,
    Loopback,
    LoopbackPortNotAllowed,
    MetadataLinkLocal,
    PrivateCidr,
    Cgnat,
    Multicast,
    Broadcast,
}

impl std::fmt::Display for SsrfBlockReason {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Unspecified => write!(f, "unspecified address (0.0.0.0/8 or ::/128)"),
            Self::Loopback => write!(f, "loopback address (127.0.0.0/8 or ::1)"),
            Self::LoopbackPortNotAllowed => write!(f, "loopback port is not in --allow-loopback"),
            Self::MetadataLinkLocal => {
                write!(
                    f,
                    "link-local/metadata address (169.254.0.0/16 or fe80::/10)"
                )
            }
            Self::PrivateCidr => write!(f, "private CIDR (RFC1918 or fc00::/7)"),
            Self::Cgnat => write!(f, "CGNAT address (100.64.0.0/10)"),
            Self::Multicast => write!(f, "multicast address"),
            Self::Broadcast => write!(f, "broadcast address (255.255.255.255)"),
        }
    }
}

/// Errors produced by SSRF policy validation.
#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum SsrfError {
    #[error("host '{host}' is not in safety.allow_hosts")]
    HostNotAllowed { host: String },
    #[error("SSRF policy blocked {ip}:{port} ({reason})")]
    BlockedIp {
        ip: IpAddr,
        port: u16,
        reason: SsrfBlockReason,
    },
    #[error("disallowed URL scheme '{scheme}' (only http and https are permitted)")]
    DisallowedScheme { scheme: String },
    #[error("invalid redirect target '{location}': {reason}")]
    InvalidRedirectTarget { location: String, reason: String },
    #[error("redirect target missing host: '{url}'")]
    MissingHost { url: String },
    #[error("exceeded maximum redirect hops ({max})")]
    TooManyRedirects { max: usize },
    #[error("invalid proxy URL in environment variable '{var}': {reason}")]
    InvalidProxyUrl { var: String, reason: String },
    #[error("invalid --allow-loopback port specification '{value}'")]
    InvalidLoopbackPorts { value: String },
}

/// Operator-enforced SSRF policy with canonical CIDR filtering and granular opt-ins.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SsrfPolicy {
    /// Optional host allow-list (exact hostnames, IP literals, or `*.domain` wildcards).
    /// When empty and `deny_all_hosts` is `false`, all hostnames are permitted subject to
    /// IP/CIDR validation.
    pub allow_hosts: Vec<String>,
    /// When `true`, fail closed and reject every host even when `allow_hosts` is empty
    /// (for example, when intersecting disjoint host allow-lists).
    pub deny_all_hosts: bool,
    /// Opt-in for loopback (`127.0.0.0/8`, `::1`):
    /// - `None`: denied (default)
    /// - `Some(vec![])`: allowed on any port (`--allow-loopback`)
    /// - `Some(ports)`: allowed only on the listed ports (`--allow-loopback=8080,8443`)
    pub allow_loopback: Option<Vec<u16>>,
    /// Opt-in for RFC1918 (`10.0.0.0/8`, `172.16.0.0/12`, `192.168.0.0/16`),
    /// IPv6 ULA (`fc00::/7`), and CGNAT (`100.64.0.0/10`).
    /// Never implies `allow_metadata`.
    pub allow_private_cidrs: bool,
    /// Opt-in for link-local/cloud metadata (`169.254.0.0/16`, `fe80::/10`).
    pub allow_metadata: bool,
    /// Whether to honor `HTTP_PROXY` / `HTTPS_PROXY` / `ALL_PROXY` environment variables.
    /// Defaults to `false` (ignored).
    pub respect_proxy_env: bool,
    /// Maximum number of HTTP 3xx redirect hops to follow.
    pub max_redirects: usize,
}

impl Default for SsrfPolicy {
    fn default() -> Self {
        Self {
            allow_hosts: Vec::new(),
            deny_all_hosts: false,
            allow_loopback: None,
            allow_private_cidrs: false,
            allow_metadata: false,
            respect_proxy_env: false,
            max_redirects: 10,
        }
    }
}

/// Parse `--allow-loopback[=ports]` value into `Vec<u16>`.
/// An empty or whitespace-only string means all loopback ports are allowed (`vec![]`).
pub fn parse_allow_loopback_ports(raw: &str) -> Result<Vec<u16>, SsrfError> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Ok(Vec::new());
    }
    let mut ports = Vec::new();
    for part in trimmed.split(',') {
        let p = part
            .trim()
            .parse::<u16>()
            .map_err(|_| SsrfError::InvalidLoopbackPorts {
                value: raw.to_owned(),
            })?;
        if p == 0 {
            return Err(SsrfError::InvalidLoopbackPorts {
                value: raw.to_owned(),
            });
        }
        ports.push(p);
    }
    Ok(ports)
}

impl SsrfPolicy {
    /// Returns `true` when hostnames are restricted (`deny_all_hosts` or non-empty `allow_hosts`).
    #[must_use]
    pub fn has_host_restrictions(&self) -> bool {
        self.deny_all_hosts || !self.allow_hosts.is_empty()
    }

    /// Check whether `host` is permitted by `allow_hosts` and `deny_all_hosts`.
    pub fn validate_host(&self, host: &str) -> Result<(), SsrfError> {
        if is_host_allowed_by(host, &self.allow_hosts, self.deny_all_hosts) {
            Ok(())
        } else {
            Err(SsrfError::HostNotAllowed {
                host: host.to_owned(),
            })
        }
    }

    /// Canonicalize `ip` and validate it against the SSRF CIDR deny-list.
    /// Returns the pinned canonical [`SocketAddr`] if allowed.
    pub fn validate_ip(&self, ip: IpAddr, port: u16) -> Result<SocketAddr, SsrfError> {
        let canonical = canonicalize_ip(ip);
        if let Some(reason) = classify_blocked_ip(self, canonical, port) {
            return Err(SsrfError::BlockedIp {
                ip: canonical,
                port,
                reason,
            });
        }
        Ok(SocketAddr::new(canonical, port))
    }

    /// Validate both `host` (against `allow_hosts`) and `resolved_ip` (against canonical CIDR rules),
    /// returning the pinned [`SocketAddr`] to dial.
    pub fn validate_target(
        &self,
        host: &str,
        port: u16,
        resolved_ip: IpAddr,
    ) -> Result<SocketAddr, SsrfError> {
        self.validate_host(host)?;
        self.validate_ip(resolved_ip, port)
    }

    /// Validate a 3xx redirect `Location` header against `current_url`, enforcing `max_redirects`,
    /// `http`/`https` scheme, `allow_hosts`, and immediate CIDR validation if the target host is
    /// an IP literal.
    pub fn validate_redirect_url(
        &self,
        current_url: &Url,
        location: &str,
        hop: usize,
    ) -> Result<Url, SsrfError> {
        if hop > self.max_redirects {
            return Err(SsrfError::TooManyRedirects {
                max: self.max_redirects,
            });
        }

        let next_url =
            current_url
                .join(location)
                .map_err(|e| SsrfError::InvalidRedirectTarget {
                    location: location.to_owned(),
                    reason: e.to_string(),
                })?;

        self.validate_url_pre_dns(&next_url)?;
        Ok(next_url)
    }

    /// Validate a URL's scheme, host (`allow_hosts`), and IP literal (if present) prior to DNS.
    pub fn validate_url_pre_dns(&self, url: &Url) -> Result<(), SsrfError> {
        let scheme = url.scheme();
        if scheme != "http" && scheme != "https" {
            return Err(SsrfError::DisallowedScheme {
                scheme: scheme.to_owned(),
            });
        }

        let host = url.host_str().ok_or_else(|| SsrfError::MissingHost {
            url: url.to_string(),
        })?;
        self.validate_host(host)?;

        let port = url.port_or_known_default().unwrap_or(80);
        let stripped = host.trim_start_matches('[').trim_end_matches(']');
        if let Ok(ip) = stripped.parse::<IpAddr>() {
            self.validate_ip(ip, port)?;
        }

        Ok(())
    }

    /// Resolve an optional proxy URL using a caller-supplied environment lookup function.
    /// Returns `Ok(None)` when `respect_proxy_env` is `false` (the default).
    #[cfg(test)]
    pub(crate) fn proxy_for_scheme_with_env<F>(
        &self,
        target_scheme: &str,
        get_env: F,
    ) -> Result<Option<Url>, SsrfError>
    where
        F: Fn(&str) -> Option<String>,
    {
        if !self.respect_proxy_env {
            return Ok(None);
        }

        let candidates: &[&str] = if target_scheme.eq_ignore_ascii_case("https") {
            &["HTTPS_PROXY", "https_proxy", "ALL_PROXY", "all_proxy"]
        } else {
            &["HTTP_PROXY", "http_proxy", "ALL_PROXY", "all_proxy"]
        };

        for var in candidates {
            if let Some(raw) = get_env(var) {
                let trimmed = raw.trim();
                if trimmed.is_empty() {
                    continue;
                }
                let proxy_url = Url::parse(trimmed).map_err(|e| SsrfError::InvalidProxyUrl {
                    var: (*var).to_owned(),
                    reason: e.to_string(),
                })?;
                self.validate_url_pre_dns(&proxy_url)?;
                return Ok(Some(proxy_url));
            }
        }

        Ok(None)
    }
}

//! Canonical IPv4/IPv6 SSRF CIDR deny-list, granular opt-ins, proxy env handling,
//! and per-hop HTTP 3xx redirect target validation.

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::sync::LazyLock;

use ipnet::{Ipv4Net, Ipv6Net};
use thiserror::Error;
use url::Url;

static V4_UNSPECIFIED: LazyLock<Ipv4Net> =
    LazyLock::new(|| Ipv4Net::new(Ipv4Addr::new(0, 0, 0, 0), 8).expect("valid CIDR"));
static V4_LOOPBACK: LazyLock<Ipv4Net> =
    LazyLock::new(|| Ipv4Net::new(Ipv4Addr::new(127, 0, 0, 0), 8).expect("valid CIDR"));
static V4_LINK_LOCAL: LazyLock<Ipv4Net> =
    LazyLock::new(|| Ipv4Net::new(Ipv4Addr::new(169, 254, 0, 0), 16).expect("valid CIDR"));
static V4_RFC1918_10: LazyLock<Ipv4Net> =
    LazyLock::new(|| Ipv4Net::new(Ipv4Addr::new(10, 0, 0, 0), 8).expect("valid CIDR"));
static V4_RFC1918_172: LazyLock<Ipv4Net> =
    LazyLock::new(|| Ipv4Net::new(Ipv4Addr::new(172, 16, 0, 0), 12).expect("valid CIDR"));
static V4_RFC1918_192: LazyLock<Ipv4Net> =
    LazyLock::new(|| Ipv4Net::new(Ipv4Addr::new(192, 168, 0, 0), 16).expect("valid CIDR"));
static V4_CGNAT: LazyLock<Ipv4Net> =
    LazyLock::new(|| Ipv4Net::new(Ipv4Addr::new(100, 64, 0, 0), 10).expect("valid CIDR"));
static V4_MULTICAST: LazyLock<Ipv4Net> =
    LazyLock::new(|| Ipv4Net::new(Ipv4Addr::new(224, 0, 0, 0), 4).expect("valid CIDR"));
static V4_BROADCAST: LazyLock<Ipv4Net> =
    LazyLock::new(|| Ipv4Net::new(Ipv4Addr::new(255, 255, 255, 255), 32).expect("valid CIDR"));

static V6_UNSPECIFIED: LazyLock<Ipv6Net> =
    LazyLock::new(|| Ipv6Net::new(Ipv6Addr::UNSPECIFIED, 128).expect("valid CIDR"));
static V6_LOOPBACK: LazyLock<Ipv6Net> =
    LazyLock::new(|| Ipv6Net::new(Ipv6Addr::LOCALHOST, 128).expect("valid CIDR"));
static V6_LINK_LOCAL: LazyLock<Ipv6Net> = LazyLock::new(|| {
    Ipv6Net::new(Ipv6Addr::new(0xfe80, 0, 0, 0, 0, 0, 0, 0), 10).expect("valid CIDR")
});
static V6_ULA: LazyLock<Ipv6Net> = LazyLock::new(|| {
    Ipv6Net::new(Ipv6Addr::new(0xfc00, 0, 0, 0, 0, 0, 0, 0), 7).expect("valid CIDR")
});
static V6_MULTICAST: LazyLock<Ipv6Net> = LazyLock::new(|| {
    Ipv6Net::new(Ipv6Addr::new(0xff00, 0, 0, 0, 0, 0, 0, 0), 8).expect("valid CIDR")
});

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

/// Canonicalize an [`IpAddr`] via `IpAddr::to_canonical()`, unwrapping IPv4-mapped IPv6
/// (`::ffff:0:0/96`) into its underlying IPv4 address.
pub fn canonicalize_ip(ip: IpAddr) -> IpAddr {
    ip.to_canonical()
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

/// Check whether `host` is allowed by `(allow_hosts, deny_all_hosts)`.
///
/// Empty/whitespace hosts and `deny_all_hosts == true` always return `false`.
/// When `deny_all_hosts` is `false` and `allow_hosts` is empty, any non-empty host is allowed.
pub(crate) fn is_host_allowed_by(host: &str, allow_hosts: &[String], deny_all_hosts: bool) -> bool {
    let norm_host = normalize_host(host);
    if norm_host.is_empty() || deny_all_hosts {
        return false;
    }
    if allow_hosts.is_empty() {
        return true;
    }
    allow_hosts
        .iter()
        .any(|pattern| host_matches_pattern(&norm_host, &normalize_host(pattern)))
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
        if let Some(reason) = self.classify_blocked_ip(canonical, port) {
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

    /// Resolve an optional proxy URL from process environment variables.
    /// Returns `Ok(None)` when `respect_proxy_env` is `false` (the default).
    pub fn proxy_for_scheme(&self, target_scheme: &str) -> Result<Option<Url>, SsrfError> {
        self.proxy_for_scheme_with_env(target_scheme, |k| std::env::var(k).ok())
    }

    /// Resolve an optional proxy URL using a caller-supplied environment lookup function.
    /// Returns `Ok(None)` when `respect_proxy_env` is `false` (the default).
    pub fn proxy_for_scheme_with_env<F>(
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

    fn classify_blocked_ip(&self, canonical: IpAddr, port: u16) -> Option<SsrfBlockReason> {
        match canonical {
            IpAddr::V4(v4) => self.classify_v4(v4, port),
            IpAddr::V6(v6) => self.classify_v6(v6, port),
        }
    }

    fn classify_v4(&self, ip: Ipv4Addr, port: u16) -> Option<SsrfBlockReason> {
        if V4_UNSPECIFIED.contains(&ip) {
            return Some(SsrfBlockReason::Unspecified);
        }
        if V4_LOOPBACK.contains(&ip) {
            return self.check_loopback_port(port);
        }
        if V4_LINK_LOCAL.contains(&ip) {
            return (!self.allow_metadata).then_some(SsrfBlockReason::MetadataLinkLocal);
        }
        if V4_RFC1918_10.contains(&ip)
            || V4_RFC1918_172.contains(&ip)
            || V4_RFC1918_192.contains(&ip)
        {
            return (!self.allow_private_cidrs).then_some(SsrfBlockReason::PrivateCidr);
        }
        if V4_CGNAT.contains(&ip) {
            return (!self.allow_private_cidrs).then_some(SsrfBlockReason::Cgnat);
        }
        if V4_BROADCAST.contains(&ip) {
            return Some(SsrfBlockReason::Broadcast);
        }
        if V4_MULTICAST.contains(&ip) {
            return Some(SsrfBlockReason::Multicast);
        }
        None
    }

    fn classify_v6(&self, ip: Ipv6Addr, port: u16) -> Option<SsrfBlockReason> {
        if V6_UNSPECIFIED.contains(&ip) {
            return Some(SsrfBlockReason::Unspecified);
        }
        if V6_LOOPBACK.contains(&ip) {
            return self.check_loopback_port(port);
        }
        if V6_LINK_LOCAL.contains(&ip) {
            return (!self.allow_metadata).then_some(SsrfBlockReason::MetadataLinkLocal);
        }
        if V6_ULA.contains(&ip) {
            return (!self.allow_private_cidrs).then_some(SsrfBlockReason::PrivateCidr);
        }
        if V6_MULTICAST.contains(&ip) {
            return Some(SsrfBlockReason::Multicast);
        }
        let segs = ip.segments();
        // Well-known NAT64 prefix 64:ff9b::/96 (RFC 6052).
        if segs[0] == 0x0064 && segs[1] == 0xff9b && segs[2..6] == [0, 0, 0, 0] {
            return self.classify_v4(embedded_ipv4_from_last_32(segs), port);
        }
        // Local-use NAT64 prefix 64:ff9b:1::/48 (RFC 8215).
        if segs[0] == 0x0064 && segs[1] == 0xff9b && segs[2] == 0x0001 {
            if segs[3..6] == [0, 0, 0]
                && segs[6] != 0
                && let Some(reason) = self.classify_v4(embedded_ipv4_from_last_32(segs), port)
            {
                return Some(reason);
            }
            return (!self.allow_private_cidrs).then_some(SsrfBlockReason::PrivateCidr);
        }
        // Deprecated IPv4-compatible IPv6 ::/96 (excluding :: and ::1 handled above).
        if segs[0..6] == [0, 0, 0, 0, 0, 0] {
            return self.classify_v4(embedded_ipv4_from_last_32(segs), port);
        }
        // RFC 2765 / SIIT IPv4-translated ::ffff:0:0:0/96.
        if segs[0..4] == [0, 0, 0, 0] && segs[4] == 0xffff && segs[5] == 0 {
            return self.classify_v4(embedded_ipv4_from_last_32(segs), port);
        }
        // RFC 3056 6to4 2002::/16 (embedded IPv4 in segs[1..3]).
        if segs[0] == 0x2002 {
            return self.classify_v4(embedded_ipv4_from_pair(segs[1], segs[2]), port);
        }
        // RFC 4380 Teredo 2001:0000::/32 (server IPv4 in segs[2..4], inverted client IPv4 in segs[6..8]).
        if segs[0] == 0x2001 && segs[1] == 0 {
            if let Some(reason) = self.classify_v4(embedded_ipv4_from_pair(segs[2], segs[3]), port)
            {
                return Some(reason);
            }
            return self.classify_v4(embedded_ipv4_from_pair(!segs[6], !segs[7]), port);
        }
        None
    }

    fn check_loopback_port(&self, port: u16) -> Option<SsrfBlockReason> {
        match &self.allow_loopback {
            None => Some(SsrfBlockReason::Loopback),
            Some(ports) if ports.is_empty() => None,
            Some(ports) if ports.contains(&port) => None,
            Some(_) => Some(SsrfBlockReason::LoopbackPortNotAllowed),
        }
    }
}

fn embedded_ipv4_from_pair(hi: u16, lo: u16) -> Ipv4Addr {
    Ipv4Addr::new((hi >> 8) as u8, hi as u8, (lo >> 8) as u8, lo as u8)
}

fn embedded_ipv4_from_last_32(segs: [u16; 8]) -> Ipv4Addr {
    embedded_ipv4_from_pair(segs[6], segs[7])
}

pub(crate) fn normalize_host(host: &str) -> String {
    host.trim()
        .trim_start_matches('[')
        .trim_end_matches(']')
        .to_ascii_lowercase()
}

pub(crate) fn host_matches_pattern(host: &str, pattern: &str) -> bool {
    if pattern.is_empty() {
        return false;
    }
    if let Some(suffix) = pattern.strip_prefix("*.") {
        !suffix.is_empty()
            && host.len() > suffix.len() + 1
            && host.ends_with(suffix)
            && host.as_bytes()[host.len() - suffix.len() - 1] == b'.'
    } else {
        host == pattern
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn default_policy_blocks_loopback_metadata_and_ipv4_mapped_v6() {
        let policy = SsrfPolicy::default();

        // AC1: ::ffff:169.254.169.254 and 127.0.0.1 blocked before dialing
        let mapped_meta: IpAddr = "::ffff:169.254.169.254".parse().unwrap();
        let err = policy.validate_ip(mapped_meta, 80).unwrap_err();
        assert_eq!(
            err,
            SsrfError::BlockedIp {
                ip: "169.254.169.254".parse().unwrap(),
                port: 80,
                reason: SsrfBlockReason::MetadataLinkLocal,
            }
        );

        let loopback_v4: IpAddr = "127.0.0.1".parse().unwrap();
        let err = policy.validate_ip(loopback_v4, 8080).unwrap_err();
        assert!(matches!(
            err,
            SsrfError::BlockedIp {
                reason: SsrfBlockReason::Loopback,
                ..
            }
        ));

        let loopback_v6: IpAddr = "::1".parse().unwrap();
        assert!(matches!(
            policy.validate_ip(loopback_v6, 8080).unwrap_err(),
            SsrfError::BlockedIp {
                reason: SsrfBlockReason::Loopback,
                ..
            }
        ));

        let mapped_loopback: IpAddr = "::ffff:127.0.0.42".parse().unwrap();
        let err = policy.validate_ip(mapped_loopback, 80).unwrap_err();
        assert_eq!(
            err,
            SsrfError::BlockedIp {
                ip: "127.0.0.42".parse().unwrap(),
                port: 80,
                reason: SsrfBlockReason::Loopback,
            }
        );
    }

    #[test]
    fn allow_private_cidrs_never_implies_allow_metadata() {
        // AC2: --allow-private-cidrs without --allow-metadata still denies 169.254.169.254
        let policy = SsrfPolicy {
            allow_private_cidrs: true,
            allow_metadata: false,
            ..Default::default()
        };

        // Private RFC1918, ULA, and CGNAT are allowed
        assert!(policy.validate_ip("10.1.2.3".parse().unwrap(), 80).is_ok());
        assert!(
            policy
                .validate_ip("172.16.5.4".parse().unwrap(), 80)
                .is_ok()
        );
        assert!(
            policy
                .validate_ip("192.168.1.10".parse().unwrap(), 80)
                .is_ok()
        );
        assert!(
            policy
                .validate_ip("100.64.0.1".parse().unwrap(), 80)
                .is_ok()
        );
        assert!(
            policy
                .validate_ip("fd12:3456::1".parse().unwrap(), 80)
                .is_ok()
        );
        assert!(
            policy
                .validate_ip("::ffff:10.0.0.1".parse().unwrap(), 80)
                .is_ok()
        );

        // Metadata / link-local remains denied
        assert_eq!(
            policy
                .validate_ip("169.254.169.254".parse().unwrap(), 80)
                .unwrap_err(),
            SsrfError::BlockedIp {
                ip: "169.254.169.254".parse().unwrap(),
                port: 80,
                reason: SsrfBlockReason::MetadataLinkLocal,
            }
        );
        assert_eq!(
            policy
                .validate_ip("fe80::1".parse().unwrap(), 80)
                .unwrap_err(),
            SsrfError::BlockedIp {
                ip: "fe80::1".parse().unwrap(),
                port: 80,
                reason: SsrfBlockReason::MetadataLinkLocal,
            }
        );
        assert_eq!(
            policy
                .validate_ip("::ffff:169.254.169.254".parse().unwrap(), 80)
                .unwrap_err(),
            SsrfError::BlockedIp {
                ip: "169.254.169.254".parse().unwrap(),
                port: 80,
                reason: SsrfBlockReason::MetadataLinkLocal,
            }
        );
    }

    #[test]
    fn allow_metadata_opt_in_permits_link_local() {
        let policy = SsrfPolicy {
            allow_metadata: true,
            ..Default::default()
        };
        let pinned = policy
            .validate_ip("::ffff:169.254.169.254".parse().unwrap(), 80)
            .unwrap();
        assert_eq!(pinned, "169.254.169.254:80".parse::<SocketAddr>().unwrap());
        assert!(policy.validate_ip("fe80::1".parse().unwrap(), 80).is_ok());
    }

    #[test]
    fn blocks_rfc1918_cgnat_ula_unspecified_multicast_broadcast_by_default() {
        let policy = SsrfPolicy::default();
        let blocked_cases = [
            ("10.0.0.1", SsrfBlockReason::PrivateCidr),
            ("172.16.0.1", SsrfBlockReason::PrivateCidr),
            ("172.31.255.254", SsrfBlockReason::PrivateCidr),
            ("192.168.0.1", SsrfBlockReason::PrivateCidr),
            ("100.64.0.1", SsrfBlockReason::Cgnat),
            ("100.127.255.254", SsrfBlockReason::Cgnat),
            ("fc00::1", SsrfBlockReason::PrivateCidr),
            ("fdff::1", SsrfBlockReason::PrivateCidr),
            ("0.0.0.0", SsrfBlockReason::Unspecified),
            ("0.1.2.3", SsrfBlockReason::Unspecified),
            ("::", SsrfBlockReason::Unspecified),
            ("224.0.0.1", SsrfBlockReason::Multicast),
            ("ff02::1", SsrfBlockReason::Multicast),
            ("255.255.255.255", SsrfBlockReason::Broadcast),
        ];

        for (ip_str, expected_reason) in blocked_cases {
            let ip: IpAddr = ip_str.parse().unwrap();
            let err = policy.validate_ip(ip, 443).unwrap_err();
            match err {
                SsrfError::BlockedIp { reason, .. } => assert_eq!(
                    reason, expected_reason,
                    "unexpected block reason for {ip_str}"
                ),
                other => panic!("expected BlockedIp for {ip_str}, got {other:?}"),
            }
        }
    }

    #[test]
    fn allows_public_ipv4_and_ipv6_and_canonicalizes_mapped_public() {
        let policy = SsrfPolicy::default();

        let v4 = policy
            .validate_ip("93.184.216.34".parse().unwrap(), 443)
            .unwrap();
        assert_eq!(v4, "93.184.216.34:443".parse::<SocketAddr>().unwrap());

        let v6 = policy
            .validate_ip("2606:2800:220:1:248:1893:25c8:1946".parse().unwrap(), 443)
            .unwrap();
        assert_eq!(v6.port(), 443);

        let mapped_public = policy
            .validate_ip("::ffff:93.184.216.34".parse().unwrap(), 80)
            .unwrap();
        assert_eq!(
            mapped_public,
            "93.184.216.34:80".parse::<SocketAddr>().unwrap()
        );
    }

    #[test]
    fn allow_loopback_port_filtering() {
        let any_port = SsrfPolicy {
            allow_loopback: Some(parse_allow_loopback_ports("").unwrap()),
            ..Default::default()
        };
        assert!(
            any_port
                .validate_ip("127.0.0.1".parse().unwrap(), 8080)
                .is_ok()
        );
        assert!(any_port.validate_ip("::1".parse().unwrap(), 9090).is_ok());

        let specific_ports = SsrfPolicy {
            allow_loopback: Some(parse_allow_loopback_ports("8080, 8443").unwrap()),
            ..Default::default()
        };
        assert!(
            specific_ports
                .validate_ip("127.0.0.1".parse().unwrap(), 8080)
                .is_ok()
        );
        assert!(
            specific_ports
                .validate_ip("::1".parse().unwrap(), 8443)
                .is_ok()
        );
        assert_eq!(
            specific_ports
                .validate_ip("127.0.0.1".parse().unwrap(), 9000)
                .unwrap_err(),
            SsrfError::BlockedIp {
                ip: "127.0.0.1".parse().unwrap(),
                port: 9000,
                reason: SsrfBlockReason::LoopbackPortNotAllowed,
            }
        );

        assert!(parse_allow_loopback_ports("abc").is_err());
        assert!(parse_allow_loopback_ports("0").is_err());
    }

    #[test]
    fn allow_hosts_and_redirect_validation() {
        let policy = SsrfPolicy {
            allow_hosts: vec![
                "api.example.com".to_owned(),
                "*.staging.example.com".to_owned(),
            ],
            max_redirects: 3,
            ..Default::default()
        };

        let cur = Url::parse("https://api.example.com/start").unwrap();

        // Allowed wildcard subdomain
        let next = policy
            .validate_redirect_url(&cur, "https://v2.staging.example.com/next", 1)
            .unwrap();
        assert_eq!(next.as_str(), "https://v2.staging.example.com/next");

        // Relative redirect stays on api.example.com
        let rel = policy.validate_redirect_url(&cur, "/relative", 1).unwrap();
        assert_eq!(rel.as_str(), "https://api.example.com/relative");

        // Disallowed host
        assert!(matches!(
            policy.validate_redirect_url(&cur, "https://evil.example.org/steal", 1),
            Err(SsrfError::HostNotAllowed { .. })
        ));

        // Disallowed scheme
        assert!(matches!(
            policy.validate_redirect_url(&cur, "file:///etc/passwd", 1),
            Err(SsrfError::DisallowedScheme { .. })
        ));

        // Metadata IP literal redirect rejected
        let open_hosts = SsrfPolicy {
            max_redirects: 3,
            ..Default::default()
        };
        assert!(matches!(
            open_hosts.validate_redirect_url(&cur, "http://169.254.169.254/latest", 1),
            Err(SsrfError::BlockedIp {
                reason: SsrfBlockReason::MetadataLinkLocal,
                ..
            })
        ));

        // Max redirects enforced
        assert_eq!(
            policy.validate_redirect_url(&cur, "/hop4", 4).unwrap_err(),
            SsrfError::TooManyRedirects { max: 3 }
        );
    }

    #[test]
    fn proxy_env_ignored_by_default_and_cidr_checked_when_enabled() {
        let fake_env = |k: &str| match k {
            "HTTP_PROXY" => Some("http://169.254.169.254:3128".to_owned()),
            "HTTPS_PROXY" => Some("https://proxy.example.com:8443".to_owned()),
            _ => None,
        };

        // Default: respect_proxy_env == false -> ignored
        let default_policy = SsrfPolicy::default();
        assert_eq!(
            default_policy
                .proxy_for_scheme_with_env("http", fake_env)
                .unwrap(),
            None
        );
        assert_eq!(
            default_policy
                .proxy_for_scheme_with_env("https", fake_env)
                .unwrap(),
            None
        );

        // Opted in: respect_proxy_env == true -> CIDR-checked
        let opt_in_policy = SsrfPolicy {
            respect_proxy_env: true,
            ..Default::default()
        };
        assert!(matches!(
            opt_in_policy.proxy_for_scheme_with_env("http", fake_env),
            Err(SsrfError::BlockedIp {
                reason: SsrfBlockReason::MetadataLinkLocal,
                ..
            })
        ));
        let https_proxy = opt_in_policy
            .proxy_for_scheme_with_env("https", fake_env)
            .unwrap()
            .unwrap();
        assert_eq!(https_proxy.as_str(), "https://proxy.example.com:8443/");
    }

    #[test]
    fn blocks_nat64_local_nat64_and_ipv4_compatible_v6() {
        let policy = SsrfPolicy::default();
        let blocked = [
            (
                "64:ff9b::169.254.169.254",
                SsrfBlockReason::MetadataLinkLocal,
            ),
            ("64:ff9b::127.0.0.1", SsrfBlockReason::Loopback),
            ("64:ff9b::10.0.0.1", SsrfBlockReason::PrivateCidr),
            ("64:ff9b::100.64.0.1", SsrfBlockReason::Cgnat),
            ("64:ff9b::0.0.0.0", SsrfBlockReason::Unspecified),
            ("64:ff9b::255.255.255.255", SsrfBlockReason::Broadcast),
            ("64:ff9b::224.0.0.1", SsrfBlockReason::Multicast),
            ("64:ff9b:1::1", SsrfBlockReason::PrivateCidr),
            ("64:ff9b:1::127.0.0.1", SsrfBlockReason::Loopback),
            (
                "64:ff9b:1::169.254.169.254",
                SsrfBlockReason::MetadataLinkLocal,
            ),
            ("::127.0.0.1", SsrfBlockReason::Loopback),
            ("::169.254.169.254", SsrfBlockReason::MetadataLinkLocal),
            ("::10.0.0.1", SsrfBlockReason::PrivateCidr),
            ("::100.64.0.1", SsrfBlockReason::Cgnat),
        ];
        for (ip_str, expected) in blocked {
            let ip: IpAddr = ip_str.parse().unwrap();
            assert_eq!(
                policy.validate_ip(ip, 80).unwrap_err(),
                SsrfError::BlockedIp {
                    ip,
                    port: 80,
                    reason: expected,
                },
                "unexpected result for {ip_str}"
            );
        }

        // Public NAT64 remains allowed under default policy.
        assert!(
            policy
                .validate_ip("64:ff9b::93.184.216.34".parse().unwrap(), 443)
                .is_ok()
        );

        // allow_private_cidrs still blocks embedded metadata and loopback.
        let private_only = SsrfPolicy {
            allow_private_cidrs: true,
            ..Default::default()
        };
        assert!(
            private_only
                .validate_ip("64:ff9b:1::1".parse().unwrap(), 80)
                .is_ok()
        );
        assert!(matches!(
            private_only.validate_ip("64:ff9b::169.254.169.254".parse().unwrap(), 80),
            Err(SsrfError::BlockedIp {
                reason: SsrfBlockReason::MetadataLinkLocal,
                ..
            })
        ));
        assert!(matches!(
            private_only.validate_ip("64:ff9b:1::169.254.169.254".parse().unwrap(), 80),
            Err(SsrfError::BlockedIp {
                reason: SsrfBlockReason::MetadataLinkLocal,
                ..
            })
        ));
        assert!(matches!(
            private_only.validate_ip("::127.0.0.1".parse().unwrap(), 80),
            Err(SsrfError::BlockedIp {
                reason: SsrfBlockReason::Loopback,
                ..
            })
        ));
    }

    #[test]
    fn blocks_rfc2765_6to4_and_teredo_embedded_ipv4() {
        let policy = SsrfPolicy::default();
        let blocked = [
            // RFC 2765 / SIIT IPv4-translated ::ffff:0:0:0/96
            (
                "::ffff:0:169.254.169.254",
                SsrfBlockReason::MetadataLinkLocal,
            ),
            ("::ffff:0:127.0.0.1", SsrfBlockReason::Loopback),
            ("::ffff:0:10.0.0.1", SsrfBlockReason::PrivateCidr),
            ("::ffff:0:100.64.0.1", SsrfBlockReason::Cgnat),
            // RFC 3056 6to4 2002::/16
            ("2002:a9fe:a9fe::1", SsrfBlockReason::MetadataLinkLocal),
            ("2002:7f00:0001::1", SsrfBlockReason::Loopback),
            ("2002:0a00:0001::1", SsrfBlockReason::PrivateCidr),
            ("2002:6440:0001::1", SsrfBlockReason::Cgnat),
            // RFC 4380 Teredo 2001:0000::/32 (client 169.254.169.254 inverted = 5601:5601)
            (
                "2001:0:4136:e378:8000:63bf:5601:5601",
                SsrfBlockReason::MetadataLinkLocal,
            ),
            // Teredo server 127.0.0.1
            ("2001:0:7f00:1::", SsrfBlockReason::Loopback),
            // Teredo private server 10.0.0.1 with public client (93.184.216.34 inverted = a247:27dd)
            (
                "2001:0:0a00:1:8000:63bf:a247:27dd",
                SsrfBlockReason::PrivateCidr,
            ),
        ];

        for (ip_str, expected) in blocked {
            let ip: IpAddr = ip_str.parse().unwrap();
            assert_eq!(
                policy.validate_ip(ip, 80).unwrap_err(),
                SsrfError::BlockedIp {
                    ip,
                    port: 80,
                    reason: expected,
                },
                "unexpected result for {ip_str}"
            );
        }

        // Pre-DNS URL validation also rejects bracketed literals (e.g. telemetry collectors).
        for url_str in [
            "http://[::ffff:0:169.254.169.254]/",
            "http://[2002:a9fe:a9fe::1]/",
            "http://[2001:0:4136:e378:8000:63bf:5601:5601]/",
        ] {
            let url = Url::parse(url_str).unwrap();
            assert!(
                matches!(
                    policy.validate_url_pre_dns(&url),
                    Err(SsrfError::BlockedIp {
                        reason: SsrfBlockReason::MetadataLinkLocal,
                        ..
                    })
                ),
                "expected MetadataLinkLocal block for {url_str}"
            );
        }

        // Public embedded IPv4 notations remain allowed under default policy.
        for public_ip in [
            "::ffff:0:93.184.216.34",
            "2002:5db8:d822::1",
            "2001:0:4136:e378:8000:63bf:a247:27dd",
        ] {
            assert!(
                policy.validate_ip(public_ip.parse().unwrap(), 443).is_ok(),
                "expected public embedded IPv4 {public_ip} to be allowed"
            );
        }

        // allow_private_cidrs permits RFC1918 embedded addresses but still blocks metadata & loopback.
        let private_only = SsrfPolicy {
            allow_private_cidrs: true,
            ..Default::default()
        };
        assert!(
            private_only
                .validate_ip("::ffff:0:10.0.0.1".parse().unwrap(), 80)
                .is_ok()
        );
        assert!(
            private_only
                .validate_ip("2002:0a00:0001::1".parse().unwrap(), 80)
                .is_ok()
        );
        assert!(
            private_only
                .validate_ip("2001:0:0a00:1:8000:63bf:a247:27dd".parse().unwrap(), 80)
                .is_ok()
        );
        for (ip_str, expected) in [
            (
                "::ffff:0:169.254.169.254",
                SsrfBlockReason::MetadataLinkLocal,
            ),
            ("::ffff:0:127.0.0.1", SsrfBlockReason::Loopback),
            ("2002:a9fe:a9fe::1", SsrfBlockReason::MetadataLinkLocal),
            ("2002:7f00:0001::1", SsrfBlockReason::Loopback),
            (
                "2001:0:4136:e378:8000:63bf:5601:5601",
                SsrfBlockReason::MetadataLinkLocal,
            ),
            ("2001:0:7f00:1::", SsrfBlockReason::Loopback),
        ] {
            assert!(
                matches!(
                    private_only.validate_ip(ip_str.parse().unwrap(), 80),
                    Err(SsrfError::BlockedIp { reason, .. }) if reason == expected
                ),
                "allow_private_cidrs must still block {ip_str}"
            );
        }
    }

    #[test]
    fn deny_all_hosts_fails_closed_even_when_allow_hosts_is_empty() {
        let unrestricted = SsrfPolicy::default();
        assert!(!unrestricted.has_host_restrictions());
        assert!(unrestricted.validate_host("api.example.com").is_ok());
        assert!(matches!(
            unrestricted.validate_host("   "),
            Err(SsrfError::HostNotAllowed { .. })
        ));

        let deny_all = SsrfPolicy {
            deny_all_hosts: true,
            ..Default::default()
        };
        assert!(deny_all.has_host_restrictions());
        assert!(matches!(
            deny_all.validate_host("api.example.com"),
            Err(SsrfError::HostNotAllowed { .. })
        ));
        let url = Url::parse("https://api.example.com/v1").unwrap();
        assert!(matches!(
            deny_all.validate_url_pre_dns(&url),
            Err(SsrfError::HostNotAllowed { .. })
        ));
        assert!(matches!(
            deny_all.validate_redirect_url(&url, "https://api.example.com/v2", 1),
            Err(SsrfError::HostNotAllowed { .. })
        ));

        // Even if allow_hosts is populated, deny_all_hosts still denies.
        let deny_all_with_list = SsrfPolicy {
            allow_hosts: vec!["api.example.com".to_owned()],
            deny_all_hosts: true,
            ..Default::default()
        };
        assert!(deny_all_with_list.has_host_restrictions());
        assert!(matches!(
            deny_all_with_list.validate_host("api.example.com"),
            Err(SsrfError::HostNotAllowed { .. })
        ));

        // Bracketed IPv6 literal hostnames normalize identically.
        let v6_policy = SsrfPolicy {
            allow_hosts: vec!["[2001:DB8::1]".to_owned()],
            ..Default::default()
        };
        assert!(v6_policy.has_host_restrictions());
        assert!(v6_policy.validate_host("2001:db8::1").is_ok());
        assert!(v6_policy.validate_host("[2001:db8::1]").is_ok());
    }
}

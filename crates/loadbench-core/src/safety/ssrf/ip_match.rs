//! Canonical IPv4/IPv6 CIDR tables, embedded-IPv4 matching, and host pattern checks.

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::sync::LazyLock;

use ipnet::{Ipv4Net, Ipv6Net};

use super::policy::{SsrfBlockReason, SsrfPolicy};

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

/// Canonicalize an [`IpAddr`] via `IpAddr::to_canonical()`, unwrapping IPv4-mapped IPv6
/// (`::ffff:0:0/96`) into its underlying IPv4 address.
pub fn canonicalize_ip(ip: IpAddr) -> IpAddr {
    ip.to_canonical()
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

pub(super) fn classify_blocked_ip(
    policy: &SsrfPolicy,
    canonical: IpAddr,
    port: u16,
) -> Option<SsrfBlockReason> {
    match canonical {
        IpAddr::V4(v4) => classify_v4(policy, v4, port),
        IpAddr::V6(v6) => classify_v6(policy, v6, port),
    }
}

fn classify_v4(policy: &SsrfPolicy, ip: Ipv4Addr, port: u16) -> Option<SsrfBlockReason> {
    if V4_UNSPECIFIED.contains(&ip) {
        return Some(SsrfBlockReason::Unspecified);
    }
    if V4_LOOPBACK.contains(&ip) {
        return check_loopback_port(policy, port);
    }
    if V4_LINK_LOCAL.contains(&ip) {
        return (!policy.allow_metadata).then_some(SsrfBlockReason::MetadataLinkLocal);
    }
    if V4_RFC1918_10.contains(&ip) || V4_RFC1918_172.contains(&ip) || V4_RFC1918_192.contains(&ip) {
        return (!policy.allow_private_cidrs).then_some(SsrfBlockReason::PrivateCidr);
    }
    if V4_CGNAT.contains(&ip) {
        return (!policy.allow_private_cidrs).then_some(SsrfBlockReason::Cgnat);
    }
    if V4_BROADCAST.contains(&ip) {
        return Some(SsrfBlockReason::Broadcast);
    }
    if V4_MULTICAST.contains(&ip) {
        return Some(SsrfBlockReason::Multicast);
    }
    None
}

fn classify_v6(policy: &SsrfPolicy, ip: Ipv6Addr, port: u16) -> Option<SsrfBlockReason> {
    if V6_UNSPECIFIED.contains(&ip) {
        return Some(SsrfBlockReason::Unspecified);
    }
    if V6_LOOPBACK.contains(&ip) {
        return check_loopback_port(policy, port);
    }
    if V6_LINK_LOCAL.contains(&ip) {
        return (!policy.allow_metadata).then_some(SsrfBlockReason::MetadataLinkLocal);
    }
    if V6_ULA.contains(&ip) {
        return (!policy.allow_private_cidrs).then_some(SsrfBlockReason::PrivateCidr);
    }
    if V6_MULTICAST.contains(&ip) {
        return Some(SsrfBlockReason::Multicast);
    }
    let segs = ip.segments();
    // Well-known NAT64 prefix 64:ff9b::/96 (RFC 6052).
    if segs[0] == 0x0064 && segs[1] == 0xff9b && segs[2..6] == [0, 0, 0, 0] {
        return classify_v4(policy, embedded_ipv4_from_last_32(segs), port);
    }
    // Local-use NAT64 prefix 64:ff9b:1::/48 (RFC 8215). Check the /96 embedded IPv4
    // unconditionally, plus RFC 6052 section 2.2 /48, /56, and /64 embeddings when the `u`
    // octet (`segs[4] >> 8`) is 0 and the candidate's leading octet is non-zero (so legitimate
    // /96 private addresses like 64:ff9b:1::10.0.0.1 do not decode as 0.0.0.0).
    if segs[0] == 0x0064 && segs[1] == 0xff9b && segs[2] == 0x0001 {
        if let Some(reason) = classify_v4(policy, embedded_ipv4_from_last_32(segs), port) {
            return Some(reason);
        }
        if (segs[4] >> 8) == 0 {
            let candidates = [
                Ipv4Addr::new(
                    (segs[3] >> 8) as u8,
                    segs[3] as u8,
                    segs[4] as u8,
                    (segs[5] >> 8) as u8,
                ),
                Ipv4Addr::new(
                    segs[3] as u8,
                    segs[4] as u8,
                    (segs[5] >> 8) as u8,
                    segs[5] as u8,
                ),
                Ipv4Addr::new(
                    segs[4] as u8,
                    (segs[5] >> 8) as u8,
                    segs[5] as u8,
                    (segs[6] >> 8) as u8,
                ),
            ];
            for candidate in candidates {
                if candidate.octets()[0] != 0
                    && let Some(reason) = classify_v4(policy, candidate, port)
                {
                    return Some(reason);
                }
            }
        }
        return (!policy.allow_private_cidrs).then_some(SsrfBlockReason::PrivateCidr);
    }
    // Deprecated IPv4-compatible IPv6 ::/96 (excluding :: and ::1 handled above).
    if segs[0..6] == [0, 0, 0, 0, 0, 0] {
        return classify_v4(policy, embedded_ipv4_from_last_32(segs), port);
    }
    // RFC 2765 / SIIT IPv4-translated ::ffff:0:0:0/96.
    if segs[0..4] == [0, 0, 0, 0] && segs[4] == 0xffff && segs[5] == 0 {
        return classify_v4(policy, embedded_ipv4_from_last_32(segs), port);
    }
    // RFC 3056 6to4 2002::/16 (embedded IPv4 in segs[1..3]).
    if segs[0] == 0x2002 {
        return classify_v4(policy, embedded_ipv4_from_pair(segs[1], segs[2]), port);
    }
    // RFC 4380 Teredo 2001:0000::/32 (server IPv4 in segs[2..4], inverted client IPv4 in segs[6..8]).
    if segs[0] == 0x2001 && segs[1] == 0 {
        if let Some(reason) = classify_v4(policy, embedded_ipv4_from_pair(segs[2], segs[3]), port) {
            return Some(reason);
        }
        return classify_v4(policy, embedded_ipv4_from_pair(!segs[6], !segs[7]), port);
    }
    None
}

fn check_loopback_port(policy: &SsrfPolicy, port: u16) -> Option<SsrfBlockReason> {
    match &policy.allow_loopback {
        None => Some(SsrfBlockReason::Loopback),
        Some(ports) if ports.is_empty() => None,
        Some(ports) if ports.contains(&port) => None,
        Some(_) => Some(SsrfBlockReason::LoopbackPortNotAllowed),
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

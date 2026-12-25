//! Loopback host and URL classification with fail-closed defaults.

use std::net::IpAddr;

use crate::safety::canonicalize_ip;

/// Options controlling loopback classification.
///
/// [`Default`] is fail-closed: subdomains of `.localhost`, trailing dots, and IPv4-mapped IPv6
/// loopback addresses (`[::ffff:127.0.0.1]`) are all rejected unless explicitly enabled.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct LoopbackOptions {
    pub allow_localhost_subdomains: bool,
    pub allow_trailing_dot: bool,
    pub allow_ipv4_mapped: bool,
}

/// Return `true` when `host` is considered loopback under `opts`.
///
/// At most one trailing `.` is stripped when `opts.allow_trailing_dot` is `true`, so double
/// trailing dots (`localhost..`) never match.
// allow-public-api: consumed by #478-#480 migrations
#[must_use]
pub fn is_loopback_host(host: &url::Host<String>, opts: LoopbackOptions) -> bool {
    match host {
        url::Host::Domain(domain) => {
            let trimmed = if opts.allow_trailing_dot {
                domain.strip_suffix('.').unwrap_or(domain)
            } else {
                domain.as_str()
            };
            if trimmed.eq_ignore_ascii_case("localhost") {
                return true;
            }
            if opts.allow_localhost_subdomains {
                let lower = trimmed.to_ascii_lowercase();
                if let Some(prefix) = lower.strip_suffix(".localhost") {
                    return !prefix.is_empty() && !prefix.ends_with('.');
                }
            }
            false
        }
        url::Host::Ipv4(ip) => ip.is_loopback(),
        url::Host::Ipv6(ip) => {
            if opts.allow_ipv4_mapped {
                canonicalize_ip(IpAddr::V6(*ip)).is_loopback()
            } else {
                ip.is_loopback()
            }
        }
    }
}

/// Return `true` when `url` parses cleanly and its host is loopback under `opts`.
///
/// Fails closed (`false`) before URL parsing if `url` contains `{...}` or `${...}` template
/// syntax (because `{` and `}` are permitted in WHATWG hostnames).
// allow-public-api: consumed by #478-#480 migrations
#[must_use]
pub fn is_loopback_url(url: &str, opts: LoopbackOptions) -> bool {
    if contains_template_syntax(url) {
        return false;
    }
    let Ok(parsed) = url::Url::parse(url) else {
        return false;
    };
    let Some(host) = parsed.host().map(|h| h.to_owned()) else {
        return false;
    };
    is_loopback_host(&host, opts)
}

fn contains_template_syntax(s: &str) -> bool {
    s.contains('{') || s.contains('}')
}

#[cfg(test)]
#[path = "net_tests.rs"]
mod tests;

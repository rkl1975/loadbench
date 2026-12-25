//! Canonical IPv4/IPv6 SSRF CIDR deny-list, granular opt-ins, proxy env handling,
//! and per-hop HTTP 3xx redirect target validation.

mod ip_match;
mod policy;

pub use ip_match::canonicalize_ip;
pub(crate) use ip_match::{host_matches_pattern, is_host_allowed_by, normalize_host};
pub use policy::{SsrfBlockReason, SsrfError, SsrfPolicy, parse_allow_loopback_ports};

#[cfg(test)]
#[path = "ssrf_tests.rs"]
mod tests;

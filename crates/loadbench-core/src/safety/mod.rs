//! Operator safety policies, SSRF CIDR filtering, and redirect IP pinning.

pub mod ssrf;

pub use ssrf::{
    SsrfBlockReason, SsrfError, SsrfPolicy, canonicalize_ip, parse_allow_loopback_ports,
};

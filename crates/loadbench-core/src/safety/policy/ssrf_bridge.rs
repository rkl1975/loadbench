//! Constructors converting operator and effective policies into [`SsrfPolicy`] values.

use crate::safety::SsrfPolicy;

use super::intersect::normalize_host_list;
use super::types::{EffectivePolicy, OperatorPolicy};

/// Build an [`SsrfPolicy`] from an [`EffectivePolicy`] (`operator_policy ∩ spec`).
#[must_use]
pub fn ssrf_policy_from_effective(policy: &EffectivePolicy) -> SsrfPolicy {
    SsrfPolicy {
        allow_hosts: policy.allow_hosts.clone(),
        deny_all_hosts: policy.deny_all_hosts,
        allow_loopback: if policy.cidrs.allow_loopback {
            Some(policy.cidrs.allow_loopback_ports.clone())
        } else {
            None
        },
        allow_private_cidrs: policy.cidrs.allow_private_cidrs,
        allow_metadata: policy.cidrs.allow_metadata,
        respect_proxy_env: policy.cidrs.allow_proxy_env,
        max_redirects: 10,
    }
}

/// Build an [`SsrfPolicy`] for telemetry collector sinks and alert webhooks strictly from
/// [`OperatorPolicy`] (`allow_hosts` + `cidrs`), never from `spec.safety.allow_hosts` (Swarm Note N1).
#[must_use]
pub fn ssrf_policy_for_telemetry(op_policy: &OperatorPolicy) -> SsrfPolicy {
    let (allow_hosts, deny_all_hosts) = match &op_policy.allow_hosts {
        None => (Vec::new(), false),
        Some(hosts) => {
            let norm = normalize_host_list(hosts);
            let deny = norm.is_empty();
            (norm, deny)
        }
    };
    SsrfPolicy {
        allow_hosts,
        deny_all_hosts,
        allow_loopback: if op_policy.cidrs.allow_loopback {
            Some(op_policy.cidrs.allow_loopback_ports.clone())
        } else {
            None
        },
        allow_private_cidrs: op_policy.cidrs.allow_private_cidrs,
        allow_metadata: op_policy.cidrs.allow_metadata,
        respect_proxy_env: op_policy.cidrs.allow_proxy_env,
        ..SsrfPolicy::default()
    }
}

/// Host placed in an IdP allow-list that would otherwise be empty. `.invalid` is reserved
/// (RFC 6761) and never resolves, so an empty IdP host set fails closed instead of degrading to
/// [`SsrfPolicy`]'s "empty allow-list permits every host" semantics.
pub const IDP_DENY_ALL_SENTINEL_HOST: &str = "no-idp-hosts-configured.invalid";

/// Build the [`SsrfPolicy`] for OIDC issuer / JWKS fetches (ADR-0015 Driver 1).
///
/// - `allow_hosts` = `idp_hosts` (the `--oidc-issuer` and `--jwks-url` hosts, supplied by the
///   caller) ∪ `OperatorPolicy.allow_idp_hosts`, normalized; never the target `allow_hosts`.
///   An empty union fails closed ([`IDP_DENY_ALL_SENTINEL_HOST`]).
/// - `max_redirects: 0` (redirects are never followed).
/// - Loopback / private / metadata CIDR permissions come from `OperatorPolicy.cidrs` only.
/// - Proxy environment variables are never honored.
#[must_use]
pub fn ssrf_policy_for_idp(op_policy: &OperatorPolicy, idp_hosts: &[String]) -> SsrfPolicy {
    let mut hosts: Vec<String> = idp_hosts.to_vec();
    if let Some(extra) = &op_policy.allow_idp_hosts {
        hosts.extend(extra.iter().cloned());
    }
    let mut allow_hosts = normalize_host_list(&hosts);
    let was_empty = allow_hosts.is_empty();
    if was_empty {
        allow_hosts.push(IDP_DENY_ALL_SENTINEL_HOST.to_string());
    }
    SsrfPolicy {
        allow_hosts,
        deny_all_hosts: was_empty,
        allow_loopback: if op_policy.cidrs.allow_loopback {
            Some(op_policy.cidrs.allow_loopback_ports.clone())
        } else {
            None
        },
        allow_private_cidrs: op_policy.cidrs.allow_private_cidrs,
        allow_metadata: op_policy.cidrs.allow_metadata,
        respect_proxy_env: false,
        max_redirects: 0,
    }
}

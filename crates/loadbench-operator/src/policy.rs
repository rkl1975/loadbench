//! Immutable operator policy loading and per-`LoadTest` narrowing / validation.

use k8s_openapi::api::core::v1::ConfigMap;
use kube::{Api, Client};
use loadbench_core::safety::OperatorPolicy;
use loadbench_core::safety::policy::OperatorCliOverrides;

use crate::crd::LoadTest;
use crate::error::{OperatorError, Result};

/// ConfigMap key holding the operator policy YAML.
pub const POLICY_CONFIGMAP_KEY: &str = "policy.yaml";

/// Maximum worker count accepted by the CRD schema and the policy guard.
pub const MAX_WORKERS: u32 = 1000;

/// Load the operator policy from ConfigMap `cm` (key `policy.yaml`), forcing
/// `operator_managed = true`.
pub async fn load_operator_policy(client: &Client, ns: &str, cm: &str) -> Result<OperatorPolicy> {
    let api: Api<ConfigMap> = Api::namespaced(client.clone(), ns);
    let map = api.get(cm).await?;
    let yaml = map
        .data
        .as_ref()
        .and_then(|d| d.get(POLICY_CONFIGMAP_KEY))
        .ok_or_else(|| {
            OperatorError::Policy(format!(
                "ConfigMap {ns}/{cm} has no `{POLICY_CONFIGMAP_KEY}` key"
            ))
        })?;
    let mut policy = OperatorPolicy::from_yaml_str(yaml)
        .map_err(|e| OperatorError::Policy(format!("{ns}/{cm}: {e}")))?;
    policy.operator_managed = true;
    Ok(policy)
}

fn min_opt(a: Option<u64>, b: Option<u64>) -> Option<u64> {
    match (a, b) {
        (Some(x), Some(y)) => Some(x.min(y)),
        (x, None) => x,
        (None, y) => y,
    }
}

/// Effective policy for one `LoadTest`: the operator policy, optionally narrowed (never
/// widened) by the CR's `policyConfigMapRef` policy. Every limit is the strict
/// intersection (minimum / logical AND); pricing floors and `operator_managed` always
/// come from the operator policy.
#[must_use]
pub fn effective_policy_for(
    operator: &OperatorPolicy,
    narrowing: Option<&OperatorPolicy>,
) -> OperatorPolicy {
    let Some(n) = narrowing else {
        return operator.clone();
    };
    let cli = OperatorCliOverrides {
        allow_hosts: n.allow_hosts.clone(),
        max_rps: n.max_rps,
        max_in_flight: n.max_in_flight,
        max_duration: n.max_duration,
        allow_loopback: Some(n.cidrs.allow_loopback),
        allow_loopback_ports: Some(n.cidrs.allow_loopback_ports.clone()),
        allow_private_cidrs: Some(n.cidrs.allow_private_cidrs),
        allow_metadata: Some(n.cidrs.allow_metadata),
        allow_proxy_env: Some(n.cidrs.allow_proxy_env),
        max_estimated_cost_usd: n.max_estimated_cost_usd,
    };
    let mut out = operator.intersect_cli(&cli);
    out.max_hook_operations = min_opt(operator.max_hook_operations, n.max_hook_operations);
    out.pricing = operator.pricing.clone();
    out.operator_managed = true;
    out
}

/// Reject a worker count / per-worker arrival rate whose product exceeds `policy.max_rps`.
pub fn validate_rate(workers: u32, per_worker_rps: u64, policy: &OperatorPolicy) -> Result<()> {
    if let Some(max) = policy.max_rps {
        let total = u64::from(workers).saturating_mul(per_worker_rps);
        if total > max {
            return Err(OperatorError::Policy(format!(
                "{workers} workers x {per_worker_rps} rps = {total} exceeds operator max_rps {max}"
            )));
        }
    }
    Ok(())
}

/// Validate a `LoadTest` spec against the operator policy (worker count, rate, ...).
///
/// The loadbench spec itself lives in a ConfigMap, so only the lower bound of one request
/// per second per worker is checked here; use [`validate_rate`] once the spec is read.
pub fn validate_loadtest(lt: &LoadTest, policy: &OperatorPolicy) -> Result<()> {
    let spec = &lt.spec;
    if spec.workers == 0 || spec.workers > MAX_WORKERS {
        return Err(OperatorError::InvalidSpec(format!(
            "workers must be 1..={MAX_WORKERS}, got {}",
            spec.workers
        )));
    }
    if spec.heartbeat_interval_seconds == Some(0) {
        return Err(OperatorError::InvalidSpec(
            "heartbeatIntervalSeconds must be > 0".to_string(),
        ));
    }
    if spec.ttl_seconds_after_finished.is_some_and(|t| t < 0) {
        return Err(OperatorError::InvalidSpec(
            "ttlSecondsAfterFinished must be >= 0".to_string(),
        ));
    }
    validate_rate(spec.workers, 1, policy)?;
    if let Some(max) = policy.max_in_flight
        && u64::from(spec.workers) > max
    {
        return Err(OperatorError::Policy(format!(
            "{} workers exceeds operator max_in_flight {max}",
            spec.workers
        )));
    }
    Ok(())
}

#[cfg(test)]
#[path = "policy_tests.rs"]
mod tests;

//! Immutable operator policy loading and per-`LoadTest` narrowing / validation.

use kube::Client;
use loadbench_core::safety::OperatorPolicy;

use crate::crd::LoadTest;
use crate::error::Result;

/// ConfigMap key holding the operator policy YAML.
pub const POLICY_CONFIGMAP_KEY: &str = "policy.yaml";

/// Load the operator policy from ConfigMap `cm` (key `policy.yaml`), forcing
/// `operator_managed = true`.
pub async fn load_operator_policy(client: &Client, ns: &str, cm: &str) -> Result<OperatorPolicy> {
    let _ = (client, ns, cm);
    todo!("M8 B7: load_operator_policy")
}

/// Effective policy for one `LoadTest`: the operator policy, optionally narrowed (never
/// widened) by the CR's `policyConfigMapRef` policy.
// M8 stub: returns a clone of `operator` until B7 implements narrowing.
#[must_use]
pub fn effective_policy_for(
    operator: &OperatorPolicy,
    narrowing: Option<&OperatorPolicy>,
) -> OperatorPolicy {
    let _ = narrowing;
    operator.clone()
}

/// Validate a `LoadTest` spec against the operator policy (worker count, image, ...).
// M8 stub: accepts everything until B7 implements validation.
pub fn validate_loadtest(lt: &LoadTest, policy: &OperatorPolicy) -> Result<()> {
    let _ = (lt, policy);
    Ok(())
}

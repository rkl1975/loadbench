//! Effective safety-policy feature capability checks and combined run requirements.

use super::super::loader::ConfigError;
use super::super::types::Spec;
use super::spec_check::{CompiledFeatures, required_spec_features};

/// Inspect an [`EffectivePolicy`](crate::safety::EffectivePolicy) and return the optional Cargo
/// features required to enforce it (`("llm", capability, path)` when an active LLM cost cap
/// or pricing floor is configured).
#[must_use]
pub fn required_policy_features(
    effective: &crate::safety::EffectivePolicy,
) -> Vec<(&'static str, &'static str, String)> {
    let mut required = Vec::new();
    if effective.max_estimated_cost_usd.is_some() {
        required.push((
            "llm",
            "llm_cost_cap",
            "/safety/max_estimated_cost_usd".to_string(),
        ));
    } else if !effective.pricing.is_empty() {
        required.push(("llm", "llm_pricing", "/pricing".to_string()));
    }
    required
}

/// Verify that every optional capability required by
/// [`EffectivePolicy`](crate::safety::EffectivePolicy) is compiled into this build.
pub fn check_policy_features(
    effective: &crate::safety::EffectivePolicy,
) -> Result<(), ConfigError> {
    check_policy_features_against(effective, CompiledFeatures::current())
}

/// [`check_policy_features`] against an explicit feature set (e.g. a slim build's).
pub fn check_policy_features_against(
    effective: &crate::safety::EffectivePolicy,
    compiled: CompiledFeatures,
) -> Result<(), ConfigError> {
    for (feature, capability, path) in required_policy_features(effective) {
        if !compiled.supports(feature) {
            return Err(ConfigError::UnsupportedFeature {
                feature,
                capability,
                path,
            });
        }
    }
    Ok(())
}

/// Combined optional Cargo features required to execute `spec` under `effective` (merging
/// [`required_spec_features`] and [`required_policy_features`] without duplicate feature
/// entries).
#[must_use]
pub fn required_run_features(
    spec: &Spec,
    effective: &crate::safety::EffectivePolicy,
) -> Vec<(&'static str, &'static str, String)> {
    let mut required = required_spec_features(spec);
    for item in required_policy_features(effective) {
        if !required.iter().any(|(feature, _, _)| *feature == item.0) {
            required.push(item);
        }
    }
    required
}

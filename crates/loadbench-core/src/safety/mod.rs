//! Immutable operator safety policy, `operator_policy ∩ spec` intersection,
//! and non-blocking `governor` `max_rps` ceiling enforcement.

pub mod policy;

pub use policy::{
    CidrPermissions, EffectivePolicy, MaxRpsLimiter, OperatorCliOverrides, OperatorPolicy,
    PolicyThrottled, SafetyPolicyError, evaluate_policy_throttled_threshold,
};

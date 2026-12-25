//! Immutable operator safety policy (`operator_policy ∩ spec`) and non-blocking
//! `governor::RateLimiter::check()` `max_rps` ceiling enforcement.

mod intersect;
mod limiter;
mod ssrf_bridge;
mod types;

pub use limiter::{MaxRpsLimiter, PolicyThrottled, evaluate_policy_throttled_threshold};
pub use ssrf_bridge::{
    IDP_DENY_ALL_SENTINEL_HOST, ssrf_policy_for_idp, ssrf_policy_for_telemetry,
    ssrf_policy_from_effective,
};
pub use types::{
    CidrPermissions, EffectivePolicy, OperatorCliOverrides, OperatorPolicy, SafetyPolicyError,
};

#[cfg(test)]
#[path = "policy_tests.rs"]
mod tests;

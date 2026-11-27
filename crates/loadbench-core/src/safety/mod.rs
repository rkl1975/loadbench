//! Safety policy, canonical SSRF filtering, and secret-value taint redaction.

pub mod policy;
pub mod taint;

pub use policy::{
    CidrPermissions, EffectivePolicy, MaxRpsLimiter, OperatorCliOverrides, OperatorPolicy,
    PolicyThrottled, SafetyPolicyError, evaluate_policy_throttled_threshold,
};
pub use taint::{
    EphemeralTaintGuard, MIN_TAINT_LEN, REDACTED, Redactor, is_sensitive_field_name,
    is_sensitive_header_name, is_sensitive_query_param,
};

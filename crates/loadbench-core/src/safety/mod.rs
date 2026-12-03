//! Safety policy, canonical SSRF filtering, redirect IP pinning, and secret-value taint redaction.

pub mod cost;
pub mod policy;
pub mod preflight;
pub mod ssrf;
pub mod taint;

pub use cost::{
    BudgetExhausted, CostLedger, CostReservation, DEFAULT_RESERVATION_MAX_TOKENS, LlmCostRule,
    LlmCostSummary, LlmDialTarget, ModelPricing, NANO_USD_PER_USD, PricingTable, is_loopback_url,
    llm_dial_targets, merge_pricing_floors, nano_to_usd, parse_max_cost_usd, plan_llm_costs,
    usd_to_nano,
};
pub use policy::{
    CidrPermissions, EffectivePolicy, MaxRpsLimiter, OperatorCliOverrides, OperatorPolicy,
    PolicyThrottled, SafetyPolicyError, evaluate_policy_throttled_threshold,
    ssrf_policy_for_telemetry, ssrf_policy_from_effective,
};
pub use preflight::{
    DEFAULT_EPHEMERAL_PORT_SPAN, NOFILE_HEADROOM, PreflightConfig, PreflightError, PreflightReport,
    PreflightWarning, TIME_WAIT_SECONDS, TransportErrorClass, classify_transport_error,
    is_eaddrnotavail, query_ulimit_nofile, run_preflight, run_preflight_with_nofile,
};
pub use ssrf::{
    SsrfBlockReason, SsrfError, SsrfPolicy, canonicalize_ip, parse_allow_loopback_ports,
};
pub use taint::{
    EphemeralTaintGuard, MIN_TAINT_LEN, REDACTED, Redactor, is_sensitive_field_name,
    is_sensitive_header_name, is_sensitive_query_param,
};

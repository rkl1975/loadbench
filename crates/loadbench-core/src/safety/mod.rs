//! Safety policy, canonical SSRF filtering, redirect IP pinning, and secret-value taint redaction.

#[cfg(feature = "cap-fs")]
pub mod cap_fs;
pub mod cost;
pub mod jwt;
pub mod oidc;
pub mod policy;
pub mod preflight;
pub mod ssrf;
pub mod taint;

#[cfg(feature = "cap-fs")]
pub use cap_fs::{CapDir, CapFsError, PathPolicy, validate_relative_path};
pub use cost::{
    BudgetExhausted, CostLedger, CostReservation, DEFAULT_RESERVATION_MAX_TOKENS, LlmCostRule,
    LlmCostSummary, LlmDialTarget, ModelPricing, NANO_USD_PER_USD, PricingTable, is_loopback_url,
    llm_dial_targets, merge_pricing_floors, nano_to_usd, parse_max_cost_usd, plan_llm_costs,
    usd_to_nano,
};
pub use jwt::{
    GCP_DEFAULT_TOKEN_URI, GcpServiceAccountKey, JWT_BEARER_GRANT_TYPE, Jwk, JwkSet, JwsHeader,
    JwtAlg, JwtError, JwtSigningKey, MAX_JWT_BYTES, OAuthToken, build_assertion_claims,
    client_credentials_form, decode_unverified_header, jwt_bearer_form, parse_token_response,
    sign_jwt, verify_jws,
};
pub use oidc::{
    DEFAULT_JWKS_MAX_AGE, DEFAULT_ROLE_CLAIM, INITIAL_JWKS_FAILURE_BACKOFF, JwksCache, JwksFetchFn,
    JwksFetchFuture, MAX_JWKS_BYTES, MAX_JWKS_FAILURE_BACKOFF, MAX_KIDLESS_CANDIDATE_KEYS,
    MAX_OIDC_LEEWAY, MIN_JWKS_REFRESH_COOLDOWN, OidcConfig, OidcError, Role, VerifiedIdentity,
    extract_role, transport_jwks_fetcher, validate_claims, validate_oidc_config,
};
pub use policy::{
    CidrPermissions, EffectivePolicy, IDP_DENY_ALL_SENTINEL_HOST, MaxRpsLimiter,
    OperatorCliOverrides, OperatorPolicy, PolicyThrottled, SafetyPolicyError,
    evaluate_policy_throttled_threshold, ssrf_policy_for_idp, ssrf_policy_for_telemetry,
    ssrf_policy_from_effective,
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

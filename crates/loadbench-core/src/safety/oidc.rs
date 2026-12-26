//! OIDC bearer-token verification against a pinned JWKS (no discovery) with
//! `viewer < operator < admin` RBAC role extraction (ADR-0015 Driver 1, #148 / #178).
//!
//! - Signatures: [`crate::safety::jwt::verify_jws`] (`RS256 | ES256 | EdDSA`, JWK binding).
//! - Claims: mandatory `exp` (leeway `<= 60s`), `nbf` when present, exact `iss`, `aud`
//!   string-or-array, non-empty `sub`, and a recognized role at a dotted claim path.
//! - JWKS: [`JwksCache`] refreshes on expiry (`max_age`), unknown `kid`, or signature/binding
//!   failure (bounded by `>= 60s` success cooldown and short exponential failure backoff),
//!   coalesces concurrent refreshes, handles overlapping `kid`-less keys up to
//!   [`MAX_KIDLESS_CANDIDATE_KEYS`], and rejects bodies over [`MAX_JWKS_BYTES`]. HTTP fetching is
//!   injected by the caller, which must use [`crate::safety::ssrf_policy_for_idp`]
//!   (`max_redirects: 0`).
//! - Errors separate [`OidcError::Unauthenticated`] (HTTP 401) from [`OidcError::Forbidden`]
//!   (HTTP 403) and never contain the token.

mod claims;
mod config;
mod jwks;

pub use claims::{Role, VerifiedIdentity, extract_role, validate_claims};
pub use config::{
    DEFAULT_ROLE_CLAIM, MAX_OIDC_LEEWAY, OidcConfig, OidcError, validate_oidc_config,
};
pub use jwks::{
    DEFAULT_JWKS_MAX_AGE, INITIAL_JWKS_FAILURE_BACKOFF, JwksCache, JwksFetchFn, JwksFetchFuture,
    MAX_JWKS_BYTES, MAX_JWKS_FAILURE_BACKOFF, MAX_KIDLESS_CANDIDATE_KEYS,
    MIN_JWKS_REFRESH_COOLDOWN, transport_jwks_fetcher,
};

#[cfg(test)]
#[path = "oidc_tests.rs"]
mod tests;

//! Pure-`ring` JWT / JWS signing and verification (RS256, ES256, EdDSA), OAuth2 form/response
//! helpers, and Google Cloud service-account JWT assertions (ADR-0015, #146 / #148 / #178).
//!
//! Security properties:
//! - Algorithm allowlist is fixed to `RS256 | ES256 | EdDSA`; `none` and every `HS*` / other
//!   algorithm is rejected with [`JwtError::UnsupportedAlg`].
//! - Verification binds the token `alg` to the JWK (`kty`, optional `use`, optional `alg`,
//!   optional `key_ops`, curve). Symmetric `oct` JWKs are always rejected.
//! - Error messages never contain the token, claims, or key material.
//! - Private key PEM/DER buffers are parsed by a small in-module PEM decoder into
//!   [`zeroize::Zeroizing`] buffers which are wiped as soon as the `ring` key pair has been built.
//!   `ring` key pairs themselves cannot be zeroized; no extra copy of the DER is retained.

mod gcp;
mod jwk;
mod jws;
mod oauth;
mod pem;
mod sign;
mod types;

pub use gcp::GcpServiceAccountKey;
pub use jwk::{Jwk, JwkSet};
pub use jws::{JwsHeader, decode_unverified_header, verify_jws};
pub use oauth::{OAuthToken, client_credentials_form, jwt_bearer_form, parse_token_response};
pub use sign::{JwtSigningKey, build_assertion_claims, sign_jwt};
pub(crate) use types::unix_secs;
pub use types::{GCP_DEFAULT_TOKEN_URI, JWT_BEARER_GRANT_TYPE, JwtAlg, JwtError, MAX_JWT_BYTES};

#[cfg(test)]
#[path = "jwt_tests.rs"]
pub(crate) mod tests;

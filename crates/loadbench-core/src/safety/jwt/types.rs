//! Core JWT constants, error types, and allowlisted algorithm definitions.

use std::fmt;
use std::str::FromStr;
use std::time::{SystemTime, UNIX_EPOCH};

use thiserror::Error;

/// Maximum accepted compact JWS length (bytes) for verification.
pub const MAX_JWT_BYTES: usize = 16 * 1024;

/// Default Google OAuth2 token endpoint used as the assertion `aud` when the service-account
/// JSON has no `token_uri`.
pub const GCP_DEFAULT_TOKEN_URI: &str = "https://oauth2.googleapis.com/token";

/// RFC 7523 JWT bearer grant type.
pub const JWT_BEARER_GRANT_TYPE: &str = "urn:ietf:params:oauth:grant-type:jwt-bearer";

/// Errors raised by JWT signing / verification and OAuth2 helpers.
///
/// Messages never include the token, claims, client secrets, or private key material.
#[derive(Debug, Error, Clone, PartialEq, Eq)]
pub enum JwtError {
    /// The algorithm is not in the `RS256 | ES256 | EdDSA` allowlist (includes `none`, `HS*`).
    #[error("unsupported JWT algorithm '{0}' (allowed: RS256, ES256, EdDSA)")]
    UnsupportedAlg(String),
    /// The private key could not be loaded.
    #[error("invalid JWT signing key: {0}")]
    InvalidKey(String),
    /// A SEC1 `BEGIN EC PRIVATE KEY` PEM was supplied.
    #[error(
        "SEC1 'EC PRIVATE KEY' PEM is not supported; convert it to PKCS#8 with \
         `openssl pkcs8 -topk8 -nocrypt -in key.pem -out key.pk8.pem`"
    )]
    Sec1EcKeyUnsupported,
    /// The token (or one of its segments) is malformed.
    #[error("malformed JWT: {0}")]
    Malformed(String),
    /// The JWK does not match the token algorithm or is otherwise unusable.
    #[error("JWK rejected: {0}")]
    KeyMismatch(String),
    /// The signature did not verify.
    #[error("JWT signature verification failed")]
    BadSignature,
    /// Signing failed inside `ring`.
    #[error("JWT signing failed")]
    Signing,
    /// The OAuth2 token endpoint response was invalid or reported an error.
    #[error("invalid OAuth2 token response: {0}")]
    TokenResponse(String),
    /// The Google service-account JSON was invalid.
    #[error("invalid GCP service account key: {0}")]
    ServiceAccount(String),
}

/// Truncate attacker-controlled values before embedding them in error messages.
pub(super) fn clip(s: &str) -> String {
    const MAX: usize = 32;
    if s.len() <= MAX {
        return s.to_string();
    }
    let mut end = MAX;
    while !s.is_char_boundary(end) {
        end -= 1;
    }
    format!("{}...", &s[..end])
}

/// Allowlisted JWS signature algorithms.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum JwtAlg {
    /// RSASSA-PKCS1-v1_5 with SHA-256 (2048..=8192-bit moduli).
    Rs256,
    /// ECDSA P-256 with SHA-256, fixed-length `r || s` signature.
    Es256,
    /// Ed25519.
    EdDsa,
}

impl JwtAlg {
    /// JOSE `alg` header value.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Rs256 => "RS256",
            Self::Es256 => "ES256",
            Self::EdDsa => "EdDSA",
        }
    }

    /// JWK `kty` family required for this algorithm.
    #[must_use]
    pub const fn kty(self) -> &'static str {
        match self {
            Self::Rs256 => "RSA",
            Self::Es256 => "EC",
            Self::EdDsa => "OKP",
        }
    }

    /// Parse a JOSE `alg` value (case-sensitive per RFC 7518). Anything outside the allowlist,
    /// including `none` and `HS256`, is [`JwtError::UnsupportedAlg`].
    pub fn parse(s: &str) -> Result<Self, JwtError> {
        match s {
            "RS256" => Ok(Self::Rs256),
            "ES256" => Ok(Self::Es256),
            "EdDSA" => Ok(Self::EdDsa),
            other => Err(JwtError::UnsupportedAlg(clip(other))),
        }
    }
}

impl FromStr for JwtAlg {
    type Err = JwtError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        Self::parse(s)
    }
}

impl fmt::Display for JwtAlg {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Seconds since the Unix epoch (0 for pre-epoch clocks).
pub(crate) fn unix_secs(now: SystemTime) -> u64 {
    now.duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or_default()
}

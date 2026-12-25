//! Google Cloud service-account JSON key parsing and RS256 assertion generation.

use std::fmt;
use std::time::SystemTime;

use serde::Deserialize;
use zeroize::{Zeroize, ZeroizeOnDrop};

use crate::safety::taint::REDACTED;

use super::sign::{JwtSigningKey, sign_jwt};
use super::types::{GCP_DEFAULT_TOKEN_URI, JwtAlg, JwtError, clip, unix_secs};

/// Lifetime of a Google service-account assertion (`exp = iat + 3600`).
const GCP_ASSERTION_TTL_SECS: u64 = 3600;

#[derive(Clone, Zeroize, ZeroizeOnDrop)]
pub struct GcpServiceAccountKey {
    /// `client_email` (assertion `iss`).
    #[zeroize(skip)]
    pub client_email: String,
    /// `private_key_id` (assertion header `kid`).
    #[zeroize(skip)]
    pub private_key_id: Option<String>,
    /// `token_uri` (assertion `aud`), default [`GCP_DEFAULT_TOKEN_URI`].
    #[zeroize(skip)]
    pub token_uri: String,
    /// PKCS#8 PEM private key (secret).
    private_key: String,
}

impl fmt::Debug for GcpServiceAccountKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("GcpServiceAccountKey")
            .field("client_email", &self.client_email)
            .field("private_key_id", &self.private_key_id)
            .field("token_uri", &self.token_uri)
            .field("private_key", &REDACTED)
            .finish()
    }
}

#[derive(Deserialize, Default, Zeroize, ZeroizeOnDrop)]
struct RawServiceAccount {
    #[serde(default, rename = "type")]
    #[zeroize(skip)]
    kind: Option<String>,
    #[serde(default)]
    #[zeroize(skip)]
    client_email: Option<String>,
    #[serde(default)]
    private_key: Option<String>,
    #[serde(default)]
    #[zeroize(skip)]
    private_key_id: Option<String>,
    #[serde(default)]
    #[zeroize(skip)]
    token_uri: Option<String>,
}

impl GcpServiceAccountKey {
    /// Parse a service-account JSON key file. The private key PEM is validated eagerly.
    pub fn from_json(json: &[u8]) -> Result<Self, JwtError> {
        let mut raw: RawServiceAccount = serde_json::from_slice(json)
            .map_err(|_| JwtError::ServiceAccount("not a valid JSON object".to_string()))?;
        if let Some(kind) = raw.kind.as_deref()
            && kind != "service_account"
        {
            return Err(JwtError::ServiceAccount(format!(
                "unsupported credential type '{}' (expected 'service_account')",
                clip(kind)
            )));
        }
        let client_email = raw
            .client_email
            .take()
            .filter(|s| !s.is_empty())
            .ok_or_else(|| JwtError::ServiceAccount("missing client_email".to_string()))?;
        let private_key = raw
            .private_key
            .take()
            .filter(|s| !s.is_empty())
            .ok_or_else(|| JwtError::ServiceAccount("missing private_key".to_string()))?;
        let key = Self {
            client_email,
            private_key_id: raw.private_key_id.take().filter(|s| !s.is_empty()),
            token_uri: raw
                .token_uri
                .take()
                .filter(|s| !s.is_empty())
                .unwrap_or_else(|| GCP_DEFAULT_TOKEN_URI.to_string()),
            private_key,
        };
        key.signing_key()?;
        Ok(key)
    }

    /// RS256 signing key built from the service-account private key.
    pub fn signing_key(&self) -> Result<JwtSigningKey, JwtError> {
        JwtSigningKey::from_pem(self.private_key.as_bytes(), JwtAlg::Rs256)
    }

    /// Build a signed RS256 assertion for the Google OAuth2 JWT bearer grant:
    /// `iss = client_email`, `scope`, `aud = token_uri`, `iat = now`, `exp = now + 3600`,
    /// header `kid = private_key_id`.
    pub fn gcp_assertion(&self, scope: &str, now: SystemTime) -> Result<String, JwtError> {
        let iat = unix_secs(now);
        let claims = serde_json::json!({
            "iss": self.client_email,
            "scope": scope,
            "aud": self.token_uri,
            "iat": iat,
            "exp": iat.saturating_add(GCP_ASSERTION_TTL_SECS),
        });
        sign_jwt(
            self.private_key_id.as_deref(),
            &claims,
            &self.signing_key()?,
        )
    }
}

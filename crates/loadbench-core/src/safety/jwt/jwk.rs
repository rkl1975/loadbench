//! Public JSON Web Key (RFC 7517) binding enforcement, verification, and JWK Sets.

use base64::Engine;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use ring::signature::{self, RsaPublicKeyComponents, UnparsedPublicKey};
use serde::{Deserialize, Serialize};

use super::types::{JwtAlg, JwtError, clip};

/// A public JSON Web Key (RFC 7517) restricted to RSA, EC P-256, and OKP Ed25519.
///
/// Unknown members (`x5c`, `x5t`, ...) are ignored so mixed JWK sets still parse.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Jwk {
    /// Key type: `RSA`, `EC`, or `OKP` (`oct` is always rejected).
    pub kty: String,
    /// Public key use; when present must be `sig`.
    #[serde(default, rename = "use", skip_serializing_if = "Option::is_none")]
    pub use_: Option<String>,
    /// Bound algorithm; when present must equal the token `alg`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub alg: Option<String>,
    /// Key ID.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub kid: Option<String>,
    /// Key operations; when present must include `verify`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub key_ops: Option<Vec<String>>,
    /// RSA modulus (base64url).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub n: Option<String>,
    /// RSA public exponent (base64url).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub e: Option<String>,
    /// Curve: `P-256` (EC) or `Ed25519` (OKP).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub crv: Option<String>,
    /// EC x coordinate / OKP public key (base64url).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub x: Option<String>,
    /// EC y coordinate (base64url).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub y: Option<String>,
}

fn jwk_member(v: Option<&String>, name: &str) -> Result<Vec<u8>, JwtError> {
    let s = v.ok_or_else(|| JwtError::KeyMismatch(format!("missing '{name}'")))?;
    URL_SAFE_NO_PAD
        .decode(s.as_bytes())
        .map_err(|_| JwtError::KeyMismatch(format!("'{name}' is not base64url")))
}

impl Jwk {
    /// Whether this key can verify `alg` tokens (see [`Jwk::check_binding`]).
    #[must_use]
    pub fn is_compatible(&self, alg: JwtAlg) -> bool {
        self.check_binding(alg).is_ok()
    }

    /// Enforce the JWK ↔ token algorithm binding: `kty` family (never `oct`), `use == "sig"`
    /// when present, `alg` equality when present, `key_ops` containing `verify` when present,
    /// and the curve (`P-256` for ES256, `Ed25519` for EdDSA).
    pub fn check_binding(&self, alg: JwtAlg) -> Result<(), JwtError> {
        if self.kty == "oct" {
            return Err(JwtError::KeyMismatch(
                "symmetric 'oct' keys are not accepted".to_string(),
            ));
        }
        if self.kty != alg.kty() {
            return Err(JwtError::KeyMismatch(format!(
                "kty '{}' does not match {} (expected '{}')",
                clip(&self.kty),
                alg.as_str(),
                alg.kty()
            )));
        }
        if let Some(u) = self.use_.as_deref()
            && u != "sig"
        {
            return Err(JwtError::KeyMismatch(format!(
                "use '{}' is not 'sig'",
                clip(u)
            )));
        }
        if let Some(a) = self.alg.as_deref()
            && a != alg.as_str()
        {
            return Err(JwtError::KeyMismatch(format!(
                "jwk alg '{}' does not match token alg {}",
                clip(a),
                alg.as_str()
            )));
        }
        if let Some(ops) = &self.key_ops
            && !ops.iter().any(|o| o == "verify")
        {
            return Err(JwtError::KeyMismatch(
                "key_ops does not include 'verify'".to_string(),
            ));
        }
        let want_crv = match alg {
            JwtAlg::Rs256 => None,
            JwtAlg::Es256 => Some("P-256"),
            JwtAlg::EdDsa => Some("Ed25519"),
        };
        if let Some(want) = want_crv
            && self.crv.as_deref() != Some(want)
        {
            return Err(JwtError::KeyMismatch(format!(
                "crv must be '{want}' for {}",
                alg.as_str()
            )));
        }
        Ok(())
    }

    pub(super) fn verify_signature(
        &self,
        alg: JwtAlg,
        msg: &[u8],
        sig: &[u8],
    ) -> Result<(), JwtError> {
        match alg {
            JwtAlg::Rs256 => {
                let n = jwk_member(self.n.as_ref(), "n")?;
                let e = jwk_member(self.e.as_ref(), "e")?;
                let strip = |v: &[u8]| -> Vec<u8> {
                    let first = v.iter().position(|b| *b != 0).unwrap_or(v.len());
                    v[first..].to_vec()
                };
                RsaPublicKeyComponents {
                    n: strip(&n),
                    e: strip(&e),
                }
                .verify(&signature::RSA_PKCS1_2048_8192_SHA256, msg, sig)
                .map_err(|_| JwtError::BadSignature)
            }
            JwtAlg::Es256 => {
                let x = jwk_member(self.x.as_ref(), "x")?;
                let y = jwk_member(self.y.as_ref(), "y")?;
                if x.len() != 32 || y.len() != 32 {
                    return Err(JwtError::KeyMismatch(
                        "P-256 coordinates must be 32 bytes".to_string(),
                    ));
                }
                let mut point = Vec::with_capacity(65);
                point.push(0x04);
                point.extend_from_slice(&x);
                point.extend_from_slice(&y);
                UnparsedPublicKey::new(&signature::ECDSA_P256_SHA256_FIXED, point)
                    .verify(msg, sig)
                    .map_err(|_| JwtError::BadSignature)
            }
            JwtAlg::EdDsa => {
                let x = jwk_member(self.x.as_ref(), "x")?;
                if x.len() != 32 {
                    return Err(JwtError::KeyMismatch(
                        "Ed25519 public key must be 32 bytes".to_string(),
                    ));
                }
                UnparsedPublicKey::new(&signature::ED25519, x)
                    .verify(msg, sig)
                    .map_err(|_| JwtError::BadSignature)
            }
        }
    }
}

/// A JWK Set (`{"keys": [...]}`).
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct JwkSet {
    /// Keys in the set.
    pub keys: Vec<Jwk>,
}

impl JwkSet {
    /// Parse a JWK Set document.
    pub fn from_json(json: &[u8]) -> Result<Self, JwtError> {
        serde_json::from_slice(json)
            .map_err(|_| JwtError::Malformed("JWKS is not a valid JWK Set document".to_string()))
    }

    /// Find a key by `kid`.
    #[must_use]
    pub fn find(&self, kid: &str) -> Option<&Jwk> {
        self.keys.iter().find(|k| k.kid.as_deref() == Some(kid))
    }
}

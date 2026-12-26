//! Pure-`ring` JWS signing keys, compact JWS signing, and RFC 7523 assertion builders.

use std::fmt;
use std::sync::Arc;
use std::time::{Duration, SystemTime};

use base64::Engine;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use ring::rand::SystemRandom;
use ring::signature::{
    self, EcdsaKeyPair, Ed25519KeyPair, KeyPair, RsaKeyPair, RsaPublicKeyComponents,
};
use serde_json::{Map, Value};
use zeroize::Zeroizing;

use crate::safety::taint::REDACTED;

use super::jwk::Jwk;
use super::pem::{PemKeyKind, decode_private_key_pem};
use super::types::{JwtAlg, JwtError, MAX_JWT_BYTES, unix_secs};

enum SigningKeyInner {
    Rsa(RsaKeyPair),
    Ecdsa(EcdsaKeyPair),
    Ed25519(Ed25519KeyPair),
}

/// A JWS private signing key bound to one [`JwtAlg`].
///
/// The PEM/DER input is decoded into zeroizing buffers that are wiped as soon as the `ring`
/// key pair is built; no DER copy is retained. The `ring` key pair itself cannot be zeroized.
#[derive(Clone)]
pub struct JwtSigningKey {
    alg: JwtAlg,
    inner: Arc<SigningKeyInner>,
}

impl fmt::Debug for JwtSigningKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("JwtSigningKey")
            .field("alg", &self.alg.as_str())
            .field("key", &REDACTED)
            .finish()
    }
}

impl JwtSigningKey {
    /// Load a signing key from PEM.
    ///
    /// Supported: PKCS#8 `PRIVATE KEY` (RSA for RS256, EC P-256 for ES256, Ed25519 for EdDSA)
    /// and PKCS#1 `RSA PRIVATE KEY` (RS256 only). SEC1 `EC PRIVATE KEY` returns
    /// [`JwtError::Sec1EcKeyUnsupported`] with a conversion hint.
    pub fn from_pem(pem: &[u8], alg: JwtAlg) -> Result<Self, JwtError> {
        let (kind, der) = decode_private_key_pem(pem)?;
        let reject = |e: ring::error::KeyRejected| {
            JwtError::InvalidKey(format!("{} key rejected: {e}", alg.as_str()))
        };
        let inner = match (alg, kind) {
            (JwtAlg::Rs256, PemKeyKind::Pkcs8) => {
                SigningKeyInner::Rsa(RsaKeyPair::from_pkcs8(&der).map_err(reject)?)
            }
            (JwtAlg::Rs256, PemKeyKind::Pkcs1Rsa) => {
                SigningKeyInner::Rsa(RsaKeyPair::from_der(&der).map_err(reject)?)
            }
            (JwtAlg::Es256, PemKeyKind::Pkcs8) => SigningKeyInner::Ecdsa(
                EcdsaKeyPair::from_pkcs8(
                    &signature::ECDSA_P256_SHA256_FIXED_SIGNING,
                    &der,
                    &SystemRandom::new(),
                )
                .map_err(reject)?,
            ),
            (JwtAlg::EdDsa, PemKeyKind::Pkcs8) => SigningKeyInner::Ed25519(
                Ed25519KeyPair::from_pkcs8_maybe_unchecked(&der).map_err(reject)?,
            ),
            (JwtAlg::Es256 | JwtAlg::EdDsa, PemKeyKind::Pkcs1Rsa) => {
                return Err(JwtError::InvalidKey(format!(
                    "PKCS#1 'RSA PRIVATE KEY' cannot be used with {}",
                    alg.as_str()
                )));
            }
        };
        Ok(Self {
            alg,
            inner: Arc::new(inner),
        })
    }

    /// Algorithm this key signs with.
    #[must_use]
    pub fn alg(&self) -> JwtAlg {
        self.alg
    }

    /// Public JWK (`use: "sig"`, `alg` bound) matching this key.
    #[must_use]
    // allow-public-api: used by auth_token_integration, ui_oidc_rbac, oidc_rbac_tests, and rpc_authz_matrix
    pub fn public_jwk(&self, kid: Option<&str>) -> Jwk {
        let mut jwk = Jwk {
            kty: self.alg.kty().to_string(),
            use_: Some("sig".to_string()),
            alg: Some(self.alg.as_str().to_string()),
            kid: kid.map(str::to_string),
            ..Jwk::default()
        };
        match self.inner.as_ref() {
            SigningKeyInner::Rsa(kp) => {
                let comps = RsaPublicKeyComponents::<Vec<u8>>::from(kp.public());
                jwk.n = Some(URL_SAFE_NO_PAD.encode(&comps.n));
                jwk.e = Some(URL_SAFE_NO_PAD.encode(&comps.e));
            }
            SigningKeyInner::Ecdsa(kp) => {
                let point = kp.public_key().as_ref();
                // Uncompressed SEC1 point: 0x04 || x(32) || y(32).
                jwk.crv = Some("P-256".to_string());
                jwk.x = Some(URL_SAFE_NO_PAD.encode(&point[1..33]));
                jwk.y = Some(URL_SAFE_NO_PAD.encode(&point[33..65]));
            }
            SigningKeyInner::Ed25519(kp) => {
                jwk.crv = Some("Ed25519".to_string());
                jwk.x = Some(URL_SAFE_NO_PAD.encode(kp.public_key().as_ref()));
            }
        }
        jwk
    }

    fn signature_len(&self) -> usize {
        match self.inner.as_ref() {
            SigningKeyInner::Rsa(kp) => kp.public().modulus_len(),
            SigningKeyInner::Ecdsa(_) | SigningKeyInner::Ed25519(_) => 64,
        }
    }

    fn sign(&self, msg: &[u8]) -> Result<Vec<u8>, JwtError> {
        let rng = SystemRandom::new();
        match self.inner.as_ref() {
            SigningKeyInner::Rsa(kp) => {
                let mut sig = vec![0u8; kp.public().modulus_len()];
                kp.sign(&signature::RSA_PKCS1_SHA256, &rng, msg, &mut sig)
                    .map_err(|_| JwtError::Signing)?;
                Ok(sig)
            }
            SigningKeyInner::Ecdsa(kp) => kp
                .sign(&rng, msg)
                .map(|s| s.as_ref().to_vec())
                .map_err(|_| JwtError::Signing),
            SigningKeyInner::Ed25519(kp) => Ok(kp.sign(msg).as_ref().to_vec()),
        }
    }
}

const fn base64url_nopad_len(raw_len: usize) -> usize {
    (raw_len / 3) * 4
        + match raw_len % 3 {
            0 => 0,
            1 => 2,
            _ => 3,
        }
}

/// Sign `claims` as a compact JWS (`base64url(header).base64url(claims).base64url(sig)`, no
/// padding). The header is `{"alg", "typ": "JWT", "kid"?}`.
///
/// Rejects tokens whose encoded length would exceed [`MAX_JWT_BYTES`] before signing so
/// oversized assertions are never signed or published.
pub fn sign_jwt(
    header_kid: Option<&str>,
    claims: &Value,
    key: &JwtSigningKey,
) -> Result<String, JwtError> {
    if !claims.is_object() {
        return Err(JwtError::Malformed(
            "claims must be a JSON object".to_string(),
        ));
    }
    let mut header = Map::new();
    header.insert("alg".to_string(), Value::from(key.alg.as_str()));
    header.insert("typ".to_string(), Value::from("JWT"));
    if let Some(kid) = header_kid {
        header.insert("kid".to_string(), Value::from(kid));
    }
    let header_json = serde_json::to_vec(&Value::Object(header))
        .map_err(|e| JwtError::Malformed(format!("header serialization: {e}")))?;
    let claims_json = Zeroizing::new(
        serde_json::to_vec(claims)
            .map_err(|e| JwtError::Malformed(format!("claims serialization: {e}")))?,
    );
    let encoded_header = URL_SAFE_NO_PAD.encode(&header_json);
    let encoded_claims = Zeroizing::new(URL_SAFE_NO_PAD.encode(claims_json.as_slice()));
    let expected_len = encoded_header
        .len()
        .saturating_add(1)
        .saturating_add(encoded_claims.len())
        .saturating_add(1)
        .saturating_add(base64url_nopad_len(key.signature_len()));
    if expected_len > MAX_JWT_BYTES {
        return Err(JwtError::Malformed(format!(
            "signed token exceeds {MAX_JWT_BYTES} bytes"
        )));
    }
    // Pre-allocate the exact final token capacity so `push_str` never reallocates and leaves an
    // unzeroized copy of the encoded claims on the heap.
    let mut signing_input = Zeroizing::new(String::with_capacity(expected_len));
    signing_input.push_str(&encoded_header);
    signing_input.push('.');
    signing_input.push_str(&encoded_claims);
    let sig = key.sign(signing_input.as_bytes())?;
    signing_input.push('.');
    signing_input.push_str(&URL_SAFE_NO_PAD.encode(&sig));
    if signing_input.len() > MAX_JWT_BYTES {
        return Err(JwtError::Malformed(format!(
            "signed token exceeds {MAX_JWT_BYTES} bytes"
        )));
    }
    Ok(std::mem::take(&mut *signing_input))
}

/// Build RFC 7523 assertion claims: `iss`, `sub`, `aud`, `iat`, `exp = iat + ttl`, and a random
/// 128-bit hex `jti`. `extra` claims are merged first; the registered claims above always win.
#[must_use]
pub fn build_assertion_claims(
    iss: &str,
    sub: &str,
    aud: &str,
    ttl: Duration,
    now: SystemTime,
    extra: Option<&Map<String, Value>>,
) -> Value {
    let iat = unix_secs(now);
    let mut claims = extra.cloned().unwrap_or_default();
    claims.insert("iss".to_string(), Value::from(iss));
    claims.insert("sub".to_string(), Value::from(sub));
    claims.insert("aud".to_string(), Value::from(aud));
    claims.insert("iat".to_string(), Value::from(iat));
    claims.insert(
        "exp".to_string(),
        Value::from(iat.saturating_add(ttl.as_secs())),
    );
    claims.insert(
        "jti".to_string(),
        Value::from(format!("{:032x}", rand::random::<u128>())),
    );
    Value::Object(claims)
}

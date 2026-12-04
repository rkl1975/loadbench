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
//!   [`Zeroizing`] buffers which are wiped as soon as the `ring` key pair has been built.
//!   `ring` key pairs themselves cannot be zeroized; no extra copy of the DER is retained.

use std::fmt;
use std::str::FromStr;
use std::sync::Arc;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use base64::Engine;
use base64::engine::general_purpose::{STANDARD, URL_SAFE_NO_PAD};
use ring::rand::SystemRandom;
use ring::signature::{
    self, EcdsaKeyPair, Ed25519KeyPair, KeyPair, RsaKeyPair, RsaPublicKeyComponents,
    UnparsedPublicKey,
};
use serde::{Deserialize, Serialize};
use serde_json::{Map, Value};
use thiserror::Error;
use zeroize::{Zeroize, ZeroizeOnDrop, Zeroizing};

use crate::safety::taint::REDACTED;

/// Maximum accepted compact JWS length (bytes) for verification.
pub const MAX_JWT_BYTES: usize = 16 * 1024;

/// Default Google OAuth2 token endpoint used as the assertion `aud` when the service-account
/// JSON has no `token_uri`.
pub const GCP_DEFAULT_TOKEN_URI: &str = "https://oauth2.googleapis.com/token";

/// RFC 7523 JWT bearer grant type.
pub const JWT_BEARER_GRANT_TYPE: &str = "urn:ietf:params:oauth:grant-type:jwt-bearer";

/// Lifetime of a Google service-account assertion (`exp = iat + 3600`).
const GCP_ASSERTION_TTL_SECS: u64 = 3600;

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
fn clip(s: &str) -> String {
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

// ---------------------------------------------------------------------------
// PEM decoding
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum PemKeyKind {
    Pkcs8,
    Pkcs1Rsa,
}

/// Locate the first private-key PEM block and decode it into a zeroizing buffer.
fn decode_private_key_pem(pem: &[u8]) -> Result<(PemKeyKind, Zeroizing<Vec<u8>>), JwtError> {
    let text = std::str::from_utf8(pem)
        .map_err(|_| JwtError::InvalidKey("PEM is not valid UTF-8".to_string()))?;
    let mut rest = text;
    while let Some(begin) = rest.find("-----BEGIN ") {
        let after_begin = &rest[begin + "-----BEGIN ".len()..];
        let label_end = after_begin
            .find("-----")
            .ok_or_else(|| JwtError::InvalidKey("unterminated PEM BEGIN line".to_string()))?;
        let label = &after_begin[..label_end];
        let body_start = &after_begin[label_end + "-----".len()..];
        let end_marker = format!("-----END {label}-----");
        let body_end = body_start
            .find(&end_marker)
            .ok_or_else(|| JwtError::InvalidKey(format!("missing PEM END line for '{label}'")))?;
        let body = &body_start[..body_end];
        rest = &body_start[body_end + end_marker.len()..];

        let kind = match label {
            "PRIVATE KEY" => PemKeyKind::Pkcs8,
            "RSA PRIVATE KEY" => PemKeyKind::Pkcs1Rsa,
            "EC PRIVATE KEY" => return Err(JwtError::Sec1EcKeyUnsupported),
            "ENCRYPTED PRIVATE KEY" => {
                return Err(JwtError::InvalidKey(
                    "encrypted PKCS#8 keys are not supported; decrypt to an unencrypted \
                     PKCS#8 'PRIVATE KEY' PEM"
                        .to_string(),
                ));
            }
            _ => continue,
        };
        if body.contains(':') {
            return Err(JwtError::InvalidKey(
                "PEM headers (e.g. legacy encrypted keys) are not supported".to_string(),
            ));
        }
        let compact: Zeroizing<String> =
            Zeroizing::new(body.chars().filter(|c| !c.is_ascii_whitespace()).collect());
        let der = Zeroizing::new(
            STANDARD
                .decode(compact.as_bytes())
                .map_err(|_| JwtError::InvalidKey("invalid base64 in PEM body".to_string()))?,
        );
        return Ok((kind, der));
    }
    Err(JwtError::InvalidKey(
        "no 'PRIVATE KEY' or 'RSA PRIVATE KEY' PEM block found".to_string(),
    ))
}

// ---------------------------------------------------------------------------
// Signing key
// ---------------------------------------------------------------------------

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

/// Sign `claims` as a compact JWS (`base64url(header).base64url(claims).base64url(sig)`, no
/// padding). The header is `{"alg", "typ": "JWT", "kid"?}`.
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
    let mut signing_input = URL_SAFE_NO_PAD.encode(&header_json);
    signing_input.push('.');
    signing_input.push_str(&URL_SAFE_NO_PAD.encode(claims_json.as_slice()));
    let sig = key.sign(signing_input.as_bytes())?;
    signing_input.push('.');
    signing_input.push_str(&URL_SAFE_NO_PAD.encode(&sig));
    Ok(signing_input)
}

/// Seconds since the Unix epoch (0 for pre-epoch clocks).
pub(crate) fn unix_secs(now: SystemTime) -> u64 {
    now.duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or_default()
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

// ---------------------------------------------------------------------------
// OAuth2 helpers
// ---------------------------------------------------------------------------

/// `application/x-www-form-urlencoded` body for the OAuth2 `client_credentials` grant.
///
/// The returned string contains the client secret; callers must not log it.
#[must_use]
pub fn client_credentials_form(
    client_id: &str,
    client_secret: &str,
    scope: Option<&str>,
    audience: Option<&str>,
) -> String {
    let mut ser = url::form_urlencoded::Serializer::new(String::new());
    ser.append_pair("grant_type", "client_credentials");
    ser.append_pair("client_id", client_id);
    ser.append_pair("client_secret", client_secret);
    if let Some(scope) = scope {
        ser.append_pair("scope", scope);
    }
    if let Some(audience) = audience {
        ser.append_pair("audience", audience);
    }
    ser.finish()
}

/// Form body for the RFC 7523 JWT bearer grant
/// (`grant_type=urn:ietf:params:oauth:grant-type:jwt-bearer`).
#[must_use]
pub fn jwt_bearer_form(assertion: &str, scope: Option<&str>) -> String {
    let mut ser = url::form_urlencoded::Serializer::new(String::new());
    ser.append_pair("grant_type", JWT_BEARER_GRANT_TYPE);
    ser.append_pair("assertion", assertion);
    if let Some(scope) = scope {
        ser.append_pair("scope", scope);
    }
    ser.finish()
}

/// Access token returned by an OAuth2 token endpoint.
#[derive(Clone, Zeroize, ZeroizeOnDrop)]
pub struct OAuthToken {
    /// Bearer access token (secret).
    pub access_token: String,
    /// `token_type` (defaults to `Bearer`).
    #[zeroize(skip)]
    pub token_type: String,
    /// `expires_in` seconds, when supplied.
    #[zeroize(skip)]
    pub expires_in: Option<u64>,
}

impl fmt::Debug for OAuthToken {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("OAuthToken")
            .field("access_token", &REDACTED)
            .field("token_type", &self.token_type)
            .field("expires_in", &self.expires_in)
            .finish()
    }
}

impl OAuthToken {
    /// Refresh delay: `expires_in * 0.8` (at least 1s), or `default` when no `expires_in`.
    #[must_use]
    pub fn refresh_after(&self, default: Duration) -> Duration {
        match self.expires_in {
            Some(secs) => {
                Duration::from_millis(secs.saturating_mul(800)).max(Duration::from_secs(1))
            }
            None => default,
        }
    }
}

#[derive(Deserialize, Default, Zeroize, ZeroizeOnDrop)]
struct RawTokenResponse {
    #[serde(default)]
    access_token: Option<String>,
    #[serde(default)]
    #[zeroize(skip)]
    token_type: Option<String>,
    #[serde(default)]
    #[zeroize(skip)]
    expires_in: Option<Value>,
    #[serde(default)]
    #[zeroize(skip)]
    error: Option<String>,
}

/// Parse an OAuth2 token endpoint JSON response (RFC 6749 §5.1 / §5.2).
///
/// `expires_in` may be a JSON number or numeric string. Error responses yield
/// [`JwtError::TokenResponse`] with the `error` code only (never the body).
pub fn parse_token_response(body: &[u8]) -> Result<OAuthToken, JwtError> {
    let mut raw: RawTokenResponse = serde_json::from_slice(body)
        .map_err(|_| JwtError::TokenResponse("body is not a JSON object".to_string()))?;
    if let Some(err) = raw.error.as_deref() {
        return Err(JwtError::TokenResponse(format!(
            "token endpoint returned error '{}'",
            clip(err)
        )));
    }
    let access_token = raw.access_token.take().unwrap_or_default();
    if access_token.is_empty() {
        let mut access_token = access_token;
        access_token.zeroize();
        return Err(JwtError::TokenResponse(
            "missing or empty access_token".to_string(),
        ));
    }
    let token_type = raw
        .token_type
        .take()
        .filter(|t| !t.is_empty())
        .unwrap_or_else(|| "Bearer".to_string());
    let expires_in = match raw.expires_in.take() {
        None | Some(Value::Null) => None,
        Some(Value::Number(n)) => n
            .as_u64()
            .or_else(|| n.as_f64().filter(|f| *f >= 0.0).map(|f| f as u64)),
        Some(Value::String(s)) => s.trim().parse::<u64>().ok(),
        Some(_) => None,
    };
    Ok(OAuthToken {
        access_token,
        token_type,
        expires_in,
    })
}

// ---------------------------------------------------------------------------
// GCP service accounts
// ---------------------------------------------------------------------------

/// A Google Cloud service-account JSON key.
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

// ---------------------------------------------------------------------------
// Verification
// ---------------------------------------------------------------------------

/// Decoded (unverified) JOSE header.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct JwsHeader {
    /// `alg` value as presented (not yet allowlisted).
    pub alg: String,
    /// Optional `kid`.
    pub kid: Option<String>,
    /// Optional `typ`.
    pub typ: Option<String>,
}

fn split_compact(token: &str) -> Result<[&str; 3], JwtError> {
    if token.len() > MAX_JWT_BYTES {
        return Err(JwtError::Malformed(format!(
            "token exceeds {MAX_JWT_BYTES} bytes"
        )));
    }
    let mut parts = token.split('.');
    match (parts.next(), parts.next(), parts.next(), parts.next()) {
        (Some(h), Some(p), Some(s), None) if !h.is_empty() && !p.is_empty() => Ok([h, p, s]),
        _ => Err(JwtError::Malformed(
            "expected three '.'-separated segments".to_string(),
        )),
    }
}

fn b64_segment(seg: &str, what: &str) -> Result<Vec<u8>, JwtError> {
    URL_SAFE_NO_PAD
        .decode(seg.as_bytes())
        .map_err(|_| JwtError::Malformed(format!("{what} is not base64url (no padding)")))
}

/// Decode the JOSE header without verifying the signature. Rejects `crit` headers.
pub fn decode_unverified_header(token: &str) -> Result<JwsHeader, JwtError> {
    let [h, _, _] = split_compact(token)?;
    let raw = b64_segment(h, "header")?;
    let header: Value = serde_json::from_slice(&raw)
        .map_err(|_| JwtError::Malformed("header is not JSON".to_string()))?;
    let obj = header
        .as_object()
        .ok_or_else(|| JwtError::Malformed("header is not a JSON object".to_string()))?;
    if obj.contains_key("crit") {
        return Err(JwtError::Malformed(
            "'crit' header extensions are not supported".to_string(),
        ));
    }
    let alg = obj
        .get("alg")
        .and_then(Value::as_str)
        .ok_or_else(|| JwtError::Malformed("header 'alg' missing or not a string".to_string()))?
        .to_string();
    let opt_str = |k: &str| -> Result<Option<String>, JwtError> {
        match obj.get(k) {
            None => Ok(None),
            Some(Value::String(s)) => Ok(Some(s.clone())),
            Some(_) => Err(JwtError::Malformed(format!("header '{k}' is not a string"))),
        }
    };
    Ok(JwsHeader {
        alg,
        kid: opt_str("kid")?,
        typ: opt_str("typ")?,
    })
}

/// Verify a compact JWS against `jwk` and return its JSON-object claims.
///
/// Enforces the `RS256 | ES256 | EdDSA` allowlist and the JWK binding
/// ([`Jwk::check_binding`]). Claim semantics (`exp`, `iss`, ...) are NOT checked here.
pub fn verify_jws(token: &str, jwk: &Jwk) -> Result<Value, JwtError> {
    let header = decode_unverified_header(token)?;
    let alg = JwtAlg::parse(&header.alg)?;
    jwk.check_binding(alg)?;
    let [h, p, s] = split_compact(token)?;
    let sig = b64_segment(s, "signature")?;
    let signing_input_len = h.len() + 1 + p.len();
    jwk.verify_signature(alg, &token.as_bytes()[..signing_input_len], &sig)?;
    let payload = b64_segment(p, "payload")?;
    let claims: Value = serde_json::from_slice(&payload)
        .map_err(|_| JwtError::Malformed("payload is not JSON".to_string()))?;
    if !claims.is_object() {
        return Err(JwtError::Malformed(
            "payload is not a JSON object".to_string(),
        ));
    }
    Ok(claims)
}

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

    fn verify_signature(&self, alg: JwtAlg, msg: &[u8], sig: &[u8]) -> Result<(), JwtError> {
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

#[cfg(test)]
pub(crate) mod tests {
    use super::*;

    /// ring's public 2048-bit RSA test key (`ring/tests/rsa_test_private_key_2048.p8`), stored
    /// without PEM armor; test-only, never a real credential.
    const RING_TEST_RSA_PKCS8_B64: &str = concat!(
        "MIIEvgIBADANBgkqhkiG9w0BAQEFAASCBKgwggSkAgEAAoIBAQDIp4UApaJQ247T",
        "bIW43Pg8S+GVMRT6qsdhbg6iSSL6a3qwH4VYLIFcw73rXtRnYrxTasyqi3JwWwDO",
        "8xay7FCPuWlyQbnjQjhBnMz3M57riwYhR69PWTL2E9m8CucL9tVtRDLoPhN2dYdT",
        "G/qd1WUxdBJEvnXovJImufpEtLihATWNfou3XQxySk8R7Od3diY/rv55YS6x1xZG",
        "536JgoZr4UAOr8NYDTE5tBqqc4AYc3LyLjW9VbKISWFlyIHtFU1YESRcUtVswJ1J",
        "FtTypQvPWuCiY39M+mv52q/BE9uoODtt19pt2Nsi2FEKjTEVmDMIkJoaAzJReqVe",
        "iW4VQkmzAgMBAAECggEAI6TukZDa5rY6BwDOOGq4hi2Moy4W5fiUdpBQdS+80PNq",
        "1gKjc2hkipATGs67uKnnfoIIXXtsFt1zpU+1ho9IOF/dhXh7hw1qZO1v07IN1xXZ",
        "Puw3DkdwMBqSoT7mkE+G1mQ5DtyIJJD4OyFLQeJ4mXJfFGspEvD8nXiIJtBbw+3c",
        "MzbUJRYwTWfTxIHfkq7uuXUs1zn3hGm1Ku3WIQo/e3+y1eiecSTqJqrGGWLtZjB6",
        "689c59RI0leT6jM4tizOIQ3BkUXAetn/HRFbKZRcNFhh0e7+G6QIVTFX/wXHbLZs",
        "JWkPzHxNX2USoWqgpnmgiGZSGTbAt/CJ492NeX0K8QKBgQD4W6jcKVAjlu6SKrhV",
        "lhO8RdjYs4IC+Mi4/1eyhvCtgtPhrHxWb/5zHPrlYZrt3E5rdhvcshNkcOM9cS1M",
        "xwPCnJshs+eWnjXwkl+tWy3ceroc21xAhu9XHrPqNLuyX04YHV/B0Rg23aC+/C8a",
        "Qmikq30yeLxFpTiz0jQdSDgnFwKBgQDO1BfuiMQBoDRDYfUx3NfwJXcw5AX81U62",
        "5OU5aOZc5WBC3I/F4W5S5r3D3CbsiunD+JGxxEuR+xFjSinxQkT9hQ/Vjp5PX53w",
        "J1WmGQmM/VyBlSN6htfCR/Y8ra9nuUiV1qphlTrckdy1wY2VreK/RG3QZcFRlrlv",
        "+mFWGXaTxQKBgQC/yYCHq3uQUDChPU4mAYPyAvomtdBzXQ0cF0rwuVXIl9vpTNqj",
        "oU6cNEfntM0AW/1O7OEtN3LUQHyq6Ogzfwf/VBJUH2p6nGhJA6/Q3jV3Kmrod9kw",
        "l0LiQvpqpRhA8WoMIzrcIA0T6WgFtBbnr1rBtxAyVpwFKEa2TmAiMK/0NwKBgDW7",
        "gCQmP9W0Sx+eWVcE6symzxpSgwO2XubA/JQ3nnFP3fxA1NExybmb3Hz/utUFGcoh",
        "z6gBOSjJszC6Wb8l2kqKwRxYGuTAEIYNkgC+zG5mfBvmJPt2AKOmkmAdN06ZIjRb",
        "OpRzcoFPG6nUiPXz4M6T9nuHk/ugTri6sYLuxpGJAoGBALI0mlazlyncjdZYq8GN",
        "nN8HaQu6uMahky1cgJjnN5LSq8jC03gEhHwyPlFSmjKVXD0En2YyQC5dEZAtFde7",
        "6EJMAqtU3ZbEDADY/0H1ajcguEPUXBtey/xQ2y5tWgsXtaF0PeIfamGlgC2pAnH7",
        "2m5MbRKuM5IiUql/qXNlOreq",
    );

    pub(crate) fn pem(label: &str, der: &[u8]) -> String {
        let b64 = STANDARD.encode(der);
        let mut out = format!("-----BEGIN {label}-----\n");
        for chunk in b64.as_bytes().chunks(64) {
            out.push_str(std::str::from_utf8(chunk).unwrap());
            out.push('\n');
        }
        out.push_str(&format!("-----END {label}-----\n"));
        out
    }

    pub(crate) fn rsa_pkcs8_der() -> Vec<u8> {
        STANDARD.decode(RING_TEST_RSA_PKCS8_B64).unwrap()
    }

    pub(crate) fn rsa_key() -> JwtSigningKey {
        JwtSigningKey::from_pem(
            pem("PRIVATE KEY", &rsa_pkcs8_der()).as_bytes(),
            JwtAlg::Rs256,
        )
        .expect("rsa pkcs8")
    }

    pub(crate) fn ec_key() -> JwtSigningKey {
        let doc = EcdsaKeyPair::generate_pkcs8(
            &signature::ECDSA_P256_SHA256_FIXED_SIGNING,
            &SystemRandom::new(),
        )
        .unwrap();
        JwtSigningKey::from_pem(pem("PRIVATE KEY", doc.as_ref()).as_bytes(), JwtAlg::Es256)
            .expect("ec pkcs8")
    }

    pub(crate) fn ed_key() -> JwtSigningKey {
        let doc = Ed25519KeyPair::generate_pkcs8(&SystemRandom::new()).unwrap();
        JwtSigningKey::from_pem(pem("PRIVATE KEY", doc.as_ref()).as_bytes(), JwtAlg::EdDsa)
            .expect("ed25519 pkcs8")
    }

    pub(crate) fn b64(v: &Value) -> String {
        URL_SAFE_NO_PAD.encode(serde_json::to_vec(v).unwrap())
    }

    fn sample_claims() -> Value {
        serde_json::json!({"sub": "user-1", "iss": "https://idp.example.com", "n": 1})
    }

    #[test]
    fn alg_parse_allowlist_rejects_none_hs256_and_case_variants() {
        assert_eq!(JwtAlg::parse("RS256").unwrap(), JwtAlg::Rs256);
        assert_eq!("ES256".parse::<JwtAlg>().unwrap(), JwtAlg::Es256);
        assert_eq!(JwtAlg::parse("EdDSA").unwrap().as_str(), "EdDSA");
        for bad in ["none", "HS256", "HS512", "rs256", "PS256", "ES384", ""] {
            assert!(
                matches!(JwtAlg::parse(bad), Err(JwtError::UnsupportedAlg(_))),
                "{bad} must be rejected"
            );
        }
    }

    #[test]
    fn round_trip_sign_verify_all_algs() {
        for key in [rsa_key(), ec_key(), ed_key()] {
            let jwk = key.public_jwk(Some("k1"));
            let token = sign_jwt(Some("k1"), &sample_claims(), &key).unwrap();
            assert_eq!(token.split('.').count(), 3);
            assert!(!token.contains('='));
            let header = decode_unverified_header(&token).unwrap();
            assert_eq!(header.alg, key.alg().as_str());
            assert_eq!(header.kid.as_deref(), Some("k1"));
            assert_eq!(header.typ.as_deref(), Some("JWT"));
            let claims = verify_jws(&token, &jwk).unwrap();
            assert_eq!(claims, sample_claims());
        }
    }

    #[test]
    fn es256_signature_is_fixed_length_r_s() {
        let key = ec_key();
        let token = sign_jwt(None, &sample_claims(), &key).unwrap();
        let sig = URL_SAFE_NO_PAD
            .decode(token.rsplit('.').next().unwrap())
            .unwrap();
        assert_eq!(sig.len(), 64);
    }

    #[test]
    fn alg_none_and_hs256_tokens_rejected() {
        let jwk = rsa_key().public_jwk(None);
        let payload = b64(&sample_claims());
        for alg in ["none", "HS256"] {
            let header = b64(&serde_json::json!({"alg": alg, "typ": "JWT"}));
            for sig in ["", "c2ln"] {
                let token = format!("{header}.{payload}.{sig}");
                let err = verify_jws(&token, &jwk).unwrap_err();
                assert!(matches!(err, JwtError::UnsupportedAlg(_)), "{alg}: {err}");
            }
        }
        // An HS256 token must never be verified against an `oct` key either.
        let oct = Jwk {
            kty: "oct".to_string(),
            ..Jwk::default()
        };
        let header = b64(&serde_json::json!({"alg": "HS256"}));
        assert!(verify_jws(&format!("{header}.{payload}.c2ln"), &oct).is_err());
    }

    #[test]
    fn tampered_payload_and_signature_rejected() {
        for key in [rsa_key(), ec_key(), ed_key()] {
            let jwk = key.public_jwk(None);
            let token = sign_jwt(None, &sample_claims(), &key).unwrap();
            let parts: Vec<&str> = token.split('.').collect();

            let forged = b64(&serde_json::json!({"sub": "admin", "n": 1}));
            let tampered = format!("{}.{}.{}", parts[0], forged, parts[2]);
            assert_eq!(
                verify_jws(&tampered, &jwk).unwrap_err(),
                JwtError::BadSignature
            );

            let mut sig = URL_SAFE_NO_PAD.decode(parts[2]).unwrap();
            sig[5] ^= 0x01;
            let tampered = format!("{}.{}.{}", parts[0], parts[1], URL_SAFE_NO_PAD.encode(&sig));
            assert_eq!(
                verify_jws(&tampered, &jwk).unwrap_err(),
                JwtError::BadSignature
            );

            let stripped = format!("{}.{}.", parts[0], parts[1]);
            assert!(verify_jws(&stripped, &jwk).is_err());
        }
    }

    #[test]
    fn wrong_key_rejected() {
        let token = sign_jwt(None, &sample_claims(), &ed_key()).unwrap();
        let other = ed_key().public_jwk(None);
        assert_eq!(
            verify_jws(&token, &other).unwrap_err(),
            JwtError::BadSignature
        );
    }

    #[test]
    fn jwk_alg_use_kty_key_ops_and_curve_mismatch_rejected() {
        let key = rsa_key();
        let token = sign_jwt(None, &sample_claims(), &key).unwrap();
        let good = key.public_jwk(None);
        assert!(verify_jws(&token, &good).is_ok());

        let cases = [
            Jwk {
                alg: Some("ES256".to_string()),
                ..good.clone()
            },
            Jwk {
                alg: Some("HS256".to_string()),
                ..good.clone()
            },
            Jwk {
                use_: Some("enc".to_string()),
                ..good.clone()
            },
            Jwk {
                kty: "EC".to_string(),
                ..good.clone()
            },
            Jwk {
                kty: "oct".to_string(),
                ..good.clone()
            },
            Jwk {
                key_ops: Some(vec!["encrypt".to_string()]),
                ..good.clone()
            },
        ];
        for jwk in cases {
            assert!(
                matches!(verify_jws(&token, &jwk), Err(JwtError::KeyMismatch(_))),
                "{jwk:?}"
            );
        }

        // Unbound JWK (no use/alg) is accepted when kty matches.
        let unbound = Jwk {
            use_: None,
            alg: None,
            ..good
        };
        assert!(verify_jws(&token, &unbound).is_ok());

        let ec = ec_key();
        let ec_token = sign_jwt(None, &sample_claims(), &ec).unwrap();
        let wrong_crv = Jwk {
            crv: Some("P-384".to_string()),
            ..ec.public_jwk(None)
        };
        assert!(matches!(
            verify_jws(&ec_token, &wrong_crv),
            Err(JwtError::KeyMismatch(_))
        ));
        // ES256 token vs RSA JWK.
        assert!(matches!(
            verify_jws(&ec_token, &key.public_jwk(None)),
            Err(JwtError::KeyMismatch(_))
        ));
    }

    #[test]
    fn crit_header_and_malformed_tokens_rejected() {
        let payload = b64(&sample_claims());
        let header = b64(&serde_json::json!({"alg": "RS256", "crit": ["b64"], "b64": false}));
        assert!(matches!(
            decode_unverified_header(&format!("{header}.{payload}.c2ln")),
            Err(JwtError::Malformed(_))
        ));
        for bad in ["", "a.b", "a.b.c.d", "!!!.e30.c2ln", "e30=.e30.c2ln"] {
            assert!(decode_unverified_header(bad).is_err(), "{bad}");
        }
        let huge = "a".repeat(MAX_JWT_BYTES + 1);
        assert!(decode_unverified_header(&huge).is_err());
    }

    #[test]
    fn errors_never_echo_the_token() {
        let jwk = rsa_key().public_jwk(None);
        let header = b64(&serde_json::json!({"alg": "none"}));
        let token = format!("{header}.{}.SECRETSIG", b64(&sample_claims()));
        let msg = verify_jws(&token, &jwk).unwrap_err().to_string();
        assert!(!msg.contains(&header));
        assert!(!msg.contains("SECRETSIG"));
    }

    #[test]
    fn sec1_ec_pem_rejected_with_conversion_hint() {
        let pem_text = pem("EC PRIVATE KEY", b"not-a-real-key");
        let err = JwtSigningKey::from_pem(pem_text.as_bytes(), JwtAlg::Es256).unwrap_err();
        assert_eq!(err, JwtError::Sec1EcKeyUnsupported);
        let msg = err.to_string();
        assert!(msg.contains("PKCS#8"));
        assert!(msg.contains("openssl pkcs8 -topk8"));
    }

    #[test]
    fn encrypted_and_missing_pem_rejected() {
        let enc = pem("ENCRYPTED PRIVATE KEY", b"not-a-real-key");
        assert!(matches!(
            JwtSigningKey::from_pem(enc.as_bytes(), JwtAlg::Rs256),
            Err(JwtError::InvalidKey(_))
        ));
        let cert_only = pem("CERTIFICATE", b"not-a-cert");
        assert!(matches!(
            JwtSigningKey::from_pem(cert_only.as_bytes(), JwtAlg::Rs256),
            Err(JwtError::InvalidKey(_))
        ));
        // Wrong algorithm for the key type.
        let ed_doc = Ed25519KeyPair::generate_pkcs8(&SystemRandom::new()).unwrap();
        assert!(matches!(
            JwtSigningKey::from_pem(
                pem("PRIVATE KEY", ed_doc.as_ref()).as_bytes(),
                JwtAlg::Rs256
            ),
            Err(JwtError::InvalidKey(_))
        ));
    }

    #[test]
    fn pkcs1_rsa_pem_accepted_and_matches_pkcs8() {
        let der = rsa_pkcs8_der();
        // PKCS#8 header for rsaEncryption is 26 bytes; the OCTET STRING holds the PKCS#1 key.
        assert_eq!(&der[22..24], &[0x04, 0x82]);
        let pkcs1 = &der[26..];
        let pkcs1_pem = pem("RSA PRIVATE KEY", pkcs1);
        // Leading non-key PEM blocks are skipped.
        let bundle = format!("{}{}", pem("CERTIFICATE", b"ignored"), pkcs1_pem);
        let key = JwtSigningKey::from_pem(bundle.as_bytes(), JwtAlg::Rs256).unwrap();
        assert_eq!(key.public_jwk(None), rsa_key().public_jwk(None));
        let token = sign_jwt(None, &sample_claims(), &key).unwrap();
        assert!(verify_jws(&token, &rsa_key().public_jwk(None)).is_ok());

        assert!(matches!(
            JwtSigningKey::from_pem(pkcs1_pem.as_bytes(), JwtAlg::Es256),
            Err(JwtError::InvalidKey(_))
        ));
    }

    #[test]
    fn signing_key_debug_is_redacted() {
        let pem_text = pem("PRIVATE KEY", &rsa_pkcs8_der());
        let key = JwtSigningKey::from_pem(pem_text.as_bytes(), JwtAlg::Rs256).unwrap();
        let dbg = format!("{key:?}");
        assert!(dbg.contains(REDACTED));
        assert!(!dbg.contains(&RING_TEST_RSA_PKCS8_B64[40..80]));
    }

    #[test]
    fn assertion_claims_have_random_jti_and_registered_claims_win() {
        let now = UNIX_EPOCH + Duration::from_secs(1_700_000_000);
        let mut extra = Map::new();
        extra.insert("iss".to_string(), Value::from("attacker"));
        extra.insert("tenant".to_string(), Value::from("t1"));
        let a = build_assertion_claims(
            "client-a",
            "svc",
            "https://auth.example.com/token",
            Duration::from_secs(300),
            now,
            Some(&extra),
        );
        assert_eq!(a["iss"], "client-a");
        assert_eq!(a["sub"], "svc");
        assert_eq!(a["aud"], "https://auth.example.com/token");
        assert_eq!(a["iat"], 1_700_000_000u64);
        assert_eq!(a["exp"], 1_700_000_300u64);
        assert_eq!(a["tenant"], "t1");
        let jti = a["jti"].as_str().unwrap();
        assert_eq!(jti.len(), 32);
        assert!(jti.chars().all(|c| c.is_ascii_hexdigit()));
        let b = build_assertion_claims("c", "s", "a", Duration::from_secs(1), now, None);
        assert_ne!(a["jti"], b["jti"]);
    }

    #[test]
    fn oauth_forms_are_urlencoded() {
        let form = client_credentials_form(
            "client id",
            "test-secret-not-real&x=1",
            Some("read write"),
            Some("https://api.example.com"),
        );
        assert_eq!(
            form,
            "grant_type=client_credentials&client_id=client+id&\
             client_secret=test-secret-not-real%26x%3D1&scope=read+write&\
             audience=https%3A%2F%2Fapi.example.com"
        );
        assert_eq!(
            client_credentials_form("c", "s", None, None),
            "grant_type=client_credentials&client_id=c&client_secret=s"
        );
        assert_eq!(
            jwt_bearer_form("aaa.bbb.ccc", Some("x")),
            "grant_type=urn%3Aietf%3Aparams%3Aoauth%3Agrant-type%3Ajwt-bearer&\
             assertion=aaa.bbb.ccc&scope=x"
        );
        assert!(!jwt_bearer_form("a.b.c", None).contains("scope"));
    }

    #[test]
    fn token_response_parsing_and_refresh_after() {
        let tok = parse_token_response(
            br#"{"access_token":"test-token-not-real","token_type":"bearer","expires_in":3600}"#,
        )
        .unwrap();
        assert_eq!(tok.access_token, "test-token-not-real");
        assert_eq!(tok.token_type, "bearer");
        assert_eq!(tok.expires_in, Some(3600));
        assert_eq!(
            tok.refresh_after(Duration::from_secs(5)),
            Duration::from_secs(2880)
        );
        let dbg = format!("{tok:?}");
        assert!(dbg.contains(REDACTED));
        assert!(!dbg.contains("test-token-not-real"));

        let s = parse_token_response(br#"{"access_token":"t","expires_in":"10"}"#).unwrap();
        assert_eq!(s.token_type, "Bearer");
        assert_eq!(s.expires_in, Some(10));
        assert_eq!(
            s.refresh_after(Duration::from_secs(5)),
            Duration::from_secs(8)
        );

        let zero = parse_token_response(br#"{"access_token":"t","expires_in":0}"#).unwrap();
        assert_eq!(
            zero.refresh_after(Duration::from_secs(5)),
            Duration::from_secs(1)
        );

        let none = parse_token_response(br#"{"access_token":"t"}"#).unwrap();
        assert_eq!(none.expires_in, None);
        assert_eq!(
            none.refresh_after(Duration::from_secs(42)),
            Duration::from_secs(42)
        );

        let err = parse_token_response(
            br#"{"error":"invalid_client","error_description":"test-secret-not-real"}"#,
        )
        .unwrap_err();
        assert!(err.to_string().contains("invalid_client"));
        assert!(!err.to_string().contains("test-secret-not-real"));
        assert!(parse_token_response(br#"{"access_token":""}"#).is_err());
        assert!(parse_token_response(b"not json").is_err());
        assert!(parse_token_response(b"[]").is_err());
    }

    fn sa_json(token_uri: Option<&str>) -> Vec<u8> {
        let mut v = serde_json::json!({
            "type": "service_account",
            "project_id": "demo-project",
            "private_key_id": "kid-123",
            "private_key": pem("PRIVATE KEY", &rsa_pkcs8_der()),
            "client_email": "svc@demo-project.iam.gserviceaccount.com",
            "client_id": "1234",
        });
        if let Some(uri) = token_uri {
            v["token_uri"] = Value::from(uri);
        }
        serde_json::to_vec(&v).unwrap()
    }

    #[test]
    fn gcp_service_account_parse_and_assertion_verifies() {
        let sa = GcpServiceAccountKey::from_json(&sa_json(None)).unwrap();
        assert_eq!(sa.client_email, "svc@demo-project.iam.gserviceaccount.com");
        assert_eq!(sa.private_key_id.as_deref(), Some("kid-123"));
        assert_eq!(sa.token_uri, GCP_DEFAULT_TOKEN_URI);

        let dbg = format!("{sa:?}");
        assert!(dbg.contains(REDACTED));
        assert!(!dbg.contains("BEGIN PRIVATE KEY"));
        assert!(!dbg.contains(&RING_TEST_RSA_PKCS8_B64[40..80]));

        let now = UNIX_EPOCH + Duration::from_secs(1_700_000_000);
        let scope = "https://www.googleapis.com/auth/devstorage.read_only";
        let assertion = sa.gcp_assertion(scope, now).unwrap();
        let header = decode_unverified_header(&assertion).unwrap();
        assert_eq!(header.alg, "RS256");
        assert_eq!(header.kid.as_deref(), Some("kid-123"));
        let claims = verify_jws(&assertion, &rsa_key().public_jwk(Some("kid-123"))).unwrap();
        assert_eq!(claims["iss"], "svc@demo-project.iam.gserviceaccount.com");
        assert_eq!(claims["scope"], scope);
        assert_eq!(claims["aud"], GCP_DEFAULT_TOKEN_URI);
        assert_eq!(claims["iat"], 1_700_000_000u64);
        assert_eq!(claims["exp"], 1_700_003_600u64);

        let custom =
            GcpServiceAccountKey::from_json(&sa_json(Some("https://oauth2.example.test/token")))
                .unwrap();
        let claims = verify_jws(
            &custom.gcp_assertion("s", now).unwrap(),
            &rsa_key().public_jwk(None),
        )
        .unwrap();
        assert_eq!(claims["aud"], "https://oauth2.example.test/token");
    }

    #[test]
    fn gcp_service_account_rejects_bad_input() {
        assert!(GcpServiceAccountKey::from_json(b"{}").is_err());
        assert!(GcpServiceAccountKey::from_json(b"nope").is_err());
        let mut v: Value = serde_json::from_slice(&sa_json(None)).unwrap();
        v["type"] = Value::from("authorized_user");
        assert!(GcpServiceAccountKey::from_json(&serde_json::to_vec(&v).unwrap()).is_err());
        let mut v: Value = serde_json::from_slice(&sa_json(None)).unwrap();
        v["private_key"] = Value::from(pem("EC PRIVATE KEY", b"x"));
        let err = GcpServiceAccountKey::from_json(&serde_json::to_vec(&v).unwrap()).unwrap_err();
        assert_eq!(err, JwtError::Sec1EcKeyUnsupported);
    }

    #[test]
    fn jwk_set_parses_mixed_keys() {
        let ed = ed_key();
        let set = JwkSet {
            keys: vec![
                Jwk {
                    kty: "oct".to_string(),
                    kid: Some("sym".to_string()),
                    ..Jwk::default()
                },
                ed.public_jwk(Some("ed")),
            ],
        };
        let json = serde_json::to_vec(&set).unwrap();
        let parsed = JwkSet::from_json(&json).unwrap();
        assert_eq!(parsed, set);
        assert!(parsed.find("ed").unwrap().is_compatible(JwtAlg::EdDsa));
        assert!(!parsed.find("sym").unwrap().is_compatible(JwtAlg::EdDsa));
        assert!(parsed.find("missing").is_none());
        assert!(
            JwkSet::from_json(br#"{"keys":[{"kty":"RSA","x5c":["abc"],"n":"AQ","e":"AQAB"}]}"#)
                .is_ok()
        );
        assert!(JwkSet::from_json(b"{}").is_err());
    }
}

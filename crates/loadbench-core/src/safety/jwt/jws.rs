//! Compact JWS framing, unverified header decoding, and signature verification.

use base64::Engine;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use serde_json::Value;

use super::jwk::Jwk;
use super::types::{JwtAlg, JwtError, MAX_JWT_BYTES};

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

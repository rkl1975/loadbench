//! OAuth2 form builders and token endpoint response parsing (RFC 6749 / RFC 7523).

use std::fmt;
use std::time::Duration;

use serde::Deserialize;
use serde_json::Value;
use zeroize::{Zeroize, ZeroizeOnDrop};

use crate::safety::taint::REDACTED;

use super::types::{JWT_BEARER_GRANT_TYPE, JwtError, clip};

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

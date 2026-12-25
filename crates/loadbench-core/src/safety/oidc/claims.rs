//! RBAC role ordering, role-claim extraction, and registered-claim validation.

use std::fmt;
use std::time::SystemTime;

use serde::{Deserialize, Serialize};
use serde_json::Value;

use crate::safety::jwt::unix_secs;

use super::config::{OidcConfig, OidcError, unauth};

/// Control-plane RBAC role, ordered `Viewer < Operator < Admin`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Role {
    /// Read-only access.
    Viewer,
    /// Can start/stop runs.
    Operator,
    /// Full control.
    Admin,
}

impl Role {
    /// Parse a role name (case-insensitive, surrounding whitespace ignored).
    #[must_use]
    pub fn parse(s: &str) -> Option<Self> {
        let s = s.trim();
        if s.eq_ignore_ascii_case("viewer") {
            Some(Self::Viewer)
        } else if s.eq_ignore_ascii_case("operator") {
            Some(Self::Operator)
        } else if s.eq_ignore_ascii_case("admin") {
            Some(Self::Admin)
        } else {
            None
        }
    }

    /// Lowercase role name.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Viewer => "viewer",
            Self::Operator => "operator",
            Self::Admin => "admin",
        }
    }
}

impl fmt::Display for Role {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Extract the highest recognized [`Role`] at `role_claim`.
///
/// A top-level claim whose name equals `role_claim` verbatim (e.g. namespaced
/// `https://example.com/roles`) takes precedence; otherwise the path is walked on `.`.
/// The value may be a string or an array of strings; unrecognized entries are ignored.
#[must_use]
pub fn extract_role(claims: &Value, role_claim: &str) -> Option<Role> {
    let value = match claims.get(role_claim) {
        Some(v) => v,
        None => {
            let mut cur = claims;
            for seg in role_claim.split('.') {
                cur = cur.get(seg)?;
            }
            cur
        }
    };
    match value {
        Value::String(s) => Role::parse(s),
        Value::Array(items) => items
            .iter()
            .filter_map(Value::as_str)
            .filter_map(Role::parse)
            .max(),
        _ => None,
    }
}

/// Identity established from a verified token.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VerifiedIdentity {
    /// `sub` claim.
    pub subject: String,
    /// Highest recognized role.
    pub role: Role,
}

fn numeric_date(claims: &Value, name: &str) -> Result<Option<i64>, OidcError> {
    match claims.get(name) {
        None | Some(Value::Null) => Ok(None),
        Some(Value::Number(n)) => n
            .as_i64()
            .or_else(|| {
                n.as_f64()
                    .filter(|f| f.is_finite())
                    .map(|f| f.floor() as i64)
            })
            .map(Some)
            .ok_or_else(|| unauth(format!("'{name}' is not a valid NumericDate"))),
        Some(_) => Err(unauth(format!("'{name}' is not a number"))),
    }
}

/// Validate registered claims and resolve the caller's role.
///
/// Missing role → [`OidcError::Forbidden`]; every other failure → [`OidcError::Unauthenticated`].
pub fn validate_claims(
    claims: &Value,
    cfg: &OidcConfig,
    now: SystemTime,
) -> Result<VerifiedIdentity, OidcError> {
    if !claims.is_object() {
        return Err(unauth("claims are not a JSON object"));
    }
    let now = i64::try_from(unix_secs(now)).unwrap_or(i64::MAX);
    let leeway = i64::try_from(cfg.effective_leeway().as_secs()).unwrap_or(60);

    let exp = numeric_date(claims, "exp")?.ok_or_else(|| unauth("missing 'exp' claim"))?;
    if now > exp.saturating_add(leeway) {
        return Err(unauth("token expired"));
    }
    if let Some(nbf) = numeric_date(claims, "nbf")?
        && nbf > now.saturating_add(leeway)
    {
        return Err(unauth("token not yet valid (nbf)"));
    }

    match claims.get("iss").and_then(Value::as_str) {
        Some(iss) if iss == cfg.issuer => {}
        Some(_) => return Err(unauth("issuer mismatch")),
        None => return Err(unauth("missing 'iss' claim")),
    }

    let aud_ok = match claims.get("aud") {
        Some(Value::String(a)) => *a == cfg.audience,
        Some(Value::Array(items)) => items.iter().any(|a| a.as_str() == Some(&cfg.audience)),
        None => return Err(unauth("missing 'aud' claim")),
        Some(_) => false,
    };
    if !aud_ok {
        return Err(unauth("audience mismatch"));
    }

    let subject = claims
        .get("sub")
        .and_then(Value::as_str)
        .filter(|s| !s.is_empty())
        .ok_or_else(|| unauth("missing 'sub' claim"))?
        .to_string();

    let role = extract_role(claims, &cfg.role_claim).ok_or_else(|| {
        OidcError::Forbidden(format!(
            "no recognized role (viewer|operator|admin) in claim '{}'",
            cfg.role_claim
        ))
    })?;
    Ok(VerifiedIdentity { subject, role })
}

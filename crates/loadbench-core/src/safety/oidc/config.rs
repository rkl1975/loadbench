//! OIDC relying-party configuration, errors, and URL validation.

use std::time::Duration;

use thiserror::Error;

use crate::safety::jwt::JwtError;

/// Maximum (and default) clock-skew leeway for `exp` / `nbf`.
pub const MAX_OIDC_LEEWAY: Duration = Duration::from_secs(60);

/// Default role claim path.
pub const DEFAULT_ROLE_CLAIM: &str = "roles";

/// OIDC verification errors. Map [`OidcError::Unauthenticated`] to HTTP 401 and
/// [`OidcError::Forbidden`] to HTTP 403.
#[derive(Debug, Error, Clone, PartialEq, Eq)]
pub enum OidcError {
    /// The token is missing, malformed, unverifiable, expired, or issued for someone else.
    #[error("unauthenticated: {0}")]
    Unauthenticated(String),
    /// The token is valid but carries no recognized role.
    #[error("forbidden: {0}")]
    Forbidden(String),
}

impl OidcError {
    /// HTTP status code for this error (`401` or `403`).
    #[must_use]
    pub fn http_status(&self) -> u16 {
        match self {
            Self::Unauthenticated(_) => 401,
            Self::Forbidden(_) => 403,
        }
    }
}

impl From<JwtError> for OidcError {
    fn from(e: JwtError) -> Self {
        Self::Unauthenticated(e.to_string())
    }
}

pub(super) fn unauth(msg: impl Into<String>) -> OidcError {
    OidcError::Unauthenticated(msg.into())
}

/// OIDC relying-party configuration (no discovery: `jwks_url` is mandatory).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OidcConfig {
    /// Expected `iss` (exact string match).
    pub issuer: String,
    /// JWKS endpoint URL.
    pub jwks_url: String,
    /// Expected audience (must appear in `aud`).
    pub audience: String,
    /// Dotted path of the role claim (default `roles`, e.g. `realm_access.roles`).
    pub role_claim: String,
    /// Clock-skew leeway for `exp` / `nbf` (default and maximum 60s; larger values are clamped).
    pub leeway: Duration,
}

impl OidcConfig {
    /// Construct with default `role_claim` (`roles`) and `leeway` (60s).
    #[must_use]
    pub fn new(
        issuer: impl Into<String>,
        jwks_url: impl Into<String>,
        audience: impl Into<String>,
    ) -> Self {
        Self {
            issuer: issuer.into(),
            jwks_url: jwks_url.into(),
            audience: audience.into(),
            role_claim: DEFAULT_ROLE_CLAIM.to_string(),
            leeway: MAX_OIDC_LEEWAY,
        }
    }

    /// Set the dotted role claim path.
    #[must_use]
    pub fn with_role_claim(mut self, role_claim: impl Into<String>) -> Self {
        self.role_claim = role_claim.into();
        self
    }

    /// Set the leeway (clamped to [`MAX_OIDC_LEEWAY`]).
    #[cfg(test)]
    #[must_use]
    pub(crate) fn with_leeway(mut self, leeway: Duration) -> Self {
        self.leeway = leeway.min(MAX_OIDC_LEEWAY);
        self
    }

    /// Effective leeway (always `<= 60s`).
    #[must_use]
    pub fn effective_leeway(&self) -> Duration {
        self.leeway.min(MAX_OIDC_LEEWAY)
    }

    /// Hosts of the issuer and JWKS URLs, for [`crate::safety::ssrf_policy_for_idp`].
    pub fn idp_hosts(&self) -> Result<Vec<String>, OidcError> {
        let mut hosts = Vec::with_capacity(2);
        for (what, raw) in [("issuer", &self.issuer), ("jwks_url", &self.jwks_url)] {
            let url = url::Url::parse(raw)
                .map_err(|e| unauth(format!("invalid OIDC {what} URL: {e}")))?;
            let host = url
                .host_str()
                .ok_or_else(|| unauth(format!("OIDC {what} URL has no host")))?
                .trim_start_matches('[')
                .trim_end_matches(']')
                .to_ascii_lowercase();
            if !hosts.contains(&host) {
                hosts.push(host);
            }
        }
        Ok(hosts)
    }
}

pub(super) fn parse_http_url(what: &str, raw: &str) -> Result<url::Url, String> {
    let url = url::Url::parse(raw.trim()).map_err(|e| format!("invalid {what} URL: {e}"))?;
    if !matches!(url.scheme(), "http" | "https") {
        return Err(format!("{what} must be an http(s) URL"));
    }
    if url.host_str().is_none_or(str::is_empty) {
        return Err(format!("{what} URL has no host"));
    }
    if !url.username().is_empty() || url.password().is_some() {
        return Err(format!("{what} URL must not contain credentials"));
    }
    Ok(url)
}

/// Validate an [`OidcConfig`]: http(s) issuer, `https://` JWKS URL (plain `http://` only for
/// loopback hosts), non-empty audience and role claim.
pub fn validate_oidc_config(cfg: &OidcConfig) -> Result<(), String> {
    parse_http_url("--oidc-issuer", &cfg.issuer)?;
    let jwks = parse_http_url("--jwks-url", &cfg.jwks_url)?;
    let loopback = jwks.host().is_some_and(|h| {
        crate::util::net::is_loopback_host(
            &h.to_owned(),
            crate::util::net::LoopbackOptions::default(),
        )
    });
    if jwks.scheme() != "https" && !loopback {
        return Err(
            "--jwks-url must use https:// (http:// is only accepted for loopback hosts)"
                .to_string(),
        );
    }
    if cfg.audience.trim().is_empty() {
        return Err("--oidc-audience must not be empty".to_string());
    }
    if cfg.role_claim.trim().is_empty() {
        return Err("--oidc-role-claim must not be empty".to_string());
    }
    Ok(())
}

//! OIDC bearer-token verification against a pinned JWKS (no discovery) with
//! `viewer < operator < admin` RBAC role extraction (ADR-0015 Driver 1, #148 / #178).
//!
//! - Signatures: [`crate::safety::jwt::verify_jws`] (`RS256 | ES256 | EdDSA`, JWK binding).
//! - Claims: mandatory `exp` (leeway `<= 60s`), `nbf` when present, exact `iss`, `aud`
//!   string-or-array, non-empty `sub`, and a recognized role at a dotted claim path.
//! - JWKS: [`JwksCache`] refreshes on unknown `kid` at most once per cooldown (`>= 60s`) and
//!   rejects bodies over [`MAX_JWKS_BYTES`]. HTTP fetching is injected by the caller, which must
//!   use [`crate::safety::ssrf_policy_for_idp`] (`max_redirects: 0`).
//! - Errors separate [`OidcError::Unauthenticated`] (HTTP 401) from [`OidcError::Forbidden`]
//!   (HTTP 403) and never contain the token.

use std::fmt;
use std::future::Future;
use std::pin::Pin;
use std::sync::Arc;
use std::time::{Duration, SystemTime};

use http::{HeaderMap, HeaderValue, Method, Uri, header};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use thiserror::Error;
use tokio::sync::{Mutex, RwLock};
use tokio::time::Instant;

use crate::safety::SsrfPolicy;
use crate::safety::jwt::{
    Jwk, JwkSet, JwtAlg, JwtError, decode_unverified_header, unix_secs, verify_jws,
};
use crate::transport::{
    DnsMode, DnsResolver, RequestBody, ShutdownController, TlsOptions, TransportConfig,
    TransportPool, TransportRequest, TransportTimeouts,
};

/// Maximum accepted JWKS response body (256 KiB).
pub const MAX_JWKS_BYTES: usize = 256 * 1024;

/// Maximum (and default) clock-skew leeway for `exp` / `nbf`.
pub const MAX_OIDC_LEEWAY: Duration = Duration::from_secs(60);

/// Minimum unknown-`kid` JWKS refresh cooldown.
pub const MIN_JWKS_REFRESH_COOLDOWN: Duration = Duration::from_secs(60);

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

fn unauth(msg: impl Into<String>) -> OidcError {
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
    #[must_use]
    pub fn with_leeway(mut self, leeway: Duration) -> Self {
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

#[derive(Debug, Default)]
struct JwksState {
    set: JwkSet,
    last_attempt: Option<Instant>,
}

/// Thread-safe JWKS cache with unknown-`kid` refresh cooldown and body cap.
///
/// The first verification always fetches. Afterwards a refetch happens only when the needed
/// key is missing and at least `cooldown` has elapsed since the last fetch *attempt*
/// (successful or not), so a flood of unknown-`kid` tokens cannot amplify into IdP traffic.
#[derive(Debug)]
pub struct JwksCache {
    state: RwLock<JwksState>,
    refresh_lock: Mutex<()>,
    cooldown: Duration,
}

impl Default for JwksCache {
    fn default() -> Self {
        Self::new(MIN_JWKS_REFRESH_COOLDOWN)
    }
}

enum KeyLookup {
    Found(Box<Jwk>),
    Missing(String),
}

impl JwksCache {
    /// Create a cache; `cooldown` is clamped to at least [`MIN_JWKS_REFRESH_COOLDOWN`].
    #[must_use]
    pub fn new(cooldown: Duration) -> Self {
        Self::new_unclamped_for_tests(cooldown.max(MIN_JWKS_REFRESH_COOLDOWN))
    }

    /// Test-only constructor that skips the 60s cooldown floor. Never use in production.
    #[doc(hidden)]
    #[must_use]
    pub fn new_unclamped_for_tests(cooldown: Duration) -> Self {
        Self {
            state: RwLock::new(JwksState::default()),
            refresh_lock: Mutex::new(()),
            cooldown,
        }
    }

    /// Configured refresh cooldown.
    #[must_use]
    pub fn cooldown(&self) -> Duration {
        self.cooldown
    }

    /// Number of keys currently cached.
    pub async fn key_count(&self) -> usize {
        self.state.read().await.set.keys.len()
    }

    fn lookup(set: &JwkSet, alg: JwtAlg, kid: Option<&str>) -> KeyLookup {
        match kid {
            Some(kid) => match set.find(kid) {
                Some(k) => KeyLookup::Found(Box::new(k.clone())),
                None => KeyLookup::Missing("unknown signing key id".to_string()),
            },
            None => {
                let mut compatible = set.keys.iter().filter(|k| k.is_compatible(alg));
                match (compatible.next(), compatible.next()) {
                    (Some(k), None) => KeyLookup::Found(Box::new(k.clone())),
                    (None, _) => KeyLookup::Missing("no compatible signing key".to_string()),
                    (Some(_), Some(_)) => KeyLookup::Missing(
                        "token has no 'kid' and JWKS has multiple compatible keys".to_string(),
                    ),
                }
            }
        }
    }

    async fn refresh<F, Fut>(&self, fetch: F) -> Result<(), OidcError>
    where
        F: FnOnce() -> Fut,
        Fut: Future<Output = Result<Vec<u8>, String>>,
    {
        let _guard = self.refresh_lock.lock().await;
        {
            // Another task may have refreshed while we waited for the lock.
            let state = self.state.read().await;
            if let Some(last) = state.last_attempt
                && last.elapsed() < self.cooldown
            {
                return Ok(());
            }
        }
        self.state.write().await.last_attempt = Some(Instant::now());
        let body = fetch()
            .await
            .map_err(|e| unauth(format!("JWKS fetch failed: {e}")))?;
        if body.len() > MAX_JWKS_BYTES {
            return Err(unauth(format!("JWKS body exceeds {MAX_JWKS_BYTES} bytes")));
        }
        let set = JwkSet::from_json(&body)?;
        self.state.write().await.set = set;
        Ok(())
    }

    /// Verify `token`'s signature against the cached JWKS, refreshing via `fetch` on first use
    /// or on unknown `kid` (subject to the cooldown). Returns the claims; claim semantics are
    /// checked by [`validate_claims`] / [`JwksCache::verify_and_authorize`].
    ///
    /// `fetch` must return the raw JWKS body; it is invoked at most once per call.
    pub async fn verify<F, Fut>(&self, token: &str, fetch: F) -> Result<Value, OidcError>
    where
        F: FnOnce() -> Fut,
        Fut: Future<Output = Result<Vec<u8>, String>>,
    {
        let header = decode_unverified_header(token)?;
        let alg = JwtAlg::parse(&header.alg)?;
        let kid = header.kid.as_deref();

        let (lookup, needs_refresh) = {
            let state = self.state.read().await;
            let lookup = Self::lookup(&state.set, alg, kid);
            let due = match state.last_attempt {
                None => true,
                Some(last) => last.elapsed() >= self.cooldown,
            };
            let needs = matches!(lookup, KeyLookup::Missing(_)) && due;
            (lookup, needs)
        };

        let jwk = match lookup {
            KeyLookup::Found(jwk) => jwk,
            KeyLookup::Missing(reason) if !needs_refresh => return Err(unauth(reason)),
            KeyLookup::Missing(_) => {
                self.refresh(fetch).await?;
                let state = self.state.read().await;
                match Self::lookup(&state.set, alg, kid) {
                    KeyLookup::Found(jwk) => jwk,
                    KeyLookup::Missing(reason) => return Err(unauth(reason)),
                }
            }
        };
        Ok(verify_jws(token, &jwk)?)
    }

    /// [`JwksCache::verify`] followed by [`validate_claims`].
    pub async fn verify_and_authorize<F, Fut>(
        &self,
        token: &str,
        cfg: &OidcConfig,
        now: SystemTime,
        fetch: F,
    ) -> Result<VerifiedIdentity, OidcError>
    where
        F: FnOnce() -> Fut,
        Fut: Future<Output = Result<Vec<u8>, String>>,
    {
        let claims = self.verify(token, fetch).await?;
        validate_claims(&claims, cfg, now)
    }
}

/// Boxed future returned by a [`JwksFetchFn`] (raw JWKS body or an error message).
pub type JwksFetchFuture = Pin<Box<dyn Future<Output = Result<Vec<u8>, String>> + Send>>;

/// Injected JWKS fetcher. Production fetchers come from [`transport_jwks_fetcher`].
pub type JwksFetchFn = Arc<dyn Fn() -> JwksFetchFuture + Send + Sync>;

fn parse_http_url(what: &str, raw: &str) -> Result<url::Url, String> {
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

fn is_loopback_host(url: &url::Url) -> bool {
    match url.host() {
        Some(url::Host::Ipv4(ip)) => ip.is_loopback(),
        Some(url::Host::Ipv6(ip)) => ip.is_loopback(),
        Some(url::Host::Domain(d)) => d.eq_ignore_ascii_case("localhost"),
        None => false,
    }
}

/// Validate an [`OidcConfig`]: http(s) issuer, `https://` JWKS URL (plain `http://` only for
/// loopback hosts), non-empty audience and role claim.
pub fn validate_oidc_config(cfg: &OidcConfig) -> Result<(), String> {
    parse_http_url("--oidc-issuer", &cfg.issuer)?;
    let jwks = parse_http_url("--jwks-url", &cfg.jwks_url)?;
    if jwks.scheme() != "https" && !is_loopback_host(&jwks) {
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

/// Build a JWKS fetcher that performs a single `GET jwks_url` through a fresh
/// [`TransportPool`] with `ssrf` attached (no redirects are followed: any non-2xx, including
/// 3xx, is an error) and a [`MAX_JWKS_BYTES`] response cap.
///
/// The URL is checked against `ssrf` up front, so a JWKS host outside the pinned set is
/// refused at construction time as well as at fetch time.
pub fn transport_jwks_fetcher(
    jwks_url: &str,
    ssrf: SsrfPolicy,
    tls: TlsOptions,
) -> Result<JwksFetchFn, String> {
    let url = parse_http_url("--jwks-url", jwks_url)?;
    ssrf.validate_url_pre_dns(&url)
        .map_err(|e| format!("JWKS URL refused by IdP SSRF policy: {e}"))?;
    let uri: Uri = url
        .as_str()
        .parse()
        .map_err(|e| format!("invalid --jwks-url: {e}"))?;
    Ok(Arc::new(move || {
        let uri = uri.clone();
        let ssrf = ssrf.clone();
        let tls = tls.clone();
        Box::pin(async move { fetch_jwks_once(uri, ssrf, tls).await })
    }))
}

async fn fetch_jwks_once(uri: Uri, ssrf: SsrfPolicy, tls: TlsOptions) -> Result<Vec<u8>, String> {
    let dns =
        Arc::new(DnsResolver::new(DnsMode::Cache).map_err(|e| format!("DNS resolver init: {e}"))?);
    let config = TransportConfig {
        timeouts: TransportTimeouts {
            connect: Duration::from_secs(5),
            tls: Duration::from_secs(5),
            request: Duration::from_secs(10),
            graceful_stop: Duration::from_secs(1),
        },
        tls,
        ..TransportConfig::default()
    };
    let pool = TransportPool::new(config, dns, ShutdownController::new())
        .map_err(|e| e.to_string())?
        .with_ssrf_policy(ssrf)
        .with_max_response_bytes(MAX_JWKS_BYTES);
    let mut headers = HeaderMap::new();
    headers.insert(header::ACCEPT, HeaderValue::from_static("application/json"));
    let resp = pool
        .execute(
            0,
            0,
            TransportRequest {
                method: Method::GET,
                uri,
                headers,
                body: RequestBody::Empty,
            },
            None,
        )
        .await
        .map_err(|e| e.to_string())?;
    if !resp.status.is_success() {
        return Err(format!(
            "JWKS endpoint returned HTTP {} (redirects are never followed)",
            resp.status.as_u16()
        ));
    }
    Ok(resp.body.to_vec())
}

#[cfg(test)]
#[path = "oidc_tests.rs"]
mod tests;

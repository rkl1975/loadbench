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
mod tests {
    use std::sync::Arc;
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::time::UNIX_EPOCH;

    use serde_json::json;

    use super::*;
    use crate::safety::jwt::sign_jwt;
    use crate::safety::jwt::tests::{b64, ec_key, ed_key, rsa_key};

    const ISS: &str = "https://idp.example.com/realms/lb";
    const AUD: &str = "loadbench-ui";
    const NOW: u64 = 1_700_000_000;

    fn now() -> SystemTime {
        UNIX_EPOCH + Duration::from_secs(NOW)
    }

    fn cfg() -> OidcConfig {
        OidcConfig::new(ISS, "https://keys.example.com/jwks.json", AUD)
    }

    fn claims_with(patch: Value) -> Value {
        let mut base = json!({
            "iss": ISS,
            "aud": AUD,
            "sub": "alice",
            "exp": NOW + 300,
            "iat": NOW,
            "roles": ["viewer"],
        });
        for (k, v) in patch.as_object().unwrap() {
            if v.is_null() {
                base.as_object_mut().unwrap().remove(k);
            } else {
                base[k] = v.clone();
            }
        }
        base
    }

    #[test]
    fn config_defaults_and_leeway_clamp() {
        let c = cfg();
        assert_eq!(c.role_claim, "roles");
        assert_eq!(c.leeway, Duration::from_secs(60));
        let c = c.with_leeway(Duration::from_secs(600));
        assert_eq!(c.leeway, Duration::from_secs(60));
        let mut raw = cfg();
        raw.leeway = Duration::from_secs(3600);
        assert_eq!(raw.effective_leeway(), Duration::from_secs(60));
        assert_eq!(
            cfg().idp_hosts().unwrap(),
            vec![
                "idp.example.com".to_string(),
                "keys.example.com".to_string()
            ]
        );
        assert!(OidcConfig::new("not a url", "x", "a").idp_hosts().is_err());
    }

    #[test]
    fn role_parse_and_ordering() {
        assert_eq!(Role::parse(" ADMIN "), Some(Role::Admin));
        assert_eq!(Role::parse("Operator"), Some(Role::Operator));
        assert_eq!(Role::parse("viewer"), Some(Role::Viewer));
        assert_eq!(Role::parse("root"), None);
        assert!(Role::Viewer < Role::Operator && Role::Operator < Role::Admin);
    }

    #[test]
    fn role_extraction_string_array_nested_and_highest_wins() {
        assert_eq!(
            extract_role(&json!({"roles": "Operator"}), "roles"),
            Some(Role::Operator)
        );
        assert_eq!(
            extract_role(
                &json!({"roles": ["viewer", "unknown", "admin", "operator"]}),
                "roles"
            ),
            Some(Role::Admin)
        );
        assert_eq!(
            extract_role(
                &json!({"realm_access": {"roles": ["offline_access", "operator"]}}),
                "realm_access.roles"
            ),
            Some(Role::Operator)
        );
        assert_eq!(
            extract_role(
                &json!({"https://example.com/roles": ["admin"]}),
                "https://example.com/roles"
            ),
            Some(Role::Admin)
        );
        assert_eq!(extract_role(&json!({"roles": ["nope"]}), "roles"), None);
        assert_eq!(extract_role(&json!({"roles": 3}), "roles"), None);
        assert_eq!(extract_role(&json!({}), "a.b.c"), None);
    }

    #[test]
    fn valid_claims_produce_identity() {
        let id = validate_claims(&claims_with(json!({})), &cfg(), now()).unwrap();
        assert_eq!(
            id,
            VerifiedIdentity {
                subject: "alice".to_string(),
                role: Role::Viewer
            }
        );
    }

    #[test]
    fn exp_is_mandatory_and_leeway_bounded() {
        let err = validate_claims(&claims_with(json!({"exp": null})), &cfg(), now()).unwrap_err();
        assert!(matches!(err, OidcError::Unauthenticated(_)));
        assert_eq!(err.http_status(), 401);

        // Expired 30s ago: within 60s leeway.
        assert!(validate_claims(&claims_with(json!({"exp": NOW - 30})), &cfg(), now()).is_ok());
        // Expired exactly 60s ago: still within leeway.
        assert!(validate_claims(&claims_with(json!({"exp": NOW - 60})), &cfg(), now()).is_ok());
        // Expired 61s ago: rejected.
        assert!(matches!(
            validate_claims(&claims_with(json!({"exp": NOW - 61})), &cfg(), now()),
            Err(OidcError::Unauthenticated(_))
        ));
        // Configured leeway larger than 60s is clamped.
        let mut wide = cfg();
        wide.leeway = Duration::from_secs(3600);
        assert!(validate_claims(&claims_with(json!({"exp": NOW - 120})), &wide, now()).is_err());
        // Non-numeric exp.
        assert!(validate_claims(&claims_with(json!({"exp": "soon"})), &cfg(), now()).is_err());
    }

    #[test]
    fn nbf_in_future_rejected() {
        assert!(validate_claims(&claims_with(json!({"nbf": NOW + 30})), &cfg(), now()).is_ok());
        assert!(matches!(
            validate_claims(&claims_with(json!({"nbf": NOW + 120})), &cfg(), now()),
            Err(OidcError::Unauthenticated(_))
        ));
    }

    #[test]
    fn wrong_iss_and_aud_rejected_aud_array_accepted() {
        for patch in [
            json!({"iss": "https://evil.example.com"}),
            json!({"iss": null}),
            json!({"aud": "other"}),
            json!({"aud": ["other", "x"]}),
            json!({"aud": null}),
            json!({"aud": 7}),
            json!({"sub": null}),
            json!({"sub": ""}),
        ] {
            assert!(
                matches!(
                    validate_claims(&claims_with(patch.clone()), &cfg(), now()),
                    Err(OidcError::Unauthenticated(_))
                ),
                "{patch}"
            );
        }
        assert!(
            validate_claims(&claims_with(json!({"aud": ["other", AUD]})), &cfg(), now()).is_ok()
        );
    }

    #[test]
    fn missing_role_is_forbidden_not_unauthenticated() {
        let err = validate_claims(&claims_with(json!({"roles": null})), &cfg(), now()).unwrap_err();
        assert!(matches!(err, OidcError::Forbidden(_)));
        assert_eq!(err.http_status(), 403);
        let err =
            validate_claims(&claims_with(json!({"roles": ["guest"]})), &cfg(), now()).unwrap_err();
        assert!(matches!(err, OidcError::Forbidden(_)));
        let nested = cfg().with_role_claim("realm_access.roles");
        let id = validate_claims(
            &claims_with(json!({"roles": null, "realm_access": {"roles": ["admin"]}})),
            &nested,
            now(),
        )
        .unwrap();
        assert_eq!(id.role, Role::Admin);
    }

    fn jwks_body(keys: Vec<Jwk>) -> Vec<u8> {
        serde_json::to_vec(&JwkSet { keys }).unwrap()
    }

    fn counting_fetch(
        counter: &Arc<AtomicUsize>,
        body: Vec<u8>,
    ) -> impl FnOnce() -> std::future::Ready<Result<Vec<u8>, String>> {
        let counter = Arc::clone(counter);
        move || {
            counter.fetch_add(1, Ordering::SeqCst);
            std::future::ready(Ok(body))
        }
    }

    #[tokio::test]
    async fn verify_end_to_end_all_algs() {
        for key in [rsa_key(), ec_key(), ed_key()] {
            let cache = JwksCache::default();
            let fetches = Arc::new(AtomicUsize::new(0));
            let body = jwks_body(vec![key.public_jwk(Some("k1"))]);
            let token =
                sign_jwt(Some("k1"), &claims_with(json!({"roles": "admin"})), &key).unwrap();
            let id = cache
                .verify_and_authorize(
                    &token,
                    &cfg(),
                    now(),
                    counting_fetch(&fetches, body.clone()),
                )
                .await
                .unwrap();
            assert_eq!(id.role, Role::Admin);
            // Cached: no second fetch.
            cache
                .verify_and_authorize(&token, &cfg(), now(), counting_fetch(&fetches, body))
                .await
                .unwrap();
            assert_eq!(fetches.load(Ordering::SeqCst), 1);
        }
    }

    #[tokio::test]
    async fn unknown_kid_refreshes_once_then_cooldown_blocks_refetch() {
        let old = ed_key();
        let rotated = ed_key();
        let cache = JwksCache::new(Duration::from_secs(1));
        assert_eq!(cache.cooldown(), MIN_JWKS_REFRESH_COOLDOWN);
        let fetches = Arc::new(AtomicUsize::new(0));

        let t_old = sign_jwt(Some("old"), &claims_with(json!({})), &old).unwrap();
        cache
            .verify(
                &t_old,
                counting_fetch(&fetches, jwks_body(vec![old.public_jwk(Some("old"))])),
            )
            .await
            .unwrap();
        assert_eq!(fetches.load(Ordering::SeqCst), 1);

        // Unknown kid within cooldown: no fetch, rejected.
        let t_new = sign_jwt(Some("new"), &claims_with(json!({})), &rotated).unwrap();
        let both = jwks_body(vec![
            old.public_jwk(Some("old")),
            rotated.public_jwk(Some("new")),
        ]);
        let err = cache
            .verify(&t_new, counting_fetch(&fetches, both.clone()))
            .await
            .unwrap_err();
        assert!(matches!(err, OidcError::Unauthenticated(_)));
        assert_eq!(fetches.load(Ordering::SeqCst), 1);
    }

    #[tokio::test(start_paused = true)]
    async fn unknown_kid_triggers_exactly_one_refresh_after_cooldown() {
        let old = ed_key();
        let rotated = ed_key();
        let cache = JwksCache::new_unclamped_for_tests(Duration::from_secs(5));
        let fetches = Arc::new(AtomicUsize::new(0));
        let t_old = sign_jwt(Some("old"), &claims_with(json!({})), &old).unwrap();
        cache
            .verify(
                &t_old,
                counting_fetch(&fetches, jwks_body(vec![old.public_jwk(Some("old"))])),
            )
            .await
            .unwrap();

        tokio::time::advance(Duration::from_secs(6)).await;
        let both = jwks_body(vec![
            old.public_jwk(Some("old")),
            rotated.public_jwk(Some("new")),
        ]);
        let t_new = sign_jwt(Some("new"), &claims_with(json!({})), &rotated).unwrap();
        cache
            .verify(&t_new, counting_fetch(&fetches, both.clone()))
            .await
            .unwrap();
        assert_eq!(fetches.load(Ordering::SeqCst), 2);
        assert_eq!(cache.key_count().await, 2);

        // A still-unknown kid right after the refresh is blocked by the cooldown.
        let t_ghost = sign_jwt(Some("ghost"), &claims_with(json!({})), &ed_key()).unwrap();
        assert!(
            cache
                .verify(&t_ghost, counting_fetch(&fetches, both.clone()))
                .await
                .is_err()
        );
        assert_eq!(fetches.load(Ordering::SeqCst), 2);

        // After the cooldown, exactly one more fetch; the kid is still unknown → rejected.
        tokio::time::advance(Duration::from_secs(6)).await;
        assert!(
            cache
                .verify(&t_ghost, counting_fetch(&fetches, both))
                .await
                .is_err()
        );
        assert_eq!(fetches.load(Ordering::SeqCst), 3);
    }

    #[tokio::test]
    async fn oversized_jwks_rejected() {
        let key = ed_key();
        let mut body = jwks_body(vec![key.public_jwk(Some("k"))]);
        body.pop(); // drop closing brace, then pad with whitespace beyond the cap
        body.resize(MAX_JWKS_BYTES, b' ');
        body.push(b'}');
        assert!(body.len() > MAX_JWKS_BYTES);
        let token = sign_jwt(Some("k"), &claims_with(json!({})), &key).unwrap();
        let fetches = Arc::new(AtomicUsize::new(0));
        let err = JwksCache::default()
            .verify(&token, counting_fetch(&fetches, body))
            .await
            .unwrap_err();
        assert!(err.to_string().contains("exceeds"), "{err}");
    }

    #[tokio::test]
    async fn jwks_at_cap_accepted_and_fetch_errors_surface() {
        let key = ed_key();
        let mut body = jwks_body(vec![key.public_jwk(Some("k"))]);
        body.pop();
        body.resize(MAX_JWKS_BYTES - 1, b' ');
        body.push(b'}');
        assert_eq!(body.len(), MAX_JWKS_BYTES);
        let token = sign_jwt(Some("k"), &claims_with(json!({})), &key).unwrap();
        let fetches = Arc::new(AtomicUsize::new(0));
        assert!(
            JwksCache::default()
                .verify(&token, counting_fetch(&fetches, body))
                .await
                .is_ok()
        );

        let err = JwksCache::default()
            .verify(&token, || {
                std::future::ready(Err::<Vec<u8>, String>("connection refused".to_string()))
            })
            .await
            .unwrap_err();
        assert!(matches!(err, OidcError::Unauthenticated(_)));
    }

    #[tokio::test]
    async fn token_without_kid_requires_exactly_one_compatible_key() {
        let a = ed_key();
        let b = ed_key();
        let rsa = rsa_key();
        let token = sign_jwt(None, &claims_with(json!({})), &a).unwrap();
        let fetches = Arc::new(AtomicUsize::new(0));

        // One EdDSA key + one RSA key: exactly one compatible → accepted.
        let cache = JwksCache::default();
        let body = jwks_body(vec![a.public_jwk(Some("a")), rsa.public_jwk(Some("r"))]);
        assert!(
            cache
                .verify(&token, counting_fetch(&fetches, body))
                .await
                .is_ok()
        );

        // Two EdDSA keys: ambiguous → rejected.
        let cache = JwksCache::default();
        let body = jwks_body(vec![a.public_jwk(Some("a")), b.public_jwk(Some("b"))]);
        assert!(
            cache
                .verify(&token, counting_fetch(&fetches, body))
                .await
                .is_err()
        );
    }

    #[tokio::test]
    async fn bad_tokens_rejected_without_echo() {
        let key = rsa_key();
        let cache = JwksCache::default();
        let fetches = Arc::new(AtomicUsize::new(0));
        let body = jwks_body(vec![key.public_jwk(Some("k"))]);

        let none = format!(
            "{}.{}.",
            b64(&json!({"alg": "none", "kid": "k"})),
            b64(&claims_with(json!({})))
        );
        let err = cache
            .verify(&none, counting_fetch(&fetches, body.clone()))
            .await
            .unwrap_err();
        assert!(matches!(err, OidcError::Unauthenticated(_)));
        assert!(!err.to_string().contains(&none));
        // Rejected before any fetch.
        assert_eq!(fetches.load(Ordering::SeqCst), 0);

        // Expired token with valid signature: 401.
        let expired = sign_jwt(Some("k"), &claims_with(json!({"exp": NOW - 61})), &key).unwrap();
        let err = cache
            .verify_and_authorize(
                &expired,
                &cfg(),
                now(),
                counting_fetch(&fetches, body.clone()),
            )
            .await
            .unwrap_err();
        assert_eq!(err.http_status(), 401);
        assert!(!err.to_string().contains(&expired));

        // Valid but role-less: 403.
        let no_role = sign_jwt(Some("k"), &claims_with(json!({"roles": null})), &key).unwrap();
        let err = cache
            .verify_and_authorize(&no_role, &cfg(), now(), counting_fetch(&fetches, body))
            .await
            .unwrap_err();
        assert_eq!(err.http_status(), 403);
    }

    #[test]
    fn jwks_cache_is_send_sync() {
        fn assert_send_sync<T: Send + Sync>() {}
        assert_send_sync::<JwksCache>();
    }

    #[test]
    fn validate_oidc_config_accepts_https_and_loopback_and_rejects_invalid() {
        for ok in [
            OidcConfig::new(
                "https://idp.example.com",
                "https://idp.example.com/jwks",
                "lb",
            ),
            OidcConfig::new("http://127.0.0.1:8080", "http://127.0.0.1:8080/jwks", "lb"),
            OidcConfig::new("http://[::1]:8080", "http://[::1]:8080/jwks", "lb"),
            OidcConfig::new("http://localhost:8080", "http://localhost:8080/jwks", "lb"),
        ] {
            assert!(validate_oidc_config(&ok).is_ok(), "{ok:?}");
        }

        for bad in [
            OidcConfig::new(
                "https://idp.example.com",
                "http://idp.example.com/jwks",
                "lb",
            ),
            OidcConfig::new(
                "ftp://idp.example.com",
                "https://idp.example.com/jwks",
                "lb",
            ),
            OidcConfig::new(
                "https://idp.example.com",
                "ftp://idp.example.com/jwks",
                "lb",
            ),
            OidcConfig::new(
                "https://u:p@idp.example.com",
                "https://idp.example.com/jwks",
                "lb",
            ),
            OidcConfig::new(
                "https://idp.example.com",
                "https://u:p@idp.example.com/k",
                "lb",
            ),
            OidcConfig::new("https://", "https://idp.example.com/jwks", "lb"),
            OidcConfig::new(
                "https://idp.example.com",
                "https://idp.example.com/jwks",
                "   ",
            ),
            OidcConfig::new(
                "https://idp.example.com",
                "https://idp.example.com/jwks",
                "lb",
            )
            .with_role_claim("   "),
        ] {
            assert!(validate_oidc_config(&bad).is_err(), "{bad:?}");
        }
    }

    #[test]
    fn transport_jwks_fetcher_enforces_pinned_ssrf_policy() {
        use crate::safety::{OperatorPolicy, ssrf_policy_for_idp};

        let pinned = ssrf_policy_for_idp(&OperatorPolicy::default(), &["idp.example.com".into()]);
        assert_eq!(pinned.max_redirects, 0);
        let err = transport_jwks_fetcher(
            "https://evil.example.net/jwks",
            pinned.clone(),
            TlsOptions::default(),
        )
        .err()
        .unwrap();
        assert!(err.contains("refused"), "{err}");
        assert!(
            transport_jwks_fetcher(
                "https://idp.example.com/jwks",
                pinned,
                TlsOptions::default()
            )
            .is_ok()
        );
    }

    #[tokio::test]
    async fn transport_jwks_fetcher_fetches_json_and_rejects_non_2xx_and_oversized() {
        use std::pin::Pin;
        use std::task::{Context, Poll};

        use bytes::Bytes;
        use http::{Response, StatusCode};
        use http_body_util::Full;
        use hyper::server::conn::http1;
        use hyper::service::service_fn;
        use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
        use tokio::net::{TcpListener, TcpStream};

        use crate::safety::{CidrPermissions, OperatorPolicy, ssrf_policy_for_idp};

        struct TokioIo(TcpStream);

        impl hyper::rt::Read for TokioIo {
            fn poll_read(
                mut self: Pin<&mut Self>,
                cx: &mut Context<'_>,
                mut buf: hyper::rt::ReadBufCursor<'_>,
            ) -> Poll<std::io::Result<()>> {
                let n = unsafe {
                    let mut tbuf = ReadBuf::uninit(buf.as_mut());
                    match Pin::new(&mut self.0).poll_read(cx, &mut tbuf) {
                        Poll::Ready(Ok(())) => tbuf.filled().len(),
                        other => return other,
                    }
                };
                unsafe { buf.advance(n) };
                Poll::Ready(Ok(()))
            }
        }

        impl hyper::rt::Write for TokioIo {
            fn poll_write(
                mut self: Pin<&mut Self>,
                cx: &mut Context<'_>,
                buf: &[u8],
            ) -> Poll<std::io::Result<usize>> {
                Pin::new(&mut self.0).poll_write(cx, buf)
            }
            fn poll_flush(
                mut self: Pin<&mut Self>,
                cx: &mut Context<'_>,
            ) -> Poll<std::io::Result<()>> {
                Pin::new(&mut self.0).poll_flush(cx)
            }
            fn poll_shutdown(
                mut self: Pin<&mut Self>,
                cx: &mut Context<'_>,
            ) -> Poll<std::io::Result<()>> {
                Pin::new(&mut self.0).poll_shutdown(cx)
            }
        }

        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let ok_body = jwks_body(vec![ed_key().public_jwk(Some("k1"))]);
        let ok_body_srv = ok_body.clone();

        let server = tokio::spawn(async move {
            loop {
                let Ok((stream, _)) = listener.accept().await else {
                    break;
                };
                let ok_body = ok_body_srv.clone();
                tokio::spawn(async move {
                    let svc = service_fn(move |req: hyper::Request<hyper::body::Incoming>| {
                        let ok_body = ok_body.clone();
                        async move {
                            let resp = match req.uri().path() {
                                "/jwks" => Response::builder()
                                    .status(StatusCode::OK)
                                    .body(Full::new(Bytes::from(ok_body)))
                                    .unwrap(),
                                "/redirect" => Response::builder()
                                    .status(StatusCode::FOUND)
                                    .header("location", "/jwks")
                                    .body(Full::new(Bytes::new()))
                                    .unwrap(),
                                "/oversized" => Response::builder()
                                    .status(StatusCode::OK)
                                    .body(Full::new(Bytes::from(vec![b'x'; MAX_JWKS_BYTES + 1])))
                                    .unwrap(),
                                _ => Response::builder()
                                    .status(StatusCode::NOT_FOUND)
                                    .body(Full::new(Bytes::new()))
                                    .unwrap(),
                            };
                            Ok::<_, std::convert::Infallible>(resp)
                        }
                    });
                    let _ = http1::Builder::new()
                        .serve_connection(TokioIo(stream), svc)
                        .await;
                });
            }
        });

        let policy = OperatorPolicy {
            cidrs: CidrPermissions {
                allow_loopback: true,
                allow_loopback_ports: vec![addr.port()],
                ..CidrPermissions::default()
            },
            ..OperatorPolicy::default()
        };
        let ssrf = ssrf_policy_for_idp(&policy, &["127.0.0.1".to_string()]);

        let fetch_ok = transport_jwks_fetcher(
            &format!("http://127.0.0.1:{}/jwks", addr.port()),
            ssrf.clone(),
            TlsOptions::default(),
        )
        .unwrap();
        let got = fetch_ok().await.unwrap();
        assert_eq!(got, ok_body);

        for (path, expected_err) in [
            ("/redirect", "HTTP 302 (redirects are never followed)"),
            ("/missing", "HTTP 404 (redirects are never followed)"),
            ("/oversized", "exceeds maximum allowed size"),
        ] {
            let fetch = transport_jwks_fetcher(
                &format!("http://127.0.0.1:{}{path}", addr.port()),
                ssrf.clone(),
                TlsOptions::default(),
            )
            .unwrap();
            let err = fetch().await.unwrap_err();
            assert!(err.contains(expected_err), "path={path} err={err}");
        }

        server.abort();
    }
}

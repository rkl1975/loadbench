//! Cached JWKS verification with refresh cooldown and SSRF-pinned transport fetcher.

use std::future::Future;
use std::pin::Pin;
use std::sync::Arc;
use std::time::{Duration, SystemTime};

use http::{HeaderMap, HeaderValue, Method, Uri, header};
use serde_json::Value;
use tokio::sync::{Mutex, RwLock};
use tokio::time::Instant;

use crate::safety::SsrfPolicy;
use crate::safety::jwt::{Jwk, JwkSet, JwtAlg, decode_unverified_header, verify_jws};
use crate::transport::{
    DnsMode, DnsResolver, RequestBody, ShutdownController, TlsOptions, TransportConfig,
    TransportPool, TransportRequest, TransportTimeouts,
};

use super::claims::{VerifiedIdentity, validate_claims};
use super::config::{OidcConfig, OidcError, parse_http_url, unauth};

/// Maximum accepted JWKS response body (256 KiB).
pub const MAX_JWKS_BYTES: usize = 256 * 1024;

/// Minimum unknown-`kid` JWKS refresh cooldown.
pub const MIN_JWKS_REFRESH_COOLDOWN: Duration = Duration::from_secs(60);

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
    #[cfg(test)]
    pub(crate) async fn key_count(&self) -> usize {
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

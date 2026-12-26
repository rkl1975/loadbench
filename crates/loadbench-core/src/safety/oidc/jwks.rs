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
use crate::safety::jwt::{Jwk, JwkSet, JwtAlg, JwtError, decode_unverified_header, verify_jws};
use crate::transport::{
    DnsMode, DnsResolver, RequestBody, ShutdownController, TlsOptions, TransportConfig,
    TransportPool, TransportRequest, TransportTimeouts,
};

use super::claims::{VerifiedIdentity, validate_claims};
use super::config::{OidcConfig, OidcError, parse_http_url, unauth};

/// Maximum accepted JWKS response body (256 KiB).
pub const MAX_JWKS_BYTES: usize = 256 * 1024;

/// Minimum cooldown between on-demand JWKS refreshes after a successful fetch.
pub const MIN_JWKS_REFRESH_COOLDOWN: Duration = Duration::from_secs(60);

/// Default maximum JWKS cache age (15 minutes) before periodic refresh and retired-key removal.
pub const DEFAULT_JWKS_MAX_AGE: Duration = Duration::from_secs(900);

/// Initial backoff after a failed JWKS fetch attempt (doubles up to [`MAX_JWKS_FAILURE_BACKOFF`]).
pub const INITIAL_JWKS_FAILURE_BACKOFF: Duration = Duration::from_secs(1);

/// Maximum backoff after repeated failed JWKS fetch attempts (matches [`MIN_JWKS_REFRESH_COOLDOWN`]).
pub const MAX_JWKS_FAILURE_BACKOFF: Duration = Duration::from_secs(60);

/// Maximum candidate keys tried when a token omits `kid` or multiple entries share a `kid`.
pub const MAX_KIDLESS_CANDIDATE_KEYS: usize = 8;

#[derive(Debug, Default)]
struct JwksState {
    set: JwkSet,
    generation: u64,
    last_success: Option<Instant>,
    last_failure: Option<Instant>,
    consecutive_failures: u32,
}

impl JwksState {
    fn is_cold(&self) -> bool {
        self.last_success.is_none()
    }

    fn is_expired(&self, max_age: Duration) -> bool {
        self.last_success.is_some_and(|t| t.elapsed() >= max_age)
    }
}

/// Thread-safe JWKS cache with rotation refresh, periodic expiry, failure backoff, and body cap.
///
/// The first verification always fetches. Afterwards, the cache refreshes when expired
/// (`max_age`) or on demand after an unknown `kid` or signature/binding failure (for in-place
/// same-`kid` rotation). On-demand refreshes are rate-limited by `cooldown` from the last
/// successful fetch, while failed fetches use short exponential backoff so a single transient
/// error does not block recovery for the full cooldown window. Concurrent refreshes coalesce
/// into one upstream request.
#[derive(Debug)]
pub struct JwksCache {
    state: RwLock<JwksState>,
    refresh_lock: Mutex<()>,
    cooldown: Duration,
    max_age: Duration,
    failure_backoff_base: Duration,
    failure_backoff_max: Duration,
}

impl Default for JwksCache {
    fn default() -> Self {
        Self::new(MIN_JWKS_REFRESH_COOLDOWN)
    }
}

enum VerifyAttempt {
    Verified(Value),
    /// Missing key or signature/binding mismatch; eligible for one bounded refresh.
    Retryable(OidcError),
    /// Hard structural/limit error; never triggers an upstream refresh.
    Fatal(OidcError),
}

impl JwksCache {
    /// Create a cache; `cooldown` is clamped to at least [`MIN_JWKS_REFRESH_COOLDOWN`].
    #[must_use]
    pub fn new(cooldown: Duration) -> Self {
        let clamped = cooldown.max(MIN_JWKS_REFRESH_COOLDOWN);
        Self {
            state: RwLock::new(JwksState::default()),
            refresh_lock: Mutex::new(()),
            cooldown: clamped,
            max_age: DEFAULT_JWKS_MAX_AGE.max(clamped),
            failure_backoff_base: INITIAL_JWKS_FAILURE_BACKOFF,
            failure_backoff_max: MAX_JWKS_FAILURE_BACKOFF.min(clamped),
        }
    }

    /// Test-only constructor that skips the 60s cooldown floor. Never use in production.
    #[doc(hidden)]
    #[must_use]
    pub fn new_unclamped_for_tests(cooldown: Duration) -> Self {
        Self {
            state: RwLock::new(JwksState::default()),
            refresh_lock: Mutex::new(()),
            cooldown,
            max_age: DEFAULT_JWKS_MAX_AGE,
            failure_backoff_base: INITIAL_JWKS_FAILURE_BACKOFF.min(cooldown),
            failure_backoff_max: MAX_JWKS_FAILURE_BACKOFF.min(cooldown),
        }
    }

    /// Test-only constructor exposing all cache timing knobs for deterministic clock tests.
    #[cfg(test)]
    #[must_use]
    pub(crate) fn with_timing_for_tests(
        cooldown: Duration,
        max_age: Duration,
        failure_backoff_base: Duration,
        failure_backoff_max: Duration,
    ) -> Self {
        Self {
            state: RwLock::new(JwksState::default()),
            refresh_lock: Mutex::new(()),
            cooldown,
            max_age,
            failure_backoff_base,
            failure_backoff_max,
        }
    }

    /// Configured on-demand refresh cooldown after a successful fetch.
    #[must_use]
    pub fn cooldown(&self) -> Duration {
        self.cooldown
    }

    /// Number of keys currently cached.
    #[cfg(test)]
    pub(crate) async fn key_count(&self) -> usize {
        self.state.read().await.set.keys.len()
    }

    fn failure_backoff(&self, consecutive_failures: u32) -> Duration {
        if consecutive_failures == 0 {
            return Duration::ZERO;
        }
        let shift = (consecutive_failures - 1).min(10);
        self.failure_backoff_base
            .saturating_mul(1u32 << shift)
            .min(self.failure_backoff_max)
    }

    fn can_attempt_refresh(&self, state: &JwksState) -> bool {
        let is_inflight = self.refresh_lock.try_lock().is_err();
        if is_inflight {
            // Another task is actively refreshing; wait on `refresh_lock` to coalesce rather
            // than failing fast on its provisional in-flight failure marker.
            return true;
        }
        if let Some(last_fail) = state.last_failure
            && last_fail.elapsed() < self.failure_backoff(state.consecutive_failures)
        {
            return false;
        }
        if state.is_cold() || state.is_expired(self.max_age) {
            return true;
        }
        state
            .last_success
            .is_none_or(|last_ok| last_ok.elapsed() >= self.cooldown)
    }

    fn verify_against_set(
        set: &JwkSet,
        token: &str,
        alg: JwtAlg,
        kid: Option<&str>,
    ) -> VerifyAttempt {
        let candidates: Vec<&Jwk> = match kid {
            Some(kid) => set
                .keys
                .iter()
                .filter(|k| k.kid.as_deref() == Some(kid))
                .take(MAX_KIDLESS_CANDIDATE_KEYS + 1)
                .collect(),
            None => set
                .keys
                .iter()
                .filter(|k| k.is_compatible(alg))
                .take(MAX_KIDLESS_CANDIDATE_KEYS + 1)
                .collect(),
        };

        if candidates.is_empty() {
            let reason = match kid {
                Some(_) => "unknown signing key id",
                None => "no compatible signing key",
            };
            return VerifyAttempt::Retryable(unauth(reason));
        }
        if candidates.len() > MAX_KIDLESS_CANDIDATE_KEYS {
            let reason = match kid {
                Some(_) => format!(
                    "JWKS has more than {MAX_KIDLESS_CANDIDATE_KEYS} keys sharing signing key id"
                ),
                None => format!(
                    "token has no 'kid' and JWKS exceeds {MAX_KIDLESS_CANDIDATE_KEYS} compatible candidate keys"
                ),
            };
            return VerifyAttempt::Fatal(unauth(reason));
        }

        let mut first_retryable: Option<JwtError> = None;
        for jwk in candidates {
            match verify_jws(token, jwk) {
                Ok(claims) => return VerifyAttempt::Verified(claims),
                Err(e @ JwtError::BadSignature) => {
                    if !matches!(first_retryable, Some(JwtError::BadSignature)) {
                        first_retryable = Some(e);
                    }
                }
                Err(e @ JwtError::KeyMismatch(_)) => {
                    if first_retryable.is_none() {
                        first_retryable = Some(e);
                    }
                }
                Err(e) => return VerifyAttempt::Fatal(e.into()),
            }
        }
        let err = first_retryable.unwrap_or(JwtError::BadSignature);
        VerifyAttempt::Retryable(err.into())
    }

    /// Coalesced JWKS refresh. Returns `Ok(true)` if the cache was refreshed (by this task or
    /// a concurrent peer), `Ok(false)` if skipped due to cooldown/backoff while still fresh, or
    /// `Err` if fetching/parsing failed (or a cold/expired cache is currently in failure backoff).
    async fn refresh<F, Fut>(&self, fetch: F, seen_generation: u64) -> Result<bool, OidcError>
    where
        F: FnOnce() -> Fut,
        Fut: Future<Output = Result<Vec<u8>, String>>,
    {
        let _guard = self.refresh_lock.lock().await;
        {
            // Another task may have refreshed while we waited for the lock.
            let state = self.state.read().await;
            if state.generation != seen_generation && !state.is_expired(self.max_age) {
                return Ok(true);
            }
            if let Some(last_fail) = state.last_failure
                && last_fail.elapsed() < self.failure_backoff(state.consecutive_failures)
            {
                if state.is_cold() || state.is_expired(self.max_age) {
                    return Err(unauth("JWKS refresh in backoff after recent fetch failure"));
                }
                return Ok(false);
            }
            if !state.is_cold()
                && !state.is_expired(self.max_age)
                && state
                    .last_success
                    .is_some_and(|last_ok| last_ok.elapsed() < self.cooldown)
            {
                return Ok(false);
            }
        }

        // Record an in-flight failure timestamp before awaiting `fetch` so dropping the caller
        // mid-fetch still enforces failure backoff instead of allowing disconnect floods to
        // hammer the IdP. A successful fetch clears both fields below.
        {
            let mut state = self.state.write().await;
            state.last_failure = Some(Instant::now());
            state.consecutive_failures = state.consecutive_failures.saturating_add(1);
        }

        let fetched = async {
            let body = fetch()
                .await
                .map_err(|e| unauth(format!("JWKS fetch failed: {e}")))?;
            if body.len() > MAX_JWKS_BYTES {
                return Err(unauth(format!("JWKS body exceeds {MAX_JWKS_BYTES} bytes")));
            }
            JwkSet::from_json(&body).map_err(OidcError::from)
        }
        .await;

        let mut state = self.state.write().await;
        match fetched {
            Ok(set) => {
                state.set = set;
                state.generation = state.generation.wrapping_add(1);
                state.last_success = Some(Instant::now());
                state.last_failure = None;
                state.consecutive_failures = 0;
                Ok(true)
            }
            Err(err) => {
                state.last_failure = Some(Instant::now());
                if state.is_expired(self.max_age) {
                    // Fail closed past max_age so retired keys are never trusted indefinitely.
                    state.set.keys.clear();
                }
                Err(err)
            }
        }
    }

    /// Verify `token`'s signature against the cached JWKS, refreshing via `fetch` on first use,
    /// cache expiry (`max_age`), unknown `kid`, or signature/binding failure (subject to success
    /// cooldown and failure backoff). Returns the claims; claim semantics are checked by
    /// [`validate_claims`] / [`JwksCache::verify_and_authorize`].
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
        let mut fetch = Some(fetch);

        let (seen_gen, is_cold, is_expired, attempt, allow_refresh) = {
            let state = self.state.read().await;
            let cold = state.is_cold();
            let expired = state.is_expired(self.max_age);
            if cold || expired {
                (state.generation, cold, expired, None, true)
            } else {
                let attempt = Self::verify_against_set(&state.set, token, alg, kid);
                let allow = matches!(attempt, VerifyAttempt::Retryable(_))
                    && self.can_attempt_refresh(&state);
                (state.generation, false, false, Some(attempt), allow)
            }
        };

        if is_cold || is_expired {
            let f = fetch.take().expect("fetch available once");
            let _ = self.refresh(f, seen_gen).await?;
            let state = self.state.read().await;
            return match Self::verify_against_set(&state.set, token, alg, kid) {
                VerifyAttempt::Verified(claims) => Ok(claims),
                VerifyAttempt::Retryable(err) | VerifyAttempt::Fatal(err) => Err(err),
            };
        }

        match attempt.expect("attempt populated for fresh cache") {
            VerifyAttempt::Verified(claims) => Ok(claims),
            VerifyAttempt::Fatal(err) => Err(err),
            VerifyAttempt::Retryable(first_err) if !allow_refresh => Err(first_err),
            VerifyAttempt::Retryable(first_err) => {
                let f = fetch.take().expect("fetch available once");
                match self.refresh(f, seen_gen).await? {
                    true => {
                        let state = self.state.read().await;
                        match Self::verify_against_set(&state.set, token, alg, kid) {
                            VerifyAttempt::Verified(claims) => Ok(claims),
                            VerifyAttempt::Retryable(err) | VerifyAttempt::Fatal(err) => Err(err),
                        }
                    }
                    false => Err(first_err),
                }
            }
        }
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

//! Cached OAuth2 bearer token source for `gs://` feeders.

use std::fmt;
use std::sync::Arc;
use std::time::{Duration, SystemTime};

use http::header::CONTENT_TYPE;
use http::{HeaderMap, HeaderValue, Method, Uri};
use tokio::sync::Mutex;
use tokio::time::Instant;
use url::Url;
use zeroize::Zeroizing;

use crate::engine::secret_files::SecretFileSource;
use crate::feeders::FeederError;
use crate::safety::{
    GcpServiceAccountKey, Redactor, SsrfPolicy, jwt_bearer_form, parse_token_response,
};
use crate::transport::{
    RequestBody, SharedDnsResolver, ShutdownController, TransportConfig, TransportPool,
    TransportRequest,
};

/// OAuth2 scope requested for `gs://` feeders.
pub const GCS_READ_ONLY_SCOPE: &str = "https://www.googleapis.com/auth/devstorage.read_only";

/// Maximum accepted OAuth2 token endpoint response body.
const MAX_TOKEN_RESPONSE_BYTES: usize = 64 * 1024;

/// Fallback token lifetime when the token endpoint omits `expires_in`.
const DEFAULT_TOKEN_REFRESH: Duration = Duration::from_secs(300);

/// Initial backoff after a failed credential reload or token endpoint exchange.
const INITIAL_RELOAD_BACKOFF: Duration = Duration::from_millis(250);

/// Maximum backoff after repeated failed reloads or token exchanges.
const MAX_RELOAD_BACKOFF: Duration = Duration::from_secs(30);

fn sha256_bytes(bytes: &[u8]) -> [u8; 32] {
    let digest = ring::digest::digest(&ring::digest::SHA256, bytes);
    let mut out = [0u8; 32];
    out.copy_from_slice(digest.as_ref());
    out
}

fn reload_backoff(consecutive_failures: u32) -> Duration {
    if consecutive_failures == 0 {
        return Duration::ZERO;
    }
    let shift = (consecutive_failures - 1).min(10);
    INITIAL_RELOAD_BACKOFF
        .saturating_mul(1u32 << shift)
        .min(MAX_RELOAD_BACKOFF)
}

fn build_token_pool(
    token_uri_raw: &str,
    base: &SsrfPolicy,
    dns: &SharedDnsResolver,
    raw_uri: &str,
    custom_ca_pem: Option<Vec<u8>>,
) -> Result<(Uri, TransportPool), FeederError> {
    let token_url = Url::parse(token_uri_raw).map_err(|_| {
        FeederError::ObjectStore(format!(
            "gs:// service account token_uri is not a valid URL for '{raw_uri}'"
        ))
    })?;
    // The key file is user-supplied: its token_uri receives a signed assertion, so it must
    // be HTTPS and must not widen the operator's SSRF policy (S3-5).
    if token_url.scheme() != "https" || token_url.host_str().is_none() {
        return Err(FeederError::ObjectStore(
            "gs:// service account token_uri must be an https URL".to_string(),
        ));
    }
    let token_host = token_url
        .host_str()
        .map(|h| h.trim_start_matches('[').trim_end_matches(']').to_owned())
        .unwrap_or_default();
    base.validate_host(&token_host).map_err(|_| {
        FeederError::ObjectStore(
            "gs:// service account token_uri host is not in safety.allow_hosts".to_string(),
        )
    })?;
    let token_uri: Uri = token_url.as_str().parse().map_err(|_| {
        FeederError::ObjectStore("gs:// service account token_uri is invalid".to_string())
    })?;
    let policy = SsrfPolicy {
        deny_all_hosts: token_host.is_empty(),
        allow_hosts: vec![token_host],
        allow_loopback: base.allow_loopback.clone(),
        allow_private_cidrs: base.allow_private_cidrs,
        // A token endpoint is never a cloud metadata service.
        allow_metadata: false,
        respect_proxy_env: false,
        max_redirects: 0,
    };
    let mut config = TransportConfig::default();
    config.tls.custom_ca_pem = custom_ca_pem;
    let pool = TransportPool::new(config, Arc::clone(dns), ShutdownController::new())?
        .with_max_response_bytes(MAX_TOKEN_RESPONSE_BYTES)
        .with_ssrf_policy(policy);
    Ok((token_uri, pool))
}

struct ServiceAccountState {
    key: GcpServiceAccountKey,
    key_sha256: [u8; 32],
    token_uri: Uri,
    pool: Box<TransportPool>,
    cached_token: Option<(Arc<Zeroizing<String>>, Instant)>,
    consecutive_failures: u32,
    last_failure: Option<Instant>,
}

struct ServiceAccountSource {
    path: String,
    secret_files: SecretFileSource,
    base_ssrf: SsrfPolicy,
    dns: SharedDnsResolver,
    raw_uri: String,
    custom_ca_pem: Option<Vec<u8>>,
    state: Mutex<ServiceAccountState>,
}

enum TokenKind {
    Fixed(Zeroizing<String>),
    ServiceAccount(Box<ServiceAccountSource>),
}

/// Cached OAuth2 bearer token for `gs://` (reloadable service account or pre-minted token).
pub(crate) struct BearerTokenSource {
    kind: TokenKind,
    redactor: Option<Redactor>,
}

impl fmt::Debug for BearerTokenSource {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("BearerTokenSource")
            .field("token", &"[REDACTED]")
            .finish_non_exhaustive()
    }
}

impl BearerTokenSource {
    pub(super) fn fixed(token: &str) -> Self {
        Self {
            kind: TokenKind::Fixed(Zeroizing::new(token.trim().to_string())),
            redactor: None,
        }
    }

    #[allow(clippy::too_many_arguments)]
    pub(super) fn service_account(
        path: String,
        initial_bytes: &[u8],
        key: GcpServiceAccountKey,
        secret_files: SecretFileSource,
        base: &SsrfPolicy,
        dns: &SharedDnsResolver,
        redactor: Redactor,
        raw_uri: &str,
        custom_ca_pem: Option<Vec<u8>>,
    ) -> Result<Self, FeederError> {
        let (token_uri, pool) =
            build_token_pool(&key.token_uri, base, dns, raw_uri, custom_ca_pem.clone())?;
        Ok(Self {
            kind: TokenKind::ServiceAccount(Box::new(ServiceAccountSource {
                path,
                secret_files,
                base_ssrf: base.clone(),
                dns: Arc::clone(dns),
                raw_uri: raw_uri.to_string(),
                custom_ca_pem,
                state: Mutex::new(ServiceAccountState {
                    key,
                    key_sha256: sha256_bytes(initial_bytes),
                    token_uri,
                    pool: Box::new(pool),
                    cached_token: None,
                    consecutive_failures: 0,
                    last_failure: None,
                }),
            })),
            redactor: Some(redactor),
        })
    }

    /// Current bearer token, reloading credentials (when supported) and refreshing when absent
    /// or past `expires_in * 0.8`. Missing or invalid replacement credentials fail closed with
    /// bounded exponential backoff.
    pub(super) async fn bearer(&self) -> Result<Arc<Zeroizing<String>>, FeederError> {
        let sa = match &self.kind {
            TokenKind::Fixed(token) => return Ok(Arc::new(token.clone())),
            TokenKind::ServiceAccount(sa) => sa,
        };
        let mut st = sa.state.lock().await;
        if let Some((token, refresh_at)) = st.cached_token.as_ref()
            && Instant::now() < *refresh_at
        {
            return Ok(Arc::clone(token));
        }
        if let Some(last_fail) = st.last_failure
            && last_fail.elapsed() < reload_backoff(st.consecutive_failures)
        {
            return Err(FeederError::ObjectStore(
                "gs:// token refresh in backoff after recent credential or endpoint failure"
                    .to_string(),
            ));
        }
        let scrub = |msg: String| match &self.redactor {
            Some(r) => r.scrub_str(&msg),
            None => msg,
        };
        let record_failure = |st: &mut ServiceAccountState| {
            st.last_failure = Some(Instant::now());
            st.consecutive_failures = st.consecutive_failures.saturating_add(1);
            st.cached_token = None;
        };

        if sa.secret_files.supports_reload() {
            let bytes = match sa.secret_files.read(&sa.path) {
                Ok(b) => b,
                Err(e) => {
                    record_failure(&mut st);
                    return Err(FeederError::ObjectStore(format!(
                        "gs:// service account reload failed: {}",
                        scrub(e.to_string())
                    )));
                }
            };
            let digest = sha256_bytes(&bytes);
            if digest != st.key_sha256 {
                let new_key = match GcpServiceAccountKey::from_json(&bytes) {
                    Ok(k) => k,
                    Err(e) => {
                        record_failure(&mut st);
                        return Err(FeederError::ObjectStore(format!(
                            "gs:// service account reload '{}': {}",
                            sa.path,
                            scrub(e.to_string())
                        )));
                    }
                };
                if new_key.token_uri != st.key.token_uri {
                    let (new_uri, new_pool) = match build_token_pool(
                        &new_key.token_uri,
                        &sa.base_ssrf,
                        &sa.dns,
                        &sa.raw_uri,
                        sa.custom_ca_pem.clone(),
                    ) {
                        Ok(pair) => pair,
                        Err(e) => {
                            record_failure(&mut st);
                            return Err(e);
                        }
                    };
                    st.token_uri = new_uri;
                    *st.pool = new_pool;
                }
                st.key = new_key;
                st.key_sha256 = digest;
            }
        }

        let assertion = Zeroizing::new(
            match st.key.gcp_assertion(GCS_READ_ONLY_SCOPE, SystemTime::now()) {
                Ok(a) => a,
                Err(e) => {
                    record_failure(&mut st);
                    return Err(FeederError::ObjectStore(format!("gs:// assertion: {e}")));
                }
            },
        );
        let body = Zeroizing::new(jwt_bearer_form(&assertion, None));
        let mut headers = HeaderMap::new();
        headers.insert(
            CONTENT_TYPE,
            HeaderValue::from_static("application/x-www-form-urlencoded"),
        );
        let resp = match st
            .pool
            .execute(
                0,
                0,
                TransportRequest {
                    method: Method::POST,
                    uri: st.token_uri.clone(),
                    headers,
                    body: RequestBody::Bytes(bytes::Bytes::from(body.as_bytes().to_vec())),
                },
                None,
            )
            .await
        {
            Ok(r) => r,
            Err(e) => {
                record_failure(&mut st);
                return Err(FeederError::ObjectStore(format!(
                    "gs:// token request failed: {}",
                    scrub(e.to_string())
                )));
            }
        };
        let raw = Zeroizing::new(resp.body.to_vec());
        let parsed = parse_token_response(&raw);
        if !resp.status.is_success() {
            record_failure(&mut st);
            let detail = parsed.err().map(|e| format!(": {e}")).unwrap_or_default();
            return Err(FeederError::ObjectStore(format!(
                "gs:// token endpoint returned status {}{detail}",
                resp.status
            )));
        }
        let token = match parsed {
            Ok(t) => t,
            Err(e) => {
                record_failure(&mut st);
                return Err(FeederError::ObjectStore(format!(
                    "gs:// token response: {e}"
                )));
            }
        };
        if let Some(r) = &self.redactor {
            r.add_header_secret(&token.access_token);
        }
        let refresh_at = Instant::now() + token.refresh_after(DEFAULT_TOKEN_REFRESH);
        let value = Arc::new(Zeroizing::new(token.access_token.clone()));
        st.consecutive_failures = 0;
        st.last_failure = None;
        st.cached_token = Some((Arc::clone(&value), refresh_at));
        Ok(value)
    }
}

//! Cached OAuth2 bearer token source for `gs://` feeders.

use std::fmt;
use std::sync::Arc;
use std::time::{Duration, Instant, SystemTime};

use http::header::CONTENT_TYPE;
use http::{HeaderMap, HeaderValue, Method, Uri};
use tokio::sync::Mutex;
use url::Url;
use zeroize::Zeroizing;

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

enum TokenKind {
    Fixed(Zeroizing<String>),
    ServiceAccount {
        key: GcpServiceAccountKey,
        token_uri: Uri,
        pool: Box<TransportPool>,
    },
}

/// Cached OAuth2 bearer token for `gs://` (service account or pre-minted token).
pub(crate) struct BearerTokenSource {
    kind: TokenKind,
    cached: Mutex<Option<(Arc<Zeroizing<String>>, Instant)>>,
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
            cached: Mutex::new(None),
            redactor: None,
        }
    }

    pub(super) fn service_account(
        key: GcpServiceAccountKey,
        base: &SsrfPolicy,
        dns: &SharedDnsResolver,
        redactor: Redactor,
        raw_uri: &str,
        custom_ca_pem: Option<Vec<u8>>,
    ) -> Result<Self, FeederError> {
        let token_url = Url::parse(&key.token_uri).map_err(|_| {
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
        Ok(Self {
            kind: TokenKind::ServiceAccount {
                key,
                token_uri,
                pool: Box::new(pool),
            },
            cached: Mutex::new(None),
            redactor: Some(redactor),
        })
    }

    /// Current bearer token, fetching / refreshing it when absent or past `expires_in * 0.8`.
    pub(super) async fn bearer(&self) -> Result<Arc<Zeroizing<String>>, FeederError> {
        let (key, token_uri, pool) = match &self.kind {
            TokenKind::Fixed(token) => return Ok(Arc::new(token.clone())),
            TokenKind::ServiceAccount {
                key,
                token_uri,
                pool,
            } => (key, token_uri, pool),
        };
        let mut cached = self.cached.lock().await;
        if let Some((token, refresh_at)) = cached.as_ref()
            && Instant::now() < *refresh_at
        {
            return Ok(Arc::clone(token));
        }
        let scrub = |msg: String| match &self.redactor {
            Some(r) => r.scrub_str(&msg),
            None => msg,
        };
        let assertion = Zeroizing::new(
            key.gcp_assertion(GCS_READ_ONLY_SCOPE, SystemTime::now())
                .map_err(|e| FeederError::ObjectStore(format!("gs:// assertion: {e}")))?,
        );
        let body = Zeroizing::new(jwt_bearer_form(&assertion, None));
        let mut headers = HeaderMap::new();
        headers.insert(
            CONTENT_TYPE,
            HeaderValue::from_static("application/x-www-form-urlencoded"),
        );
        let resp = pool
            .execute(
                0,
                0,
                TransportRequest {
                    method: Method::POST,
                    uri: token_uri.clone(),
                    headers,
                    body: RequestBody::Bytes(bytes::Bytes::from(body.as_bytes().to_vec())),
                },
                None,
            )
            .await
            .map_err(|e| {
                FeederError::ObjectStore(format!(
                    "gs:// token request failed: {}",
                    scrub(e.to_string())
                ))
            })?;
        let raw = Zeroizing::new(resp.body.to_vec());
        let parsed = parse_token_response(&raw);
        if !resp.status.is_success() {
            let detail = parsed.err().map(|e| format!(": {e}")).unwrap_or_default();
            return Err(FeederError::ObjectStore(format!(
                "gs:// token endpoint returned status {}{detail}",
                resp.status
            )));
        }
        let token =
            parsed.map_err(|e| FeederError::ObjectStore(format!("gs:// token response: {e}")))?;
        if let Some(r) = &self.redactor {
            r.add_header_secret(&token.access_token);
        }
        let refresh_at = Instant::now() + token.refresh_after(DEFAULT_TOKEN_REFRESH);
        let value = Arc::new(Zeroizing::new(token.access_token.clone()));
        *cached = Some((Arc::clone(&value), refresh_at));
        Ok(value)
    }
}

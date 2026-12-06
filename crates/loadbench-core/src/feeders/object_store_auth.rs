//! Authenticated `s3://` / `gs://` / `az://` request preparation for [`super::object_store`]
//! (ADR-0015, #150 / #178).
//!
//! * `s3://` — AWS SigV4 via [`SigV4RequestSigner`] installed on the store's
//!   [`TransportPool`] (signed inside `prepare_request`, after `Host` insertion; service `s3`
//!   ⇒ single URI encoding + `x-amz-content-sha256`). Credentials come from
//!   [`AwsCredentialProvider`] (`static` / `env` / `imds` gated on `allow_metadata` /
//!   `web_identity`).
//! * `gs://` — `Authorization: Bearer` from a service-account JSON (RS256 assertion ->
//!   OAuth2 JWT-bearer grant, cached and refreshed at `expires_in * 0.8`) or a pre-minted
//!   `access_token`. The token endpoint is fetched through a dedicated SSRF-pinned pool
//!   (`allow_hosts` = token host, `max_redirects: 0`).
//! * `az://` — Azure Shared Key (`ring` HMAC-SHA256) or a SAS token appended to the query.
//!
//! Every secret (static keys, SAS, fetched tokens) is registered with the store's
//! [`Redactor`]; error messages are scrubbed through it and never contain credentials.

use std::fmt;
use std::sync::Arc;
use std::time::{Duration, Instant, SystemTime};

use http::header::{AUTHORIZATION, CONTENT_TYPE};
use http::{HeaderMap, HeaderValue, Method, Uri};
use tokio::sync::Mutex;
use url::Url;
use zeroize::Zeroizing;

use super::{FeederError, ObjectStoreAuthOptions};
use crate::config::AwsSigV4Config;
use crate::config::types::{FeederObjectStoreConfig, ObjectStoreScheme};
use crate::safety::{
    GcpServiceAccountKey, Redactor, SsrfPolicy, jwt_bearer_form, parse_token_response,
};
use crate::transport::azure::{AzureSharedKeyCredentials, apply_sas_token, sign_shared_key};
use crate::transport::sigv4::uri_encode;
use crate::transport::{
    AwsCredentialProvider, DnsMode, DnsResolver, RequestBody, SharedDnsResolver,
    ShutdownController, SigV4RequestSigner, TransportConfig, TransportPool, TransportRequest,
};

/// OAuth2 scope requested for `gs://` feeders.
pub const GCS_READ_ONLY_SCOPE: &str = "https://www.googleapis.com/auth/devstorage.read_only";

/// Default AWS region when `object_store.region` is unset.
pub const DEFAULT_S3_REGION: &str = "us-east-1";

/// Maximum accepted OAuth2 token endpoint response body.
const MAX_TOKEN_RESPONSE_BYTES: usize = 64 * 1024;

/// Fallback token lifetime when the token endpoint omits `expires_in`.
const DEFAULT_TOKEN_REFRESH: Duration = Duration::from_secs(300);

/// Resolve a `s3://` / `gs://` / `az://` feeder path into the HTTP(S) URI used for Range GETs
/// under an `object_store` block (endpoint override, S3 path-style vs virtual-hosted).
///
/// Object keys / blob names are percent-encoded (RFC 3986 unreserved bytes and `/` kept).
///
/// # Errors
/// [`FeederError::InvalidConfig`] for malformed paths, bucket / account names, or endpoints.
pub fn resolve_object_store_uri(
    raw: &str,
    cfg: &FeederObjectStoreConfig,
) -> Result<Uri, FeederError> {
    let trimmed = raw.trim();
    let scheme = ObjectStoreScheme::from_path(trimmed).ok_or_else(|| {
        FeederError::InvalidConfig(format!(
            "object_store is only valid for s3://, gs:// and az:// feeder paths (got '{raw}')"
        ))
    })?;
    let rest = &trimmed[5..];
    let invalid = |expected: &str| {
        FeederError::InvalidConfig(format!(
            "invalid {}:// URI '{raw}' (expected {expected})",
            scheme.as_str()
        ))
    };
    let endpoint = match cfg.endpoint_url.as_deref() {
        Some(e) => Some(parse_endpoint(e)?),
        None => None,
    };
    let http_url = match scheme {
        ObjectStoreScheme::S3 => {
            let (bucket, key) = rest
                .split_once('/')
                .filter(|(b, k)| !b.is_empty() && !k.is_empty())
                .ok_or_else(|| invalid("s3://bucket/key"))?;
            if !bucket
                .bytes()
                .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'.' || b == b'-')
            {
                return Err(FeederError::InvalidConfig(format!(
                    "invalid s3 bucket name in '{raw}' (allowed: a-z 0-9 . -)"
                )));
            }
            let key = uri_encode(key.as_bytes(), false);
            let path_style = cfg.path_style.unwrap_or(endpoint.is_some());
            match (&endpoint, path_style) {
                (Some(ep), true) => format!("{}/{bucket}/{key}", ep.as_str().trim_end_matches('/')),
                (Some(ep), false) => {
                    let host = ep.host_str().unwrap_or_default();
                    let port = ep.port().map(|p| format!(":{p}")).unwrap_or_default();
                    format!(
                        "{}://{bucket}.{host}{port}{}/{key}",
                        ep.scheme(),
                        ep.path().trim_end_matches('/')
                    )
                }
                (None, path_style) => {
                    let region = cfg.region.as_deref().unwrap_or(DEFAULT_S3_REGION);
                    if path_style {
                        format!("https://s3.{region}.amazonaws.com/{bucket}/{key}")
                    } else {
                        format!("https://{bucket}.s3.{region}.amazonaws.com/{key}")
                    }
                }
            }
        }
        ObjectStoreScheme::Gs => {
            let (bucket, key) = rest
                .split_once('/')
                .filter(|(b, k)| !b.is_empty() && !k.is_empty())
                .ok_or_else(|| invalid("gs://bucket/key"))?;
            if !bucket.bytes().all(|b| {
                b.is_ascii_lowercase() || b.is_ascii_digit() || matches!(b, b'.' | b'-' | b'_')
            }) {
                return Err(FeederError::InvalidConfig(format!(
                    "invalid gs bucket name in '{raw}' (allowed: a-z 0-9 . - _)"
                )));
            }
            let key = uri_encode(key.as_bytes(), false);
            match &endpoint {
                Some(ep) => format!("{}/{bucket}/{key}", ep.as_str().trim_end_matches('/')),
                None => format!("https://storage.googleapis.com/{bucket}/{key}"),
            }
        }
        ObjectStoreScheme::Az => {
            let parts: Vec<&str> = rest.splitn(3, '/').collect();
            if parts.len() != 3 || parts.iter().any(|p| p.is_empty()) {
                return Err(invalid("az://account/container/blob"));
            }
            let (account, container, blob) = (parts[0], parts[1], parts[2]);
            if !account
                .bytes()
                .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit())
            {
                return Err(FeederError::InvalidConfig(format!(
                    "invalid azure storage account name in '{raw}' (allowed: a-z 0-9)"
                )));
            }
            if !container
                .bytes()
                .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-' || b == b'$')
            {
                return Err(FeederError::InvalidConfig(format!(
                    "invalid azure container name in '{raw}' (allowed: a-z 0-9 - $)"
                )));
            }
            let blob = uri_encode(blob.as_bytes(), false);
            match &endpoint {
                // The endpoint is the account's blob service endpoint (Azurite:
                // `http://127.0.0.1:10000/devstoreaccount1`).
                Some(ep) => format!("{}/{container}/{blob}", ep.as_str().trim_end_matches('/')),
                None => format!("https://{account}.blob.core.windows.net/{container}/{blob}"),
            }
        }
    };
    http_url.parse::<Uri>().map_err(|e| {
        FeederError::InvalidConfig(format!("invalid object-store URI for '{raw}': {e}"))
    })
}

fn parse_endpoint(raw: &str) -> Result<Url, FeederError> {
    let url = Url::parse(raw.trim()).map_err(|_| {
        FeederError::InvalidConfig(
            "object_store.endpoint_url must be an absolute http:// or https:// URL".to_string(),
        )
    })?;
    if !matches!(url.scheme(), "http" | "https")
        || url.host_str().is_none_or(str::is_empty)
        || !url.username().is_empty()
        || url.password().is_some()
        || url.query().is_some()
        || url.fragment().is_some()
    {
        return Err(FeederError::InvalidConfig(
            "object_store.endpoint_url must be an http(s) URL without userinfo, query or fragment"
                .to_string(),
        ));
    }
    Ok(url)
}

/// Per-store authentication state (shared by derived `.idx` sidecar stores).
#[derive(Clone)]
pub(crate) enum StoreAuth {
    /// No credentials (pre-M9 behaviour).
    Anonymous,
    /// SigV4: the signer is installed on the pool and signs every same-origin hop.
    SigV4(Arc<SigV4RequestSigner>),
    /// `gs://` bearer token source.
    Bearer(Arc<BearerTokenSource>),
    /// `az://` Shared Key.
    AzureSharedKey(Arc<AzureSharedKeyCredentials>),
    /// `az://` SAS token (query string, without the leading `?`).
    AzureSas(Arc<Zeroizing<String>>),
}

impl fmt::Debug for StoreAuth {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let kind = match self {
            Self::Anonymous => "anonymous",
            Self::SigV4(_) => "aws_sigv4",
            Self::Bearer(_) => "gcs_bearer",
            Self::AzureSharedKey(_) => "azure_shared_key",
            Self::AzureSas(_) => "azure_sas",
        };
        f.write_str(kind)
    }
}

impl StoreAuth {
    /// `true` unless anonymous.
    pub(crate) fn is_authenticated(&self) -> bool {
        !matches!(self, Self::Anonymous)
    }

    /// Apply non-SigV4 credentials to a same-origin hop, returning the URI to request.
    /// SigV4 is applied by the pool (`execute_hop(.., sign = true)`).
    pub(crate) async fn authorize(
        &self,
        method: &Method,
        uri: &Uri,
        headers: &mut HeaderMap,
        redactor: &Redactor,
    ) -> Result<Uri, FeederError> {
        match self {
            Self::Anonymous | Self::SigV4(_) => Ok(uri.clone()),
            Self::Bearer(source) => {
                let token = source.bearer().await?;
                let mut value = HeaderValue::from_str(&format!("Bearer {}", token.as_str()))
                    .map_err(|_| {
                        FeederError::ObjectStore(
                            "gs:// access token is not a valid header value".to_string(),
                        )
                    })?;
                value.set_sensitive(true);
                headers.insert(AUTHORIZATION, value);
                Ok(uri.clone())
            }
            Self::AzureSharedKey(creds) => {
                sign_shared_key(method, uri, headers, 0, creds, SystemTime::now())
                    .map_err(|e| FeederError::ObjectStore(redactor.scrub_str(&e.to_string())))?;
                Ok(uri.clone())
            }
            Self::AzureSas(sas) => {
                // A same-origin redirect target that already carries a SAS keeps it.
                let has_sig = uri
                    .query()
                    .is_some_and(|q| q.split('&').any(|p| p.starts_with("sig=")));
                if has_sig {
                    return Ok(uri.clone());
                }
                apply_sas_token(uri, sas).map_err(|e| FeederError::ObjectStore(e.to_string()))
            }
        }
    }
}

/// Build the [`StoreAuth`] for `cfg` / `scheme`, installing the SigV4 signer on `pool` for
/// `s3://`. Secrets are registered with `redactor`.
pub(crate) fn build_store_auth(
    scheme: ObjectStoreScheme,
    cfg: &FeederObjectStoreConfig,
    raw_uri: &str,
    ssrf_policy: &SsrfPolicy,
    options: &ObjectStoreAuthOptions,
    redactor: &Redactor,
    dns: &SharedDnsResolver,
) -> Result<StoreAuth, FeederError> {
    let creds = cfg.credentials.clone().unwrap_or_default();
    let register = |v: &Option<String>| {
        if let Some(v) = v.as_deref() {
            redactor.add_header_secret(v);
        }
    };
    register(&creds.secret_access_key);
    register(&creds.session_token);
    register(&creds.access_token);
    register(&creds.account_key);
    register(&creds.sas_token);
    let scrub = |e: &dyn fmt::Display| FeederError::ObjectStore(redactor.scrub_str(&e.to_string()));

    match scheme {
        ObjectStoreScheme::S3 => {
            let region = cfg
                .region
                .clone()
                .unwrap_or_else(|| DEFAULT_S3_REGION.to_string());
            let sig_cfg = AwsSigV4Config {
                region: region.clone(),
                service: "s3".to_string(),
                credentials: creds.source,
                access_key_id: creds.access_key_id.clone(),
                secret_access_key: creds.secret_access_key.clone(),
                session_token: creds.session_token.clone(),
                role_arn: None,
                web_identity_token_file: cfg.credentials_file.clone(),
            };
            let mut aws = options.aws.clone();
            aws.redactor = Some(redactor.clone());
            if aws.transport.tls.custom_ca_pem.is_none() {
                aws.transport.tls.custom_ca_pem = options.custom_ca_pem.clone();
            }
            if aws.dns.is_none() {
                aws.dns = Some(Arc::clone(dns));
            }
            let clock = Arc::clone(&aws.clock);
            let provider =
                AwsCredentialProvider::new(&sig_cfg, &options.secret_files, Some(ssrf_policy), aws)
                    .map_err(|e| scrub(&e))?;
            Ok(StoreAuth::SigV4(Arc::new(SigV4RequestSigner::new(
                region,
                "s3",
                Arc::new(provider),
                clock,
            ))))
        }
        ObjectStoreScheme::Gs => {
            if let Some(token) = creds.access_token.as_deref() {
                if token.trim().is_empty() {
                    return Err(FeederError::ObjectStore(
                        "gs:// credentials.access_token is empty".to_string(),
                    ));
                }
                return Ok(StoreAuth::Bearer(Arc::new(BearerTokenSource::fixed(token))));
            }
            let Some(path) = cfg.credentials_file.as_deref() else {
                return Ok(StoreAuth::Anonymous);
            };
            let bytes = options.secret_files.read(path).map_err(|e| scrub(&e))?;
            let key = GcpServiceAccountKey::from_json(&bytes).map_err(|e| {
                FeederError::ObjectStore(format!(
                    "gs:// service account '{path}': {}",
                    redactor.scrub_str(&e.to_string())
                ))
            })?;
            let source = BearerTokenSource::service_account(
                key,
                ssrf_policy,
                dns,
                redactor.clone(),
                raw_uri,
                options.custom_ca_pem.clone(),
            )?;
            Ok(StoreAuth::Bearer(Arc::new(source)))
        }
        ObjectStoreScheme::Az => {
            if let Some(key) = creds.account_key.as_deref() {
                let account = raw_uri.trim()[5..]
                    .split('/')
                    .next()
                    .unwrap_or_default()
                    .to_string();
                return Ok(StoreAuth::AzureSharedKey(Arc::new(
                    AzureSharedKeyCredentials::new(account, key.trim()),
                )));
            }
            if let Some(sas) = creds.sas_token.as_deref() {
                let sas = sas.trim().trim_start_matches('?');
                if sas.is_empty() {
                    return Err(FeederError::ObjectStore(
                        "az:// credentials.sas_token is empty".to_string(),
                    ));
                }
                redactor.add_global_secret(sas);
                for pair in sas.split('&') {
                    if let Some(sig) = pair.strip_prefix("sig=") {
                        redactor.add_global_secret(sig);
                    }
                }
                return Ok(StoreAuth::AzureSas(Arc::new(Zeroizing::new(
                    sas.to_string(),
                ))));
            }
            Ok(StoreAuth::Anonymous)
        }
    }
}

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
    fn fixed(token: &str) -> Self {
        Self {
            kind: TokenKind::Fixed(Zeroizing::new(token.trim().to_string())),
            cached: Mutex::new(None),
            redactor: None,
        }
    }

    fn service_account(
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
    pub(crate) async fn bearer(&self) -> Result<Arc<Zeroizing<String>>, FeederError> {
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

/// Build the DNS resolver for a store (shared one from options, else a fresh cache).
pub(crate) fn store_dns(
    options: &ObjectStoreAuthOptions,
) -> Result<SharedDnsResolver, FeederError> {
    match &options.dns {
        Some(d) => Ok(Arc::clone(d)),
        None => Ok(Arc::new(DnsResolver::new(DnsMode::Cache).map_err(|e| {
            FeederError::InvalidConfig(format!("DNS init failed: {e}"))
        })?)),
    }
}

//! AWS credential providers for `auth.aws_sigv4` (ADR-0015, #147).
//!
//! [`AwsCredentialProvider`] resolves [`SigV4Credentials`] from one of four sources:
//!
//! * `static` — the spec's `access_key_id` / `secret_access_key` / `session_token`;
//! * `env` — `AWS_ACCESS_KEY_ID` / `AWS_SECRET_ACCESS_KEY` / `AWS_SESSION_TOKEN`;
//! * `imds` — EC2 IMDSv2 (`PUT /latest/api/token`, then the role list and role document).
//!   **Fails closed** unless the effective [`SsrfPolicy`] has `allow_metadata == true`;
//! * `web_identity` — STS `AssumeRoleWithWebIdentity` (POST form body) with the token read
//!   through [`SecretFileSource`] on every refresh (projected tokens rotate).
//!
//! Network sources go through a dedicated [`TransportPool`] whose SSRF policy is derived from
//! the effective policy (same CIDR opt-ins, `allow_hosts` pinned to the credential endpoint
//! host, no redirects). Credentials are cached and refreshed once they are within
//! [`REFRESH_SKEW`] of their `expiration`. Every fetched secret access key and session token
//! is registered with the optional [`Redactor`].

use std::fmt;
use std::future::Future;
use std::pin::Pin;
use std::sync::Arc;
use std::time::{Duration, SystemTime};

use arc_swap::ArcSwapOption;
use bytes::Bytes;
use http::{HeaderMap, HeaderName, HeaderValue, Method, StatusCode, Uri};
use thiserror::Error;
use zeroize::Zeroizing;

use super::dns::{DnsMode, DnsResolver, SharedDnsResolver};
use super::pool::{
    RequestBody, ShutdownController, TransportConfig, TransportError, TransportPool,
    TransportRequest,
};
use super::sigv4::{
    ENV_ROLE_ARN, ENV_ROLE_SESSION_NAME, ENV_WEB_IDENTITY_TOKEN_FILE, IMDS_CREDENTIALS_PATH,
    IMDS_ENDPOINT, IMDS_TOKEN_HEADER, IMDS_TOKEN_PATH, IMDS_TOKEN_TTL_HEADER, SigV4Credentials,
    SigV4Error, build_assume_role_with_web_identity_form_body, credentials_from_env,
    parse_assume_role_with_web_identity_xml, parse_imds_credentials_json,
};
use crate::config::lifecycle::is_valid_aws_region;
use crate::config::{AwsCredentialSource, AwsSigV4Config};
use crate::engine::secret_files::{SecretFileError, SecretFileSource};
use crate::safety::{Redactor, SsrfPolicy};

/// Refresh credentials once they are within this window of `expiration`.
pub const REFRESH_SKEW: Duration = Duration::from_secs(5 * 60);

/// IMDSv2 session token TTL requested on `PUT /latest/api/token` (6 hours).
pub const IMDS_TOKEN_TTL_SECONDS: &str = "21600";

/// Maximum credential endpoint response body.
const MAX_CREDENTIAL_RESPONSE_BYTES: usize = 64 * 1024;

/// `AWS_STS_REGIONAL_ENDPOINTS` (`legacy` selects the global STS endpoint).
pub const ENV_STS_REGIONAL_ENDPOINTS: &str = "AWS_STS_REGIONAL_ENDPOINTS";

/// Environment lookup used for `env` / `web_identity` variables.
pub type EnvLookup = Arc<dyn Fn(&str) -> Option<String> + Send + Sync>;

/// Wall clock used for expiry checks (injectable for tests).
pub type Clock = Arc<dyn Fn() -> SystemTime + Send + Sync>;

/// Future returned by [`AwsCredentialProvider::credentials`].
pub type CredentialsFuture<'a> =
    Pin<Box<dyn Future<Output = Result<Arc<SigV4Credentials>, AwsCredentialError>> + Send + 'a>>;

/// Process-environment [`EnvLookup`].
#[must_use]
pub fn process_env() -> EnvLookup {
    Arc::new(|name| std::env::var(name).ok())
}

/// [`SystemTime::now`] [`Clock`].
#[must_use]
pub fn system_clock() -> Clock {
    Arc::new(SystemTime::now)
}

/// Errors raised while resolving AWS credentials. Messages never contain secret material.
#[derive(Debug, Error)]
pub enum AwsCredentialError {
    /// A credential parser or required variable failed.
    #[error(transparent)]
    SigV4(#[from] SigV4Error),
    /// IMDS was requested but the effective SSRF policy does not set `allow_metadata: true`.
    #[error(
        "aws_sigv4 credentials: imds requires allow_metadata: true in the effective SSRF policy"
    )]
    MetadataNotAllowed,
    /// A required `web_identity` input is missing.
    #[error("aws_sigv4 credentials: web_identity requires {0}")]
    MissingWebIdentity(&'static str),
    /// The web-identity token file could not be read.
    #[error("aws_sigv4 credentials: {0}")]
    TokenFile(#[from] SecretFileError),
    /// The credential endpoint could not be reached or rejected the request.
    #[error("aws_sigv4 credentials: {endpoint} request failed: {detail}")]
    Endpoint {
        endpoint: &'static str,
        detail: String,
    },
    /// Building the credential transport failed.
    #[error("aws_sigv4 credentials: transport error: {0}")]
    Transport(String),
}

fn endpoint_err(
    endpoint: &'static str,
    err: &TransportError,
    redactor: Option<&Redactor>,
) -> AwsCredentialError {
    let raw = err.to_string();
    let detail = redactor.map_or(raw.clone(), |r| r.scrub_str(&raw));
    AwsCredentialError::Endpoint { endpoint, detail }
}

/// Injectable credential endpoints (defaults: real IMDS / STS).
#[derive(Debug, Clone, Default)]
pub struct AwsCredentialEndpoints {
    /// IMDS base URL (default [`IMDS_ENDPOINT`]).
    pub imds: Option<String>,
    /// STS base URL (default `https://sts.<region>.amazonaws.com/`, or the global
    /// `https://sts.amazonaws.com/` when `AWS_STS_REGIONAL_ENDPOINTS=legacy`).
    pub sts: Option<String>,
}

/// Options for [`AwsCredentialProvider::new`].
#[derive(Clone)]
pub struct AwsCredentialProviderOptions {
    /// Environment lookup (default: process environment).
    pub env: EnvLookup,
    /// Clock (default: [`SystemTime::now`]).
    pub clock: Clock,
    /// Endpoint overrides.
    pub endpoints: AwsCredentialEndpoints,
    /// DNS resolver for STS (default: a fresh caching resolver).
    pub dns: Option<SharedDnsResolver>,
    /// Transport configuration for the credential pool (custom CA, timeouts).
    pub transport: TransportConfig,
    /// Redactor that receives every fetched secret key / session token.
    pub redactor: Option<Redactor>,
}

impl Default for AwsCredentialProviderOptions {
    fn default() -> Self {
        Self {
            env: process_env(),
            clock: system_clock(),
            endpoints: AwsCredentialEndpoints::default(),
            dns: None,
            transport: TransportConfig::default(),
            redactor: None,
        }
    }
}

impl fmt::Debug for AwsCredentialProviderOptions {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("AwsCredentialProviderOptions")
            .field("endpoints", &self.endpoints)
            .field("redactor", &self.redactor.is_some())
            .finish_non_exhaustive()
    }
}

enum Source {
    Fixed,
    Imds {
        base: Url,
        pool: TransportPool,
    },
    WebIdentity {
        sts: Url,
        pool: TransportPool,
        role_arn: String,
        token_file: String,
        session_name: String,
        secret_files: SecretFileSource,
    },
}

type Url = url::Url;

/// Cached, refreshing AWS credential provider.
pub struct AwsCredentialProvider {
    kind: AwsCredentialSource,
    source: Source,
    cached: ArcSwapOption<SigV4Credentials>,
    refresh_lock: tokio::sync::Mutex<()>,
    clock: Clock,
    redactor: Option<Redactor>,
    fetches: std::sync::atomic::AtomicU64,
}

impl fmt::Debug for AwsCredentialProvider {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let endpoint = match &self.source {
            Source::Fixed => None,
            Source::Imds { base, .. } => Some(base.as_str()),
            Source::WebIdentity { sts, .. } => Some(sts.as_str()),
        };
        f.debug_struct("AwsCredentialProvider")
            .field("source", &self.kind)
            .field("endpoint", &endpoint)
            .field(
                "credentials",
                &self.cached.load().as_ref().map(|_| "[REDACTED]"),
            )
            .finish()
    }
}

impl AwsCredentialProvider {
    /// Build a provider for `cfg`. `static` / `env` credentials are resolved immediately;
    /// `imds` is refused (fail closed) unless `ssrf` is `Some` with `allow_metadata == true`.
    /// Network sources are fetched lazily on the first [`Self::credentials`] call.
    ///
    /// # Errors
    /// [`AwsCredentialError`] for missing static / env values, IMDS gating, missing
    /// web-identity inputs, invalid endpoint URLs, or transport construction failures.
    pub fn new(
        cfg: &AwsSigV4Config,
        secret_files: &SecretFileSource,
        ssrf: Option<&SsrfPolicy>,
        options: AwsCredentialProviderOptions,
    ) -> Result<Self, AwsCredentialError> {
        if !is_valid_aws_region(&cfg.region) {
            let region = options
                .redactor
                .as_ref()
                .map_or_else(|| cfg.region.clone(), |r| r.scrub_str(&cfg.region));
            return Err(AwsCredentialError::Transport(format!(
                "invalid AWS region '{region}'"
            )));
        }
        let kind = cfg.credential_source();
        let mut initial = None;
        let source = match kind {
            AwsCredentialSource::Static => {
                let mut creds = SigV4Credentials::new(
                    cfg.access_key_id.clone().unwrap_or_default(),
                    cfg.secret_access_key.clone().unwrap_or_default(),
                );
                creds.session_token = cfg.session_token.clone().filter(|t| !t.is_empty());
                if creds.access_key_id.is_empty() {
                    return Err(SigV4Error::MissingCredentials("access_key_id").into());
                }
                if creds.secret_access_key.is_empty() {
                    return Err(SigV4Error::MissingCredentials("secret_access_key").into());
                }
                initial = Some(creds);
                Source::Fixed
            }
            AwsCredentialSource::Env => {
                initial = Some(credentials_from_env(|n| (options.env)(n))?);
                Source::Fixed
            }
            AwsCredentialSource::Imds => {
                let policy = match ssrf {
                    Some(p) if p.allow_metadata => p,
                    _ => return Err(AwsCredentialError::MetadataNotAllowed),
                };
                let base = parse_endpoint(
                    options.endpoints.imds.as_deref().unwrap_or(IMDS_ENDPOINT),
                    options.redactor.as_ref(),
                )?;
                let pool = credential_pool(&options, policy, &base)?;
                Source::Imds { base, pool }
            }
            AwsCredentialSource::WebIdentity => {
                let env = |n: &str| (options.env)(n).filter(|v| !v.is_empty());
                let role_arn = cfg
                    .role_arn
                    .clone()
                    .filter(|v| !v.is_empty())
                    .or_else(|| env(ENV_ROLE_ARN))
                    .ok_or(AwsCredentialError::MissingWebIdentity(
                        "role_arn or AWS_ROLE_ARN",
                    ))?;
                let token_file = cfg
                    .web_identity_token_file
                    .clone()
                    .filter(|v| !v.is_empty())
                    .or_else(|| env(ENV_WEB_IDENTITY_TOKEN_FILE))
                    .ok_or(AwsCredentialError::MissingWebIdentity(
                        "web_identity_token_file or AWS_WEB_IDENTITY_TOKEN_FILE",
                    ))?;
                let session_name = env(ENV_ROLE_SESSION_NAME).unwrap_or_else(|| {
                    let millis = (options.clock)()
                        .duration_since(SystemTime::UNIX_EPOCH)
                        .map_or(0, |d| d.as_millis());
                    format!("loadbench-{millis}")
                });
                let sts_raw = match &options.endpoints.sts {
                    Some(s) => s.clone(),
                    None if env(ENV_STS_REGIONAL_ENDPOINTS).as_deref() == Some("legacy") => {
                        "https://sts.amazonaws.com/".to_owned()
                    }
                    None => format!("https://sts.{}.amazonaws.com/", cfg.region),
                };
                let sts = parse_endpoint(&sts_raw, options.redactor.as_ref())?;
                let default_policy = SsrfPolicy::default();
                let pool = credential_pool(&options, ssrf.unwrap_or(&default_policy), &sts)?;
                Source::WebIdentity {
                    sts,
                    pool,
                    role_arn,
                    token_file,
                    session_name,
                    secret_files: secret_files.clone(),
                }
            }
        };
        let provider = Self {
            kind,
            source,
            cached: ArcSwapOption::empty(),
            refresh_lock: tokio::sync::Mutex::new(()),
            clock: options.clock,
            redactor: options.redactor,
            fetches: std::sync::atomic::AtomicU64::new(0),
        };
        if let Some(creds) = initial {
            provider.store(creds);
        }
        Ok(provider)
    }

    /// The effective credential source.
    #[must_use]
    pub fn source(&self) -> AwsCredentialSource {
        self.kind
    }

    /// Number of network credential fetches performed so far.
    #[must_use]
    pub fn fetch_count(&self) -> u64 {
        self.fetches.load(std::sync::atomic::Ordering::Relaxed)
    }

    fn fresh(&self, creds: &SigV4Credentials) -> bool {
        !creds.expires_within((self.clock)(), REFRESH_SKEW)
    }

    fn store(&self, creds: SigV4Credentials) -> Arc<SigV4Credentials> {
        if let Some(r) = &self.redactor {
            r.add_global_secret(&creds.secret_access_key);
            if let Some(t) = &creds.session_token {
                r.add_global_secret(t);
            }
        }
        let creds = Arc::new(creds);
        self.cached.store(Some(Arc::clone(&creds)));
        creds
    }

    /// Current credentials, refreshing when absent or within [`REFRESH_SKEW`] of expiry.
    ///
    /// If a refresh fails while the cached credentials have not yet expired, the cached
    /// credentials are returned.
    ///
    /// # Errors
    /// [`AwsCredentialError`] when no usable credentials can be obtained.
    pub fn credentials(&self) -> CredentialsFuture<'_> {
        // A boxed trait object with a nameable type: the credential pool is itself a
        // `TransportPool`, whose `execute` awaits this future when signing, so an opaque
        // `async fn` type here would form an auto-trait (`Send`) inference cycle.
        Box::pin(self.credentials_inner())
    }

    async fn credentials_inner(&self) -> Result<Arc<SigV4Credentials>, AwsCredentialError> {
        if let Some(c) = self.cached.load_full()
            && self.fresh(&c)
        {
            return Ok(c);
        }
        let _guard = self.refresh_lock.lock().await;
        let cached = self.cached.load_full();
        if let Some(c) = &cached
            && self.fresh(c)
        {
            return Ok(Arc::clone(c));
        }
        match self.fetch().await {
            Ok(Some(creds)) => Ok(self.store(creds)),
            Ok(None) => cached.ok_or(AwsCredentialError::SigV4(SigV4Error::MissingCredentials(
                "credentials",
            ))),
            Err(e) => match cached {
                Some(c) if !c.expires_within((self.clock)(), Duration::ZERO) => Ok(c),
                _ => Err(e),
            },
        }
    }

    async fn fetch(&self) -> Result<Option<SigV4Credentials>, AwsCredentialError> {
        match &self.source {
            Source::Fixed => Ok(None),
            Source::Imds { base, pool } => {
                self.fetches
                    .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                fetch_imds(pool, base, self.redactor.as_ref())
                    .await
                    .map(Some)
            }
            Source::WebIdentity {
                sts,
                pool,
                role_arn,
                token_file,
                session_name,
                secret_files,
            } => {
                self.fetches
                    .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                let token = secret_files.read(token_file)?;
                let token = Zeroizing::new(String::from_utf8_lossy(&token).trim().to_owned());
                if token.is_empty() {
                    return Err(AwsCredentialError::MissingWebIdentity(
                        "a non-empty web identity token file",
                    ));
                }
                if let Some(r) = &self.redactor {
                    r.add_global_secret(&token);
                }
                let form_body =
                    build_assume_role_with_web_identity_form_body(role_arn, session_name, &token);
                let mut url = sts.clone();
                url.set_query(None);
                let uri: Uri = url
                    .as_str()
                    .parse()
                    .map_err(|_| AwsCredentialError::Transport("invalid STS URL".to_owned()))?;
                let mut headers = HeaderMap::new();
                headers.insert(
                    http::header::CONTENT_TYPE,
                    HeaderValue::from_static("application/x-www-form-urlencoded; charset=utf-8"),
                );
                headers.insert(
                    http::header::ACCEPT,
                    HeaderValue::from_static("application/xml"),
                );
                let req_body = RequestBody::Bytes(Bytes::copy_from_slice(form_body.as_bytes()));
                let body = send(
                    pool,
                    Method::POST,
                    uri,
                    headers,
                    req_body,
                    "sts",
                    self.redactor.as_ref(),
                )
                .await?;
                Ok(Some(parse_assume_role_with_web_identity_xml(&body)?))
            }
        }
    }
}

fn parse_endpoint(raw: &str, redactor: Option<&Redactor>) -> Result<Url, AwsCredentialError> {
    let scrubbed = || redactor.map_or_else(|| raw.to_owned(), |r| r.scrub_str(raw));
    let url = Url::parse(raw).map_err(|_| {
        AwsCredentialError::Transport(format!("invalid credential endpoint URL '{}'", scrubbed()))
    })?;
    if !matches!(url.scheme(), "http" | "https") || url.host_str().is_none() {
        return Err(AwsCredentialError::Transport(format!(
            "invalid credential endpoint URL '{}'",
            scrubbed()
        )));
    }
    Ok(url)
}

/// Derive the credential-fetch SSRF policy: the effective policy's CIDR opt-ins, with
/// `allow_hosts` pinned to the endpoint host and redirects disabled.
fn credential_policy(base: &SsrfPolicy, endpoint: &Url) -> SsrfPolicy {
    let allow_hosts = endpoint
        .host_str()
        .map(|h| h.trim_start_matches('[').trim_end_matches(']').to_owned())
        .filter(|h| !h.trim().is_empty())
        .into_iter()
        .collect::<Vec<_>>();
    SsrfPolicy {
        deny_all_hosts: base.deny_all_hosts || allow_hosts.is_empty(),
        allow_hosts,
        allow_loopback: base.allow_loopback.clone(),
        allow_private_cidrs: base.allow_private_cidrs,
        allow_metadata: base.allow_metadata,
        respect_proxy_env: false,
        max_redirects: 0,
    }
}

fn credential_pool(
    options: &AwsCredentialProviderOptions,
    policy: &SsrfPolicy,
    endpoint: &Url,
) -> Result<TransportPool, AwsCredentialError> {
    let dns = match &options.dns {
        Some(d) => Arc::clone(d),
        None => Arc::new(
            DnsResolver::new(DnsMode::Cache)
                .map_err(|e| AwsCredentialError::Transport(e.to_string()))?,
        ),
    };
    let pool = TransportPool::new(options.transport.clone(), dns, ShutdownController::new())
        .map_err(|e| AwsCredentialError::Transport(e.to_string()))?
        .with_max_response_bytes(MAX_CREDENTIAL_RESPONSE_BYTES)
        .with_ssrf_policy(credential_policy(policy, endpoint));
    Ok(pool)
}

async fn send(
    pool: &TransportPool,
    method: Method,
    uri: Uri,
    headers: HeaderMap,
    body: RequestBody,
    endpoint: &'static str,
    redactor: Option<&Redactor>,
) -> Result<Zeroizing<Vec<u8>>, AwsCredentialError> {
    let resp = pool
        .execute(
            0,
            0,
            TransportRequest {
                method,
                uri,
                headers,
                body,
            },
            None,
        )
        .await
        .map_err(|e| endpoint_err(endpoint, &e, redactor))?;
    let body = Zeroizing::new(resp.body.to_vec());
    if resp.status != StatusCode::OK {
        // STS error bodies carry only an error code; surface it, never the body.
        if endpoint == "sts"
            && let Err(e @ SigV4Error::CredentialEndpointError(_)) =
                parse_assume_role_with_web_identity_xml(&body)
        {
            return Err(e.into());
        }
        return Err(AwsCredentialError::Endpoint {
            endpoint,
            detail: format!("HTTP {}", resp.status.as_u16()),
        });
    }
    Ok(body)
}

fn join(base: &Url, path: &str) -> Result<Uri, AwsCredentialError> {
    let mut url = base.clone();
    let prefix = base.path().trim_end_matches('/');
    url.set_path(&format!("{prefix}{path}"));
    url.set_query(None);
    url.as_str()
        .parse()
        .map_err(|_| AwsCredentialError::Transport("invalid IMDS URL".to_owned()))
}

async fn fetch_imds(
    pool: &TransportPool,
    base: &Url,
    redactor: Option<&Redactor>,
) -> Result<SigV4Credentials, AwsCredentialError> {
    let mut headers = HeaderMap::new();
    headers.insert(
        HeaderName::from_static(IMDS_TOKEN_TTL_HEADER),
        HeaderValue::from_static(IMDS_TOKEN_TTL_SECONDS),
    );
    let token = send(
        pool,
        Method::PUT,
        join(base, IMDS_TOKEN_PATH)?,
        headers,
        RequestBody::Empty,
        "imds",
        redactor,
    )
    .await?;
    let mut token_value =
        HeaderValue::from_bytes(token.trim_ascii()).map_err(|_| AwsCredentialError::Endpoint {
            endpoint: "imds",
            detail: "invalid session token".to_owned(),
        })?;
    token_value.set_sensitive(true);
    let mut auth = HeaderMap::new();
    auth.insert(HeaderName::from_static(IMDS_TOKEN_HEADER), token_value);

    let roles = send(
        pool,
        Method::GET,
        join(base, IMDS_CREDENTIALS_PATH)?,
        auth.clone(),
        RequestBody::Empty,
        "imds",
        redactor,
    )
    .await?;
    let role = std::str::from_utf8(&roles)
        .ok()
        .and_then(|s| s.lines().map(str::trim).find(|l| !l.is_empty()))
        .filter(|r| {
            r.bytes()
                .all(|b| b.is_ascii_alphanumeric() || b"+=,.@_-".contains(&b))
        })
        .ok_or_else(|| AwsCredentialError::Endpoint {
            endpoint: "imds",
            detail: "no valid instance-profile role name".to_owned(),
        })?
        .to_owned();
    let doc = send(
        pool,
        Method::GET,
        join(base, &format!("{IMDS_CREDENTIALS_PATH}{role}"))?,
        auth,
        RequestBody::Empty,
        "imds",
        redactor,
    )
    .await?;
    Ok(parse_imds_credentials_json(&doc)?)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn cfg(source: AwsCredentialSource) -> AwsSigV4Config {
        AwsSigV4Config {
            region: "us-east-1".to_owned(),
            service: "execute-api".to_owned(),
            credentials: Some(source),
            access_key_id: None,
            secret_access_key: None,
            session_token: None,
            role_arn: None,
            web_identity_token_file: None,
        }
    }

    #[tokio::test]
    async fn static_and_env_resolve_immediately_and_register_secrets() {
        let mut c = cfg(AwsCredentialSource::Static);
        c.access_key_id = Some("AKIDEXAMPLE".to_owned());
        c.secret_access_key = Some("test-secret-not-real".to_owned());
        c.session_token = Some("test-session-not-real".to_owned());
        let redactor = Redactor::new();
        let p = AwsCredentialProvider::new(
            &c,
            &SecretFileSource::default(),
            None,
            AwsCredentialProviderOptions {
                redactor: Some(redactor.clone()),
                ..Default::default()
            },
        )
        .unwrap();
        let creds = p.credentials().await.unwrap();
        assert_eq!(creds.access_key_id, "AKIDEXAMPLE");
        assert_eq!(p.fetch_count(), 0);
        assert_eq!(
            redactor.scrub_str("x test-secret-not-real y test-session-not-real"),
            "x [REDACTED] y [REDACTED]"
        );
        let dbg = format!("{p:?}");
        assert!(!dbg.contains("test-secret-not-real"), "{dbg}");

        let env: EnvLookup = Arc::new(|n| match n {
            "AWS_ACCESS_KEY_ID" => Some("AKIDENV".to_owned()),
            "AWS_SECRET_ACCESS_KEY" => Some("test-secret-not-real".to_owned()),
            _ => None,
        });
        let p = AwsCredentialProvider::new(
            &cfg(AwsCredentialSource::Env),
            &SecretFileSource::default(),
            None,
            AwsCredentialProviderOptions {
                env,
                ..Default::default()
            },
        )
        .unwrap();
        assert_eq!(p.credentials().await.unwrap().access_key_id, "AKIDENV");

        let empty: EnvLookup = Arc::new(|_| None);
        let err = AwsCredentialProvider::new(
            &cfg(AwsCredentialSource::Env),
            &SecretFileSource::default(),
            None,
            AwsCredentialProviderOptions {
                env: empty,
                ..Default::default()
            },
        )
        .unwrap_err();
        assert!(matches!(
            err,
            AwsCredentialError::SigV4(SigV4Error::MissingCredentials(_))
        ));
    }

    #[test]
    fn imds_fails_closed_without_allow_metadata() {
        let c = cfg(AwsCredentialSource::Imds);
        for policy in [None, Some(SsrfPolicy::default())] {
            let err = AwsCredentialProvider::new(
                &c,
                &SecretFileSource::default(),
                policy.as_ref(),
                AwsCredentialProviderOptions::default(),
            )
            .unwrap_err();
            assert!(matches!(err, AwsCredentialError::MetadataNotAllowed));
        }
    }

    #[test]
    fn web_identity_requires_role_and_token_file() {
        let env: EnvLookup = Arc::new(|_| None);
        let err = AwsCredentialProvider::new(
            &cfg(AwsCredentialSource::WebIdentity),
            &SecretFileSource::default(),
            None,
            AwsCredentialProviderOptions {
                env,
                ..Default::default()
            },
        )
        .unwrap_err();
        assert!(matches!(err, AwsCredentialError::MissingWebIdentity(_)));
    }

    #[test]
    fn credential_policy_pins_host_and_disables_redirects() {
        let base = SsrfPolicy {
            allow_hosts: vec!["api.example.com".to_owned()],
            allow_metadata: true,
            ..Default::default()
        };
        let p = credential_policy(&base, &Url::parse("http://169.254.169.254").unwrap());
        assert_eq!(p.allow_hosts, vec!["169.254.169.254".to_owned()]);
        assert!(!p.deny_all_hosts);
        assert!(p.allow_metadata);
        assert_eq!(p.max_redirects, 0);

        let deny_all_base = SsrfPolicy {
            deny_all_hosts: true,
            allow_metadata: true,
            ..Default::default()
        };
        let p_denied = credential_policy(
            &deny_all_base,
            &Url::parse("http://169.254.169.254").unwrap(),
        );
        assert!(p_denied.deny_all_hosts);
        assert!(p_denied.validate_host("169.254.169.254").is_err());
    }

    #[test]
    fn m7_provider_rejects_malformed_region_and_accepts_valid() {
        for bad in [
            "",
            "..",
            "us-east-1/evil",
            "us-east-1.evil.com?",
            "us east 1",
            &"a".repeat(65),
        ] {
            let mut c = cfg(AwsCredentialSource::Env);
            c.region = bad.to_owned();
            let err = AwsCredentialProvider::new(
                &c,
                &SecretFileSource::default(),
                None,
                AwsCredentialProviderOptions {
                    env: Arc::new(|n| match n {
                        "AWS_ACCESS_KEY_ID" => Some("AKIDEXAMPLE".to_owned()),
                        "AWS_SECRET_ACCESS_KEY" => Some("secret-not-real".to_owned()),
                        _ => None,
                    }),
                    ..Default::default()
                },
            )
            .unwrap_err();
            assert!(
                matches!(err, AwsCredentialError::Transport(ref m) if m.contains("region")),
                "{bad}: {err:?}"
            );
        }

        for good in ["us-east-1", "eu-central-2", "us-gov-west-1"] {
            let mut c = cfg(AwsCredentialSource::Env);
            c.region = good.to_owned();
            AwsCredentialProvider::new(
                &c,
                &SecretFileSource::default(),
                None,
                AwsCredentialProviderOptions {
                    env: Arc::new(|n| match n {
                        "AWS_ACCESS_KEY_ID" => Some("AKIDEXAMPLE".to_owned()),
                        "AWS_SECRET_ACCESS_KEY" => Some("secret-not-real".to_owned()),
                        _ => None,
                    }),
                    ..Default::default()
                },
            )
            .unwrap_or_else(|e| panic!("{good}: {e:?}"));
        }
    }

    #[test]
    fn l4_parse_endpoint_and_endpoint_err_scrub_secrets() {
        let redactor = Redactor::new();
        redactor.add_global_secret("super-secret-endpoint-tok");

        let err = parse_endpoint(
            "https://user:pass@bad host/super-secret-endpoint-tok",
            Some(&redactor),
        )
        .unwrap_err();
        let msg = err.to_string();
        assert!(!msg.contains("super-secret-endpoint-tok"), "{msg}");
        assert!(!msg.contains("user:pass"), "{msg}");
        assert!(msg.contains("[REDACTED]"), "{msg}");

        let terr = TransportError::InvalidUri(
            "https://sts.example.com/?WebIdentityToken=super-secret-endpoint-tok".to_owned(),
        );
        let e = endpoint_err("sts", &terr, Some(&redactor));
        let emsg = e.to_string();
        assert!(!emsg.contains("super-secret-endpoint-tok"), "{emsg}");
        assert!(emsg.contains("[REDACTED]"), "{emsg}");
    }

    #[tokio::test]
    async fn h5_web_identity_sends_post_form_body_registers_token_and_scrubs_errors() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        use tokio::net::TcpListener;

        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let captured = Arc::new(std::sync::Mutex::new(String::new()));
        let captured_srv = Arc::clone(&captured);
        let server = tokio::spawn(async move {
            while let Ok((mut stream, _)) = listener.accept().await {
                let mut buf = Vec::new();
                let mut tmp = [0u8; 4096];
                let head_end = loop {
                    if let Some(pos) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
                        break Some(pos);
                    }
                    let n = stream.read(&mut tmp).await.unwrap_or(0);
                    if n == 0 {
                        break None;
                    }
                    buf.extend_from_slice(&tmp[..n]);
                };
                let Some(head_end) = head_end else {
                    continue;
                };
                let head = String::from_utf8_lossy(&buf[..head_end]).to_string();
                let content_len: usize = head
                    .lines()
                    .find_map(|l| {
                        let (k, v) = l.split_once(':')?;
                        k.eq_ignore_ascii_case("content-length")
                            .then(|| v.trim().parse().ok())?
                    })
                    .unwrap_or(0);
                let mut body = buf[head_end + 4..].to_vec();
                while body.len() < content_len {
                    let n = stream.read(&mut tmp).await.unwrap_or(0);
                    if n == 0 {
                        break;
                    }
                    body.extend_from_slice(&tmp[..n]);
                }
                *captured_srv.lock().unwrap() =
                    format!("{head}\r\n\r\n{}", String::from_utf8_lossy(&body));
                let resp_body = b"<AssumeRoleWithWebIdentityResponse><AssumeRoleWithWebIdentityResult><Credentials>\
                    <AccessKeyId>ASIAPOSTTEST</AccessKeyId><SecretAccessKey>sts-secret-not-real</SecretAccessKey>\
                    <SessionToken>sts-token-not-real</SessionToken><Expiration>2099-01-01T00:00:00Z</Expiration>\
                    </Credentials></AssumeRoleWithWebIdentityResult></AssumeRoleWithWebIdentityResponse>";
                let resp = format!(
                    "HTTP/1.1 200 OK\r\nConnection: close\r\nContent-Length: {}\r\n\r\n",
                    resp_body.len()
                );
                let _ = stream.write_all(resp.as_bytes()).await;
                let _ = stream.write_all(resp_body).await;
            }
        });

        let secret_token = "eyJhbGciOiJSUzI1NiJ9.web-identity-secret-not-real.sig";
        let files = SecretFileSource::preloaded(std::collections::BTreeMap::from([(
            "/var/run/secrets/token".to_owned(),
            secret_token.as_bytes().to_vec(),
        )]));
        let redactor = Redactor::new();
        let mut c = cfg(AwsCredentialSource::WebIdentity);
        c.role_arn = Some("arn:aws:iam::123456789012:role/test".to_owned());
        c.web_identity_token_file = Some("/var/run/secrets/token".to_owned());

        let policy = SsrfPolicy {
            allow_loopback: Some(vec![port]),
            ..Default::default()
        };
        let p = AwsCredentialProvider::new(
            &c,
            &files,
            Some(&policy),
            AwsCredentialProviderOptions {
                env: Arc::new(|_| None),
                endpoints: AwsCredentialEndpoints {
                    imds: None,
                    sts: Some(format!("http://127.0.0.1:{port}/sts")),
                },
                redactor: Some(redactor.clone()),
                ..Default::default()
            },
        )
        .unwrap();

        let creds = p.credentials().await.unwrap();
        assert_eq!(creds.access_key_id, "ASIAPOSTTEST");
        server.abort();

        let raw_req = captured.lock().unwrap().clone();
        let (head, body) = raw_req.split_once("\r\n\r\n").unwrap();
        let request_line = head.lines().next().unwrap();
        assert!(
            request_line.starts_with("POST /sts HTTP/1.1"),
            "{request_line}"
        );
        assert!(
            !request_line.contains('?'),
            "query must be empty: {request_line}"
        );
        assert!(
            head.to_ascii_lowercase()
                .contains("content-type: application/x-www-form-urlencoded; charset=utf-8"),
            "{head}"
        );
        assert!(
            head.to_ascii_lowercase()
                .contains("accept: application/xml"),
            "{head}"
        );
        assert!(body.contains("Action=AssumeRoleWithWebIdentity"), "{body}");
        assert!(body.contains("WebIdentityToken="), "{body}");
        assert!(body.contains("web-identity-secret-not-real"), "{body}");

        // Loaded token is immediately registered with Redactor so errors mentioning it are scrubbed.
        assert!(redactor.is_globally_tainted(secret_token));
        let scrubbed_err = redactor.scrub_str(&format!("STS failed for token {secret_token}"));
        assert!(
            !scrubbed_err.contains("web-identity-secret-not-real"),
            "{scrubbed_err}"
        );
        assert!(scrubbed_err.contains("[REDACTED]"), "{scrubbed_err}");
    }
}

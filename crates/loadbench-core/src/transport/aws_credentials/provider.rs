//! Cached, refreshing [`AwsCredentialProvider`] lifecycle and source dispatch.

use std::fmt;
use std::sync::Arc;
use std::time::{Duration, SystemTime};

use arc_swap::ArcSwapOption;
use url::Url;

use super::imds_sts::{credential_pool, fetch_imds, fetch_web_identity, parse_endpoint};
use super::types::{
    AwsCredentialError, AwsCredentialProviderOptions, Clock, CredentialsFuture,
    ENV_STS_REGIONAL_ENDPOINTS, REFRESH_SKEW,
};
use crate::config::lifecycle::is_valid_aws_region;
use crate::config::{AwsCredentialSource, AwsSigV4Config};
use crate::engine::secret_files::SecretFileSource;
use crate::safety::{Redactor, SsrfPolicy};
use crate::transport::pool::TransportPool;
use crate::transport::sigv4::{
    ENV_ROLE_ARN, ENV_ROLE_SESSION_NAME, ENV_WEB_IDENTITY_TOKEN_FILE, IMDS_ENDPOINT,
    SigV4Credentials, SigV4Error, credentials_from_env,
};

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
    // allow-public-api: used by transport_auth_integration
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
                fetch_web_identity(
                    sts,
                    pool,
                    role_arn,
                    token_file,
                    session_name,
                    secret_files,
                    self.redactor.as_ref(),
                )
                .await
                .map(Some)
            }
        }
    }
}

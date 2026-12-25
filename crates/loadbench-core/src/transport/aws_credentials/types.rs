//! Shared AWS credential provider types, constants, options, and error definitions.

use std::fmt;
use std::future::Future;
use std::pin::Pin;
use std::sync::Arc;
use std::time::{Duration, SystemTime};

use thiserror::Error;

use crate::engine::secret_files::SecretFileError;
use crate::safety::Redactor;
use crate::transport::dns::SharedDnsResolver;
use crate::transport::pool::{TransportConfig, TransportError};
use crate::transport::sigv4::{SigV4Credentials, SigV4Error};

/// Refresh credentials once they are within this window of `expiration`.
pub const REFRESH_SKEW: Duration = Duration::from_secs(5 * 60);

/// IMDSv2 session token TTL requested on `PUT /latest/api/token` (6 hours).
pub const IMDS_TOKEN_TTL_SECONDS: &str = "21600";

/// Maximum credential endpoint response body.
pub(super) const MAX_CREDENTIAL_RESPONSE_BYTES: usize = 64 * 1024;

/// `AWS_STS_REGIONAL_ENDPOINTS` (`legacy` selects the global STS endpoint).
pub const ENV_STS_REGIONAL_ENDPOINTS: &str = "AWS_STS_REGIONAL_ENDPOINTS";

/// Environment lookup used for `env` / `web_identity` variables.
pub type EnvLookup = Arc<dyn Fn(&str) -> Option<String> + Send + Sync>;

/// Wall clock used for expiry checks (injectable for tests).
pub type Clock = Arc<dyn Fn() -> SystemTime + Send + Sync>;

/// Future returned by [`super::AwsCredentialProvider::credentials`].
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

pub(super) fn endpoint_err(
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
    /// IMDS base URL (default [`crate::transport::sigv4::IMDS_ENDPOINT`]).
    pub imds: Option<String>,
    /// STS base URL (default `https://sts.<region>.amazonaws.com/`, or the global
    /// `https://sts.amazonaws.com/` when `AWS_STS_REGIONAL_ENDPOINTS=legacy`).
    pub sts: Option<String>,
}

/// Options for [`super::AwsCredentialProvider::new`].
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

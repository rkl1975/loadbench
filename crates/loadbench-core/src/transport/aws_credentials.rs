//! AWS credential providers for `auth.aws_sigv4` (ADR-0015, #147).
//!
//! [`AwsCredentialProvider`] resolves [`crate::transport::sigv4::SigV4Credentials`] from one of
//! four sources:
//!
//! * `static` — the spec's `access_key_id` / `secret_access_key` / `session_token`;
//! * `env` — `AWS_ACCESS_KEY_ID` / `AWS_SECRET_ACCESS_KEY` / `AWS_SESSION_TOKEN`;
//! * `imds` — EC2 IMDSv2 (`PUT /latest/api/token`, then the role list and role document).
//!   **Fails closed** unless the effective [`crate::safety::SsrfPolicy`] has `allow_metadata == true`;
//! * `web_identity` — STS `AssumeRoleWithWebIdentity` (POST form body) with the token read
//!   through [`crate::engine::secret_files::SecretFileSource`] on every refresh (projected tokens rotate).
//!
//! Network sources go through a dedicated [`crate::transport::pool::TransportPool`] whose SSRF
//! policy is derived from the effective policy (same CIDR opt-ins, `allow_hosts` pinned to the
//! credential endpoint host, no redirects). Credentials are cached and refreshed once they are
//! within [`REFRESH_SKEW`] of their `expiration`. Every fetched secret access key and session token
//! is registered with the optional [`crate::safety::Redactor`].

mod imds_sts;
mod provider;
mod types;

pub use provider::AwsCredentialProvider;
pub use types::{
    AwsCredentialEndpoints, AwsCredentialError, AwsCredentialProviderOptions, Clock,
    CredentialsFuture, ENV_STS_REGIONAL_ENDPOINTS, EnvLookup, IMDS_TOKEN_TTL_SECONDS, REFRESH_SKEW,
    process_env, system_clock,
};

#[cfg(test)]
use std::sync::Arc;
#[cfg(test)]
use url::Url;

#[cfg(test)]
use self::imds_sts::{credential_policy, parse_endpoint};
#[cfg(test)]
use self::types::endpoint_err;
#[cfg(test)]
use crate::config::{AwsCredentialSource, AwsSigV4Config};
#[cfg(test)]
use crate::engine::secret_files::SecretFileSource;
#[cfg(test)]
use crate::safety::{Redactor, SsrfPolicy};
#[cfg(test)]
use crate::transport::pool::TransportError;
#[cfg(test)]
use crate::transport::sigv4::SigV4Error;

#[cfg(test)]
#[path = "aws_credentials_tests.rs"]
mod tests;

//! Target authentication provider configuration types and worker-side redaction.

use std::time::Duration;

use serde::{Deserialize, Serialize};

use super::super::ConfigError;
use super::super::types::{StepConfig, parse_duration};

/// Placeholder printed instead of secret values in `Debug` output of M9 auth structs.
const REDACTED_DEBUG: &str = "[REDACTED]";

/// Default shared variable that receives OAuth2 / JWT access tokens.
pub const DEFAULT_TOKEN_VAR: &str = "access_token";

/// Default `jwt_assertion.ttl` when unset.
pub const DEFAULT_JWT_ASSERTION_TTL: &str = "5m";

/// Upper bound for `jwt_assertion.ttl` (assertions are short-lived by design).
pub const MAX_JWT_ASSERTION_TTL: Duration = Duration::from_secs(3600);

/// Default `mtls_client_rotation.refresh_interval` when unset.
pub const DEFAULT_MTLS_ROTATION_INTERVAL: &str = "60s";

/// Virtual placeholder path for coordinator-streamed mTLS client certificates on workers.
pub const WORKER_PRELOADED_MTLS_CERT_PATH: &str = "<preloaded:mtls_client_cert>";

/// Virtual placeholder path for coordinator-streamed mTLS client private keys on workers.
pub const WORKER_PRELOADED_MTLS_KEY_PATH: &str = "<preloaded:mtls_client_key>";

/// Virtual placeholder path for coordinator-streamed AWS web-identity token files on workers.
pub const WORKER_PRELOADED_WEB_IDENTITY_TOKEN_PATH: &str = "<preloaded:aws_web_identity_token>";

/// Target authentication configuration (`auth`).
///
/// At most one *token strategy* (`step`, `oauth2_client_credentials`, `jwt_assertion`) may be set.
/// `aws_sigv4` (per-request signing) and `mtls_client_rotation` (client certificate rotation)
/// compose with any token strategy and with each other. `refresh_interval` is required for
/// `step` and optional otherwise (OAuth2 refreshes at `expires_in * 0.8`).
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
pub struct AuthConfig {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub refresh_interval: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub step: Option<StepConfig>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub oauth2_client_credentials: Option<OAuth2ClientCredentialsConfig>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub jwt_assertion: Option<JwtAssertionConfig>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub aws_sigv4: Option<AwsSigV4Config>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub mtls_client_rotation: Option<MtlsClientRotationConfig>,
}

/// How the OAuth2 client authenticates to the token endpoint.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum OAuth2ClientAuthMethod {
    /// `client_id` / `client_secret` in the form body (default).
    #[default]
    ClientSecretPost,
    /// HTTP Basic `Authorization` header.
    ClientSecretBasic,
}

/// OAuth2 `client_credentials` grant (RFC 6749 section 4.4).
#[derive(Clone, PartialEq, Serialize, Deserialize, zeroize::Zeroize, zeroize::ZeroizeOnDrop)]
pub struct OAuth2ClientCredentialsConfig {
    pub token_url: String,
    pub client_id: String,
    pub client_secret: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub scope: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub audience: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[zeroize(skip)]
    pub auth_method: Option<OAuth2ClientAuthMethod>,
    /// Shared variable receiving the access token (default `access_token`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub token_var: Option<String>,
}

impl std::fmt::Debug for OAuth2ClientCredentialsConfig {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("OAuth2ClientCredentialsConfig")
            .field("token_url", &self.token_url)
            .field("client_id", &self.client_id)
            .field("client_secret", &REDACTED_DEBUG)
            .field("scope", &self.scope)
            .field("audience", &self.audience)
            .field("auth_method", &self.auth_method)
            .field("token_var", &self.token_var)
            .finish()
    }
}

impl OAuth2ClientCredentialsConfig {
    /// Shared variable name receiving the token.
    #[must_use]
    pub fn token_var(&self) -> &str {
        self.token_var.as_deref().unwrap_or(DEFAULT_TOKEN_VAR)
    }
}

/// Signed JWT assertion (`RS256` / `ES256` / `EdDSA` via `ring`).
///
/// With `token_url`, the assertion is exchanged using the RFC 7523 `jwt-bearer` grant; without
/// it, the self-signed JWT itself is published as the bearer token.
#[derive(Clone, PartialEq, Serialize, Deserialize, zeroize::Zeroize, zeroize::ZeroizeOnDrop)]
pub struct JwtAssertionConfig {
    /// PKCS#8 (or PKCS#1 RSA) PEM private key path (jailed in MCP mode).
    pub private_key_path: String,
    /// `RS256`, `ES256`, or `EdDSA`.
    pub alg: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub kid: Option<String>,
    pub issuer: String,
    /// Defaults to `issuer`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub subject: Option<String>,
    pub audience: String,
    /// Assertion lifetime (default `5m`, max `1h`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ttl: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub token_url: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub scope: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub token_var: Option<String>,
}

impl std::fmt::Debug for JwtAssertionConfig {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("JwtAssertionConfig")
            .field("private_key_path", &self.private_key_path)
            .field("alg", &self.alg)
            .field("kid", &self.kid)
            .field("issuer", &self.issuer)
            .field("subject", &self.subject)
            .field("audience", &self.audience)
            .field("ttl", &self.ttl)
            .field("token_url", &self.token_url)
            .field("scope", &self.scope)
            .field("token_var", &self.token_var)
            .finish()
    }
}

impl JwtAssertionConfig {
    /// Shared variable name receiving the token.
    #[must_use]
    pub fn token_var(&self) -> &str {
        self.token_var.as_deref().unwrap_or(DEFAULT_TOKEN_VAR)
    }

    /// Parsed assertion lifetime (default `5m`, `1s..=1h`).
    pub fn ttl_duration(&self) -> Result<Duration, ConfigError> {
        let raw = self.ttl.as_deref().unwrap_or(DEFAULT_JWT_ASSERTION_TTL);
        let dur = parse_duration(raw, "/auth/jwt_assertion/ttl")?;
        if dur < Duration::from_secs(1) || dur > MAX_JWT_ASSERTION_TTL {
            return Err(ConfigError::SemanticValidation {
                instance_path: "/auth/jwt_assertion/ttl".to_string(),
                message: "auth.jwt_assertion.ttl must be between 1s and 1h".to_string(),
            });
        }
        Ok(dur)
    }
}

/// Where `aws_sigv4` obtains credentials.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AwsCredentialSource {
    /// `access_key_id` / `secret_access_key` (/ `session_token`) from the spec (use `${ENV}`).
    Static,
    /// `AWS_ACCESS_KEY_ID` / `AWS_SECRET_ACCESS_KEY` / `AWS_SESSION_TOKEN` process environment.
    Env,
    /// EC2 IMDSv2 instance-role credentials (requires `allow_metadata: true`).
    Imds,
    /// `AssumeRoleWithWebIdentity` (EKS IRSA: `AWS_WEB_IDENTITY_TOKEN_FILE` + `AWS_ROLE_ARN`).
    WebIdentity,
}

/// Per-request AWS Signature Version 4 signing.
#[derive(Clone, PartialEq, Serialize, Deserialize, zeroize::Zeroize, zeroize::ZeroizeOnDrop)]
pub struct AwsSigV4Config {
    pub region: String,
    /// AWS service name (`s3` selects S3 single-encoding + `x-amz-content-sha256`).
    pub service: String,
    /// Credential source (default `static` when `access_key_id` is set, else `env`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[zeroize(skip)]
    pub credentials: Option<AwsCredentialSource>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub access_key_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub secret_access_key: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub session_token: Option<String>,
    /// `web_identity`: role ARN override (default `AWS_ROLE_ARN`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub role_arn: Option<String>,
    /// `web_identity`: token file override (default `AWS_WEB_IDENTITY_TOKEN_FILE`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub web_identity_token_file: Option<String>,
}

impl std::fmt::Debug for AwsSigV4Config {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let redact = |v: &Option<String>| v.as_ref().map(|_| REDACTED_DEBUG);
        f.debug_struct("AwsSigV4Config")
            .field("region", &self.region)
            .field("service", &self.service)
            .field("credentials", &self.credentials)
            .field("access_key_id", &redact(&self.access_key_id))
            .field("secret_access_key", &redact(&self.secret_access_key))
            .field("session_token", &redact(&self.session_token))
            .field("role_arn", &self.role_arn)
            .field("web_identity_token_file", &self.web_identity_token_file)
            .finish()
    }
}

impl AwsSigV4Config {
    /// Effective credential source.
    #[must_use]
    pub fn credential_source(&self) -> AwsCredentialSource {
        self.credentials.unwrap_or(if self.access_key_id.is_some() {
            AwsCredentialSource::Static
        } else {
            AwsCredentialSource::Env
        })
    }
}

/// Dynamic mTLS client certificate rotation (`rustls::client::ResolvesClientCert`).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct MtlsClientRotationConfig {
    /// PEM client certificate chain path (jailed in MCP mode).
    pub client_cert: String,
    /// PEM private key path (jailed in MCP mode).
    pub client_key: String,
    /// Poll interval for file changes (default `60s`); `SIGHUP` also triggers a reload on Unix.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub refresh_interval: Option<String>,
}

impl MtlsClientRotationConfig {
    /// Parsed poll interval (default `60s`, must be `> 0`).
    pub fn refresh_interval_duration(&self) -> Result<Duration, ConfigError> {
        let raw = self
            .refresh_interval
            .as_deref()
            .unwrap_or(DEFAULT_MTLS_ROTATION_INTERVAL);
        let path = "/auth/mtls_client_rotation/refresh_interval";
        let dur = parse_duration(raw, path)?;
        if dur.is_zero() {
            return Err(ConfigError::SemanticValidation {
                instance_path: path.to_string(),
                message: "auth.mtls_client_rotation.refresh_interval must be greater than 0"
                    .to_string(),
            });
        }
        Ok(dur)
    }
}

impl AuthConfig {
    /// Parse `refresh_interval` as a non-zero [`Duration`] (`None` when unset).
    pub fn refresh_interval_duration(&self) -> Result<Option<Duration>, ConfigError> {
        let Some(raw) = self.refresh_interval.as_deref() else {
            return Ok(None);
        };
        let dur = parse_duration(raw, "/auth/refresh_interval")?;
        if dur.is_zero() {
            return Err(ConfigError::SemanticValidation {
                instance_path: "/auth/refresh_interval".to_string(),
                message: "auth.refresh_interval must be greater than 0".to_string(),
            });
        }
        Ok(Some(dur))
    }

    /// Copy of this config keeping only the strategies workers execute themselves
    /// (`aws_sigv4`, `mtls_client_rotation`); coordinator-only token strategies are stripped.
    /// Returns `None` when nothing worker-side remains.
    ///
    /// Sensitive fields (`aws_sigv4` static keys/tokens) and coordinator filesystem paths
    /// (`mtls_client_rotation` PEM paths, `aws_sigv4.web_identity_token_file`) are stripped or
    /// replaced with virtual `<preloaded:...>` sentinels so they never travel in `StartRunCommand`
    /// or leak coordinator paths to workers (ADR-0015, H1/H4).
    #[must_use]
    pub fn worker_side(&self) -> Option<Self> {
        if self.aws_sigv4.is_none() && self.mtls_client_rotation.is_none() {
            return None;
        }
        let aws_sigv4 = self.aws_sigv4.as_ref().map(|aws| {
            // Compute credential source BEFORE stripping `access_key_id` so an implicit
            // `Static` config (`credentials: None` + `access_key_id: Some(_)`) stays `Static`.
            let cred_src = aws.credential_source();
            let mut stripped = aws.clone();
            stripped.credentials = Some(cred_src);
            stripped.access_key_id = None;
            stripped.secret_access_key = None;
            stripped.session_token = None;
            if stripped.web_identity_token_file.is_some() {
                stripped.web_identity_token_file =
                    Some(WORKER_PRELOADED_WEB_IDENTITY_TOKEN_PATH.to_string());
            }
            stripped
        });
        let mtls_client_rotation =
            self.mtls_client_rotation
                .as_ref()
                .map(|m| MtlsClientRotationConfig {
                    client_cert: WORKER_PRELOADED_MTLS_CERT_PATH.to_string(),
                    client_key: WORKER_PRELOADED_MTLS_KEY_PATH.to_string(),
                    refresh_interval: m.refresh_interval.clone(),
                });
        Some(Self {
            refresh_interval: None,
            step: None,
            oauth2_client_credentials: None,
            jwt_assertion: None,
            aws_sigv4,
            mtls_client_rotation,
        })
    }
}

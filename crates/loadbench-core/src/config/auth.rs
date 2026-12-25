//! Target authentication provider configuration and validation (`auth`).

mod types;
mod validate;

pub use types::{
    AuthConfig, AwsCredentialSource, AwsSigV4Config, DEFAULT_JWT_ASSERTION_TTL,
    DEFAULT_MTLS_ROTATION_INTERVAL, DEFAULT_TOKEN_VAR, JwtAssertionConfig, MAX_JWT_ASSERTION_TTL,
    MtlsClientRotationConfig, OAuth2ClientAuthMethod, OAuth2ClientCredentialsConfig,
    WORKER_PRELOADED_MTLS_CERT_PATH, WORKER_PRELOADED_MTLS_KEY_PATH,
    WORKER_PRELOADED_WEB_IDENTITY_TOKEN_PATH,
};
pub(crate) use validate::is_valid_aws_region;
pub(super) use validate::validate_auth_config;

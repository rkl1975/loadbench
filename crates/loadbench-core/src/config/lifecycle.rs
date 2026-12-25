//! Setup, teardown, hook, and periodic auth refresh lifecycle validation.

use super::ConfigError;
use super::auth::validate_auth_config;
use super::step_validation::validate_step_for_kind_with_options;
use super::types::{HooksConfig, RhaiScriptSource, SpecKind, StepConfig};

pub(crate) use super::auth::is_valid_aws_region;
pub use super::auth::{
    AuthConfig, AwsCredentialSource, AwsSigV4Config, DEFAULT_JWT_ASSERTION_TTL,
    DEFAULT_MTLS_ROTATION_INTERVAL, DEFAULT_TOKEN_VAR, JwtAssertionConfig, MAX_JWT_ASSERTION_TTL,
    MtlsClientRotationConfig, OAuth2ClientAuthMethod, OAuth2ClientCredentialsConfig,
    WORKER_PRELOADED_MTLS_CERT_PATH, WORKER_PRELOADED_MTLS_KEY_PATH,
    WORKER_PRELOADED_WEB_IDENTITY_TOKEN_PATH,
};
pub use super::step_validation::{validate_step, validate_step_for_kind};

/// Ordered list of HTTP steps executed once before load phases begin.
pub type Setup = Vec<StepConfig>;

/// Ordered list of HTTP steps executed best-effort on run completion or abort.
pub type Teardown = Vec<StepConfig>;

/// Validate `setup`, `teardown`, and `auth` blocks without requiring live HTTP transport.
// allow-public-api: re-exported at loadbench_core::config::validate_lifecycle
pub fn validate_lifecycle(
    setup: &[StepConfig],
    teardown: &[StepConfig],
    auth: Option<&AuthConfig>,
) -> Result<(), ConfigError> {
    validate_lifecycle_with_options(setup, teardown, auth, false)
}

pub(super) fn validate_lifecycle_with_options(
    setup: &[StepConfig],
    teardown: &[StepConfig],
    auth: Option<&AuthConfig>,
    allow_unresolved_placeholders: bool,
) -> Result<(), ConfigError> {
    for (idx, step) in setup.iter().enumerate() {
        validate_step_for_kind_with_options(
            SpecKind::Http,
            step,
            &format!("/setup/{idx}"),
            allow_unresolved_placeholders,
        )?;
    }
    for (idx, step) in teardown.iter().enumerate() {
        validate_step_for_kind_with_options(
            SpecKind::Http,
            step,
            &format!("/teardown/{idx}"),
            allow_unresolved_placeholders,
        )?;
    }
    if let Some(auth_cfg) = auth {
        validate_auth_config(auth_cfg, allow_unresolved_placeholders)?;
    }
    Ok(())
}

/// Validate [`HooksConfig`] (`max_operations > 0` and exactly one non-empty
/// `script`/`path`/`wasm_path`/`wasm_inline` source per hook value; Rhai/WASM hybrids rejected).
pub fn validate_hooks(hooks: &HooksConfig, instance_path: &str) -> Result<(), ConfigError> {
    if hooks.max_operations == Some(0) {
        return Err(ConfigError::SemanticValidation {
            instance_path: format!("{instance_path}/max_operations"),
            message: "hooks.max_operations must be greater than 0".to_string(),
        });
    }
    if let Some(src) = &hooks.before_request {
        validate_rhai_source(src, &format!("{instance_path}/before_request"))?;
    }
    if let Some(src) = &hooks.after_response {
        validate_rhai_source(src, &format!("{instance_path}/after_response"))?;
    }
    Ok(())
}

fn validate_rhai_source(src: &RhaiScriptSource, instance_path: &str) -> Result<(), ConfigError> {
    src.check_shape()
        .map(|_| ())
        .map_err(|(suffix, message)| ConfigError::SemanticValidation {
            instance_path: format!("{instance_path}{suffix}"),
            message: message.to_string(),
        })
}

#[cfg(test)]
#[path = "lifecycle_tests.rs"]
mod tests;

//! Setup, teardown, and periodic auth refresh configuration and validation.

use std::time::Duration;

use serde::{Deserialize, Serialize};

use super::ConfigError;
use super::checks::{compile_jsonpath, validate_check};
use super::types::{StepConfig, parse_duration};

/// Ordered list of HTTP steps executed once before load phases begin.
pub type Setup = Vec<StepConfig>;

/// Ordered list of HTTP steps executed best-effort on run completion or abort.
pub type Teardown = Vec<StepConfig>;

/// Periodic authentication token refresh configuration.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct AuthConfig {
    pub refresh_interval: String,
    pub step: StepConfig,
}

impl AuthConfig {
    /// Parse `refresh_interval` as a non-zero [`Duration`].
    pub fn refresh_interval_duration(&self) -> Result<Duration, ConfigError> {
        let dur = parse_duration(&self.refresh_interval, "/auth/refresh_interval")?;
        if dur.is_zero() {
            return Err(ConfigError::SemanticValidation {
                instance_path: "/auth/refresh_interval".to_string(),
                message: "auth.refresh_interval must be greater than 0".to_string(),
            });
        }
        Ok(dur)
    }
}

/// Validate `setup`, `teardown`, and `auth` blocks without requiring live HTTP transport.
pub fn validate_lifecycle(
    setup: &[StepConfig],
    teardown: &[StepConfig],
    auth: Option<&AuthConfig>,
) -> Result<(), ConfigError> {
    for (idx, step) in setup.iter().enumerate() {
        validate_step(step, &format!("/setup/{idx}"))?;
    }
    for (idx, step) in teardown.iter().enumerate() {
        validate_step(step, &format!("/teardown/{idx}"))?;
    }
    if let Some(auth_cfg) = auth {
        auth_cfg.refresh_interval_duration()?;
        validate_step(&auth_cfg.step, "/auth/step")?;
    }
    Ok(())
}

/// Validate a single HTTP step's method, body mutual-exclusion, extractors, and checks.
pub fn validate_step(step: &StepConfig, instance_path: &str) -> Result<(), ConfigError> {
    step.http_method_and_path(instance_path)?;

    if step.json.is_some() && step.body.is_some() {
        return Err(ConfigError::SemanticValidation {
            instance_path: instance_path.to_string(),
            message: "step cannot specify both 'json' and 'body'".to_string(),
        });
    }

    for (var_name, extract) in &step.extract {
        compile_jsonpath(
            &extract.path,
            &format!("{instance_path}/extract/{var_name}"),
        )?;
    }

    for (idx, check) in step.checks.iter().enumerate() {
        validate_check(check, &format!("{instance_path}/checks/{idx}"))?;
    }

    Ok(())
}

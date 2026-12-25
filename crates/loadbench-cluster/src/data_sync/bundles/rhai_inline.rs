use loadbench_core::config::{AuthConfig, HooksConfig, MAX_YAML_BYTES, RhaiScriptSource, Spec};

use crate::data_sync::DataSyncError;

fn inline_rhai_source(src: &mut RhaiScriptSource) -> Result<(), DataSyncError> {
    if let Some(path) = src.path.take() {
        if path.trim().is_empty() {
            return Err(DataSyncError::InvalidConfig(
                "rhai hook script path must not be empty".to_string(),
            ));
        }
        let meta = std::fs::metadata(&path)?;
        if meta.len() > MAX_YAML_BYTES as u64 {
            return Err(DataSyncError::InvalidConfig(format!(
                "rhai hook script '{path}' exceeds maximum size ({MAX_YAML_BYTES} bytes)"
            )));
        }
        let content = std::fs::read_to_string(&path)?;
        if content.trim().is_empty() {
            return Err(DataSyncError::InvalidConfig(format!(
                "rhai hook script '{path}' must not be empty"
            )));
        }
        src.script = Some(content);
    }
    Ok(())
}

fn inline_hooks_config(hooks: &mut HooksConfig) -> Result<(), DataSyncError> {
    if let Some(before) = &mut hooks.before_request {
        inline_rhai_source(before)?;
    }
    if let Some(after) = &mut hooks.after_response {
        inline_rhai_source(after)?;
    }
    Ok(())
}

/// Sanitize and prepare a validated [`Spec`] for distribution to cluster workers:
/// - Strips coordinator-only `setup`, `teardown`, `telemetry`, and the coordinator-only `auth`
///   token strategies (`step`, `oauth2_client_credentials`, `jwt_assertion`) so collector and IdP
///   credentials are never transmitted and workers never bind `/metrics` or push directly.
///   Worker-side `auth.aws_sigv4` (per-request signing) and `auth.mtls_client_rotation` survive
///   (M9 / ADR-0015); see [`AuthConfig::worker_side`].
/// - Inlines any `hooks.*.path` Rhai script files into `RhaiScriptSource { script: Some(..), path: None }`
///   so remote workers do not require shared filesystem access to `.rhai` files.
pub fn prepare_worker_spec(spec: &Spec) -> Result<Spec, DataSyncError> {
    let mut worker_spec = spec.clone();
    worker_spec.setup.clear();
    worker_spec.teardown.clear();
    worker_spec.auth = spec.auth.as_ref().and_then(AuthConfig::worker_side);
    worker_spec.telemetry = None;

    if let Some(hooks) = &mut worker_spec.hooks {
        inline_hooks_config(hooks)?;
    }
    for scenario in &mut worker_spec.scenarios {
        for step in &mut scenario.steps {
            if let Some(hooks) = &mut step.hooks {
                inline_hooks_config(hooks)?;
            }
        }
    }

    Ok(worker_spec)
}

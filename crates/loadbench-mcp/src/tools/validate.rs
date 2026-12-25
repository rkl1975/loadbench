use loadbench_core::config::ConfigError;
use loadbench_core::safety::Redactor;
use rmcp::model::CallToolResult;

use super::dispatch::json_text_result;
use super::schemas::ValidateSpecParams;
use crate::sandbox::{McpSandbox, SandboxError};

fn validate_error_to_payload(err: SandboxError, redactor: &Redactor) -> serde_json::Value {
    match err {
        SandboxError::Config(ConfigError::SchemaValidation(violations)) => {
            let items: Vec<_> = violations
                .into_iter()
                .map(|v| {
                    serde_json::json!({
                        "path": v.instance_path,
                        "message": redactor.scrub_str(&v.message),
                    })
                })
                .collect();
            serde_json::json!({ "valid": false, "violations": items })
        }
        SandboxError::Config(ConfigError::EnvResolution(violations)) => {
            let items: Vec<_> = violations
                .into_iter()
                .map(|v| {
                    serde_json::json!({
                        "path": v.instance_path,
                        "message": redactor.scrub_str(&v.message),
                    })
                })
                .collect();
            serde_json::json!({ "valid": false, "violations": items })
        }
        err @ SandboxError::WasmModuleRejected { .. } => serde_json::json!({
            "valid": false,
            "error": redactor.scrub_str(&err.to_string()),
        }),
        other => serde_json::json!({
            "valid": false,
            "error": redactor.scrub_str(&other.to_string()),
        }),
    }
}

pub(super) fn handle_validate_spec(
    params: ValidateSpecParams,
    sandbox: &McpSandbox,
) -> CallToolResult {
    let redactor = sandbox.env().build_redactor();
    match sandbox.validate_spec_yaml(&params.spec_yaml, params.allow_unresolved_env) {
        Ok(res) => json_text_result(serde_json::json!({
            "valid": true,
            "violations": [],
            "effective_policy": {
                "allow_hosts": res.effective_policy.allow_hosts,
                "deny_all_hosts": res.effective_policy.deny_all_hosts,
                "max_rps": res.effective_policy.max_rps,
                "max_in_flight": res.effective_policy.max_in_flight,
                "allow_loopback": res.effective_policy.cidrs.allow_loopback,
                "allow_private_cidrs": res.effective_policy.cidrs.allow_private_cidrs,
                "allow_metadata": res.effective_policy.cidrs.allow_metadata,
            }
        })),
        Err(err) => json_text_result(validate_error_to_payload(err, &redactor)),
    }
}

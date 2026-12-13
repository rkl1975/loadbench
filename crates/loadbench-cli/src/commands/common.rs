//! Shared execution, config-error formatting, TLS, and policy helpers across CLI subcommands.

use std::path::Path;
use std::process::ExitCode;

use loadbench_core::config::ConfigError;
use loadbench_core::engine::RunnerError;
use loadbench_core::safety::{EffectivePolicy, SsrfPolicy, ssrf_policy_from_effective};

pub(crate) fn build_ssrf_policy(effective: &EffectivePolicy) -> SsrfPolicy {
    ssrf_policy_from_effective(effective)
}

pub(crate) fn load_tls_ca_pem(path: &Path) -> Result<Vec<u8>, String> {
    let pem = std::fs::read(path)
        .map_err(|e| format!("failed to read --tls-ca '{}': {e}", path.display()))?;
    let opts = loadbench_core::transport::TlsOptions {
        custom_ca_pem: Some(pem.clone()),
        ..Default::default()
    };
    loadbench_core::transport::validate_tls_options(&opts)
        .map_err(|e| format!("invalid --tls-ca '{}': {e}", path.display()))?;
    Ok(pem)
}

pub(crate) fn print_unsupported_feature_error(feature: &str, capability: &str, path: &str) {
    eprintln!(
        "error[config]: unsupported feature at [{path}]: '{feature}' support for '{capability}' is not compiled into this binary."
    );
    eprintln!(
        "hint: rebuild with `--features {feature}` (or `--all-features`), or use the full release binary."
    );
}

pub(crate) fn print_config_error(spec_path: &Path, err: &ConfigError) {
    match err {
        ConfigError::SchemaValidation(violations) => {
            for v in violations {
                match v.span {
                    Some(span) => eprintln!(
                        "{}:{}:{}: [{}] {}",
                        spec_path.display(),
                        span.line,
                        span.col,
                        v.instance_path,
                        v.message
                    ),
                    None => {
                        eprintln!(
                            "{}: [{}] {}",
                            spec_path.display(),
                            v.instance_path,
                            v.message
                        )
                    }
                }
            }
        }
        ConfigError::EnvResolution(violations) => {
            for v in violations {
                match v.span {
                    Some(span) => eprintln!(
                        "{}:{}:{}: [{}] {}",
                        spec_path.display(),
                        span.line,
                        span.col,
                        v.instance_path,
                        v.message
                    ),
                    None => {
                        eprintln!(
                            "{}: [{}] {}",
                            spec_path.display(),
                            v.instance_path,
                            v.message
                        )
                    }
                }
            }
        }
        ConfigError::UnsupportedFeature {
            feature,
            capability,
            path,
        } => {
            print_unsupported_feature_error(feature, capability, path);
        }
        other => {
            eprintln!("error: {other}");
        }
    }
}

pub(crate) enum RunOutcomeError {
    Runner(RunnerError),
    #[cfg_attr(not(feature = "tui"), allow(dead_code))]
    Other(String),
}

pub(crate) fn exit_code_for_runner_error(err: &RunnerError) -> ExitCode {
    match err {
        RunnerError::Config(_) => ExitCode::from(3),
        #[cfg(feature = "scripting")]
        RunnerError::Scripting(_) => ExitCode::from(3),
        #[cfg(feature = "wasm-hooks")]
        RunnerError::WasmHook(_) => ExitCode::from(3),
        _ => ExitCode::from(4),
    }
}

#[cfg(test)]
mod tests {
    #[cfg(feature = "wasm-hooks")]
    #[test]
    fn exit_code_for_runner_error_maps_wasm_hook_to_3() {
        use super::*;

        let err = RunnerError::WasmHook(loadbench_core::scripting::WasmHookError::Trap(
            "trap".to_string(),
        ));
        assert_eq!(exit_code_for_runner_error(&err), ExitCode::from(3));
    }
}

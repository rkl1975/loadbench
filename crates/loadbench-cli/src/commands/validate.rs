//! `loadbench validate` subcommand handler.

use std::path::{Path, PathBuf};
use std::process::ExitCode;

use clap::Args;
use loadbench_core::config::{self, EnvOptions, ProcessEnv};

use super::common::print_config_error;
use crate::exit_codes;

/// Arguments for `loadbench validate`.
#[derive(Debug, Clone, Args)]
pub struct ValidateArgs {
    /// Path to loadbench.yaml
    #[arg(default_value = "loadbench.yaml")]
    pub spec: PathBuf,
    /// Allow unresolved ${ENV_VAR} placeholders without failing validation
    #[arg(long)]
    pub allow_unresolved_env: bool,
    /// Also run hygiene lints (plaintext http:// / ws:// to non-loopback hosts, deprecated
    /// fields); print each warning to stderr with its JSON pointer and exit 3 on any warning
    #[arg(long)]
    pub strict: bool,
}

/// Execute `loadbench validate`.
pub fn execute_validate(args: &ValidateArgs) -> ExitCode {
    run_validate(&args.spec, args.allow_unresolved_env, args.strict)
}

/// `loadbench validate [--strict]`: exit `0` when valid, `3` when invalid or (with `--strict`)
/// when any hygiene warning is emitted.
pub fn run_validate(path: &Path, allow_unresolved_env: bool, strict: bool) -> ExitCode {
    match config::validate_file_with_env(
        path,
        &ProcessEnv,
        EnvOptions {
            allow_unresolved_env,
        },
    ) {
        Ok(validated) => {
            #[cfg(feature = "scripting")]
            if let Some(spec) = &validated.spec {
                let redactor = loadbench_core::safety::Redactor::new();
                redactor.add_env_secrets(std::env::vars());
                if let Err(err) = loadbench_core::engine::validate_spec_rhai_hooks(spec, &redactor)
                {
                    match err {
                        loadbench_core::engine::RunnerError::Config(cfg_err) => {
                            print_config_error(path, &cfg_err);
                        }
                        other => {
                            eprintln!("error: {}", redactor.scrub_str(&other.to_string()));
                        }
                    }
                    return ExitCode::from(3);
                }
            }
            #[cfg(feature = "wasm-hooks")]
            if let Some(spec) = &validated.spec {
                let redactor = loadbench_core::safety::Redactor::new();
                redactor.add_env_secrets(std::env::vars());
                if let Err(err) = loadbench_core::engine::validate_spec_wasm_hooks(spec, &redactor)
                {
                    match err {
                        loadbench_core::engine::RunnerError::Config(cfg_err) => {
                            print_config_error(path, &cfg_err);
                        }
                        other => {
                            eprintln!("error: {}", redactor.scrub_str(&other.to_string()));
                        }
                    }
                    return ExitCode::from(3);
                }
            }
            if strict {
                let warnings = config::strict::lint_strict(&validated);
                if !warnings.is_empty() {
                    for warning in &warnings {
                        eprintln!("{warning}");
                    }
                    return exit_codes::exit(exit_codes::CONFIG);
                }
            }
            println!("valid: {}", path.display());
            exit_codes::exit(exit_codes::SUCCESS)
        }
        Err(err) => {
            print_config_error(path, &err);
            exit_codes::exit(exit_codes::CONFIG)
        }
    }
}

#[cfg(test)]
#[path = "validate_tests.rs"]
mod tests;

use std::path::PathBuf;
use std::process::ExitCode;

use clap::{Parser, Subcommand};
use loadbench_core::config::{self, ConfigError, EnvOptions, ProcessEnv};

#[derive(Parser)]
#[command(
    name = "loadbench",
    version,
    about = "Zero-compile Rust load testing engine (https://loadbench.dev)"
)]
struct Cli {
    #[command(subcommand)]
    command: Commands,
}

#[derive(Subcommand)]
enum Commands {
    /// Execute a loadbench.yaml scenario
    Run {
        /// Path to loadbench.yaml
        #[arg(default_value = "loadbench.yaml")]
        spec: String,
    },
    /// Validate a loadbench.yaml scenario against the embedded v1 JSON Schema
    Validate {
        /// Path to loadbench.yaml
        #[arg(default_value = "loadbench.yaml")]
        spec: PathBuf,
        /// Allow unresolved ${ENV_VAR} placeholders without failing validation
        #[arg(long)]
        allow_unresolved_env: bool,
    },
    /// Compare a run JSON report against a baseline
    Diff {
        /// Current run JSON path
        current: String,
        /// Baseline run JSON path
        baseline: String,
    },
    /// Scaffold a loadbench.yaml from cURL (v0.1) or HAR (v0.2)
    Init {
        /// Generate starter config from a cURL command
        #[arg(long)]
        from_curl: Option<String>,
    },
    /// Render reports from a saved run JSON file
    Report {
        /// Run JSON path
        input: String,
    },
}

fn run_validate(path: &std::path::Path, allow_unresolved_env: bool) -> ExitCode {
    match config::validate_file_with_env(
        path,
        &ProcessEnv,
        EnvOptions {
            allow_unresolved_env,
        },
    ) {
        Ok(_) => {
            println!("valid: {}", path.display());
            ExitCode::SUCCESS
        }
        Err(ConfigError::SchemaValidation(violations)) => {
            for v in violations {
                match v.span {
                    Some(span) => eprintln!(
                        "{}:{}:{}: [{}] {}",
                        path.display(),
                        span.line,
                        span.col,
                        v.instance_path,
                        v.message
                    ),
                    None => eprintln!("{}: [{}] {}", path.display(), v.instance_path, v.message),
                }
            }
            ExitCode::from(3)
        }
        Err(ConfigError::EnvResolution(violations)) => {
            for v in violations {
                match v.span {
                    Some(span) => eprintln!(
                        "{}:{}:{}: [{}] {}",
                        path.display(),
                        span.line,
                        span.col,
                        v.instance_path,
                        v.message
                    ),
                    None => eprintln!("{}: [{}] {}", path.display(), v.instance_path, v.message),
                }
            }
            ExitCode::from(3)
        }
        Err(err) => {
            eprintln!("error: {err}");
            ExitCode::from(3)
        }
    }
}

fn main() -> ExitCode {
    let _ = (loadbench_core::CRATE_NAME, loadbench_report::CRATE_NAME);
    let cli = Cli::parse();
    match cli.command {
        Commands::Run { spec } => {
            println!("loadbench run ({spec}) — v0.1 engine pending implementation");
            ExitCode::SUCCESS
        }
        Commands::Validate {
            spec,
            allow_unresolved_env,
        } => run_validate(&spec, allow_unresolved_env),
        Commands::Diff { current, baseline } => {
            println!("loadbench diff ({current} vs {baseline}) — pending implementation");
            ExitCode::SUCCESS
        }
        Commands::Init { from_curl } => {
            println!("loadbench init ({from_curl:?}) — pending implementation");
            ExitCode::SUCCESS
        }
        Commands::Report { input } => {
            println!("loadbench report ({input}) — pending implementation");
            ExitCode::SUCCESS
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Write;

    #[test]
    fn cli_validate_returns_0_for_valid_and_3_for_invalid() {
        let dir = std::env::temp_dir();
        let valid_path = dir.join("loadbench_test_valid.yaml");
        let invalid_path = dir.join("loadbench_test_invalid.yaml");

        let mut f1 = std::fs::File::create(&valid_path).unwrap();
        writeln!(
            f1,
            "version: \"1\"\nkind: \"http\"\ntarget: \"https://staging.example.com\"\nphases:\n  - name: \"p1\"\n    executor: \"constant-arrival-rate\"\n    rate: 10\n    duration: \"10s\"\nscenarios:\n  - name: \"s1\"\n    steps:\n      - get: \"/\""
        )
        .unwrap();

        let mut f2 = std::fs::File::create(&invalid_path).unwrap();
        writeln!(f2, "version: \"1\"\nkind: \"http\"").unwrap();

        assert_eq!(run_validate(&valid_path, false), ExitCode::SUCCESS);
        assert_eq!(run_validate(&invalid_path, false), ExitCode::from(3));

        let env_path = dir.join("loadbench_test_env.yaml");
        let mut f3 = std::fs::File::create(&env_path).unwrap();
        writeln!(
            f3,
            "version: \"1\"\nkind: \"http\"\ntarget: \"https://staging.example.com\"\nphases:\n  - name: \"p1\"\n    executor: \"constant-arrival-rate\"\n    rate: \"${{UNSET_TEST_RPS_9999}}\"\n    duration: \"10s\"\nscenarios:\n  - name: \"s1\"\n    steps:\n      - get: \"/\""
        )
        .unwrap();

        assert_eq!(run_validate(&env_path, false), ExitCode::from(3));
        assert_eq!(run_validate(&env_path, true), ExitCode::SUCCESS);

        let _ = std::fs::remove_file(valid_path);
        let _ = std::fs::remove_file(invalid_path);
        let _ = std::fs::remove_file(env_path);
    }
}

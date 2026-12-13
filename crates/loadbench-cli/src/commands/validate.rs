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
mod tests {
    use super::*;
    use crate::test_support::TestTempDir;

    #[test]
    fn cli_validate_returns_0_for_valid_and_3_for_invalid() {
        let dir = TestTempDir::new("validate");
        let valid_path = dir.write_file(
            "valid.yaml",
            "version: \"1\"\nkind: \"http\"\ntarget: \"https://staging.example.com\"\nphases:\n  - name: \"p1\"\n    executor: \"constant-arrival-rate\"\n    rate: 10\n    duration: \"10s\"\nscenarios:\n  - name: \"s1\"\n    steps:\n      - get: \"/\"\n",
        );
        let invalid_path = dir.write_file("invalid.yaml", "version: \"1\"\nkind: \"http\"\n");

        assert_eq!(run_validate(&valid_path, false, false), ExitCode::SUCCESS);
        assert_eq!(run_validate(&invalid_path, false, false), ExitCode::from(3));

        let env_path = dir.write_file(
            "env.yaml",
            "version: \"1\"\nkind: \"http\"\ntarget: \"https://staging.example.com\"\nphases:\n  - name: \"p1\"\n    executor: \"constant-arrival-rate\"\n    rate: \"${UNSET_TEST_RPS_9999}\"\n    duration: \"10s\"\nscenarios:\n  - name: \"s1\"\n    steps:\n      - get: \"/\"\n",
        );

        assert_eq!(run_validate(&env_path, false, false), ExitCode::from(3));
        assert_eq!(run_validate(&env_path, true, false), ExitCode::SUCCESS);
    }

    #[test]
    fn cli_validate_strict_exits_3_on_warnings_and_plain_validate_is_unchanged() {
        let dir = TestTempDir::new("validate_strict");
        let spec = |target: &str| {
            format!(
                "version: \"1\"\nkind: \"http\"\ntarget: \"{target}\"\nphases:\n  - name: \"p1\"\n    executor: \"constant-vus\"\n    vus: 1\n    duration: \"1s\"\nscenarios:\n  - name: \"s1\"\n    steps:\n      - get: \"/\"\n"
            )
        };
        let plaintext = dir.write_file("plaintext.yaml", spec("http://staging.example.com"));
        let tls = dir.write_file("tls.yaml", spec("https://staging.example.com"));
        let loopback = dir.write_file("loopback.yaml", spec("http://127.0.0.1:8080"));
        let invalid = dir.write_file("invalid.yaml", "version: \"1\"\nkind: \"http\"\n");

        assert_eq!(run_validate(&plaintext, false, false), ExitCode::SUCCESS);
        assert_eq!(run_validate(&plaintext, false, true), ExitCode::from(3));
        assert_eq!(run_validate(&plaintext, true, true), ExitCode::from(3));
        assert_eq!(run_validate(&tls, false, true), ExitCode::SUCCESS);
        assert_eq!(run_validate(&loopback, false, true), ExitCode::SUCCESS);
        assert_eq!(run_validate(&invalid, false, true), ExitCode::from(3));

        // `--strict` composes with `--allow-unresolved-env`: an unresolved host is unknown.
        let unresolved = dir.write_file(
            "unresolved.yaml",
            spec("http://${LB_STRICT_UNIT_UNSET_HOST_9999}:8080"),
        );
        assert_eq!(run_validate(&unresolved, true, true), ExitCode::SUCCESS);
        assert_eq!(run_validate(&unresolved, false, true), ExitCode::from(3));
    }

    #[test]
    fn cli_validate_gates_optional_features_and_validates_semantics() {
        let dir = TestTempDir::new("val_gates");

        let grpc_path = dir.write_file(
            "grpc.yaml",
            "version: \"1\"\nkind: \"grpc\"\ntarget: \"https://grpc.example.com:443\"\ngrpc:\n  reflection: true\nphases:\n  - name: \"p\"\n    executor: \"constant-vus\"\n    vus: 1\n    duration: \"5s\"\nscenarios:\n  - name: \"s\"\n    steps:\n      - grpc:\n          method: \"orders.v1.OrderService/Create\"\n        checks:\n          - grpc_status: 0\n",
        );

        let ws_path = dir.write_file(
            "ws.yaml",
            "version: \"1\"\nkind: \"ws\"\ntarget: \"wss://ws.example.com\"\nphases:\n  - name: \"p\"\n    executor: \"constant-vus\"\n    vus: 1\n    duration: \"5s\"\nscenarios:\n  - name: \"s\"\n    steps:\n      - ws:\n          send_text: \"hello\"\n          ping_interval: \"10s\"\n",
        );

        let sse_path = dir.write_file(
            "sse.yaml",
            "version: \"1\"\nkind: \"sse\"\ntarget: \"https://sse.example.com\"\nphases:\n  - name: \"p\"\n    executor: \"constant-vus\"\n    vus: 1\n    duration: \"5s\"\nscenarios:\n  - name: \"s\"\n    steps:\n      - sse:\n          path: \"/events\"\n        checks:\n          - status: 200\n          - min_events: 1\n",
        );

        let h3_path = dir.write_file(
            "h3.yaml",
            "version: \"1\"\nkind: \"http3\"\ntarget: \"https://quic.example.com\"\nphases:\n  - name: \"p\"\n    executor: \"constant-vus\"\n    vus: 1\n    duration: \"5s\"\nscenarios:\n  - name: \"s\"\n    steps:\n      - get: \"/healthz\"\n",
        );

        let tel_path = dir.write_file(
            "tel.yaml",
            "version: \"1\"\nkind: \"http\"\ntarget: \"https://api.example.com\"\ntelemetry:\n  metrics_server:\n    bind: \"127.0.0.1:9090\"\nphases:\n  - name: \"p\"\n    executor: \"constant-vus\"\n    vus: 1\n    duration: \"5s\"\nscenarios:\n  - name: \"s\"\n    steps:\n      - get: \"/healthz\"\n",
        );

        let hooks_path = dir.write_file(
            "hooks.yaml",
            "version: \"1\"\nkind: \"http\"\ntarget: \"https://api.example.com\"\nhooks:\n  before_request: \"fn before_request(req) {}\"\nphases:\n  - name: \"p\"\n    executor: \"constant-vus\"\n    vus: 1\n    duration: \"5s\"\nscenarios:\n  - name: \"s\"\n    steps:\n      - get: \"/healthz\"\n",
        );

        let expected_protocols = if cfg!(feature = "protocols") {
            ExitCode::SUCCESS
        } else {
            ExitCode::from(3)
        };
        assert_eq!(run_validate(&grpc_path, false, false), expected_protocols);
        assert_eq!(run_validate(&ws_path, false, false), expected_protocols);
        assert_eq!(run_validate(&sse_path, false, false), expected_protocols);

        let expected_h3 = if cfg!(feature = "http3") {
            ExitCode::SUCCESS
        } else {
            ExitCode::from(3)
        };
        assert_eq!(run_validate(&h3_path, false, false), expected_h3);

        let expected_tel = if cfg!(feature = "telemetry") {
            ExitCode::SUCCESS
        } else {
            ExitCode::from(3)
        };
        assert_eq!(run_validate(&tel_path, false, false), expected_tel);

        let expected_hooks = if cfg!(feature = "scripting") {
            ExitCode::SUCCESS
        } else {
            ExitCode::from(3)
        };
        assert_eq!(run_validate(&hooks_path, false, false), expected_hooks);

        // Semantically invalid ws spec (wrong target scheme) always exits 3 regardless of feature flags.
        let bad_ws_path = dir.write_file(
            "bad_ws.yaml",
            "version: \"1\"\nkind: \"ws\"\ntarget: \"https://not-ws.example.com\"\nphases:\n  - name: \"p\"\n    executor: \"constant-vus\"\n    vus: 1\n    duration: \"5s\"\nscenarios:\n  - name: \"s\"\n    steps:\n      - ws:\n          send_text: \"hello\"\n",
        );
        assert_eq!(run_validate(&bad_ws_path, false, false), ExitCode::from(3));
    }

    #[test]
    fn cli_validate_allow_unresolved_env_enforces_feature_gates_and_duration_placeholders() {
        let dir = TestTempDir::new("val_env");

        let grpc_env_path = dir.write_file(
            "env_grpc.yaml",
            "version: \"1\"\nkind: \"grpc\"\ntarget: \"https://grpc.example.com:443\"\ngrpc:\n  reflection: true\nphases:\n  - name: \"p\"\n    executor: \"constant-arrival-rate\"\n    rate: \"${UNSET_RATE}\"\n    duration: \"5s\"\nscenarios:\n  - name: \"s\"\n    steps:\n      - grpc:\n          method: \"orders.v1.OrderService/Create\"\n",
        );

        let h3_env_path = dir.write_file(
            "env_h3.yaml",
            "version: \"1\"\nkind: \"http3\"\ntarget: \"https://quic.example.com\"\nphases:\n  - name: \"p\"\n    executor: \"constant-vus\"\n    vus: \"${UNSET_VUS}\"\n    duration: \"5s\"\nscenarios:\n  - name: \"s\"\n    steps:\n      - get: \"/healthz\"\n",
        );

        let tel_env_path = dir.write_file(
            "env_tel.yaml",
            "version: \"1\"\nkind: \"http\"\ntarget: \"https://api.example.com\"\ntelemetry:\n  otlp:\n    endpoint: \"https://otel.example.com/v1/metrics\"\nphases:\n  - name: \"p\"\n    executor: \"constant-arrival-rate\"\n    rate: \"${UNSET_RATE}\"\n    duration: \"5s\"\nscenarios:\n  - name: \"s\"\n    steps:\n      - get: \"/healthz\"\n",
        );

        let hooks_env_path = dir.write_file(
            "env_hooks.yaml",
            "version: \"1\"\nkind: \"http\"\ntarget: \"https://api.example.com\"\nhooks:\n  max_operations: \"${UNSET_MAX_OPS}\"\nphases:\n  - name: \"p\"\n    executor: \"constant-arrival-rate\"\n    rate: \"${UNSET_RATE}\"\n    duration: \"5s\"\nscenarios:\n  - name: \"s\"\n    steps:\n      - get: \"/healthz\"\n",
        );

        let duration_env_path = dir.write_file(
            "env_dur.yaml",
            "version: \"1\"\nkind: \"http\"\ntarget: \"https://api.example.com\"\ntimeouts:\n  connect: \"${CONNECT_TIMEOUT}\"\nsafety:\n  abort_on:\n    error_rate: 0.1\n    window: \"${ABORT_WIN}\"\nauth:\n  refresh_interval: \"${REFRESH}\"\n  step:\n    post: \"/auth\"\nphases:\n  - name: \"p\"\n    executor: \"constant-vus\"\n    vus: 1\n    duration: \"${PHASE_DUR}\"\nscenarios:\n  - name: \"s\"\n    steps:\n      - get: \"/healthz\"\n",
        );

        let bad_sem_env_path = dir.write_file(
            "env_bad_sem.yaml",
            "version: \"1\"\nkind: \"http\"\ntarget: \"https://api.example.com\"\nphases:\n  - name: \"p\"\n    executor: \"constant-arrival-rate\"\n    rate: \"${UNSET_RATE}\"\n    duration: \"0s\"\nscenarios:\n  - name: \"s\"\n    steps:\n      - get: \"/healthz\"\n",
        );

        let expected_protocols = if cfg!(feature = "protocols") {
            ExitCode::SUCCESS
        } else {
            ExitCode::from(3)
        };
        assert_eq!(
            run_validate(&grpc_env_path, true, false),
            expected_protocols
        );

        let expected_h3 = if cfg!(feature = "http3") {
            ExitCode::SUCCESS
        } else {
            ExitCode::from(3)
        };
        assert_eq!(run_validate(&h3_env_path, true, false), expected_h3);

        let expected_tel = if cfg!(feature = "telemetry") {
            ExitCode::SUCCESS
        } else {
            ExitCode::from(3)
        };
        assert_eq!(run_validate(&tel_env_path, true, false), expected_tel);

        let expected_hooks = if cfg!(feature = "scripting") {
            ExitCode::SUCCESS
        } else {
            ExitCode::from(3)
        };
        assert_eq!(run_validate(&hooks_env_path, true, false), expected_hooks);

        assert_eq!(
            run_validate(&duration_env_path, true, false),
            ExitCode::SUCCESS
        );
        assert_eq!(
            run_validate(&bad_sem_env_path, true, false),
            ExitCode::from(3)
        );
    }
}

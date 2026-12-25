use std::path::PathBuf;

use loadbench_core::config::{self, EnvOptions, ProcessEnv};
use loadbench_core::safety::{OperatorCliOverrides, OperatorPolicy};

use super::super::{RunArgs, post_run_error_exit_code, validate_metrics_server_bind};
use crate::exit_codes;

#[test]
fn validate_metrics_server_bind_enforces_loopback_unless_flag_set() {
    let base_yaml = "version: \"1\"\nkind: \"http\"\ntarget: \"https://api.example.com\"\nphases:\n  - name: \"p\"\n    executor: \"constant-vus\"\n    vus: 1\n    duration: \"1s\"\nscenarios:\n  - name: \"s\"\n    steps:\n      - get: \"/\"\n";
    let base_spec = config::validate_str_with_env(
        base_yaml,
        &ProcessEnv,
        EnvOptions {
            allow_unresolved_env: false,
        },
    )
    .unwrap()
    .spec
    .unwrap();

    let make_spec = |bind: &str| {
        let mut spec = base_spec.clone();
        spec.telemetry = Some(config::TelemetryConfig {
            metrics_server: Some(config::MetricsServerSpecConfig {
                bind: bind.to_string(),
                auth_token: None,
            }),
            ..Default::default()
        });
        spec
    };

    assert!(validate_metrics_server_bind(&make_spec("127.0.0.1:9090"), false).is_ok());
    assert!(validate_metrics_server_bind(&make_spec("[::1]:9090"), false).is_ok());
    assert!(validate_metrics_server_bind(&make_spec("[::ffff:127.0.0.1]:9090"), false).is_ok());

    for non_loopback in ["0.0.0.0:9090", "[::]:9090", "192.168.1.10:9090"] {
        assert!(
            validate_metrics_server_bind(&make_spec(non_loopback), false).is_err(),
            "{non_loopback} must be rejected without flag"
        );
        assert!(
            validate_metrics_server_bind(&make_spec(non_loopback), true).is_ok(),
            "{non_loopback} must be permitted with flag"
        );
    }
}

#[test]
fn run_args_accepts_output_alias_and_comma_delimited_tags() {
    use clap::Parser;

    #[derive(Parser)]
    struct Cli {
        #[command(flatten)]
        args: RunArgs,
    }

    let cli = Cli::try_parse_from([
        "run",
        "spec.yaml",
        "--output",
        "out.json",
        "--runs-dir",
        "runs",
        "--tag",
        "a,b",
    ])
    .unwrap();
    assert_eq!(cli.args.output_json, Some(PathBuf::from("out.json")));
    assert_eq!(cli.args.tags, vec!["a", "b"]);
}

#[test]
fn max_cost_usd_flag_parses_to_exact_nano_usd_and_rejects_invalid_values() {
    use clap::Parser;

    #[derive(Parser)]
    struct Cli {
        #[command(flatten)]
        args: RunArgs,
    }

    let cli = Cli::try_parse_from(["run", "spec.yaml", "--max-cost-usd", "2.5"]).unwrap();
    assert_eq!(cli.args.max_cost_nano_usd, Some(2_500_000_000));
    let cli = Cli::try_parse_from(["run", "spec.yaml"]).unwrap();
    assert_eq!(cli.args.max_cost_nano_usd, None);
    for bad in ["0", "-1", "NaN", "inf", "abc", "1e-12"] {
        assert!(
            Cli::try_parse_from(["run", "spec.yaml", "--max-cost-usd", bad]).is_err(),
            "--max-cost-usd {bad} must be rejected"
        );
    }
}

#[test]
fn max_cost_usd_flag_narrows_the_effective_policy() {
    let cli = OperatorCliOverrides {
        max_estimated_cost_usd: Some(3_000_000_000),
        ..Default::default()
    };
    let spec_safety = loadbench_core::config::SafetyConfig {
        max_estimated_cost_usd: Some(5_000_000_000),
        ..Default::default()
    };
    let eff = OperatorPolicy::from_cli(&cli).intersect(&spec_safety);
    assert_eq!(eff.max_estimated_cost_usd, Some(3_000_000_000));
    assert!(!eff.operator_managed, "CLI-only runs are standalone");
}

#[test]
fn post_run_error_exit_code_gives_sigint_precedence_over_3_and_4() {
    // Post-run report/history (4) and --baseline (3) errors return 130 after SIGINT.
    assert_eq!(post_run_error_exit_code(true, exit_codes::INTERNAL), 130);
    assert_eq!(post_run_error_exit_code(true, exit_codes::CONFIG), 130);
    // Without SIGINT, the underlying error code is preserved (never masked by ABORTED).
    assert_eq!(post_run_error_exit_code(false, exit_codes::INTERNAL), 4);
    assert_eq!(post_run_error_exit_code(false, exit_codes::CONFIG), 3);
    // Late errors after repeat iterations also yield 130 whenever SIGINT was observed.
    for any_aborted in [false, true] {
        for late_code in [exit_codes::CONFIG, exit_codes::INTERNAL] {
            assert_eq!(
                exit_codes::load_run_exit_code(true, any_aborted, Some(late_code), false),
                exit_codes::SIGINT
            );
        }
    }
    assert_eq!(
        exit_codes::sigint_supersedes_abort_note(true, true),
        Some(exit_codes::SIGINT_SUPERSEDES_ABORT_NOTE)
    );
}

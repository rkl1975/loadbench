use std::path::PathBuf;
use std::process::ExitCode;

use clap::Parser;
use loadbench_core::config::{ReplayFormat, SafetyConfig, Timeouts};
use loadbench_core::safety::{EffectivePolicy, OperatorPolicy, Redactor};
use loadbench_importers::replay_runner::{ReplayOptions, ReplaySummary};

use super::args::Resolved;
use super::execute::{check_replay_recorded_hosts_policy, replay_exit_code};
use super::report::{build_replay_report, format_read_error};
use super::{ReplayArgs, execute_replay};
use crate::commands::run::post_run_error_exit_code;
use crate::exit_codes;

#[derive(Parser)]
struct Cli {
    #[command(flatten)]
    args: ReplayArgs,
}

#[test]
fn read_error_stderr_and_report_scrub_registered_secrets() {
    let secret = "super-secret-replay-token-9988";
    let redactor = Redactor::new();
    redactor.add_global_secret(secret);

    let raw_err = format!("failed reading trace near Authorization: Bearer {secret}");
    let formatted = format_read_error(&raw_err, &redactor);
    assert!(
        !formatted.contains(secret),
        "secret leaked in formatted read_error: {formatted}"
    );
    assert!(
        formatted.contains("[REDACTED]"),
        "expected [REDACTED] in: {formatted}"
    );

    let resolved = Resolved {
        source: PathBuf::from("trace.har"),
        format: ReplayFormat::Har,
        target: Some("https://staging.example.com".to_string()),
        speed: 1.0,
        allow_mutations: false,
        preserve_auth: false,
        replay_recorded_hosts: false,
        safety: SafetyConfig::default(),
        timeouts: Timeouts::default(),
    };
    let options = ReplayOptions::new(resolved.target.as_deref()).unwrap();
    let summary = ReplaySummary {
        events_read: 1,
        elapsed: std::time::Duration::from_millis(10),
        read_error: Some(raw_err),
        ..ReplaySummary::default()
    };
    let report = build_replay_report(&resolved, &options, &summary);
    let json = report.to_json_string(&redactor).unwrap();
    assert!(!json.contains(secret), "secret leaked in report JSON");
    assert!(json.contains("[REDACTED]"));
}

#[test]
fn replay_exit_code_maps_sigint_130_read_error_4_and_deadline_0() {
    // (sigint, read_error, shutdown, stopped_by_deadline) -> code
    assert_eq!(replay_exit_code(false, false, false, false), 0);
    assert_eq!(replay_exit_code(false, false, true, true), 0);
    assert_eq!(replay_exit_code(false, true, false, false), 4);
    assert_eq!(replay_exit_code(true, false, true, false), 130);
    assert_eq!(replay_exit_code(true, true, true, true), 130);
    assert_eq!(replay_exit_code(false, false, true, false), 2);
}

#[test]
fn replay_tag_parses_comma_delimited_values() {
    let cli = Cli::try_parse_from([
        "replay",
        "trace.har",
        "--target",
        "https://staging.example.com",
        "--runs-dir",
        "runs",
        "--tag",
        "a,b",
    ])
    .unwrap();
    assert_eq!(cli.args.tag, vec!["a", "b"]);
}

#[test]
fn replay_max_in_flight_zero_exits_3() {
    let cli = Cli::try_parse_from([
        "replay",
        "trace.har",
        "--target",
        "https://staging.example.com",
        "--max-in-flight",
        "0",
    ])
    .unwrap();
    assert_eq!(execute_replay(&cli.args), ExitCode::from(3));
}

#[test]
fn post_interrupt_report_or_history_error_keeps_sigint_130() {
    assert_eq!(
        post_run_error_exit_code(true, exit_codes::INTERNAL),
        exit_codes::SIGINT
    );
    assert_eq!(
        post_run_error_exit_code(true, exit_codes::CONFIG),
        exit_codes::SIGINT
    );
    assert_eq!(
        post_run_error_exit_code(false, exit_codes::INTERNAL),
        exit_codes::INTERNAL
    );
    assert_eq!(
        post_run_error_exit_code(false, exit_codes::CONFIG),
        exit_codes::CONFIG
    );
}

#[test]
fn replay_recorded_hosts_fails_closed_on_deny_all_and_unrestricted_policies() {
    let unrestricted = EffectivePolicy::default();
    assert!(check_replay_recorded_hosts_policy(true, &unrestricted).is_err());
    assert!(check_replay_recorded_hosts_policy(false, &unrestricted).is_ok());

    let op = OperatorPolicy::from_yaml_str("allow_hosts: [\"a.example.com\"]\n").unwrap();
    let disjoint = op.intersect(&SafetyConfig {
        allow_hosts: vec!["b.example.com".to_string()],
        ..Default::default()
    });
    assert!(disjoint.deny_all_hosts);
    let msg = check_replay_recorded_hosts_policy(true, &disjoint).unwrap_err();
    assert!(msg.contains("deny-all"), "unexpected message: {msg}");

    let allowed = op.intersect(&SafetyConfig::default());
    assert!(check_replay_recorded_hosts_policy(true, &allowed).is_ok());

    // End-to-end CLI invocation with disjoint --policy + --allow-hosts fails with exit 3.
    let dir = std::env::temp_dir().join(format!(
        "loadbench_replay_disjoint_{}_{}",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    ));
    std::fs::create_dir_all(&dir).unwrap();
    let policy_path = dir.join("policy.yaml");
    let trace_path = dir.join("trace.ndjson");
    std::fs::write(&policy_path, "allow_hosts:\n  - \"a.example.com\"\n").unwrap();
    std::fs::write(&trace_path, "").unwrap();
    let cli = Cli::try_parse_from([
        "replay",
        trace_path.to_str().unwrap(),
        "--replay-recorded-hosts",
        "--policy",
        policy_path.to_str().unwrap(),
        "--allow-hosts",
        "b.example.com",
    ])
    .unwrap();
    assert_eq!(execute_replay(&cli.args), ExitCode::from(3));
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn build_replay_report_preserves_streaming_latency_percentiles() {
    let resolved = Resolved {
        source: PathBuf::from("trace.har"),
        format: ReplayFormat::Auto,
        target: Some("https://staging.example.com".to_string()),
        speed: 1.0,
        allow_mutations: false,
        preserve_auth: false,
        replay_recorded_hosts: false,
        safety: SafetyConfig::default(),
        timeouts: Timeouts::default(),
    };
    let options = ReplayOptions::new(resolved.target.as_deref()).unwrap();
    let summary = ReplaySummary {
        events_read: 5,
        requests_sent: 5,
        succeeded: 5,
        elapsed: std::time::Duration::from_secs(1),
        latency: loadbench_core::engine::LatencyStatsMs {
            samples: 5,
            min_ms: 1.0,
            mean_ms: 5.5,
            p50_ms: 5.0,
            p90_ms: 9.0,
            p95_ms: 9.5,
            p99_ms: 10.0,
            p999_ms: 10.0,
            max_ms: 10.0,
        },
        ..ReplaySummary::default()
    };
    let report = build_replay_report(&resolved, &options, &summary);
    let lat = &report.summary.http_req_duration_ms;
    assert_eq!(lat.samples, 5);
    assert_eq!(lat.min, 1.0);
    assert_eq!(lat.mean, 5.5);
    assert_eq!(lat.p50, 5.0);
    assert_eq!(lat.p90, 9.0);
    assert_eq!(lat.p95, 9.5);
    assert_eq!(lat.p99, 10.0);
    assert_eq!(lat.max, 10.0);
}

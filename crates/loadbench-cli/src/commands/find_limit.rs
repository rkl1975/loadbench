//! `loadbench find-limit` (#122, ADR-0013): discover the maximum sustainable arrival rate and
//! the latency knee of a target with an AIMD ramp + bisection over fixed-rate probes.
//!
//! The controller lives in [`loadbench_core::engine::find_limit`], the knee detection and
//! [`loadbench_report::CapacityReport`] construction in [`loadbench_report::capacity`]; this
//! command loads the spec and operator policy like `loadbench run`, wires a
//! [`RunnerProbeExecutor`], and emits a normal `RunReport` (built from the best probe) with
//! `capacity` populated.
//!
//! Exit codes: `0` capacity found (any stop reason except `failed_at_start`/`aborted`),
//! `1` the start rate already fails, `2` aborted by a circuit breaker (`abort_on` / cost cap),
//! `3` config/usage, `4` runtime error, `130` interrupted by `SIGINT` (during a probe or a
//! cooldown; detected via `ShutdownSignal::sigint_triggered()`, never summary flags).

use std::path::PathBuf;
use std::process::ExitCode;
use std::sync::Arc;
use std::time::Duration;

use crate::exit_codes::{self, SigintLatch};
use clap::Args;
use loadbench_core::config::{self, ConfigError, EnvOptions, ProcessEnv, Spec, parse_duration};
use loadbench_core::engine::find_limit::{
    FindLimitConfig, FindLimitError, FindLimitOutcome, FindLimitStopReason, GeneratorHealthGate,
    RunnerFuture, RunnerProbeExecutor, run_find_limit,
};
use loadbench_core::engine::{RunnerError, RunnerOptions, ScenarioRunner};
use loadbench_core::metrics::DEFAULT_ERROR_RING_CAPACITY;
use loadbench_core::safety::{
    OperatorCliOverrides, OperatorPolicy, Redactor, ssrf_policy_for_telemetry,
};
use loadbench_core::transport::{
    DnsMode, DnsResolver, PoolMode, TransportConfig, TransportTimeouts,
};
use loadbench_report::capacity::build_capacity_report;

use crate::commands::run::{
    build_run_report_with_details, build_ssrf_policy, exit_code_for_runner_error, load_tls_ca_pem,
    print_config_error, print_unsupported_feature_error, validate_metrics_server_bind,
};

/// Arguments for `loadbench find-limit`.
#[derive(Debug, Clone, Args)]
pub struct FindLimitArgs {
    /// Path to loadbench.yaml (its phases are replaced by fixed-rate probes)
    #[arg(default_value = "loadbench.yaml")]
    pub spec: PathBuf,
    /// First probe arrival rate (iterations/s)
    #[arg(long, default_value_t = 10)]
    pub start_rate: u64,
    /// Search ceiling (iterations/s); also clamped to the operator max_rps
    #[arg(long, default_value_t = 1_000)]
    pub max_rate: u64,
    /// Measured duration of each probe (e.g. 10s, 500ms)
    #[arg(long, default_value = "10s")]
    pub step_duration: String,
    /// Unmeasured warm-up at the probe rate before each measured step
    #[arg(long, default_value = "2s")]
    pub warmup: String,
    /// Pause between consecutive probes
    #[arg(long, default_value = "2s")]
    pub cooldown: String,
    /// Relative convergence width: stop bisecting when hi - lo <= precision x lo
    #[arg(long, default_value_t = 0.05)]
    pub precision: f64,
    /// Maximum number of probes
    #[arg(long, default_value_t = 20)]
    pub max_probes: usize,
    /// Wall-clock budget for the whole search (also capped by the operator max_duration)
    #[arg(long, default_value = "10m")]
    pub max_total_duration: String,
    /// Generator-health gate: maximum dropped-iteration percentage per probe (ADR default 1%)
    #[arg(long, default_value_t = 1.0)]
    pub max_dropped_pct: f64,
    /// Generator-health gate: maximum p99 dispatch lag in ms per probe (ADR default 50 ms)
    #[arg(long, default_value_t = 50.0)]
    pub max_dispatch_lag_ms: f64,
    /// Optional read-only operator safety policy YAML path
    #[arg(long)]
    pub policy: Option<PathBuf>,
    /// Allow loopback targets (127.0.0.0/8, ::1)
    #[arg(long)]
    pub allow_loopback: bool,
    /// Allow private RFC1918 / ULA / CGNAT CIDRs
    #[arg(long)]
    pub allow_private_cidrs: bool,
    /// Override allowed target hosts (comma-separated)
    #[arg(long, value_delimiter = ',')]
    pub allow_hosts: Option<Vec<String>>,
    /// Operator max_rps ceiling override (every probe is clamped to it)
    #[arg(long)]
    pub max_rps: Option<u64>,
    /// Operator max_in_flight ceiling override
    #[arg(long)]
    pub max_in_flight: Option<u64>,
    /// LLM spend cap in USD (e.g. `5` or `0.25`), enforced as exact nano-USD across all probes; the search stops
    /// gracefully with exit 2 when reached. Can only lower `--policy` / spec caps
    #[arg(long = "max-cost-usd", value_name = "USD", value_parser = loadbench_core::safety::parse_max_cost_usd)]
    pub max_cost_nano_usd: Option<u64>,
    /// Optional PEM-encoded CA certificate bundle to trust for TLS targets
    #[arg(long, value_name = "PATH")]
    pub tls_ca: Option<PathBuf>,
    /// Allow telemetry.metrics_server.bind on non-loopback addresses
    #[arg(long)]
    pub allow_non_loopback_metrics: bool,
    /// Write the JSON RunReport (with `capacity`) to this path
    #[arg(long, visible_alias = "output-json", value_name = "PATH")]
    pub output: Option<PathBuf>,
    /// Persist the report into this run-history directory
    #[arg(long, value_name = "DIR")]
    pub runs_dir: Option<PathBuf>,
    /// Tag(s) for the persisted run (requires --runs-dir; repeatable or comma-separated)
    #[arg(long, value_delimiter = ',', requires = "runs_dir")]
    pub tag: Vec<String>,
}

/// Execute `loadbench find-limit`.
pub fn execute_find_limit(args: &FindLimitArgs) -> ExitCode {
    let config = match search_config(args).and_then(|c| c.validate().map(|()| c)) {
        Ok(c) => c,
        Err(msg) => {
            eprintln!("error: {msg}");
            return ExitCode::from(3);
        }
    };

    let validated = match config::validate_file_with_env(
        &args.spec,
        &ProcessEnv,
        EnvOptions {
            allow_unresolved_env: false,
        },
    ) {
        Ok(v) => v,
        Err(err) => {
            print_config_error(&args.spec, &err);
            return ExitCode::from(3);
        }
    };
    let Some(spec) = validated.spec else {
        eprintln!("error: failed to materialize typed spec");
        return ExitCode::from(3);
    };
    if spec.kind == config::SpecKind::Replay {
        eprintln!(
            "error: kind 'replay' is local-only in this release; use `loadbench replay --spec {}` instead",
            args.spec.display()
        );
        return ExitCode::from(3);
    }

    let rt = match tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()
    {
        Ok(r) => r,
        Err(err) => {
            eprintln!("error: failed to start async runtime: {err}");
            return ExitCode::from(4);
        }
    };
    rt.block_on(find_limit_async(args, config, spec))
}

fn parse_flag_duration(raw: &str, flag: &str) -> Result<Duration, String> {
    parse_duration(raw.trim(), flag).map_err(|e| format!("invalid {flag} '{raw}': {e}"))
}

/// Build the search configuration from CLI flags (policy ceilings are applied later).
fn search_config(args: &FindLimitArgs) -> Result<FindLimitConfig, String> {
    if !(args.max_dropped_pct.is_finite() && (0.0..=100.0).contains(&args.max_dropped_pct)) {
        return Err("--max-dropped-pct must be within 0..=100".into());
    }
    Ok(FindLimitConfig {
        start_rate: args.start_rate,
        max_rate: args.max_rate,
        policy_max_rps: None,
        step_duration: parse_flag_duration(&args.step_duration, "--step-duration")?,
        warmup: parse_flag_duration(&args.warmup, "--warmup")?,
        cooldown: parse_flag_duration(&args.cooldown, "--cooldown")?,
        precision: args.precision,
        max_probes: args.max_probes,
        max_total_duration: parse_flag_duration(&args.max_total_duration, "--max-total-duration")?,
        policy_max_duration: None,
        health: GeneratorHealthGate {
            max_dropped_ratio: args.max_dropped_pct / 100.0,
            max_dispatch_lag_p99_ms: args.max_dispatch_lag_ms,
        },
        ..FindLimitConfig::default()
    })
}

/// Map a finished search to an exit code. `sigint` (from a [`SigintLatch`]) wins: core reports
/// both `SIGINT` and circuit-breaker trips as [`FindLimitStopReason::Aborted`].
fn exit_code_for_outcome(outcome: &FindLimitOutcome, sigint: bool) -> ExitCode {
    exit_codes::exit(if sigint {
        exit_codes::SIGINT
    } else {
        match outcome.stop_reason {
            FindLimitStopReason::FailedAtStart => exit_codes::FAILED,
            FindLimitStopReason::Aborted => exit_codes::ABORTED,
            _ if outcome.max_sustainable_rps.is_none() => exit_codes::FAILED,
            _ => exit_codes::SUCCESS,
        }
    })
}

async fn find_limit_async(
    args: &FindLimitArgs,
    mut config: FindLimitConfig,
    spec: Spec,
) -> ExitCode {
    let base_policy = if let Some(policy_path) = &args.policy {
        match OperatorPolicy::from_file(policy_path) {
            Ok(p) => p,
            Err(err) => {
                eprintln!("error: {err}");
                return ExitCode::from(3);
            }
        }
    } else {
        OperatorPolicy::default()
    };
    let cli_overrides = OperatorCliOverrides {
        allow_hosts: args.allow_hosts.clone(),
        max_rps: args.max_rps,
        max_in_flight: args.max_in_flight,
        allow_loopback: args.allow_loopback.then_some(true),
        allow_loopback_ports: None,
        allow_private_cidrs: args.allow_private_cidrs.then_some(true),
        allow_metadata: None,
        allow_proxy_env: None,
        max_duration: None,
        max_estimated_cost_usd: args.max_cost_nano_usd,
    };
    let op_policy = if args.policy.is_some() {
        base_policy.intersect_cli(&cli_overrides)
    } else {
        OperatorPolicy::from_cli(&cli_overrides)
    };
    let effective = op_policy.intersect(&spec.safety);

    // #125 cost caps: every probe is clamped to the effective max_rps, and the whole search to
    // the operator max_duration.
    config.policy_max_rps = effective.max_rps;
    config.policy_max_duration = effective.max_duration.map(Duration::from_secs);
    if let Err(msg) = config.validate() {
        eprintln!("error: {msg}");
        return ExitCode::from(3);
    }

    let ssrf_policy = build_ssrf_policy(&effective);
    let timeouts = match (
        spec.timeouts.connect_duration(),
        spec.timeouts.tls_duration(),
        spec.timeouts.request_duration(),
        spec.timeouts.graceful_stop_duration(),
    ) {
        (Ok(connect), Ok(tls), Ok(request), Ok(graceful_stop)) => TransportTimeouts {
            connect,
            tls,
            request,
            graceful_stop,
        },
        (Err(e), _, _, _) | (_, Err(e), _, _) | (_, _, Err(e), _) | (_, _, _, Err(e)) => {
            eprintln!("error: {e}");
            return ExitCode::from(3);
        }
    };
    let custom_ca_pem = match &args.tls_ca {
        Some(ca_path) => match load_tls_ca_pem(ca_path) {
            Ok(pem) => Some(pem),
            Err(msg) => {
                eprintln!("error: {msg}");
                return ExitCode::from(3);
            }
        },
        None => None,
    };
    let mut transport_config = TransportConfig {
        pool_mode: PoolMode::PerVu,
        timeouts,
        ..TransportConfig::default()
    };
    transport_config.tls.custom_ca_pem = custom_ca_pem;

    let dns = match DnsResolver::new(DnsMode::Cache) {
        Ok(d) => Arc::new(d),
        Err(err) => {
            eprintln!("error: failed to initialize DNS resolver: {err}");
            return ExitCode::from(4);
        }
    };

    let redactor = Redactor::new();
    redactor.add_env_secrets(std::env::vars());

    if let Err(ConfigError::UnsupportedFeature {
        feature,
        capability,
        path,
    }) = config::check_spec_features(&spec)
    {
        print_unsupported_feature_error(feature, capability, &path);
        return ExitCode::from(3);
    }
    if let Err(msg) = validate_metrics_server_bind(&spec, args.allow_non_loopback_metrics) {
        eprintln!("error: {msg}");
        return ExitCode::from(3);
    }
    if spec.thresholds.is_empty() {
        eprintln!(
            "warning: spec has no thresholds; find-limit will only stop on generator health (dropped iterations / dispatch lag)"
        );
    }

    let runner_options = RunnerOptions::default()
        .with_telemetry_ssrf_policy(ssrf_policy_for_telemetry(&op_policy))
        .with_allow_metrics_server(true);
    // One LLM cost ledger shared by every probe: the budget covers the whole search.
    #[cfg(feature = "llm")]
    let runner_options = runner_options.with_cost_ledger(Arc::new(
        loadbench_core::safety::CostLedger::new(effective.max_estimated_cost_usd),
    ));

    // Validate runner construction (SSRF, feeders, templates) once before any traffic.
    if let Err(err) = ScenarioRunner::new_with_options(
        spec.clone(),
        effective.clone(),
        Some(ssrf_policy.clone()),
        redactor.clone(),
        transport_config.clone(),
        Arc::clone(&dns),
        DEFAULT_ERROR_RING_CAPACITY,
        runner_options.clone(),
    )
    .await
    {
        return match err {
            RunnerError::Config(ConfigError::UnsupportedFeature {
                feature,
                capability,
                path,
            }) => {
                print_unsupported_feature_error(feature, capability, &path);
                ExitCode::from(3)
            }
            other => {
                eprintln!("error: {}", redactor.scrub_str(&other.to_string()));
                ExitCode::from(3)
            }
        };
    }

    let factory = {
        let effective = effective.clone();
        let ssrf_policy = ssrf_policy.clone();
        let redactor = redactor.clone();
        let dns = Arc::clone(&dns);
        move |probe_spec: Spec| -> RunnerFuture {
            let effective = effective.clone();
            let ssrf_policy = ssrf_policy.clone();
            let redactor = redactor.clone();
            let transport_config = transport_config.clone();
            let dns = Arc::clone(&dns);
            let runner_options = runner_options.clone();
            Box::pin(async move {
                ScenarioRunner::new_with_options(
                    probe_spec,
                    effective,
                    Some(ssrf_policy),
                    redactor,
                    transport_config,
                    dns,
                    DEFAULT_ERROR_RING_CAPACITY,
                    runner_options,
                )
                .await
            })
        }
    };

    let (ceiling, _) = config.rate_ceiling();
    println!(
        "find-limit: start={} ceiling={} (max-rate={}, policy max_rps={}) step={:.1}s warmup={:.1}s cooldown={:.1}s precision={} max-probes={} budget={:.0}s",
        config.clamp_rate(config.start_rate),
        ceiling,
        config.max_rate,
        config
            .policy_max_rps
            .map_or_else(|| "none".to_string(), |r| r.to_string()),
        config.step_duration.as_secs_f64(),
        config.warmup.as_secs_f64(),
        config.cooldown.as_secs_f64(),
        config.precision,
        config.max_probes,
        config.time_budget().as_secs_f64(),
    );

    // Probe runners and cooldowns react to SIGINT inside loadbench-core; the latch records it
    // so the exit code can tell an operator interrupt (130) from a breaker abort (2).
    let sigint_latch = SigintLatch::spawn();
    let mut executor = RunnerProbeExecutor::new(spec.clone(), factory, true);
    let outcome = match run_find_limit(&config, &mut executor).await {
        Ok(o) => o,
        Err(FindLimitError::Config(msg)) => {
            eprintln!("error: {msg}");
            return ExitCode::from(3);
        }
        Err(FindLimitError::Probe { error, probes }) => {
            eprintln!(
                "error: probe {} failed: {}",
                probes.len(),
                redactor.scrub_str(&error.to_string())
            );
            if sigint_latch.triggered() {
                return exit_codes::exit(exit_codes::SIGINT);
            }
            return exit_code_for_runner_error(&error);
        }
    };
    let sigint = sigint_latch.triggered();
    let details = executor.into_details();

    for p in &outcome.probes {
        let o = &p.observation;
        println!(
            "probe {:>2}: target={:>6} rps achieved={:>8.1} p99={:>8.2}ms err={:>6.2}% dropped={} lag_p99={:.1}ms {}{}",
            p.index,
            p.target_rps,
            o.achieved_rps,
            o.p99_ms,
            o.error_rate * 100.0,
            o.dropped_iterations,
            o.dispatch_lag_p99_ms,
            if p.verdict.passed { "PASS" } else { "FAIL" },
            if p.verdict.reasons.is_empty() {
                String::new()
            } else {
                format!(" ({})", redactor.scrub_str(&p.verdict.reasons.join("; ")))
            }
        );
    }

    let capacity = build_capacity_report(&outcome);
    println!(
        "max_sustainable_rps={} knee_rps={} knee_p99_ms={} stop_reason={} bottleneck={}",
        capacity.max_sustainable_rps,
        capacity
            .knee_rps
            .map_or_else(|| "n/a".to_string(), |k| k.to_string()),
        capacity
            .knee_p99_ms
            .map_or_else(|| "n/a".to_string(), |k| format!("{k:.2}")),
        serde_json::to_value(capacity.stop_reason)
            .ok()
            .and_then(|v| v.as_str().map(str::to_string))
            .unwrap_or_default(),
        serde_json::to_value(capacity.bottleneck)
            .ok()
            .and_then(|v| v.as_str().map(str::to_string))
            .unwrap_or_default(),
    );

    // The RunReport body describes the best (highest passing) probe, else the last probe.
    let base_index = outcome
        .best_probe
        .or_else(|| outcome.probes.len().checked_sub(1));
    if let Some(idx) = base_index
        && let Some(detailed) = details.get(idx)
    {
        let probe_secs = outcome.probes[idx]
            .observation
            .elapsed
            .as_secs_f64()
            .max(0.001);
        let mut report = build_run_report_with_details(&spec, detailed, probe_secs);
        report.capacity = Some(capacity);

        if let Some(out_path) = &args.output {
            let json = match report.to_json_string(&redactor) {
                Ok(j) => j,
                Err(err) => {
                    eprintln!("error: failed to serialize run report: {err}");
                    return ExitCode::from(4);
                }
            };
            if let Err(err) = std::fs::write(out_path, json) {
                eprintln!("error: failed to write '{}': {err}", out_path.display());
                return ExitCode::from(4);
            }
        }
        if let Some(runs_dir) = &args.runs_dir {
            let persisted = loadbench_report::RunHistoryStore::open(runs_dir, &redactor).and_then(
                |mut store| {
                    let entry = store.upsert_run(&report, &redactor)?;
                    if !args.tag.is_empty() {
                        store.tag_run(&entry.run_id, args.tag.clone())?;
                    }
                    Ok(entry)
                },
            );
            match persisted {
                Ok(entry) => println!("persisted run {} to {}", entry.run_id, runs_dir.display()),
                Err(err) => {
                    eprintln!(
                        "error: failed to persist run to '{}': {err}",
                        runs_dir.display()
                    );
                    return ExitCode::from(4);
                }
            }
        }
    }

    exit_code_for_outcome(&outcome, sigint)
}

#[cfg(test)]
mod tests {
    use super::*;
    use clap::Parser;

    #[derive(Debug, Parser)]
    struct Cli {
        #[command(flatten)]
        args: FindLimitArgs,
    }

    fn parse(extra: &[&str]) -> FindLimitArgs {
        let mut argv = vec!["find-limit", "spec.yaml"];
        argv.extend_from_slice(extra);
        Cli::try_parse_from(argv).expect("parse").args
    }

    #[test]
    fn flags_parse_into_search_config_with_adr_defaults() {
        let args = parse(&[]);
        let cfg = search_config(&args).unwrap();
        assert_eq!(cfg.start_rate, 10);
        assert_eq!(cfg.max_rate, 1_000);
        assert_eq!(cfg.step_duration, Duration::from_secs(10));
        assert_eq!(cfg.warmup, Duration::from_secs(2));
        assert_eq!(cfg.cooldown, Duration::from_secs(2));
        assert_eq!(cfg.max_total_duration, Duration::from_secs(600));
        assert_eq!(cfg.health, GeneratorHealthGate::default());
        assert!(cfg.validate().is_ok());

        let args = parse(&[
            "--start-rate",
            "50",
            "--max-rate",
            "400",
            "--step-duration",
            "1500ms",
            "--warmup",
            "0s",
            "--cooldown",
            "250ms",
            "--precision",
            "0.1",
            "--max-probes",
            "7",
            "--max-total-duration",
            "2m",
            "--max-dispatch-lag-ms",
            "250",
            "--max-dropped-pct",
            "5",
            "--runs-dir",
            "runs",
            "--tag",
            "a,b",
        ]);
        let cfg = search_config(&args).unwrap();
        assert_eq!(cfg.start_rate, 50);
        assert_eq!(cfg.max_rate, 400);
        assert_eq!(cfg.step_duration, Duration::from_millis(1_500));
        assert_eq!(cfg.warmup, Duration::ZERO);
        assert_eq!(cfg.cooldown, Duration::from_millis(250));
        assert_eq!(cfg.precision, 0.1);
        assert_eq!(cfg.max_probes, 7);
        assert_eq!(cfg.max_total_duration, Duration::from_secs(120));
        assert_eq!(cfg.health.max_dispatch_lag_p99_ms, 250.0);
        assert_eq!(cfg.health.max_dropped_ratio, 0.05);
        assert_eq!(args.tag, vec!["a", "b"]);

        let alias_args = parse(&["--output-json", "cap.json"]);
        assert_eq!(alias_args.output, Some(PathBuf::from("cap.json")));
    }

    #[test]
    fn bad_flags_are_usage_errors() {
        assert!(search_config(&parse(&["--step-duration", "ten"])).is_err());
        assert!(search_config(&parse(&["--max-dropped-pct", "150"])).is_err());
        // --tag without --runs-dir is rejected by clap.
        let mut argv = vec!["find-limit", "spec.yaml", "--tag", "x"];
        assert!(Cli::try_parse_from(argv.drain(..)).is_err());
        assert_eq!(
            execute_find_limit(&parse(&["--precision", "2"])),
            ExitCode::from(3)
        );
    }

    #[test]
    fn exit_codes_follow_stop_reason() {
        let outcome = |reason, max| FindLimitOutcome {
            probes: Vec::new(),
            max_sustainable_rps: max,
            best_probe: None,
            first_failing_rps: None,
            stop_reason: reason,
            bottleneck: None,
            policy_max_rps: None,
            rate_ceiling: 1,
            elapsed: Duration::ZERO,
        };
        use FindLimitStopReason as S;
        for reason in [
            S::Converged,
            S::MaxProbes,
            S::MaxDuration,
            S::PolicyCeiling,
            S::SearchCeiling,
        ] {
            assert_eq!(
                exit_code_for_outcome(&outcome(reason, Some(5)), false),
                ExitCode::SUCCESS
            );
            // SIGINT always wins.
            assert_eq!(
                exit_code_for_outcome(&outcome(reason, Some(5)), true),
                ExitCode::from(130)
            );
        }
        assert_eq!(
            exit_code_for_outcome(&outcome(S::FailedAtStart, None), false),
            ExitCode::from(1)
        );
        assert_eq!(
            exit_code_for_outcome(&outcome(S::MaxProbes, None), false),
            ExitCode::from(1)
        );
        // Aborted without SIGINT = circuit breaker / cost cap -> 2; with SIGINT -> 130.
        assert_eq!(
            exit_code_for_outcome(&outcome(S::Aborted, Some(5)), false),
            ExitCode::from(2)
        );
        assert_eq!(
            exit_code_for_outcome(&outcome(S::Aborted, Some(5)), true),
            ExitCode::from(130)
        );
        assert_eq!(
            exit_code_for_outcome(&outcome(S::FailedAtStart, None), true),
            ExitCode::from(130)
        );
    }
}

use std::io::IsTerminal;
use std::path::PathBuf;
use std::process::ExitCode;
use std::sync::Arc;

use clap::Args;
use loadbench_core::config::{self, ConfigError, EnvOptions, ProcessEnv, Spec};
use loadbench_core::engine::{DetailedRunSummary, RunnerError, RunnerOptions, ScenarioRunner};
use loadbench_core::metrics::DEFAULT_ERROR_RING_CAPACITY;
use loadbench_core::safety::{
    OperatorCliOverrides, OperatorPolicy, Redactor, SsrfPolicy, canonicalize_ip,
    ssrf_policy_for_telemetry,
};
use loadbench_core::transport::{
    DnsMode, DnsResolver, PoolMode, TransportConfig, TransportTimeouts,
};

use crate::exit_codes::{self, SigintLatch};

/// Arguments for `loadbench run`.
#[derive(Debug, Clone, Args)]
pub struct RunArgs {
    /// Path to loadbench.yaml
    #[arg(default_value = "loadbench.yaml")]
    pub spec: PathBuf,
    /// Validate spec, feeders, and templates without sending any traffic to the target
    #[arg(long)]
    pub dry_run: bool,
    /// Run 1 VU for 1 iteration and print the redacted request/response trace
    #[arg(long)]
    pub smoke: bool,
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
    /// Operator max_rps ceiling override
    #[arg(long)]
    pub max_rps: Option<u64>,
    /// Operator max_in_flight ceiling override
    #[arg(long)]
    pub max_in_flight: Option<u64>,
    /// LLM spend cap in USD (e.g. `5` or `0.25`), enforced as exact nano-USD; the run stops
    /// gracefully with exit 2 when reached. Can only lower `--policy` / spec caps
    #[arg(long = "max-cost-usd", value_name = "USD", value_parser = loadbench_core::safety::parse_max_cost_usd)]
    pub max_cost_nano_usd: Option<u64>,
    /// Optional path to write the JSON run summary
    #[arg(long, visible_alias = "output")]
    pub output_json: Option<PathBuf>,
    /// Optional baseline run JSON path for inline regression diffing
    #[arg(long, value_name = "PATH")]
    pub baseline: Option<PathBuf>,
    /// Minimum sample count required before evaluating baseline regression thresholds
    #[arg(long, default_value_t = 100)]
    pub min_samples: u64,
    /// Output format for --baseline diff (markdown, json, junit)
    #[arg(long, default_value = "markdown")]
    pub diff_format: String,
    /// Enable live TUI (automatically disabled when stdout/stderr is non-TTY)
    #[arg(long)]
    pub tui: bool,
    /// Disable live TUI even when attached to a TTY
    #[arg(long, conflicts_with = "tui")]
    pub no_tui: bool,
    /// Optional PEM-encoded CA certificate bundle to trust for HTTPS/gRPC/WS/SSE/HTTP3 targets
    #[arg(long, value_name = "PATH")]
    pub tls_ca: Option<PathBuf>,
    /// Allow telemetry.metrics_server.bind on non-loopback addresses
    #[arg(long)]
    pub allow_non_loopback_metrics: bool,
    /// Run the scenario N times back to back and record every run in `repeat_runs`
    #[arg(long, default_value_t = 1, value_parser = clap::value_parser!(u32).range(1..=1000))]
    pub repeat: u32,
    /// Pause between repeats (e.g. "5s", "500ms")
    #[arg(long, value_name = "DURATION", default_value = "0s")]
    pub cooldown: String,
    /// Persist the run report into this run-history directory
    #[arg(long, value_name = "DIR")]
    pub runs_dir: Option<PathBuf>,
    /// Tag the persisted run (repeatable or comma-separated; requires --runs-dir)
    #[arg(
        long = "tag",
        value_delimiter = ',',
        value_name = "TAG",
        requires = "runs_dir"
    )]
    pub tags: Vec<String>,
}

pub(crate) fn validate_metrics_server_bind(
    spec: &Spec,
    allow_non_loopback: bool,
) -> Result<(), String> {
    let Some(tel) = &spec.telemetry else {
        return Ok(());
    };
    let Some(ms) = &tel.metrics_server else {
        return Ok(());
    };
    let addr: std::net::SocketAddr = ms.bind.parse().map_err(|err| {
        format!(
            "invalid SocketAddr '{}' for telemetry.metrics_server.bind: {err}",
            ms.bind
        )
    })?;
    if !allow_non_loopback && !canonicalize_ip(addr.ip()).is_loopback() {
        return Err(format!(
            "telemetry.metrics_server.bind '{}' is non-loopback; pass --allow-non-loopback-metrics to permit non-loopback binding",
            ms.bind
        ));
    }
    Ok(())
}

pub(crate) fn load_tls_ca_pem(path: &std::path::Path) -> Result<Vec<u8>, String> {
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

pub(crate) fn print_config_error(spec_path: &std::path::Path, err: &ConfigError) {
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

/// Execute `loadbench run`.
pub fn execute_run(args: &RunArgs) -> ExitCode {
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

    rt.block_on(run_async(args, spec))
}

async fn run_async(args: &RunArgs, spec: Spec) -> ExitCode {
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
        allow_loopback: if args.allow_loopback {
            Some(true)
        } else {
            None
        },
        allow_loopback_ports: None,
        allow_private_cidrs: if args.allow_private_cidrs {
            Some(true)
        } else {
            None
        },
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
    let max_duration_secs = effective.max_duration;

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

    let custom_ca_pem = if let Some(ca_path) = &args.tls_ca {
        match load_tls_ca_pem(ca_path) {
            Ok(pem) => Some(pem),
            Err(msg) => {
                eprintln!("error: {msg}");
                return ExitCode::from(3);
            }
        }
    } else {
        None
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

    let diff_format = match crate::commands::diff::DiffFormat::parse(&args.diff_format) {
        Ok(f) => f,
        Err(msg) => {
            eprintln!("error: {msg}");
            return ExitCode::from(3);
        }
    };

    let cooldown = match config::parse_duration(&args.cooldown, "--cooldown") {
        Ok(d) => d,
        Err(err) => {
            eprintln!("error: invalid --cooldown '{}': {err}", args.cooldown);
            return ExitCode::from(3);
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

    let runner_options = RunnerOptions::default()
        .with_telemetry_ssrf_policy(ssrf_policy_for_telemetry(&op_policy))
        .with_allow_metrics_server(true);
    // One LLM cost ledger for every `--repeat` iteration: the budget is cumulative.
    #[cfg(feature = "llm")]
    let runner_options = runner_options.with_cost_ledger(Arc::new(
        loadbench_core::safety::CostLedger::new(effective.max_estimated_cost_usd),
    ));

    let build_runner = || {
        ScenarioRunner::new_with_options(
            spec.clone(),
            effective.clone(),
            Some(ssrf_policy.clone()),
            redactor.clone(),
            transport_config.clone(),
            Arc::clone(&dns),
            DEFAULT_ERROR_RING_CAPACITY,
            runner_options.clone(),
        )
    };
    let runner = match build_runner().await {
        Ok(r) => r,
        Err(RunnerError::Config(ConfigError::UnsupportedFeature {
            feature,
            capability,
            path,
        })) => {
            print_unsupported_feature_error(feature, capability, &path);
            return ExitCode::from(3);
        }
        Err(err) => {
            eprintln!("error: {}", redactor.scrub_str(&err.to_string()));
            return ExitCode::from(3);
        }
    };

    if args.dry_run {
        return match runner.dry_run().await {
            Ok(summary) => {
                if let Ok(json) = serde_json::to_string_pretty(&summary) {
                    println!("{json}");
                }
                ExitCode::SUCCESS
            }
            Err(err) => {
                eprintln!("error: {}", redactor.scrub_str(&err.to_string()));
                ExitCode::from(3)
            }
        };
    }

    if args.smoke {
        return match runner.run_smoke().await {
            Ok(trace) => {
                if let Ok(json) = serde_json::to_string_pretty(&trace) {
                    println!("{json}");
                }
                if trace.passed {
                    ExitCode::SUCCESS
                } else {
                    ExitCode::from(1)
                }
            }
            Err(err) => {
                eprintln!("error: {}", redactor.scrub_str(&err.to_string()));
                exit_code_for_runner_error(&err)
            }
        };
    }

    let repeat = args.repeat.max(1) as usize;
    let use_tui = repeat == 1 && should_use_tui(args.tui, args.no_tui);
    let loop_started = std::time::Instant::now();
    let mut first_runner = Some(runner);
    let mut runs: Vec<(DetailedRunSummary, f64)> = Vec::new();
    let mut run_error: Option<RunOutcomeError> = None;
    let mut stopped_by_max_duration = false;
    // `SIGINT` (exit 130) is tracked through `ShutdownSignal::sigint_triggered()` only: each
    // runner's own signal during a run, plus a process-wide latch covering `--repeat` cooldowns
    // and the gaps between runs. Runners install no listener of their own: with or without the
    // TUI the latch forwards its SIGINTs to the active runner (see `run_once`), so every SIGINT
    // is counted exactly once and none is missed.
    let sigint_latch = SigintLatch::spawn();
    let mut sigint_seen = false;

    for index in 0..repeat {
        if index > 0 {
            if repeat_ceiling_reached(loop_started, max_duration_secs) {
                stopped_by_max_duration = true;
                break;
            }
            if !cooldown.is_zero() {
                if cooldown_exceeds_repeat_ceiling(loop_started, cooldown, max_duration_secs) {
                    stopped_by_max_duration = true;
                    break;
                }
                eprintln!(
                    "run: cooldown {:.1}s before repeat {}/{}",
                    cooldown.as_secs_f64(),
                    index + 1,
                    repeat
                );
                tokio::select! {
                    () = tokio::time::sleep(cooldown) => {}
                    () = sigint_latch.wait() => {
                        sigint_seen = true;
                        break;
                    }
                }
                if repeat_ceiling_reached(loop_started, max_duration_secs) {
                    stopped_by_max_duration = true;
                    break;
                }
            }
        }
        let this_runner = match first_runner.take() {
            Some(r) => r,
            None => match build_runner().await {
                Ok(r) => r,
                Err(err) => {
                    sigint_seen |= sigint_latch.triggered();
                    run_error = Some(RunOutcomeError::Runner(err));
                    break;
                }
            },
        };
        // A SIGINT received before this run starts (e.g. while the runner was being built,
        // between repeats) stops here: the next run never starts.
        if sigint_latch.triggered() {
            sigint_seen = true;
            break;
        }
        let started_at = std::time::Instant::now();
        let run_signal = Arc::clone(this_runner.shutdown_signal());
        let result = run_once(
            Arc::new(this_runner),
            &spec,
            &redactor,
            use_tui,
            args.tui,
            &sigint_latch,
        )
        .await;
        let elapsed = started_at.elapsed().as_secs_f64().max(0.001);
        sigint_seen |= run_signal.sigint_triggered() || sigint_latch.triggered();
        match result {
            Ok(detailed) => {
                let aborted = detailed.summary.aborted_by_circuit_breaker || sigint_seen;
                runs.push((detailed, elapsed));
                if aborted {
                    break;
                }
            }
            Err(err) => {
                run_error = Some(err);
                break;
            }
        }
    }
    sigint_seen |= sigint_latch.triggered();

    if repeat > 1 && runs.len() < repeat {
        eprintln!(
            "warning: completed {} of {} requested repeat runs{}",
            runs.len(),
            repeat,
            match max_duration_secs {
                Some(secs)
                    if stopped_by_max_duration
                        || repeat_ceiling_reached(loop_started, max_duration_secs) =>
                {
                    format!(" (operator max_duration of {secs}s reached)")
                }
                _ => String::new(),
            }
        );
    }

    if runs.is_empty() && run_error.is_none() {
        // Only a SIGINT before the first run starts leaves nothing to report.
        eprintln!("run: received SIGINT before the run started; stopping");
        return exit_codes::exit(exit_codes::SIGINT);
    }

    let mut late_error_code: Option<u8> = None;
    let run_result: Result<Vec<(DetailedRunSummary, f64)>, RunOutcomeError> = match run_error {
        Some(err) if runs.is_empty() => Err(err),
        Some(err) => {
            // Keep the completed runs; surface the failure without discarding them.
            match err {
                RunOutcomeError::Runner(e) => {
                    late_error_code =
                        Some(if exit_code_for_runner_error(&e) == ExitCode::from(3) {
                            3
                        } else {
                            4
                        });
                    eprintln!("error: {}", redactor.scrub_str(&e.to_string()));
                }
                RunOutcomeError::Other(e) => {
                    late_error_code = Some(4);
                    eprintln!("error: {}", redactor.scrub_str(&e));
                }
            }
            Ok(runs)
        }
        None => Ok(runs),
    };

    match run_result {
        Ok(runs) => {
            // The representative run (median p95) supplies the report summary.
            let rep_idx = representative_run_index(&runs);
            let (detailed, elapsed_secs) = {
                let (d, e) = &runs[rep_idx];
                (d.clone(), *e)
            };
            let summary = &detailed.summary;
            let mut report = build_run_report_with_details(&spec, &detailed, elapsed_secs);
            if repeat > 1 {
                report.repeat_runs = build_repeat_run_samples(&spec, &runs);
                // `CostLedger` is shared cumulatively across `--repeat` iterations, so surface the
                // final iteration's snapshot (total settled spend and `budget_exhausted` state).
                if let Some(final_cost) = runs.last().and_then(|(d, _)| d.summary.llm_cost.clone())
                {
                    report.summary.llm_cost = Some(final_cost);
                }
            }
            let any_aborted = runs
                .iter()
                .any(|(d, _)| d.summary.aborted_by_circuit_breaker);
            let any_failed = runs
                .iter()
                .any(|(d, _)| d.summary.feeder_exhausted_error || !d.thresholds_passed);

            if let Some(out_path) = &args.output_json {
                let json = match report.to_json_string(&redactor) {
                    Ok(j) => j,
                    Err(err) => {
                        eprintln!("error: failed to serialize run report: {err}");
                        exit_codes::print_sigint_supersedes_abort_note(sigint_seen, any_aborted);
                        return exit_codes::exit(post_run_error_exit_code(
                            sigint_seen,
                            exit_codes::INTERNAL,
                        ));
                    }
                };
                if let Err(err) = std::fs::write(out_path, json) {
                    eprintln!("error: failed to write '{}': {err}", out_path.display());
                    exit_codes::print_sigint_supersedes_abort_note(sigint_seen, any_aborted);
                    return exit_codes::exit(post_run_error_exit_code(
                        sigint_seen,
                        exit_codes::INTERNAL,
                    ));
                }
            }

            if let Some(dir) = &args.runs_dir
                && let Err(msg) = persist_to_history(dir, &report, &args.tags, &redactor)
            {
                eprintln!("error: {msg}");
                exit_codes::print_sigint_supersedes_abort_note(sigint_seen, any_aborted);
                return exit_codes::exit(post_run_error_exit_code(
                    sigint_seen,
                    exit_codes::INTERNAL,
                ));
            }

            if repeat > 1 {
                for (i, (d, _)) in runs.iter().enumerate() {
                    println!(
                        "repeat {}/{}: reqs={} failed={} p95={:.2}ms",
                        i + 1,
                        repeat,
                        d.summary.http_reqs_total,
                        d.summary.http_req_failed,
                        d.summary.p95_service_ms,
                    );
                }
            }
            println!(
                "reqs={} failed={} err_rate={:.2}% p50={:.2}ms p95={:.2}ms p99={:.2}ms",
                summary.http_reqs_total,
                summary.http_req_failed,
                summary.error_rate * 100.0,
                summary.p50_service_ms,
                summary.p95_service_ms,
                summary.p99_service_ms,
            );
            if let Some(llm) = &summary.llm {
                println!("{}", format_llm_summary_line(llm));
            }

            let baseline_failed = if let Some(baseline_path) = &args.baseline {
                match evaluate_baseline_diff(
                    baseline_path,
                    &report,
                    &spec.thresholds,
                    args.min_samples,
                    diff_format,
                    &redactor,
                ) {
                    Ok((rendered, regressed)) => {
                        println!("{rendered}");
                        regressed
                    }
                    Err(msg) => {
                        eprintln!("error: {msg}");
                        exit_codes::print_sigint_supersedes_abort_note(sigint_seen, any_aborted);
                        return exit_codes::exit(post_run_error_exit_code(
                            sigint_seen,
                            exit_codes::CONFIG,
                        ));
                    }
                }
            } else {
                false
            };

            exit_codes::print_sigint_supersedes_abort_note(sigint_seen, any_aborted);
            exit_codes::exit(exit_codes::load_run_exit_code(
                sigint_seen,
                any_aborted,
                late_error_code,
                any_failed || baseline_failed,
            ))
        }
        Err(RunOutcomeError::Runner(err)) => {
            let code = exit_code_for_runner_error(&err);
            eprintln!("error: {}", redactor.scrub_str(&err.to_string()));
            if sigint_seen {
                exit_codes::exit(exit_codes::SIGINT)
            } else {
                code
            }
        }
        Err(RunOutcomeError::Other(err)) => {
            eprintln!("error: {}", redactor.scrub_str(&err));
            exit_codes::exit(if sigint_seen {
                exit_codes::SIGINT
            } else {
                exit_codes::INTERNAL
            })
        }
    }
}

/// Exit code when a post-run step (report serialization/write, history persistence, or
/// `--baseline` evaluation) fails: `SIGINT` (`130`) wins when Ctrl-C was already observed,
/// otherwise the underlying `error_code` (`3` or `4`) is preserved.
pub(crate) fn post_run_error_exit_code(sigint_seen: bool, error_code: u8) -> u8 {
    if sigint_seen {
        exit_codes::SIGINT
    } else {
        error_code
    }
}

/// `true` once the elapsed repeat-loop time has reached the operator wall-clock ceiling.
fn repeat_ceiling_reached(started: std::time::Instant, max_duration_secs: Option<u64>) -> bool {
    max_duration_secs.is_some_and(|secs| started.elapsed() >= std::time::Duration::from_secs(secs))
}

/// `true` if sleeping `cooldown` would reach or exceed the operator wall-clock ceiling.
fn cooldown_exceeds_repeat_ceiling(
    started: std::time::Instant,
    cooldown: std::time::Duration,
    max_duration_secs: Option<u64>,
) -> bool {
    max_duration_secs.is_some_and(|secs| {
        started.elapsed().saturating_add(cooldown) >= std::time::Duration::from_secs(secs)
    })
}

fn build_repeat_run_samples(
    spec: &Spec,
    runs: &[(DetailedRunSummary, f64)],
) -> Vec<loadbench_report::RepeatRunSample> {
    runs.iter()
        .enumerate()
        .map(|(i, (d, _))| {
            let run_summary = build_run_report_with_details(spec, d, 0.001).summary;
            loadbench_report::RepeatRunSample {
                run_index: i,
                http_req_duration_ms: run_summary.http_req_duration_ms,
                metrics: run_summary.metrics,
                error_rate: Some(run_summary.error_rate),
            }
        })
        .collect()
}

/// Index of the run with the median p95 (lower median for even counts), ties by position.
fn representative_run_index(runs: &[(DetailedRunSummary, f64)]) -> usize {
    let mut order: Vec<usize> = (0..runs.len()).collect();
    order.sort_by(|&a, &b| {
        runs[a]
            .0
            .service_latency
            .p95_ms
            .total_cmp(&runs[b].0.service_latency.p95_ms)
            .then(a.cmp(&b))
    });
    order[(order.len() - 1) / 2]
}

/// Persist `report` into the run-history store at `dir`, applying `tags` when non-empty.
fn persist_to_history(
    dir: &std::path::Path,
    report: &loadbench_report::RunReport,
    tags: &[String],
    redactor: &Redactor,
) -> Result<(), String> {
    let mut store = loadbench_report::RunHistoryStore::open(dir, redactor)
        .map_err(|e| format!("failed to open runs dir '{}': {e}", dir.display()))?;
    let entry = store
        .upsert_run(report, redactor)
        .map_err(|e| format!("failed to persist run to '{}': {e}", dir.display()))?;
    if !tags.is_empty() {
        store
            .tag_run(&entry.run_id, tags.to_vec())
            .map_err(|e| format!("failed to tag run '{}': {e}", entry.run_id))?;
    }
    eprintln!("persisted run {} to {}", entry.run_id, dir.display());
    Ok(())
}

/// Execute one scenario run (TUI when requested and available). Without the TUI the runner
/// installs its own `SIGINT` listener; under the TUI `sigint` forwards to it instead.
async fn run_once(
    runner: Arc<ScenarioRunner>,
    spec: &Spec,
    redactor: &Redactor,
    use_tui: bool,
    tui_requested: bool,
    sigint: &SigintLatch,
) -> Result<DetailedRunSummary, RunOutcomeError> {
    #[cfg(not(feature = "tui"))]
    let _ = (spec, redactor);
    if use_tui {
        #[cfg(feature = "tui")]
        {
            return crate::tui::run_with_tui(
                Arc::clone(&runner),
                redactor.scrub_url(&spec.target),
                sigint,
            )
            .await
            .map(|summary| {
                let service_latency = runner.service_latency_stats();
                let co_latency = runner.co_latency_stats();
                let scenario_stats = runner.scenario_stats();
                let (thresholds_passed, threshold_outcomes) = runner.evaluate_thresholds(&summary);
                DetailedRunSummary {
                    summary,
                    service_latency,
                    co_latency,
                    scenario_stats,
                    thresholds_passed,
                    threshold_outcomes,
                }
            });
        }
    } else if tui_requested && !cfg!(feature = "tui") {
        eprintln!(
            "warning: --tui requested but binary was built without the 'tui' feature; falling back to summary output"
        );
    }
    // Same as the TUI path: the runner installs no listener of its own and the process-wide
    // latch forwards every SIGINT (1st = graceful stop, 2nd = hard stop) to it. A per-run
    // listener would miss a SIGINT that arrives before the run registers it; the latch's
    // forwarder replays an already-received SIGINT synchronously before the run starts.
    let _forwarder = sigint.forward_to(Arc::clone(runner.shutdown_signal()));
    runner
        .run_with_details(false)
        .await
        .map_err(RunOutcomeError::Runner)
}

pub(crate) fn build_ssrf_policy(effective: &loadbench_core::safety::EffectivePolicy) -> SsrfPolicy {
    SsrfPolicy {
        allow_hosts: effective.allow_hosts.clone(),
        allow_loopback: if effective.cidrs.allow_loopback {
            Some(effective.cidrs.allow_loopback_ports.clone())
        } else {
            None
        },
        allow_private_cidrs: effective.cidrs.allow_private_cidrs,
        allow_metadata: effective.cidrs.allow_metadata,
        respect_proxy_env: effective.cidrs.allow_proxy_env,
        ..SsrfPolicy::default()
    }
}

#[cfg(test)]
pub(crate) fn build_run_report(
    spec: &Spec,
    summary: &loadbench_core::engine::RunSummary,
    elapsed_secs: f64,
) -> loadbench_report::RunReport {
    let stats = loadbench_report::LatencyStats {
        samples: summary.http_reqs_total,
        min: 0.0,
        mean: summary.p50_service_ms,
        p50: summary.p50_service_ms,
        p90: summary.p95_service_ms,
        p95: summary.p95_service_ms,
        p99: summary.p99_service_ms,
        max: summary.p99_service_ms,
    };
    let (_, threshold_outcomes) =
        loadbench_core::engine::evaluate_run_thresholds_detailed(&spec.thresholds, summary);
    assemble_run_report(spec, summary, stats, &threshold_outcomes, elapsed_secs)
}

pub(crate) fn build_run_report_with_details(
    spec: &Spec,
    detailed: &DetailedRunSummary,
    elapsed_secs: f64,
) -> loadbench_report::RunReport {
    let stats = loadbench_report::LatencyStats {
        samples: detailed.service_latency.samples,
        min: detailed.service_latency.min_ms,
        mean: detailed.service_latency.mean_ms,
        p50: detailed.service_latency.p50_ms,
        p90: detailed.service_latency.p90_ms,
        p95: detailed.service_latency.p95_ms,
        p99: detailed.service_latency.p99_ms,
        max: detailed.service_latency.max_ms,
    };
    let mut report = assemble_run_report(
        spec,
        &detailed.summary,
        stats,
        &detailed.threshold_outcomes,
        elapsed_secs,
    );
    if detailed.co_latency.samples > 0 {
        report.summary.metrics.insert(
            "iteration_co_duration".to_string(),
            loadbench_report::MetricSummary {
                unit: "ms".to_string(),
                stats: loadbench_report::LatencyStats {
                    samples: detailed.co_latency.samples,
                    min: detailed.co_latency.min_ms,
                    mean: detailed.co_latency.mean_ms,
                    p50: detailed.co_latency.p50_ms,
                    p90: detailed.co_latency.p90_ms,
                    p95: detailed.co_latency.p95_ms,
                    p99: detailed.co_latency.p99_ms,
                    max: detailed.co_latency.max_ms,
                },
            },
        );
    }
    report
}

fn assemble_run_report(
    spec: &Spec,
    summary: &loadbench_core::engine::RunSummary,
    stats: loadbench_report::LatencyStats,
    threshold_outcomes: &[loadbench_core::engine::RunThresholdOutcome],
    elapsed_secs: f64,
) -> loadbench_report::RunReport {
    let mut env = loadbench_report::EnvironmentFingerprint::capture();
    env.target_host = Some(spec.target.clone());

    let thresholds = threshold_outcomes
        .iter()
        .map(|o| loadbench_report::ThresholdOutcome {
            expression: o.expression.clone(),
            passed: o.passed,
            actual: o.actual.clone(),
            message: o.message.clone(),
        })
        .collect();

    let errors = summary
        .errors
        .iter()
        .map(|e| loadbench_report::ErrorSample {
            scenario: e.scenario.clone(),
            step: e.step.clone(),
            status: e.status,
            count: 1,
            message: e.error.clone(),
        })
        .collect();

    let mut metrics = std::collections::BTreeMap::new();
    if let Some(llm) = &summary.llm {
        metrics.extend(llm_report_metrics(llm));
    }
    if let Some(agentic) = &summary.agentic {
        metrics.extend(loadbench_report::agentic_report_metrics(agentic));
    }

    loadbench_report::RunReport {
        schema_version: loadbench_report::SCHEMA_VERSION.to_string(),
        run_id: loadbench_report::generate_run_id(),
        timestamp: loadbench_report::current_utc_timestamp(),
        target: spec.target.clone(),
        duration_secs: elapsed_secs,
        environment: env,
        generator_health: loadbench_report::GeneratorHealth {
            worker_cpu_pct: 0.0,
            dropped_iterations: summary.dropped_iterations,
            policy_throttled_total: summary.policy_throttled_total,
            histogram_overflow_count: 0,
            dispatch_lag_p99_ms: summary.dispatch_lag_p99_ms,
        },
        summary: loadbench_report::RunSummary {
            http_reqs_total: summary.http_reqs_total,
            http_req_failed: summary.http_req_failed,
            error_rate: summary.error_rate,
            rps: summary.http_reqs_total as f64 / elapsed_secs.max(0.001),
            iterations_total: summary.completed_iterations + summary.interrupted_iterations,
            retries_total: summary.retries_total,
            http_req_duration_ms: stats,
            metrics,
            llm_cost: summary.llm_cost.clone(),
        },
        thresholds,
        errors,
        series: Vec::new(),
        repeat_runs: Vec::new(),
        capacity: None,
    }
}

/// One-line console summary of the run's LLM telemetry (#113).
pub(crate) fn format_llm_summary_line(
    llm: &loadbench_core::metrics::LlmTelemetrySummary,
) -> String {
    let finish = llm
        .finish_reasons
        .iter()
        .map(|(k, v)| format!("{k}:{v}"))
        .collect::<Vec<_>>()
        .join(",");
    let valid = llm
        .tool_call_valid_rate()
        .map_or_else(|| "-".to_string(), |r| format!("{:.2}%", r * 100.0));
    format!(
        "llm: requests={} ttft_p95={:.2}ms itl_p95={:.2}ms tpot_p95={:.2}ms \
         tok/s(in={:.1} out={:.1} cached={:.1}) rate_limited={} tool_call_valid={} finish={{{}}}",
        llm.calls,
        llm.ttft.p95_ms,
        llm.itl.p95_ms,
        llm.tpot.p95_ms,
        llm.input_tokens_per_sec,
        llm.output_tokens_per_sec,
        llm.cached_tokens_per_sec,
        llm.rate_limited,
        valid,
        finish,
    )
}

/// `llm_*` entries of `RunReport.summary.metrics` (moved to `loadbench_report` so MCP
/// `get_results` reports carry them too).
pub(crate) fn llm_report_metrics(
    llm: &loadbench_core::metrics::LlmTelemetrySummary,
) -> std::collections::BTreeMap<String, loadbench_report::MetricSummary> {
    loadbench_report::llm_report_metrics(llm)
}

pub(crate) fn evaluate_baseline_diff(
    baseline_path: &std::path::Path,
    current: &loadbench_report::RunReport,
    spec_thresholds: &[String],
    min_samples: u64,
    format: crate::commands::diff::DiffFormat,
    redactor: &Redactor,
) -> Result<(String, bool), String> {
    let baseline = loadbench_report::RunReport::from_json_file(baseline_path)
        .map_err(|e| format!("failed to load baseline '{}': {e}", baseline_path.display()))?;

    let baseline_thresholds: Vec<String> = spec_thresholds
        .iter()
        .filter(|t| t.trim_start().starts_with("baseline_diff"))
        .cloned()
        .collect();

    let options = loadbench_report::DiffOptions {
        min_samples,
        thresholds: baseline_thresholds,
        ..Default::default()
    };

    let diff = loadbench_report::diff_reports(&baseline, current, &options)
        .map_err(|e| format!("failed to diff reports: {e}"))?;

    let rendered = match format {
        crate::commands::diff::DiffFormat::Markdown => {
            loadbench_report::render_diff_summary(&diff, redactor)
        }
        crate::commands::diff::DiffFormat::Json => diff
            .to_json_string(redactor)
            .map_err(|e| format!("failed to serialize diff JSON: {e}"))?,
        crate::commands::diff::DiffFormat::Junit => {
            loadbench_report::diff_to_junit_xml(&diff, redactor)
        }
    };

    Ok((rendered, diff.exit_code() != 0))
}

fn should_use_tui(tui_flag: bool, no_tui_flag: bool) -> bool {
    #[cfg(feature = "tui")]
    {
        crate::tui::should_enable_tui(
            tui_flag,
            no_tui_flag,
            std::io::stdout().is_terminal(),
            std::io::stderr().is_terminal(),
        )
    }
    #[cfg(not(feature = "tui"))]
    {
        let _ = (tui_flag, no_tui_flag, std::io::stdout().is_terminal());
        false
    }
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    #[cfg(not(feature = "http3"))]
    use h3_quinn as _;
    #[cfg(not(feature = "http3"))]
    use rcgen as _;

    fn minimal_spec(thresholds: Vec<String>) -> Spec {
        let mut yaml = String::from(
            "version: \"1\"\nkind: \"http\"\ntarget: \"https://staging.example.com\"\nphases:\n  - name: \"p1\"\n    executor: \"constant-arrival-rate\"\n    rate: 10\n    duration: \"1s\"\nscenarios:\n  - name: \"s1\"\n    steps:\n      - get: \"/\"\n",
        );
        if !thresholds.is_empty() {
            yaml.push_str("thresholds:\n");
            for t in thresholds {
                yaml.push_str(&format!("  - \"{t}\"\n"));
            }
        }
        config::validate_str_with_env(
            &yaml,
            &ProcessEnv,
            EnvOptions {
                allow_unresolved_env: false,
            },
        )
        .expect("valid spec")
        .spec
        .expect("materialized spec")
    }

    fn make_summary(p50_ms: f64, p95_ms: f64, p99_ms: f64) -> loadbench_core::engine::RunSummary {
        loadbench_core::engine::RunSummary {
            http_reqs_total: 200,
            http_req_failed: 0,
            error_rate: 0.0,
            retries_total: 0,
            check_failures_total: 0,
            extract_failures_total: 0,
            policy_throttled_total: 0,
            dropped_iterations: 0,
            interrupted_iterations: 0,
            completed_iterations: 200,
            p50_service_ms: p50_ms,
            p95_service_ms: p95_ms,
            p99_service_ms: p99_ms,
            p95_co_ms: p95_ms,
            aborted_by_circuit_breaker: false,
            aborted_by_sigint: false,
            feeder_exhausted_error: false,
            teardown: Default::default(),
            errors: Vec::new(),
            dispatch_lag_p99_ms: 0.0,
            ..Default::default()
        }
    }

    #[test]
    fn build_run_report_and_evaluate_baseline_diff_detects_regression() {
        let spec = minimal_spec(vec![
            "baseline_diff{metric:http_req_duration,quantile:p95} < +15%".to_string(),
        ]);

        let baseline_summary = make_summary(10.0, 20.0, 30.0);
        let current_summary = make_summary(12.0, 26.0, 35.0); // +30% p95 regression (> +15%)

        let redactor = Redactor::new();
        let baseline_report = build_run_report(&spec, &baseline_summary, 2.0);
        let current_report = build_run_report(&spec, &current_summary, 2.0);

        let dir = std::env::temp_dir();
        let baseline_path = dir.join("loadbench_run_baseline_test.json");
        let json = baseline_report.to_json_string(&redactor).unwrap();
        std::fs::write(&baseline_path, json).unwrap();

        let (rendered, regressed) = evaluate_baseline_diff(
            &baseline_path,
            &current_report,
            &spec.thresholds,
            100,
            crate::commands::diff::DiffFormat::Markdown,
            &redactor,
        )
        .expect("diff evaluation succeeds");

        let _ = std::fs::remove_file(&baseline_path);

        assert!(regressed, "expected +30% p95 regression to fail threshold");
        assert!(rendered.contains("+30.0%") || rendered.contains("FAIL"));
    }

    #[test]
    fn build_run_report_with_details_emits_unique_ids_utc_timestamps_real_stats_and_thresholds() {
        let spec = minimal_spec(vec![
            "http_req_duration{quantile:p95} < 100ms".to_string(),
            "http_req_failed < 5%".to_string(),
        ]);
        let summary = make_summary(10.0, 20.0, 30.0);

        let r1 = build_run_report(&spec, &summary, 2.0);
        let r2 = build_run_report(&spec, &summary, 2.0);
        assert_ne!(r1.run_id, r2.run_id);
        assert!(r1.timestamp.ends_with('Z'));
        assert_eq!(r1.timestamp.len(), 20);
        assert_eq!(r1.thresholds.len(), 2);
        assert!(r1.thresholds.iter().all(|t| t.passed));

        let detailed = DetailedRunSummary {
            summary,
            service_latency: loadbench_core::engine::LatencyStatsMs {
                samples: 200,
                min_ms: 1.25,
                mean_ms: 11.5,
                p50_ms: 10.0,
                p90_ms: 17.5,
                p95_ms: 20.0,
                p99_ms: 30.0,
                p999_ms: 35.0,
                max_ms: 42.0,
            },
            co_latency: loadbench_core::engine::LatencyStatsMs::default(),
            scenario_stats: std::collections::BTreeMap::new(),
            thresholds_passed: true,
            threshold_outcomes: vec![
                loadbench_core::engine::RunThresholdOutcome {
                    expression: "http_req_duration{quantile:p90} < 50ms".to_string(),
                    passed: true,
                    actual: Some("17.500ms".to_string()),
                    message: None,
                },
                loadbench_core::engine::RunThresholdOutcome {
                    expression: "http_req_failed < 5%".to_string(),
                    passed: true,
                    actual: Some("0.00%".to_string()),
                    message: None,
                },
            ],
        };

        let report = build_run_report_with_details(&spec, &detailed, 2.0);
        assert_ne!(report.run_id, r1.run_id);
        assert!(report.timestamp.ends_with('Z'));
        let stats = &report.summary.http_req_duration_ms;
        assert_eq!(stats.samples, 200);
        assert!((stats.min - 1.25).abs() < f64::EPSILON);
        assert!((stats.mean - 11.5).abs() < f64::EPSILON);
        assert!((stats.p50 - 10.0).abs() < f64::EPSILON);
        assert!((stats.p90 - 17.5).abs() < f64::EPSILON);
        assert!((stats.p95 - 20.0).abs() < f64::EPSILON);
        assert!((stats.p99 - 30.0).abs() < f64::EPSILON);
        assert!((stats.max - 42.0).abs() < f64::EPSILON);
        assert_eq!(report.thresholds.len(), 2);
        assert_eq!(
            report.thresholds[0].expression,
            "http_req_duration{quantile:p90} < 50ms"
        );
    }

    #[tokio::test]
    async fn runner_run_with_details_honors_p90_and_scenario_thresholds() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};

        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let server = tokio::spawn(async move {
            loop {
                let Ok((mut stream, _)) = listener.accept().await else {
                    break;
                };
                tokio::spawn(async move {
                    let mut buf = [0u8; 1024];
                    let _ = stream.read(&mut buf).await;
                    tokio::time::sleep(std::time::Duration::from_millis(2)).await;
                    let _ = stream
                        .write_all(
                            b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok",
                        )
                        .await;
                });
            }
        });

        let yaml = format!(
            "version: \"1\"\nkind: \"http\"\ntarget: \"http://{addr}\"\nphases:\n  - name: \"p1\"\n    executor: \"constant-arrival-rate\"\n    rate: 20\n    duration: \"250ms\"\nthresholds:\n  - \"http_req_duration{{quantile:p90}} < 5000ms\"\n  - \"http_req_failed{{scenario:s1}} < 5%\"\nscenarios:\n  - name: \"s1\"\n    steps:\n      - get: \"/\"\n"
        );
        let spec = config::validate_str_with_env(
            &yaml,
            &ProcessEnv,
            EnvOptions {
                allow_unresolved_env: false,
            },
        )
        .unwrap()
        .spec
        .unwrap();

        let cli_overrides = OperatorCliOverrides {
            allow_loopback: Some(true),
            allow_loopback_ports: Some(vec![addr.port()]),
            ..Default::default()
        };
        let op_policy = OperatorPolicy::from_cli(&cli_overrides);
        let effective = op_policy.intersect(&spec.safety);
        let ssrf_policy = build_ssrf_policy(&effective);
        let dns = Arc::new(DnsResolver::new(DnsMode::Cache).unwrap());
        let runner = ScenarioRunner::new(
            spec.clone(),
            effective,
            Some(ssrf_policy),
            Redactor::new(),
            TransportConfig::default(),
            dns,
            DEFAULT_ERROR_RING_CAPACITY,
        )
        .await
        .unwrap();

        let detailed = runner.run_with_details(false).await.unwrap();
        assert!(detailed.thresholds_passed);
        assert_eq!(detailed.threshold_outcomes.len(), 2);
        assert!(detailed.threshold_outcomes.iter().all(|o| o.passed));
        assert!(detailed.service_latency.samples > 0);
        assert!(detailed.service_latency.min_ms > 0.0);
        assert!(detailed.service_latency.max_ms >= detailed.service_latency.p90_ms);

        let report = build_run_report_with_details(&spec, &detailed, 0.25);
        assert_eq!(report.thresholds.len(), 2);
        assert!(report.summary.http_req_duration_ms.min > 0.0);
        assert!(report.summary.http_req_duration_ms.p90 > 0.0);
        assert!(report.timestamp.ends_with('Z'));

        server.abort();
    }

    fn default_run_args(spec: PathBuf) -> RunArgs {
        RunArgs {
            max_cost_nano_usd: None,
            spec,
            dry_run: false,
            smoke: false,
            policy: None,
            allow_loopback: false,
            allow_private_cidrs: false,
            allow_hosts: None,
            max_rps: None,
            max_in_flight: None,
            output_json: None,
            baseline: None,
            min_samples: 100,
            diff_format: "markdown".to_string(),
            tui: false,
            no_tui: true,
            tls_ca: None,
            allow_non_loopback_metrics: false,
            repeat: 1,
            cooldown: "0s".to_string(),
            runs_dir: None,
            tags: Vec::new(),
        }
    }

    #[test]
    fn execute_run_exits_3_for_disabled_features_including_dry_run_and_smoke() {
        let dir = std::env::temp_dir();
        let pid = std::process::id();

        let cases = [
            (
                "grpc",
                "version: \"1\"\nkind: \"grpc\"\ntarget: \"https://grpc.example.com:443\"\ngrpc:\n  reflection: true\nphases:\n  - name: \"p\"\n    executor: \"constant-vus\"\n    vus: 1\n    duration: \"1s\"\nscenarios:\n  - name: \"s\"\n    steps:\n      - grpc:\n          method: \"orders.v1.OrderService/Create\"\n",
            ),
            (
                "ws",
                "version: \"1\"\nkind: \"ws\"\ntarget: \"wss://ws.example.com\"\nphases:\n  - name: \"p\"\n    executor: \"constant-vus\"\n    vus: 1\n    duration: \"1s\"\nscenarios:\n  - name: \"s\"\n    steps:\n      - ws:\n          send_text: \"ping\"\n",
            ),
            (
                "sse",
                "version: \"1\"\nkind: \"sse\"\ntarget: \"https://sse.example.com\"\nphases:\n  - name: \"p\"\n    executor: \"constant-vus\"\n    vus: 1\n    duration: \"1s\"\nscenarios:\n  - name: \"s\"\n    steps:\n      - sse:\n          path: \"/events\"\n",
            ),
            (
                "llm",
                "version: \"1\"\nkind: \"llm\"\ntarget: \"https://llm.example.com\"\nphases:\n  - name: \"p\"\n    executor: \"constant-vus\"\n    vus: 1\n    duration: \"1s\"\nscenarios:\n  - name: \"s\"\n    steps:\n      - sse:\n          path: \"/v1/chat/completions\"\n          json:\n            model: \"test-model\"\n            stream: true\n",
            ),
            (
                "http3",
                "version: \"1\"\nkind: \"http3\"\ntarget: \"https://quic.example.com\"\nphases:\n  - name: \"p\"\n    executor: \"constant-vus\"\n    vus: 1\n    duration: \"1s\"\nscenarios:\n  - name: \"s\"\n    steps:\n      - get: \"/healthz\"\n",
            ),
            (
                "telemetry",
                "version: \"1\"\nkind: \"http\"\ntarget: \"https://api.example.com\"\ntelemetry:\n  otlp:\n    endpoint: \"https://otel.example.com/v1/metrics\"\nphases:\n  - name: \"p\"\n    executor: \"constant-vus\"\n    vus: 1\n    duration: \"1s\"\nscenarios:\n  - name: \"s\"\n    steps:\n      - get: \"/healthz\"\n",
            ),
            (
                "hooks",
                "version: \"1\"\nkind: \"http\"\ntarget: \"https://api.example.com\"\nhooks:\n  before_request: \"fn before_request(req) {}\"\nphases:\n  - name: \"p\"\n    executor: \"constant-vus\"\n    vus: 1\n    duration: \"1s\"\nscenarios:\n  - name: \"s\"\n    steps:\n      - get: \"/healthz\"\n",
            ),
        ];

        for (label, yaml) in cases {
            let path = dir.join(format!("loadbench_run_gate_{pid}_{label}.yaml"));
            std::fs::write(&path, yaml).unwrap();

            for (dry_run, smoke) in [(false, false), (true, false), (false, true)] {
                let mut args = default_run_args(path.clone());
                args.dry_run = dry_run;
                args.smoke = smoke;
                // In both slim builds (UnsupportedFeature) and pre-Phase-2 protocol builds (guard),
                // non-ready specs fail cleanly with ExitCode::from(3).
                if matches!(label, "grpc" | "ws" | "sse") && !cfg!(feature = "protocols")
                    || label == "llm" && !cfg!(feature = "llm")
                    || label == "http3" && !cfg!(feature = "http3")
                    || label == "telemetry" && !cfg!(feature = "telemetry")
                    || label == "hooks" && !cfg!(feature = "scripting")
                {
                    assert_eq!(
                        execute_run(&args),
                        ExitCode::from(3),
                        "{label} (dry_run={dry_run}, smoke={smoke}) must exit 3"
                    );
                }
            }

            let _ = std::fs::remove_file(&path);
        }
    }

    #[cfg(any(not(feature = "http3"), not(feature = "protocols")))]
    #[tokio::test]
    async fn run_async_exits_3_for_ws_and_disabled_features() {
        use loadbench_core::config::SpecKind;

        #[cfg(not(feature = "http3"))]
        {
            let mut h3_spec = minimal_spec(Vec::new());
            h3_spec.kind = SpecKind::Http3;
            let args = default_run_args(PathBuf::from("http3.yaml"));
            assert_eq!(run_async(&args, h3_spec).await, ExitCode::from(3));
        }

        #[cfg(not(feature = "protocols"))]
        {
            use loadbench_core::config::{StepConfig, WsStepConfig};
            let mut ws_spec = minimal_spec(Vec::new());
            ws_spec.kind = SpecKind::Ws;
            ws_spec.target = "wss://ws.example.com".to_string();
            ws_spec.scenarios[0].steps[0] = StepConfig {
                ws: Some(WsStepConfig::default()),
                ..Default::default()
            };
            let ws_args = default_run_args(PathBuf::from("ws.yaml"));
            assert_eq!(run_async(&ws_args, ws_spec).await, ExitCode::from(3));
        }
    }

    #[tokio::test]
    async fn run_async_exits_3_for_unreadable_or_invalid_tls_ca() {
        let dir = std::env::temp_dir();
        let pid = std::process::id();

        let missing_ca = dir.join(format!("loadbench_missing_ca_{pid}.pem"));
        let _ = std::fs::remove_file(&missing_ca);
        let mut missing_args = default_run_args(PathBuf::from("spec.yaml"));
        missing_args.tls_ca = Some(missing_ca);
        assert_eq!(
            run_async(&missing_args, minimal_spec(Vec::new())).await,
            ExitCode::from(3)
        );

        let invalid_ca = dir.join(format!("loadbench_invalid_ca_{pid}.pem"));
        std::fs::write(&invalid_ca, "not a pem certificate").unwrap();
        let mut invalid_args = default_run_args(PathBuf::from("spec.yaml"));
        invalid_args.tls_ca = Some(invalid_ca.clone());
        assert_eq!(
            run_async(&invalid_args, minimal_spec(Vec::new())).await,
            ExitCode::from(3)
        );
        let _ = std::fs::remove_file(&invalid_ca);
    }

    #[cfg(feature = "protocols")]
    pub(crate) async fn spawn_h2c_grpc_echo_server() -> (
        std::net::SocketAddr,
        Arc<std::sync::atomic::AtomicUsize>,
        tokio::task::JoinHandle<()>,
    ) {
        use std::sync::atomic::{AtomicUsize, Ordering};
        use tokio::io::{AsyncReadExt, AsyncWriteExt};

        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let hits = Arc::new(AtomicUsize::new(0));
        let hits_clone = Arc::clone(&hits);

        fn build_h2_frame(frame_type: u8, flags: u8, stream_id: u32, payload: &[u8]) -> Vec<u8> {
            let len = payload.len();
            let mut out = Vec::with_capacity(9 + len);
            out.push(((len >> 16) & 0xff) as u8);
            out.push(((len >> 8) & 0xff) as u8);
            out.push((len & 0xff) as u8);
            out.push(frame_type);
            out.push(flags);
            out.extend_from_slice(&(stream_id & 0x7fff_ffff).to_be_bytes());
            out.extend_from_slice(payload);
            out
        }

        let handle = tokio::spawn(async move {
            loop {
                let Ok((mut stream, _)) = listener.accept().await else {
                    break;
                };
                let hits_conn = Arc::clone(&hits_clone);
                tokio::spawn(async move {
                    let mut preface = [0u8; 24];
                    if stream.read_exact(&mut preface).await.is_err() {
                        return;
                    }
                    // Send empty server SETTINGS frame
                    let _ = stream.write_all(&build_h2_frame(0x04, 0x00, 0, &[])).await;
                    let _ = stream.flush().await;

                    let mut hdr_buf = [0u8; 9];
                    while stream.read_exact(&mut hdr_buf).await.is_ok() {
                        let len = ((hdr_buf[0] as usize) << 16)
                            | ((hdr_buf[1] as usize) << 8)
                            | (hdr_buf[2] as usize);
                        let ftype = hdr_buf[3];
                        let flags = hdr_buf[4];
                        let stream_id = u32::from_be_bytes([
                            hdr_buf[5] & 0x7f,
                            hdr_buf[6],
                            hdr_buf[7],
                            hdr_buf[8],
                        ]);
                        let mut payload = vec![0u8; len];
                        if len > 0 && stream.read_exact(&mut payload).await.is_err() {
                            break;
                        }
                        if ftype == 0x04 && (flags & 0x01) == 0 {
                            // SETTINGS -> send SETTINGS ACK
                            let _ = stream.write_all(&build_h2_frame(0x04, 0x01, 0, &[])).await;
                            let _ = stream.flush().await;
                        } else if ftype == 0x06 && (flags & 0x01) == 0 {
                            // PING -> send PING ACK
                            let _ = stream
                                .write_all(&build_h2_frame(0x06, 0x01, 0, &payload))
                                .await;
                            let _ = stream.flush().await;
                        } else if (ftype == 0x00 || ftype == 0x01)
                            && (flags & 0x01) != 0
                            && stream_id > 0
                        {
                            hits_conn.fetch_add(1, Ordering::SeqCst);
                            // Response HEADERS: :status 200 (0x88), content-type: application/grpc
                            let mut resp_hpack = vec![0x88, 0x0f, 0x10, 16];
                            resp_hpack.extend_from_slice(b"application/grpc");
                            // DATA: 5-byte gRPC prefix (4 bytes proto: EchoReply { message: "ok" })
                            let grpc_body = [0x00, 0x00, 0x00, 0x00, 0x04, 0x0a, 0x02, b'o', b'k'];
                            // Trailers HEADERS: grpc-status: 0
                            let mut trailers = vec![0x00, 11];
                            trailers.extend_from_slice(b"grpc-status");
                            trailers.push(1);
                            trailers.push(b'0');

                            let mut out = Vec::new();
                            out.extend_from_slice(&build_h2_frame(
                                0x01,
                                0x04,
                                stream_id,
                                &resp_hpack,
                            ));
                            out.extend_from_slice(&build_h2_frame(
                                0x00, 0x00, stream_id, &grpc_body,
                            ));
                            out.extend_from_slice(&build_h2_frame(
                                0x01, 0x05, stream_id, &trailers,
                            ));
                            if stream.write_all(&out).await.is_err() {
                                break;
                            }
                            let _ = stream.flush().await;
                        }
                    }
                });
            }
        });

        (addr, hits, handle)
    }

    #[cfg(feature = "protocols")]
    #[test]
    fn cli_execute_run_supports_grpc_dry_run_smoke_and_output_json() {
        use std::sync::atomic::Ordering;

        let (tx, rx) = std::sync::mpsc::channel();
        let (stop_tx, stop_rx) = tokio::sync::oneshot::channel::<()>();
        let server_thread = std::thread::spawn(move || {
            let rt = tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build()
                .unwrap();
            rt.block_on(async move {
                let (addr, hits, handle) = spawn_h2c_grpc_echo_server().await;
                let _ = tx.send((addr, hits));
                let _ = stop_rx.await;
                handle.abort();
            });
        });
        let (addr, hits) = rx.recv().unwrap();

        let dir = std::env::temp_dir();
        let pid = std::process::id();
        let proto_path = dir.join(format!("loadbench_cli_echo_{pid}.proto"));
        std::fs::write(
            &proto_path,
            "syntax = \"proto3\";\npackage test.echo.v1;\nmessage EchoRequest { string message = 1; }\nmessage EchoReply { string message = 1; }\nservice EchoService { rpc Echo (EchoRequest) returns (EchoReply); }\n",
        )
        .unwrap();

        // 1. --dry-run with reflection: true makes zero dials and exits 0.
        let refl_yaml_path = dir.join(format!("loadbench_cli_grpc_refl_{pid}.yaml"));
        std::fs::write(
            &refl_yaml_path,
            format!(
                "version: \"1\"\nkind: \"grpc\"\ntarget: \"http://{addr}\"\ngrpc:\n  reflection: true\nphases:\n  - name: \"p1\"\n    executor: \"constant-vus\"\n    vus: 1\n    duration: \"100ms\"\nscenarios:\n  - name: \"s1\"\n    steps:\n      - grpc:\n          method: \"test.echo.v1.EchoService/Echo\"\n          json:\n            message: \"hi\"\n"
            ),
        )
        .unwrap();
        let mut dry_args = default_run_args(refl_yaml_path.clone());
        dry_args.dry_run = true;
        assert_eq!(execute_run(&dry_args), ExitCode::SUCCESS);
        assert_eq!(hits.load(Ordering::SeqCst), 0);

        // 2. --smoke and full run with --output-json using .proto file.
        let yaml_path = dir.join(format!("loadbench_cli_grpc_{pid}.yaml"));
        let out_json_path = dir.join(format!("loadbench_cli_grpc_out_{pid}.json"));
        std::fs::write(
            &yaml_path,
            format!(
                "version: \"1\"\nkind: \"grpc\"\ntarget: \"http://{addr}\"\ngrpc:\n  proto_files: [\"{}\"]\nphases:\n  - name: \"p1\"\n    executor: \"constant-vus\"\n    vus: 1\n    duration: \"120ms\"\nthresholds:\n  - \"http_req_failed == 0\"\nscenarios:\n  - name: \"s1\"\n    steps:\n      - name: \"echo\"\n        grpc:\n          method: \"test.echo.v1.EchoService/Echo\"\n          metadata:\n            authorization: \"Bearer cli_secret_token_999\"\n          json:\n            message: \"hello\"\n        checks:\n          - grpc_status: 0\n          - jsonpath: \"$.message\"\n            min_len: 1\n",
                proto_path.display()
            ),
        )
        .unwrap();

        let mut smoke_args = default_run_args(yaml_path.clone());
        smoke_args.smoke = true;
        smoke_args.allow_loopback = true;
        assert_eq!(execute_run(&smoke_args), ExitCode::SUCCESS);
        assert_eq!(hits.load(Ordering::SeqCst), 1);

        let mut run_args = default_run_args(yaml_path.clone());
        run_args.allow_loopback = true;
        run_args.output_json = Some(out_json_path.clone());
        assert_eq!(execute_run(&run_args), ExitCode::SUCCESS);
        assert!(hits.load(Ordering::SeqCst) >= 2);

        let report_raw = std::fs::read_to_string(&out_json_path).unwrap();
        let report_val: serde_json::Value = serde_json::from_str(&report_raw).unwrap();
        assert!(report_val["summary"]["http_reqs_total"].as_u64().unwrap() >= 1);
        assert_eq!(
            report_val["summary"]["http_req_failed"].as_u64().unwrap(),
            0
        );

        let _ = std::fs::remove_file(&proto_path);
        let _ = std::fs::remove_file(&refl_yaml_path);
        let _ = std::fs::remove_file(&yaml_path);
        let _ = std::fs::remove_file(&out_json_path);
        let _ = stop_tx.send(());
        let _ = server_thread.join();
    }

    #[cfg(feature = "protocols")]
    fn ws_accept_key(client_key: &str) -> String {
        fn sha1(data: &[u8]) -> [u8; 20] {
            let bit_len = (data.len() as u64) * 8;
            let mut msg = data.to_vec();
            msg.push(0x80);
            while (msg.len() % 64) != 56 {
                msg.push(0);
            }
            msg.extend_from_slice(&bit_len.to_be_bytes());
            let mut h = [
                0x6745_2301u32,
                0xEFCD_AB89,
                0x98BA_DCFE,
                0x1032_5476,
                0xC3D2_E1F0,
            ];
            for chunk in msg.as_chunks::<64>().0 {
                let mut w = [0u32; 80];
                for (i, word) in w[..16].iter_mut().enumerate() {
                    let j = i * 4;
                    *word =
                        u32::from_be_bytes([chunk[j], chunk[j + 1], chunk[j + 2], chunk[j + 3]]);
                }
                for i in 16..80 {
                    w[i] = (w[i - 3] ^ w[i - 8] ^ w[i - 14] ^ w[i - 16]).rotate_left(1);
                }
                let [mut a, mut b, mut c, mut d, mut e] = h;
                for (i, &wi) in w.iter().enumerate() {
                    let (f, k) = match i {
                        0..=19 => ((b & c) | ((!b) & d), 0x5A82_7999u32),
                        20..=39 => (b ^ c ^ d, 0x6ED9_EBA1u32),
                        40..=59 => ((b & c) | (b & d) | (c & d), 0x8F1B_BCDCu32),
                        _ => (b ^ c ^ d, 0xCA62_C1D6u32),
                    };
                    let temp = a
                        .rotate_left(5)
                        .wrapping_add(f)
                        .wrapping_add(e)
                        .wrapping_add(k)
                        .wrapping_add(wi);
                    e = d;
                    d = c;
                    c = b.rotate_left(30);
                    b = a;
                    a = temp;
                }
                h[0] = h[0].wrapping_add(a);
                h[1] = h[1].wrapping_add(b);
                h[2] = h[2].wrapping_add(c);
                h[3] = h[3].wrapping_add(d);
                h[4] = h[4].wrapping_add(e);
            }
            let mut out = [0u8; 20];
            for (i, val) in h.iter().enumerate() {
                out[i * 4..i * 4 + 4].copy_from_slice(&val.to_be_bytes());
            }
            out
        }

        const B64: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
        let combined = format!("{client_key}258EAFA5-E914-47DA-95CA-C5AB0DC85B11");
        let digest = sha1(combined.as_bytes());
        let mut out = String::new();
        for chunk in digest.chunks(3) {
            let b0 = chunk[0] as usize;
            let b1 = chunk.get(1).copied().unwrap_or(0) as usize;
            let b2 = chunk.get(2).copied().unwrap_or(0) as usize;
            let n = (b0 << 16) | (b1 << 8) | b2;
            out.push(B64[(n >> 18) & 63] as char);
            out.push(B64[(n >> 12) & 63] as char);
            out.push(if chunk.len() > 1 {
                B64[(n >> 6) & 63] as char
            } else {
                '='
            });
            out.push(if chunk.len() > 2 {
                B64[n & 63] as char
            } else {
                '='
            });
        }
        out
    }

    #[cfg(feature = "protocols")]
    pub(crate) async fn spawn_ws_echo_server() -> (
        std::net::SocketAddr,
        Arc<std::sync::atomic::AtomicUsize>,
        tokio::task::JoinHandle<()>,
    ) {
        use std::sync::atomic::{AtomicUsize, Ordering};
        use tokio::io::{AsyncReadExt, AsyncWriteExt};

        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let hits = Arc::new(AtomicUsize::new(0));
        let hits_clone = Arc::clone(&hits);

        let handle = tokio::spawn(async move {
            while let Ok((mut stream, _)) = listener.accept().await {
                let hits_conn = Arc::clone(&hits_clone);
                tokio::spawn(async move {
                    let mut req_buf = Vec::new();
                    let mut tmp = [0u8; 1024];
                    loop {
                        let Ok(n) = stream.read(&mut tmp).await else {
                            return;
                        };
                        if n == 0 {
                            return;
                        }
                        req_buf.extend_from_slice(&tmp[..n]);
                        if req_buf.windows(4).any(|w| w == b"\r\n\r\n") {
                            break;
                        }
                    }
                    let req_str = String::from_utf8_lossy(&req_buf);
                    let ws_key = req_str
                        .lines()
                        .find_map(|line| {
                            let (k, v) = line.split_once(':')?;
                            k.trim()
                                .eq_ignore_ascii_case("sec-websocket-key")
                                .then(|| v.trim().to_owned())
                        })
                        .unwrap_or_default();
                    let accept = ws_accept_key(&ws_key);
                    let resp = format!(
                        "HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Accept: {accept}\r\nX-Ws-Server: ok\r\n\r\n"
                    );
                    if stream.write_all(resp.as_bytes()).await.is_err() {
                        return;
                    }

                    loop {
                        let mut hdr = [0u8; 2];
                        if stream.read_exact(&mut hdr).await.is_err() {
                            break;
                        }
                        let opcode = hdr[0] & 0x0f;
                        let masked = (hdr[1] & 0x80) != 0;
                        let len7 = hdr[1] & 0x7f;
                        let len = match len7 {
                            126 => {
                                let mut b = [0u8; 2];
                                if stream.read_exact(&mut b).await.is_err() {
                                    break;
                                }
                                u16::from_be_bytes(b) as usize
                            }
                            127 => {
                                let mut b = [0u8; 8];
                                if stream.read_exact(&mut b).await.is_err() {
                                    break;
                                }
                                u64::from_be_bytes(b) as usize
                            }
                            n => n as usize,
                        };
                        let mut mask = [0u8; 4];
                        if masked && stream.read_exact(&mut mask).await.is_err() {
                            break;
                        }
                        let mut payload = vec![0u8; len];
                        if len > 0 && stream.read_exact(&mut payload).await.is_err() {
                            break;
                        }
                        if masked {
                            for (i, b) in payload.iter_mut().enumerate() {
                                *b ^= mask[i % 4];
                            }
                        }

                        let reply_opcode = match opcode {
                            0x8 => 0x8,
                            0x9 => 0xA,
                            0x1 | 0x2 => {
                                hits_conn.fetch_add(1, Ordering::SeqCst);
                                opcode
                            }
                            _ => continue,
                        };
                        let mut frame = Vec::new();
                        frame.push(0x80 | reply_opcode);
                        if payload.len() < 126 {
                            frame.push(payload.len() as u8);
                        } else {
                            frame.push(126);
                            frame.extend_from_slice(&(payload.len() as u16).to_be_bytes());
                        }
                        frame.extend_from_slice(&payload);
                        if stream.write_all(&frame).await.is_err() {
                            break;
                        }
                        if opcode == 0x8 {
                            break;
                        }
                    }
                });
            }
        });

        (addr, hits, handle)
    }

    #[cfg(feature = "protocols")]
    pub(crate) async fn spawn_sse_server() -> (
        std::net::SocketAddr,
        Arc<std::sync::atomic::AtomicUsize>,
        tokio::task::JoinHandle<()>,
    ) {
        use std::sync::atomic::{AtomicUsize, Ordering};
        use tokio::io::{AsyncReadExt, AsyncWriteExt};

        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let hits = Arc::new(AtomicUsize::new(0));
        let hits_clone = Arc::clone(&hits);

        let handle = tokio::spawn(async move {
            while let Ok((mut stream, _)) = listener.accept().await {
                let hits_conn = Arc::clone(&hits_clone);
                tokio::spawn(async move {
                    let mut req_buf = Vec::new();
                    let mut tmp = [0u8; 1024];
                    loop {
                        let Ok(n) = stream.read(&mut tmp).await else {
                            return;
                        };
                        if n == 0 {
                            return;
                        }
                        req_buf.extend_from_slice(&tmp[..n]);
                        if req_buf.windows(4).any(|w| w == b"\r\n\r\n") {
                            break;
                        }
                    }
                    hits_conn.fetch_add(1, Ordering::SeqCst);
                    let body = "data: {\"seq\":1,\"status\":\"ok\"}\n\ndata: {\"seq\":2,\"status\":\"done\"}\n\n";
                    let resp = format!(
                        "HTTP/1.1 200 OK\r\nContent-Type: text/event-stream\r\nX-Sse-Server: ok\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                        body.len(),
                        body
                    );
                    let _ = stream.write_all(resp.as_bytes()).await;
                    let _ = stream.shutdown().await;
                });
            }
        });

        (addr, hits, handle)
    }

    #[cfg(feature = "protocols")]
    #[test]
    fn cli_execute_run_supports_ws_and_sse_dry_run_smoke_and_output_json() {
        use std::sync::atomic::Ordering;

        let (tx, rx) = std::sync::mpsc::channel();
        let (stop_tx, stop_rx) = tokio::sync::oneshot::channel::<()>();
        let server_thread = std::thread::spawn(move || {
            let rt = tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build()
                .unwrap();
            rt.block_on(async move {
                let (ws_addr, ws_hits, ws_handle) = spawn_ws_echo_server().await;
                let (sse_addr, sse_hits, sse_handle) = spawn_sse_server().await;
                let _ = tx.send((ws_addr, ws_hits, sse_addr, sse_hits));
                let _ = stop_rx.await;
                ws_handle.abort();
                sse_handle.abort();
            });
        });
        let (ws_addr, ws_hits, sse_addr, sse_hits) = rx.recv().unwrap();

        let dir = std::env::temp_dir();
        let pid = std::process::id();

        let ws_yaml = dir.join(format!("loadbench_cli_ws_{pid}.yaml"));
        let ws_out = dir.join(format!("loadbench_cli_ws_out_{pid}.json"));
        std::fs::write(
            &ws_yaml,
            format!(
                "version: \"1\"\nkind: \"ws\"\ntarget: \"ws://{ws_addr}\"\nphases:\n  - name: \"p1\"\n    executor: \"constant-vus\"\n    vus: 1\n    duration: \"100ms\"\nthresholds:\n  - \"http_req_failed == 0\"\nscenarios:\n  - name: \"s1\"\n    steps:\n      - name: \"ws_echo\"\n        ws:\n          path: \"/chat\"\n          send_text: '{{\"msg\":\"hello\"}}'\n          frames: 1\n        checks:\n          - jsonpath: \"$.msg\"\n            min_len: 1\n"
            ),
        )
        .unwrap();

        let mut ws_dry = default_run_args(ws_yaml.clone());
        ws_dry.dry_run = true;
        assert_eq!(execute_run(&ws_dry), ExitCode::SUCCESS);
        assert_eq!(ws_hits.load(Ordering::SeqCst), 0);

        let mut ws_smoke = default_run_args(ws_yaml.clone());
        ws_smoke.smoke = true;
        ws_smoke.allow_loopback = true;
        assert_eq!(execute_run(&ws_smoke), ExitCode::SUCCESS);
        assert_eq!(ws_hits.load(Ordering::SeqCst), 1);

        let mut ws_run = default_run_args(ws_yaml.clone());
        ws_run.allow_loopback = true;
        ws_run.output_json = Some(ws_out.clone());
        assert_eq!(execute_run(&ws_run), ExitCode::SUCCESS);
        assert!(ws_hits.load(Ordering::SeqCst) >= 2);
        let ws_report: serde_json::Value =
            serde_json::from_str(&std::fs::read_to_string(&ws_out).unwrap()).unwrap();
        assert!(ws_report["summary"]["http_reqs_total"].as_u64().unwrap() >= 1);
        assert_eq!(ws_report["summary"]["http_req_failed"].as_u64().unwrap(), 0);

        let sse_yaml = dir.join(format!("loadbench_cli_sse_{pid}.yaml"));
        let sse_out = dir.join(format!("loadbench_cli_sse_out_{pid}.json"));
        std::fs::write(
            &sse_yaml,
            format!(
                "version: \"1\"\nkind: \"sse\"\ntarget: \"http://{sse_addr}\"\nphases:\n  - name: \"p1\"\n    executor: \"constant-vus\"\n    vus: 1\n    duration: \"100ms\"\nthresholds:\n  - \"http_req_failed == 0\"\nscenarios:\n  - name: \"s1\"\n    steps:\n      - name: \"events\"\n        sse:\n          method: \"POST\"\n          path: \"/events\"\n          json:\n            topic: \"updates\"\n        checks:\n          - status: 200\n          - min_events: 2\n          - max_events: 2\n          - jsonpath: \"$[-1].status\"\n            min_len: 1\n"
            ),
        )
        .unwrap();

        let mut sse_dry = default_run_args(sse_yaml.clone());
        sse_dry.dry_run = true;
        assert_eq!(execute_run(&sse_dry), ExitCode::SUCCESS);
        assert_eq!(sse_hits.load(Ordering::SeqCst), 0);

        let mut sse_smoke = default_run_args(sse_yaml.clone());
        sse_smoke.smoke = true;
        sse_smoke.allow_loopback = true;
        assert_eq!(execute_run(&sse_smoke), ExitCode::SUCCESS);
        assert_eq!(sse_hits.load(Ordering::SeqCst), 1);

        let mut sse_run = default_run_args(sse_yaml.clone());
        sse_run.allow_loopback = true;
        sse_run.output_json = Some(sse_out.clone());
        assert_eq!(execute_run(&sse_run), ExitCode::SUCCESS);
        assert!(sse_hits.load(Ordering::SeqCst) >= 2);
        let sse_report: serde_json::Value =
            serde_json::from_str(&std::fs::read_to_string(&sse_out).unwrap()).unwrap();
        assert!(sse_report["summary"]["http_reqs_total"].as_u64().unwrap() >= 1);
        assert_eq!(
            sse_report["summary"]["http_req_failed"].as_u64().unwrap(),
            0
        );

        let _ = std::fs::remove_file(&ws_yaml);
        let _ = std::fs::remove_file(&ws_out);
        let _ = std::fs::remove_file(&sse_yaml);
        let _ = std::fs::remove_file(&sse_out);
        let _ = stop_tx.send(());
        let _ = server_thread.join();
    }

    #[cfg(feature = "http3")]
    pub(crate) fn spawn_h3_echo_server() -> (
        std::net::SocketAddr,
        String,
        Arc<std::sync::atomic::AtomicUsize>,
        tokio::task::JoinHandle<()>,
    ) {
        use std::net::{IpAddr, Ipv4Addr, SocketAddr};
        use std::sync::atomic::{AtomicUsize, Ordering};

        use bytes::Bytes;
        use http::{Response, StatusCode};
        use loadbench_core::transport::install_rustls_ring_provider;
        use quinn::crypto::rustls::QuicServerConfig;
        use rustls::pki_types::pem::PemObject;
        use rustls::pki_types::{CertificateDer, PrivateKeyDer};

        install_rustls_ring_provider();
        let cert = rcgen::generate_simple_self_signed(vec![
            "127.0.0.1".to_owned(),
            "localhost".to_owned(),
        ])
        .expect("generate self-signed cert");
        let cert_pem = cert.cert.pem();
        let key_pem = cert.key_pair.serialize_pem();
        let certs: Vec<CertificateDer<'static>> =
            CertificateDer::pem_slice_iter(cert_pem.as_bytes())
                .collect::<Result<Vec<_>, _>>()
                .expect("parse cert pem");
        let key = PrivateKeyDer::from_pem_slice(key_pem.as_bytes()).expect("parse key pem");

        let mut server_tls = rustls::ServerConfig::builder()
            .with_no_client_auth()
            .with_single_cert(certs, key)
            .expect("server tls config");
        server_tls.alpn_protocols = vec![b"h3".to_vec()];
        let quic_server_cfg = QuicServerConfig::try_from(server_tls).expect("quic server config");
        let server_cfg = quinn::ServerConfig::with_crypto(Arc::new(quic_server_cfg));

        let bind_addr = SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0);
        let server_endpoint =
            quinn::Endpoint::server(server_cfg, bind_addr).expect("bind h3 server");
        let server_addr = server_endpoint.local_addr().expect("local addr");
        let hits = Arc::new(AtomicUsize::new(0));
        let hits_clone = Arc::clone(&hits);

        let handle = tokio::spawn(async move {
            while let Some(incoming) = server_endpoint.accept().await {
                let hits_conn = Arc::clone(&hits_clone);
                tokio::spawn(async move {
                    let Ok(conn) = incoming.await else {
                        return;
                    };
                    let Ok(mut h3_conn) =
                        h3::server::Connection::new(h3_quinn::Connection::new(conn)).await
                    else {
                        return;
                    };
                    while let Ok(Some(resolver)) = h3_conn.accept().await {
                        let Ok((req, mut stream)) = resolver.resolve_request().await else {
                            break;
                        };
                        hits_conn.fetch_add(1, Ordering::SeqCst);
                        let method = req.method().as_str().to_owned();
                        let path = req.uri().path().to_owned();
                        let alt_svc_val =
                            format!(r#"h3=":{port}"; ma=86400"#, port = server_addr.port());
                        let resp = Response::builder()
                            .status(StatusCode::OK)
                            .header("content-type", "application/json")
                            .header("alt-svc", alt_svc_val)
                            .body(())
                            .expect("response");
                        if stream.send_response(resp).await.is_err() {
                            break;
                        }
                        let payload = serde_json::json!({
                            "method": method,
                            "path": path,
                            "secret_token": "h3_cli_secret_tok_999",
                        })
                        .to_string();
                        if stream.send_data(Bytes::from(payload)).await.is_err() {
                            break;
                        }
                        let _ = stream.finish().await;
                    }
                });
            }
        });

        (server_addr, cert_pem, hits, handle)
    }

    #[cfg(feature = "http3")]
    #[test]
    fn cli_execute_run_supports_http3_dry_run_smoke_tls_ca_and_output_json() {
        use std::sync::atomic::Ordering;

        let (tx, rx) = std::sync::mpsc::channel();
        let (stop_tx, stop_rx) = tokio::sync::oneshot::channel::<()>();
        let server_thread = std::thread::spawn(move || {
            let rt = tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build()
                .unwrap();
            rt.block_on(async move {
                let (addr, cert_pem, hits, handle) = spawn_h3_echo_server();
                let _ = tx.send((addr, cert_pem, hits));
                let _ = stop_rx.await;
                handle.abort();
            });
        });
        let (addr, cert_pem, hits) = rx.recv().unwrap();

        let dir = std::env::temp_dir();
        let pid = std::process::id();
        let ca_path = dir.join(format!("loadbench_cli_h3_ca_{pid}.pem"));
        let yaml_path = dir.join(format!("loadbench_cli_h3_{pid}.yaml"));
        let out_json_path = dir.join(format!("loadbench_cli_h3_out_{pid}.json"));
        std::fs::write(&ca_path, &cert_pem).unwrap();
        std::fs::write(
            &yaml_path,
            format!(
                "version: \"1\"\nkind: \"http3\"\ntarget: \"https://{addr}\"\nphases:\n  - name: \"p1\"\n    executor: \"constant-vus\"\n    vus: 1\n    duration: \"120ms\"\nthresholds:\n  - \"http_req_failed == 0\"\nscenarios:\n  - name: \"s1\"\n    steps:\n      - name: \"health\"\n        get: \"/healthz\"\n        extract:\n          tok:\n            path: \"$.secret_token\"\n            secret: true\n        checks:\n          - status: 200\n          - jsonpath: \"$.path\"\n            min_len: 1\n"
            ),
        )
        .unwrap();

        // 1. --dry-run makes zero QUIC dials and exits 0.
        let mut dry_args = default_run_args(yaml_path.clone());
        dry_args.dry_run = true;
        dry_args.tls_ca = Some(ca_path.clone());
        assert_eq!(execute_run(&dry_args), ExitCode::SUCCESS);
        assert_eq!(hits.load(Ordering::SeqCst), 0);

        // 2. --smoke --allow-loopback --tls-ca executes 1 request and exits 0.
        let mut smoke_args = default_run_args(yaml_path.clone());
        smoke_args.smoke = true;
        smoke_args.allow_loopback = true;
        smoke_args.tls_ca = Some(ca_path.clone());
        assert_eq!(execute_run(&smoke_args), ExitCode::SUCCESS);
        assert_eq!(hits.load(Ordering::SeqCst), 1);

        // 3. Full run --allow-loopback --tls-ca --output-json succeeds and writes valid JSON report.
        let mut run_args = default_run_args(yaml_path.clone());
        run_args.allow_loopback = true;
        run_args.tls_ca = Some(ca_path.clone());
        run_args.output_json = Some(out_json_path.clone());
        assert_eq!(execute_run(&run_args), ExitCode::SUCCESS);
        assert!(hits.load(Ordering::SeqCst) >= 2);

        let report_raw = std::fs::read_to_string(&out_json_path).unwrap();
        let report_val: serde_json::Value = serde_json::from_str(&report_raw).unwrap();
        assert!(report_val["summary"]["http_reqs_total"].as_u64().unwrap() >= 1);
        assert_eq!(
            report_val["summary"]["http_req_failed"].as_u64().unwrap(),
            0
        );
        assert!(!report_raw.contains("h3_cli_secret_tok_999"));

        let _ = std::fs::remove_file(&ca_path);
        let _ = std::fs::remove_file(&yaml_path);
        let _ = std::fs::remove_file(&out_json_path);
        let _ = stop_tx.send(());
        let _ = server_thread.join();
    }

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

    #[cfg(feature = "telemetry")]
    #[test]
    fn execute_run_exits_3_for_non_loopback_metrics_and_telemetry_ssrf() {
        let dir = std::env::temp_dir();
        let pid = std::process::id();

        // 1. Non-loopback metrics_server.bind without --allow-non-loopback-metrics -> exit 3
        //    in normal run, --dry-run, and --smoke.
        for bind in ["0.0.0.0:9090", "[::]:9090"] {
            let path = dir.join(format!(
                "loadbench_run_non_loopback_{pid}_{}.yaml",
                bind.replace([':', '[', ']'], "_")
            ));
            let yaml = format!(
                "version: \"1\"\nkind: \"http\"\ntarget: \"https://api.example.com\"\ntelemetry:\n  metrics_server:\n    bind: \"{bind}\"\nphases:\n  - name: \"p\"\n    executor: \"constant-vus\"\n    vus: 1\n    duration: \"1s\"\nscenarios:\n  - name: \"s\"\n    steps:\n      - get: \"/healthz\"\n"
            );
            std::fs::write(&path, yaml).unwrap();

            for (dry, smoke) in [(false, false), (true, false), (false, true)] {
                let mut args = default_run_args(path.clone());
                args.dry_run = dry;
                args.smoke = smoke;
                assert_eq!(
                    execute_run(&args),
                    ExitCode::from(3),
                    "bind={bind} dry={dry} smoke={smoke}"
                );
            }

            // With --allow-non-loopback-metrics, --dry-run passes validation (no bind in dry_run).
            let mut allowed_dry = default_run_args(path.clone());
            allowed_dry.dry_run = true;
            allowed_dry.allow_non_loopback_metrics = true;
            assert_eq!(execute_run(&allowed_dry), ExitCode::SUCCESS);

            let _ = std::fs::remove_file(&path);
        }

        // 2. Telemetry SSRF (metadata IP) fails run and --dry-run with exit code 3.
        let ssrf_path = dir.join(format!("loadbench_run_tel_ssrf_{pid}.yaml"));
        std::fs::write(
            &ssrf_path,
            "version: \"1\"\nkind: \"http\"\ntarget: \"https://api.example.com\"\nsafety:\n  allow_hosts: [\"api.example.com\", \"169.254.169.254\"]\ntelemetry:\n  otlp:\n    endpoint: \"http://169.254.169.254/v1/metrics\"\nphases:\n  - name: \"p\"\n    executor: \"constant-vus\"\n    vus: 1\n    duration: \"1s\"\nscenarios:\n  - name: \"s\"\n    steps:\n      - get: \"/healthz\"\n",
        )
        .unwrap();
        for dry in [false, true] {
            let mut args = default_run_args(ssrf_path.clone());
            args.dry_run = dry;
            assert_eq!(execute_run(&args), ExitCode::from(3));
        }
        let _ = std::fs::remove_file(&ssrf_path);

        // 3. Swarm Note N1: spec.safety.allow_hosts does NOT block external telemetry collector in --dry-run.
        let n1_path = dir.join(format!("loadbench_run_tel_n1_{pid}.yaml"));
        std::fs::write(
            &n1_path,
            "version: \"1\"\nkind: \"http\"\ntarget: \"https://api.example.com\"\nsafety:\n  allow_hosts: [\"api.example.com\"]\ntelemetry:\n  prometheus_remote_write:\n    endpoint: \"https://prom.collector.example.org/api/v1/write\"\n  otlp:\n    endpoint: \"https://otel.collector.example.org/v1/metrics\"\nphases:\n  - name: \"p\"\n    executor: \"constant-vus\"\n    vus: 1\n    duration: \"1s\"\nscenarios:\n  - name: \"s\"\n    steps:\n      - get: \"/healthz\"\n",
        )
        .unwrap();
        let mut n1_dry = default_run_args(n1_path.clone());
        n1_dry.dry_run = true;
        assert_eq!(execute_run(&n1_dry), ExitCode::SUCCESS);
        let _ = std::fs::remove_file(&n1_path);
    }

    #[cfg(feature = "scripting")]
    #[test]
    fn execute_run_exits_3_for_rhai_compile_missing_path_unknown_jump_and_zero_policy() {
        let dir = std::env::temp_dir();
        let pid = std::process::id();

        let compile_err_path = dir.join(format!("loadbench_run_rhai_compile_{pid}.yaml"));
        std::fs::write(
            &compile_err_path,
            "version: \"1\"\nkind: \"http\"\ntarget: \"https://api.example.com\"\nphases:\n  - name: \"p\"\n    executor: \"constant-vus\"\n    vus: 1\n    duration: \"1s\"\nscenarios:\n  - name: \"s\"\n    steps:\n      - name: \"s1\"\n        get: \"/healthz\"\n        hooks:\n          before_request:\n            script: \"let x = ???;\"\n",
        )
        .unwrap();

        let missing_rhai_path = dir.join(format!("loadbench_run_rhai_missing_{pid}.yaml"));
        std::fs::write(
            &missing_rhai_path,
            format!(
                "version: \"1\"\nkind: \"http\"\ntarget: \"https://api.example.com\"\nphases:\n  - name: \"p\"\n    executor: \"constant-vus\"\n    vus: 1\n    duration: \"1s\"\nscenarios:\n  - name: \"s\"\n    steps:\n      - name: \"s1\"\n        get: \"/healthz\"\n        hooks:\n          before_request:\n            path: \"{}\"\n",
                dir.join(format!("does_not_exist_{pid}.rhai")).display()
            ),
        )
        .unwrap();

        let unknown_jump_path = dir.join(format!("loadbench_run_rhai_jump_{pid}.yaml"));
        std::fs::write(
            &unknown_jump_path,
            "version: \"1\"\nkind: \"http\"\ntarget: \"https://api.example.com\"\nphases:\n  - name: \"p\"\n    executor: \"constant-vus\"\n    vus: 1\n    duration: \"1s\"\nscenarios:\n  - name: \"s\"\n    steps:\n      - name: \"s1\"\n        get: \"/healthz\"\n        hooks:\n          after_response:\n            script: \"resp.jump_to(\\\"nonexistent_step\\\");\"\n",
        )
        .unwrap();

        for path in [&compile_err_path, &missing_rhai_path, &unknown_jump_path] {
            for (dry_run, smoke) in [(true, false), (false, true), (false, false)] {
                let mut args = default_run_args(path.clone());
                args.dry_run = dry_run;
                args.smoke = smoke;
                assert_eq!(
                    execute_run(&args),
                    ExitCode::from(3),
                    "expected exit 3 for {} (dry_run={dry_run}, smoke={smoke})",
                    path.display()
                );
            }
        }

        // Valid hooked spec with --policy max_hook_operations: 0 exits 3; without it, --dry-run exits 0.
        let valid_hook_path = dir.join(format!("loadbench_run_rhai_valid_{pid}.yaml"));
        std::fs::write(
            &valid_hook_path,
            "version: \"1\"\nkind: \"http\"\ntarget: \"https://api.example.com\"\nphases:\n  - name: \"p\"\n    executor: \"constant-vus\"\n    vus: 1\n    duration: \"1s\"\nscenarios:\n  - name: \"s\"\n    steps:\n      - name: \"s1\"\n        get: \"/healthz\"\n        hooks:\n          before_request:\n            script: \"\\\"continue\\\"\"\n",
        )
        .unwrap();
        let zero_policy_path = dir.join(format!("loadbench_run_rhai_zero_policy_{pid}.yaml"));
        std::fs::write(&zero_policy_path, "max_hook_operations: 0\n").unwrap();

        let mut zero_args = default_run_args(valid_hook_path.clone());
        zero_args.dry_run = true;
        zero_args.policy = Some(zero_policy_path.clone());
        assert_eq!(execute_run(&zero_args), ExitCode::from(3));

        let mut ok_dry = default_run_args(valid_hook_path.clone());
        ok_dry.dry_run = true;
        assert_eq!(execute_run(&ok_dry), ExitCode::SUCCESS);

        for p in [
            &compile_err_path,
            &missing_rhai_path,
            &unknown_jump_path,
            &valid_hook_path,
            &zero_policy_path,
        ] {
            let _ = std::fs::remove_file(p);
        }
    }

    #[cfg(not(feature = "scripting"))]
    #[test]
    fn execute_run_exits_3_for_hooks_when_scripting_disabled() {
        let dir = std::env::temp_dir();
        let pid = std::process::id();
        let hooked_path = dir.join(format!("loadbench_run_rhai_disabled_{pid}.yaml"));
        std::fs::write(
            &hooked_path,
            "version: \"1\"\nkind: \"http\"\ntarget: \"https://api.example.com\"\nphases:\n  - name: \"p\"\n    executor: \"constant-vus\"\n    vus: 1\n    duration: \"1s\"\nscenarios:\n  - name: \"s\"\n    steps:\n      - name: \"s1\"\n        get: \"/healthz\"\n        hooks:\n          before_request:\n            script: \"\\\"continue\\\"\"\n",
        )
        .unwrap();

        for (dry_run, smoke) in [(true, false), (false, true), (false, false)] {
            let mut args = default_run_args(hooked_path.clone());
            args.dry_run = dry_run;
            args.smoke = smoke;
            assert_eq!(
                execute_run(&args),
                ExitCode::from(3),
                "expected exit 3 when scripting disabled (dry_run={dry_run}, smoke={smoke})"
            );
        }
        let _ = std::fs::remove_file(&hooked_path);
    }

    #[test]
    fn repeat_ceiling_only_applies_when_configured() {
        let now = std::time::Instant::now();
        assert!(!repeat_ceiling_reached(now, None));
        assert!(!repeat_ceiling_reached(now, Some(3600)));
        assert!(repeat_ceiling_reached(now, Some(0)));
        assert!(!cooldown_exceeds_repeat_ceiling(
            now,
            std::time::Duration::from_secs(10),
            None
        ));
        assert!(cooldown_exceeds_repeat_ceiling(
            now,
            std::time::Duration::from_secs(10),
            Some(1)
        ));
        assert!(!cooldown_exceeds_repeat_ceiling(
            now,
            std::time::Duration::from_millis(100),
            Some(3600)
        ));
    }

    #[test]
    fn build_repeat_run_samples_preserves_run_summary_metrics_and_co_latency() {
        let spec = minimal_spec(Vec::new());
        let detailed = DetailedRunSummary {
            summary: make_summary(10.0, 20.0, 30.0),
            service_latency: loadbench_core::engine::LatencyStatsMs {
                samples: 200,
                min_ms: 1.0,
                mean_ms: 10.0,
                p50_ms: 10.0,
                p90_ms: 18.0,
                p95_ms: 20.0,
                p99_ms: 30.0,
                p999_ms: 35.0,
                max_ms: 40.0,
            },
            co_latency: loadbench_core::engine::LatencyStatsMs {
                samples: 200,
                min_ms: 1.5,
                mean_ms: 12.0,
                p50_ms: 11.0,
                p90_ms: 22.0,
                p95_ms: 25.0,
                p99_ms: 35.0,
                p999_ms: 40.0,
                max_ms: 45.0,
            },
            scenario_stats: std::collections::BTreeMap::new(),
            thresholds_passed: true,
            threshold_outcomes: Vec::new(),
        };

        let samples = build_repeat_run_samples(&spec, &[(detailed, 1.0)]);
        assert_eq!(samples.len(), 1);
        let co = samples[0]
            .metrics
            .get("iteration_co_duration")
            .expect("iteration_co_duration preserved in RepeatRunSample.metrics");
        assert_eq!(co.unit, "ms");
        assert_eq!(co.stats.samples, 200);
        assert!((co.stats.p95 - 25.0).abs() < f64::EPSILON);
    }

    #[test]
    fn assemble_run_report_populates_llm_metrics_and_evaluates_llm_thresholds() {
        let stats = |v: f64| loadbench_core::engine::LatencyStatsMs {
            samples: 4,
            min_ms: v,
            mean_ms: v,
            p50_ms: v,
            p90_ms: v,
            p95_ms: v,
            p99_ms: v,
            p999_ms: v,
            max_ms: v,
        };
        let mut llm = loadbench_core::metrics::LlmTelemetrySummary {
            calls: 4,
            rate_limited: 1,
            input_tokens: 400,
            output_tokens: 80,
            ttft: stats(120.0),
            itl: stats(15.0),
            tpot: stats(18.0),
            e2e: stats(900.0),
            output_tokens_per_sec: 40.0,
            input_tokens_per_sec: 200.0,
            tool_calls_total: 2,
            tool_calls_valid: 1,
            ..Default::default()
        };
        llm.finish_reasons.insert("stop".into(), 2);
        llm.finish_reasons.insert("tool_calls".into(), 1);
        let mut summary = make_summary(10.0, 20.0, 30.0);
        summary.llm = Some(llm.clone());
        let spec = minimal_spec(vec![
            "llm_ttft{quantile:p95} < 200ms".into(),
            "llm_tpot < 10ms".into(),
            "llm_tokens_per_sec > 30".into(),
            "llm_tool_call_valid_rate >= 0.5".into(),
            "llm_rate_limited == 0".into(),
        ]);
        let report = build_run_report(&spec, &summary, 2.0);
        let m = &report.summary.metrics;
        assert_eq!(m["llm_ttft"].unit, "ms");
        assert!((m["llm_ttft"].stats.p95 - 120.0).abs() < f64::EPSILON);
        assert_eq!(m["llm_ttft"].stats.samples, 4);
        assert!((m["llm_tpot"].stats.p50 - 18.0).abs() < f64::EPSILON);
        assert!((m["llm_itl"].stats.p99 - 15.0).abs() < f64::EPSILON);
        assert_eq!(m["llm_tokens_per_sec"].unit, "tok/s");
        assert!((m["llm_tokens_per_sec"].stats.p95 - 40.0).abs() < f64::EPSILON);
        assert!((m["llm_input_tokens_per_sec"].stats.mean - 200.0).abs() < f64::EPSILON);
        assert!((m["llm_tool_call_valid_rate"].stats.p50 - 0.5).abs() < f64::EPSILON);
        assert!((m["llm_rate_limited"].stats.max - 1.0).abs() < f64::EPSILON);
        assert!((m["llm_finish_reason:stop"].stats.p50 - 2.0).abs() < f64::EPSILON);
        assert!((m["llm_output_tokens"].stats.p50 - 80.0).abs() < f64::EPSILON);
        // Compare / baseline_diff read the same entries.
        assert_eq!(
            report
                .metric_stats("llm_ttft")
                .and_then(|s| s.quantile("p95")),
            Some(120.0)
        );
        let passed: Vec<bool> = report.thresholds.iter().map(|t| t.passed).collect();
        assert_eq!(passed, vec![true, false, true, true, false]);
        assert_eq!(report.thresholds[0].actual.as_deref(), Some("120.000ms"));

        // Empty distributions are omitted; no tool calls means no valid-rate entry.
        let empty = llm_report_metrics(&loadbench_core::metrics::LlmTelemetrySummary {
            calls: 1,
            ..Default::default()
        });
        assert!(!empty.contains_key("llm_ttft"));
        assert!(!empty.contains_key("llm_tool_call_valid_rate"));
        assert!(empty.contains_key("llm_requests"));
        let line = format_llm_summary_line(&llm);
        assert!(
            line.contains("ttft_p95=120.00ms") && line.contains("finish={stop:2,tool_calls:1}")
        );

        // Without LLM telemetry the report carries no llm_* metrics and llm thresholds fail closed.
        let report = build_run_report(&spec, &make_summary(10.0, 20.0, 30.0), 2.0);
        assert!(
            report
                .summary
                .metrics
                .keys()
                .all(|k| !k.starts_with("llm_"))
        );
        assert!(!report.thresholds[0].passed);
        assert!(
            report.thresholds[4].passed,
            "llm_rate_limited is 0 with no LLM calls"
        );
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

    #[cfg(feature = "wasm-hooks")]
    #[test]
    fn exit_code_for_runner_error_maps_wasm_hook_to_3() {
        let err = RunnerError::WasmHook(loadbench_core::scripting::WasmHookError::Trap(
            "trap".to_string(),
        ));
        assert_eq!(exit_code_for_runner_error(&err), ExitCode::from(3));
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
}

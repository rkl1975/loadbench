//! Execution orchestration for `loadbench run`.

use std::io::IsTerminal;
use std::process::ExitCode;
use std::sync::Arc;

use loadbench_core::config::{self, ConfigError, EnvOptions, ProcessEnv, Spec};
use loadbench_core::engine::{DetailedRunSummary, RunnerError, RunnerOptions, ScenarioRunner};
use loadbench_core::metrics::DEFAULT_ERROR_RING_CAPACITY;
use loadbench_core::safety::{
    OperatorCliOverrides, OperatorPolicy, Redactor, ssrf_policy_for_telemetry,
};
use loadbench_core::transport::{
    DnsMode, DnsResolver, PoolMode, TransportConfig, TransportTimeouts,
};

use super::args::{RunArgs, validate_metrics_server_bind};
use super::repeat::{
    build_repeat_run_samples, cooldown_exceeds_repeat_ceiling, repeat_ceiling_reached,
    representative_run_index,
};
use super::report::{
    build_run_report_with_details, evaluate_baseline_diff, format_llm_summary_line,
    persist_to_history,
};
use crate::commands::common::{
    RunOutcomeError, build_ssrf_policy, exit_code_for_runner_error, load_tls_ca_pem,
    print_config_error, print_unsupported_feature_error,
};
use crate::exit_codes::{self, SigintLatch};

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

pub(super) async fn run_async(args: &RunArgs, spec: Spec) -> ExitCode {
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

    let timeouts = match TransportTimeouts::try_from(&spec.timeouts) {
        Ok(t) => t,
        Err(e) => {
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

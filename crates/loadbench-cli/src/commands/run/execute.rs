//! Execution orchestration for `loadbench run`.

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
use super::finalize::{finalize_load_run, run_once, should_use_tui};
use super::repeat::{cooldown_exceeds_repeat_ceiling, repeat_ceiling_reached};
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
        Ok(runs) => finalize_load_run(
            args,
            &spec,
            &redactor,
            diff_format,
            runs,
            sigint_seen,
            late_error_code,
        ),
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

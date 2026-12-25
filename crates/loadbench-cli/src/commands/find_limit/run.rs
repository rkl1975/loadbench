//! Execution driver and report emission for `loadbench find-limit`.

use std::process::ExitCode;
use std::sync::Arc;
use std::time::Duration;

use loadbench_core::config::{self, ConfigError, EnvOptions, ProcessEnv, Spec};
use loadbench_core::engine::find_limit::{
    FindLimitConfig, FindLimitError, RunnerFuture, RunnerProbeExecutor, run_find_limit,
};
use loadbench_core::engine::{RunnerError, RunnerOptions, ScenarioRunner};
use loadbench_core::metrics::DEFAULT_ERROR_RING_CAPACITY;
use loadbench_core::safety::{
    OperatorCliOverrides, OperatorPolicy, Redactor, ssrf_policy_for_telemetry,
    ssrf_policy_from_effective,
};
use loadbench_core::transport::{
    DnsMode, DnsResolver, PoolMode, TransportConfig, TransportTimeouts,
};
use loadbench_report::capacity::build_capacity_report;

use super::args::{FindLimitArgs, search_config};
use super::executor::{LatchedProbeError, LatchedProbeExecutor, exit_code_for_outcome};
use crate::commands::common::{
    exit_code_for_runner_error, load_tls_ca_pem, print_config_error,
    print_unsupported_feature_error,
};
use crate::commands::run::{
    build_run_report_with_details, post_run_error_exit_code, validate_metrics_server_bind,
};
use crate::exit_codes::{self, SigintForwarder, SigintLatch};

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

    let ssrf_policy = ssrf_policy_from_effective(&effective);
    let timeouts = match TransportTimeouts::try_from(&spec.timeouts) {
        Ok(t) => t,
        Err(e) => {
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

    // Probes and cooldowns react to SIGINT only through this latch: it records it, so the exit
    // code can tell an operator interrupt (130) from a breaker abort (2), and forwards it to
    // the probe that is running (see `LatchedProbeExecutor`).
    let sigint_latch = SigintLatch::spawn();
    // Forwarder for the current probe's runner; replacing it stops forwarding to the previous.
    let probe_forwarder: Arc<std::sync::Mutex<Option<SigintForwarder>>> = Arc::default();

    let factory = {
        let effective = effective.clone();
        let ssrf_policy = ssrf_policy.clone();
        let redactor = redactor.clone();
        let dns = Arc::clone(&dns);
        let sigint_source = sigint_latch.source();
        let probe_forwarder = Arc::clone(&probe_forwarder);
        move |probe_spec: Spec| -> RunnerFuture {
            let effective = effective.clone();
            let ssrf_policy = ssrf_policy.clone();
            let redactor = redactor.clone();
            let transport_config = transport_config.clone();
            let dns = Arc::clone(&dns);
            let runner_options = runner_options.clone();
            let sigint_source = Arc::clone(&sigint_source);
            let probe_forwarder = Arc::clone(&probe_forwarder);
            Box::pin(async move {
                let runner = ScenarioRunner::new_with_options(
                    probe_spec,
                    effective,
                    Some(ssrf_policy),
                    redactor,
                    transport_config,
                    dns,
                    DEFAULT_ERROR_RING_CAPACITY,
                    runner_options,
                )
                .await?;
                let forwarder = exit_codes::forward_sigints(
                    sigint_source,
                    Arc::clone(runner.shutdown_signal()),
                );
                *probe_forwarder
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner) = Some(forwarder);
                Ok(runner)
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

    let mut executor = LatchedProbeExecutor {
        inner: RunnerProbeExecutor::new(spec.clone(), factory, false),
        latch: &sigint_latch,
    };
    let result = run_find_limit(&config, &mut executor).await;
    drop(
        probe_forwarder
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .take(),
    );
    let outcome = match result {
        Ok(o) => o,
        Err(FindLimitError::Config(msg)) => {
            eprintln!("error: {msg}");
            return ExitCode::from(3);
        }
        Err(FindLimitError::Probe {
            error: LatchedProbeError::Interrupted,
            probes,
        }) => {
            eprintln!(
                "find-limit: received SIGINT before probe {} started; stopping",
                probes.len()
            );
            return exit_codes::exit(exit_codes::SIGINT);
        }
        Err(FindLimitError::Probe {
            error: LatchedProbeError::Probe(error),
            probes,
        }) => {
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
    let details = executor.inner.into_details();
    exit_codes::print_sigint_supersedes_abort_note(
        sigint,
        details.iter().any(|d| d.summary.aborted_by_circuit_breaker),
    );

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
                    return exit_codes::exit(post_run_error_exit_code(
                        sigint,
                        exit_codes::INTERNAL,
                    ));
                }
            };
            if let Err(err) = std::fs::write(out_path, json) {
                eprintln!("error: failed to write '{}': {err}", out_path.display());
                return exit_codes::exit(post_run_error_exit_code(sigint, exit_codes::INTERNAL));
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
                    return exit_codes::exit(post_run_error_exit_code(
                        sigint,
                        exit_codes::INTERNAL,
                    ));
                }
            }
        }
    }

    exit_code_for_outcome(&outcome, sigint)
}

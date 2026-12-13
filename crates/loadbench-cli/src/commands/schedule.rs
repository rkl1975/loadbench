//! `loadbench schedule` cron runner and SLO regression alert command.

use std::path::PathBuf;
use std::process::ExitCode;
use std::sync::Arc;
use std::time::{Instant, SystemTime};

use clap::Args;
use loadbench_core::config::{self, ConfigError, EnvOptions, ProcessEnv, Spec};
use loadbench_core::engine::{DetailedRunSummary, RunnerError, RunnerOptions, ScenarioRunner};
use loadbench_core::metrics::DEFAULT_ERROR_RING_CAPACITY;
use loadbench_core::safety::{
    OperatorCliOverrides, OperatorPolicy, Redactor, SsrfPolicy, ssrf_policy_for_telemetry,
};
use loadbench_core::schedule::{AlertDispatcher, AlertEvent, AlertFormat, CronExpr};
use loadbench_core::transport::{
    DnsMode, DnsResolver, PoolMode, ShutdownController, TransportConfig, TransportPool,
    TransportTimeouts,
};

use crate::commands::common::{
    build_ssrf_policy, exit_code_for_runner_error, load_tls_ca_pem, print_config_error,
    print_unsupported_feature_error,
};
use crate::commands::diff::DiffFormat;
use crate::commands::run::{
    build_run_report_with_details, evaluate_baseline_diff, validate_metrics_server_bind,
};
use crate::exit_codes::{self, SigintLatch};

/// Arguments for `loadbench schedule`.
#[derive(Debug, Clone, Args)]
pub struct ScheduleArgs {
    /// Path to loadbench.yaml
    #[arg(default_value = "loadbench.yaml")]
    pub spec: PathBuf,
    /// 5-field UTC cron expression ("minute hour dom month dow")
    #[arg(long)]
    pub cron: Option<String>,
    /// Webhook URL for SLO regression alerts (SSRF-pinned)
    #[arg(long)]
    pub webhook: Option<String>,
    /// Alert payload format (generic, slack, pagerduty)
    #[arg(long, default_value = "generic")]
    pub alert_format: String,
    /// Optional baseline run JSON path for inline regression diffing
    #[arg(long, value_name = "PATH")]
    pub baseline: Option<PathBuf>,
    /// Run a single scheduled iteration immediately and exit
    #[arg(long)]
    pub once: bool,
    /// Optional read-only operator safety policy YAML path
    #[arg(long)]
    pub policy: Option<PathBuf>,
    /// Allow loopback targets and webhooks (127.0.0.0/8, ::1)
    #[arg(long)]
    pub allow_loopback: bool,
    /// Allow private RFC1918 / ULA / CGNAT CIDRs
    #[arg(long)]
    pub allow_private_cidrs: bool,
    /// Override allowed target hosts (comma-separated)
    #[arg(long, value_delimiter = ',')]
    pub allow_hosts: Option<Vec<String>>,
    /// LLM spend cap in USD per scheduled run (e.g. `5` or `0.25`), enforced as exact nano-USD;
    /// a run stops gracefully (exit 2) when reached. Can only lower `--policy` / spec caps
    #[arg(long = "max-cost-usd", value_name = "USD", value_parser = loadbench_core::safety::parse_max_cost_usd)]
    pub max_cost_nano_usd: Option<u64>,
    /// Minimum sample count required before evaluating baseline regression thresholds
    #[arg(long, default_value_t = 100)]
    pub min_samples: u64,
    /// Optional PEM-encoded CA certificate bundle to trust for HTTPS/gRPC/WS/SSE/HTTP3 targets
    #[arg(long, value_name = "PATH")]
    pub tls_ca: Option<PathBuf>,
    /// Allow telemetry.metrics_server.bind on non-loopback addresses
    #[arg(long)]
    pub allow_non_loopback_metrics: bool,
}

/// Execute `loadbench schedule`.
pub fn execute_schedule(args: &ScheduleArgs) -> ExitCode {
    let alert_format = match AlertFormat::parse(&args.alert_format) {
        Ok(f) => f,
        Err(err) => {
            eprintln!("error: {err}");
            return ExitCode::from(3);
        }
    };

    let cron = match (&args.cron, args.once) {
        (Some(raw), _) => match CronExpr::parse(raw) {
            Ok(c) => Some(c),
            Err(err) => {
                eprintln!("error: {err}");
                return ExitCode::from(3);
            }
        },
        (None, true) => None,
        (None, false) => {
            eprintln!("error: --cron is required unless --once is specified");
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

    let redactor = Redactor::new();
    redactor.add_env_secrets(std::env::vars());

    rt.block_on(schedule_async(args, spec, cron, alert_format, redactor))
}

fn build_webhook_ssrf_policy(op_policy: &OperatorPolicy) -> SsrfPolicy {
    ssrf_policy_for_telemetry(op_policy)
}

/// The cron loop stops on an abort (`2`), a configuration error (`3`) or `SIGINT` (`130`);
/// threshold regressions (`1`) and transient errors keep the schedule running.
fn should_exit_cron_loop(code: ExitCode) -> bool {
    [exit_codes::ABORTED, exit_codes::CONFIG, exit_codes::SIGINT]
        .into_iter()
        .any(|c| code == exit_codes::exit(c))
}

/// `true` for a genuine operator `SIGINT` that was not accompanied by a circuit-breaker trip or
/// feeder exhaustion: such an iteration skips alert dispatch.
fn sigint_skips_alerts(sigint: bool, summary: &loadbench_core::engine::RunSummary) -> bool {
    sigint && !summary.aborted_by_circuit_breaker && !summary.feeder_exhausted_error
}

async fn schedule_async(
    args: &ScheduleArgs,
    spec: Spec,
    cron: Option<CronExpr>,
    alert_format: AlertFormat,
    redactor: Redactor,
) -> ExitCode {
    if let Some(baseline_path) = &args.baseline
        && let Err(err) = loadbench_report::RunReport::from_json_file(baseline_path)
    {
        eprintln!(
            "error: failed to load baseline '{}': {err}",
            baseline_path.display()
        );
        return ExitCode::from(3);
    }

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
        max_rps: None,
        max_in_flight: None,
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
    let ssrf_policy = build_ssrf_policy(&effective);
    let telemetry_ssrf_policy = ssrf_policy_for_telemetry(&op_policy);
    let webhook_ssrf_policy = build_webhook_ssrf_policy(&op_policy);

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

    #[cfg(feature = "telemetry")]
    if let Some(tel) = &spec.telemetry {
        if let Some(rw) = &tel.prometheus_remote_write
            && let Err(err) = loadbench_core::telemetry::validate_collector_url(
                &rw.endpoint,
                &telemetry_ssrf_policy,
            )
        {
            eprintln!("error: {}", redactor.scrub_str(&err.to_string()));
            return ExitCode::from(3);
        }
        if let Some(otlp) = &tel.otlp
            && let Err(err) = loadbench_core::telemetry::validate_collector_url(
                &otlp.endpoint,
                &telemetry_ssrf_policy,
            )
        {
            eprintln!("error: {}", redactor.scrub_str(&err.to_string()));
            return ExitCode::from(3);
        }
    }

    let timeouts = match TransportTimeouts::try_from(&spec.timeouts) {
        Ok(t) => t,
        Err(e) => {
            eprintln!("error: {e}");
            return ExitCode::from(3);
        }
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

    let alert_pool = match TransportPool::new(
        TransportConfig::default(),
        Arc::clone(&dns),
        ShutdownController::new(),
    ) {
        Ok(p) => p.with_ssrf_policy(webhook_ssrf_policy),
        Err(err) => {
            eprintln!("error: failed to initialize alert transport pool: {err}");
            return ExitCode::from(4);
        }
    };
    let dispatcher = AlertDispatcher::new(alert_pool, redactor.clone());

    // One process-wide SIGINT latch (exit 130, detected via the latch's
    // `ShutdownSignal::sigint_triggered()`): it covers cron waits and the gaps between
    // iterations, and forwards to each iteration's runner while it runs.
    let sigint_latch = SigintLatch::spawn();

    if args.once {
        return run_single_iteration(
            args,
            &spec,
            &effective,
            &ssrf_policy,
            &telemetry_ssrf_policy,
            &transport_config,
            &dns,
            &redactor,
            &dispatcher,
            alert_format,
            Some(&sigint_latch),
        )
        .await;
    }

    let Some(cron_expr) = cron else {
        eprintln!("error: --cron is required unless --once is specified");
        return ExitCode::from(3);
    };

    // Pre-flight scenario compilation (including Rhai hook compilation, static jump-target
    // validation, and hook operation limits) before sleeping until the first cron trigger.
    let preflight_runner_opts = RunnerOptions::default()
        .with_telemetry_ssrf_policy(telemetry_ssrf_policy.clone())
        .with_allow_metrics_server(true);
    if let Err(err) = ScenarioRunner::new_with_options(
        spec.clone(),
        effective.clone(),
        Some(ssrf_policy.clone()),
        redactor.clone(),
        transport_config.clone(),
        Arc::clone(&dns),
        DEFAULT_ERROR_RING_CAPACITY,
        preflight_runner_opts,
    )
    .await
    {
        match err {
            RunnerError::Config(ConfigError::UnsupportedFeature {
                feature,
                capability,
                path,
            }) => print_unsupported_feature_error(feature, capability, &path),
            other => eprintln!("error: {}", redactor.scrub_str(&other.to_string())),
        }
        return ExitCode::from(3);
    }

    // Ctrl-C while waiting for the next cron trigger exits 130.
    loop {
        let wait_dur = match cron_expr.next_duration_after(SystemTime::now()) {
            Ok(d) => d,
            Err(err) => {
                eprintln!("error: {err}");
                return ExitCode::from(3);
            }
        };

        eprintln!(
            "schedule: next run for '{}' in {:.1}s",
            cron_expr.as_str(),
            wait_dur.as_secs_f64()
        );

        tokio::select! {
            () = tokio::time::sleep(wait_dur) => {}
            () = sigint_latch.wait() => {
                eprintln!("schedule: received SIGINT; stopping");
                return exit_codes::exit(exit_codes::SIGINT);
            }
        }

        let code = run_single_iteration(
            args,
            &spec,
            &effective,
            &ssrf_policy,
            &telemetry_ssrf_policy,
            &transport_config,
            &dns,
            &redactor,
            &dispatcher,
            alert_format,
            Some(&sigint_latch),
        )
        .await;

        if should_exit_cron_loop(code) {
            return code;
        }
    }
}

#[allow(clippy::too_many_arguments)]
async fn run_single_iteration(
    args: &ScheduleArgs,
    spec: &Spec,
    effective: &loadbench_core::safety::EffectivePolicy,
    ssrf_policy: &SsrfPolicy,
    telemetry_ssrf_policy: &SsrfPolicy,
    transport_config: &TransportConfig,
    dns: &loadbench_core::transport::SharedDnsResolver,
    redactor: &Redactor,
    dispatcher: &AlertDispatcher,
    alert_format: AlertFormat,
    sigint_latch: Option<&SigintLatch>,
) -> ExitCode {
    let runner_options = RunnerOptions::default()
        .with_telemetry_ssrf_policy(telemetry_ssrf_policy.clone())
        .with_allow_metrics_server(true);
    let runner = match ScenarioRunner::new_with_options(
        spec.clone(),
        effective.clone(),
        Some(ssrf_policy.clone()),
        redactor.clone(),
        transport_config.clone(),
        Arc::clone(dns),
        DEFAULT_ERROR_RING_CAPACITY,
        runner_options,
    )
    .await
    {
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

    // A SIGINT received before this iteration starts (during a previous iteration's
    // teardown, while building this runner, ...) stops here without running it.
    if sigint_latch.is_some_and(SigintLatch::triggered) {
        eprintln!("schedule: received SIGINT; stopping");
        return exit_codes::exit(exit_codes::SIGINT);
    }
    // Forward the latch's SIGINTs to `runner.shutdown_signal()` during the active run (graceful
    // stop, then hard stop on a second SIGINT); the runner installs no listener of its own, so
    // nothing is counted twice. The guard stops forwarding on return so tasks never leak across
    // cron iterations. `--once` forwards too, so Ctrl-C exits 130 after teardown.
    let forwarder =
        sigint_latch.map(|latch| latch.forward_to(Arc::clone(runner.shutdown_signal())));

    let started_at = Instant::now();
    let run_result = runner.run_with_details(false).await;
    drop(forwarder);
    // The latch also covers a SIGINT that landed after the run returned but before the
    // forwarder was dropped (it would not have reached the runner any more).
    let sigint = runner.shutdown_signal().sigint_triggered()
        || sigint_latch.is_some_and(SigintLatch::triggered);

    let detailed = match run_result {
        Ok(d) => d,
        Err(err) => {
            let code = exit_code_for_runner_error(&err);
            eprintln!("error: {}", redactor.scrub_str(&err.to_string()));
            return if sigint {
                exit_codes::exit(exit_codes::SIGINT)
            } else {
                code
            };
        }
    };
    let elapsed_secs = started_at.elapsed().as_secs_f64().max(0.001);

    evaluate_iteration_outcome(
        args,
        spec,
        &detailed,
        sigint,
        elapsed_secs,
        redactor,
        dispatcher,
        alert_format,
    )
    .await
}

/// Report, alert on and map one iteration's outcome to an exit code. `sigint` must come from
/// the runner's `ShutdownSignal::sigint_triggered()` (never `summary.aborted_by_sigint`).
#[allow(clippy::too_many_arguments)]
async fn evaluate_iteration_outcome(
    args: &ScheduleArgs,
    spec: &Spec,
    detailed: &DetailedRunSummary,
    sigint: bool,
    elapsed_secs: f64,
    redactor: &Redactor,
    dispatcher: &AlertDispatcher,
    alert_format: AlertFormat,
) -> ExitCode {
    let summary = &detailed.summary;
    let report = build_run_report_with_details(spec, detailed, elapsed_secs);

    let line = format!(
        "reqs={} failed={} err_rate={:.2}% p50={:.2}ms p95={:.2}ms p99={:.2}ms",
        summary.http_reqs_total,
        summary.http_req_failed,
        summary.error_rate * 100.0,
        summary.p50_service_ms,
        summary.p95_service_ms,
        summary.p99_service_ms,
    );
    println!("{line}");

    let mut regression_reasons = Vec::new();
    if summary.aborted_by_circuit_breaker {
        regression_reasons.push("circuit breaker tripped (abort_on)".to_string());
    }
    if summary.feeder_exhausted_error {
        regression_reasons.push("feeder exhausted".to_string());
    }
    if !detailed.thresholds_passed {
        regression_reasons.push("threshold check failed".to_string());
    }

    let mut diff_summary: Option<String> = None;
    if let Some(baseline_path) = &args.baseline {
        match evaluate_baseline_diff(
            baseline_path,
            &report,
            &spec.thresholds,
            args.min_samples,
            DiffFormat::Markdown,
            redactor,
        ) {
            Ok((rendered, regressed)) => {
                println!("{rendered}");
                diff_summary = Some(rendered);
                if regressed {
                    regression_reasons.push("baseline diff regression detected".to_string());
                }
            }
            Err(msg) => {
                eprintln!("error: {msg}");
                return ExitCode::from(3);
            }
        }
    }

    // A genuine operator SIGINT skips alert dispatch and exits 130. A SIGINT that coincides with
    // a circuit-breaker trip or feeder exhaustion still alerts, then exits 130 (SIGINT wins).
    if sigint_skips_alerts(sigint, summary) {
        return exit_codes::exit(exit_codes::SIGINT);
    }

    if !regression_reasons.is_empty() {
        let reason = regression_reasons.join("; ");
        if let Some(webhook_url) = &args.webhook {
            let alert = AlertEvent {
                run_id: report.run_id.clone(),
                target: redactor.scrub_url(&spec.target),
                timestamp: report.timestamp.clone(),
                severity: "critical".to_string(),
                reason: reason.clone(),
                summary: line,
                details: serde_json::json!({
                    "http_reqs_total": summary.http_reqs_total,
                    "http_req_failed": summary.http_req_failed,
                    "error_rate": summary.error_rate,
                    "p50_ms": summary.p50_service_ms,
                    "p95_ms": summary.p95_service_ms,
                    "p99_ms": summary.p99_service_ms,
                    "diff_summary": diff_summary,
                }),
            };
            if let Err(err) = dispatcher
                .send_alert(webhook_url, alert_format, &alert)
                .await
            {
                eprintln!("error: failed to dispatch webhook alert: {err}");
                if sigint {
                    // D2: the 130 below also supersedes a breaker trip's 2.
                    exit_codes::print_sigint_supersedes_abort_note(
                        sigint,
                        summary.aborted_by_circuit_breaker,
                    );
                    return exit_codes::exit(exit_codes::SIGINT);
                }
                return exit_codes::exit(exit_codes::INTERNAL);
            }
        }
    }

    exit_codes::print_sigint_supersedes_abort_note(sigint, summary.aborted_by_circuit_breaker);
    exit_codes::exit(exit_codes::load_run_exit_code(
        sigint,
        summary.aborted_by_circuit_breaker,
        None,
        !regression_reasons.is_empty(),
    ))
}

#[cfg(test)]
#[path = "schedule_tests.rs"]
mod tests;

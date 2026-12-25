//! Entrypoint and cron loop scheduling for `loadbench schedule`.

use std::process::ExitCode;
use std::sync::Arc;
use std::time::SystemTime;

use loadbench_core::config::{self, ConfigError, EnvOptions, ProcessEnv, Spec};
use loadbench_core::engine::{RunnerError, RunnerOptions, ScenarioRunner};
use loadbench_core::metrics::DEFAULT_ERROR_RING_CAPACITY;
use loadbench_core::safety::{
    OperatorCliOverrides, OperatorPolicy, Redactor, SsrfPolicy, ssrf_policy_for_telemetry,
};
use loadbench_core::schedule::{AlertDispatcher, AlertFormat, CronExpr};
use loadbench_core::transport::{
    DnsMode, DnsResolver, PoolMode, ShutdownController, TransportConfig, TransportPool,
    TransportTimeouts,
};

use super::args::ScheduleArgs;
use super::iteration::run_single_iteration;
use crate::commands::common::{
    build_ssrf_policy, load_tls_ca_pem, print_config_error, print_unsupported_feature_error,
};
use crate::commands::run::validate_metrics_server_bind;
use crate::exit_codes::{self, SigintLatch};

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

pub(super) fn build_webhook_ssrf_policy(op_policy: &OperatorPolicy) -> SsrfPolicy {
    ssrf_policy_for_telemetry(op_policy)
}

/// The cron loop stops on an abort (`2`), a configuration error (`3`) or `SIGINT` (`130`);
/// threshold regressions (`1`) and transient errors keep the schedule running.
pub(super) fn should_exit_cron_loop(code: ExitCode) -> bool {
    [exit_codes::ABORTED, exit_codes::CONFIG, exit_codes::SIGINT]
        .into_iter()
        .any(|c| code == exit_codes::exit(c))
}

pub(super) async fn schedule_async(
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

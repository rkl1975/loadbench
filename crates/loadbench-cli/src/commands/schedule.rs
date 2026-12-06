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
    ssrf_policy_from_effective,
};
use loadbench_core::schedule::{AlertDispatcher, AlertEvent, AlertFormat, CronExpr};
use loadbench_core::transport::{
    DnsMode, DnsResolver, PoolMode, ShutdownController, TransportConfig, TransportPool,
    TransportTimeouts,
};

use crate::commands::diff::DiffFormat;
use crate::commands::run::{
    build_run_report_with_details, evaluate_baseline_diff, load_tls_ca_pem, print_config_error,
    print_unsupported_feature_error, validate_metrics_server_bind,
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
    let ssrf_policy = ssrf_policy_from_effective(&effective);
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
            let code = crate::commands::run::exit_code_for_runner_error(&err);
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
mod tests {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::TcpListener;
    use tokio::sync::Mutex;

    use super::*;

    async fn spawn_mock_http_server(
        status_line: &'static str,
    ) -> (
        std::net::SocketAddr,
        Arc<Mutex<Vec<String>>>,
        tokio::task::JoinHandle<()>,
    ) {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let requests = Arc::new(Mutex::new(Vec::new()));
        let reqs_clone = Arc::clone(&requests);

        let handle = tokio::spawn(async move {
            loop {
                let Ok((mut stream, _)) = listener.accept().await else {
                    break;
                };
                let reqs_conn = Arc::clone(&reqs_clone);
                tokio::spawn(async move {
                    let mut buf = vec![0u8; 8192];
                    let n = stream.read(&mut buf).await.unwrap_or(0);
                    if n > 0 {
                        let text = String::from_utf8_lossy(&buf[..n]).to_string();
                        reqs_conn.lock().await.push(text);
                    }
                    let resp = format!(
                        "HTTP/1.1 {status_line}\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok"
                    );
                    let _ = stream.write_all(resp.as_bytes()).await;
                    let _ = stream.shutdown().await;
                });
            }
        });

        (addr, requests, handle)
    }

    fn unique_temp_path(prefix: &str, ext: &str) -> PathBuf {
        use std::sync::atomic::{AtomicU64, Ordering};
        use std::time::UNIX_EPOCH;

        static NEXT_ID: AtomicU64 = AtomicU64::new(0);
        let seq = NEXT_ID.fetch_add(1, Ordering::Relaxed);
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or(0);
        std::env::temp_dir().join(format!(
            "{prefix}_{}_{}_{seq}.{ext}",
            std::process::id(),
            nanos
        ))
    }

    fn build_spec(target: &str, threshold: &str) -> Spec {
        let yaml = format!(
            "version: \"1\"\nkind: \"http\"\ntarget: \"{target}\"\nphases:\n  - name: \"p1\"\n    executor: \"constant-arrival-rate\"\n    rate: 5\n    duration: \"1s\"\nscenarios:\n  - name: \"s1\"\n    steps:\n      - get: \"/\"\nthresholds:\n  - \"{threshold}\"\n"
        );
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

    #[tokio::test]
    async fn schedule_once_fires_webhook_on_threshold_regression_and_blocks_metadata_ssrf() {
        let (target_addr, _target_reqs, target_handle) =
            spawn_mock_http_server("500 Internal Server Error").await;
        let (hook_addr, hook_reqs, hook_handle) = spawn_mock_http_server("200 OK").await;

        let target_url = format!("http://127.0.0.1:{}", target_addr.port());
        let webhook_url = format!("http://127.0.0.1:{}/alert", hook_addr.port());

        // Require http_req_failed < 1%, but target returns 500 -> threshold fails & fires alert.
        let spec = build_spec(&target_url, "http_req_failed < 0.01");

        let args = ScheduleArgs {
            max_cost_nano_usd: None,
            spec: PathBuf::from("loadbench.yaml"),
            cron: Some("*/5 * * * *".to_string()),
            webhook: Some(webhook_url),
            alert_format: "pagerduty".to_string(),
            baseline: None,
            once: true,
            policy: None,
            allow_loopback: true,
            allow_private_cidrs: false,
            allow_hosts: None,
            min_samples: 100,
            tls_ca: None,
            allow_non_loopback_metrics: false,
        };

        let redactor = Redactor::new();
        let code = schedule_async(
            &args,
            spec.clone(),
            Some(CronExpr::parse("*/5 * * * *").unwrap()),
            AlertFormat::PagerDuty,
            redactor.clone(),
        )
        .await;
        assert_eq!(code, ExitCode::from(1));

        let captured = hook_reqs.lock().await;
        assert_eq!(captured.len(), 1, "expected 1 webhook alert");
        assert!(captured[0].contains("\"event_action\":\"trigger\""));
        assert!(captured[0].contains("threshold check failed"));
        drop(captured);

        // Now verify SSRF denial when webhook points to 169.254.169.254
        let ssrf_args = ScheduleArgs {
            webhook: Some("http://169.254.169.254/latest/meta-data/".to_string()),
            ..args
        };
        let ssrf_code = schedule_async(
            &ssrf_args,
            spec,
            Some(CronExpr::parse("*/5 * * * *").unwrap()),
            AlertFormat::Generic,
            redactor,
        )
        .await;
        assert_eq!(ssrf_code, ExitCode::from(4));

        target_handle.abort();
        hook_handle.abort();
    }

    #[tokio::test]
    async fn webhook_allows_external_host_despite_spec_allow_hosts_and_blocks_ssrf() {
        use loadbench_core::safety::SsrfError;
        use std::collections::HashMap;
        use std::net::IpAddr;

        let (target_addr, _target_reqs, target_handle) =
            spawn_mock_http_server("500 Internal Server Error").await;
        let (hook_addr, hook_reqs, hook_handle) = spawn_mock_http_server("200 OK").await;

        let target_url = format!("http://127.0.0.1:{}", target_addr.port());
        let webhook_url = format!("http://hooks.example.test:{}/alert", hook_addr.port());

        // Target spec restricts safety.allow_hosts to 127.0.0.1 only.
        let yaml = format!(
            "version: \"1\"\nkind: \"http\"\ntarget: \"{target_url}\"\nsafety:\n  allow_hosts:\n    - \"127.0.0.1\"\nphases:\n  - name: \"p1\"\n    executor: \"constant-arrival-rate\"\n    rate: 5\n    duration: \"1s\"\nscenarios:\n  - name: \"s1\"\n    steps:\n      - get: \"/\"\nthresholds:\n  - \"http_req_failed < 0.01\"\n"
        );
        let spec = config::validate_str_with_env(
            &yaml,
            &ProcessEnv,
            EnvOptions {
                allow_unresolved_env: false,
            },
        )
        .expect("valid spec")
        .spec
        .expect("materialized spec");

        let op_policy = OperatorPolicy::from_cli(&OperatorCliOverrides {
            allow_loopback: Some(true),
            allow_private_cidrs: Some(false),
            ..Default::default()
        });
        let effective = op_policy.intersect(&spec.safety);
        let target_ssrf_policy = ssrf_policy_from_effective(&effective);
        let webhook_ssrf_policy = build_webhook_ssrf_policy(&op_policy);

        // Confirm target policy WOULD have blocked the external webhook host, while webhook policy allows it.
        assert!(matches!(
            target_ssrf_policy.validate_host("hooks.example.test"),
            Err(SsrfError::HostNotAllowed { .. })
        ));
        assert!(webhook_ssrf_policy.allow_hosts.is_empty());
        assert!(webhook_ssrf_policy.validate_host("hooks.slack.com").is_ok());
        assert!(matches!(
            webhook_ssrf_policy.validate_ip("169.254.169.254".parse::<IpAddr>().unwrap(), 80),
            Err(SsrfError::BlockedIp { .. })
        ));
        assert!(matches!(
            webhook_ssrf_policy.validate_ip("10.0.0.1".parse::<IpAddr>().unwrap(), 80),
            Err(SsrfError::BlockedIp { .. })
        ));

        // End-to-end run_single_iteration with static DNS mapping hooks.example.test -> 127.0.0.1.
        let dns = Arc::new(DnsResolver::with_static_records(
            DnsMode::Cache,
            HashMap::from([(
                "hooks.example.test".to_string(),
                vec!["127.0.0.1".parse::<IpAddr>().unwrap()],
            )]),
        ));
        let redactor = Redactor::new();
        let alert_pool = TransportPool::new(
            TransportConfig::default(),
            Arc::clone(&dns),
            ShutdownController::new(),
        )
        .expect("alert pool")
        .with_ssrf_policy(webhook_ssrf_policy.clone());
        let dispatcher = AlertDispatcher::new(alert_pool, redactor.clone());
        let transport_config = TransportConfig {
            pool_mode: PoolMode::PerVu,
            ..TransportConfig::default()
        };

        let args = ScheduleArgs {
            max_cost_nano_usd: None,
            spec: PathBuf::from("loadbench.yaml"),
            cron: None,
            webhook: Some(webhook_url),
            alert_format: "generic".to_string(),
            baseline: None,
            once: true,
            policy: None,
            allow_loopback: true,
            allow_private_cidrs: false,
            allow_hosts: None,
            min_samples: 100,
            tls_ca: None,
            allow_non_loopback_metrics: false,
        };

        let code = run_single_iteration(
            &args,
            &spec,
            &effective,
            &target_ssrf_policy,
            &webhook_ssrf_policy,
            &transport_config,
            &dns,
            &redactor,
            &dispatcher,
            AlertFormat::Generic,
            None,
        )
        .await;
        assert_eq!(code, ExitCode::from(1));

        let captured = hook_reqs.lock().await;
        assert_eq!(
            captured.len(),
            1,
            "external webhook host should succeed despite spec.safety.allow_hosts"
        );
        assert!(captured[0].contains("threshold check failed"));

        target_handle.abort();
        hook_handle.abort();
    }

    #[tokio::test]
    async fn pending_sigint_skips_the_next_iteration_and_exits_130() {
        let (target_addr, target_reqs, target_handle) = spawn_mock_http_server("200 OK").await;
        let spec = build_spec(
            &format!("http://127.0.0.1:{}", target_addr.port()),
            "http_req_failed < 0.5",
        );
        let op_policy = OperatorPolicy::from_cli(&OperatorCliOverrides {
            allow_loopback: Some(true),
            ..Default::default()
        });
        let effective = op_policy.intersect(&spec.safety);
        let ssrf_policy = ssrf_policy_from_effective(&effective);
        let dns = Arc::new(DnsResolver::new(DnsMode::Cache).unwrap());
        let redactor = Redactor::new();
        let dispatcher = AlertDispatcher::new(
            TransportPool::new(
                TransportConfig::default(),
                Arc::clone(&dns),
                ShutdownController::new(),
            )
            .unwrap()
            .with_ssrf_policy(build_webhook_ssrf_policy(&op_policy)),
            redactor.clone(),
        );
        let args = ScheduleArgs {
            max_cost_nano_usd: None,
            spec: PathBuf::from("loadbench.yaml"),
            cron: Some("0 0 1 1 *".to_string()),
            webhook: None,
            alert_format: "generic".to_string(),
            baseline: None,
            once: false,
            policy: None,
            allow_loopback: true,
            allow_private_cidrs: false,
            allow_hosts: None,
            min_samples: 100,
            tls_ca: None,
            allow_non_loopback_metrics: false,
        };

        // A SIGINT that arrived between iterations (latched, no runner listening yet).
        let latch = SigintLatch::spawn();
        latch.signal().handle_sigint();
        let code = run_single_iteration(
            &args,
            &spec,
            &effective,
            &ssrf_policy,
            &ssrf_policy,
            &TransportConfig::default(),
            &dns,
            &redactor,
            &dispatcher,
            AlertFormat::Generic,
            Some(&latch),
        )
        .await;
        assert_eq!(code, ExitCode::from(130));
        assert!(should_exit_cron_loop(code));
        assert!(
            target_reqs.lock().await.is_empty(),
            "the interrupted iteration must not send any traffic"
        );
        target_handle.abort();
    }

    #[tokio::test]
    async fn schedule_once_dispatches_webhook_and_exits_2_on_circuit_breaker_abort() {
        use std::time::Duration;

        let (target_addr, _target_reqs, target_handle) =
            spawn_mock_http_server("500 Internal Server Error").await;
        let (hook_addr, hook_reqs, hook_handle) = spawn_mock_http_server("200 OK").await;

        let target_url = format!("http://127.0.0.1:{}", target_addr.port());
        let webhook_url = format!("http://127.0.0.1:{}/alert", hook_addr.port());

        let yaml = format!(
            "version: \"1\"\nkind: \"http\"\ntarget: \"{target_url}\"\nsafety:\n  abort_on:\n    error_rate: 0.2\n    window: \"10s\"\n    min_samples: 3\nphases:\n  - name: \"p1\"\n    executor: \"constant-vus\"\n    vus: 1\n    duration: \"2s\"\nscenarios:\n  - name: \"s1\"\n    steps:\n      - get: \"/\"\n"
        );
        let spec = config::validate_str_with_env(
            &yaml,
            &ProcessEnv,
            EnvOptions {
                allow_unresolved_env: false,
            },
        )
        .expect("valid spec")
        .spec
        .expect("materialized spec");

        let args = ScheduleArgs {
            max_cost_nano_usd: None,
            spec: PathBuf::from("loadbench.yaml"),
            cron: None,
            webhook: Some(webhook_url.clone()),
            alert_format: "generic".to_string(),
            baseline: None,
            once: true,
            policy: None,
            allow_loopback: true,
            allow_private_cidrs: false,
            allow_hosts: None,
            min_samples: 100,
            tls_ca: None,
            allow_non_loopback_metrics: false,
        };

        let redactor = Redactor::new();
        let code = schedule_async(&args, spec, None, AlertFormat::Generic, redactor.clone()).await;
        assert_eq!(code, ExitCode::from(2));

        let captured = hook_reqs.lock().await;
        assert_eq!(
            captured.len(),
            1,
            "circuit breaker abort must dispatch webhook alert before exiting 2"
        );
        assert!(captured[0].contains("circuit breaker tripped (abort_on)"));
        drop(captured);

        // Verify genuine SIGINT abort exits 130 WITHOUT dispatching a webhook alert.
        let (ok_addr, _ok_reqs, ok_handle) = spawn_mock_http_server("200 OK").await;
        let sigint_yaml = format!(
            "version: \"1\"\nkind: \"http\"\ntarget: \"http://127.0.0.1:{}\"\nphases:\n  - name: \"p1\"\n    executor: \"constant-vus\"\n    vus: 1\n    duration: \"5s\"\nscenarios:\n  - name: \"s1\"\n    steps:\n      - get: \"/\"\n",
            ok_addr.port()
        );
        let sigint_spec = config::validate_str_with_env(
            &sigint_yaml,
            &ProcessEnv,
            EnvOptions {
                allow_unresolved_env: false,
            },
        )
        .expect("valid sigint spec")
        .spec
        .expect("materialized sigint spec");

        let op_policy = OperatorPolicy::from_cli(&OperatorCliOverrides {
            allow_loopback: Some(true),
            ..Default::default()
        });
        let effective = op_policy.intersect(&sigint_spec.safety);
        let ssrf_policy = ssrf_policy_from_effective(&effective);
        let dns = Arc::new(DnsResolver::new(DnsMode::Cache).unwrap());
        let runner = ScenarioRunner::new(
            sigint_spec.clone(),
            effective,
            Some(ssrf_policy),
            redactor.clone(),
            TransportConfig {
                pool_mode: PoolMode::PerVu,
                ..TransportConfig::default()
            },
            Arc::clone(&dns),
            DEFAULT_ERROR_RING_CAPACITY,
        )
        .await
        .expect("runner");

        let sig = Arc::clone(runner.shutdown_signal());
        tokio::spawn(async move {
            tokio::time::sleep(Duration::from_millis(60)).await;
            sig.handle_sigint();
        });
        let sig_detailed = runner.run_with_details(false).await.expect("sigint run");
        let sigint = runner.shutdown_signal().sigint_triggered();
        assert!(sigint);
        assert!(sig_detailed.summary.aborted_by_sigint);
        assert!(!sig_detailed.summary.aborted_by_circuit_breaker);
        assert!(!sig_detailed.summary.feeder_exhausted_error);

        let alert_pool =
            TransportPool::new(TransportConfig::default(), dns, ShutdownController::new())
                .unwrap()
                .with_ssrf_policy(build_webhook_ssrf_policy(&op_policy));
        let dispatcher = AlertDispatcher::new(alert_pool, redactor.clone());
        let sig_code = evaluate_iteration_outcome(
            &args,
            &sigint_spec,
            &sig_detailed,
            sigint,
            0.1,
            &redactor,
            &dispatcher,
            AlertFormat::Generic,
        )
        .await;
        assert_eq!(sig_code, ExitCode::from(130));
        assert_eq!(
            hook_reqs.lock().await.len(),
            1,
            "genuine SIGINT must NOT dispatch additional webhook alerts"
        );

        target_handle.abort();
        hook_handle.abort();
        ok_handle.abort();
    }

    #[tokio::test]
    async fn failed_webhook_after_breaker_trip_exits_130_on_sigint_and_4_otherwise() {
        // A webhook endpoint that refuses connections: dispatch fails.
        let closed = std::net::TcpListener::bind("127.0.0.1:0").expect("bind");
        let closed_port = closed.local_addr().unwrap().port();
        drop(closed);
        let spec = build_spec("http://127.0.0.1:9", "http_req_failed < 0.5");
        let op_policy = OperatorPolicy::from_cli(&OperatorCliOverrides {
            allow_loopback: Some(true),
            ..Default::default()
        });
        let dns = Arc::new(DnsResolver::new(DnsMode::Cache).unwrap());
        let redactor = Redactor::new();
        let dispatcher = AlertDispatcher::new(
            TransportPool::new(TransportConfig::default(), dns, ShutdownController::new())
                .unwrap()
                .with_ssrf_policy(build_webhook_ssrf_policy(&op_policy)),
            redactor.clone(),
        );
        let args = ScheduleArgs {
            max_cost_nano_usd: None,
            spec: PathBuf::from("loadbench.yaml"),
            cron: None,
            webhook: Some(format!("http://127.0.0.1:{closed_port}/alert")),
            alert_format: "generic".to_string(),
            baseline: None,
            once: true,
            policy: None,
            allow_loopback: true,
            allow_private_cidrs: false,
            allow_hosts: None,
            min_samples: 100,
            tls_ca: None,
            allow_non_loopback_metrics: false,
        };
        // The breaker tripped (so an alert is attempted even under SIGINT).
        let detailed = DetailedRunSummary {
            summary: loadbench_core::engine::RunSummary {
                aborted_by_circuit_breaker: true,
                ..Default::default()
            },
            service_latency: loadbench_core::engine::LatencyStatsMs::default(),
            co_latency: loadbench_core::engine::LatencyStatsMs::default(),
            scenario_stats: std::collections::BTreeMap::new(),
            thresholds_passed: true,
            threshold_outcomes: Vec::new(),
        };
        // SIGINT wins (130, with the D2 note on stderr) even when the alert dispatch fails.
        let code = evaluate_iteration_outcome(
            &args,
            &spec,
            &detailed,
            true,
            0.1,
            &redactor,
            &dispatcher,
            AlertFormat::Generic,
        )
        .await;
        assert_eq!(code, ExitCode::from(130));
        // Without SIGINT the failed dispatch is an internal error.
        let code = evaluate_iteration_outcome(
            &args,
            &spec,
            &detailed,
            false,
            0.1,
            &redactor,
            &dispatcher,
            AlertFormat::Generic,
        )
        .await;
        assert_eq!(code, ExitCode::from(4));
    }

    #[test]
    fn sigint_skips_alerts_only_for_genuine_operator_sigint() {
        let base = loadbench_core::engine::RunSummary::default();
        assert!(!sigint_skips_alerts(false, &base));
        assert!(sigint_skips_alerts(true, &base));
        let breaker = loadbench_core::engine::RunSummary {
            aborted_by_circuit_breaker: true,
            ..Default::default()
        };
        assert!(!sigint_skips_alerts(true, &breaker));
        let exhausted = loadbench_core::engine::RunSummary {
            feeder_exhausted_error: true,
            ..Default::default()
        };
        assert!(!sigint_skips_alerts(true, &exhausted));
        // `aborted_by_sigint` alone (without the runner's sigint_triggered()) is never SIGINT.
        let flagged = loadbench_core::engine::RunSummary {
            aborted_by_sigint: true,
            ..Default::default()
        };
        assert!(!sigint_skips_alerts(false, &flagged));
    }

    #[tokio::test]
    async fn schedule_cron_exits_immediately_on_invalid_baseline_with_exit_code_3() {
        use std::time::Duration;

        assert!(should_exit_cron_loop(ExitCode::from(3)));
        assert!(should_exit_cron_loop(ExitCode::from(2)));
        assert!(should_exit_cron_loop(ExitCode::from(130)));
        assert!(!should_exit_cron_loop(ExitCode::from(1)));
        assert!(!should_exit_cron_loop(ExitCode::from(4)));
        assert!(!should_exit_cron_loop(ExitCode::SUCCESS));
        assert!(!should_exit_cron_loop(ExitCode::SUCCESS));

        let (target_addr, target_reqs, target_handle) = spawn_mock_http_server("200 OK").await;
        let target_url = format!("http://127.0.0.1:{}", target_addr.port());
        let spec = build_spec(&target_url, "http_req_failed < 0.01");

        let missing_baseline = unique_temp_path("loadbench_missing_baseline", "json");

        let args = ScheduleArgs {
            max_cost_nano_usd: None,
            spec: PathBuf::from("loadbench.yaml"),
            cron: Some("0 0 1 1 *".to_string()),
            webhook: None,
            alert_format: "generic".to_string(),
            baseline: Some(missing_baseline),
            once: false,
            policy: None,
            allow_loopback: true,
            allow_private_cidrs: false,
            allow_hosts: None,
            min_samples: 100,
            tls_ca: None,
            allow_non_loopback_metrics: false,
        };

        let started = Instant::now();
        let code = schedule_async(
            &args,
            spec.clone(),
            Some(CronExpr::parse("0 0 1 1 *").unwrap()),
            AlertFormat::Generic,
            Redactor::new(),
        )
        .await;
        let elapsed = started.elapsed();

        assert_eq!(code, ExitCode::from(3));
        assert!(
            elapsed < Duration::from_millis(500),
            "expected immediate exit on invalid baseline, took {elapsed:?}"
        );
        assert!(
            target_reqs.lock().await.is_empty(),
            "expected zero target requests on invalid baseline"
        );

        // Also verify malformed JSON baseline fails upfront in cron mode.
        let malformed_baseline = unique_temp_path("loadbench_malformed_baseline", "json");
        std::fs::write(&malformed_baseline, "{ not valid json").unwrap();
        let bad_json_args = ScheduleArgs {
            baseline: Some(malformed_baseline.clone()),
            ..args
        };
        let started_bad = Instant::now();
        let bad_code = schedule_async(
            &bad_json_args,
            spec,
            Some(CronExpr::parse("0 0 1 1 *").unwrap()),
            AlertFormat::Generic,
            Redactor::new(),
        )
        .await;
        let _ = std::fs::remove_file(&malformed_baseline);
        assert_eq!(bad_code, ExitCode::from(3));
        assert!(started_bad.elapsed() < Duration::from_millis(500));
        assert!(target_reqs.lock().await.is_empty());

        target_handle.abort();
    }

    #[tokio::test]
    async fn schedule_once_honors_p90_and_scenario_thresholds() {
        let (target_addr, _target_reqs, target_handle) = spawn_mock_http_server("200 OK").await;
        let target_url = format!("http://127.0.0.1:{}", target_addr.port());
        let yaml = format!(
            "version: \"1\"\nkind: \"http\"\ntarget: \"{target_url}\"\nphases:\n  - name: \"p1\"\n    executor: \"constant-arrival-rate\"\n    rate: 5\n    duration: \"1s\"\nscenarios:\n  - name: \"s1\"\n    steps:\n      - get: \"/\"\nthresholds:\n  - \"http_req_duration{{quantile:p90}} < 5000ms\"\n  - \"http_req_failed{{scenario:s1}} < 5%\"\n"
        );
        let spec = config::validate_str_with_env(
            &yaml,
            &ProcessEnv,
            EnvOptions {
                allow_unresolved_env: false,
            },
        )
        .expect("valid spec")
        .spec
        .expect("materialized spec");

        let args = ScheduleArgs {
            max_cost_nano_usd: None,
            spec: PathBuf::from("loadbench.yaml"),
            cron: None,
            webhook: None,
            alert_format: "generic".to_string(),
            baseline: None,
            once: true,
            policy: None,
            allow_loopback: true,
            allow_private_cidrs: false,
            allow_hosts: None,
            min_samples: 100,
            tls_ca: None,
            allow_non_loopback_metrics: false,
        };

        let code = schedule_async(&args, spec, None, AlertFormat::Generic, Redactor::new()).await;
        target_handle.abort();
        assert_eq!(code, ExitCode::SUCCESS);
    }

    #[tokio::test]
    async fn evaluate_iteration_outcome_uses_real_p90_for_baseline_diff() {
        use std::collections::BTreeMap;

        let (hook_addr, hook_reqs, hook_handle) = spawn_mock_http_server("200 OK").await;
        let webhook_url = format!("http://127.0.0.1:{}/alert", hook_addr.port());

        let yaml = "version: \"1\"\nkind: \"http\"\ntarget: \"https://staging.example.com\"\nphases:\n  - name: \"p1\"\n    executor: \"constant-arrival-rate\"\n    rate: 10\n    duration: \"1s\"\nscenarios:\n  - name: \"s1\"\n    steps:\n      - get: \"/\"\nthresholds:\n  - \"baseline_diff{metric:http_req_duration,quantile:p90} < +15%\"\n";
        let spec = config::validate_str_with_env(
            yaml,
            &ProcessEnv,
            EnvOptions {
                allow_unresolved_env: false,
            },
        )
        .expect("valid spec")
        .spec
        .expect("materialized spec");

        let make_detailed = |p90_ms: f64, p95_ms: f64| DetailedRunSummary {
            summary: loadbench_core::engine::RunSummary {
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
                p50_service_ms: 4.0,
                p95_service_ms: p95_ms,
                p99_service_ms: 60.0,
                p95_co_ms: p95_ms,
                aborted_by_circuit_breaker: false,
                aborted_by_sigint: false,
                feeder_exhausted_error: false,
                teardown: Default::default(),
                errors: Vec::new(),
                dispatch_lag_p99_ms: 0.0,
                ..Default::default()
            },
            service_latency: loadbench_core::engine::LatencyStatsMs {
                samples: 200,
                min_ms: 1.0,
                mean_ms: 5.0,
                p50_ms: 4.0,
                p90_ms,
                p95_ms,
                p99_ms: 60.0,
                p999_ms: 65.0,
                max_ms: 70.0,
            },
            co_latency: loadbench_core::engine::LatencyStatsMs::default(),
            scenario_stats: BTreeMap::new(),
            thresholds_passed: true,
            threshold_outcomes: Vec::new(),
        };

        let redactor = Redactor::new();
        let baseline_detailed = make_detailed(7.5, 20.0);
        let baseline_report = build_run_report_with_details(&spec, &baseline_detailed, 2.0);
        let baseline_path = unique_temp_path("loadbench_p90_baseline", "json");
        std::fs::write(
            &baseline_path,
            baseline_report.to_json_string(&redactor).unwrap(),
        )
        .unwrap();

        // Real p90 is 8.0ms (+6.67% vs 7.5ms, passing < +15%), while p95 is 50.0ms
        // (which would falsely fail if placeholder p90 == p95 were used).
        let current_detailed = make_detailed(8.0, 50.0);

        let op_policy = OperatorPolicy::from_cli(&OperatorCliOverrides {
            allow_loopback: Some(true),
            ..Default::default()
        });
        let dns = Arc::new(DnsResolver::new(DnsMode::Cache).unwrap());
        let alert_pool =
            TransportPool::new(TransportConfig::default(), dns, ShutdownController::new())
                .unwrap()
                .with_ssrf_policy(build_webhook_ssrf_policy(&op_policy));
        let dispatcher = AlertDispatcher::new(alert_pool, redactor.clone());

        let args = ScheduleArgs {
            max_cost_nano_usd: None,
            spec: PathBuf::from("loadbench.yaml"),
            cron: None,
            webhook: Some(webhook_url),
            alert_format: "generic".to_string(),
            baseline: Some(baseline_path.clone()),
            once: true,
            policy: None,
            allow_loopback: true,
            allow_private_cidrs: false,
            allow_hosts: None,
            min_samples: 100,
            tls_ca: None,
            allow_non_loopback_metrics: false,
        };

        let code = evaluate_iteration_outcome(
            &args,
            &spec,
            &current_detailed,
            false,
            2.0,
            &redactor,
            &dispatcher,
            AlertFormat::Generic,
        )
        .await;
        let _ = std::fs::remove_file(&baseline_path);

        assert_eq!(code, ExitCode::SUCCESS);
        assert!(
            hook_reqs.lock().await.is_empty(),
            "passing real p90 baseline diff must not dispatch webhook alerts"
        );

        hook_handle.abort();
    }

    #[test]
    fn execute_schedule_exits_3_for_disabled_features() {
        let cases = [
            (
                "grpc",
                !cfg!(feature = "protocols"),
                "version: \"1\"\nkind: \"grpc\"\ntarget: \"https://grpc.example.com:443\"\ngrpc:\n  reflection: true\nphases:\n  - name: \"p\"\n    executor: \"constant-vus\"\n    vus: 1\n    duration: \"1s\"\nscenarios:\n  - name: \"s\"\n    steps:\n      - grpc:\n          method: \"orders.v1.OrderService/Create\"\n",
            ),
            (
                "http3",
                !cfg!(feature = "http3"),
                "version: \"1\"\nkind: \"http3\"\ntarget: \"https://quic.example.com\"\nphases:\n  - name: \"p\"\n    executor: \"constant-vus\"\n    vus: 1\n    duration: \"1s\"\nscenarios:\n  - name: \"s\"\n    steps:\n      - get: \"/healthz\"\n",
            ),
            (
                "telemetry",
                !cfg!(feature = "telemetry"),
                "version: \"1\"\nkind: \"http\"\ntarget: \"https://api.example.com\"\ntelemetry:\n  metrics_server:\n    bind: \"127.0.0.1:9090\"\nphases:\n  - name: \"p\"\n    executor: \"constant-vus\"\n    vus: 1\n    duration: \"1s\"\nscenarios:\n  - name: \"s\"\n    steps:\n      - get: \"/healthz\"\n",
            ),
            (
                "hooks",
                !cfg!(feature = "scripting"),
                "version: \"1\"\nkind: \"http\"\ntarget: \"https://api.example.com\"\nhooks:\n  after_response: \"fn after_response(res) {}\"\nphases:\n  - name: \"p\"\n    executor: \"constant-vus\"\n    vus: 1\n    duration: \"1s\"\nscenarios:\n  - name: \"s\"\n    steps:\n      - get: \"/healthz\"\n",
            ),
        ];

        for (label, should_be_disabled, yaml) in cases {
            if !should_be_disabled {
                continue;
            }
            let path = unique_temp_path(&format!("loadbench_schedule_gate_{label}"), "yaml");
            std::fs::write(&path, yaml).unwrap();
            let args = ScheduleArgs {
                max_cost_nano_usd: None,
                spec: path.clone(),
                cron: None,
                webhook: None,
                alert_format: "generic".to_string(),
                baseline: None,
                once: true,
                policy: None,
                allow_loopback: false,
                allow_private_cidrs: false,
                allow_hosts: None,
                min_samples: 100,
                tls_ca: None,
                allow_non_loopback_metrics: false,
            };
            let code = execute_schedule(&args);
            let _ = std::fs::remove_file(&path);
            assert_eq!(code, ExitCode::from(3), "{label} must exit 3");
        }
    }

    #[cfg(any(not(feature = "http3"), not(feature = "protocols")))]
    #[tokio::test]
    async fn schedule_async_once_exits_3_for_disabled_protocol_spec() {
        use loadbench_core::config::SpecKind;

        let args = ScheduleArgs {
            max_cost_nano_usd: None,
            spec: PathBuf::from("http3.yaml"),
            cron: None,
            webhook: None,
            alert_format: "generic".to_string(),
            baseline: None,
            once: true,
            policy: None,
            allow_loopback: false,
            allow_private_cidrs: false,
            allow_hosts: None,
            min_samples: 100,
            tls_ca: None,
            allow_non_loopback_metrics: false,
        };

        #[cfg(not(feature = "http3"))]
        {
            let mut h3_spec = build_spec("https://quic.example.com", "http_req_failed < 0.01");
            h3_spec.kind = SpecKind::Http3;
            assert_eq!(
                schedule_async(&args, h3_spec, None, AlertFormat::Generic, Redactor::new()).await,
                ExitCode::from(3)
            );
        }

        #[cfg(not(feature = "protocols"))]
        {
            use loadbench_core::config::{StepConfig, WsStepConfig};
            let mut ws_spec = build_spec("https://ws.example.com", "http_req_failed < 0.01");
            ws_spec.kind = SpecKind::Ws;
            ws_spec.target = "wss://ws.example.com".to_string();
            ws_spec.scenarios[0].steps[0] = StepConfig {
                ws: Some(WsStepConfig::default()),
                ..Default::default()
            };
            assert_eq!(
                schedule_async(&args, ws_spec, None, AlertFormat::Generic, Redactor::new()).await,
                ExitCode::from(3)
            );
        }
    }

    #[tokio::test]
    async fn schedule_async_exits_3_immediately_for_unreadable_or_invalid_tls_ca() {
        let (target_addr, target_reqs, target_handle) = spawn_mock_http_server("200 OK").await;
        let target_url = format!("http://127.0.0.1:{}", target_addr.port());
        let spec = build_spec(&target_url, "http_req_failed < 0.01");

        let missing_ca = unique_temp_path("loadbench_sched_missing_ca", "pem");
        let _ = std::fs::remove_file(&missing_ca);
        let missing_args = ScheduleArgs {
            max_cost_nano_usd: None,
            spec: PathBuf::from("loadbench.yaml"),
            cron: Some("0 0 1 1 *".to_string()),
            webhook: None,
            alert_format: "generic".to_string(),
            baseline: None,
            once: false,
            policy: None,
            allow_loopback: true,
            allow_private_cidrs: false,
            allow_hosts: None,
            min_samples: 100,
            tls_ca: Some(missing_ca),
            allow_non_loopback_metrics: false,
        };
        let started = Instant::now();
        assert_eq!(
            schedule_async(
                &missing_args,
                spec.clone(),
                Some(CronExpr::parse("0 0 1 1 *").unwrap()),
                AlertFormat::Generic,
                Redactor::new(),
            )
            .await,
            ExitCode::from(3)
        );
        assert!(started.elapsed() < std::time::Duration::from_millis(500));
        assert!(target_reqs.lock().await.is_empty());

        let invalid_ca = unique_temp_path("loadbench_sched_invalid_ca", "pem");
        std::fs::write(&invalid_ca, "not valid pem").unwrap();
        let invalid_args = ScheduleArgs {
            tls_ca: Some(invalid_ca.clone()),
            ..missing_args
        };
        let code = schedule_async(
            &invalid_args,
            spec,
            Some(CronExpr::parse("0 0 1 1 *").unwrap()),
            AlertFormat::Generic,
            Redactor::new(),
        )
        .await;
        let _ = std::fs::remove_file(&invalid_ca);
        assert_eq!(code, ExitCode::from(3));
        assert!(target_reqs.lock().await.is_empty());

        target_handle.abort();
    }

    #[cfg(feature = "protocols")]
    #[tokio::test]
    async fn schedule_async_once_executes_grpc_spec_and_evaluates_thresholds() {
        let (addr, hits, handle) = crate::commands::run::tests::spawn_h2c_grpc_echo_server().await;
        let proto_path = unique_temp_path("loadbench_sched_echo", "proto");
        std::fs::write(
            &proto_path,
            "syntax = \"proto3\";\npackage test.echo.v1;\nmessage EchoRequest { string message = 1; }\nmessage EchoReply { string message = 1; }\nservice EchoService { rpc Echo (EchoRequest) returns (EchoReply); }\n",
        )
        .unwrap();

        let yaml = format!(
            "version: \"1\"\nkind: \"grpc\"\ntarget: \"http://{addr}\"\ngrpc:\n  proto_files: [\"{}\"]\nphases:\n  - name: \"p1\"\n    executor: \"constant-vus\"\n    vus: 1\n    duration: \"100ms\"\nthresholds:\n  - \"http_req_failed == 0\"\nscenarios:\n  - name: \"s1\"\n    steps:\n      - name: \"echo\"\n        grpc:\n          method: \"test.echo.v1.EchoService/Echo\"\n          json:\n            message: \"sched\"\n        checks:\n          - grpc_status: 0\n          - jsonpath: \"$.message\"\n            min_len: 1\n",
            proto_path.display()
        );
        let spec = config::validate_str_with_env(
            &yaml,
            &ProcessEnv,
            EnvOptions {
                allow_unresolved_env: false,
            },
        )
        .expect("valid grpc spec")
        .spec
        .expect("materialized grpc spec");

        let args = ScheduleArgs {
            max_cost_nano_usd: None,
            spec: PathBuf::from("grpc.yaml"),
            cron: None,
            webhook: None,
            alert_format: "generic".to_string(),
            baseline: None,
            once: true,
            policy: None,
            allow_loopback: true,
            allow_private_cidrs: false,
            allow_hosts: None,
            min_samples: 100,
            tls_ca: None,
            allow_non_loopback_metrics: false,
        };
        let code = schedule_async(&args, spec, None, AlertFormat::Generic, Redactor::new()).await;
        let _ = std::fs::remove_file(&proto_path);
        handle.abort();
        assert_eq!(code, ExitCode::SUCCESS);
        assert!(hits.load(std::sync::atomic::Ordering::SeqCst) >= 1);
    }

    #[cfg(feature = "protocols")]
    #[tokio::test]
    async fn schedule_async_once_executes_ws_and_sse_specs_and_evaluates_thresholds() {
        let (ws_addr, ws_hits, ws_handle) =
            crate::commands::run::tests::spawn_ws_echo_server().await;
        let (sse_addr, sse_hits, sse_handle) =
            crate::commands::run::tests::spawn_sse_server().await;

        let ws_yaml = format!(
            "version: \"1\"\nkind: \"ws\"\ntarget: \"ws://{ws_addr}\"\nphases:\n  - name: \"p1\"\n    executor: \"constant-vus\"\n    vus: 1\n    duration: \"100ms\"\nthresholds:\n  - \"http_req_failed == 0\"\nscenarios:\n  - name: \"s1\"\n    steps:\n      - name: \"echo\"\n        ws:\n          path: \"/stream\"\n          send_text: '{{\"ping\":true}}'\n        checks:\n          - jsonpath: \"$.ping\"\n"
        );
        let ws_spec = config::validate_str_with_env(
            &ws_yaml,
            &ProcessEnv,
            EnvOptions {
                allow_unresolved_env: false,
            },
        )
        .expect("valid ws spec")
        .spec
        .expect("materialized ws spec");

        let args = ScheduleArgs {
            max_cost_nano_usd: None,
            spec: PathBuf::from("ws.yaml"),
            cron: None,
            webhook: None,
            alert_format: "generic".to_string(),
            baseline: None,
            once: true,
            policy: None,
            allow_loopback: true,
            allow_private_cidrs: false,
            allow_hosts: None,
            min_samples: 100,
            tls_ca: None,
            allow_non_loopback_metrics: false,
        };
        let ws_code =
            schedule_async(&args, ws_spec, None, AlertFormat::Generic, Redactor::new()).await;
        ws_handle.abort();
        assert_eq!(ws_code, ExitCode::SUCCESS);
        assert!(ws_hits.load(std::sync::atomic::Ordering::SeqCst) >= 1);

        let sse_yaml = format!(
            "version: \"1\"\nkind: \"sse\"\ntarget: \"http://{sse_addr}\"\nphases:\n  - name: \"p1\"\n    executor: \"constant-vus\"\n    vus: 1\n    duration: \"100ms\"\nthresholds:\n  - \"http_req_failed == 0\"\nscenarios:\n  - name: \"s1\"\n    steps:\n      - name: \"events\"\n        sse:\n          path: \"/events\"\n        checks:\n          - status: 200\n          - min_events: 2\n"
        );
        let sse_spec = config::validate_str_with_env(
            &sse_yaml,
            &ProcessEnv,
            EnvOptions {
                allow_unresolved_env: false,
            },
        )
        .expect("valid sse spec")
        .spec
        .expect("materialized sse spec");

        let sse_code =
            schedule_async(&args, sse_spec, None, AlertFormat::Generic, Redactor::new()).await;
        sse_handle.abort();
        assert_eq!(sse_code, ExitCode::SUCCESS);
        assert!(sse_hits.load(std::sync::atomic::Ordering::SeqCst) >= 1);
    }

    #[cfg(feature = "http3")]
    #[tokio::test]
    async fn schedule_async_once_executes_http3_spec_with_tls_ca_and_evaluates_thresholds() {
        let (addr, cert_pem, hits, handle) = crate::commands::run::tests::spawn_h3_echo_server();
        let ca_path = unique_temp_path("loadbench_sched_h3_ca", "pem");
        std::fs::write(&ca_path, &cert_pem).unwrap();

        let yaml = format!(
            "version: \"1\"\nkind: \"http3\"\ntarget: \"https://{addr}\"\nphases:\n  - name: \"p1\"\n    executor: \"constant-vus\"\n    vus: 1\n    duration: \"120ms\"\nthresholds:\n  - \"http_req_failed == 0\"\nscenarios:\n  - name: \"s1\"\n    steps:\n      - name: \"health\"\n        get: \"/healthz\"\n        checks:\n          - status: 200\n          - jsonpath: \"$.path\"\n            min_len: 1\n"
        );
        let spec = config::validate_str_with_env(
            &yaml,
            &ProcessEnv,
            EnvOptions {
                allow_unresolved_env: false,
            },
        )
        .expect("valid http3 spec")
        .spec
        .expect("materialized http3 spec");

        let args = ScheduleArgs {
            max_cost_nano_usd: None,
            spec: PathBuf::from("http3.yaml"),
            cron: None,
            webhook: None,
            alert_format: "generic".to_string(),
            baseline: None,
            once: true,
            policy: None,
            allow_loopback: true,
            allow_private_cidrs: false,
            allow_hosts: None,
            min_samples: 100,
            tls_ca: Some(ca_path.clone()),
            allow_non_loopback_metrics: false,
        };
        let code = schedule_async(&args, spec, None, AlertFormat::Generic, Redactor::new()).await;
        let _ = std::fs::remove_file(&ca_path);
        handle.abort();
        assert_eq!(code, ExitCode::SUCCESS);
        assert!(hits.load(std::sync::atomic::Ordering::SeqCst) >= 1);
    }

    #[cfg(feature = "telemetry")]
    #[tokio::test]
    async fn schedule_async_exits_3_for_non_loopback_metrics_and_telemetry_ssrf_before_cron_sleep()
    {
        // 1. Non-loopback metrics_server.bind exits 3 immediately in both --once and --cron.
        let non_loopback_yaml = "version: \"1\"\nkind: \"http\"\ntarget: \"https://api.example.com\"\ntelemetry:\n  metrics_server:\n    bind: \"0.0.0.0:9090\"\nphases:\n  - name: \"p\"\n    executor: \"constant-vus\"\n    vus: 1\n    duration: \"1s\"\nscenarios:\n  - name: \"s\"\n    steps:\n      - get: \"/\"\n";
        let non_loopback_spec = config::validate_str_with_env(
            non_loopback_yaml,
            &ProcessEnv,
            EnvOptions {
                allow_unresolved_env: false,
            },
        )
        .unwrap()
        .spec
        .unwrap();

        for once in [true, false] {
            let args = ScheduleArgs {
                max_cost_nano_usd: None,
                spec: PathBuf::from("tel.yaml"),
                cron: (!once).then(|| "0 0 1 1 *".to_string()),
                webhook: None,
                alert_format: "generic".to_string(),
                baseline: None,
                once,
                policy: None,
                allow_loopback: true,
                allow_private_cidrs: false,
                allow_hosts: None,
                min_samples: 100,
                tls_ca: None,
                allow_non_loopback_metrics: false,
            };
            let started = Instant::now();
            let code = schedule_async(
                &args,
                non_loopback_spec.clone(),
                (!once).then(|| CronExpr::parse("0 0 1 1 *").unwrap()),
                AlertFormat::Generic,
                Redactor::new(),
            )
            .await;
            assert_eq!(code, ExitCode::from(3), "once={once}");
            assert!(started.elapsed() < std::time::Duration::from_millis(500));
        }

        // 2. Telemetry SSRF (metadata IP) exits 3 immediately in both --once and --cron before sleeping.
        let ssrf_yaml = "version: \"1\"\nkind: \"http\"\ntarget: \"https://api.example.com\"\nsafety:\n  allow_hosts: [\"api.example.com\", \"169.254.169.254\"]\ntelemetry:\n  otlp:\n    endpoint: \"http://169.254.169.254/v1/metrics\"\nphases:\n  - name: \"p\"\n    executor: \"constant-vus\"\n    vus: 1\n    duration: \"1s\"\nscenarios:\n  - name: \"s\"\n    steps:\n      - get: \"/\"\n";
        let ssrf_spec = config::validate_str_with_env(
            ssrf_yaml,
            &ProcessEnv,
            EnvOptions {
                allow_unresolved_env: false,
            },
        )
        .unwrap()
        .spec
        .unwrap();

        for once in [true, false] {
            let args = ScheduleArgs {
                max_cost_nano_usd: None,
                spec: PathBuf::from("tel_ssrf.yaml"),
                cron: (!once).then(|| "0 0 1 1 *".to_string()),
                webhook: None,
                alert_format: "generic".to_string(),
                baseline: None,
                once,
                policy: None,
                allow_loopback: true,
                allow_private_cidrs: false,
                allow_hosts: None,
                min_samples: 100,
                tls_ca: None,
                allow_non_loopback_metrics: false,
            };
            let started = Instant::now();
            let code = schedule_async(
                &args,
                ssrf_spec.clone(),
                (!once).then(|| CronExpr::parse("0 0 1 1 *").unwrap()),
                AlertFormat::Generic,
                Redactor::new(),
            )
            .await;
            assert_eq!(code, ExitCode::from(3), "once={once}");
            assert!(started.elapsed() < std::time::Duration::from_millis(500));
        }
    }

    #[cfg(feature = "telemetry")]
    #[tokio::test]
    async fn schedule_async_once_exports_telemetry_and_allows_loopback_metrics_server() {
        let (target_addr, _target_reqs, target_handle) = spawn_mock_http_server("200 OK").await;
        let (collector_addr, collector_reqs, collector_handle) =
            spawn_mock_http_server("204 No Content").await;

        let yaml = format!(
            "version: \"1\"\nkind: \"http\"\ntarget: \"http://127.0.0.1:{}\"\nsafety:\n  allow_hosts: [\"127.0.0.1\"]\ntelemetry:\n  otlp:\n    endpoint: \"http://127.0.0.1:{}/v1/metrics\"\n    interval: \"5s\"\n  metrics_server:\n    bind: \"127.0.0.1:0\"\nphases:\n  - name: \"p1\"\n    executor: \"constant-vus\"\n    vus: 1\n    duration: \"100ms\"\nthresholds:\n  - \"http_req_failed == 0\"\nscenarios:\n  - name: \"s1\"\n    steps:\n      - get: \"/\"\n",
            target_addr.port(),
            collector_addr.port()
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

        let args = ScheduleArgs {
            max_cost_nano_usd: None,
            spec: PathBuf::from("tel_ok.yaml"),
            cron: None,
            webhook: None,
            alert_format: "generic".to_string(),
            baseline: None,
            once: true,
            policy: None,
            allow_loopback: true,
            allow_private_cidrs: false,
            allow_hosts: None,
            min_samples: 100,
            tls_ca: None,
            allow_non_loopback_metrics: false,
        };
        let code = schedule_async(&args, spec, None, AlertFormat::Generic, Redactor::new()).await;
        assert_eq!(code, ExitCode::SUCCESS);
        assert!(
            !collector_reqs.lock().await.is_empty(),
            "expected final OTLP flush from schedule --once"
        );

        target_handle.abort();
        collector_handle.abort();
    }

    #[cfg(feature = "scripting")]
    #[tokio::test]
    async fn schedule_exits_3_for_rhai_compile_error_unknown_jump_and_zero_policy() {
        use std::time::Instant;

        let compile_yaml = "version: \"1\"\nkind: \"http\"\ntarget: \"https://api.example.com\"\nphases:\n  - name: \"p\"\n    executor: \"constant-vus\"\n    vus: 1\n    duration: \"1s\"\nscenarios:\n  - name: \"s\"\n    steps:\n      - name: \"s1\"\n        get: \"/healthz\"\n        hooks:\n          before_request:\n            script: \"let x = ???;\"\n";
        let compile_spec = config::validate_str_with_env(
            compile_yaml,
            &ProcessEnv,
            EnvOptions {
                allow_unresolved_env: false,
            },
        )
        .unwrap()
        .spec
        .unwrap();

        let jump_yaml = "version: \"1\"\nkind: \"http\"\ntarget: \"https://api.example.com\"\nphases:\n  - name: \"p\"\n    executor: \"constant-vus\"\n    vus: 1\n    duration: \"1s\"\nscenarios:\n  - name: \"s\"\n    steps:\n      - name: \"s1\"\n        get: \"/healthz\"\n        hooks:\n          after_response:\n            script: \"resp.jump_to(\\\"missing_target\\\");\"\n";
        let jump_spec = config::validate_str_with_env(
            jump_yaml,
            &ProcessEnv,
            EnvOptions {
                allow_unresolved_env: false,
            },
        )
        .unwrap()
        .spec
        .unwrap();

        for spec in [compile_spec, jump_spec] {
            for once in [true, false] {
                let args = ScheduleArgs {
                    max_cost_nano_usd: None,
                    spec: PathBuf::from("rhai_err.yaml"),
                    cron: (!once).then(|| "0 0 1 1 *".to_string()),
                    webhook: None,
                    alert_format: "generic".to_string(),
                    baseline: None,
                    once,
                    policy: None,
                    allow_loopback: false,
                    allow_private_cidrs: false,
                    allow_hosts: None,
                    min_samples: 100,
                    tls_ca: None,
                    allow_non_loopback_metrics: false,
                };
                let started = Instant::now();
                let code = schedule_async(
                    &args,
                    spec.clone(),
                    (!once).then(|| CronExpr::parse("0 0 1 1 *").unwrap()),
                    AlertFormat::Generic,
                    Redactor::new(),
                )
                .await;
                assert_eq!(code, ExitCode::from(3), "once={once}");
                assert!(started.elapsed() < std::time::Duration::from_millis(500));
            }
        }
    }

    #[cfg(feature = "scripting")]
    #[test]
    fn execute_schedule_exits_3_for_zero_policy() {
        let dir = std::env::temp_dir();
        let pid = std::process::id();
        let spec_path = dir.join(format!("loadbench_sched_rhai_ok_{pid}.yaml"));
        let policy_path = dir.join(format!("loadbench_sched_rhai_zero_policy_{pid}.yaml"));
        std::fs::write(
            &spec_path,
            "version: \"1\"\nkind: \"http\"\ntarget: \"https://api.example.com\"\nphases:\n  - name: \"p\"\n    executor: \"constant-vus\"\n    vus: 1\n    duration: \"1s\"\nscenarios:\n  - name: \"s\"\n    steps:\n      - name: \"s1\"\n        get: \"/healthz\"\n        hooks:\n          before_request:\n            script: \"\\\"continue\\\"\"\n",
        )
        .unwrap();
        std::fs::write(&policy_path, "max_hook_operations: 0\n").unwrap();
        let args = ScheduleArgs {
            max_cost_nano_usd: None,
            spec: spec_path.clone(),
            cron: None,
            webhook: None,
            alert_format: "generic".to_string(),
            baseline: None,
            once: true,
            policy: Some(policy_path.clone()),
            allow_loopback: false,
            allow_private_cidrs: false,
            allow_hosts: None,
            min_samples: 100,
            tls_ca: None,
            allow_non_loopback_metrics: false,
        };
        assert_eq!(execute_schedule(&args), ExitCode::from(3));
        let _ = std::fs::remove_file(&spec_path);
        let _ = std::fs::remove_file(&policy_path);
    }

    #[cfg(not(feature = "scripting"))]
    #[test]
    fn execute_schedule_exits_3_when_scripting_disabled() {
        let dir = std::env::temp_dir();
        let pid = std::process::id();
        let spec_path = dir.join(format!("loadbench_sched_rhai_disabled_{pid}.yaml"));
        std::fs::write(
            &spec_path,
            "version: \"1\"\nkind: \"http\"\ntarget: \"https://api.example.com\"\nphases:\n  - name: \"p\"\n    executor: \"constant-vus\"\n    vus: 1\n    duration: \"1s\"\nscenarios:\n  - name: \"s\"\n    steps:\n      - name: \"s1\"\n        get: \"/healthz\"\n        hooks:\n          before_request:\n            script: \"\\\"continue\\\"\"\n",
        )
        .unwrap();
        let args = ScheduleArgs {
            max_cost_nano_usd: None,
            spec: spec_path.clone(),
            cron: None,
            webhook: None,
            alert_format: "generic".to_string(),
            baseline: None,
            once: true,
            policy: None,
            allow_loopback: false,
            allow_private_cidrs: false,
            allow_hosts: None,
            min_samples: 100,
            tls_ca: None,
            allow_non_loopback_metrics: false,
        };
        assert_eq!(execute_schedule(&args), ExitCode::from(3));
        let _ = std::fs::remove_file(&spec_path);
    }
}

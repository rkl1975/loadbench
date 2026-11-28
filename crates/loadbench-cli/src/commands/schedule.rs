//! `loadbench schedule` cron runner and SLO regression alert command.

use std::path::PathBuf;
use std::process::ExitCode;
use std::sync::Arc;
use std::time::{Instant, SystemTime};

use clap::Args;
use loadbench_core::config::{self, ConfigError, EnvOptions, ProcessEnv, Spec};
use loadbench_core::engine::{ScenarioRunner, evaluate_run_thresholds};
use loadbench_core::metrics::DEFAULT_ERROR_RING_CAPACITY;
use loadbench_core::safety::{OperatorCliOverrides, OperatorPolicy, Redactor};
use loadbench_core::schedule::{AlertDispatcher, AlertEvent, AlertFormat, CronExpr};
use loadbench_core::transport::{
    DnsMode, DnsResolver, PoolMode, ShutdownController, TransportConfig, TransportPool,
    TransportTimeouts,
};

use crate::commands::diff::DiffFormat;
use crate::commands::run::{build_run_report, build_ssrf_policy, evaluate_baseline_diff};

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
    /// Minimum sample count required before evaluating baseline regression thresholds
    #[arg(long, default_value_t = 100)]
    pub min_samples: u64,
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
        Err(ConfigError::SchemaValidation(violations)) => {
            for v in violations {
                eprintln!(
                    "{}: [{}] {}",
                    args.spec.display(),
                    v.instance_path,
                    v.message
                );
            }
            return ExitCode::from(3);
        }
        Err(ConfigError::EnvResolution(violations)) => {
            for v in violations {
                eprintln!(
                    "{}: [{}] {}",
                    args.spec.display(),
                    v.instance_path,
                    v.message
                );
            }
            return ExitCode::from(3);
        }
        Err(err) => {
            eprintln!("error: {err}");
            return ExitCode::from(3);
        }
    };

    let Some(spec) = validated.spec else {
        eprintln!("error: failed to materialize typed spec");
        return ExitCode::from(3);
    };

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

async fn schedule_async(
    args: &ScheduleArgs,
    spec: Spec,
    cron: Option<CronExpr>,
    alert_format: AlertFormat,
    redactor: Redactor,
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
    };

    let op_policy = if args.policy.is_some() {
        base_policy.intersect_cli(&cli_overrides)
    } else {
        OperatorPolicy::from_cli(&cli_overrides)
    };
    let effective = op_policy.intersect(&spec.safety);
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

    let transport_config = TransportConfig {
        pool_mode: PoolMode::PerVu,
        timeouts,
        ..TransportConfig::default()
    };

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
        Ok(p) => p.with_ssrf_policy(ssrf_policy.clone()),
        Err(err) => {
            eprintln!("error: failed to initialize alert transport pool: {err}");
            return ExitCode::from(4);
        }
    };
    let dispatcher = AlertDispatcher::new(alert_pool, redactor.clone());

    if args.once {
        return run_single_iteration(
            args,
            &spec,
            &effective,
            &ssrf_policy,
            &transport_config,
            &dns,
            &redactor,
            &dispatcher,
            alert_format,
        )
        .await;
    }

    let Some(cron_expr) = cron else {
        eprintln!("error: --cron is required unless --once is specified");
        return ExitCode::from(3);
    };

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
            _ = tokio::time::sleep(wait_dur) => {}
            _ = tokio::signal::ctrl_c() => {
                eprintln!("schedule: received shutdown signal");
                return ExitCode::SUCCESS;
            }
        }

        let code = run_single_iteration(
            args,
            &spec,
            &effective,
            &ssrf_policy,
            &transport_config,
            &dns,
            &redactor,
            &dispatcher,
            alert_format,
        )
        .await;

        if code == ExitCode::from(2) {
            return code;
        }
    }
}

#[allow(clippy::too_many_arguments)]
async fn run_single_iteration(
    args: &ScheduleArgs,
    spec: &Spec,
    effective: &loadbench_core::safety::EffectivePolicy,
    ssrf_policy: &loadbench_core::safety::SsrfPolicy,
    transport_config: &TransportConfig,
    dns: &loadbench_core::transport::SharedDnsResolver,
    redactor: &Redactor,
    dispatcher: &AlertDispatcher,
    alert_format: AlertFormat,
) -> ExitCode {
    let runner = match ScenarioRunner::new(
        spec.clone(),
        effective.clone(),
        Some(ssrf_policy.clone()),
        redactor.clone(),
        transport_config.clone(),
        Arc::clone(dns),
        DEFAULT_ERROR_RING_CAPACITY,
    )
    .await
    {
        Ok(r) => r,
        Err(err) => {
            eprintln!("error: {err}");
            return ExitCode::from(3);
        }
    };

    let started_at = Instant::now();
    let summary = match runner.run(false).await {
        Ok(s) => s,
        Err(err) => {
            eprintln!("error: {err}");
            return ExitCode::from(4);
        }
    };
    let elapsed_secs = started_at.elapsed().as_secs_f64().max(0.001);
    let report = build_run_report(spec, &summary, elapsed_secs);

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
    if summary.feeder_exhausted_error {
        regression_reasons.push("feeder exhausted".to_string());
    }
    if !evaluate_run_thresholds(&spec.thresholds, &summary) {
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

    if summary.aborted_by_circuit_breaker || summary.aborted_by_sigint {
        return ExitCode::from(2);
    }

    if !regression_reasons.is_empty() {
        let reason = regression_reasons.join("; ");
        if let Some(webhook_url) = &args.webhook {
            let alert = AlertEvent {
                run_id: report.run_id.clone(),
                target: spec.target.clone(),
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
                return ExitCode::from(4);
            }
        }
        return ExitCode::from(1);
    }

    ExitCode::SUCCESS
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
}

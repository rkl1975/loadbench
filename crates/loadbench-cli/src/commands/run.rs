use std::io::IsTerminal;
use std::path::PathBuf;
use std::process::ExitCode;
use std::sync::Arc;

use clap::Args;
use loadbench_core::config::{self, ConfigError, EnvOptions, ProcessEnv, Spec};
use loadbench_core::engine::{ScenarioRunner, evaluate_run_thresholds};
use loadbench_core::metrics::DEFAULT_ERROR_RING_CAPACITY;
use loadbench_core::safety::{OperatorCliOverrides, OperatorPolicy, Redactor, SsrfPolicy};
use loadbench_core::transport::{
    DnsMode, DnsResolver, PoolMode, TransportConfig, TransportTimeouts,
};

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
    /// Optional path to write the JSON run summary
    #[arg(long)]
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

    let diff_format = match crate::commands::diff::DiffFormat::parse(&args.diff_format) {
        Ok(f) => f,
        Err(msg) => {
            eprintln!("error: {msg}");
            return ExitCode::from(3);
        }
    };

    let redactor = Redactor::new();
    redactor.add_env_secrets(std::env::vars());

    let runner = match ScenarioRunner::new(
        spec.clone(),
        effective,
        Some(ssrf_policy),
        redactor.clone(),
        transport_config,
        dns,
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

    if args.dry_run {
        return match runner.dry_run().await {
            Ok(summary) => {
                if let Ok(json) = serde_json::to_string_pretty(&summary) {
                    println!("{json}");
                }
                ExitCode::SUCCESS
            }
            Err(err) => {
                eprintln!("error: {err}");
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
                eprintln!("error: {err}");
                ExitCode::from(3)
            }
        };
    }

    let started_at = std::time::Instant::now();
    let use_tui = should_use_tui(args.tui, args.no_tui);
    let run_result = if use_tui {
        #[cfg(feature = "tui")]
        {
            let runner = Arc::new(runner);
            crate::tui::run_with_tui(runner, spec.target.clone()).await
        }
        #[cfg(not(feature = "tui"))]
        {
            runner.run(true).await.map_err(|e| e.to_string())
        }
    } else {
        if args.tui && !cfg!(feature = "tui") {
            eprintln!(
                "warning: --tui requested but binary was built without the 'tui' feature; falling back to summary output"
            );
        }
        runner.run(true).await.map_err(|e| e.to_string())
    };
    let elapsed_secs = started_at.elapsed().as_secs_f64().max(0.001);

    match run_result {
        Ok(summary) => {
            let report = build_run_report(&spec, &summary, elapsed_secs);

            if let Some(out_path) = &args.output_json {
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

            println!(
                "reqs={} failed={} err_rate={:.2}% p50={:.2}ms p95={:.2}ms p99={:.2}ms",
                summary.http_reqs_total,
                summary.http_req_failed,
                summary.error_rate * 100.0,
                summary.p50_service_ms,
                summary.p95_service_ms,
                summary.p99_service_ms,
            );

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
                        return ExitCode::from(3);
                    }
                }
            } else {
                false
            };

            if summary.aborted_by_circuit_breaker || summary.aborted_by_sigint {
                ExitCode::from(2)
            } else if summary.feeder_exhausted_error
                || !evaluate_run_thresholds(&spec.thresholds, &summary)
                || baseline_failed
            {
                ExitCode::from(1)
            } else {
                ExitCode::SUCCESS
            }
        }
        Err(err) => {
            eprintln!("error: {err}");
            ExitCode::from(4)
        }
    }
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

pub(crate) fn build_run_report(
    spec: &Spec,
    summary: &loadbench_core::engine::RunSummary,
    elapsed_secs: f64,
) -> loadbench_report::RunReport {
    use std::collections::BTreeMap;
    use std::time::{SystemTime, UNIX_EPOCH};

    let now_secs = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0);
    let mut env = loadbench_report::EnvironmentFingerprint::capture();
    env.target_host = Some(spec.target.clone());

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

    loadbench_report::RunReport {
        schema_version: loadbench_report::SCHEMA_VERSION.to_string(),
        run_id: format!("run-{now_secs}"),
        timestamp: format!("{now_secs}"),
        target: spec.target.clone(),
        duration_secs: elapsed_secs,
        environment: env,
        generator_health: loadbench_report::GeneratorHealth {
            worker_cpu_pct: 0.0,
            dropped_iterations: summary.dropped_iterations,
            policy_throttled_total: summary.policy_throttled_total,
            histogram_overflow_count: 0,
        },
        summary: loadbench_report::RunSummary {
            http_reqs_total: summary.http_reqs_total,
            http_req_failed: summary.http_req_failed,
            error_rate: summary.error_rate,
            rps: summary.http_reqs_total as f64 / elapsed_secs.max(0.001),
            iterations_total: summary.completed_iterations + summary.interrupted_iterations,
            retries_total: summary.retries_total,
            http_req_duration_ms: stats,
            metrics: BTreeMap::new(),
        },
        thresholds: Vec::new(),
        errors,
        series: Vec::new(),
        repeat_runs: Vec::new(),
    }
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
mod tests {
    use super::*;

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
}

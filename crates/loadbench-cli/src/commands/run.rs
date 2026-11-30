use std::io::IsTerminal;
use std::path::PathBuf;
use std::process::ExitCode;
use std::sync::Arc;

use clap::Args;
use loadbench_core::config::{self, ConfigError, EnvOptions, ProcessEnv, Spec};
use loadbench_core::engine::{DetailedRunSummary, RunnerError, ScenarioRunner};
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
        Err(RunnerError::Config(ConfigError::UnsupportedFeature {
            feature,
            capability,
            path,
        })) => {
            print_unsupported_feature_error(feature, capability, &path);
            return ExitCode::from(3);
        }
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

    let runner = Arc::new(runner);
    let started_at = std::time::Instant::now();
    let use_tui = should_use_tui(args.tui, args.no_tui);
    let run_result = if use_tui {
        #[cfg(feature = "tui")]
        {
            crate::tui::run_with_tui(Arc::clone(&runner), spec.target.clone())
                .await
                .map(|summary| {
                    let service_latency = runner.service_latency_stats();
                    let co_latency = runner.co_latency_stats();
                    let scenario_stats = runner.scenario_stats();
                    let (thresholds_passed, threshold_outcomes) =
                        runner.evaluate_thresholds(&summary);
                    DetailedRunSummary {
                        summary,
                        service_latency,
                        co_latency,
                        scenario_stats,
                        thresholds_passed,
                        threshold_outcomes,
                    }
                })
        }
        #[cfg(not(feature = "tui"))]
        {
            runner
                .run_with_details(true)
                .await
                .map_err(|e| e.to_string())
        }
    } else {
        if args.tui && !cfg!(feature = "tui") {
            eprintln!(
                "warning: --tui requested but binary was built without the 'tui' feature; falling back to summary output"
            );
        }
        runner
            .run_with_details(true)
            .await
            .map_err(|e| e.to_string())
    };
    let elapsed_secs = started_at.elapsed().as_secs_f64().max(0.001);

    match run_result {
        Ok(detailed) => {
            let summary = &detailed.summary;
            let report = build_run_report_with_details(&spec, &detailed, elapsed_secs);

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
                || !detailed.thresholds_passed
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
    assemble_run_report(
        spec,
        &detailed.summary,
        stats,
        &detailed.threshold_outcomes,
        elapsed_secs,
    )
}

fn assemble_run_report(
    spec: &Spec,
    summary: &loadbench_core::engine::RunSummary,
    stats: loadbench_report::LatencyStats,
    threshold_outcomes: &[loadbench_core::engine::RunThresholdOutcome],
    elapsed_secs: f64,
) -> loadbench_report::RunReport {
    use std::collections::BTreeMap;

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
        thresholds,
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
pub(crate) mod tests {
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

    #[tokio::test]
    async fn run_async_exits_3_for_ws_and_disabled_features() {
        use loadbench_core::config::{SpecKind, StepConfig, WsStepConfig};

        let mut ws_spec = minimal_spec(Vec::new());
        ws_spec.kind = SpecKind::Ws;
        ws_spec.target = "wss://ws.example.com".to_string();
        ws_spec.scenarios[0].steps[0] = StepConfig {
            ws: Some(WsStepConfig::default()),
            ..Default::default()
        };

        let args = default_run_args(PathBuf::from("ws.yaml"));
        assert_eq!(run_async(&args, ws_spec).await, ExitCode::from(3));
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
}

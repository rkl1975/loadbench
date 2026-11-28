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

    let ssrf_policy = SsrfPolicy {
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
    };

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

    let redactor = Redactor::new();
    redactor.add_env_secrets(std::env::vars());

    let runner = match ScenarioRunner::new(
        spec.clone(),
        effective,
        Some(ssrf_policy),
        redactor,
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

    match run_result {
        Ok(summary) => {
            if let Some(out_path) = &args.output_json
                && let Ok(json) = serde_json::to_string_pretty(&summary)
                && let Err(err) = std::fs::write(out_path, json)
            {
                eprintln!("error: failed to write '{}': {err}", out_path.display());
                return ExitCode::from(4);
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

            if summary.aborted_by_circuit_breaker || summary.aborted_by_sigint {
                ExitCode::from(2)
            } else if summary.feeder_exhausted_error
                || !evaluate_run_thresholds(&spec.thresholds, &summary)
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

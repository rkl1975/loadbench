//! `loadbench worker` CLI subcommand and configuration helpers.

use std::path::PathBuf;
use std::process::ExitCode;
use std::sync::Arc;

use clap::Args;
use loadbench_cluster::grpc::{
    ConnectRetryConfig, WorkerRuntimeState, WorkerSessionOptions, run_worker_session_with_options,
};
use loadbench_cluster::{
    ClusterError, EndpointSecurityConfig, WorkerPolicyCeiling, validate_endpoint_security,
};
use loadbench_core::safety::OperatorCliOverrides;
use tokio::sync::watch;

use super::exit_code_for_cluster_error;
use crate::commands::common::load_tls_ca_pem;

/// Arguments for `loadbench worker`.
#[derive(Clone, Args)]
pub struct WorkerArgs {
    /// Coordinator gRPC endpoint (e.g. https://127.0.0.1:50051)
    #[arg(long)]
    pub connect: String,
    /// CA certificate PEM path to verify the coordinator
    #[arg(long)]
    pub ca: Option<PathBuf>,
    /// Worker client certificate PEM path for mTLS
    #[arg(long)]
    pub cert: Option<PathBuf>,
    /// Worker client private key PEM path for mTLS
    #[arg(long)]
    pub key: Option<PathBuf>,
    /// Join token (raw secret or `ca256:<sha256>:<secret>`); falls back to env LOADBENCH_JOIN_TOKEN
    #[arg(long)]
    pub token: Option<String>,
    /// Explicit SHA-256 fingerprint pin for the coordinator CA certificate
    #[arg(long)]
    pub ca_pin: Option<String>,
    /// Warm-pool mode: serve up to N runs back-to-back, resetting state between runs
    /// (falls back to env LOADBENCH_MAX_RUNS; default: a single run)
    #[arg(long, value_name = "N")]
    pub max_runs: Option<u64>,
    /// Worker identifier
    #[arg(long)]
    pub worker_id: Option<String>,
    /// Allow sending --token over plaintext http:// (unsafe; for local dev only)
    #[arg(long, alias = "insecure-plaintext")]
    pub allow_insecure_http: bool,
    /// Optional read-only operator safety policy YAML path
    #[arg(long)]
    pub policy: Option<PathBuf>,
    /// Operator max_rps ceiling override
    #[arg(long)]
    pub max_rps: Option<u64>,
    /// Operator max_in_flight ceiling override
    #[arg(long)]
    pub max_in_flight: Option<u64>,
    /// Override allowed target hosts (comma-separated)
    #[arg(long, value_delimiter = ',')]
    pub allow_hosts: Option<Vec<String>>,
    /// Allow loopback targets (127.0.0.0/8, ::1)
    #[arg(long)]
    pub allow_loopback: bool,
    /// Allow private RFC1918 / ULA / CGNAT CIDRs
    #[arg(long)]
    pub allow_private_cidrs: bool,
    /// Optional PEM-encoded CA certificate bundle to trust for HTTP/gRPC/WS/SSE/HTTP3 targets
    #[arg(long, value_name = "PATH")]
    pub tls_ca: Option<PathBuf>,
    /// Enforce ADR-0022 strict operator asset boundary (zero scenario filesystem reads)
    #[arg(long)]
    pub operator_strict_assets: bool,
    /// Per-bundle and aggregate local feeder byte ceiling (default 50 MB)
    #[arg(
        long,
        default_value_t = loadbench_cluster::data_sync::DEFAULT_MAX_BUNDLE_BYTES
    )]
    pub max_bundle_bytes: u64,
}

impl std::fmt::Debug for WorkerArgs {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("WorkerArgs")
            .field("connect", &self.connect)
            .field("ca", &self.ca)
            .field("cert", &self.cert)
            .field("key", &self.key)
            .field("token", &self.token.as_ref().map(|_| "<redacted>"))
            .field("ca_pin", &self.ca_pin)
            .field("max_runs", &self.max_runs)
            .field("worker_id", &self.worker_id)
            .field("allow_insecure_http", &self.allow_insecure_http)
            .field("policy", &self.policy)
            .field("max_rps", &self.max_rps)
            .field("max_in_flight", &self.max_in_flight)
            .field("allow_hosts", &self.allow_hosts)
            .field("allow_loopback", &self.allow_loopback)
            .field("allow_private_cidrs", &self.allow_private_cidrs)
            .field("tls_ca", &self.tls_ca)
            .field("operator_strict_assets", &self.operator_strict_assets)
            .field("max_bundle_bytes", &self.max_bundle_bytes)
            .finish()
    }
}

/// Execute `loadbench worker`.
pub fn execute_worker(args: &WorkerArgs) -> ExitCode {
    let max_runs = match worker_max_runs(args) {
        Ok(m) => m,
        Err(msg) => {
            eprintln!("error: {msg}");
            return ExitCode::from(3);
        }
    };
    let security = match build_worker_security_config(args) {
        Ok(cfg) => cfg,
        Err(err) => {
            eprintln!("error: {err}");
            return ExitCode::from(3);
        }
    };

    if let Err(err) = validate_endpoint_security(&security) {
        eprintln!("error: {err}");
        return ExitCode::from(3);
    }

    let tls_ca_pem = if let Some(ca_path) = &args.tls_ca {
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

    let overrides = OperatorCliOverrides {
        allow_hosts: args.allow_hosts.clone(),
        max_rps: args.max_rps,
        max_in_flight: args.max_in_flight,
        allow_loopback: args.allow_loopback.then_some(true),
        allow_loopback_ports: None,
        allow_private_cidrs: args.allow_private_cidrs.then_some(true),
        allow_metadata: None,
        allow_proxy_env: None,
        max_duration: None,
        // Distributed cost-cap sharding (`floor(cap / W)`) lands with #181.
        max_estimated_cost_usd: None,
    };

    let policy_ceiling =
        match WorkerPolicyCeiling::from_file_and_overrides(args.policy.as_deref(), &overrides) {
            Ok(p) => p,
            Err(err) => {
                eprintln!("error: {err}");
                return ExitCode::from(3);
            }
        };

    let worker_id = args
        .worker_id
        .clone()
        .unwrap_or_else(|| format!("worker-{}", loadbench_cluster::new_id()));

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

    rt.block_on(async move {
        let (shutdown_tx, shutdown_rx) = watch::channel(false);
        let state = Arc::new(WorkerRuntimeState::new(worker_id.clone()));

        tokio::spawn(async move {
            let _ = tokio::signal::ctrl_c().await;
            let _ = shutdown_tx.send(true);
        });

        let session_opts = WorkerSessionOptions {
            tls_ca_pem,
            metrics_flush_interval: None,
            strict_operator_assets: args.operator_strict_assets,
            max_bundle_bytes: args.max_bundle_bytes,
            ..WorkerSessionOptions::default()
        };

        let result = if let Some(max_runs) = max_runs {
            loadbench_cluster::worker_reset::run_warm_worker_loop(
                &security,
                worker_id,
                policy_ceiling,
                state,
                shutdown_rx,
                ConnectRetryConfig::default(),
                session_opts,
                Some(max_runs),
            )
            .await
            .map(|_| ())
        } else {
            run_worker_session_with_options(
                &security,
                worker_id,
                policy_ceiling,
                state,
                shutdown_rx,
                ConnectRetryConfig::default(),
                session_opts,
            )
            .await
        };
        match result {
            Ok(()) => ExitCode::SUCCESS,
            Err(err) => {
                eprintln!("error: {err}");
                exit_code_for_cluster_error(&err)
            }
        }
    })
}

/// `--max-runs`, else env `LOADBENCH_MAX_RUNS`; `None` means a single run.
pub(super) fn worker_max_runs(args: &WorkerArgs) -> Result<Option<u64>, String> {
    if args.max_runs.is_some() {
        return Ok(args.max_runs);
    }
    match std::env::var("LOADBENCH_MAX_RUNS") {
        Ok(raw) if !raw.trim().is_empty() => raw
            .trim()
            .parse::<u64>()
            .map(Some)
            .map_err(|_| format!("invalid LOADBENCH_MAX_RUNS '{raw}'")),
        _ => Ok(None),
    }
}

pub(super) fn build_worker_security_config(
    args: &WorkerArgs,
) -> Result<EndpointSecurityConfig, ClusterError> {
    let ca_cert_pem = args.ca.as_ref().map(std::fs::read).transpose()?;
    let client_cert_pem = args.cert.as_ref().map(std::fs::read).transpose()?;
    let client_key_pem = args.key.as_ref().map(std::fs::read).transpose()?;

    Ok(EndpointSecurityConfig {
        endpoint: args.connect.clone(),
        token: args.token.clone().or_else(|| {
            std::env::var("LOADBENCH_JOIN_TOKEN")
                .ok()
                .filter(|t| !t.is_empty())
        }),
        allow_insecure_http: args.allow_insecure_http,
        ca_cert_pem,
        client_cert_pem,
        client_key_pem,
        ca_pin_sha256: args.ca_pin.clone(),
    })
}

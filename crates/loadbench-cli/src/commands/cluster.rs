use std::net::SocketAddr;
use std::path::PathBuf;
use std::process::ExitCode;
use std::sync::Arc;

use clap::Args;
use loadbench_cluster::coordinator::OnWorkerDrop;
use loadbench_cluster::data_sync::DEFAULT_MAX_BUNDLE_BYTES;
use loadbench_cluster::grpc::{
    CoordinatorState, CoordinatorTlsConfig, WorkerRuntimeState, run_worker_session,
    spawn_coordinator_server,
};
use loadbench_cluster::{
    ClusterError, EndpointSecurityConfig, ParsedJoinToken, WorkerPolicyCeiling,
    validate_endpoint_security,
};
use loadbench_core::config::parse_duration;
use loadbench_core::safety::OperatorCliOverrides;
use tokio::sync::watch;

/// Arguments for `loadbench coordinator`.
#[derive(Debug, Clone, Args)]
pub struct CoordinatorArgs {
    /// Socket address to listen on
    #[arg(long, default_value = "127.0.0.1:50051")]
    pub listen: SocketAddr,
    /// CA certificate PEM path for verifying worker client certificates
    #[arg(long)]
    pub ca: Option<PathBuf>,
    /// Coordinator server certificate PEM path
    #[arg(long)]
    pub cert: Option<PathBuf>,
    /// Coordinator server private key PEM path
    #[arg(long)]
    pub key: Option<PathBuf>,
    /// Optional join token required from registering workers
    #[arg(long)]
    pub token: Option<String>,
    /// Heartbeat interval (dead-man lease is 3x this interval)
    #[arg(long, default_value = "5s")]
    pub heartbeat_interval: String,
    /// Allow plaintext HTTP/2 without mTLS (unsafe; for local dev only)
    #[arg(long, alias = "insecure-plaintext")]
    pub allow_insecure_http: bool,
    /// Optional run identifier
    #[arg(long)]
    pub run_id: Option<String>,
    /// Policy when an active worker drops (abort, continue, or rebalance)
    #[arg(long, default_value = "abort")]
    pub on_worker_drop: String,
    /// Maximum local feeder bundle size in bytes before requiring shared/object storage (default 50 MB)
    #[arg(long, default_value_t = DEFAULT_MAX_BUNDLE_BYTES)]
    pub max_bundle_bytes: u64,
}

/// Arguments for `loadbench worker`.
#[derive(Debug, Clone, Args)]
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
    /// Join token (raw secret or ca256:<sha256>:<secret>)
    #[arg(long)]
    pub token: Option<String>,
    /// Explicit SHA-256 fingerprint pin for the coordinator CA certificate
    #[arg(long)]
    pub ca_pin: Option<String>,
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
}

/// Execute `loadbench coordinator`.
pub fn execute_coordinator(args: &CoordinatorArgs) -> ExitCode {
    let hb_interval = match parse_duration(&args.heartbeat_interval, "$.heartbeat_interval") {
        Ok(d) => d,
        Err(err) => {
            eprintln!("error: invalid --heartbeat-interval: {err}");
            return ExitCode::from(3);
        }
    };

    let tls = if args.allow_insecure_http {
        None
    } else {
        let (Some(ca_path), Some(cert_path), Some(key_path)) = (&args.ca, &args.cert, &args.key)
        else {
            eprintln!(
                "error: coordinator requires --ca, --cert, and --key for mandatory mTLS (or --allow-insecure-http)"
            );
            return ExitCode::from(3);
        };
        let ca_cert_pem = match std::fs::read(ca_path) {
            Ok(b) => b,
            Err(err) => {
                eprintln!(
                    "error: failed to read CA cert '{}': {err}",
                    ca_path.display()
                );
                return ExitCode::from(3);
            }
        };
        let server_cert_pem = match std::fs::read(cert_path) {
            Ok(b) => b,
            Err(err) => {
                eprintln!(
                    "error: failed to read server cert '{}': {err}",
                    cert_path.display()
                );
                return ExitCode::from(3);
            }
        };
        let server_key_pem = match std::fs::read(key_path) {
            Ok(b) => b,
            Err(err) => {
                eprintln!(
                    "error: failed to read server key '{}': {err}",
                    key_path.display()
                );
                return ExitCode::from(3);
            }
        };
        Some(CoordinatorTlsConfig {
            ca_cert_pem,
            server_cert_pem,
            server_key_pem,
        })
    };

    let token_secret = match &args.token {
        Some(raw) => match ParsedJoinToken::parse(raw) {
            Ok(parsed) => Some(parsed.secret),
            Err(err) => {
                eprintln!("error: {err}");
                return ExitCode::from(3);
            }
        },
        None => None,
    };

    let on_worker_drop: OnWorkerDrop = match args.on_worker_drop.parse() {
        Ok(policy) => policy,
        Err(err) => {
            eprintln!("error: {err}");
            return ExitCode::from(3);
        }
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

    rt.block_on(async move {
        let run_id = args
            .run_id
            .clone()
            .unwrap_or_else(loadbench_cluster::new_id);
        let state = Arc::new(CoordinatorState::with_options(
            run_id,
            hb_interval,
            token_secret,
            on_worker_drop,
            None,
        ));
        let (shutdown_tx, shutdown_rx) = watch::channel(false);

        let (bound_addr, handle) =
            match spawn_coordinator_server(args.listen, state, tls, shutdown_rx).await {
                Ok(v) => v,
                Err(err) => {
                    eprintln!("error: failed to start coordinator: {err}");
                    return ExitCode::from(4);
                }
            };

        println!("coordinator listening on {bound_addr}");
        let _ = tokio::signal::ctrl_c().await;
        let _ = shutdown_tx.send(true);
        match handle.await {
            Ok(Ok(())) => ExitCode::SUCCESS,
            Ok(Err(err)) => {
                eprintln!("error: coordinator exited with error: {err}");
                ExitCode::from(4)
            }
            Err(err) => {
                eprintln!("error: coordinator task panicked: {err}");
                ExitCode::from(4)
            }
        }
    })
}

/// Execute `loadbench worker`.
pub fn execute_worker(args: &WorkerArgs) -> ExitCode {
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

    let overrides = OperatorCliOverrides {
        allow_hosts: args.allow_hosts.clone(),
        max_rps: args.max_rps,
        max_in_flight: args.max_in_flight,
        allow_loopback: args.allow_loopback.then_some(true),
        allow_loopback_ports: None,
        allow_private_cidrs: args.allow_private_cidrs.then_some(true),
        allow_metadata: None,
        allow_proxy_env: None,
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

        match run_worker_session(&security, worker_id, policy_ceiling, state, shutdown_rx).await {
            Ok(()) => ExitCode::SUCCESS,
            Err(ClusterError::PolicyViolation(msg)) => {
                eprintln!("error: {msg}");
                ExitCode::from(3)
            }
            Err(err) => {
                eprintln!("error: {err}");
                ExitCode::from(4)
            }
        }
    })
}

fn build_worker_security_config(args: &WorkerArgs) -> Result<EndpointSecurityConfig, ClusterError> {
    let ca_cert_pem = args.ca.as_ref().map(std::fs::read).transpose()?;
    let client_cert_pem = args.cert.as_ref().map(std::fs::read).transpose()?;
    let client_key_pem = args.key.as_ref().map(std::fs::read).transpose()?;

    Ok(EndpointSecurityConfig {
        endpoint: args.connect.clone(),
        token: args.token.clone(),
        allow_insecure_http: args.allow_insecure_http,
        ca_cert_pem,
        client_cert_pem,
        client_key_pem,
        ca_pin_sha256: args.ca_pin.clone(),
    })
}

use std::net::SocketAddr;
use std::path::PathBuf;
use std::process::ExitCode;
use std::sync::Arc;
use std::time::Duration;

use clap::Args;
use loadbench_cluster::coordinator::{OnWorkerDrop, WorkerDropAction};
#[cfg(feature = "protocols")]
use loadbench_cluster::data_sync::ProtoBundleData;
use loadbench_cluster::data_sync::{
    CoordinatorLifecycleOrchestrator, DEFAULT_MAX_BUNDLE_BYTES, collect_worker_spec_secrets,
    prepare_worker_spec_with_wasm,
};
#[cfg(feature = "protocols")]
use loadbench_cluster::grpc::resolve_spec_proto_bundle;
#[cfg(feature = "telemetry")]
use loadbench_cluster::grpc::{CompiledCoordinatorTelemetry, CoordinatorTelemetryConfig};
use loadbench_cluster::grpc::{
    ConnectRetryConfig, CoordinatorState, CoordinatorTlsConfig, WorkerRuntimeState,
    WorkerSessionOptions, run_worker_session_with_options, spawn_coordinator_server,
};
use loadbench_cluster::pb::StartRunCommand;
use loadbench_cluster::{
    ClusterError, EndpointSecurityConfig, ParsedJoinToken, WorkerPolicyCeiling,
    validate_endpoint_security,
};
use loadbench_core::config::{
    self, ConfigError, EnvOptions, ExecutorKind, ProcessEnv, Spec, parse_duration,
    spec_requires_grpc, spec_requires_ws,
};
use loadbench_core::engine::lifecycle::ShutdownSignal;
use loadbench_core::safety::{
    OperatorCliOverrides, OperatorPolicy, Redactor, ssrf_policy_from_effective,
};
use loadbench_core::transport::{
    DnsMode, DnsResolver, PoolMode, ShutdownController, TransportConfig, TransportPool,
    TransportTimeouts,
};
use tokio::sync::watch;

use crate::commands::run::{
    load_tls_ca_pem, print_config_error, print_unsupported_feature_error,
    validate_metrics_server_bind,
};
use crate::exit_codes::SigintLatch;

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
    /// Optional loadbench.yaml specification to orchestrate across workers
    #[arg(long, value_name = "PATH")]
    pub spec: Option<PathBuf>,
    /// Optional read-only operator safety policy YAML path
    #[arg(long, value_name = "PATH")]
    pub policy: Option<PathBuf>,
    /// Override allowed target/telemetry hosts (comma-separated)
    #[arg(long, value_delimiter = ',')]
    pub allow_hosts: Option<Vec<String>>,
    /// Allow loopback targets/collectors (127.0.0.0/8, ::1)
    #[arg(long)]
    pub allow_loopback: bool,
    /// Allow private RFC1918 / ULA / CGNAT CIDRs
    #[arg(long)]
    pub allow_private_cidrs: bool,
    /// Allow telemetry.metrics_server.bind on non-loopback addresses
    #[arg(long)]
    pub allow_non_loopback_metrics: bool,
    /// Minimum number of workers required before starting `--spec` pre-flight and dispatch
    #[arg(long, default_value_t = 1)]
    pub min_workers: usize,
    /// Total gRPC/WS connections to shard across workers
    #[arg(long, value_parser = clap::value_parser!(u64).range(1..))]
    pub connections: Option<u64>,
    /// Optional PEM-encoded CA certificate bundle to trust for target/collector/reflection TLS
    #[arg(long, value_name = "PATH")]
    pub tls_ca: Option<PathBuf>,
    /// Cluster-wide LLM spend cap in USD, enforced as exact nano-USD. Each of the `W` workers
    /// gets `floor(cap / W)`; the coordinator stops the run (exit 2) on a global breach. Can only
    /// lower `--policy` / spec `max_estimated_cost_usd` caps
    #[arg(long = "max-cost-usd", value_name = "USD", value_parser = loadbench_core::safety::parse_max_cost_usd)]
    pub max_cost_nano_usd: Option<u64>,
    /// Live operator consoles (`--ui-bind`, `--tui`; M8 #136 / #143)
    #[command(flatten)]
    pub ui: CoordinatorUiArgs,
}

/// Coordinator live-console flags. `--ui-*` HTTP flags are distinct from the SSRF
/// `--allow-hosts` target allowlist.
#[derive(Debug, Clone, Default, Args)]
pub struct CoordinatorUiArgs {
    /// Serve the embedded web dashboard on this address with live cluster control
    /// (requires the `dashboard` feature; non-loopback binds require a bearer token)
    #[arg(long, value_name = "ADDR")]
    pub ui_bind: Option<SocketAddr>,
    /// Dashboard bearer token (also reads LOADBENCH_UI_TOKEN)
    #[arg(long, value_name = "TOKEN", requires = "ui_bind")]
    pub ui_bearer_token: Option<String>,
    /// Additional allowed dashboard `Host` header values (comma-separated)
    #[arg(long, value_delimiter = ',', value_name = "HOST", requires = "ui_bind")]
    pub ui_allow_hosts: Vec<String>,
    /// Additional allowed dashboard `Origin` header values (comma-separated)
    #[arg(
        long,
        value_delimiter = ',',
        value_name = "ORIGIN",
        requires = "ui_bind"
    )]
    pub ui_allow_origins: Vec<String>,
    /// Run history directory shown by the dashboard (default: ~/.loadbench/runs)
    #[arg(long, value_name = "PATH", requires = "ui_bind")]
    pub ui_runs_dir: Option<PathBuf>,
    /// PEM certificate chain to serve the dashboard over HTTPS (with --ui-tls-key)
    #[arg(long, value_name = "PATH", requires = "ui_bind")]
    pub ui_tls_cert: Option<PathBuf>,
    /// PEM private key for --ui-tls-cert
    #[arg(long, value_name = "PATH", requires = "ui_bind")]
    pub ui_tls_key: Option<PathBuf>,
    /// Explicitly allow a plain-HTTP dashboard on a non-loopback --ui-bind (unsafe)
    #[arg(long, requires = "ui_bind")]
    pub ui_allow_insecure_http: bool,
    /// OIDC issuer (`iss`) accepted for control-RPC and dashboard bearer tokens (requires
    /// --jwks-url and --oidc-audience; the dashboard then requires TLS unless loopback)
    #[arg(long, value_name = "URL")]
    pub oidc_issuer: Option<String>,
    /// JWKS URL used to verify OIDC tokens (mandatory with OIDC; no discovery)
    #[arg(long, value_name = "URL")]
    pub jwks_url: Option<String>,
    /// Required OIDC audience (`aud`)
    #[arg(long, value_name = "AUD")]
    pub oidc_audience: Option<String>,
    /// Dotted claim path holding the viewer/operator/admin role(s)
    #[arg(long, value_name = "PATH", default_value = loadbench_core::safety::DEFAULT_ROLE_CLAIM)]
    pub oidc_role_claim: String,
    /// Interactive terminal console with live cluster controls (requires the `tui` feature)
    #[arg(long)]
    pub tui: bool,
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
    /// Join token (raw secret or ca256:<sha256>:<secret>); falls back to env LOADBENCH_JOIN_TOKEN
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
}

/// Coordinator `--spec` run verdict, matching [`crate::exit_codes::load_run_exit_code`]:
/// `SIGINT` (`130`, incl. the TUI's Ctrl+C key) wins over a safety abort (`2`: global `abort_on`
/// circuit breaker, LLM cost cap, `--on-worker-drop abort`), which wins over a cluster internal
/// error (`4`: all workers dropped mid-run or completion deadline expired with missing final
/// metrics). Anything else (a normal finish or an operator stop via `Stop` RPC, dashboard, or
/// TUI `q`/`x`) exits `0`: the coordinator evaluates no thresholds.
fn coordinator_exit_code(sigint: bool, safety_aborted: bool, cluster_internal_error: bool) -> u8 {
    crate::exit_codes::load_run_exit_code(
        sigint,
        safety_aborted,
        cluster_internal_error.then_some(crate::exit_codes::INTERNAL),
        false,
    )
}

/// Terminal outcome of [`run_coordinator_completion_loop`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum CoordinatorLoopOutcome {
    /// All dispatched workers finished, or an operator/safety stop terminated the run.
    CompletedOrStopped { worker_drop_aborted: bool },
    /// `SIGINT` interrupted the completion wait.
    Sigint { worker_drop_aborted: bool },
    /// Every active worker dropped mid-run before completion.
    AllWorkersLost { worker_drop_aborted: bool },
    /// Completion deadline elapsed while one or more workers had not sent `is_final = true`.
    CompletionDeadlineExceeded {
        missing_final_frames: usize,
        worker_drop_aborted: bool,
    },
}

/// Why [`wait_for_pruned_min_workers`] returned.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum MinWorkersWait {
    /// Enough workers are connected: continue towards dispatch.
    Ready,
    /// A `SIGINT` arrived (now or earlier, via the latch): the run was stopped.
    Sigint,
    /// The run was stopped before dispatch by an operator (`Stop` RPC, dashboard, TUI).
    Stopped,
}

/// Exit code for a coordinator that stopped while waiting for `--min-workers`, or `None` to
/// continue. A `SIGINT` (or the TUI's Ctrl+C key, which stops the run as a `SIGINT`) exits
/// `130`; an operator stop exits `0` (operator stops exit by results, and nothing ran).
fn min_workers_wait_exit_code(wait: MinWorkersWait, tui_ctrl_c: bool) -> Option<u8> {
    match wait {
        MinWorkersWait::Ready => None,
        MinWorkersWait::Sigint => Some(crate::exit_codes::SIGINT),
        MinWorkersWait::Stopped if tui_ctrl_c => Some(crate::exit_codes::SIGINT),
        MinWorkersWait::Stopped => Some(crate::exit_codes::SUCCESS),
    }
}

/// Exit code when coordinator pre-run setup or auth fails: `SIGINT` (`130`) supersedes the
/// underlying setup (`4`) or auth (`3`/`4`) failure when Ctrl-C arrived during setup/auth.
fn setup_or_auth_error_exit_code(sigint: bool, fallback_code: u8) -> u8 {
    if sigint {
        crate::exit_codes::SIGINT
    } else {
        fallback_code
    }
}

fn exit_code_for_cluster_error(err: &ClusterError) -> ExitCode {
    match err {
        ClusterError::PolicyViolation(_)
        | ClusterError::FeatureParityMismatch { .. }
        | ClusterError::Config(_)
        | ClusterError::TelemetryConfig(_)
        | ClusterError::InvalidEndpoint(_, _)
        | ClusterError::PlaintextTokenRejected(_)
        | ClusterError::PlaintextDisallowed(_)
        | ClusterError::MissingTlsCredentials
        | ClusterError::CaPinMismatch { .. }
        | ClusterError::InvalidToken(_)
        | ClusterError::Policy(_) => ExitCode::from(3),
        ClusterError::DataSync(ds) if ds.exit_code() == 3 => ExitCode::from(3),
        #[cfg(feature = "telemetry")]
        ClusterError::Telemetry(_) => ExitCode::from(3),
        ClusterError::Runner(
            loadbench_core::engine::RunnerError::Config(_)
            | loadbench_core::engine::RunnerError::Feeder(_),
        ) => ExitCode::from(3),
        #[cfg(feature = "scripting")]
        ClusterError::Runner(loadbench_core::engine::RunnerError::Scripting(_)) => {
            ExitCode::from(3)
        }
        #[cfg(feature = "wasm-hooks")]
        ClusterError::Runner(loadbench_core::engine::RunnerError::WasmHook(_)) => ExitCode::from(3),
        #[cfg(any(feature = "protocols", feature = "http3"))]
        ClusterError::Runner(loadbench_core::engine::RunnerError::Protocol(
            loadbench_core::protocols::ProtocolError::Proto(_)
            | loadbench_core::protocols::ProtocolError::Io(_),
        )) => ExitCode::from(3),
        _ => ExitCode::from(4),
    }
}

fn derive_cluster_workload(
    spec: &Spec,
    effective: &loadbench_core::safety::EffectivePolicy,
    connections_override: Option<u64>,
) -> (u64, u64, Option<u64>, Option<u64>, Option<u64>, u64) {
    let mut peak_rate = 0u64;
    let mut peak_vus = 0u64;
    let mut peak_demand_in_flight = 0u64;
    let mut has_phase_in_flight = false;
    let mut total_duration_ms = 0u64;

    for phase in &spec.phases {
        if let Ok(d) = parse_duration(&phase.duration, "/phases/duration") {
            let ms = u64::try_from(d.as_millis()).unwrap_or(u64::MAX);
            total_duration_ms = total_duration_ms.saturating_add(ms);
        }
        match phase.executor {
            ExecutorKind::ConstantArrivalRate => {
                let r = phase.rate.unwrap_or(1);
                let mif = phase.max_in_flight.unwrap_or(r.max(64));
                peak_rate = peak_rate.max(r);
                peak_demand_in_flight = peak_demand_in_flight.max(mif);
                has_phase_in_flight = true;
            }
            ExecutorKind::RampingArrivalRate => {
                let r = phase
                    .start_rate
                    .unwrap_or(0)
                    .max(phase.end_rate.unwrap_or(1));
                let mif = phase.max_in_flight.unwrap_or(r.max(64));
                peak_rate = peak_rate.max(r);
                peak_demand_in_flight = peak_demand_in_flight.max(mif);
                has_phase_in_flight = true;
            }
            ExecutorKind::ConstantVus => {
                let v = phase.vus.unwrap_or(1);
                peak_vus = peak_vus.max(v);
                peak_demand_in_flight = peak_demand_in_flight.max(phase.max_in_flight.unwrap_or(v));
                if phase.max_in_flight.is_some() {
                    has_phase_in_flight = true;
                }
            }
            ExecutorKind::RampingVus => {
                let v = phase.start_vus.unwrap_or(0).max(phase.end_vus.unwrap_or(1));
                peak_vus = peak_vus.max(v);
                peak_demand_in_flight = peak_demand_in_flight.max(phase.max_in_flight.unwrap_or(v));
                if phase.max_in_flight.is_some() {
                    has_phase_in_flight = true;
                }
            }
        }
    }

    let base_in_flight = has_phase_in_flight.then_some(peak_demand_in_flight);
    let max_in_flight = match (base_in_flight, effective.max_in_flight) {
        (Some(base), Some(cap)) => Some(base.min(cap)),
        (Some(base), None) => Some(base),
        (None, Some(cap)) => Some(if spec.phases.is_empty() {
            cap
        } else {
            peak_demand_in_flight.min(cap)
        }),
        (None, None) => None,
    };
    let max_rps = effective.max_rps;
    let effective_demand = effective
        .max_in_flight
        .map_or(peak_demand_in_flight, |cap| peak_demand_in_flight.min(cap));
    let connections = if spec_requires_grpc(spec) || spec_requires_ws(spec) {
        Some(connections_override.unwrap_or_else(|| peak_vus.max(effective_demand)))
    } else {
        None
    };

    (
        peak_rate,
        peak_vus,
        max_in_flight,
        max_rps,
        connections,
        total_duration_ms,
    )
}

/// Execute `loadbench coordinator`.
pub fn execute_coordinator(args: &CoordinatorArgs) -> ExitCode {
    if args.connections == Some(0) {
        eprintln!("error: --connections must be at least 1");
        return ExitCode::from(3);
    }
    // Policy used only to pin the IdP fetch allow-list (`allow_idp_hosts`).
    let idp_policy = match &args.policy {
        Some(path) => match OperatorPolicy::from_file(path) {
            Ok(p) => p,
            Err(err) => {
                eprintln!("error: {err}");
                return ExitCode::from(3);
            }
        },
        None => OperatorPolicy::default(),
    };
    let oidc_verifier = match coordinator_oidc_verifier(&args.ui, &idp_policy) {
        Ok(v) => v,
        Err(msg) => {
            eprintln!("error: {msg}");
            return ExitCode::from(3);
        }
    };
    let ui_config = match prepare_coordinator_ui(&args.ui, &idp_policy) {
        Ok(cfg) => cfg,
        Err(code) => return code,
    };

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

    let token_arg = args.token.clone().or_else(|| {
        std::env::var("LOADBENCH_JOIN_TOKEN")
            .ok()
            .filter(|t| !t.is_empty())
    });
    let token_secret = match &token_arg {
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

    let spec_and_secrets = if let Some(spec_path) = &args.spec {
        let validated = match config::validate_file_with_env(
            spec_path,
            &ProcessEnv,
            EnvOptions {
                allow_unresolved_env: false,
            },
        ) {
            Ok(v) => v,
            Err(err) => {
                print_config_error(spec_path, &err);
                return ExitCode::from(3);
            }
        };
        let Some(spec) = validated.spec else {
            eprintln!("error: failed to materialize typed spec");
            return ExitCode::from(3);
        };
        if spec.kind == config::SpecKind::Replay {
            eprintln!(
                "error: kind 'replay' is local-only in this release and cannot run on a coordinator; use `loadbench replay --spec {}` instead",
                spec_path.display()
            );
            return ExitCode::from(3);
        }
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
        #[cfg(any(feature = "scripting", feature = "wasm-hooks"))]
        {
            let redactor = Redactor::new();
            redactor.add_env_secrets(std::env::vars());
            for secret in &validated.resolved_secrets {
                redactor.add_global_secret(secret);
            }
            #[cfg(feature = "scripting")]
            if let Err(err) = loadbench_core::engine::validate_spec_rhai_hooks(&spec, &redactor) {
                match err {
                    loadbench_core::engine::RunnerError::Config(cfg_err) => {
                        print_config_error(spec_path, &cfg_err);
                    }
                    other => {
                        eprintln!("error: {}", redactor.scrub_str(&other.to_string()));
                    }
                }
                return ExitCode::from(3);
            }
            #[cfg(feature = "wasm-hooks")]
            if let Err(err) = loadbench_core::engine::validate_spec_wasm_hooks(&spec, &redactor) {
                match err {
                    loadbench_core::engine::RunnerError::Config(cfg_err) => {
                        print_config_error(spec_path, &cfg_err);
                    }
                    other => {
                        eprintln!("error: {}", redactor.scrub_str(&other.to_string()));
                    }
                }
                return ExitCode::from(3);
            }
        }
        Some((spec, validated.resolved_secrets))
    } else {
        None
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

    if let Some((spec, resolved_secrets)) = spec_and_secrets {
        return rt.block_on(execute_coordinator_with_spec(
            args,
            spec,
            &resolved_secrets,
            hb_interval,
            tls,
            token_secret,
            on_worker_drop,
            custom_ca_pem,
            ui_config,
            oidc_verifier,
        ));
    }

    // M8 #135: live `ScaleRate` is clamped to the operator policy even without a spec.
    let standalone_policy = match &args.policy {
        Some(path) => match OperatorPolicy::from_file(path) {
            Ok(p) => p,
            Err(err) => {
                eprintln!("error: {err}");
                return ExitCode::from(3);
            }
        },
        None => OperatorPolicy::default(),
    };

    rt.block_on(async move {
        let run_id = args
            .run_id
            .clone()
            .unwrap_or_else(loadbench_cluster::new_id);
        let mut standalone_state =
            CoordinatorState::with_options(run_id, hb_interval, token_secret, on_worker_drop, None)
                .with_operator_policy(standalone_policy);
        if let Some(v) = oidc_verifier {
            standalone_state = standalone_state.with_oidc_verifier(v);
        }
        let state = Arc::new(standalone_state);
        let (shutdown_tx, shutdown_rx) = watch::channel(false);

        let (bound_addr, handle) = match spawn_coordinator_server(
            args.listen,
            Arc::clone(&state),
            tls,
            shutdown_rx.clone(),
        )
        .await
        {
            Ok(v) => v,
            Err(err) => {
                eprintln!("error: failed to start coordinator: {err}");
                return ExitCode::from(4);
            }
        };

        println!("coordinator listening on {bound_addr}");
        let _ = std::io::Write::flush(&mut std::io::stdout());
        let mut console = match CoordinatorConsole::start(
            &args.ui,
            ui_config,
            &state,
            &shutdown_rx,
            format!("coordinator {bound_addr}"),
        )
        .await
        {
            Ok(c) => c,
            Err(msg) => {
                eprintln!("error: {msg}");
                shutdown_coordinator_server(shutdown_tx, handle).await;
                return ExitCode::from(4);
            }
        };
        tokio::select! {
            _ = tokio::signal::ctrl_c() => {}
            () = console.tui_exited() => {}
        }
        console.finish().await;
        match shutdown_coordinator_server_checked(shutdown_tx, handle).await {
            None | Some(Ok(Ok(()))) => ExitCode::SUCCESS,
            Some(Ok(Err(err))) => {
                eprintln!("error: coordinator exited with error: {err}");
                ExitCode::from(4)
            }
            Some(Err(err)) => {
                eprintln!("error: coordinator task panicked: {err}");
                ExitCode::from(4)
            }
        }
    })
}

async fn shutdown_coordinator_server_checked(
    shutdown_tx: watch::Sender<bool>,
    mut server_handle: tokio::task::JoinHandle<Result<(), ClusterError>>,
) -> Option<Result<Result<(), ClusterError>, tokio::task::JoinError>> {
    let _ = shutdown_tx.send(true);
    match tokio::time::timeout(Duration::from_secs(1), &mut server_handle).await {
        Ok(res) => Some(res),
        Err(_) => {
            server_handle.abort();
            let _ = server_handle.await;
            None
        }
    }
}

async fn shutdown_coordinator_server(
    shutdown_tx: watch::Sender<bool>,
    server_handle: tokio::task::JoinHandle<Result<(), ClusterError>>,
) {
    let _ = shutdown_coordinator_server_checked(shutdown_tx, server_handle).await;
}

#[cfg(feature = "dashboard")]
type CoordinatorUiConfig = Option<crate::ui::DashboardConfig>;
#[cfg(not(feature = "dashboard"))]
type CoordinatorUiConfig = Option<std::convert::Infallible>;

/// Validate `--ui-bind` / `--tui` before any listener starts (exit `3` when the needed
/// feature is compiled out or the dashboard bind/auth config is unsafe).
fn prepare_coordinator_ui(
    ui: &CoordinatorUiArgs,
    idp_policy: &OperatorPolicy,
) -> Result<CoordinatorUiConfig, ExitCode> {
    if ui.tui && !cfg!(feature = "tui") {
        eprintln!(
            "error: --tui requires a loadbench build with the 'tui' feature (rebuild with --features tui)"
        );
        return Err(ExitCode::from(3));
    }
    #[cfg(feature = "dashboard")]
    {
        match ui.ui_bind {
            None => Ok(None),
            Some(bind) => crate::ui::build_dashboard_config(
                bind,
                ui.ui_runs_dir.clone(),
                ui.ui_bearer_token.clone(),
                &ui.ui_allow_hosts,
                &ui.ui_allow_origins,
                idp_policy.clone(),
                crate::ui::DashboardSecurityOptions {
                    tls: crate::ui::UiTlsConfig::from_flags(
                        ui.ui_tls_cert.as_deref(),
                        ui.ui_tls_key.as_deref(),
                    )
                    .map_err(|msg| {
                        eprintln!("error: {msg}");
                        ExitCode::from(3)
                    })?,
                    allow_insecure_http: ui.ui_allow_insecure_http,
                    oidc: coordinator_oidc_config(ui).map_err(|msg| {
                        eprintln!("error: {msg}");
                        ExitCode::from(3)
                    })?,
                },
            )
            .map(Some)
            .map_err(|msg| {
                eprintln!("error: {msg}");
                ExitCode::from(3)
            }),
        }
    }
    #[cfg(not(feature = "dashboard"))]
    {
        let _ = idp_policy;
        if ui.ui_bind.is_some() {
            eprintln!(
                "error: --ui-bind requires a loadbench build with the 'dashboard' feature (rebuild with --features cluster,dashboard)"
            );
            return Err(ExitCode::from(3));
        }
        Ok(None)
    }
}

/// Build the OIDC config from the coordinator `--oidc-*` / `--jwks-url` flags (all three of
/// issuer, JWKS URL and audience are required together; no discovery).
fn coordinator_oidc_config(
    ui: &CoordinatorUiArgs,
) -> Result<Option<loadbench_core::safety::OidcConfig>, String> {
    fn given(v: Option<&str>) -> Option<&str> {
        v.map(str::trim).filter(|s| !s.is_empty())
    }
    let issuer = given(ui.oidc_issuer.as_deref());
    let jwks = given(ui.jwks_url.as_deref());
    let aud = given(ui.oidc_audience.as_deref());
    match (issuer, jwks, aud) {
        (None, None, None) => Ok(None),
        (Some(i), Some(j), Some(a)) => {
            let claim = ui.oidc_role_claim.trim();
            let claim = if claim.is_empty() {
                loadbench_core::safety::DEFAULT_ROLE_CLAIM
            } else {
                claim
            };
            let cfg = loadbench_core::safety::OidcConfig::new(i, j, a).with_role_claim(claim);
            loadbench_cluster::validate_oidc_config(&cfg)?;
            Ok(Some(cfg))
        }
        _ => Err(
            "OIDC requires --oidc-issuer, --jwks-url, and --oidc-audience together (no discovery)"
                .to_string(),
        ),
    }
}

/// Load the OIDC verifier for the coordinator control RPCs and dashboard from `policy`.
fn coordinator_oidc_verifier(
    ui: &CoordinatorUiArgs,
    policy: &OperatorPolicy,
) -> Result<Option<Arc<loadbench_cluster::OidcVerifier>>, String> {
    match coordinator_oidc_config(ui)? {
        None => Ok(None),
        Some(cfg) => {
            loadbench_cluster::OidcVerifier::for_idp(cfg, policy).map(|v| Some(Arc::new(v)))
        }
    }
}

/// Running coordinator consoles (embedded dashboard and/or interactive TUI).
#[derive(Default)]
struct CoordinatorConsole {
    /// Set when the TUI's Ctrl+C key was pressed: treated as `SIGINT` (exit `130`).
    interrupted: Arc<std::sync::atomic::AtomicBool>,
    #[cfg(feature = "tui")]
    tui: Option<(
        watch::Sender<bool>,
        tokio::task::JoinHandle<()>,
        tokio::task::JoinHandle<()>,
    )>,
}

impl CoordinatorConsole {
    /// Start the dashboard (`--ui-bind`, stopped by `shutdown`) and the TUI (`--tui`).
    #[allow(clippy::unused_async)]
    async fn start(
        ui: &CoordinatorUiArgs,
        ui_config: CoordinatorUiConfig,
        state: &Arc<CoordinatorState>,
        shutdown: &watch::Receiver<bool>,
        label: String,
    ) -> Result<Self, String> {
        #[cfg(feature = "dashboard")]
        if let Some(mut cfg) = ui_config {
            // Clamp and report against the coordinator's own operator policy.
            cfg.policy = state.operator_policy().clone();
            let (addr, _handle) = crate::ui::attach::spawn_cluster_dashboard(
                cfg,
                crate::ui::attach::ClusterControl::Coordinator(Arc::clone(state)),
                crate::ui::DashboardMode::Coordinator,
                shutdown.clone(),
            )
            .await?;
            println!("coordinator dashboard listening on http://{addr}");
            let _ = std::io::Write::flush(&mut std::io::stdout());
        }
        #[cfg(not(feature = "dashboard"))]
        let _ = ui_config;
        let _ = shutdown;

        #[allow(unused_mut)]
        let mut console = Self::default();
        #[cfg(feature = "tui")]
        if ui.tui {
            if crate::tui::is_interactive_tty() {
                let (controller, feeder) = crate::tui::spawn_coordinator_tui_controller(
                    Arc::clone(state),
                    label,
                    Arc::clone(&console.interrupted),
                );
                let (finished_tx, finished_rx) = watch::channel(false);
                let handle = tokio::spawn(async move {
                    let _ = crate::tui::run_controlled_tui(controller, finished_rx).await;
                });
                console.tui = Some((finished_tx, handle, feeder));
            } else {
                eprintln!("warning: --tui ignored: stdout/stderr is not an interactive terminal");
            }
        }
        #[cfg(not(feature = "tui"))]
        let _ = (ui, state, label);
        Ok(console)
    }

    /// Whether the TUI's Ctrl+C key was pressed (a `SIGINT` for the exit code).
    fn interrupted(&self) -> bool {
        self.interrupted.load(std::sync::atomic::Ordering::SeqCst)
    }

    /// Resolves when the user leaves the TUI; never resolves without a TUI.
    async fn tui_exited(&mut self) {
        #[cfg(feature = "tui")]
        if let Some((_, handle, _)) = self.tui.as_mut() {
            let _ = handle.await;
            if let Some((_, _, feeder)) = self.tui.take() {
                let _ = tokio::time::timeout(Duration::from_secs(2), feeder).await;
            }
            return;
        }
        std::future::pending::<()>().await;
    }

    /// Tell the TUI the run finished and wait for it to restore the terminal.
    async fn finish(self) {
        #[cfg(feature = "tui")]
        if let Some((finished_tx, handle, feeder)) = self.tui {
            let _ = finished_tx.send(true);
            let _ = tokio::time::timeout(Duration::from_secs(2), handle).await;
            let _ = tokio::time::timeout(Duration::from_secs(2), feeder).await;
        }
    }
}

/// Wait until `min_workers` workers are connected. A `SIGINT` seen by `sigint` (also one that
/// arrived before this call, e.g. during setup) stops the run; an operator stop ends the wait.
async fn wait_for_pruned_min_workers(
    state: &CoordinatorState,
    min_workers: usize,
    run_id: &str,
    sigint: &SigintLatch,
) -> MinWorkersWait {
    loop {
        if sigint.triggered() {
            let _ = state.broadcast_stop(run_id, "operator ctrl-c").await;
            return MinWorkersWait::Sigint;
        }
        // An operator Stop (RPC, dashboard, or TUI) before dispatch ends the wait.
        if state.is_stopped() {
            return MinWorkersWait::Stopped;
        }
        let _ = state.prune_prerun_dropped_workers().await;
        if state.connected_control_count().await >= min_workers {
            return MinWorkersWait::Ready;
        }
        tokio::select! {
            () = tokio::time::sleep(Duration::from_millis(25)) => {}
            () = sigint.wait() => {}
        }
    }
}

async fn run_coordinator_completion_loop(
    state: &Arc<CoordinatorState>,
    run_id: &str,
    deadline: tokio::time::Instant,
    sigint_latch: &SigintLatch,
) -> CoordinatorLoopOutcome {
    // Tracked explicitly: only these stops map to exit `2` / `4`, never "any stop".
    let mut worker_drop_aborted = false;
    loop {
        let dropped = state.reap_dropped_workers().await;
        for (worker_id, action) in dropped {
            match action {
                WorkerDropAction::Abort { reason } => {
                    worker_drop_aborted = true;
                    eprintln!("error: {reason}");
                }
                WorkerDropAction::Continue { remaining_workers } => {
                    eprintln!(
                        "warning: worker '{worker_id}' dropped; continuing with {remaining_workers} remaining worker(s)"
                    );
                }
                WorkerDropAction::Rebalance { updated_slices } => {
                    eprintln!(
                        "warning: worker '{worker_id}' dropped; rebalanced workload across {} remaining worker(s)",
                        updated_slices.len()
                    );
                }
            }
        }
        if state.all_workers_finished().await || state.is_stopped() {
            return CoordinatorLoopOutcome::CompletedOrStopped {
                worker_drop_aborted,
            };
        }
        if state.worker_count().await == 0 {
            eprintln!("error: all active workers dropped before run completion");
            let _ = state.broadcast_stop(run_id, "all workers dropped").await;
            return CoordinatorLoopOutcome::AllWorkersLost {
                worker_drop_aborted,
            };
        }
        if tokio::time::Instant::now() >= deadline {
            if sigint_latch.triggered() {
                if !state.is_stopped() {
                    let _ = state.broadcast_stop(run_id, "operator ctrl-c").await;
                }
                return CoordinatorLoopOutcome::Sigint {
                    worker_drop_aborted,
                };
            }
            if state.all_workers_finished().await || state.is_stopped() {
                return CoordinatorLoopOutcome::CompletedOrStopped {
                    worker_drop_aborted,
                };
            }
            let missing_final_frames = state.missing_final_frame_count().await;
            if missing_final_frames == 0 && state.all_workers_finished().await {
                return CoordinatorLoopOutcome::CompletedOrStopped {
                    worker_drop_aborted,
                };
            }
            return CoordinatorLoopOutcome::CompletionDeadlineExceeded {
                missing_final_frames,
                worker_drop_aborted,
            };
        }
        tokio::select! {
            () = tokio::time::sleep(Duration::from_millis(25)) => {}
            () = sigint_latch.wait() => {
                let _ = state.broadcast_stop(run_id, "operator ctrl-c").await;
                return CoordinatorLoopOutcome::Sigint {
                    worker_drop_aborted,
                };
            }
        }
    }
}

async fn finalize_coordinator_outcome_with_safety(
    state: &CoordinatorState,
    run_id: &str,
    outcome: CoordinatorLoopOutcome,
    sigint: bool,
) -> (u8, bool) {
    let (safety_aborted, cluster_internal_error) = match outcome {
        CoordinatorLoopOutcome::CompletedOrStopped {
            worker_drop_aborted,
        }
        | CoordinatorLoopOutcome::Sigint {
            worker_drop_aborted,
        } => {
            if !state.is_stopped() {
                let reason = if sigint {
                    "operator ctrl-c"
                } else {
                    "run completed"
                };
                let _ = state.broadcast_stop(run_id, reason).await;
            }
            (worker_drop_aborted || state.safety_aborted().await, false)
        }
        CoordinatorLoopOutcome::AllWorkersLost {
            worker_drop_aborted,
        } => {
            state.mark_terminal_aborted("all workers dropped");
            (worker_drop_aborted || state.safety_aborted().await, true)
        }
        CoordinatorLoopOutcome::CompletionDeadlineExceeded {
            missing_final_frames,
            worker_drop_aborted,
        } => {
            // Exit 2 only for an actual safety abort (breaker / cost cap / `--on-worker-drop abort`),
            // never for an operator stop. Preserve any pre-existing safety abort_reason.
            let safety_aborted = worker_drop_aborted || state.safety_aborted().await;
            if safety_aborted {
                if !state.is_stopped() {
                    let _ = state
                        .broadcast_stop(run_id, "safety abort triggered before completion deadline")
                        .await;
                }
                (true, true)
            } else if sigint {
                if !state.is_stopped() {
                    let _ = state.broadcast_stop(run_id, "operator ctrl-c").await;
                }
                (false, false)
            } else {
                let reason = format!(
                    "completion deadline exceeded: {missing_final_frames} worker(s) missing final metrics"
                );
                eprintln!("error: {reason}");
                state.mark_terminal_aborted(reason.clone());
                let _ = state.broadcast_stop(run_id, &reason).await;
                (false, true)
            }
        }
    };
    (
        coordinator_exit_code(sigint, safety_aborted, cluster_internal_error),
        safety_aborted,
    )
}

#[cfg(test)]
async fn finalize_coordinator_outcome(
    state: &CoordinatorState,
    run_id: &str,
    outcome: CoordinatorLoopOutcome,
    sigint: bool,
) -> u8 {
    let (exit_code, safety_aborted) =
        finalize_coordinator_outcome_with_safety(state, run_id, outcome, sigint).await;
    crate::exit_codes::print_sigint_supersedes_abort_note(sigint, safety_aborted);
    exit_code
}

#[allow(clippy::too_many_arguments)]
async fn execute_coordinator_with_spec(
    args: &CoordinatorArgs,
    spec: Spec,
    resolved_secrets: &[String],
    hb_interval: Duration,
    tls: Option<CoordinatorTlsConfig>,
    token_secret: Option<String>,
    on_worker_drop: OnWorkerDrop,
    custom_ca_pem: Option<Vec<u8>>,
    ui_config: CoordinatorUiConfig,
    oidc_verifier: Option<Arc<loadbench_cluster::OidcVerifier>>,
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
        allow_loopback: args.allow_loopback.then_some(true),
        allow_loopback_ports: None,
        allow_private_cidrs: args.allow_private_cidrs.then_some(true),
        allow_metadata: None,
        allow_proxy_env: None,
        max_duration: None,
        // #181: the global cap is sharded `floor(cap / W)` across workers at dispatch.
        max_estimated_cost_usd: args.max_cost_nano_usd,
    };

    let op_policy = if args.policy.is_some() {
        base_policy.intersect_cli(&cli_overrides)
    } else {
        OperatorPolicy::from_cli(&cli_overrides)
    };
    let effective = op_policy.intersect(&spec.safety);
    if let Err(err) = config::check_policy_features(&effective) {
        match err {
            ConfigError::UnsupportedFeature {
                feature,
                capability,
                path,
            } => print_unsupported_feature_error(feature, capability, &path),
            other => eprintln!("error: {other}"),
        }
        return ExitCode::from(3);
    }
    // LLM cost pre-flight on the coordinator (exit 3), forwarding operator management and
    // operator pricing floors to every worker (#120 AC3 / #181, review round 1).
    let (llm_operator_managed, llm_operator_pricing) =
        match loadbench_cluster::data_sync::coordinator_llm_preflight(&spec, &effective) {
            Ok(v) => v,
            Err(err) => {
                eprintln!("error: {err}");
                return ExitCode::from(3);
            }
        };
    let (rate_per_sec, vus, max_in_flight, max_rps, connections, total_duration_ms) =
        derive_cluster_workload(&spec, &effective, args.connections);
    if spec
        .feeders
        .values()
        .any(|f| f.mode == loadbench_core::config::FeederMode::PerVu)
        && vus == 0
        && max_in_flight.unwrap_or(0) == 0
    {
        eprintln!("error: per_vu feeder requires non-zero worker vus or max_in_flight");
        return ExitCode::from(3);
    }

    let ssrf_policy = ssrf_policy_from_effective(&effective);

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
    transport_config.tls.custom_ca_pem = custom_ca_pem.clone();

    let dns = match DnsResolver::new(DnsMode::Cache) {
        Ok(d) => Arc::new(d),
        Err(err) => {
            eprintln!("error: failed to initialize DNS resolver: {err}");
            return ExitCode::from(4);
        }
    };

    let redactor = Redactor::new();
    redactor.add_env_secrets(std::env::vars());
    for secret in resolved_secrets {
        redactor.add_global_secret(secret);
    }

    #[cfg(feature = "telemetry")]
    let compiled_telemetry = if let Some(tel_cfg) = &spec.telemetry {
        match CompiledCoordinatorTelemetry::compile(CoordinatorTelemetryConfig {
            telemetry: tel_cfg.clone(),
            operator_policy: op_policy.clone(),
            allow_non_loopback_metrics: args.allow_non_loopback_metrics,
            redactor: redactor.clone(),
            dns: Arc::clone(&dns),
            tls: transport_config.tls.clone(),
        }) {
            Ok(compiled) => Some(compiled),
            Err(err) => {
                eprintln!("error: {}", redactor.scrub_str(&err.to_string()));
                return exit_code_for_cluster_error(&err);
            }
        }
    } else {
        None
    };

    // H1 + H4: preload and validate `auth.aws_sigv4` and `auth.mtls_client_rotation` on the
    // original `&spec` before `prepare_worker_spec_with_wasm` strips host paths and static keys,
    // failing fast with exit 3 before binding coordinator sockets or waiting for workers.
    if let Some(auth_cfg) = &spec.auth {
        let fs_sources = loadbench_core::engine::secret_files::SecretFileSource::filesystem();
        if let Err(err) =
            loadbench_cluster::collect_aws_sigv4_secret_entries(auth_cfg, &fs_sources, &redactor)
        {
            eprintln!("error: {}", redactor.scrub_str(&err.to_string()));
            return ExitCode::from(err.exit_code());
        }
        if let Some(mtls_cfg) = &auth_cfg.mtls_client_rotation {
            let reloader = match loadbench_core::transport::RotatingClientCert::from_files(
                &mtls_cfg.client_cert,
                &mtls_cfg.client_key,
                fs_sources,
            ) {
                Ok(r) => r,
                Err(err) => {
                    eprintln!("error: {}", redactor.scrub_str(&err.to_string()));
                    return ExitCode::from(3);
                }
            };
            if let Some((cert_pem, key_pem)) = reloader.current_pem() {
                if std::str::from_utf8(&cert_pem).is_err() {
                    eprintln!(
                        "error: auth.mtls_client_rotation.client_cert is not valid UTF-8 PEM"
                    );
                    return ExitCode::from(3);
                }
                let Ok(key_str) = std::str::from_utf8(&key_pem) else {
                    eprintln!("error: auth.mtls_client_rotation.client_key is not valid UTF-8 PEM");
                    return ExitCode::from(3);
                };
                redactor.add_global_secret(key_str);
            }
        }
    }

    // WASM hook modules are content-addressed into a bundle streamed to workers via
    // `StreamWasmBundle`; workers never receive host paths.
    let (worker_spec, wasm_bundle) = match prepare_worker_spec_with_wasm(&spec) {
        Ok(s) => s,
        Err(err) => {
            eprintln!("error: {}", redactor.scrub_str(&err.to_string()));
            return ExitCode::from(err.exit_code());
        }
    };
    let worker_env_secrets = collect_worker_spec_secrets(&worker_spec, resolved_secrets);
    let spec_yaml = match serde_json::to_string(&worker_spec) {
        Ok(s) => s,
        Err(err) => {
            eprintln!("error: failed to serialize worker spec: {err}");
            return ExitCode::from(3);
        }
    };

    #[cfg(feature = "protocols")]
    let proto_bundle_data: Option<ProtoBundleData> = match resolve_spec_proto_bundle(
        &spec,
        ssrf_policy.clone(),
        timeouts,
        Arc::clone(&dns),
        &transport_config.tls,
        args.max_bundle_bytes,
    )
    .await
    {
        Ok(b) => b,
        Err(err) => {
            eprintln!("error: {}", redactor.scrub_str(&err.to_string()));
            return exit_code_for_cluster_error(&err);
        }
    };
    #[cfg(not(feature = "protocols"))]
    let proto_bundle_proto = None;

    let run_id = args
        .run_id
        .clone()
        .unwrap_or_else(loadbench_cluster::new_id);

    let abort_on_eval = match &spec.safety.abort_on {
        Some(cfg) => match loadbench_core::thresholds::AbortOnEvaluator::from_config(cfg) {
            Ok(eval) => Some(eval),
            Err(err) => {
                eprintln!("error: {err}");
                return ExitCode::from(3);
            }
        },
        None => None,
    };

    let mut coordinator_state = CoordinatorState::with_options(
        run_id.clone(),
        hb_interval,
        token_secret,
        on_worker_drop,
        abort_on_eval,
    )
    .with_operator_policy(op_policy.clone())
    // `--tls-ca` also covers the coordinator's own feeder `.idx` / token fetches (M9 #151).
    .with_feeder_tls_ca_pem(custom_ca_pem);
    if let Some(cfg) = &spec.safety.abort_on {
        coordinator_state = coordinator_state.with_abort_on_limit(cfg.error_rate);
    }
    if let Some(v) = oidc_verifier {
        coordinator_state = coordinator_state.with_oidc_verifier(v);
    }
    let state = Arc::new(coordinator_state);
    if !worker_env_secrets.is_empty() {
        state.set_env_taint_secrets(worker_env_secrets).await;
    }
    state.register_wasm_bundle(wasm_bundle).await;

    #[cfg(feature = "protocols")]
    let proto_bundle_proto = if let Some(bundle) = proto_bundle_data {
        let pb = bundle.to_proto_bundle();
        state.register_proto_bundle(bundle).await;
        Some(pb)
    } else {
        None
    };

    let (shutdown_tx, shutdown_rx) = watch::channel(false);
    let (bound_addr, server_handle) =
        match spawn_coordinator_server(args.listen, Arc::clone(&state), tls, shutdown_rx.clone())
            .await
        {
            Ok(v) => v,
            Err(err) => {
                eprintln!("error: failed to start coordinator: {err}");
                return ExitCode::from(4);
            }
        };
    println!("coordinator listening on {bound_addr}");
    let _ = std::io::Write::flush(&mut std::io::stdout());
    // One process-wide SIGINT latch (exit 130): unlike a per-poll `ctrl_c()`, it also records a
    // SIGINT that arrives between polls (setup, auth, parity checks, ...), so none is missed.
    let sigint_latch = SigintLatch::spawn();
    let console = match CoordinatorConsole::start(
        &args.ui,
        ui_config,
        &state,
        &shutdown_rx,
        format!("cluster {}", redactor.scrub_url(&spec.target)),
    )
    .await
    {
        Ok(c) => c,
        Err(msg) => {
            eprintln!("error: {msg}");
            shutdown_coordinator_server(shutdown_tx, server_handle).await;
            return ExitCode::from(4);
        }
    };

    #[cfg(feature = "telemetry")]
    let telemetry_handle = if let Some(compiled) = compiled_telemetry {
        match compiled.start(Arc::clone(&state)).await {
            Ok(h) => Some(h),
            Err(err) => {
                eprintln!("error: {}", redactor.scrub_str(&err.to_string()));
                console.finish().await;
                shutdown_coordinator_server(shutdown_tx, server_handle).await;
                return exit_code_for_cluster_error(&err);
            }
        }
    } else {
        None
    };

    let min_workers = args.min_workers.max(1);
    let wait = wait_for_pruned_min_workers(&state, min_workers, &run_id, &sigint_latch).await;
    if let Some(code) = min_workers_wait_exit_code(wait, console.interrupted()) {
        console.finish().await;
        #[cfg(feature = "telemetry")]
        if let Some(h) = telemetry_handle {
            h.finish(&state, timeouts.graceful_stop).await;
        }
        shutdown_coordinator_server(shutdown_tx, server_handle).await;
        return crate::exit_codes::exit(code);
    }

    let require_ceiling_presence = max_in_flight.is_some() || max_rps.is_some();
    if let Err(err) = state
        .check_and_bind_feature_parity_with_workload(&spec, &effective, require_ceiling_presence)
        .await
    {
        eprintln!("error: {err}");
        console.finish().await;
        let _ = state.broadcast_stop(&run_id, &err.to_string()).await;
        #[cfg(feature = "telemetry")]
        if let Some(h) = telemetry_handle {
            h.finish(&state, timeouts.graceful_stop).await;
        }
        shutdown_coordinator_server(shutdown_tx, server_handle).await;
        return exit_code_for_cluster_error(&err);
    }

    let shutdown_ctrl = ShutdownController::new();
    let pool = match TransportPool::new(transport_config, dns, Arc::clone(&shutdown_ctrl)) {
        Ok(p) => Arc::new(p),
        Err(err) => {
            eprintln!("error: failed to build coordinator transport pool: {err}");
            console.finish().await;
            let _ = state.broadcast_stop(&run_id, &err.to_string()).await;
            #[cfg(feature = "telemetry")]
            if let Some(h) = telemetry_handle {
                h.finish(&state, timeouts.graceful_stop).await;
            }
            shutdown_coordinator_server(shutdown_tx, server_handle).await;
            return ExitCode::from(4);
        }
    };
    let orchestrator = CoordinatorLifecycleOrchestrator::new(
        spec.target.clone(),
        pool,
        Some(ssrf_policy),
        redactor.clone(),
    );

    if !spec.setup.is_empty() {
        match orchestrator.run_setup_once(&spec.setup).await {
            Ok(secret_set) => {
                state.broadcast_secret_set(secret_set).await;
            }
            Err(err) => {
                eprintln!(
                    "error: coordinator setup failed: {}",
                    redactor.scrub_str(&err.to_string())
                );
                let sigint = sigint_latch.triggered() || console.interrupted();
                console.finish().await;
                let _ = state.broadcast_stop(&run_id, "setup failed").await;
                #[cfg(feature = "telemetry")]
                if let Some(h) = telemetry_handle {
                    h.finish(&state, timeouts.graceful_stop).await;
                }
                shutdown_coordinator_server(shutdown_tx, server_handle).await;
                return crate::exit_codes::exit(setup_or_auth_error_exit_code(
                    sigint,
                    crate::exit_codes::INTERNAL,
                ));
            }
        }
    }

    let auth_handle = if let Some(auth_cfg) = &spec.auth {
        let rt_handle = tokio::runtime::Handle::current();
        let coord_cb = Arc::clone(&state);
        match orchestrator
            .start_auth_refresh(auth_cfg, move |secret_set| {
                let coord = Arc::clone(&coord_cb);
                rt_handle.spawn(async move {
                    coord.broadcast_secret_set(secret_set).await;
                });
            })
            .await
        {
            Ok(h) => {
                // H1 + H4: synchronously store and broadcast the initial `SecretSet` before
                // `try_broadcast_start_run_scheduled` so workers never race `rt_handle.spawn`.
                state
                    .broadcast_secret_set(orchestrator.current_secret_set().await)
                    .await;
                Some(h)
            }
            Err(err) => {
                eprintln!(
                    "error: coordinator auth failed: {}",
                    redactor.scrub_str(&err.to_string())
                );
                let sigint = sigint_latch.triggered() || console.interrupted();
                console.finish().await;
                let _ = state.broadcast_stop(&run_id, "auth failed").await;
                #[cfg(feature = "telemetry")]
                if let Some(h) = telemetry_handle {
                    h.finish(&state, timeouts.graceful_stop).await;
                }
                shutdown_coordinator_server(shutdown_tx, server_handle).await;
                return crate::exit_codes::exit(setup_or_auth_error_exit_code(
                    sigint,
                    err.exit_code(),
                ));
            }
        }
    } else {
        None
    };

    let wait = wait_for_pruned_min_workers(&state, min_workers, &run_id, &sigint_latch).await;
    if let Some(code) = min_workers_wait_exit_code(wait, console.interrupted()) {
        if let Some(auth) = auth_handle {
            auth.stop().await;
        }
        console.finish().await;
        #[cfg(feature = "telemetry")]
        if let Some(h) = telemetry_handle {
            h.finish(&state, timeouts.graceful_stop).await;
        }
        shutdown_coordinator_server(shutdown_tx, server_handle).await;
        return crate::exit_codes::exit(code);
    }

    if let Err(err) = state
        .check_worker_feature_parity_with_workload(&spec, &effective, require_ceiling_presence)
        .await
    {
        eprintln!("error: {err}");
        if let Some(auth) = auth_handle {
            auth.stop().await;
        }
        console.finish().await;
        let _ = state.broadcast_stop(&run_id, &err.to_string()).await;
        state
            .wait_for_control_drain(Duration::from_millis(250))
            .await;
        #[cfg(feature = "telemetry")]
        if let Some(h) = telemetry_handle {
            h.finish(&state, timeouts.graceful_stop).await;
        }
        shutdown_coordinator_server(shutdown_tx, server_handle).await;
        return exit_code_for_cluster_error(&err);
    }

    let _ = state.prune_prerun_dropped_workers().await;
    if state.connected_control_count().await < min_workers {
        let wait = wait_for_pruned_min_workers(&state, min_workers, &run_id, &sigint_latch).await;
        if let Some(code) = min_workers_wait_exit_code(wait, console.interrupted()) {
            if let Some(auth) = auth_handle {
                auth.stop().await;
            }
            console.finish().await;
            #[cfg(feature = "telemetry")]
            if let Some(h) = telemetry_handle {
                h.finish(&state, timeouts.graceful_stop).await;
            }
            shutdown_coordinator_server(shutdown_tx, server_handle).await;
            return crate::exit_codes::exit(code);
        }
        if let Err(err) = state
            .check_worker_feature_parity_with_workload(&spec, &effective, require_ceiling_presence)
            .await
        {
            eprintln!("error: {err}");
            if let Some(auth) = auth_handle {
                auth.stop().await;
            }
            console.finish().await;
            let _ = state.broadcast_stop(&run_id, &err.to_string()).await;
            state
                .wait_for_control_drain(Duration::from_millis(250))
                .await;
            #[cfg(feature = "telemetry")]
            if let Some(h) = telemetry_handle {
                h.finish(&state, timeouts.graceful_stop).await;
            }
            shutdown_coordinator_server(shutdown_tx, server_handle).await;
            return exit_code_for_cluster_error(&err);
        }
    }

    if let Err(err) = state
        .try_broadcast_start_run_scheduled(StartRunCommand {
            run_id: run_id.clone(),
            target_url: spec.target.clone(),
            rate_per_sec,
            vus,
            max_in_flight: max_in_flight.unwrap_or(0),
            max_rps: max_rps.unwrap_or(0),
            max_in_flight_limit: max_in_flight,
            max_rps_limit: max_rps,
            duration_ms: total_duration_ms,
            start_at_unix_ms: 0,
            global_vu_offset: 0,
            spec_yaml,
            proto_bundle: proto_bundle_proto,
            connections,
            // Global nano-USD LLM budget; `try_broadcast_start_run_scheduled` shards it per worker.
            max_estimated_cost_nano_usd: effective.max_estimated_cost_usd,
            llm_operator_managed,
            llm_operator_pricing,
            feeder_shards: Vec::new(),
            feeder_secrets: Vec::new(),
            phase_allocations: Vec::new(),
        })
        .await
    {
        eprintln!("error: {err}");
        if let Some(auth) = auth_handle {
            auth.stop().await;
        }
        console.finish().await;
        let _ = state.broadcast_stop(&run_id, &err.to_string()).await;
        state
            .wait_for_control_drain(Duration::from_millis(250))
            .await;
        #[cfg(feature = "telemetry")]
        if let Some(h) = telemetry_handle {
            h.finish(&state, timeouts.graceful_stop).await;
        }
        shutdown_coordinator_server(shutdown_tx, server_handle).await;
        return exit_code_for_cluster_error(&err);
    }

    let deadline = tokio::time::Instant::now()
        + Duration::from_millis(total_duration_ms)
        + timeouts.graceful_stop
        + Duration::from_secs(30);

    let loop_outcome =
        run_coordinator_completion_loop(&state, &run_id, deadline, &sigint_latch).await;
    let ctrl_c_aborted = matches!(loop_outcome, CoordinatorLoopOutcome::Sigint { .. });

    if let Some(auth) = auth_handle {
        auth.stop().await;
    }
    // The TUI's Ctrl+C key is a SIGINT (D1): it stops the run and exits 130, not 2. The latch
    // also covers a SIGINT that raced the loop's own exit (workers finished, operator stop).
    let sigint = ctrl_c_aborted || sigint_latch.triggered() || console.interrupted();
    console.finish().await;

    if state.llm_budget_exhausted() {
        eprintln!(
            "error: LLM cost circuit breaker tripped: cluster-wide estimated spend {} nano-USD (cap {} nano-USD)",
            state.total_llm_cost_nano_usd(),
            state
                .llm_cost_cap_nano_usd()
                .map_or_else(|| "none".to_string(), |c| c.to_string())
        );
    }
    let (exit_code, safety_aborted) =
        finalize_coordinator_outcome_with_safety(&state, &run_id, loop_outcome, sigint).await;

    if !spec.teardown.is_empty() {
        let signal = ShutdownSignal::new(Arc::clone(&shutdown_ctrl), shutdown_ctrl);
        let _ = orchestrator
            .run_teardown_once(&spec.teardown, timeouts.graceful_stop, &signal)
            .await;
    }

    #[cfg(feature = "telemetry")]
    if let Some(h) = telemetry_handle {
        h.finish(&state, timeouts.graceful_stop).await;
    }

    state
        .wait_for_control_drain(Duration::from_millis(500))
        .await;
    shutdown_coordinator_server(shutdown_tx, server_handle).await;

    crate::exit_codes::print_sigint_supersedes_abort_note(sigint, safety_aborted);
    crate::exit_codes::exit(exit_code)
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
fn worker_max_runs(args: &WorkerArgs) -> Result<Option<u64>, String> {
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

fn build_worker_security_config(args: &WorkerArgs) -> Result<EndpointSecurityConfig, ClusterError> {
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

#[cfg(test)]
mod tests {
    use super::*;

    fn base_coordinator_args(listen: SocketAddr, spec: Option<PathBuf>) -> CoordinatorArgs {
        CoordinatorArgs {
            listen,
            ca: None,
            cert: None,
            key: None,
            token: None,
            heartbeat_interval: "1s".to_string(),
            allow_insecure_http: true,
            run_id: Some("cli-test-run".to_string()),
            on_worker_drop: "abort".to_string(),
            max_bundle_bytes: DEFAULT_MAX_BUNDLE_BYTES,
            spec,
            policy: None,
            allow_hosts: None,
            allow_loopback: false,
            allow_private_cidrs: false,
            allow_non_loopback_metrics: false,
            min_workers: 1,
            connections: None,
            tls_ca: None,
            max_cost_nano_usd: None,
            ui: CoordinatorUiArgs::default(),
        }
    }

    #[test]
    fn coordinator_max_cost_usd_parses_to_exact_nano_usd_and_rejects_invalid_values() {
        use clap::Parser;

        #[derive(Parser)]
        struct Cli {
            #[command(flatten)]
            args: CoordinatorArgs,
        }

        let cli = Cli::try_parse_from(["coordinator", "--max-cost-usd", "0.5"]).unwrap();
        assert_eq!(cli.args.max_cost_nano_usd, Some(500_000_000));
        let cli = Cli::try_parse_from(["coordinator"]).unwrap();
        assert_eq!(cli.args.max_cost_nano_usd, None);
        for bad in ["0", "-2", "NaN", "inf", "abc"] {
            assert!(
                Cli::try_parse_from(["coordinator", "--max-cost-usd", bad]).is_err(),
                "--max-cost-usd {bad} must be rejected"
            );
        }
    }

    #[test]
    fn mixed_specs_shard_connections_only_for_grpc_or_ws_steps() {
        let workload = |steps: &str, connections| {
            let yaml = format!(
                "version: \"1\"\nkind: mixed\ntarget: \"https://api.example.com\"\nphases:\n  - {{ name: p, executor: constant-vus, vus: 6, duration: 1s }}\nscenarios:\n  - name: s\n    steps:\n{steps}"
            );
            let doc = config::validate_str(&yaml).unwrap();
            let spec: Spec = serde_json::from_value(doc.value).unwrap();
            derive_cluster_workload(
                &spec,
                &OperatorPolicy::default().intersect(&spec.safety),
                connections,
            )
            .4
        };
        assert_eq!(workload("      - get: \"/\"\n", Some(2)), None);
        assert_eq!(workload("      - ws: {}\n", Some(2)), Some(2));
        assert_eq!(workload("      - grpc: { method: a.B/C }\n", None), Some(6));
    }

    #[test]
    fn cli_coordinator_and_worker_invalid_tls_ca_exit_3() {
        let mut c_args = base_coordinator_args("127.0.0.1:0".parse().unwrap(), None);
        c_args.tls_ca = Some(PathBuf::from("/nonexistent_loadbench_ca_12345.pem"));
        assert_eq!(execute_coordinator(&c_args), ExitCode::from(3));

        let w_args = WorkerArgs {
            connect: "http://127.0.0.1:50051".to_string(),
            ca: None,
            cert: None,
            key: None,
            token: None,
            ca_pin: None,
            max_runs: None,
            worker_id: Some("w1".to_string()),
            allow_insecure_http: true,
            policy: None,
            max_rps: None,
            max_in_flight: None,
            allow_hosts: None,
            allow_loopback: false,
            allow_private_cidrs: false,
            tls_ca: Some(PathBuf::from("/nonexistent_loadbench_ca_12345.pem")),
        };
        assert_eq!(execute_worker(&w_args), ExitCode::from(3));
    }

    #[cfg(feature = "telemetry")]
    #[test]
    fn cli_coordinator_telemetry_ssrf_and_non_loopback_metrics_exit_3() {
        let dir = std::env::temp_dir().join(format!("lb_cli_coord_tel_{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();

        let ssrf_spec = dir.join("ssrf_tel.yaml");
        std::fs::write(
            &ssrf_spec,
            r#"
version: "1"
kind: "http"
target: "https://api.example.com"
telemetry:
  prometheus_remote_write:
    endpoint: "http://127.0.0.1:9999/api/v1/write"
phases:
  - name: "p1"
    executor: "constant-vus"
    vus: 1
    duration: "1s"
scenarios:
  - name: "s1"
    steps:
      - get: "/"
"#,
        )
        .unwrap();
        let args_ssrf = base_coordinator_args("127.0.0.1:0".parse().unwrap(), Some(ssrf_spec));
        assert_eq!(execute_coordinator(&args_ssrf), ExitCode::from(3));

        let non_loopback_spec = dir.join("non_loopback_ms.yaml");
        std::fs::write(
            &non_loopback_spec,
            r#"
version: "1"
kind: "http"
target: "https://api.example.com"
telemetry:
  metrics_server:
    bind: "0.0.0.0:9090"
phases:
  - name: "p1"
    executor: "constant-vus"
    vus: 1
    duration: "1s"
scenarios:
  - name: "s1"
    steps:
      - get: "/"
"#,
        )
        .unwrap();
        let args_nl =
            base_coordinator_args("127.0.0.1:0".parse().unwrap(), Some(non_loopback_spec));
        assert_eq!(execute_coordinator(&args_nl), ExitCode::from(3));

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[cfg(feature = "protocols")]
    #[test]
    fn cli_coordinator_feature_parity_mismatch_exits_3() {
        use loadbench_cluster::grpc::{ConnectRetryConfig, connect_coordinator_client_with_retry};
        use loadbench_cluster::pb::{
            CompiledFeatures as PbCompiledFeatures, ControlSubscribeRequest, RegisterWorkerRequest,
        };

        let dir = std::env::temp_dir().join(format!("lb_cli_coord_parity_{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let proto_path = dir.join("echo.proto");
        std::fs::write(
            &proto_path,
            r#"syntax = "proto3";
package test.echo.v1;
service EchoService { rpc Echo(EchoMsg) returns (EchoMsg); }
message EchoMsg { string message = 1; }
"#,
        )
        .unwrap();

        let spec_path = dir.join("grpc.yaml");
        std::fs::write(
            &spec_path,
            format!(
                r#"
version: "1"
kind: "grpc"
target: "http://127.0.0.1:50055"
grpc:
  proto_files:
    - "{}"
phases:
  - name: "p1"
    executor: "constant-vus"
    vus: 1
    duration: "1s"
scenarios:
  - name: "s1"
    steps:
      - grpc:
          method: "test.echo.v1.EchoService/Echo"
"#,
                proto_path.display()
            ),
        )
        .unwrap();

        // Pick a free ephemeral port for the coordinator CLI invocation.
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        drop(listener);

        let mut args = base_coordinator_args(addr, Some(spec_path));
        args.allow_loopback = true;

        let worker_thread = std::thread::spawn(move || {
            let rt = tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build()
                .unwrap();
            rt.block_on(async move {
                let sec = EndpointSecurityConfig {
                    endpoint: format!("http://{addr}"),
                    token: None,
                    allow_insecure_http: true,
                    ca_cert_pem: None,
                    client_cert_pem: None,
                    client_key_pem: None,
                    ca_pin_sha256: None,
                };
                let retry_cfg = ConnectRetryConfig {
                    max_attempts: 40,
                    initial_backoff: Duration::from_millis(25),
                    max_backoff: Duration::from_millis(100),
                    max_elapsed: Duration::from_secs(5),
                    connect_timeout: Duration::from_secs(1),
                };
                let (mut client, _) = connect_coordinator_client_with_retry(&sec, retry_cfg)
                    .await
                    .unwrap();
                client
                    .register_worker(RegisterWorkerRequest {
                        worker_id: "slim-worker-cli".to_string(),
                        join_token: String::new(),
                        max_rps_cap: 0,
                        max_in_flight_cap: 0,
                        client_time_unix_ms: 1,
                        features: Some(PbCompiledFeatures {
                            protocols: false,
                            http3: false,
                            telemetry: false,
                            scripting: false,
                            object_store: false,
                            ..Default::default()
                        }),
                    })
                    .await
                    .unwrap();
                let mut stream = client
                    .control_stream(ControlSubscribeRequest {
                        worker_id: "slim-worker-cli".to_string(),
                        join_token: String::new(),
                    })
                    .await
                    .unwrap()
                    .into_inner();
                let _ = tokio::time::timeout(Duration::from_secs(3), stream.message()).await;
            });
        });

        let code = execute_coordinator(&args);
        let _ = worker_thread.join();
        assert_eq!(code, ExitCode::from(3));

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn setup_or_auth_error_exit_code_gives_sigint_precedence() {
        assert_eq!(
            setup_or_auth_error_exit_code(true, crate::exit_codes::CONFIG),
            crate::exit_codes::SIGINT
        );
        assert_eq!(
            setup_or_auth_error_exit_code(true, crate::exit_codes::INTERNAL),
            crate::exit_codes::SIGINT
        );
        assert_eq!(
            setup_or_auth_error_exit_code(false, crate::exit_codes::CONFIG),
            crate::exit_codes::CONFIG
        );
        assert_eq!(
            setup_or_auth_error_exit_code(false, crate::exit_codes::INTERNAL),
            crate::exit_codes::INTERNAL
        );
    }

    #[test]
    fn coordinator_exit_code_distinguishes_ctrl_c_130_from_breaker_2() {
        // (sigint, safety_aborted, cluster_internal_error)
        // Normal finish or operator stop (`Stop` RPC, dashboard, TUI `q`/`x`): 0.
        assert_eq!(coordinator_exit_code(false, false, false), 0);
        // Breaker / cost cap / `--on-worker-drop abort`: 2 (beats cluster internal error 4).
        assert_eq!(coordinator_exit_code(false, true, false), 2);
        assert_eq!(coordinator_exit_code(false, true, true), 2);
        // All workers lost or completion deadline timeout without a safety abort: 4.
        assert_eq!(coordinator_exit_code(false, false, true), 4);
        // SIGINT (incl. the TUI's Ctrl+C key) wins over everything (130 > 2 > 4).
        assert_eq!(coordinator_exit_code(true, false, false), 130);
        assert_eq!(coordinator_exit_code(true, true, false), 130);
        assert_eq!(coordinator_exit_code(true, false, true), 130);
        assert_eq!(coordinator_exit_code(true, true, true), 130);
        // D2: the superseded safety abort is reported on stderr.
        assert_eq!(
            crate::exit_codes::sigint_supersedes_abort_note(true, true),
            Some(crate::exit_codes::SIGINT_SUPERSEDES_ABORT_NOTE)
        );
    }

    #[tokio::test]
    async fn finalize_coordinator_outcome_maps_stop_deadline_safety_and_sigint_precedence() {
        // 1. Operator stop before completion exits 0 without overwriting the stop reason.
        let op_state = CoordinatorState::new("run-op-stop", Duration::from_secs(5), None);
        let _ = op_state
            .broadcast_stop("run-op-stop", "operator stop")
            .await;
        let code = finalize_coordinator_outcome(
            &op_state,
            "run-op-stop",
            CoordinatorLoopOutcome::CompletedOrStopped {
                worker_drop_aborted: false,
            },
            false,
        )
        .await;
        assert_eq!(code, 0);
        assert_eq!(op_state.live_event().await.abort_reason, "operator stop");

        // 2. All workers lost exits 4 and emits aborted live event.
        let lost_state = CoordinatorState::new("run-lost", Duration::from_secs(5), None);
        let _ = lost_state
            .broadcast_stop("run-lost", "all workers dropped")
            .await;
        let code = finalize_coordinator_outcome(
            &lost_state,
            "run-lost",
            CoordinatorLoopOutcome::AllWorkersLost {
                worker_drop_aborted: false,
            },
            false,
        )
        .await;
        assert_eq!(code, 4);
        let lost_ev = lost_state.live_event().await;
        assert_eq!(lost_ev.status, "aborted");
        assert_eq!(lost_ev.abort_reason, "all workers dropped");

        // 3. Completion deadline timeout with safety abort (worker_drop_aborted) gives 2 > 4.
        let safety_deadline_state =
            CoordinatorState::new("run-safety-dl", Duration::from_secs(5), None);
        let code = finalize_coordinator_outcome(
            &safety_deadline_state,
            "run-safety-dl",
            CoordinatorLoopOutcome::CompletionDeadlineExceeded {
                missing_final_frames: 1,
                worker_drop_aborted: true,
            },
            false,
        )
        .await;
        assert_eq!(code, 2);

        // 4. Completion deadline timeout with SIGINT gives 130 > 4 and broadcasts ctrl-c stop.
        let sigint_deadline_state =
            CoordinatorState::new("run-sigint-dl", Duration::from_secs(5), None);
        let code = finalize_coordinator_outcome(
            &sigint_deadline_state,
            "run-sigint-dl",
            CoordinatorLoopOutcome::CompletionDeadlineExceeded {
                missing_final_frames: 2,
                worker_drop_aborted: false,
            },
            true,
        )
        .await;
        assert_eq!(code, 130);
        assert_eq!(
            sigint_deadline_state.live_event().await.abort_reason,
            "operator ctrl-c"
        );

        // 5. Completion deadline coinciding with an LLM cost cap safety abort returns 2 and
        // preserves the existing safety abort_reason rather than overwriting with deadline text.
        let cost_deadline_state =
            CoordinatorState::new("run-cost-dl", Duration::from_secs(5), None);
        let reason = cost_deadline_state
            .record_worker_llm_cost("w-1", 0, true)
            .expect("worker budget exhausted triggers cost cap");
        assert!(cost_deadline_state.safety_aborted().await);
        let _ = cost_deadline_state
            .broadcast_stop("run-cost-dl", &reason)
            .await;
        let code = finalize_coordinator_outcome(
            &cost_deadline_state,
            "run-cost-dl",
            CoordinatorLoopOutcome::CompletionDeadlineExceeded {
                missing_final_frames: 1,
                worker_drop_aborted: false,
            },
            false,
        )
        .await;
        assert_eq!(code, 2);
        assert_eq!(cost_deadline_state.live_event().await.abort_reason, reason);
    }

    #[tokio::test]
    async fn coordinator_completion_deadline_exits_4_and_broadcasts_aborted_stop() {
        use loadbench_cluster::grpc::{ConnectRetryConfig, connect_coordinator_client_with_retry};
        use loadbench_cluster::pb::{
            CompiledFeatures as PbCompiledFeatures, ControlSubscribeRequest, RegisterWorkerRequest,
            control_command::Payload,
        };

        let run_id = "run-deadline-test";
        let state = Arc::new(CoordinatorState::new(run_id, Duration::from_secs(5), None));
        let (shutdown_tx, shutdown_rx) = watch::channel(false);
        let (addr, server_handle) = spawn_coordinator_server(
            "127.0.0.1:0".parse().expect("valid addr"),
            Arc::clone(&state),
            None,
            shutdown_rx,
        )
        .await
        .expect("spawn coordinator");

        let sec = EndpointSecurityConfig {
            endpoint: format!("http://{addr}"),
            token: None,
            allow_insecure_http: true,
            ca_cert_pem: None,
            client_cert_pem: None,
            client_key_pem: None,
            ca_pin_sha256: None,
        };
        let retry_cfg = ConnectRetryConfig {
            max_attempts: 20,
            initial_backoff: Duration::from_millis(10),
            max_backoff: Duration::from_millis(50),
            max_elapsed: Duration::from_secs(2),
            connect_timeout: Duration::from_secs(1),
        };
        let (mut client, _) = connect_coordinator_client_with_retry(&sec, retry_cfg)
            .await
            .expect("connect coordinator");
        client
            .register_worker(RegisterWorkerRequest {
                worker_id: "w-silent".to_string(),
                join_token: String::new(),
                max_rps_cap: 0,
                max_in_flight_cap: 0,
                client_time_unix_ms: 1,
                features: Some(PbCompiledFeatures::default()),
            })
            .await
            .expect("register worker");

        let mut control_stream = client
            .control_stream(ControlSubscribeRequest {
                worker_id: "w-silent".to_string(),
                join_token: String::new(),
            })
            .await
            .expect("subscribe control stream")
            .into_inner();

        tokio::time::timeout(Duration::from_secs(2), async {
            while state.connected_control_count().await < 1 {
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
        })
        .await
        .expect("worker connected");

        let delivered = state
            .try_broadcast_start_run(StartRunCommand {
                run_id: run_id.to_string(),
                target_url: "http://127.0.0.1:8080".to_string(),
                rate_per_sec: 0,
                vus: 1,
                max_in_flight: 0,
                max_rps: 0,
                max_in_flight_limit: None,
                max_rps_limit: None,
                duration_ms: 100,
                start_at_unix_ms: 0,
                global_vu_offset: 0,
                spec_yaml: String::new(),
                proto_bundle: None,
                connections: None,
                max_estimated_cost_nano_usd: None,
                llm_operator_managed: false,
                llm_operator_pricing: Vec::new(),
                feeder_shards: Vec::new(),
                feeder_secrets: Vec::new(),
                phase_allocations: Vec::new(),
            })
            .await
            .expect("dispatch start run");
        assert_eq!(delivered, 1);

        let first_cmd = tokio::time::timeout(Duration::from_secs(2), control_stream.message())
            .await
            .expect("receive StartRun")
            .expect("stream ok")
            .expect("StartRun present");
        assert!(matches!(first_cmd.payload, Some(Payload::StartRun(_))));

        // Worker never sends `is_final = true` metrics; run completion loop with a short deadline.
        let sigint_latch = SigintLatch::spawn();
        let deadline = tokio::time::Instant::now() + Duration::from_millis(80);
        let outcome = tokio::time::timeout(
            Duration::from_secs(2),
            run_coordinator_completion_loop(&state, run_id, deadline, &sigint_latch),
        )
        .await
        .expect("completion loop ends at deadline");
        assert_eq!(
            outcome,
            CoordinatorLoopOutcome::CompletionDeadlineExceeded {
                missing_final_frames: 1,
                worker_drop_aborted: false,
            }
        );

        let exit_code = finalize_coordinator_outcome(&state, run_id, outcome, false).await;
        assert_eq!(exit_code, crate::exit_codes::INTERNAL);
        assert_eq!(exit_code, 4);

        let live = state.live_event().await;
        assert_eq!(live.status, "aborted");
        assert!(
            live.abort_reason
                .contains("1 worker(s) missing final metrics"),
            "unexpected abort_reason: {}",
            live.abort_reason
        );

        let stop_cmd = tokio::time::timeout(Duration::from_secs(2), control_stream.message())
            .await
            .expect("receive StopCommand")
            .expect("stream ok")
            .expect("StopCommand present");
        match stop_cmd.payload {
            Some(Payload::Stop(stop)) => {
                assert_ne!(stop.reason, "run completed");
                assert_eq!(stop.reason, live.abort_reason);
            }
            other => panic!("expected StopCommand, got {other:?}"),
        }

        drop(control_stream);
        shutdown_coordinator_server(shutdown_tx, server_handle).await;
    }

    #[test]
    fn min_workers_wait_maps_operator_stop_to_0_and_sigint_to_130() {
        assert_eq!(
            min_workers_wait_exit_code(MinWorkersWait::Ready, false),
            None
        );
        assert_eq!(
            min_workers_wait_exit_code(MinWorkersWait::Ready, true),
            None
        );
        assert_eq!(
            min_workers_wait_exit_code(MinWorkersWait::Sigint, false),
            Some(130)
        );
        // Operator stop (RPC / dashboard / TUI `q`/`x`) before dispatch: nothing ran, exit 0.
        assert_eq!(
            min_workers_wait_exit_code(MinWorkersWait::Stopped, false),
            Some(0)
        );
        // The TUI's Ctrl+C key stops the run as a SIGINT (D1): 130.
        assert_eq!(
            min_workers_wait_exit_code(MinWorkersWait::Stopped, true),
            Some(130)
        );
    }

    #[tokio::test]
    async fn min_workers_wait_reports_sigint_operator_stop_and_ready() {
        // Operator stop while waiting.
        let state = CoordinatorState::new("run-wait", Duration::from_millis(100), None);
        let latch = SigintLatch::spawn();
        let _ = state.broadcast_stop("run-wait", "operator stop").await;
        assert_eq!(
            wait_for_pruned_min_workers(&state, 1, "run-wait", &latch).await,
            MinWorkersWait::Stopped
        );
        assert!(
            !state.safety_aborted().await,
            "operator stop is no safety abort"
        );

        // A SIGINT received before the wait (e.g. during setup) is not missed.
        let state = CoordinatorState::new("run-wait", Duration::from_millis(100), None);
        let latch = SigintLatch::spawn();
        latch.signal().handle_sigint();
        assert_eq!(
            wait_for_pruned_min_workers(&state, 1, "run-wait", &latch).await,
            MinWorkersWait::Sigint
        );
        assert!(state.is_stopped(), "SIGINT broadcasts a stop");

        // A SIGINT arriving while waiting wakes the wait promptly.
        let state = CoordinatorState::new("run-wait", Duration::from_millis(100), None);
        let latch = SigintLatch::spawn();
        let signal = Arc::clone(latch.signal());
        let trigger = tokio::spawn(async move {
            tokio::time::sleep(Duration::from_millis(50)).await;
            signal.handle_sigint();
        });
        let wait = tokio::time::timeout(
            Duration::from_secs(5),
            wait_for_pruned_min_workers(&state, 1, "run-wait", &latch),
        )
        .await
        .expect("SIGINT ends the wait");
        assert_eq!(wait, MinWorkersWait::Sigint);
        trigger.await.expect("trigger task");

        // Enough workers (trivially: none required) and no stop: ready to dispatch.
        let state = CoordinatorState::new("run-wait", Duration::from_millis(100), None);
        let latch = SigintLatch::spawn();
        assert_eq!(
            wait_for_pruned_min_workers(&state, 0, "run-wait", &latch).await,
            MinWorkersWait::Ready
        );
    }

    #[cfg(feature = "http3")]
    #[test]
    fn cli_distributed_http3_merges_step_and_quic_handshake_series() {
        use std::net::{IpAddr, Ipv4Addr};
        use std::sync::atomic::{AtomicUsize, Ordering};

        use bytes::Bytes;
        use http::{Response, StatusCode};
        use loadbench_cluster::data_sync::prepare_worker_spec;
        use loadbench_cluster::grpc::{
            CoordinatorState, WorkerRuntimeState, WorkerSessionOptions,
            run_worker_session_with_options, spawn_coordinator_server,
        };
        use loadbench_cluster::pb::StartRunCommand;
        use loadbench_cluster::{EndpointSecurityConfig, WorkerPolicyCeiling};
        use loadbench_core::config::{EnvOptions, ProcessEnv, validate_str_with_env};
        use loadbench_core::metrics::{MetricKey, StatusClass};
        use loadbench_core::safety::OperatorCliOverrides;
        use loadbench_core::transport::install_rustls_ring_provider;
        use quinn::crypto::rustls::QuicServerConfig;
        use rustls::pki_types::pem::PemObject;
        use rustls::pki_types::{CertificateDer, PrivateKeyDer};

        let rt = tokio::runtime::Builder::new_multi_thread()
            .enable_all()
            .build()
            .unwrap();

        rt.block_on(async move {
            install_rustls_ring_provider();
            let cert = rcgen::generate_simple_self_signed(vec![
                "127.0.0.1".to_owned(),
                "localhost".to_owned(),
            ])
            .expect("generate self-signed h3 cert");
            let cert_pem = cert.cert.pem();
            let key_pem = cert.key_pair.serialize_pem();
            let certs: Vec<CertificateDer<'static>> =
                CertificateDer::pem_slice_iter(cert_pem.as_bytes())
                    .collect::<Result<Vec<_>, _>>()
                    .expect("parse cert pem");
            let key = PrivateKeyDer::from_pem_slice(key_pem.as_bytes()).expect("parse key pem");

            let mut server_tls = rustls::ServerConfig::builder()
                .with_no_client_auth()
                .with_single_cert(certs, key)
                .expect("server tls config");
            server_tls.alpn_protocols = vec![b"h3".to_vec()];
            let quic_server_cfg =
                QuicServerConfig::try_from(server_tls).expect("quic server config");
            let server_cfg = quinn::ServerConfig::with_crypto(Arc::new(quic_server_cfg));

            let bind_addr = SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0);
            let server_endpoint =
                quinn::Endpoint::server(server_cfg, bind_addr).expect("bind h3 server");
            let h3_addr = server_endpoint.local_addr().expect("local addr");
            let h3_hits = Arc::new(AtomicUsize::new(0));
            let h3_hits_srv = Arc::clone(&h3_hits);
            let server_handle = tokio::spawn(async move {
                while let Some(incoming) = server_endpoint.accept().await {
                    let hits = Arc::clone(&h3_hits_srv);
                    tokio::spawn(async move {
                        let Ok(conn) = incoming.await else {
                            return;
                        };
                        let Ok(mut h3_conn) =
                            h3::server::Connection::new(h3_quinn::Connection::new(conn)).await
                        else {
                            return;
                        };
                        while let Ok(Some(resolver)) = h3_conn.accept().await {
                            let Ok((_req, mut stream)) = resolver.resolve_request().await else {
                                break;
                            };
                            hits.fetch_add(1, Ordering::SeqCst);
                            let resp = Response::builder()
                                .status(StatusCode::OK)
                                .header("content-type", "application/json")
                                .body(())
                                .unwrap();
                            if stream.send_response(resp).await.is_err() {
                                break;
                            }
                            if stream
                                .send_data(Bytes::from_static(br#"{"ok":true}"#))
                                .await
                                .is_err()
                            {
                                break;
                            }
                            let _ = stream.finish().await;
                        }
                    });
                }
            });

            let dir =
                std::env::temp_dir().join(format!("lb_cli_h3_cluster_{}", std::process::id()));
            std::fs::create_dir_all(&dir).unwrap();
            let ca_path = dir.join("h3_ca.pem");
            std::fs::write(&ca_path, cert_pem.as_bytes()).unwrap();
            let tls_ca_pem = load_tls_ca_pem(&ca_path).unwrap();

            let yaml = format!(
                r#"
version: "1"
kind: "http3"
target: "https://{h3_addr}"
phases:
  - name: "p1"
    executor: "constant-vus"
    vus: 2
    duration: "350ms"
scenarios:
  - name: "h3_flow"
    steps:
      - name: "ping"
        get: "/ping"
        checks:
          - status: 200
"#
            );
            let spec = validate_str_with_env(&yaml, &ProcessEnv, EnvOptions::default())
                .unwrap()
                .spec
                .unwrap();
            let worker_spec = prepare_worker_spec(&spec).unwrap();
            let spec_yaml = serde_json::to_string(&worker_spec).unwrap();

            let coord_state = Arc::new(CoordinatorState::new(
                "run-cli-h3",
                Duration::from_millis(100),
                None,
            ));
            let (coord_tx, coord_rx) = watch::channel(false);
            let (coord_addr, coord_handle) = spawn_coordinator_server(
                "127.0.0.1:0".parse().unwrap(),
                Arc::clone(&coord_state),
                None,
                coord_rx,
            )
            .await
            .unwrap();

            let sec = EndpointSecurityConfig {
                endpoint: format!("http://{coord_addr}"),
                token: None,
                allow_insecure_http: true,
                ca_cert_pem: None,
                client_cert_pem: None,
                client_key_pem: None,
                ca_pin_sha256: None,
            };
            let ceiling = WorkerPolicyCeiling::from_file_and_overrides(
                None,
                &OperatorCliOverrides {
                    allow_loopback: Some(true),
                    ..Default::default()
                },
            )
            .unwrap();

            let mut w_handles = Vec::new();
            for id in ["w1", "w2"] {
                let s = sec.clone();
                let c = ceiling.clone();
                let st = Arc::new(WorkerRuntimeState::new(id));
                let (_tx, rx) = watch::channel(false);
                let opts = WorkerSessionOptions {
                    tls_ca_pem: Some(tls_ca_pem.clone()),
                    metrics_flush_interval: Some(Duration::from_millis(50)),
                    ..WorkerSessionOptions::default()
                };
                w_handles.push(tokio::spawn(async move {
                    run_worker_session_with_options(
                        &s,
                        id.to_string(),
                        c,
                        st,
                        rx,
                        ConnectRetryConfig::default(),
                        opts,
                    )
                    .await
                }));
            }

            tokio::time::timeout(Duration::from_secs(3), async {
                while coord_state.connected_control_count().await < 2 {
                    tokio::time::sleep(Duration::from_millis(15)).await;
                }
            })
            .await
            .unwrap();

            coord_state
                .check_and_bind_feature_parity(&spec)
                .await
                .unwrap();

            coord_state
                .broadcast_start_run_scheduled(StartRunCommand {
                    run_id: "run-cli-h3".to_string(),
                    target_url: spec.target.clone(),
                    rate_per_sec: 0,
                    vus: 2,
                    max_in_flight: 2,
                    max_rps: 0,
                    max_in_flight_limit: Some(2),
                    max_rps_limit: None,
                    duration_ms: 350,
                    start_at_unix_ms: 0,
                    global_vu_offset: 0,
                    spec_yaml,
                    proto_bundle: None,
                    connections: None,
                    max_estimated_cost_nano_usd: None,
                    llm_operator_managed: false,
                    llm_operator_pricing: Vec::new(),
                    feeder_shards: Vec::new(),
                    feeder_secrets: Vec::new(),
                    phase_allocations: Vec::new(),
                })
                .await;

            tokio::time::timeout(Duration::from_secs(5), async {
                while !coord_state.all_workers_finished().await {
                    tokio::time::sleep(Duration::from_millis(20)).await;
                }
            })
            .await
            .unwrap();

            assert!(h3_hits.load(Ordering::SeqCst) >= 2);
            assert!(coord_state.total_http_reqs() >= 2);
            assert_eq!(coord_state.total_http_failed(), 0);

            let (step_count, handshake_count) = coord_state
                .with_merger(|merger| {
                    let agg = merger.histogram_aggregator();
                    let step_len = agg
                        .by_key(&MetricKey {
                            scenario: "h3_flow".to_string(),
                            step: "ping".to_string(),
                            status_class: StatusClass::Success2xx,
                            phase_id: None,
                        })
                        .map_or(0, |h| h.len());
                    let hs_len = agg
                        .by_key(&MetricKey {
                            scenario: "h3_flow".to_string(),
                            step: "ping:quic_handshake".to_string(),
                            status_class: StatusClass::Success2xx,
                            phase_id: None,
                        })
                        .map_or(0, |h| h.len());
                    (step_len, hs_len)
                })
                .await;
            assert!(
                step_count >= 2,
                "expected >= 2 h3 step samples, got {step_count}"
            );
            assert!(
                handshake_count >= 2,
                "expected >= 2 h3 quic_handshake samples, got {handshake_count}"
            );

            let _ = coord_state.broadcast_stop("run-cli-h3", "done").await;
            for h in w_handles {
                let _ = tokio::time::timeout(Duration::from_secs(2), h).await;
            }
            let _ = coord_tx.send(true);
            let _ = coord_handle.await;
            server_handle.abort();
            let _ = std::fs::remove_dir_all(&dir);
        });
    }

    #[test]
    fn derive_cluster_workload_arrival_rate_computes_non_zero_max_in_flight() {
        let yaml = r#"
version: "1"
kind: "http"
target: "https://api.example.com"
phases:
  - name: "const_arr"
    executor: "constant-arrival-rate"
    rate: 12
    duration: "1s"
  - name: "ramp_arr"
    executor: "ramping-arrival-rate"
    start_rate: 5
    end_rate: 25
    duration: "1s"
scenarios:
  - name: "s1"
    steps:
      - get: "/"
"#;
        let doc = config::validate_str(yaml).unwrap();
        let spec: Spec = serde_json::from_value(doc.value).unwrap();
        let effective = OperatorPolicy::default().intersect(&spec.safety);
        let (rate, vus, max_in_flight, max_rps, _, _) =
            derive_cluster_workload(&spec, &effective, None);
        assert_eq!(rate, 25);
        assert_eq!(vus, 0);
        assert_eq!(max_in_flight, Some(64));
        assert_eq!(max_rps, None);
    }

    #[test]
    fn derive_cluster_workload_preserves_none_zero_and_positive_ceilings() {
        let parse_spec = |yaml: &str| -> Spec {
            let doc = config::validate_str(yaml).unwrap();
            serde_json::from_value(doc.value).unwrap()
        };

        // 1. Plain constant-vus with no ceilings produces None for both max_in_flight and max_rps.
        let vu_spec = parse_spec(
            r#"
version: "1"
kind: "http"
target: "https://api.example.com"
phases:
  - name: "p1"
    executor: "constant-vus"
    vus: 4
    duration: "1s"
scenarios:
  - name: "s1"
    steps:
      - get: "/"
"#,
        );
        let uncapped = OperatorPolicy::default().intersect(&vu_spec.safety);
        let (rate, vus, mif, mrps, conns, _) = derive_cluster_workload(&vu_spec, &uncapped, None);
        assert_eq!((rate, vus, mif, mrps, conns), (0, 4, None, None, None));

        // 2. Policy/CLI Some(0) ceilings on constant-vus preserve Some(0).
        let zero_policy = OperatorPolicy {
            max_in_flight: Some(0),
            max_rps: Some(0),
            ..OperatorPolicy::default()
        }
        .intersect(&vu_spec.safety);
        let (_, _, mif_zero, mrps_zero, _, _) =
            derive_cluster_workload(&vu_spec, &zero_policy, None);
        assert_eq!(mif_zero, Some(0));
        assert_eq!(mrps_zero, Some(0));

        // 3. Policy Some(n) caps constant-vus demand cleanly.
        let capped_policy = OperatorPolicy {
            max_in_flight: Some(2),
            max_rps: Some(50),
            ..OperatorPolicy::default()
        }
        .intersect(&vu_spec.safety);
        let (_, _, mif_cap, mrps_cap, _, _) =
            derive_cluster_workload(&vu_spec, &capped_policy, None);
        assert_eq!(mif_cap, Some(2));
        assert_eq!(mrps_cap, Some(50));

        // 4. Phase-level explicit max_in_flight: 0 on VU or arrival-rate phase preserves Some(0).
        let phase_zero_spec = parse_spec(
            r#"
version: "1"
kind: "http"
target: "https://api.example.com"
phases:
  - name: "p1"
    executor: "constant-vus"
    vus: 4
    max_in_flight: 0
    duration: "1s"
scenarios:
  - name: "s1"
    steps:
      - get: "/"
"#,
        );
        let eff_phase_zero = OperatorPolicy::default().intersect(&phase_zero_spec.safety);
        let (_, _, mif_pz, mrps_pz, _, _) =
            derive_cluster_workload(&phase_zero_spec, &eff_phase_zero, None);
        assert_eq!(mif_pz, Some(0));
        assert_eq!(mrps_pz, None);

        // 5. Arrival-rate spec clamped by policy Some(0) and Some(10).
        let arr_spec = parse_spec(
            r#"
version: "1"
kind: "http"
target: "https://api.example.com"
phases:
  - name: "p1"
    executor: "constant-arrival-rate"
    rate: 20
    duration: "1s"
scenarios:
  - name: "s1"
    steps:
      - get: "/"
"#,
        );
        let eff_arr_zero = OperatorPolicy {
            max_in_flight: Some(0),
            max_rps: Some(0),
            ..OperatorPolicy::default()
        }
        .intersect(&arr_spec.safety);
        let (_, _, arr_mif0, arr_rps0, _, _) =
            derive_cluster_workload(&arr_spec, &eff_arr_zero, None);
        assert_eq!(arr_mif0, Some(0));
        assert_eq!(arr_rps0, Some(0));

        let eff_arr_10 = OperatorPolicy {
            max_in_flight: Some(10),
            max_rps: Some(15),
            ..OperatorPolicy::default()
        }
        .intersect(&arr_spec.safety);
        let (_, _, arr_mif10, arr_rps15, _, _) =
            derive_cluster_workload(&arr_spec, &eff_arr_10, None);
        assert_eq!(arr_mif10, Some(10));
        assert_eq!(arr_rps15, Some(15));
    }

    #[test]
    fn derive_cluster_workload_multiphase_preserves_uncapped_vu_demand_and_phase_zero_cap() {
        use loadbench_cluster::grpc::apply_slice_to_worker_spec;

        let parse_spec = |yaml: &str| -> Spec {
            let doc = config::validate_str(yaml).unwrap();
            serde_json::from_value(doc.value).unwrap()
        };

        // 1. Uncapped constant-vus (10) + constant-vus (4, max_in_flight: 0).
        let vu_mixed = parse_spec(
            r#"
version: "1"
kind: "http"
target: "https://api.example.com"
phases:
  - name: "uncapped_vu"
    executor: "constant-vus"
    vus: 10
    duration: "1s"
  - name: "zero_vu"
    executor: "constant-vus"
    vus: 4
    max_in_flight: 0
    duration: "1s"
scenarios:
  - name: "s1"
    steps:
      - get: "/"
"#,
        );
        let uncapped = OperatorPolicy::default().intersect(&vu_mixed.safety);
        let (rate, vus, mif, mrps, conns, dur) =
            derive_cluster_workload(&vu_mixed, &uncapped, None);
        assert_eq!(
            (rate, vus, mif, mrps, conns, dur),
            (0, 10, Some(10), None, None, 2000)
        );

        let mut worker_vu_mixed = vu_mixed.clone();
        apply_slice_to_worker_spec(&mut worker_vu_mixed, 0, 5, Some(5), None);
        assert_eq!(worker_vu_mixed.phases[0].vus, Some(5));
        assert_eq!(worker_vu_mixed.phases[0].max_in_flight, Some(5));
        assert_eq!(worker_vu_mixed.phases[1].vus, Some(2));
        assert_eq!(worker_vu_mixed.phases[1].max_in_flight, Some(0));

        // 2. Uncapped constant-vus (10) + constant-arrival-rate (rate: 5, max_in_flight: 0).
        let vu_plus_arr_zero = parse_spec(
            r#"
version: "1"
kind: "http"
target: "https://api.example.com"
phases:
  - name: "uncapped_vu"
    executor: "constant-vus"
    vus: 10
    duration: "1s"
  - name: "zero_arr"
    executor: "constant-arrival-rate"
    rate: 5
    max_in_flight: 0
    duration: "1s"
scenarios:
  - name: "s1"
    steps:
      - get: "/"
"#,
        );
        let eff_arr_zero = OperatorPolicy::default().intersect(&vu_plus_arr_zero.safety);
        let (rate2, vus2, mif2, mrps2, conns2, dur2) =
            derive_cluster_workload(&vu_plus_arr_zero, &eff_arr_zero, None);
        assert_eq!(
            (rate2, vus2, mif2, mrps2, conns2, dur2),
            (5, 10, Some(10), None, None, 2000)
        );

        let mut worker_vu_arr = vu_plus_arr_zero.clone();
        apply_slice_to_worker_spec(&mut worker_vu_arr, 3, 5, Some(5), None);
        assert_eq!(worker_vu_arr.phases[0].vus, Some(5));
        assert_eq!(worker_vu_arr.phases[0].max_in_flight, Some(5));
        assert_eq!(worker_vu_arr.phases[1].rate, Some(3));
        assert_eq!(worker_vu_arr.phases[1].max_in_flight, Some(0));

        // 3. Uncapped constant-vus (10) + constant-vus (4, max_in_flight: 2).
        let vu_plus_capped_vu = parse_spec(
            r#"
version: "1"
kind: "http"
target: "https://api.example.com"
phases:
  - name: "uncapped_vu"
    executor: "constant-vus"
    vus: 10
    duration: "1s"
  - name: "capped_vu"
    executor: "constant-vus"
    vus: 4
    max_in_flight: 2
    duration: "1s"
scenarios:
  - name: "s1"
    steps:
      - get: "/"
"#,
        );
        let eff_capped = OperatorPolicy::default().intersect(&vu_plus_capped_vu.safety);
        let (_, vus3, mif3, _, _, _) =
            derive_cluster_workload(&vu_plus_capped_vu, &eff_capped, None);
        assert_eq!((vus3, mif3), (10, Some(10)));

        let mut worker_capped = vu_plus_capped_vu;
        apply_slice_to_worker_spec(&mut worker_capped, 0, 5, Some(5), None);
        assert_eq!(worker_capped.phases[0].max_in_flight, Some(5));
        assert_eq!(worker_capped.phases[1].max_in_flight, Some(2));
    }

    #[test]
    fn derive_cluster_workload_multiphase_e2e_dispatch_and_worker_execution() {
        use loadbench_cluster::data_sync::prepare_worker_spec;
        use loadbench_cluster::grpc::{
            connect_coordinator_client, run_worker_session, spawn_coordinator_server,
        };
        use loadbench_cluster::pb::{
            CompiledFeatures as PbCompiledFeatures, ControlSubscribeRequest, RegisterWorkerRequest,
        };
        use std::sync::atomic::{AtomicUsize, Ordering};
        use tokio::io::{AsyncReadExt, AsyncWriteExt};

        let rt = tokio::runtime::Builder::new_multi_thread()
            .worker_threads(2)
            .enable_all()
            .build()
            .unwrap();

        rt.block_on(async move {
            let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
            let target_addr = listener.local_addr().unwrap();
            let hits = Arc::new(AtomicUsize::new(0));
            let hits_srv = Arc::clone(&hits);
            let srv_handle = tokio::spawn(async move {
                loop {
                    let Ok((mut stream, _)) = listener.accept().await else {
                        break;
                    };
                    let hits = Arc::clone(&hits_srv);
                    tokio::spawn(async move {
                        let mut buf = [0u8; 1024];
                        let _ = stream.read(&mut buf).await;
                        hits.fetch_add(1, Ordering::SeqCst);
                        let resp =
                            "HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok";
                        let _ = stream.write_all(resp.as_bytes()).await;
                    });
                }
            });

            let yaml = format!(
                r#"
version: "1"
kind: "http"
target: "http://{target_addr}"
phases:
  - name: "active_vu"
    executor: "constant-vus"
    vus: 4
    duration: "150ms"
  - name: "zero_arr"
    executor: "constant-arrival-rate"
    rate: 5
    max_in_flight: 0
    duration: "100ms"
scenarios:
  - name: "s1"
    steps:
      - get: "/"
"#
            );
            let spec = config::validate_str_with_env(&yaml, &ProcessEnv, EnvOptions::default())
                .unwrap()
                .spec
                .unwrap();
            let effective = OperatorPolicy::from_cli(&OperatorCliOverrides {
                allow_loopback: Some(true),
                ..Default::default()
            })
            .intersect(&spec.safety);
            let (rate_per_sec, vus, max_in_flight, max_rps, connections, total_duration_ms) =
                derive_cluster_workload(&spec, &effective, None);
            assert_eq!(rate_per_sec, 5);
            assert_eq!(vus, 4);
            assert_eq!(max_in_flight, Some(4));
            assert_eq!(max_rps, None);

            let worker_spec = prepare_worker_spec(&spec).unwrap();
            let spec_yaml = serde_json::to_string(&worker_spec).unwrap();

            let coord_state = Arc::new(CoordinatorState::new(
                "run-cli-multiphase-e2e",
                Duration::from_millis(100),
                None,
            ));
            let (coord_tx, coord_rx) = watch::channel(false);
            let (coord_addr, coord_handle) = spawn_coordinator_server(
                "127.0.0.1:0".parse().unwrap(),
                Arc::clone(&coord_state),
                None,
                coord_rx,
            )
            .await
            .unwrap();

            let sec = EndpointSecurityConfig {
                endpoint: format!("http://{coord_addr}"),
                token: None,
                allow_insecure_http: true,
                ca_cert_pem: None,
                client_cert_pem: None,
                client_key_pem: None,
                ca_pin_sha256: None,
            };
            let ceiling = WorkerPolicyCeiling::from_file_and_overrides(
                None,
                &OperatorCliOverrides {
                    allow_loopback: Some(true),
                    ..Default::default()
                },
            )
            .unwrap();

            let w_state = Arc::new(WorkerRuntimeState::new("w1"));
            let (_w_tx, w_rx) = watch::channel(false);
            let w_sec = sec.clone();
            let w_st = Arc::clone(&w_state);
            let w_handle = tokio::spawn(async move {
                run_worker_session(&w_sec, "w1".to_string(), ceiling, w_st, w_rx).await
            });

            tokio::time::timeout(Duration::from_secs(3), async {
                while coord_state.connected_control_count().await < 1 {
                    tokio::time::sleep(Duration::from_millis(15)).await;
                }
            })
            .await
            .unwrap();

            let require_ceiling_presence = max_in_flight.is_some() || max_rps.is_some();
            assert!(require_ceiling_presence);
            coord_state
                .check_and_bind_feature_parity_with_workload(
                    &spec,
                    &effective,
                    require_ceiling_presence,
                )
                .await
                .unwrap();

            // Late-joining worker missing ceiling_presence must be rejected at register_worker
            // and control_stream once bound.
            let (mut legacy_client, _) = connect_coordinator_client(&sec).await.unwrap();
            let reg = legacy_client
                .register_worker(RegisterWorkerRequest {
                    worker_id: "legacy-late".to_string(),
                    join_token: String::new(),
                    max_rps_cap: 0,
                    max_in_flight_cap: 0,
                    client_time_unix_ms: 1,
                    features: Some(PbCompiledFeatures {
                        ceiling_presence: false,
                        ..Default::default()
                    }),
                })
                .await
                .unwrap()
                .into_inner();
            assert!(!reg.accepted);
            assert!(reg.reason.contains("ceiling-presence"), "{}", reg.reason);
            let ctrl_err = legacy_client
                .control_stream(ControlSubscribeRequest {
                    worker_id: "legacy-late".to_string(),
                    join_token: String::new(),
                })
                .await
                .unwrap_err();
            assert_eq!(ctrl_err.code(), tonic::Code::FailedPrecondition);

            let (delivered, _) = coord_state
                .try_broadcast_start_run_scheduled(StartRunCommand {
                    run_id: "run-cli-multiphase-e2e".to_string(),
                    target_url: spec.target.clone(),
                    rate_per_sec,
                    vus,
                    max_in_flight: max_in_flight.unwrap_or(0),
                    max_rps: max_rps.unwrap_or(0),
                    max_in_flight_limit: max_in_flight,
                    max_rps_limit: max_rps,
                    duration_ms: total_duration_ms,
                    spec_yaml,
                    connections,
                    ..StartRunCommand::default()
                })
                .await
                .unwrap();
            assert_eq!(delivered, 1);

            tokio::time::timeout(Duration::from_secs(5), async {
                while !coord_state.all_workers_finished().await {
                    tokio::time::sleep(Duration::from_millis(20)).await;
                }
            })
            .await
            .unwrap();

            assert!(
                hits.load(Ordering::SeqCst) >= 1,
                "active VU phase must execute HTTP requests when another phase has max_in_flight=0"
            );
            assert!(coord_state.total_http_reqs() >= 1);
            assert_eq!(w_state.effective_max_in_flight.load(Ordering::SeqCst), 4);

            let _ = coord_state
                .broadcast_stop("run-cli-multiphase-e2e", "done")
                .await;
            drop(legacy_client);
            let _ = tokio::time::timeout(Duration::from_secs(2), w_handle).await;
            let _ = coord_tx.send(true);
            let _ = coord_handle.await;
            srv_handle.abort();
        });
    }

    #[test]
    fn cli_coordinator_arrival_rate_per_vu_zero_max_in_flight_exits_3() {
        let dir = std::env::temp_dir().join(format!("lb_cli_h7_zero_{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let csv_path = dir.join("users.csv");
        std::fs::write(&csv_path, "id\n1\n2\n3\n").unwrap();
        let spec_path = dir.join("arr_zero.yaml");
        std::fs::write(
            &spec_path,
            format!(
                r#"
version: "1"
kind: "http"
target: "http://127.0.0.1:8080"
feeders:
  users:
    path: "{}"
    mode: "per_vu"
phases:
  - name: "p1"
    executor: "constant-arrival-rate"
    rate: 5
    max_in_flight: 0
    duration: "1s"
scenarios:
  - name: "s1"
    steps:
      - get: "/{{{{users.id}}}}"
"#,
                csv_path.display()
            ),
        )
        .unwrap();

        // Bind a port first; upfront validation must fail with exit 3 before binding.
        let occupied = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let occupied_addr = occupied.local_addr().unwrap();
        let args = base_coordinator_args(occupied_addr, Some(spec_path));
        assert_eq!(execute_coordinator(&args), ExitCode::from(3));

        drop(occupied);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[cfg(feature = "wasm-hooks")]
    #[test]
    fn cli_coordinator_invalid_wasm_hook_exits_3_without_binding_socket() {
        let dir = std::env::temp_dir().join(format!("lb_cli_h8_wasm_{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();

        // Case 1: missing .wasm file
        let missing_spec = dir.join("missing_wasm.yaml");
        std::fs::write(
            &missing_spec,
            r#"
version: "1"
kind: "http"
target: "http://127.0.0.1:8080"
hooks:
  before_request:
    wasm_path: "/nonexistent/loadbench_missing_hook.wasm"
phases:
  - name: "p1"
    executor: "constant-vus"
    vus: 1
    duration: "1s"
scenarios:
  - name: "s1"
    steps:
      - get: "/"
"#,
        )
        .unwrap();

        // Keep the target socket bound: coordinator must exit 3 before attempting bind.
        let occupied = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let occupied_addr = occupied.local_addr().unwrap();
        let args_missing = base_coordinator_args(occupied_addr, Some(missing_spec));
        assert_eq!(execute_coordinator(&args_missing), ExitCode::from(3));

        // Case 2: invalid / non-module .wasm bytes
        let bad_wasm = dir.join("bad.wasm");
        std::fs::write(&bad_wasm, b"not-a-valid-wasm-binary").unwrap();
        let bad_spec = dir.join("bad_wasm.yaml");
        std::fs::write(
            &bad_spec,
            format!(
                r#"
version: "1"
kind: "http"
target: "http://127.0.0.1:8080"
hooks:
  before_request:
    wasm_path: "{}"
phases:
  - name: "p1"
    executor: "constant-vus"
    vus: 1
    duration: "1s"
scenarios:
  - name: "s1"
    steps:
      - get: "/"
"#,
                bad_wasm.display()
            ),
        )
        .unwrap();
        let args_bad = base_coordinator_args(occupied_addr, Some(bad_spec));
        assert_eq!(execute_coordinator(&args_bad), ExitCode::from(3));

        drop(occupied);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn exit_code_for_cluster_error_maps_wasm_hook_and_invalid_config_to_3() {
        let ds_err =
            ClusterError::DataSync(loadbench_cluster::data_sync::DataSyncError::InvalidConfig(
                "bad wasm bundle".to_string(),
            ));
        assert_eq!(exit_code_for_cluster_error(&ds_err), ExitCode::from(3));

        #[cfg(feature = "wasm-hooks")]
        {
            let wasm_err = ClusterError::Runner(loadbench_core::engine::RunnerError::WasmHook(
                loadbench_core::scripting::WasmHookError::Trap("trap".to_string()),
            ));
            assert_eq!(exit_code_for_cluster_error(&wasm_err), ExitCode::from(3));
        }
    }

    #[test]
    fn cli_coordinator_unreadable_auth_secret_files_exit_3_before_binding() {
        let dir = std::env::temp_dir().join(format!("lb_cli_h1_h4_{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let occupied = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let occupied_addr = occupied.local_addr().unwrap();

        // H4: unreadable web_identity_token_file fails fast with exit 3 before binding.
        let web_id_spec = dir.join("web_id.yaml");
        std::fs::write(
            &web_id_spec,
            r#"
version: "1"
kind: "http"
target: "https://s3.us-east-1.amazonaws.com"
auth:
  aws_sigv4:
    service: "s3"
    region: "us-east-1"
    credentials: "web_identity"
    role_arn: "arn:aws:iam::123456789012:role/test"
    web_identity_token_file: "/nonexistent/loadbench_web_id_token"
phases:
  - name: "p1"
    executor: "constant-vus"
    vus: 1
    duration: "1s"
scenarios:
  - name: "s1"
    steps:
      - get: "/"
"#,
        )
        .unwrap();
        assert_eq!(
            execute_coordinator(&base_coordinator_args(occupied_addr, Some(web_id_spec))),
            ExitCode::from(3)
        );

        // H1: unreadable mtls_client_rotation files fail fast with exit 3 before binding.
        let mtls_spec = dir.join("mtls.yaml");
        std::fs::write(
            &mtls_spec,
            r#"
version: "1"
kind: "http"
target: "https://api.example.com"
auth:
  mtls_client_rotation:
    client_cert: "/nonexistent/loadbench_client.crt"
    client_key: "/nonexistent/loadbench_client.key"
    refresh_interval: "1s"
phases:
  - name: "p1"
    executor: "constant-vus"
    vus: 1
    duration: "1s"
scenarios:
  - name: "s1"
    steps:
      - get: "/"
"#,
        )
        .unwrap();
        assert_eq!(
            execute_coordinator(&base_coordinator_args(occupied_addr, Some(mtls_spec))),
            ExitCode::from(3)
        );

        drop(occupied);
        let _ = std::fs::remove_dir_all(&dir);
    }
}

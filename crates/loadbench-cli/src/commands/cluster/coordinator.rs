//! `loadbench coordinator` CLI entrypoint, workload derivation, and lifecycle helpers.

use std::net::SocketAddr;
use std::path::PathBuf;
use std::process::ExitCode;
use std::sync::Arc;
use std::time::Duration;

use clap::Args;
use loadbench_cluster::coordinator::{OnWorkerDrop, WorkerDropAction};
use loadbench_cluster::data_sync::DEFAULT_MAX_BUNDLE_BYTES;
use loadbench_cluster::grpc::{CoordinatorState, CoordinatorTlsConfig, spawn_coordinator_server};
use loadbench_cluster::{ClusterError, ParsedJoinToken};
use loadbench_core::config::{
    self, ConfigError, EnvOptions, ExecutorKind, ProcessEnv, Spec, parse_duration,
    spec_requires_grpc, spec_requires_ws,
};
use loadbench_core::safety::OperatorPolicy;
#[cfg(any(feature = "scripting", feature = "wasm-hooks"))]
use loadbench_core::safety::Redactor;
use tokio::sync::watch;

use super::console::{
    CoordinatorConsole, CoordinatorUiArgs, coordinator_oidc_verifier, prepare_coordinator_ui,
};
use super::coordinator_spec::execute_coordinator_with_spec;
use crate::commands::common::{
    load_tls_ca_pem, print_config_error, print_unsupported_feature_error,
};
use crate::commands::run::validate_metrics_server_bind;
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

/// Coordinator `--spec` run verdict, matching [`crate::exit_codes::load_run_exit_code`]:
/// `SIGINT` (`130`, incl. the TUI's Ctrl+C key) wins over a safety abort (`2`: global `abort_on`
/// circuit breaker, LLM cost cap, `--on-worker-drop abort`), which wins over a cluster internal
/// error (`4`: all workers dropped mid-run or completion deadline expired with missing final
/// metrics). Anything else (a normal finish or an operator stop via `Stop` RPC, dashboard, or
/// TUI `q`/`x`) exits `0`: the coordinator evaluates no thresholds.
pub(super) fn coordinator_exit_code(
    sigint: bool,
    safety_aborted: bool,
    cluster_internal_error: bool,
) -> u8 {
    crate::exit_codes::load_run_exit_code(
        sigint,
        safety_aborted,
        cluster_internal_error.then_some(crate::exit_codes::INTERNAL),
        false,
    )
}

/// Terminal outcome of [`run_coordinator_completion_loop`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum CoordinatorLoopOutcome {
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
pub(super) enum MinWorkersWait {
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
pub(super) fn min_workers_wait_exit_code(wait: MinWorkersWait, tui_ctrl_c: bool) -> Option<u8> {
    match wait {
        MinWorkersWait::Ready => None,
        MinWorkersWait::Sigint => Some(crate::exit_codes::SIGINT),
        MinWorkersWait::Stopped if tui_ctrl_c => Some(crate::exit_codes::SIGINT),
        MinWorkersWait::Stopped => Some(crate::exit_codes::SUCCESS),
    }
}

/// Exit code when coordinator pre-run setup or auth fails: `SIGINT` (`130`) supersedes the
/// underlying setup (`4`) or auth (`3`/`4`) failure when Ctrl-C arrived during setup/auth.
pub(super) fn setup_or_auth_error_exit_code(sigint: bool, fallback_code: u8) -> u8 {
    if sigint {
        crate::exit_codes::SIGINT
    } else {
        fallback_code
    }
}

pub(super) fn derive_cluster_workload(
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

pub(super) async fn shutdown_coordinator_server(
    shutdown_tx: watch::Sender<bool>,
    server_handle: tokio::task::JoinHandle<Result<(), ClusterError>>,
) {
    let _ = shutdown_coordinator_server_checked(shutdown_tx, server_handle).await;
}

/// Wait until `min_workers` workers are connected. A `SIGINT` seen by `sigint` (also one that
/// arrived before this call, e.g. during setup) stops the run; an operator stop ends the wait.
pub(super) async fn wait_for_pruned_min_workers(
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

pub(super) async fn run_coordinator_completion_loop(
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

pub(super) async fn finalize_coordinator_outcome_with_safety(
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
pub(super) async fn finalize_coordinator_outcome(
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

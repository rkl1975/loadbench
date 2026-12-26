//! Spec-driven `loadbench coordinator --spec` orchestration path.

use std::process::ExitCode;
use std::sync::Arc;
use std::time::Duration;

use loadbench_cluster::ClusterError;
use loadbench_cluster::coordinator::OnWorkerDrop;
use loadbench_cluster::data_sync::{CoordinatorAuthHandle, CoordinatorLifecycleOrchestrator};
use loadbench_cluster::grpc::{CoordinatorState, CoordinatorTlsConfig, spawn_coordinator_server};
use loadbench_cluster::pb::StartRunCommand;
use loadbench_core::config::Spec;
use loadbench_core::engine::lifecycle::ShutdownSignal;
use loadbench_core::transport::{ShutdownController, TransportPool};
use tokio::sync::watch;

use super::args::CoordinatorArgs;
use super::finalize::{finalize_coordinator_outcome_with_safety, report_llm_budget_exhausted};
use super::spec_prepare::{init_coordinator_state, prepare_spec_run};
use super::wait_loop::{
    CoordinatorLoopOutcome, min_workers_wait_exit_code, run_coordinator_completion_loop,
    setup_or_auth_error_exit_code, shutdown_coordinator_server, wait_for_pruned_min_workers,
};
use crate::commands::cluster::console::{CoordinatorConsole, CoordinatorUiConfig};
use crate::commands::cluster::exit_code_for_cluster_error;
use crate::exit_codes::SigintLatch;

struct CoordinatorRuntime {
    state: Arc<CoordinatorState>,
    console: CoordinatorConsole,
    shutdown_tx: watch::Sender<bool>,
    server_handle: tokio::task::JoinHandle<Result<(), ClusterError>>,
    #[cfg(feature = "telemetry")]
    telemetry_handle: Option<loadbench_cluster::grpc::CoordinatorTelemetryHandle>,
    graceful_stop: Duration,
    run_id: String,
}

impl CoordinatorRuntime {
    async fn teardown(
        self,
        stop_reason: Option<&str>,
        drain: Option<Duration>,
        auth_handle: Option<CoordinatorAuthHandle>,
    ) {
        if let Some(auth) = auth_handle {
            auth.stop().await;
        }
        self.console.finish().await;
        if let Some(reason) = stop_reason {
            let _ = self.state.broadcast_stop(&self.run_id, reason).await;
        }
        if let Some(d) = drain {
            self.state.wait_for_control_drain(d).await;
        }
        #[cfg(feature = "telemetry")]
        if let Some(h) = self.telemetry_handle {
            h.finish(&self.state, self.graceful_stop).await;
        }
        #[cfg(not(feature = "telemetry"))]
        let _ = self.graceful_stop;
        shutdown_coordinator_server(self.shutdown_tx, self.server_handle).await;
    }
}

#[allow(clippy::too_many_arguments)]
pub(super) async fn execute_coordinator_with_spec(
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
    strict_policy: Option<loadbench_cluster::operator_assets::OperatorAssetPolicy>,
) -> ExitCode {
    let mut plan = match prepare_spec_run(
        args,
        &spec,
        resolved_secrets,
        custom_ca_pem.as_deref(),
        strict_policy,
    )
    .await
    {
        Ok(p) => p,
        Err(code) => return code,
    };
    let (state, proto_bundle_proto) = init_coordinator_state(
        &mut plan,
        &spec,
        hb_interval,
        token_secret,
        on_worker_drop,
        custom_ca_pem,
        oidc_verifier,
    )
    .await;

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
        format!("cluster {}", plan.redactor.scrub_url(&spec.target)),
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
    let telemetry_handle = match plan.compiled_telemetry.take() {
        Some(compiled) => match compiled.start(Arc::clone(&state)).await {
            Ok(h) => Some(h),
            Err(err) => {
                eprintln!("error: {}", plan.redactor.scrub_str(&err.to_string()));
                console.finish().await;
                shutdown_coordinator_server(shutdown_tx, server_handle).await;
                return exit_code_for_cluster_error(&err);
            }
        },
        None => None,
    };

    macro_rules! teardown_and_return {
        ($code:expr, $reason:expr, $drain:expr, $auth:expr) => {{
            CoordinatorRuntime {
                state,
                console,
                shutdown_tx,
                server_handle,
                #[cfg(feature = "telemetry")]
                telemetry_handle,
                graceful_stop: plan.timeouts.graceful_stop,
                run_id: plan.run_id,
            }
            .teardown($reason, $drain, $auth)
            .await;
            return $code;
        }};
    }

    let min_workers = args.min_workers.max(1);
    let wait = wait_for_pruned_min_workers(&state, min_workers, &plan.run_id, &sigint_latch).await;
    if let Some(code) = min_workers_wait_exit_code(wait, console.interrupted()) {
        teardown_and_return!(crate::exit_codes::exit(code), None, None, None);
    }

    let require_ceiling_presence = plan.max_in_flight.is_some() || plan.max_rps.is_some();
    if let Err(err) = state
        .check_and_bind_feature_parity_with_workload(
            &spec,
            &plan.effective,
            require_ceiling_presence,
        )
        .await
    {
        let msg = err.to_string();
        eprintln!("error: {msg}");
        teardown_and_return!(exit_code_for_cluster_error(&err), Some(&msg), None, None);
    }

    let shutdown_ctrl = ShutdownController::new();
    let pool = match TransportPool::new(
        plan.transport_config.clone(),
        Arc::clone(&plan.dns),
        Arc::clone(&shutdown_ctrl),
    ) {
        Ok(p) => Arc::new(p),
        Err(err) => {
            let msg = err.to_string();
            eprintln!("error: failed to build coordinator transport pool: {msg}");
            teardown_and_return!(ExitCode::from(4), Some(&msg), None, None);
        }
    };
    let mut orchestrator = CoordinatorLifecycleOrchestrator::new(
        spec.target.clone(),
        pool,
        Some(plan.ssrf_policy.clone()),
        plan.redactor.clone(),
    );
    if let Some(one_shot) = plan.strict_one_shot_secret_files.take() {
        orchestrator =
            orchestrator.with_strict_secret_sources(one_shot, plan.strict_mtls_secret_files.take());
    }

    if !spec.setup.is_empty() {
        match orchestrator.run_setup_once(&spec.setup).await {
            Ok(secret_set) => {
                state.broadcast_secret_set(secret_set).await;
            }
            Err(err) => {
                eprintln!(
                    "error: coordinator setup failed: {}",
                    plan.redactor.scrub_str(&err.to_string())
                );
                let sigint = sigint_latch.triggered() || console.interrupted();
                let code = setup_or_auth_error_exit_code(sigint, crate::exit_codes::INTERNAL);
                teardown_and_return!(
                    crate::exit_codes::exit(code),
                    Some("setup failed"),
                    None,
                    None
                );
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
                    plan.redactor.scrub_str(&err.to_string())
                );
                let sigint = sigint_latch.triggered() || console.interrupted();
                let code = setup_or_auth_error_exit_code(sigint, err.exit_code());
                teardown_and_return!(
                    crate::exit_codes::exit(code),
                    Some("auth failed"),
                    None,
                    None
                );
            }
        }
    } else {
        None
    };

    let wait = wait_for_pruned_min_workers(&state, min_workers, &plan.run_id, &sigint_latch).await;
    if let Some(code) = min_workers_wait_exit_code(wait, console.interrupted()) {
        teardown_and_return!(crate::exit_codes::exit(code), None, None, auth_handle);
    }

    if let Err(err) = state
        .check_worker_feature_parity_with_workload(&spec, &plan.effective, require_ceiling_presence)
        .await
    {
        let msg = err.to_string();
        eprintln!("error: {msg}");
        teardown_and_return!(
            exit_code_for_cluster_error(&err),
            Some(&msg),
            Some(Duration::from_millis(250)),
            auth_handle
        );
    }

    let _ = state.prune_prerun_dropped_workers().await;
    if state.connected_control_count().await < min_workers {
        let wait =
            wait_for_pruned_min_workers(&state, min_workers, &plan.run_id, &sigint_latch).await;
        if let Some(code) = min_workers_wait_exit_code(wait, console.interrupted()) {
            teardown_and_return!(crate::exit_codes::exit(code), None, None, auth_handle);
        }
        if let Err(err) = state
            .check_worker_feature_parity_with_workload(
                &spec,
                &plan.effective,
                require_ceiling_presence,
            )
            .await
        {
            let msg = err.to_string();
            eprintln!("error: {msg}");
            teardown_and_return!(
                exit_code_for_cluster_error(&err),
                Some(&msg),
                Some(Duration::from_millis(250)),
                auth_handle
            );
        }
    }

    let start_cmd = StartRunCommand {
        run_id: plan.run_id.clone(),
        target_url: spec.target.clone(),
        rate_per_sec: plan.rate_per_sec,
        vus: plan.vus,
        max_in_flight: plan.max_in_flight.unwrap_or(0),
        max_rps: plan.max_rps.unwrap_or(0),
        max_in_flight_limit: plan.max_in_flight,
        max_rps_limit: plan.max_rps,
        duration_ms: plan.total_duration_ms,
        start_at_unix_ms: 0,
        global_vu_offset: 0,
        spec_yaml: plan.spec_yaml,
        proto_bundle: proto_bundle_proto,
        connections: plan.connections,
        // Global nano-USD LLM budget; `try_broadcast_start_run_scheduled` shards it per worker.
        max_estimated_cost_nano_usd: plan.effective.max_estimated_cost_usd,
        llm_operator_managed: plan.llm_operator_managed,
        llm_operator_pricing: plan.llm_operator_pricing,
        feeder_shards: Vec::new(),
        feeder_secrets: plan.feeder_secrets,
        phase_allocations: Vec::new(),
        feeder_bundles: plan.feeder_bundle_metas,
    };
    if let Err(err) = state.try_broadcast_start_run_scheduled(start_cmd).await {
        let msg = err.to_string();
        eprintln!("error: {msg}");
        teardown_and_return!(
            exit_code_for_cluster_error(&err),
            Some(&msg),
            Some(Duration::from_millis(250)),
            auth_handle
        );
    }

    let deadline = tokio::time::Instant::now()
        + Duration::from_millis(plan.total_duration_ms)
        + plan.timeouts.graceful_stop
        + Duration::from_secs(30);
    let loop_outcome =
        run_coordinator_completion_loop(&state, &plan.run_id, deadline, &sigint_latch).await;
    let ctrl_c_aborted = matches!(loop_outcome, CoordinatorLoopOutcome::Sigint { .. });

    if let Some(auth) = auth_handle {
        auth.stop().await;
    }
    // The TUI's Ctrl+C key is a SIGINT (D1): it stops the run and exits 130, not 2. The latch
    // also covers a SIGINT that raced the loop's own exit (workers finished, operator stop).
    let sigint = ctrl_c_aborted || sigint_latch.triggered() || console.interrupted();
    console.finish().await;

    report_llm_budget_exhausted(&state);
    let (exit_code, safety_aborted) =
        finalize_coordinator_outcome_with_safety(&state, &plan.run_id, loop_outcome, sigint).await;

    if !spec.teardown.is_empty() {
        let signal = ShutdownSignal::new(Arc::clone(&shutdown_ctrl), shutdown_ctrl);
        let _ = orchestrator
            .run_teardown_once(&spec.teardown, plan.timeouts.graceful_stop, &signal)
            .await;
    }

    #[cfg(feature = "telemetry")]
    if let Some(h) = telemetry_handle {
        h.finish(&state, plan.timeouts.graceful_stop).await;
    }
    state
        .wait_for_control_drain(Duration::from_millis(500))
        .await;
    shutdown_coordinator_server(shutdown_tx, server_handle).await;

    crate::exit_codes::print_sigint_supersedes_abort_note(sigint, safety_aborted);
    crate::exit_codes::exit(exit_code)
}

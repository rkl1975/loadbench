//! Spec-driven `loadbench coordinator --spec` orchestration path.

use std::process::ExitCode;
use std::sync::Arc;
use std::time::Duration;

use loadbench_cluster::ClusterError;
use loadbench_cluster::coordinator::OnWorkerDrop;
#[cfg(feature = "protocols")]
use loadbench_cluster::data_sync::ProtoBundleData;
use loadbench_cluster::data_sync::{
    CoordinatorAuthHandle, CoordinatorLifecycleOrchestrator, WasmBundle,
    collect_worker_spec_secrets, prepare_worker_spec_with_wasm,
};
#[cfg(feature = "protocols")]
use loadbench_cluster::grpc::resolve_spec_proto_bundle;
#[cfg(feature = "telemetry")]
use loadbench_cluster::grpc::{CompiledCoordinatorTelemetry, CoordinatorTelemetryConfig};
use loadbench_cluster::grpc::{CoordinatorState, CoordinatorTlsConfig, spawn_coordinator_server};
use loadbench_cluster::pb::{ProtoBundle, StartRunCommand};
use loadbench_core::config::{self, ConfigError, Spec};
use loadbench_core::engine::lifecycle::ShutdownSignal;
use loadbench_core::safety::{
    EffectivePolicy, OperatorCliOverrides, OperatorPolicy, Redactor, SsrfPolicy,
    ssrf_policy_from_effective,
};
use loadbench_core::transport::{
    DnsMode, DnsResolver, PoolMode, SharedDnsResolver, ShutdownController, TransportConfig,
    TransportPool, TransportTimeouts,
};
use tokio::sync::watch;

use super::args::{CoordinatorArgs, derive_cluster_workload};
use super::finalize::{finalize_coordinator_outcome_with_safety, report_llm_budget_exhausted};
use super::wait_loop::{
    CoordinatorLoopOutcome, min_workers_wait_exit_code, run_coordinator_completion_loop,
    setup_or_auth_error_exit_code, shutdown_coordinator_server, wait_for_pruned_min_workers,
};
use crate::commands::cluster::console::{CoordinatorConsole, CoordinatorUiConfig};
use crate::commands::cluster::exit_code_for_cluster_error;
use crate::commands::common::print_unsupported_feature_error;
use crate::exit_codes::SigintLatch;

struct SpecRunPlan {
    op_policy: OperatorPolicy,
    effective: EffectivePolicy,
    ssrf_policy: SsrfPolicy,
    llm_operator_managed: bool,
    llm_operator_pricing: Vec<loadbench_cluster::pb::LlmModelPricing>,
    rate_per_sec: u64,
    vus: u64,
    max_in_flight: Option<u64>,
    max_rps: Option<u64>,
    connections: Option<u64>,
    total_duration_ms: u64,
    timeouts: TransportTimeouts,
    transport_config: TransportConfig,
    dns: SharedDnsResolver,
    redactor: Redactor,
    #[cfg(feature = "telemetry")]
    compiled_telemetry: Option<CompiledCoordinatorTelemetry>,
    wasm_bundle: WasmBundle,
    worker_env_secrets: Vec<String>,
    spec_yaml: String,
    #[cfg(feature = "protocols")]
    proto_bundle_data: Option<ProtoBundleData>,
    run_id: String,
    abort_on_eval: Option<loadbench_core::thresholds::AbortOnEvaluator>,
}

fn preload_spec_auth(spec: &Spec, redactor: &Redactor) -> Result<(), ExitCode> {
    let Some(auth_cfg) = &spec.auth else {
        return Ok(());
    };
    let fs_sources = loadbench_core::engine::secret_files::SecretFileSource::filesystem();
    if let Err(err) =
        loadbench_cluster::collect_aws_sigv4_secret_entries(auth_cfg, &fs_sources, redactor)
    {
        eprintln!("error: {}", redactor.scrub_str(&err.to_string()));
        return Err(ExitCode::from(err.exit_code()));
    }
    if let Some(mtls_cfg) = &auth_cfg.mtls_client_rotation {
        let reloader = loadbench_core::transport::RotatingClientCert::from_files(
            &mtls_cfg.client_cert,
            &mtls_cfg.client_key,
            fs_sources,
        )
        .map_err(|err| {
            eprintln!("error: {}", redactor.scrub_str(&err.to_string()));
            ExitCode::from(3)
        })?;
        if let Some((cert_pem, key_pem)) = reloader.current_pem() {
            if std::str::from_utf8(&cert_pem).is_err() {
                eprintln!("error: auth.mtls_client_rotation.client_cert is not valid UTF-8 PEM");
                return Err(ExitCode::from(3));
            }
            let Ok(key_str) = std::str::from_utf8(&key_pem) else {
                eprintln!("error: auth.mtls_client_rotation.client_key is not valid UTF-8 PEM");
                return Err(ExitCode::from(3));
            };
            redactor.add_global_secret(key_str);
        }
    }
    Ok(())
}

async fn prepare_spec_run(
    args: &CoordinatorArgs,
    spec: &Spec,
    resolved_secrets: &[String],
    custom_ca_pem: Option<&[u8]>,
) -> Result<SpecRunPlan, ExitCode> {
    let base_policy = match &args.policy {
        Some(policy_path) => OperatorPolicy::from_file(policy_path).map_err(|err| {
            eprintln!("error: {err}");
            ExitCode::from(3)
        })?,
        None => OperatorPolicy::default(),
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
        return Err(ExitCode::from(3));
    }
    // LLM cost pre-flight on the coordinator (exit 3), forwarding operator management and
    // operator pricing floors to every worker (#120 AC3 / #181, review round 1).
    let (llm_operator_managed, llm_operator_pricing) =
        loadbench_cluster::data_sync::coordinator_llm_preflight(spec, &effective).map_err(
            |err| {
                eprintln!("error: {err}");
                ExitCode::from(3)
            },
        )?;
    let (rate_per_sec, vus, max_in_flight, max_rps, connections, total_duration_ms) =
        derive_cluster_workload(spec, &effective, args.connections);
    if spec
        .feeders
        .values()
        .any(|f| f.mode == loadbench_core::config::FeederMode::PerVu)
        && vus == 0
        && max_in_flight.unwrap_or(0) == 0
    {
        eprintln!("error: per_vu feeder requires non-zero worker vus or max_in_flight");
        return Err(ExitCode::from(3));
    }

    let ssrf_policy = ssrf_policy_from_effective(&effective);
    let timeouts = TransportTimeouts::try_from(&spec.timeouts).map_err(|e| {
        eprintln!("error: {e}");
        ExitCode::from(3)
    })?;
    let mut transport_config = TransportConfig {
        pool_mode: PoolMode::PerVu,
        timeouts,
        ..TransportConfig::default()
    };
    transport_config.tls.custom_ca_pem = custom_ca_pem.map(<[u8]>::to_vec);

    let dns = DnsResolver::new(DnsMode::Cache)
        .map(Arc::new)
        .map_err(|err| {
            eprintln!("error: failed to initialize DNS resolver: {err}");
            ExitCode::from(4)
        })?;

    let redactor = Redactor::new();
    redactor.add_env_secrets(std::env::vars());
    for secret in resolved_secrets {
        redactor.add_global_secret(secret);
    }

    #[cfg(feature = "telemetry")]
    let compiled_telemetry = match &spec.telemetry {
        Some(tel_cfg) => Some(
            CompiledCoordinatorTelemetry::compile(CoordinatorTelemetryConfig {
                telemetry: tel_cfg.clone(),
                operator_policy: op_policy.clone(),
                allow_non_loopback_metrics: args.allow_non_loopback_metrics,
                redactor: redactor.clone(),
                dns: Arc::clone(&dns),
                tls: transport_config.tls.clone(),
            })
            .map_err(|err| {
                eprintln!("error: {}", redactor.scrub_str(&err.to_string()));
                exit_code_for_cluster_error(&err)
            })?,
        ),
        None => None,
    };

    // H1 + H4: preload and validate `auth.aws_sigv4` and `auth.mtls_client_rotation` on the
    // original `&spec` before `prepare_worker_spec_with_wasm` strips host paths and static keys.
    preload_spec_auth(spec, &redactor)?;

    // WASM hook modules are content-addressed into a bundle streamed to workers via
    // `StreamWasmBundle`; workers never receive host paths.
    let (worker_spec, wasm_bundle) = prepare_worker_spec_with_wasm(spec).map_err(|err| {
        eprintln!("error: {}", redactor.scrub_str(&err.to_string()));
        ExitCode::from(err.exit_code())
    })?;
    let worker_env_secrets = collect_worker_spec_secrets(&worker_spec, resolved_secrets);
    let spec_yaml = serde_json::to_string(&worker_spec).map_err(|err| {
        eprintln!("error: failed to serialize worker spec: {err}");
        ExitCode::from(3)
    })?;

    #[cfg(feature = "protocols")]
    let proto_bundle_data: Option<ProtoBundleData> = resolve_spec_proto_bundle(
        spec,
        ssrf_policy.clone(),
        timeouts,
        Arc::clone(&dns),
        &transport_config.tls,
        args.max_bundle_bytes,
    )
    .await
    .map_err(|err| {
        eprintln!("error: {}", redactor.scrub_str(&err.to_string()));
        exit_code_for_cluster_error(&err)
    })?;

    let run_id = args
        .run_id
        .clone()
        .unwrap_or_else(loadbench_cluster::new_id);
    let abort_on_eval = match &spec.safety.abort_on {
        Some(cfg) => Some(
            loadbench_core::thresholds::AbortOnEvaluator::from_config(cfg).map_err(|err| {
                eprintln!("error: {err}");
                ExitCode::from(3)
            })?,
        ),
        None => None,
    };

    Ok(SpecRunPlan {
        op_policy,
        effective,
        ssrf_policy,
        llm_operator_managed,
        llm_operator_pricing,
        rate_per_sec,
        vus,
        max_in_flight,
        max_rps,
        connections,
        total_duration_ms,
        timeouts,
        transport_config,
        dns,
        redactor,
        #[cfg(feature = "telemetry")]
        compiled_telemetry,
        wasm_bundle,
        worker_env_secrets,
        spec_yaml,
        #[cfg(feature = "protocols")]
        proto_bundle_data,
        run_id,
        abort_on_eval,
    })
}

async fn init_coordinator_state(
    plan: &mut SpecRunPlan,
    spec: &Spec,
    hb_interval: Duration,
    token_secret: Option<String>,
    on_worker_drop: OnWorkerDrop,
    custom_ca_pem: Option<Vec<u8>>,
    oidc_verifier: Option<Arc<loadbench_cluster::OidcVerifier>>,
) -> (Arc<CoordinatorState>, Option<ProtoBundle>) {
    let mut coordinator_state = CoordinatorState::with_options(
        plan.run_id.clone(),
        hb_interval,
        token_secret,
        on_worker_drop,
        plan.abort_on_eval.take(),
    )
    .with_operator_policy(plan.op_policy.clone())
    // `--tls-ca` also covers the coordinator's own feeder `.idx` / token fetches (M9 #151).
    .with_feeder_tls_ca_pem(custom_ca_pem);
    if let Some(cfg) = &spec.safety.abort_on {
        coordinator_state = coordinator_state.with_abort_on_limit(cfg.error_rate);
    }
    if let Some(v) = oidc_verifier {
        coordinator_state = coordinator_state.with_oidc_verifier(v);
    }
    let state = Arc::new(coordinator_state);
    if !plan.worker_env_secrets.is_empty() {
        state
            .set_env_taint_secrets(std::mem::take(&mut plan.worker_env_secrets))
            .await;
    }
    state
        .register_wasm_bundle(std::mem::take(&mut plan.wasm_bundle))
        .await;

    #[cfg(feature = "protocols")]
    let proto_bundle_proto = if let Some(bundle) = plan.proto_bundle_data.take() {
        let pb = bundle.to_proto_bundle();
        state.register_proto_bundle(bundle).await;
        Some(pb)
    } else {
        None
    };
    #[cfg(not(feature = "protocols"))]
    let proto_bundle_proto = None;

    (state, proto_bundle_proto)
}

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
) -> ExitCode {
    let mut plan =
        match prepare_spec_run(args, &spec, resolved_secrets, custom_ca_pem.as_deref()).await {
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
    let orchestrator = CoordinatorLifecycleOrchestrator::new(
        spec.target.clone(),
        pool,
        Some(plan.ssrf_policy.clone()),
        plan.redactor.clone(),
    );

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
        feeder_secrets: Vec::new(),
        phase_allocations: Vec::new(),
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

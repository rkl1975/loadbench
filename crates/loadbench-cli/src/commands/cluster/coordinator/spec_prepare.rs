//! Pre-run policy, auth, bundle, and `CoordinatorState` preparation for `coordinator --spec`.

use std::process::ExitCode;
use std::sync::Arc;
use std::time::Duration;

use loadbench_cluster::coordinator::OnWorkerDrop;
#[cfg(feature = "protocols")]
use loadbench_cluster::data_sync::ProtoBundleData;
use loadbench_cluster::data_sync::{
    WasmBundle, collect_worker_spec_secrets, prepare_worker_spec_with_wasm,
};
use loadbench_cluster::grpc::CoordinatorState;
#[cfg(feature = "protocols")]
use loadbench_cluster::grpc::resolve_spec_proto_bundle;
#[cfg(feature = "telemetry")]
use loadbench_cluster::grpc::{CompiledCoordinatorTelemetry, CoordinatorTelemetryConfig};
use loadbench_cluster::pb::ProtoBundle;
use loadbench_core::config::{self, ConfigError, Spec};
use loadbench_core::safety::{
    EffectivePolicy, OperatorCliOverrides, OperatorPolicy, Redactor, SsrfPolicy,
    ssrf_policy_from_effective,
};
use loadbench_core::transport::{
    DnsMode, DnsResolver, PoolMode, SharedDnsResolver, TransportConfig, TransportTimeouts,
};

use super::args::{CoordinatorArgs, derive_cluster_workload};
#[cfg(any(feature = "protocols", feature = "telemetry"))]
use crate::commands::cluster::exit_code_for_cluster_error;
use crate::commands::common::print_unsupported_feature_error;

pub(super) struct SpecRunPlan {
    op_policy: OperatorPolicy,
    pub(super) effective: EffectivePolicy,
    pub(super) ssrf_policy: SsrfPolicy,
    pub(super) llm_operator_managed: bool,
    pub(super) llm_operator_pricing: Vec<loadbench_cluster::pb::LlmModelPricing>,
    pub(super) rate_per_sec: u64,
    pub(super) vus: u64,
    pub(super) max_in_flight: Option<u64>,
    pub(super) max_rps: Option<u64>,
    pub(super) connections: Option<u64>,
    pub(super) total_duration_ms: u64,
    pub(super) timeouts: TransportTimeouts,
    pub(super) transport_config: TransportConfig,
    pub(super) dns: SharedDnsResolver,
    pub(super) redactor: Redactor,
    #[cfg(feature = "telemetry")]
    pub(super) compiled_telemetry: Option<CompiledCoordinatorTelemetry>,
    wasm_bundle: WasmBundle,
    worker_env_secrets: Vec<String>,
    pub(super) spec_yaml: String,
    #[cfg(feature = "protocols")]
    proto_bundle_data: Option<ProtoBundleData>,
    pub(super) run_id: String,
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

pub(super) async fn prepare_spec_run(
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

pub(super) async fn init_coordinator_state(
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

//! Runtime initialization and scenario compilation for [`ScenarioRunner`](super::ScenarioRunner).

use std::collections::{BTreeMap, HashMap};
use std::sync::atomic::{AtomicBool, AtomicU64};
use std::sync::{Arc, Mutex};

use arc_swap::ArcSwap;
use serde_json::Value;
use tokio::sync::watch;

#[cfg(any(feature = "protocols", feature = "http3"))]
use crate::config::SpecKind;
use crate::config::{ConfigError, RetryConfig, Spec};
#[cfg(feature = "protocols")]
use crate::engine::lifecycle::CompiledStepKind;
use crate::engine::lifecycle::{CompiledStep, ShutdownSignal, new_shared_vars};
use crate::engine::pacer::PacerControl;
use crate::engine::retry::{BackoffStrategy as EngineBackoff, RetryPolicy};
use crate::feeders::{Feeder, FeederError};
use crate::metrics::error_ring::ErrorRingBuffer;
use crate::metrics::histogram::{HistogramAggregator, new_u64_aggregate};
#[cfg(feature = "http3")]
use crate::protocols::H3Client;
#[cfg(any(feature = "protocols", feature = "http3"))]
use crate::protocols::ProtocolConnector;
#[cfg(feature = "protocols")]
use crate::protocols::{
    load_descriptor_pool_from_bytes, load_descriptor_pool_from_proto_files,
    read_descriptor_set_file, resolve_method_in_pool,
};
use crate::safety::{
    EffectivePolicy, Redactor, SsrfPolicy, is_sensitive_field_name, is_sensitive_header_name,
    ssrf_policy_from_effective,
};
use crate::transport::{ShutdownController, TransportConfig, TransportPool};

use super::hooks::{
    HookCompileCtx, compile_step_hooks, hooks_sandbox_check, min_option_u64, spec_has_rhai_hooks,
};
use super::runtime::{CookieJarPool, LiveRunClock, RunnerRuntime, ScenarioMetricsRuntime};
#[cfg(feature = "protocols")]
use super::runtime::{GrpcClientPool, GrpcRuntimeState, GrpcTarget, WsClientPool, WsRuntimeState};
use super::telemetry::compile_telemetry_runtime;
use super::types::{
    AbortOnTracker, CompiledScenario, CompiledScenarioStep, RunnerError, RunnerOptions, ThinkTime,
    WeightedSelector,
};

#[cfg(any(feature = "protocols", feature = "http3"))]
struct ProtocolClients {
    #[cfg(feature = "protocols")]
    protocol_connector: Arc<ProtocolConnector>,
    target_connectors: HashMap<String, Arc<ProtocolConnector>>,
    #[cfg(feature = "http3")]
    h3: Option<Arc<H3Client>>,
    #[cfg(feature = "http3")]
    h3_targets: HashMap<String, Arc<H3Client>>,
    #[cfg(feature = "protocols")]
    grpc: Option<GrpcRuntimeState>,
    #[cfg(feature = "protocols")]
    ws: Option<WsRuntimeState>,
}

/// Open all configured feeders (or shards) for [`ScenarioRunner::new_with_options`].
pub(super) async fn open_spec_feeders(
    spec: &Spec,
    effective_policy: &EffectivePolicy,
    ssrf_policy: Option<&SsrfPolicy>,
    redactor: &Redactor,
    transport_config: &TransportConfig,
    dns: &crate::transport::SharedDnsResolver,
    options: &RunnerOptions,
) -> Result<Vec<(String, Arc<Feeder>)>, RunnerError> {
    let feeder_ssrf = ssrf_policy
        .cloned()
        .unwrap_or_else(|| ssrf_policy_from_effective(effective_policy));
    if let Some(unknown) = options
        .feeder_shards
        .keys()
        .find(|name| !spec.feeders.contains_key(*name))
    {
        return Err(FeederError::InvalidConfig(format!(
            "feeder shard names unknown feeder '{unknown}'"
        ))
        .into());
    }
    let mut feeders = Vec::with_capacity(spec.feeders.len());
    for (name, cfg) in &spec.feeders {
        let opts = crate::feeders::FeederOptions {
            ssrf_policy: Some(feeder_ssrf.clone()),
            object_store_auth: crate::feeders::ObjectStoreAuthOptions {
                secret_files: options
                    .feeder_secret_files
                    .clone()
                    .unwrap_or_else(|| options.secret_files.clone()),
                redactor: Some(redactor.clone()),
                dns: Some(dns.clone()),
                aws: crate::transport::AwsCredentialProviderOptions {
                    env: options
                        .aws_env
                        .clone()
                        .unwrap_or_else(crate::transport::aws_credentials::process_env),
                    ..Default::default()
                },
                custom_ca_pem: transport_config.tls.custom_ca_pem.clone(),
            },
            ..crate::feeders::FeederOptions::default()
        };
        let feeder = match options.feeder_shards.get(name) {
            Some(shard) => Feeder::open_shard(name.clone(), cfg.clone(), *shard, opts).await?,
            None => Feeder::open_with_options(name.clone(), cfg.clone(), opts).await?,
        };
        feeders.push((name.clone(), Arc::new(feeder)));
    }
    Ok(feeders)
}

/// Build the shared [`RunnerRuntime`] for [`ScenarioRunner::new_with_feeders_and_options`].
#[allow(clippy::too_many_arguments)]
pub(super) async fn build_runner_runtime(
    spec: &Spec,
    effective_policy: &EffectivePolicy,
    ssrf_policy: Option<SsrfPolicy>,
    redactor: Redactor,
    transport_config: TransportConfig,
    dns: crate::transport::SharedDnsResolver,
    error_ring_capacity: usize,
    feeders: Vec<(String, Arc<Feeder>)>,
    #[cfg_attr(not(any(feature = "protocols", feature = "http3")), allow(unused_mut))]
    mut options: RunnerOptions,
) -> Result<Arc<RunnerRuntime>, RunnerError> {
    crate::config::check_spec_features(spec)?;

    let has_rhai_hooks = spec_has_rhai_hooks(spec);
    let has_wasm_hooks = crate::config::spec_has_wasm_hooks(spec);
    let allow_scripting = options.allow_scripting;
    let allow_wasm = options.allow_wasm;

    validate_hook_limits(effective_policy, &options)?;
    hooks_sandbox_check(has_rhai_hooks, allow_scripting, has_wasm_hooks, allow_wasm)?;
    if let Some(hooks) = &spec.hooks {
        crate::config::validate_hooks(hooks, "/hooks")?;
    }

    let runtime_ssrf_policy =
        Some(ssrf_policy.unwrap_or_else(|| ssrf_policy_from_effective(effective_policy)));
    // Fail before dialing anything when a target or full-URL step path is outside policy;
    // every dial is still re-checked after DNS by the transport pool and `ProtocolConnector`.
    if let Some(policy) = &runtime_ssrf_policy {
        crate::config::validate_step_targets(spec, policy)?;
    }
    register_spec_sensitive_headers(spec, &redactor);

    #[cfg(feature = "llm")]
    let llm_cost_plan = crate::safety::plan_llm_costs(spec, effective_policy)?;
    #[cfg(feature = "llm")]
    let has_llm_steps = !llm_cost_plan.is_empty();
    #[cfg(feature = "llm")]
    let cost_ledger = options.cost_ledger.clone().unwrap_or_else(|| {
        Arc::new(crate::safety::CostLedger::new(
            effective_policy.max_estimated_cost_usd,
        ))
    });

    let compiled_scenarios = compile_scenarios(
        spec,
        effective_policy,
        &options,
        &redactor,
        #[cfg(feature = "llm")]
        &llm_cost_plan,
    )?;
    let selector = WeightedSelector::from_scenarios(&compiled_scenarios)?;

    #[cfg(any(feature = "protocols", feature = "http3"))]
    let protocols = init_protocol_clients(
        spec,
        effective_policy,
        runtime_ssrf_policy.as_ref(),
        &redactor,
        &transport_config,
        &dns,
        &compiled_scenarios,
        &mut options,
    )?;

    let workload_shutdown = ShutdownController::new();
    let teardown_shutdown = ShutdownController::new();
    let shutdown_signal = ShutdownSignal::new(workload_shutdown.clone(), teardown_shutdown.clone());

    let telemetry = compile_telemetry_runtime(
        spec,
        effective_policy,
        &options,
        &redactor,
        &dns,
        &transport_config.tls,
    )?;

    // Worker-side transport auth (`auth.aws_sigv4` signing, `auth.mtls_client_rotation`),
    // built before `dns` / `transport_config` move into the teardown pool.
    let transport_auth = crate::transport::build_transport_auth(
        spec.auth.as_ref(),
        &options.secret_files,
        runtime_ssrf_policy.as_ref(),
        crate::transport::TransportAuthOptions {
            aws: crate::transport::AwsCredentialProviderOptions {
                env: options
                    .aws_env
                    .clone()
                    .unwrap_or_else(crate::transport::aws_credentials::process_env),
                redactor: Some(redactor.clone()),
                dns: Some(dns.clone()),
                transport: transport_config.clone(),
                ..Default::default()
            },
            disable_cert_watcher: options.disable_cert_watcher
                || options.preloaded_client_cert_pem.is_some(),
            preloaded_client_cert_pem: options.preloaded_client_cert_pem.clone(),
        },
    )
    .await?;

    let mut pool = TransportPool::new(transport_config.clone(), dns.clone(), workload_shutdown)?;
    let mut teardown_pool = TransportPool::new(transport_config, dns, teardown_shutdown)?;
    if let Some(policy) = runtime_ssrf_policy.clone() {
        pool = pool.with_ssrf_policy(policy.clone());
        teardown_pool = teardown_pool.with_ssrf_policy(policy);
    }
    pool = transport_auth.apply(pool)?;
    teardown_pool = transport_auth.apply(teardown_pool)?;

    let abort_on = effective_policy
        .abort_on
        .as_ref()
        .map(AbortOnTracker::new)
        .transpose()?;

    let (service_hist, co_hist, dispatch_lag_hist, histogram_aggregator, scenario_metrics) =
        init_metrics_state(compiled_scenarios.len())?;

    let max_grpc_connections = options.max_grpc_connections;
    let max_ws_connections = options.max_ws_connections;
    let graceful_stop = spec.timeouts.graceful_stop_duration()?;
    let shared_vars = options
        .shared_vars
        .unwrap_or_else(|| new_shared_vars(BTreeMap::new()));
    let secret_files = options.secret_files.clone();

    #[cfg(feature = "llm")]
    check_prompt_dataset_columns(spec, &feeders)?;

    let (stream_feeders, feeders): (Vec<_>, Vec<_>) = feeders.into_iter().partition(|(name, _)| {
        spec.scenarios
            .iter()
            .flat_map(|sc| &sc.steps)
            .any(|st| st.grpc.as_ref().and_then(|g| g.stream_feeder.as_ref()) == Some(name))
    });
    let stream_feeders: HashMap<String, Arc<Feeder>> = stream_feeders.into_iter().collect();

    Ok(Arc::new(RunnerRuntime {
        target_base: spec.target.clone(),
        scenarios: compiled_scenarios,
        scenario_metrics,
        selector,
        pool: Arc::new(pool),
        teardown_pool: Arc::new(teardown_pool),
        #[cfg(feature = "protocols")]
        protocol_connector: protocols.protocol_connector,
        #[cfg(any(feature = "protocols", feature = "http3"))]
        target_connectors: protocols.target_connectors,
        #[cfg(feature = "http3")]
        h3: protocols.h3,
        #[cfg(feature = "http3")]
        h3_targets: protocols.h3_targets,
        #[cfg(feature = "protocols")]
        grpc: protocols.grpc,
        #[cfg(feature = "protocols")]
        ws: protocols.ws,
        ssrf_policy: runtime_ssrf_policy,
        redactor,
        shared_vars,
        secret_files,
        cookies: CookieJarPool::default(),
        feeders,
        stream_feeders,
        limiter: ArcSwap::from_pointee(effective_policy.limiter()),
        policy_throttled_total: AtomicU64::new(0),
        abort_on,
        shutdown_signal,
        error_ring: ErrorRingBuffer::new(error_ring_capacity),
        http_reqs_total: AtomicU64::new(0),
        http_req_failed: AtomicU64::new(0),
        retries_total: AtomicU64::new(0),
        check_failures_total: AtomicU64::new(0),
        extract_failures_total: AtomicU64::new(0),
        completed_iterations: AtomicU64::new(0),
        status_1xx: AtomicU64::new(0),
        status_2xx: AtomicU64::new(0),
        status_3xx: AtomicU64::new(0),
        status_4xx: AtomicU64::new(0),
        status_5xx: AtomicU64::new(0),
        status_transport_error: AtomicU64::new(0),
        feeder_exhausted_error: AtomicBool::new(false),
        service_hist: Mutex::new(service_hist),
        co_hist: Mutex::new(co_hist),
        dispatch_lag_hist: Mutex::new(dispatch_lag_hist),
        histogram_aggregator: Mutex::new(histogram_aggregator),
        active_vus: AtomicU64::new(0),
        protocol_in_flight: AtomicU64::new(0),
        telemetry_export_errors_total: AtomicU64::new(0),
        #[cfg(feature = "llm")]
        llm_stats: crate::engine::llm_exec::LlmRunStats::default(),
        #[cfg(feature = "llm")]
        agentic_stats: crate::engine::agentic::AgenticRunStats::default(),
        #[cfg(feature = "llm")]
        cost_ledger,
        #[cfg(feature = "llm")]
        has_llm_steps,
        telemetry,
        allow_scripting: AtomicBool::new(allow_scripting),
        allow_wasm: AtomicBool::new(allow_wasm),
        transport_auth,
        has_rhai_hooks,
        has_wasm_hooks,
        max_grpc_connections,
        max_ws_connections,
        graceful_stop,
        pacer_control: watch::Sender::new(PacerControl::default()),
        live_clock: Mutex::new(LiveRunClock::default()),
    }))
}

fn validate_hook_limits(
    effective_policy: &EffectivePolicy,
    options: &RunnerOptions,
) -> Result<(), RunnerError> {
    if effective_policy.max_hook_operations == Some(0) {
        return Err(RunnerError::Config(ConfigError::SemanticValidation {
            instance_path: "/safety/max_hook_operations".to_string(),
            message: "max_hook_operations must be greater than 0".to_string(),
        }));
    }
    if options.max_hook_operations == Some(0) {
        return Err(RunnerError::Config(ConfigError::SemanticValidation {
            instance_path: "/safety/max_hook_operations".to_string(),
            message: "max_hook_operations must be greater than 0".to_string(),
        }));
    }
    Ok(())
}

fn compile_scenarios(
    spec: &Spec,
    effective_policy: &EffectivePolicy,
    options: &RunnerOptions,
    redactor: &Redactor,
    #[cfg(feature = "llm")] llm_cost_plan: &BTreeMap<(usize, usize), crate::safety::LlmCostRule>,
) -> Result<Vec<CompiledScenario>, RunnerError> {
    let mut hook_cache = HookCompileCtx::new_for_runner(redactor, options);
    let policy_hook_cap = min_option_u64(
        effective_policy.max_hook_operations,
        options.max_hook_operations,
    );

    let mut compiled_scenarios = Vec::with_capacity(spec.scenarios.len());
    for (sc_idx, sc) in spec.scenarios.iter().enumerate() {
        let mut step_index_by_name = HashMap::with_capacity(sc.steps.len());
        for (st_idx, st) in sc.steps.iter().enumerate() {
            if let Some(name) = st.name.as_deref().map(str::trim).filter(|s| !s.is_empty()) {
                step_index_by_name.entry(name.to_string()).or_insert(st_idx);
            }
        }

        let mut steps = Vec::with_capacity(sc.steps.len());
        for (st_idx, st) in sc.steps.iter().enumerate() {
            let path = format!("/scenarios/{sc_idx}/steps/{st_idx}");
            if let Some(hooks) = &st.hooks {
                crate::config::validate_hooks(hooks, &format!("{path}/hooks"))?;
            }
            let mut compiled = CompiledStep::compile_for_kind(spec.kind, st, st_idx, &path)?;
            #[cfg(feature = "llm")]
            if let Some(rule) = llm_cost_plan.get(&(sc_idx, st_idx))
                && let Some(llm) = compiled.llm_spec_mut()
            {
                llm.set_cost_rule(rule.clone());
            }
            if spec.kind == crate::config::SpecKind::Mixed {
                compiled.target =
                    Some(st.effective_target(spec.kind, compiled.protocol, &spec.target));
            }
            let think_time = st
                .think_time
                .as_deref()
                .map(|raw| ThinkTime::parse(raw, &format!("{path}/think_time")))
                .transpose()?;

            let hooks = compile_step_hooks(
                spec.hooks.as_ref(),
                st.hooks.as_ref(),
                policy_hook_cap,
                &path,
                &sc.name,
                &step_index_by_name,
                &mut hook_cache,
            )?;

            steps.push(CompiledScenarioStep {
                compiled,
                think_time,
                hooks,
            });
        }
        compiled_scenarios.push(CompiledScenario {
            name: sc.name.clone(),
            weight: sc.weight.unwrap_or(1),
            on_extract_failure: sc.on_extract_failure,
            retry_policy: sc.retry_on.as_ref().map(to_retry_policy),
            steps,
            step_index_by_name,
        });
    }
    Ok(compiled_scenarios)
}

#[cfg(any(feature = "protocols", feature = "http3"))]
#[allow(clippy::too_many_arguments)]
fn init_protocol_clients(
    spec: &Spec,
    effective_policy: &EffectivePolicy,
    runtime_ssrf_policy: Option<&SsrfPolicy>,
    redactor: &Redactor,
    transport_config: &TransportConfig,
    dns: &crate::transport::SharedDnsResolver,
    compiled_scenarios: &[CompiledScenario],
    options: &mut RunnerOptions,
) -> Result<ProtocolClients, RunnerError> {
    let new_connector = {
        let connector_ssrf = runtime_ssrf_policy
            .cloned()
            .unwrap_or_else(|| ssrf_policy_from_effective(effective_policy));
        let dns = Arc::clone(dns);
        let timeouts = transport_config.timeouts;
        let tls = transport_config.tls.clone();
        move || {
            ProtocolConnector::with_ssrf_policy(
                Arc::clone(&dns),
                connector_ssrf.clone(),
                timeouts,
                &tls,
            )
            .map(Arc::new)
        }
    };
    let protocol_connector = new_connector()?;
    let mut target_connectors = HashMap::new();
    if spec.kind == SpecKind::Mixed {
        for step in compiled_scenarios.iter().flat_map(|sc| &sc.steps) {
            let compiled = &step.compiled;
            if matches!(
                compiled.protocol,
                SpecKind::Grpc | SpecKind::Ws | SpecKind::Sse | SpecKind::Http3
            ) {
                let key = compiled.target_base(&spec.target);
                if !target_connectors.contains_key(key) {
                    target_connectors.insert(key.to_string(), new_connector()?);
                }
            }
        }
    }

    #[cfg(feature = "http3")]
    let (h3, h3_targets) = init_h3_clients(
        spec,
        compiled_scenarios,
        &protocol_connector,
        &target_connectors,
    )?;
    #[cfg(all(feature = "http3", not(feature = "protocols")))]
    let _ = (&protocol_connector, redactor, options);

    #[cfg(feature = "protocols")]
    let per_target_cap = {
        let mut pooled_targets: Vec<&str> = compiled_scenarios
            .iter()
            .flat_map(|sc| &sc.steps)
            .filter(|st| matches!(st.compiled.protocol, SpecKind::Grpc | SpecKind::Ws))
            .map(|st| st.compiled.target_base(&spec.target))
            .collect();
        pooled_targets.sort_unstable();
        pooled_targets.dedup();
        let targets = pooled_targets.len().max(1);
        move |cap: usize| if cap == 0 { 0 } else { (cap / targets).max(1) }
    };

    #[cfg(feature = "llm")]
    init_llm_grpc_tool_descriptors(spec, compiled_scenarios, options)?;

    #[cfg(feature = "protocols")]
    let grpc = init_grpc_state(spec, compiled_scenarios, redactor, options, &per_target_cap)?;

    #[cfg(feature = "protocols")]
    let ws = if crate::config::spec_requires_ws(spec) && options.max_ws_connections.is_some() {
        Some(WsRuntimeState {
            max_connections: options.max_ws_connections.map(per_target_cap),
            clients: WsClientPool::default(),
        })
    } else {
        None
    };

    Ok(ProtocolClients {
        #[cfg(feature = "protocols")]
        protocol_connector,
        target_connectors,
        #[cfg(feature = "http3")]
        h3,
        #[cfg(feature = "http3")]
        h3_targets,
        #[cfg(feature = "protocols")]
        grpc,
        #[cfg(feature = "protocols")]
        ws,
    })
}

#[cfg(feature = "http3")]
type H3ClientSet = (Option<Arc<H3Client>>, HashMap<String, Arc<H3Client>>);

#[cfg(feature = "http3")]
fn init_h3_clients(
    spec: &Spec,
    compiled_scenarios: &[CompiledScenario],
    protocol_connector: &Arc<ProtocolConnector>,
    target_connectors: &HashMap<String, Arc<ProtocolConnector>>,
) -> Result<H3ClientSet, RunnerError> {
    let has_h3 = compiled_scenarios
        .iter()
        .flat_map(|sc| &sc.steps)
        .any(|st| st.compiled.protocol == SpecKind::Http3);
    if !has_h3 {
        return Ok((None, HashMap::new()));
    }
    if spec.kind == SpecKind::Mixed {
        let mut map = HashMap::new();
        for step in compiled_scenarios.iter().flat_map(|sc| &sc.steps) {
            if step.compiled.protocol == SpecKind::Http3 {
                let key = step.compiled.target_base(&spec.target);
                if !map.contains_key(key) {
                    let conn = target_connectors.get(key).unwrap_or(protocol_connector);
                    map.insert(key.to_string(), Arc::new(H3Client::new(Arc::clone(conn))?));
                }
            }
        }
        Ok((None, map))
    } else {
        Ok((
            Some(Arc::new(H3Client::new(Arc::clone(protocol_connector))?)),
            HashMap::new(),
        ))
    }
}

#[cfg(feature = "llm")]
fn init_llm_grpc_tool_descriptors(
    spec: &Spec,
    compiled_scenarios: &[CompiledScenario],
    options: &RunnerOptions,
) -> Result<(), RunnerError> {
    let tool_sets: Vec<&crate::engine::tool_dispatch::CompiledToolHandlers> = compiled_scenarios
        .iter()
        .flat_map(|sc| &sc.steps)
        .filter_map(|st| st.compiled.tool_handlers())
        .filter(|h| h.has_grpc())
        .collect();
    if tool_sets.is_empty() {
        return Ok(());
    }
    let Some(grpc_cfg) = &spec.grpc else {
        return Err(RunnerError::Config(ConfigError::SemanticValidation {
            instance_path: "/grpc".to_string(),
            message: "gRPC tool handlers require top-level 'grpc' configuration".to_string(),
        }));
    };
    let pool = load_grpc_descriptor_pool(grpc_cfg, options.grpc_descriptor_pool.clone())?;
    for set in tool_sets {
        set.install_grpc_descriptors(pool.as_ref(), grpc_cfg.reflection)?;
    }
    Ok(())
}

#[cfg(feature = "protocols")]
fn load_grpc_descriptor_pool(
    grpc_cfg: &crate::config::GrpcSpecConfig,
    preloaded: Option<prost_reflect::DescriptorPool>,
) -> Result<Option<prost_reflect::DescriptorPool>, RunnerError> {
    if let Some(pool) = preloaded {
        Ok(Some(pool))
    } else if let Some(desc_path) = grpc_cfg.descriptor_set.as_deref() {
        let bytes = read_descriptor_set_file(desc_path).map_err(|e| {
            RunnerError::Config(ConfigError::SemanticValidation {
                instance_path: "/grpc/descriptor_set".to_string(),
                message: format!("failed to read descriptor_set '{desc_path}': {e}"),
            })
        })?;
        Ok(Some(load_descriptor_pool_from_bytes(&bytes)?))
    } else if !grpc_cfg.proto_files.is_empty() {
        Ok(Some(load_descriptor_pool_from_proto_files(
            &grpc_cfg.proto_files,
            &grpc_cfg.include_paths,
        )?))
    } else {
        Ok(None)
    }
}

#[cfg(feature = "protocols")]
fn init_grpc_state(
    spec: &Spec,
    compiled_scenarios: &[CompiledScenario],
    redactor: &Redactor,
    options: &mut RunnerOptions,
    per_target_cap: &impl Fn(usize) -> usize,
) -> Result<Option<GrpcRuntimeState>, RunnerError> {
    if !crate::config::spec_requires_grpc(spec) {
        return Ok(None);
    }
    let Some(grpc_cfg) = &spec.grpc else {
        return Err(RunnerError::Config(ConfigError::SemanticValidation {
            instance_path: "/grpc".to_string(),
            message: "gRPC steps require top-level 'grpc' configuration".to_string(),
        }));
    };
    let local_pool = load_grpc_descriptor_pool(grpc_cfg, options.grpc_descriptor_pool.take())?;
    if let Some(pool) = &local_pool {
        for st in compiled_scenarios.iter().flat_map(|sc| &sc.steps) {
            if let CompiledStepKind::Grpc { method, .. } = &st.compiled.kind {
                resolve_method_in_pool(pool, method)?;
            }
        }
    } else if !grpc_cfg.reflection {
        return Err(RunnerError::Config(ConfigError::SemanticValidation {
            instance_path: "/grpc".to_string(),
            message: "grpc configuration must specify 'proto_files', 'descriptor_set', or 'reflection: true'".to_string(),
        }));
    }

    let mut targets = BTreeMap::new();
    for st in compiled_scenarios.iter().flat_map(|sc| &sc.steps) {
        if st.compiled.protocol != SpecKind::Grpc {
            continue;
        }
        let base = st.compiled.target_base(&spec.target);
        if targets.contains_key(base) {
            continue;
        }
        let uri: http::Uri = base.parse().map_err(|e| {
            RunnerError::Config(ConfigError::SemanticValidation {
                instance_path: "/target".to_string(),
                message: format!(
                    "invalid gRPC target URI '{}': {e}",
                    redactor.scrub_url(base)
                ),
            })
        })?;
        targets.insert(
            base.to_string(),
            GrpcTarget {
                uri,
                descriptor_pool: match &local_pool {
                    Some(pool) => tokio::sync::OnceCell::new_with(Some(pool.clone())),
                    None => tokio::sync::OnceCell::new(),
                },
            },
        );
    }

    Ok(Some(GrpcRuntimeState {
        targets,
        reflection_enabled: grpc_cfg.reflection,
        max_connections: options.max_grpc_connections.map(per_target_cap),
        clients: GrpcClientPool::default(),
    }))
}

type MetricsStateTuple = (
    hdrhistogram::Histogram<u64>,
    hdrhistogram::Histogram<u64>,
    hdrhistogram::Histogram<u64>,
    HistogramAggregator,
    Vec<ScenarioMetricsRuntime>,
);

fn init_metrics_state(scenario_count: usize) -> Result<MetricsStateTuple, RunnerError> {
    let service_hist = new_u64_aggregate().map_err(|e| RunnerError::Histogram(e.to_string()))?;
    let co_hist = new_u64_aggregate().map_err(|e| RunnerError::Histogram(e.to_string()))?;
    let dispatch_lag_hist =
        new_u64_aggregate().map_err(|e| RunnerError::Histogram(e.to_string()))?;
    let histogram_aggregator =
        HistogramAggregator::new().map_err(|e| RunnerError::Histogram(e.to_string()))?;
    let mut scenario_metrics = Vec::with_capacity(scenario_count);
    for _ in 0..scenario_count {
        scenario_metrics.push(ScenarioMetricsRuntime {
            http_reqs_total: AtomicU64::new(0),
            http_req_failed: AtomicU64::new(0),
            service_hist: Mutex::new(
                new_u64_aggregate().map_err(|e| RunnerError::Histogram(e.to_string()))?,
            ),
            co_hist: Mutex::new(
                new_u64_aggregate().map_err(|e| RunnerError::Histogram(e.to_string()))?,
            ),
        });
    }
    Ok((
        service_hist,
        co_hist,
        dispatch_lag_hist,
        histogram_aggregator,
        scenario_metrics,
    ))
}

/// Fail before any load when an `sse.llm.prompt_dataset` feeder is missing, or is a CSV feeder
/// whose header row lacks `prompt_column` (JSONL / NDJSON rows are checked per iteration).
#[cfg(feature = "llm")]
fn check_prompt_dataset_columns(
    spec: &Spec,
    feeders: &[(String, Arc<Feeder>)],
) -> Result<(), RunnerError> {
    for (sc_idx, sc) in spec.scenarios.iter().enumerate() {
        for (st_idx, st) in sc.steps.iter().enumerate() {
            let Some(req) = st.sse.as_ref().and_then(|s| s.llm.as_ref()) else {
                continue;
            };
            let Some(dataset) = req.prompt_dataset.as_deref() else {
                continue;
            };
            let path = format!("/scenarios/{sc_idx}/steps/{st_idx}/sse/llm");
            let Some((_, feeder)) = feeders.iter().find(|(name, _)| name == dataset) else {
                return Err(RunnerError::Config(ConfigError::SemanticValidation {
                    instance_path: format!("{path}/prompt_dataset"),
                    message: format!(
                        "sse.llm.prompt_dataset '{dataset}' does not name an opened feeder"
                    ),
                }));
            };
            let column = req.prompt_column();
            if !feeder.headers().is_empty() && !feeder.headers().iter().any(|h| h == column) {
                return Err(RunnerError::Config(ConfigError::SemanticValidation {
                    instance_path: format!("{path}/prompt_column"),
                    message: format!(
                        "feeder '{dataset}' has no column '{column}' (columns: {})",
                        feeder.headers().join(", ")
                    ),
                }));
            }
        }
    }
    Ok(())
}

/// Replace string leaves containing `{{` with `Null` so static pre-run `redactor` tainting
/// skips runtime template placeholders while still registering literal sibling secrets.
fn strip_template_leaves(value: &Value) -> Value {
    match value {
        Value::String(s) if s.contains("{{") => Value::Null,
        Value::Array(items) => Value::Array(items.iter().map(strip_template_leaves).collect()),
        Value::Object(map) => Value::Object(
            map.iter()
                .map(|(k, v)| (k.clone(), strip_template_leaves(v)))
                .collect(),
        ),
        other => other.clone(),
    }
}

pub(super) fn register_step_sensitive_headers(
    step: &crate::config::StepConfig,
    redactor: &Redactor,
) {
    for (k, v) in &step.headers {
        if (is_sensitive_header_name(k) || is_sensitive_field_name(k)) && !v.contains("{{") {
            redactor.add_header_secret(v);
        }
    }
    if let Some(grpc) = &step.grpc {
        for (k, v) in &grpc.metadata {
            if (is_sensitive_header_name(k) || is_sensitive_field_name(k)) && !v.contains("{{") {
                redactor.add_header_secret(v);
            }
        }
    }
    if let Some(ws) = &step.ws {
        if let Some(init) = &ws.connection_init {
            let static_only = strip_template_leaves(init);
            redactor.taint_and_scrub_auth_json(&static_only);
        }
        for (k, v) in &ws.headers {
            if (is_sensitive_header_name(k) || is_sensitive_field_name(k)) && !v.contains("{{") {
                redactor.add_header_secret(v);
            }
        }
    }
    if let Some(sse) = &step.sse {
        for (k, v) in &sse.headers {
            if (is_sensitive_header_name(k) || is_sensitive_field_name(k)) && !v.contains("{{") {
                redactor.add_header_secret(v);
            }
        }
        // Review round 2, finding 3: credentials of `agentic_loop` tool servers. A tool server
        // that echoes its credential puts it into the tool result, the conversation, the next
        // LLM request body and the error ring.
        if let Some(agentic) = &sse.agentic_loop {
            for handler in agentic.tool_handlers.values() {
                let http = handler.http.iter().flat_map(|h| &h.headers);
                let grpc = handler.grpc.iter().flat_map(|g| &g.metadata);
                let mcp = handler.mcp.iter().flat_map(|m| &m.headers);
                for (k, v) in http.chain(grpc).chain(mcp) {
                    if (is_sensitive_header_name(k) || is_sensitive_field_name(k))
                        && !v.contains("{{")
                    {
                        redactor.add_header_secret(v);
                    }
                }
            }
        }
    }
}

pub(super) fn register_spec_sensitive_headers(spec: &Spec, redactor: &Redactor) {
    for step in &spec.setup {
        register_step_sensitive_headers(step, redactor);
    }
    for step in &spec.teardown {
        register_step_sensitive_headers(step, redactor);
    }
    if let Some(step) = spec.auth.as_ref().and_then(|a| a.step.as_ref()) {
        register_step_sensitive_headers(step, redactor);
    }
    for sc in &spec.scenarios {
        for step in &sc.steps {
            register_step_sensitive_headers(step, redactor);
        }
    }
}

pub(super) fn to_retry_policy(cfg: &RetryConfig) -> RetryPolicy {
    let backoff = match cfg.backoff {
        crate::config::BackoffStrategy::Exponential => EngineBackoff::Exponential,
        crate::config::BackoffStrategy::Fixed => EngineBackoff::Fixed,
    };
    RetryPolicy::new(
        cfg.statuses.clone(),
        cfg.max_retries.unwrap_or(0) as u32,
        backoff,
    )
}

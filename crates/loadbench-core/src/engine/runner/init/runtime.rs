//! Feeder opening, scenario compilation, metrics state setup, and [`RunnerRuntime`](super::super::runtime::RunnerRuntime) construction.

use std::collections::{BTreeMap, HashMap};
use std::sync::atomic::{AtomicBool, AtomicU64};
use std::sync::{Arc, Mutex};

use arc_swap::ArcSwap;
use tokio::sync::watch;

use crate::config::{ConfigError, RetryConfig, Spec};
use crate::engine::lifecycle::{CompiledStep, ShutdownSignal, new_shared_vars};
use crate::engine::pacer::PacerControl;
use crate::engine::retry::{BackoffStrategy as EngineBackoff, RetryPolicy};
use crate::feeders::{Feeder, FeederError};
use crate::metrics::error_ring::ErrorRingBuffer;
use crate::metrics::histogram::{HistogramAggregator, new_u64_aggregate};
use crate::safety::{EffectivePolicy, Redactor, SsrfPolicy, ssrf_policy_from_effective};
use crate::transport::{ShutdownController, TransportConfig, TransportPool};

use super::super::hooks::{
    HookCompileCtx, compile_step_hooks, hooks_sandbox_check, min_option_u64, spec_has_rhai_hooks,
};
use super::super::runtime::{CookieJarPool, LiveRunClock, RunnerRuntime, ScenarioMetricsRuntime};
use super::super::telemetry::compile_telemetry_runtime;
use super::super::types::{
    AbortOnTracker, CompiledScenario, CompiledScenarioStep, RunnerError, RunnerOptions, ThinkTime,
    WeightedSelector,
};
use super::headers::register_spec_sensitive_headers;
#[cfg(any(feature = "protocols", feature = "http3"))]
use super::protocols::init_protocol_clients;

/// Open all configured feeders (or shards) for
/// [`ScenarioRunner::new_with_options`](super::super::ScenarioRunner::new_with_options).
pub(in crate::engine::runner) async fn open_spec_feeders(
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
    if let Some(preloaded_map) = &options.preloaded_feeder_bytes
        && let Some(invalid_key) = preloaded_map
            .keys()
            .find(|name| match spec.feeders.get(*name) {
                None => true,
                Some(cfg) => crate::feeders::is_remote_uri(&cfg.path),
            })
    {
        return Err(FeederError::InvalidConfig(format!(
            "preloaded feeder bytes entry '{invalid_key}' does not match a local feeder in spec"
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
        let feeder = if options.preloaded_feeder_bytes.is_none()
            && cfg.path == crate::config::WORKER_PRELOADED_FEEDER_BYTES_PATH
        {
            return Err(FeederError::InvalidConfig(format!(
                "local feeder '{name}' requires preloaded feeder bytes"
            ))
            .into());
        } else if !crate::feeders::is_remote_uri(&cfg.path)
            && let Some(preloaded_map) = &options.preloaded_feeder_bytes
        {
            let preloaded = preloaded_map.get(name).cloned().ok_or_else(|| {
                FeederError::InvalidConfig(format!(
                    "missing preloaded feeder bytes for local feeder '{name}'"
                ))
            })?;
            match options.feeder_shards.get(name) {
                Some(shard) => {
                    Feeder::open_shard_bytes(name.clone(), cfg.clone(), preloaded, *shard, opts)
                        .await?
                }
                None => {
                    Feeder::open_bytes_with_options(name.clone(), cfg.clone(), preloaded, opts)
                        .await?
                }
            }
        } else {
            match options.feeder_shards.get(name) {
                Some(shard) => Feeder::open_shard(name.clone(), cfg.clone(), *shard, opts).await?,
                None => Feeder::open_with_options(name.clone(), cfg.clone(), opts).await?,
            }
        };
        feeders.push((name.clone(), Arc::new(feeder)));
    }
    Ok(feeders)
}

/// Build the shared [`RunnerRuntime`] for
/// [`ScenarioRunner::new_with_feeders_and_options`](super::super::ScenarioRunner::new_with_feeders_and_options).
#[allow(clippy::too_many_arguments)]
pub(in crate::engine::runner) async fn build_runner_runtime(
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

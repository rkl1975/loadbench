//! Multi-scenario workload runner: weighted selection, `extract` chaining,
//! `think_time` distributions, per-VU cookie isolation, feeders, retries, and `abort_on`.

use std::collections::{BTreeMap, HashMap};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use arc_swap::ArcSwap;
use hdrhistogram::Histogram;
use http::HeaderMap;
use serde_json::Value;
use tokio::sync::watch;

#[cfg(test)]
use crate::config::ExtractFailurePolicy;
#[cfg(any(feature = "protocols", feature = "http3"))]
use crate::config::SpecKind;
use crate::config::{ConfigError, ExecutorKind, PhaseConfig, RetryConfig, Spec, parse_duration};
use crate::engine::lifecycle::{
    AuthRefresher, CompiledExtractor, CompiledStep, CompiledStepKind, LifecycleError,
    ShutdownSignal, extract_from_response_partial, join_target_and_path, new_shared_vars,
    run_setup, run_teardown, start_auth_refresh,
};
use crate::engine::pacer::{PacerConfig, PacerControl, PhaseSchedule, run_phase_controlled};
use crate::engine::retry::{BackoffStrategy as EngineBackoff, RetryPolicy};
use crate::feeders::{Feeder, FeederError, FeederOutcome};
use crate::metrics::error_ring::{ErrorRingBuffer, RawErrorSample};
use crate::metrics::histogram::{
    HISTOGRAM_MAX_US, HISTOGRAM_MIN_US, HistogramAggregator, new_u64_aggregate,
};
use crate::metrics::{CounterDelta, MetricKey, PhaseStamp, StatusClass};
#[cfg(feature = "http3")]
use crate::protocols::H3Client;
#[cfg(any(feature = "protocols", feature = "http3"))]
use crate::protocols::ProtocolConnector;
#[cfg(feature = "protocols")]
use crate::protocols::{
    DynamicGrpcClient, ProtocolError, load_descriptor_pool_from_bytes,
    load_descriptor_pool_from_proto_files, read_descriptor_set_file, resolve_method_in_pool,
};
use crate::safety::{
    EffectivePolicy, EphemeralTaintGuard, MaxRpsLimiter, Redactor, SsrfPolicy,
    is_sensitive_field_name, is_sensitive_header_name, ssrf_policy_from_effective,
};
use crate::thresholds::{ThresholdExpr, ThresholdMetric, ThresholdValue};
use crate::transport::{ShutdownController, TransportConfig, TransportPool, VuCookieJar};

mod dispatch;
mod hooks;
mod runtime;
mod telemetry;
mod thresholds;
mod types;

#[cfg(test)]
mod tests;

#[cfg(feature = "scripting")]
pub use hooks::validate_spec_rhai_hooks;
#[cfg(feature = "wasm-hooks")]
pub use hooks::validate_spec_wasm_hooks;
pub use thresholds::{
    evaluate_run_thresholds, evaluate_run_thresholds_detailed, evaluate_thresholds_with_stats,
};
pub use types::{
    BreakerMargin, DEFAULT_ABORT_ON_MIN_SAMPLES, DetailedRunSummary, DryRunSummary, ErrorTailEntry,
    LIVE_ERROR_MESSAGE_MAX_CHARS, LIVE_ERROR_TAIL_CAP, LatencyStatsMs, LiveMetricsSnapshot,
    MAX_STEP_JUMPS_PER_ITERATION, RateOverrideOutcome, RunSummary, RunThresholdOutcome,
    RunnerError, RunnerOptions, ScenarioRunStats, SmokeStepTrace, SmokeTrace, StepLatencySnapshot,
    TeardownSummary, ThinkTime,
};

#[cfg(test)]
use dispatch::{
    ExtraSeries, PrimaryLatencies, StepAccountingCtx, StepAccountingState, StepCheckResult,
    StepOutcome, StepPostOutcome, StepSuccessOutcome, account_step_outcome,
};
use hooks::{
    HookCompileCtx, compile_step_hooks, hooks_sandbox_check, min_option_u64, spec_has_rhai_hooks,
};
#[cfg(feature = "protocols")]
use runtime::{
    CachedGrpcClient, GrpcClientPool, GrpcRuntimeState, GrpcTarget, WsClientPool, WsRuntimeState,
};
use runtime::{
    CookieJarPool, LiveRunClock, RunnerRuntime, ScenarioMetricsRuntime, duration_ms_u64,
};
use telemetry::{compile_telemetry_runtime, start_telemetry_run};
use types::{AbortOnTracker, CompiledScenario, CompiledScenarioStep, WeightedSelector};

/// Per-step live latency accumulator: merged histogram and error-class sample count.
type StepAccumulator = (Option<Histogram<u64>>, u64);

/// End-to-end scenario runner coordinating `setup`, `auth`, `phases`, `teardown`, and metrics.
pub struct ScenarioRunner {
    spec: Spec,
    effective_policy: EffectivePolicy,
    runtime: Arc<RunnerRuntime>,
    sleep_zero_work_phases: bool,
}

impl ScenarioRunner {
    /// Construct a [`ScenarioRunner`] from a validated [`Spec`], [`EffectivePolicy`],
    /// optional [`SsrfPolicy`], [`Redactor`], and [`TransportConfig`].
    pub async fn new(
        spec: Spec,
        effective_policy: EffectivePolicy,
        ssrf_policy: Option<SsrfPolicy>,
        redactor: Redactor,
        transport_config: TransportConfig,
        dns: crate::transport::SharedDnsResolver,
        error_ring_capacity: usize,
    ) -> Result<Self, RunnerError> {
        Self::new_with_options(
            spec,
            effective_policy,
            ssrf_policy,
            redactor,
            transport_config,
            dns,
            error_ring_capacity,
            RunnerOptions::default(),
        )
        .await
    }

    /// Construct a [`ScenarioRunner`] with explicit [`RunnerOptions`], opening configured feeders.
    #[allow(clippy::too_many_arguments)]
    pub async fn new_with_options(
        spec: Spec,
        effective_policy: EffectivePolicy,
        ssrf_policy: Option<SsrfPolicy>,
        redactor: Redactor,
        transport_config: TransportConfig,
        dns: crate::transport::SharedDnsResolver,
        error_ring_capacity: usize,
        options: RunnerOptions,
    ) -> Result<Self, RunnerError> {
        crate::config::check_spec_features(&spec)?;
        hooks_sandbox_check(
            spec_has_rhai_hooks(&spec),
            options.allow_scripting,
            crate::config::spec_has_wasm_hooks(&spec),
            options.allow_wasm,
        )?;

        let feeder_ssrf = ssrf_policy
            .clone()
            .unwrap_or_else(|| ssrf_policy_from_effective(&effective_policy));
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
        Self::new_with_feeders_and_options(
            spec,
            effective_policy,
            ssrf_policy,
            redactor,
            transport_config,
            dns,
            error_ring_capacity,
            feeders,
            options,
        )
        .await
    }

    /// Construct a [`ScenarioRunner`] using pre-opened [`Feeder`] instances (e.g. opened via `cap-std`).
    #[allow(clippy::too_many_arguments)]
    pub async fn new_with_feeders(
        spec: Spec,
        effective_policy: EffectivePolicy,
        ssrf_policy: Option<SsrfPolicy>,
        redactor: Redactor,
        transport_config: TransportConfig,
        dns: crate::transport::SharedDnsResolver,
        error_ring_capacity: usize,
        feeders: Vec<(String, Arc<Feeder>)>,
    ) -> Result<Self, RunnerError> {
        Self::new_with_feeders_and_options(
            spec,
            effective_policy,
            ssrf_policy,
            redactor,
            transport_config,
            dns,
            error_ring_capacity,
            feeders,
            RunnerOptions::default(),
        )
        .await
    }

    /// Construct a [`ScenarioRunner`] using pre-opened [`Feeder`] instances and [`RunnerOptions`]
    /// (e.g. pre-loaded `cap_std` gRPC descriptors for MCP or `ProtoBundle` for cluster workers).
    #[allow(clippy::too_many_arguments)]
    pub async fn new_with_feeders_and_options(
        spec: Spec,
        effective_policy: EffectivePolicy,
        ssrf_policy: Option<SsrfPolicy>,
        redactor: Redactor,
        transport_config: TransportConfig,
        dns: crate::transport::SharedDnsResolver,
        error_ring_capacity: usize,
        feeders: Vec<(String, Arc<Feeder>)>,
        #[allow(unused_mut)] mut options: RunnerOptions,
    ) -> Result<Self, RunnerError> {
        let _ = &options;
        crate::config::check_spec_features(&spec)?;

        let has_rhai_hooks = spec_has_rhai_hooks(&spec);
        let has_wasm_hooks = crate::config::spec_has_wasm_hooks(&spec);
        let allow_scripting = options.allow_scripting;
        let allow_wasm = options.allow_wasm;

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

        hooks_sandbox_check(has_rhai_hooks, allow_scripting, has_wasm_hooks, allow_wasm)?;

        if let Some(hooks) = &spec.hooks {
            crate::config::validate_hooks(hooks, "/hooks")?;
        }

        let runtime_ssrf_policy = Some(
            ssrf_policy
                .clone()
                .unwrap_or_else(|| ssrf_policy_from_effective(&effective_policy)),
        );

        // Fail before dialing anything when a target or full-URL step path is outside policy;
        // every dial is still re-checked after DNS by the transport pool and `ProtocolConnector`.
        if let Some(policy) = &runtime_ssrf_policy {
            crate::config::validate_step_targets(&spec, policy)?;
        }

        register_spec_sensitive_headers(&spec, &redactor);

        let mut hook_cache = HookCompileCtx::new_for_runner(&redactor, &options);
        let policy_hook_cap = min_option_u64(
            effective_policy.max_hook_operations,
            options.max_hook_operations,
        );

        // Pricing / max_tokens pre-flight for every LLM step (exit 3 on unknown non-loopback
        // models or, under an operator policy / MCP sandbox cap, a missing `max_tokens`).
        #[cfg(feature = "llm")]
        let llm_cost_plan = crate::safety::plan_llm_costs(&spec, &effective_policy)?;
        #[cfg(feature = "llm")]
        let has_llm_steps = !llm_cost_plan.is_empty();
        #[cfg(feature = "llm")]
        let cost_ledger = options.cost_ledger.clone().unwrap_or_else(|| {
            Arc::new(crate::safety::CostLedger::new(
                effective_policy.max_estimated_cost_usd,
            ))
        });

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

        let selector = WeightedSelector::from_scenarios(&compiled_scenarios)?;

        #[cfg(any(feature = "protocols", feature = "http3"))]
        let new_connector = {
            let connector_ssrf = runtime_ssrf_policy
                .clone()
                .unwrap_or_else(|| ssrf_policy_from_effective(&effective_policy));
            let dns = Arc::clone(&dns);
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
        #[cfg(any(feature = "protocols", feature = "http3"))]
        let protocol_connector = new_connector()?;
        #[cfg(any(feature = "protocols", feature = "http3"))]
        let target_connectors = {
            let mut connectors = HashMap::new();
            if spec.kind == SpecKind::Mixed {
                for step in compiled_scenarios.iter().flat_map(|sc| &sc.steps) {
                    let compiled = &step.compiled;
                    if matches!(
                        compiled.protocol,
                        SpecKind::Grpc | SpecKind::Ws | SpecKind::Sse | SpecKind::Http3
                    ) {
                        let key = compiled.target_base(&spec.target);
                        if !connectors.contains_key(key) {
                            connectors.insert(key.to_string(), new_connector()?);
                        }
                    }
                }
            }
            connectors
        };

        #[cfg(feature = "http3")]
        let (h3, h3_targets) = {
            let has_h3 = compiled_scenarios
                .iter()
                .flat_map(|sc| &sc.steps)
                .any(|st| st.compiled.protocol == SpecKind::Http3);
            if !has_h3 {
                (None, HashMap::new())
            } else if spec.kind == SpecKind::Mixed {
                let mut map = HashMap::new();
                for step in compiled_scenarios.iter().flat_map(|sc| &sc.steps) {
                    if step.compiled.protocol == SpecKind::Http3 {
                        let key = step.compiled.target_base(&spec.target);
                        if !map.contains_key(key) {
                            let conn = target_connectors.get(key).unwrap_or(&protocol_connector);
                            map.insert(key.to_string(), Arc::new(H3Client::new(Arc::clone(conn))?));
                        }
                    }
                }
                (None, map)
            } else {
                (
                    Some(Arc::new(H3Client::new(Arc::clone(&protocol_connector))?)),
                    HashMap::new(),
                )
            }
        };
        #[cfg(all(feature = "http3", not(feature = "protocols")))]
        let _ = &protocol_connector;

        // `--connections` is a per-worker total: pools are keyed by target, so split it evenly
        // across the distinct gRPC/WS targets (at least one connection each).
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

        // gRPC `agentic_loop` tool handlers reuse the spec-level `grpc` descriptor configuration
        // (D9): load it once, check every tool method exists and is unary, or enable reflection.
        #[cfg(feature = "llm")]
        {
            let tool_sets: Vec<&crate::engine::tool_dispatch::CompiledToolHandlers> =
                compiled_scenarios
                    .iter()
                    .flat_map(|sc| &sc.steps)
                    .filter_map(|st| st.compiled.tool_handlers())
                    .filter(|h| h.has_grpc())
                    .collect();
            if !tool_sets.is_empty() {
                let Some(grpc_cfg) = &spec.grpc else {
                    return Err(RunnerError::Config(ConfigError::SemanticValidation {
                        instance_path: "/grpc".to_string(),
                        message: "gRPC tool handlers require top-level 'grpc' configuration"
                            .to_string(),
                    }));
                };
                let pool = if let Some(preloaded) = options.grpc_descriptor_pool.as_ref() {
                    Some(preloaded.clone())
                } else if let Some(desc_path) = grpc_cfg.descriptor_set.as_deref() {
                    let bytes = read_descriptor_set_file(desc_path).map_err(|e| {
                        RunnerError::Config(ConfigError::SemanticValidation {
                            instance_path: "/grpc/descriptor_set".to_string(),
                            message: format!("failed to read descriptor_set '{desc_path}': {e}"),
                        })
                    })?;
                    Some(load_descriptor_pool_from_bytes(&bytes)?)
                } else if !grpc_cfg.proto_files.is_empty() {
                    Some(load_descriptor_pool_from_proto_files(
                        &grpc_cfg.proto_files,
                        &grpc_cfg.include_paths,
                    )?)
                } else {
                    None
                };
                for set in tool_sets {
                    set.install_grpc_descriptors(pool.as_ref(), grpc_cfg.reflection)?;
                }
            }
        }

        #[cfg(feature = "protocols")]
        let grpc = if crate::config::spec_requires_grpc(&spec) {
            let Some(grpc_cfg) = &spec.grpc else {
                return Err(RunnerError::Config(ConfigError::SemanticValidation {
                    instance_path: "/grpc".to_string(),
                    message: "gRPC steps require top-level 'grpc' configuration".to_string(),
                }));
            };
            let local_pool = if let Some(preloaded) = options.grpc_descriptor_pool.take() {
                Some(preloaded)
            } else if let Some(desc_path) = grpc_cfg.descriptor_set.as_deref() {
                let bytes = read_descriptor_set_file(desc_path).map_err(|e| {
                    RunnerError::Config(ConfigError::SemanticValidation {
                        instance_path: "/grpc/descriptor_set".to_string(),
                        message: format!("failed to read descriptor_set '{desc_path}': {e}"),
                    })
                })?;
                Some(load_descriptor_pool_from_bytes(&bytes)?)
            } else if !grpc_cfg.proto_files.is_empty() {
                Some(load_descriptor_pool_from_proto_files(
                    &grpc_cfg.proto_files,
                    &grpc_cfg.include_paths,
                )?)
            } else {
                None
            };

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

            Some(GrpcRuntimeState {
                targets,
                reflection_enabled: grpc_cfg.reflection,
                max_connections: options.max_grpc_connections.map(per_target_cap),
                clients: GrpcClientPool::default(),
            })
        } else {
            None
        };

        #[cfg(feature = "protocols")]
        let ws = if crate::config::spec_requires_ws(&spec) && options.max_ws_connections.is_some() {
            Some(WsRuntimeState {
                max_connections: options.max_ws_connections.map(per_target_cap),
                clients: WsClientPool::default(),
            })
        } else {
            None
        };

        let workload_shutdown = ShutdownController::new();
        let teardown_shutdown = ShutdownController::new();
        let shutdown_signal =
            ShutdownSignal::new(workload_shutdown.clone(), teardown_shutdown.clone());

        let telemetry = compile_telemetry_runtime(
            &spec,
            &effective_policy,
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

        let mut pool =
            TransportPool::new(transport_config.clone(), dns.clone(), workload_shutdown)?;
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

        let service_hist =
            new_u64_aggregate().map_err(|e| RunnerError::Histogram(e.to_string()))?;
        let co_hist = new_u64_aggregate().map_err(|e| RunnerError::Histogram(e.to_string()))?;
        let histogram_aggregator =
            HistogramAggregator::new().map_err(|e| RunnerError::Histogram(e.to_string()))?;
        let mut scenario_metrics = Vec::with_capacity(compiled_scenarios.len());
        for _ in &compiled_scenarios {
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

        let max_grpc_connections = options.max_grpc_connections;
        let max_ws_connections = options.max_ws_connections;
        let graceful_stop = spec.timeouts.graceful_stop_duration()?;
        let shared_vars = options
            .shared_vars
            .unwrap_or_else(|| new_shared_vars(BTreeMap::new()));
        let secret_files = options.secret_files.clone();

        #[cfg(feature = "llm")]
        check_prompt_dataset_columns(&spec, &feeders)?;

        let (stream_feeders, feeders): (Vec<_>, Vec<_>) =
            feeders.into_iter().partition(|(name, _)| {
                spec.scenarios
                    .iter()
                    .flat_map(|sc| &sc.steps)
                    .any(|st| st.grpc.as_ref().and_then(|g| g.stream_feeder.as_ref()) == Some(name))
            });
        let stream_feeders: HashMap<String, Arc<Feeder>> = stream_feeders.into_iter().collect();

        let runtime = Arc::new(RunnerRuntime {
            target_base: spec.target.clone(),
            scenarios: compiled_scenarios,
            scenario_metrics,
            selector,
            pool: Arc::new(pool),
            teardown_pool: Arc::new(teardown_pool),
            #[cfg(feature = "protocols")]
            protocol_connector,
            #[cfg(any(feature = "protocols", feature = "http3"))]
            target_connectors,
            #[cfg(feature = "http3")]
            h3,
            #[cfg(feature = "http3")]
            h3_targets,
            #[cfg(feature = "protocols")]
            grpc,
            #[cfg(feature = "protocols")]
            ws,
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
            dispatch_lag_hist: Mutex::new(
                new_u64_aggregate().map_err(|e| RunnerError::Histogram(e.to_string()))?,
            ),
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
        });

        let sleep_zero_work_phases = options.sleep_zero_work_phases;
        Ok(Self {
            spec,
            effective_policy,
            runtime,
            sleep_zero_work_phases,
        })
    }

    /// Control whether Rhai scripting hooks are permitted (`true` by default).
    ///
    /// When `false`, specs containing `hooks` fail with
    /// `RunnerError::Scripting(RhaiHookError::McpSandboxRejected)` in `dry_run`,
    /// `run_smoke`, and `run`, while hookless specs continue to succeed.
    #[must_use]
    pub fn with_allow_scripting(self, allow: bool) -> Self {
        self.runtime.allow_scripting.store(allow, Ordering::SeqCst);
        self
    }

    /// Control whether WASM hooks are permitted (`true` by default, independent of Rhai).
    ///
    /// When `false`, specs containing WASM hook values fail with
    /// `RunnerError::WasmHook(WasmHookError::McpSandboxRejected)` in `dry_run`, `run_smoke`,
    /// and `run`.
    #[must_use]
    pub fn with_allow_wasm(self, allow: bool) -> Self {
        self.runtime.allow_wasm.store(allow, Ordering::SeqCst);
        self
    }

    fn ensure_scripting_allowed(&self) -> Result<(), RunnerError> {
        hooks_sandbox_check(
            self.runtime.has_rhai_hooks,
            self.runtime.allow_scripting.load(Ordering::SeqCst),
            self.runtime.has_wasm_hooks,
            self.runtime.allow_wasm.load(Ordering::SeqCst),
        )
    }

    /// Access the run-level [`HistogramAggregator`] (e.g. for telemetry snapshots and testing).
    #[must_use]
    pub fn histogram_aggregator(&self) -> &Mutex<HistogramAggregator> {
        &self.runtime.histogram_aggregator
    }

    /// Total number of non-fatal telemetry export or flush errors encountered.
    #[must_use]
    pub fn telemetry_export_errors_total(&self) -> u64 {
        self.runtime
            .telemetry_export_errors_total
            .load(Ordering::Relaxed)
    }

    /// Current number of active virtual users executing scenario iterations.
    #[must_use]
    pub fn active_vus(&self) -> u64 {
        self.runtime.active_vus.load(Ordering::Relaxed)
    }

    /// Total number of iterations interrupted by graceful/hard shutdown.
    #[must_use]
    pub fn interrupted_iterations_total(&self) -> u64 {
        self.runtime.pool.shutdown().interrupted_iterations()
    }

    /// Local socket address of the bound `/metrics` server while [`Self::run`] is active.
    #[cfg(feature = "telemetry")]
    #[must_use]
    pub fn metrics_server_addr(&self) -> Option<std::net::SocketAddr> {
        self.runtime.telemetry.active_metrics_server_addr()
    }

    /// Access the two-stage [`ShutdownSignal`] (e.g. to simulate `SIGINT` in tests).
    #[must_use]
    pub fn shutdown_signal(&self) -> &Arc<ShutdownSignal> {
        &self.runtime.shutdown_signal
    }

    /// Access the runner's [`Redactor`] for defense-in-depth scrubbing of exported telemetry.
    #[must_use]
    pub fn redactor(&self) -> &Redactor {
        &self.runtime.redactor
    }

    /// Atomically read up to [`LIVE_ERROR_TAIL_CAP`] newest redacted error-tail entries added
    /// since `prev_total`, returning `(total_recorded, entries)` (oldest first).
    #[must_use]
    pub fn error_tail_since(&self, prev_total: u64) -> (u64, Vec<ErrorTailEntry>) {
        let (total, records) = self
            .runtime
            .error_ring
            .snapshot_since(prev_total, LIVE_ERROR_TAIL_CAP);
        let entries = records
            .into_iter()
            .map(|r| ErrorTailEntry {
                timestamp_ms: r.timestamp_ms,
                scenario: r.scenario,
                step: r.step,
                status: r.status,
                error: r.error.chars().take(LIVE_ERROR_MESSAGE_MAX_CHARS).collect(),
            })
            .collect();
        (total, entries)
    }

    /// Access the rotating mTLS client certificate resolver (`auth.mtls_client_rotation`),
    /// if configured (e.g. for cluster worker `SecretSetUpdate` live reloads).
    #[must_use]
    pub fn client_cert_reloader(&self) -> Option<Arc<crate::transport::RotatingClientCert>> {
        self.runtime.transport_auth.client_cert.clone()
    }

    /// Dynamically update the `max_rps` rate ceiling at runtime (e.g. via MCP `scale_load`).
    pub fn set_max_rps(&self, max_rps: Option<u64>) {
        self.runtime
            .limiter
            .store(Arc::new(MaxRpsLimiter::new(max_rps)));
    }

    /// LLM telemetry summary (TTFT/ITL/TPOT, tokens/sec, `finish_reason`s, tool-call validity),
    /// or `None` when no LLM call was made (always `None` without the `llm` feature).
    #[must_use]
    pub fn llm_summary(&self) -> Option<crate::metrics::LlmTelemetrySummary> {
        #[cfg(feature = "llm")]
        {
            let s = self.runtime.llm_stats.summary();
            (s.calls > 0).then_some(s)
        }
        #[cfg(not(feature = "llm"))]
        None
    }

    /// Totals over every LLM call made so far (requires the `llm` feature).
    #[cfg(feature = "llm")]
    #[must_use]
    pub fn llm_totals(&self) -> crate::engine::llm_exec::LlmRunTotals {
        self.runtime.llm_stats.snapshot()
    }

    /// Totals over every `agentic_loop` task run so far (requires the `llm` feature).
    #[cfg(feature = "llm")]
    #[must_use]
    pub fn agentic_totals(&self) -> crate::engine::agentic::AgenticRunTotals {
        self.runtime.agentic_stats.snapshot()
    }

    /// Report-ready `agentic_loop` summary (`None` without agent tasks or the `llm` feature).
    #[must_use]
    pub fn agentic_summary(&self) -> Option<crate::metrics::AgenticSummary> {
        #[cfg(feature = "llm")]
        {
            self.runtime.agentic_stats.summary()
        }
        #[cfg(not(feature = "llm"))]
        {
            None
        }
    }

    /// Read a live snapshot of counters and service latency percentiles.
    #[must_use]
    pub fn live_metrics(&self) -> LiveMetricsSnapshot {
        let total_reqs = self.runtime.http_reqs_total.load(Ordering::Relaxed);
        let failed_reqs = self.runtime.http_req_failed.load(Ordering::Relaxed);
        let error_rate = if total_reqs > 0 {
            failed_reqs as f64 / total_reqs as f64
        } else {
            0.0
        };
        let (p50, p95, p99, max_ms) = {
            let h = self
                .runtime
                .service_hist
                .lock()
                .unwrap_or_else(|p| p.into_inner());
            let max_ms = if h.is_empty() {
                0.0
            } else {
                h.max() as f64 / 1000.0
            };
            (
                h.value_at_quantile(0.50) as f64 / 1000.0,
                h.value_at_quantile(0.95) as f64 / 1000.0,
                h.value_at_quantile(0.99) as f64 / 1000.0,
                max_ms,
            )
        };
        let control = self.pacer_control();
        let now = Instant::now();
        let (elapsed, paused_total, scheduled_rps) = {
            let clock = self.runtime.live_clock_mut();
            (
                clock.elapsed_at(now),
                clock.paused_total_at(now),
                clock.scheduled_rps_at(now),
            )
        };
        let target_rps = match scheduled_rps {
            Some(_) if control.rate_override.is_some() => control.rate_override,
            other => other,
        };
        LiveMetricsSnapshot {
            http_reqs_total: total_reqs,
            http_req_failed: failed_reqs,
            error_rate,
            retries_total: self.runtime.retries_total.load(Ordering::Relaxed),
            check_failures_total: self.runtime.check_failures_total.load(Ordering::Relaxed),
            extract_failures_total: self.runtime.extract_failures_total.load(Ordering::Relaxed),
            policy_throttled_total: self.runtime.policy_throttled_total.load(Ordering::Relaxed),
            completed_iterations: self.runtime.completed_iterations.load(Ordering::Relaxed),
            p50_service_ms: p50,
            p95_service_ms: p95,
            p99_service_ms: p99,
            max_service_ms: max_ms,
            status_1xx: self.runtime.status_1xx.load(Ordering::Relaxed),
            status_2xx: self.runtime.status_2xx.load(Ordering::Relaxed),
            status_3xx: self.runtime.status_3xx.load(Ordering::Relaxed),
            status_4xx: self.runtime.status_4xx.load(Ordering::Relaxed),
            status_5xx: self.runtime.status_5xx.load(Ordering::Relaxed),
            status_transport_error: self.runtime.status_transport_error.load(Ordering::Relaxed),
            in_flight_requests: (self.runtime.pool.shutdown().in_flight() as u64)
                .saturating_add(self.runtime.protocol_in_flight.load(Ordering::Relaxed)),
            open_pool_connections: self.runtime.pool.open_connections() as u64,
            max_rps: self.runtime.limiter.load().max_rps(),
            aborted_by_circuit_breaker: self.circuit_breaker_tripped(),
            aborted_by_sigint: self.runtime.shutdown_signal.sigint_triggered(),
            elapsed_ms: duration_ms_u64(elapsed),
            paused: control.paused,
            paused_total_ms: duration_ms_u64(paused_total),
            rate_override_rps: control.rate_override,
            target_rps,
            steps: self.live_step_latencies(),
            recent_errors: self.live_error_tail(),
            breaker_margins: self.live_breaker_margins(error_rate, p50, p95, p99),
        }
    }

    /// Per-`(scenario, step)` service latency quantiles merged across status classes.
    fn live_step_latencies(&self) -> Vec<StepLatencySnapshot> {
        let agg = self
            .runtime
            .histogram_aggregator
            .lock()
            .unwrap_or_else(|p| p.into_inner());
        // (scenario, step) -> (merged histogram, error-class sample count)
        let mut merged: BTreeMap<(String, String), StepAccumulator> = BTreeMap::new();
        for (key, hist) in agg.iter_by_key() {
            let entry = merged
                .entry((key.scenario.clone(), key.step.clone()))
                .or_insert((None, 0));
            if matches!(
                key.status_class,
                StatusClass::ClientError4xx
                    | StatusClass::ServerError5xx
                    | StatusClass::TransportError
            ) {
                entry.1 = entry.1.saturating_add(hist.len());
            }
            match &mut entry.0 {
                Some(acc) => {
                    let _ = acc.add(hist);
                }
                None => entry.0 = Some(hist.clone()),
            }
        }
        merged
            .into_iter()
            .filter_map(|((scenario, step), (hist, errors))| {
                let h = hist?;
                let to_ms = |q: f64| h.value_at_quantile(q) as f64 / 1000.0;
                Some(StepLatencySnapshot {
                    scenario,
                    step,
                    count: h.len(),
                    errors,
                    p50_ms: to_ms(0.50),
                    p95_ms: to_ms(0.95),
                    p99_ms: to_ms(0.99),
                    max_ms: if h.is_empty() {
                        0.0
                    } else {
                        h.max() as f64 / 1000.0
                    },
                })
            })
            .collect()
    }

    /// Newest error-ring entries (oldest first, capped), stripped of headers and bodies.
    fn live_error_tail(&self) -> Vec<ErrorTailEntry> {
        let records = self.runtime.error_ring.snapshot();
        let skip = records.len().saturating_sub(LIVE_ERROR_TAIL_CAP);
        records
            .into_iter()
            .skip(skip)
            .map(|r| ErrorTailEntry {
                timestamp_ms: r.timestamp_ms,
                scenario: r.scenario,
                step: r.step,
                status: r.status,
                error: r.error.chars().take(LIVE_ERROR_MESSAGE_MAX_CHARS).collect(),
            })
            .collect()
    }

    /// Distance of each circuit breaker / live-evaluable threshold from tripping.
    ///
    /// `margin = limit - current` (negative once a `<`/`<=` limit is breached). Covers
    /// `safety.abort_on.error_rate`, the LLM cost cap, and `thresholds` entries on
    /// `http_req_failed` / `http_req_duration` / `http_req_service_duration` without scenario
    /// tags (other thresholds need end-of-run data and are skipped).
    fn live_breaker_margins(
        &self,
        error_rate: f64,
        p50: f64,
        p95: f64,
        p99: f64,
    ) -> Vec<BreakerMargin> {
        let mut out = Vec::new();
        if let Some(tracker) = &self.runtime.abort_on {
            let current = tracker.current_rate();
            out.push(BreakerMargin {
                name: "abort_on.error_rate".to_string(),
                current,
                limit: tracker.error_rate,
                margin: tracker.error_rate - current,
                tripped: tracker.is_tripped(),
            });
        }
        #[cfg(feature = "llm")]
        {
            let ledger = &self.runtime.cost_ledger;
            if let Some(cap) = ledger.cap() {
                let snap = ledger.snapshot();
                let current = snap.estimated_cost_usd;
                let limit = crate::safety::nano_to_usd(cap);
                out.push(BreakerMargin {
                    name: "llm.max_estimated_cost_usd".to_string(),
                    current,
                    limit,
                    margin: limit - current,
                    tripped: snap.budget_exhausted,
                });
            }
        }
        for raw in &self.spec.thresholds {
            let Ok(expr) = ThresholdExpr::parse(raw) else {
                continue;
            };
            if !expr.tags.keys().all(|k| k == "quantile") {
                continue;
            }
            let (current, limit) = match (expr.metric, expr.value) {
                (ThresholdMetric::HttpReqFailed, ThresholdValue::Number(n))
                    if expr.tags.is_empty() =>
                {
                    (error_rate, n)
                }
                (ThresholdMetric::HttpReqFailed, ThresholdValue::Percent(pct))
                    if expr.tags.is_empty() =>
                {
                    (error_rate * 100.0, pct)
                }
                (
                    ThresholdMetric::HttpReqDuration | ThresholdMetric::HttpReqServiceDuration,
                    ThresholdValue::DurationMicros(_) | ThresholdValue::Number(_),
                ) => {
                    let limit_ms = match expr.value {
                        ThresholdValue::DurationMicros(us) => us / 1000.0,
                        ThresholdValue::Number(ms) => ms,
                        ThresholdValue::Percent(_) => continue,
                    };
                    let current = match expr.tags.get("quantile").map_or("p95", String::as_str) {
                        "p50" => p50,
                        "p95" => p95,
                        "p99" => p99,
                        _ => continue,
                    };
                    (current, limit_ms)
                }
                _ => continue,
            };
            out.push(BreakerMargin {
                name: expr.raw.clone(),
                current,
                limit,
                margin: limit - current,
                tripped: !expr.op.evaluate(current, limit),
            });
        }
        out
    }

    /// Pause dispatch of new iterations. Returns `true` if the state changed (M8 #173).
    pub fn pause(&self) -> bool {
        let mut clock = self.runtime.live_clock_mut();
        let changed = self.runtime.pacer_control.send_if_modified(|c| {
            let changed = !c.paused;
            c.paused = true;
            changed
        });
        clock.set_paused(true, Instant::now());
        changed
    }

    /// Resume dispatch after [`Self::pause`]. Returns `true` if the state changed.
    pub fn resume(&self) -> bool {
        let mut clock = self.runtime.live_clock_mut();
        let changed = self.runtime.pacer_control.send_if_modified(|c| {
            let changed = c.paused;
            c.paused = false;
            changed
        });
        clock.set_paused(false, Instant::now());
        changed
    }

    /// `true` while dispatch is paused.
    #[must_use]
    pub fn is_paused(&self) -> bool {
        self.runtime.pacer_control.borrow().paused
    }

    /// Current pacer control value.
    #[must_use]
    pub fn pacer_control(&self) -> PacerControl {
        *self.runtime.pacer_control.borrow()
    }

    /// Subscribe to pacer control changes.
    #[must_use]
    pub fn subscribe_pacer_control(&self) -> watch::Receiver<PacerControl> {
        self.runtime.pacer_control.subscribe()
    }

    /// Override the arrival rate. Clamped to `EffectivePolicy.max_rps`.
    /// NaN / infinite / below [`MIN_RATE_OVERRIDE_RPS`](super::pacer::MIN_RATE_OVERRIDE_RPS)
    /// values are rejected (`rejected = true`, no change). `None` clears the override.
    pub fn set_rate_override(&self, rps: Option<f64>) -> RateOverrideOutcome {
        let Some(requested) = rps else {
            self.runtime
                .pacer_control
                .send_modify(|c| c.rate_override = None);
            return RateOverrideOutcome::default();
        };
        if !requested.is_finite() || requested < super::pacer::MIN_RATE_OVERRIDE_RPS {
            return RateOverrideOutcome {
                requested_rps: Some(requested),
                applied_rps: None,
                clamped: false,
                rejected: true,
            };
        }
        let (applied, clamped) = match self.effective_policy.max_rps {
            Some(cap) if requested > cap as f64 => (cap as f64, true),
            _ => (requested, false),
        };
        self.runtime
            .pacer_control
            .send_modify(|c| c.rate_override = Some(applied));
        RateOverrideOutcome {
            requested_rps: Some(requested),
            applied_rps: Some(applied),
            clamped,
            rejected: false,
        }
    }

    /// `true` when `safety.abort_on` or the LLM cost circuit breaker stopped the run (exit `2`).
    fn circuit_breaker_tripped(&self) -> bool {
        let abort_on = self
            .runtime
            .abort_on
            .as_ref()
            .is_some_and(AbortOnTracker::is_tripped);
        #[cfg(feature = "llm")]
        let cost = self.runtime.cost_ledger.is_tripped();
        #[cfg(not(feature = "llm"))]
        let cost = false;
        abort_on || cost
    }

    /// Estimated LLM spend so far (`None` when the run has no LLM steps and no cost cap).
    #[must_use]
    pub fn llm_cost(&self) -> Option<crate::safety::LlmCostSummary> {
        #[cfg(feature = "llm")]
        {
            (self.runtime.has_llm_steps || self.runtime.cost_ledger.cap().is_some())
                .then(|| self.runtime.cost_ledger.snapshot())
        }
        #[cfg(not(feature = "llm"))]
        {
            None
        }
    }

    /// Compute genuine histogram-derived service latency statistics in milliseconds.
    #[must_use]
    pub fn service_latency_stats(&self) -> LatencyStatsMs {
        let h = self
            .runtime
            .service_hist
            .lock()
            .unwrap_or_else(|p| p.into_inner());
        latency_stats_from_hist(&h)
    }

    /// Compute genuine histogram-derived coordination-omission-corrected latency statistics in milliseconds.
    #[must_use]
    pub fn co_latency_stats(&self) -> LatencyStatsMs {
        let h = self
            .runtime
            .co_hist
            .lock()
            .unwrap_or_else(|p| p.into_inner());
        latency_stats_from_hist(&h)
    }

    /// Compute per-scenario request counters and histogram-derived latency statistics.
    #[must_use]
    pub fn scenario_stats(&self) -> BTreeMap<String, ScenarioRunStats> {
        let mut out = BTreeMap::new();
        for (sc, metrics) in self
            .runtime
            .scenarios
            .iter()
            .zip(self.runtime.scenario_metrics.iter())
        {
            let total = metrics.http_reqs_total.load(Ordering::Relaxed);
            let failed = metrics.http_req_failed.load(Ordering::Relaxed);
            let error_rate = if total > 0 {
                failed as f64 / total as f64
            } else {
                0.0
            };
            let service_latency = {
                let h = metrics
                    .service_hist
                    .lock()
                    .unwrap_or_else(|p| p.into_inner());
                latency_stats_from_hist(&h)
            };
            let co_latency = {
                let h = metrics.co_hist.lock().unwrap_or_else(|p| p.into_inner());
                latency_stats_from_hist(&h)
            };
            out.insert(
                sc.name.clone(),
                ScenarioRunStats {
                    http_reqs_total: total,
                    http_req_failed: failed,
                    error_rate,
                    service_latency,
                    co_latency,
                },
            );
        }
        out
    }

    /// Evaluate `&self.spec.thresholds` against `summary` and this runner's genuine
    /// global + per-scenario latency histograms.
    #[must_use]
    pub fn evaluate_thresholds(&self, summary: &RunSummary) -> (bool, Vec<RunThresholdOutcome>) {
        let service = self.service_latency_stats();
        let co = self.co_latency_stats();
        let scenarios = self.scenario_stats();
        evaluate_thresholds_with_stats(
            &self.spec.thresholds,
            summary,
            &service,
            Some(&co),
            Some(&scenarios),
        )
    }

    /// Execute the full `setup` -> `auth` -> `phases` -> `teardown` lifecycle and return
    /// [`DetailedRunSummary`] with genuine histogram distributions, per-scenario stats,
    /// and threshold outcomes.
    pub async fn run_with_details(
        &self,
        install_ctrl_c: bool,
    ) -> Result<DetailedRunSummary, RunnerError> {
        let summary = self.run(install_ctrl_c).await?;
        let service_latency = self.service_latency_stats();
        let co_latency = self.co_latency_stats();
        let scenario_stats = self.scenario_stats();
        let (thresholds_passed, threshold_outcomes) = evaluate_thresholds_with_stats(
            &self.spec.thresholds,
            &summary,
            &service_latency,
            Some(&co_latency),
            Some(&scenario_stats),
        );
        Ok(DetailedRunSummary {
            summary,
            service_latency,
            co_latency,
            scenario_stats,
            thresholds_passed,
            threshold_outcomes,
        })
    }

    /// Execute `--dry-run`: compile everything, pull 1 preview row from each feeder,
    /// render step templates without sending any network traffic.
    pub async fn dry_run(&self) -> Result<DryRunSummary, RunnerError> {
        self.ensure_scripting_allowed()?;
        self.runtime.telemetry.validate_dry_run()?;

        let mut taint_guard = self.runtime.redactor.ephemeral_guard();
        let mut ctx = (**self.runtime.shared_vars.load()).clone();
        let mut feeder_cols = BTreeMap::new();
        for (name, feeder) in &self.runtime.feeders {
            feeder_cols.insert(name.clone(), feeder.headers().len());
            if let FeederOutcome::Row(row) = feeder.peek_row(0).await? {
                for val in row.sensitive_values() {
                    taint_guard.add_ephemeral_secret(val);
                }
                ctx.insert_feeder_row(name, &row.values);
            }
        }

        let mut rendered_preview_urls = Vec::new();
        for sc in &self.runtime.scenarios {
            for st in &sc.steps {
                match &st.compiled.kind {
                    CompiledStepKind::Http { raw_path, .. } => {
                        if let Ok((_, url)) = st.compiled.render_request(
                            st.compiled.target_base(&self.runtime.target_base),
                            &ctx,
                        ) {
                            rendered_preview_urls.push(taint_guard.scrub_url(&url));
                        } else {
                            rendered_preview_urls.push(taint_guard.scrub_url(
                                &join_target_and_path(
                                    st.compiled.target_base(&self.runtime.target_base),
                                    raw_path,
                                ),
                            ));
                        }
                    }
                    CompiledStepKind::Grpc { method, .. } => {
                        let _ = st.compiled.render_grpc_request(&ctx, &[]);
                        let preview = join_target_and_path(
                            st.compiled.target_base(&self.runtime.target_base),
                            method,
                        );
                        rendered_preview_urls.push(taint_guard.scrub_url(&preview));
                    }
                    CompiledStepKind::Ws { raw_path, .. } => {
                        if let Ok((_, _, _, url)) = st.compiled.render_ws_request(
                            st.compiled.target_base(&self.runtime.target_base),
                            &ctx,
                        ) {
                            rendered_preview_urls.push(taint_guard.scrub_url(&url));
                        } else {
                            rendered_preview_urls.push(taint_guard.scrub_url(
                                &join_target_and_path(
                                    st.compiled.target_base(&self.runtime.target_base),
                                    raw_path,
                                ),
                            ));
                        }
                    }
                    CompiledStepKind::Sse { raw_path, .. } => {
                        if let Ok((_, _, _, _, url)) = st.compiled.render_sse_request(
                            st.compiled.target_base(&self.runtime.target_base),
                            &ctx,
                        ) {
                            rendered_preview_urls.push(taint_guard.scrub_url(&url));
                        } else {
                            rendered_preview_urls.push(taint_guard.scrub_url(
                                &join_target_and_path(
                                    st.compiled.target_base(&self.runtime.target_base),
                                    raw_path,
                                ),
                            ));
                        }
                    }
                }
            }
        }

        Ok(DryRunSummary {
            target: taint_guard.scrub_url(&self.spec.target),
            scenarios: self.runtime.scenarios.len(),
            phases: self.spec.phases.len(),
            feeders: feeder_cols,
            rendered_preview_urls,
        })
    }

    /// Execute `--smoke`: 1 VU for 1 iteration, returning a redacted [`SmokeTrace`].
    pub async fn run_smoke(&self) -> Result<SmokeTrace, RunnerError> {
        self.ensure_scripting_allowed()?;
        let setup_cookies = VuCookieJar::new();
        run_setup(
            &self.spec.setup,
            &self.runtime.target_base,
            &self.runtime.pool,
            self.runtime.ssrf_policy.as_ref(),
            &self.runtime.shared_vars,
            &self.runtime.redactor,
            Some(&setup_cookies),
        )
        .await?;

        let auth_refresher = if let Some(auth) = &self.spec.auth {
            Some(
                start_auth_refresh(
                    auth,
                    &self.runtime.target_base,
                    Arc::clone(&self.runtime.pool),
                    self.runtime.ssrf_policy.clone(),
                    Arc::clone(&self.runtime.shared_vars),
                    self.runtime.redactor.clone(),
                    &self.runtime.secret_files,
                )
                .await?,
            )
        } else {
            None
        };

        #[cfg(feature = "protocols")]
        if crate::config::spec_requires_grpc(&self.spec)
            && self.runtime.max_grpc_connections != Some(0)
            && let Err(err) = ensure_grpc_pool(&self.runtime).await
        {
            if let Some(auth) = auth_refresher {
                auth.stop().await;
            }
            return Err(err);
        }

        let mut trace_steps = Vec::new();
        let mut all_ok = true;
        // Prefer the first active (weight > 0) scenario so `weight: 0` mutation scenarios are skipped.
        if let Some(sc) = self
            .runtime
            .scenarios
            .iter()
            .find(|sc| sc.weight > 0)
            .or_else(|| self.runtime.scenarios.first())
        {
            let mut taint_guard = self.runtime.redactor.ephemeral_guard();
            let mut ctx = (**self.runtime.shared_vars.load()).clone();
            for (name, feeder) in &self.runtime.feeders {
                if let FeederOutcome::Row(row) = feeder.peek_row(0).await? {
                    for val in row.sensitive_values() {
                        taint_guard.add_ephemeral_secret(val);
                    }
                    ctx.insert_feeder_row(name, &row.values);
                }
            }
            let cookies = self.runtime.cookies.get_or_create(0);

            let mut step_idx = 0usize;
            let mut jump_count = 0usize;
            while step_idx < sc.steps.len() {
                let st = &sc.steps[step_idx];
                let step_start = Instant::now();
                match dispatch::dispatch_step_smoke(&mut dispatch::SmokeStepCtx {
                    rt: &self.runtime,
                    sc,
                    st,
                    step_start,
                    cookies: &cookies,
                    ctx: &mut ctx,
                    taint_guard: &mut taint_guard,
                    step_idx: &mut step_idx,
                    jump_count: &mut jump_count,
                    trace_steps: &mut trace_steps,
                    all_ok: &mut all_ok,
                })
                .await
                {
                    dispatch::StepDispatchFlow::Continue => {}
                    dispatch::StepDispatchFlow::NextStep => continue,
                    dispatch::StepDispatchFlow::BreakLoop => break,
                    #[cfg(feature = "protocols")]
                    dispatch::StepDispatchFlow::ReturnIteration => break,
                }
                step_idx += 1;
            }
        }

        if let Some(auth) = auth_refresher {
            auth.stop().await;
        }
        let _ = run_teardown(
            &self.spec.teardown,
            &self.runtime.target_base,
            &self.runtime.teardown_pool,
            self.runtime.ssrf_policy.as_ref(),
            &self.runtime.shared_vars,
            &self.runtime.redactor,
            self.runtime.graceful_stop,
            &self.runtime.shutdown_signal,
        )
        .await;

        Ok(SmokeTrace {
            passed: all_ok,
            steps: trace_steps,
        })
    }

    /// Execute the full `setup` -> `auth` -> `phases` -> `teardown` lifecycle.
    pub async fn run(&self, install_ctrl_c: bool) -> Result<RunSummary, RunnerError> {
        self.ensure_scripting_allowed()?;
        let ctrl_c_handle = if install_ctrl_c {
            Some(self.runtime.shutdown_signal.spawn_ctrl_c_listener())
        } else {
            None
        };

        let setup_cookies = VuCookieJar::new();
        run_setup(
            &self.spec.setup,
            &self.runtime.target_base,
            &self.runtime.pool,
            self.runtime.ssrf_policy.as_ref(),
            &self.runtime.shared_vars,
            &self.runtime.redactor,
            Some(&setup_cookies),
        )
        .await?;

        let auth_refresher: Option<AuthRefresher> = if let Some(auth) = &self.spec.auth {
            Some(
                start_auth_refresh(
                    auth,
                    &self.runtime.target_base,
                    Arc::clone(&self.runtime.pool),
                    self.runtime.ssrf_policy.clone(),
                    Arc::clone(&self.runtime.shared_vars),
                    self.runtime.redactor.clone(),
                    &self.runtime.secret_files,
                )
                .await?,
            )
        } else {
            None
        };

        #[cfg(feature = "protocols")]
        if crate::config::spec_requires_grpc(&self.spec)
            && self.runtime.max_grpc_connections != Some(0)
            && let Err(err) = ensure_grpc_pool(&self.runtime).await
        {
            if let Some(auth) = auth_refresher {
                auth.stop().await;
            }
            if let Some(h) = ctrl_c_handle {
                h.abort();
            }
            return Err(err);
        }

        let graceful_stop = self.runtime.graceful_stop;

        let telemetry_handle = match start_telemetry_run(&self.runtime).await {
            Ok(h) => h,
            Err(err) => {
                if let Some(auth) = auth_refresher {
                    auth.stop().await;
                }
                if let Some(h) = ctrl_c_handle {
                    h.abort();
                }
                return Err(err);
            }
        };

        let (dispatch_cancel_tx, dispatch_cancel_rx) = watch::channel(false);
        let (force_cancel_tx, force_cancel_rx) = watch::channel(false);
        let mut sig_rx = self.runtime.shutdown_signal.subscribe();
        let has_llm_steps = self.runtime.has_llm_steps();
        let bridge_graceful_stop = graceful_stop;
        let cancel_bridge = tokio::spawn(async move {
            loop {
                if *sig_rx.borrow() >= 1 {
                    let _ = dispatch_cancel_tx.send(true);
                    if !has_llm_steps || *sig_rx.borrow() >= 2 {
                        let _ = force_cancel_tx.send(true);
                    } else {
                        tokio::select! {
                            biased;
                            _ = wait_for_hard_stop(&mut sig_rx) => {}
                            () = tokio::time::sleep(bridge_graceful_stop) => {}
                        }
                        let _ = force_cancel_tx.send(true);
                    }
                    break;
                }
                if sig_rx.changed().await.is_err() {
                    break;
                }
            }
        });

        self.runtime.live_clock_mut().start_run();
        let mut total_dropped = 0u64;
        for (phase_idx, phase) in self.spec.phases.iter().enumerate() {
            if self.runtime.shutdown_signal.stage() >= 1 {
                break;
            }
            let schedule =
                build_phase_schedule(phase, phase_idx, self.effective_policy.max_in_flight)?;
            if phase_has_zero_workload(phase)
                || phase.max_in_flight == Some(0)
                || self.effective_policy.max_in_flight == Some(0)
                || (crate::config::spec_requires_grpc(&self.spec)
                    && self.runtime.max_grpc_connections == Some(0))
                || (crate::config::spec_requires_ws(&self.spec)
                    && self.runtime.max_ws_connections == Some(0))
            {
                if self.sleep_zero_work_phases {
                    let phase_dur = schedule.duration();
                    if !phase_dur.is_zero() {
                        self.runtime.live_clock_mut().begin_phase(schedule);
                        let mut d_rx = dispatch_cancel_rx.clone();
                        let mut f_rx = force_cancel_rx.clone();
                        if !*d_rx.borrow() && !*f_rx.borrow() {
                            tokio::select! {
                                biased;
                                _ = tokio::time::sleep(phase_dur) => {}
                                () = async {
                                    while !*d_rx.borrow() {
                                        if d_rx.changed().await.is_err() {
                                            std::future::pending::<()>().await;
                                        }
                                    }
                                } => {}
                                () = async {
                                    while !*f_rx.borrow() {
                                        if f_rx.changed().await.is_err() {
                                            std::future::pending::<()>().await;
                                        }
                                    }
                                } => {}
                            }
                        }
                        self.runtime.live_clock_mut().end_phase();
                    }
                }
                continue;
            }
            let record_metrics = phase.record_metrics;
            let phase_id = phase_idx as u32;
            let rt = Arc::clone(&self.runtime);

            self.runtime.live_clock_mut().begin_phase(schedule);
            let summary = run_phase_controlled(
                schedule,
                PacerConfig::default(),
                dispatch_cancel_rx.clone(),
                force_cancel_rx.clone(),
                self.runtime.pacer_control.subscribe(),
                move |iter_ctx| {
                    let rt = Arc::clone(&rt);
                    async move {
                        execute_iteration(rt, iter_ctx, phase_id, record_metrics).await;
                    }
                },
            )
            .await;
            self.runtime.live_clock_mut().end_phase();

            total_dropped = total_dropped.saturating_add(summary.dropped_iterations);
        }

        #[cfg(feature = "protocols")]
        if let Some(ws) = &self.runtime.ws {
            ws.clients.close_all().await;
        }

        cancel_bridge.abort();
        if let Some(auth) = auth_refresher {
            auth.stop().await;
        }

        telemetry_handle.finish(&self.runtime, graceful_stop).await;

        let teardown_report = run_teardown(
            &self.spec.teardown,
            &self.runtime.target_base,
            &self.runtime.teardown_pool,
            self.runtime.ssrf_policy.as_ref(),
            &self.runtime.shared_vars,
            &self.runtime.redactor,
            graceful_stop,
            &self.runtime.shutdown_signal,
        )
        .await;

        if let Some(h) = ctrl_c_handle {
            h.abort();
        }

        let total_reqs = self.runtime.http_reqs_total.load(Ordering::Relaxed);
        let failed_reqs = self.runtime.http_req_failed.load(Ordering::Relaxed);
        let error_rate = if total_reqs > 0 {
            failed_reqs as f64 / total_reqs as f64
        } else {
            0.0
        };

        let (p50, p95, p99) = {
            let h = self
                .runtime
                .service_hist
                .lock()
                .unwrap_or_else(|p| p.into_inner());
            (
                h.value_at_quantile(0.50) as f64 / 1000.0,
                h.value_at_quantile(0.95) as f64 / 1000.0,
                h.value_at_quantile(0.99) as f64 / 1000.0,
            )
        };
        let p95_co = {
            let h = self
                .runtime
                .co_hist
                .lock()
                .unwrap_or_else(|p| p.into_inner());
            h.value_at_quantile(0.95) as f64 / 1000.0
        };

        Ok(RunSummary {
            http_reqs_total: total_reqs,
            http_req_failed: failed_reqs,
            error_rate,
            retries_total: self.runtime.retries_total.load(Ordering::Relaxed),
            check_failures_total: self.runtime.check_failures_total.load(Ordering::Relaxed),
            extract_failures_total: self.runtime.extract_failures_total.load(Ordering::Relaxed),
            policy_throttled_total: self.runtime.policy_throttled_total.load(Ordering::Relaxed),
            dropped_iterations: total_dropped,
            interrupted_iterations: self.runtime.pool.shutdown().interrupted_iterations(),
            completed_iterations: self.runtime.completed_iterations.load(Ordering::Relaxed),
            p50_service_ms: p50,
            p95_service_ms: p95,
            p99_service_ms: p99,
            p95_co_ms: p95_co,
            aborted_by_circuit_breaker: self.circuit_breaker_tripped(),
            aborted_by_sigint: self.runtime.shutdown_signal.sigint_triggered(),
            feeder_exhausted_error: self.runtime.feeder_exhausted_error.load(Ordering::Relaxed),
            teardown: teardown_report.into(),
            errors: self.runtime.error_ring.snapshot(),
            dispatch_lag_p99_ms: dispatch_lag_p99_ms(&self.runtime.dispatch_lag_hist),
            llm: self.llm_summary(),
            agentic: self.agentic_summary(),
            llm_cost: self.llm_cost(),
        })
    }
}

async fn execute_iteration(
    rt: Arc<RunnerRuntime>,
    mut iter_ctx: crate::engine::pacer::IterationContext,
    phase_id: u32,
    record_metrics: bool,
) {
    if rt.shutdown_signal.stage() >= 1 {
        tokio::task::yield_now().await;
        return;
    }
    record_dispatch_lag(&rt.dispatch_lag_hist, &iter_ctx, record_metrics);
    let _active_vu_guard = AtomicCounterGuard::enter(&rt.active_vus);
    let stamp = PhaseStamp {
        phase_id,
        record_metrics,
    };
    let scenario_idx = {
        let mut rng = rand::rng();
        rt.selector.select(&mut rng)
    };
    let scenario = &rt.scenarios[scenario_idx];
    let sc_metrics = &rt.scenario_metrics[scenario_idx];
    let vu_id = iter_ctx.vu_id;
    let cookies = rt.cookies.get_or_create(vu_id);

    let mut taint_guard = rt.redactor.ephemeral_guard();
    let mut ctx = (**rt.shared_vars.load()).clone();

    for (feeder_name, feeder) in &rt.feeders {
        match feeder.next_row(vu_id).await {
            Ok(FeederOutcome::Row(row)) => {
                for val in row.sensitive_values() {
                    taint_guard.add_ephemeral_secret(val);
                }
                ctx.insert_feeder_row(feeder_name, &row.values);
            }
            Ok(FeederOutcome::ExhaustedStop) => {
                rt.shutdown_signal.trigger_graceful_stop();
                return;
            }
            Ok(FeederOutcome::ExhaustedError) => {
                rt.feeder_exhausted_error.store(true, Ordering::SeqCst);
                rt.shutdown_signal.trigger_graceful_stop();
                return;
            }
            Err(err) => {
                rt.error_ring.record_with_guard(
                    RawErrorSample {
                        scenario: &scenario.name,
                        step: "feeder",
                        method: "FEEDER",
                        url: feeder_name,
                        status: None,
                        error: &err.to_string(),
                        request_headers: &[],
                        request_body: None,
                        response_headers: &[],
                        response_body: None,
                    },
                    &taint_guard,
                );
                rt.feeder_exhausted_error.store(true, Ordering::SeqCst);
                rt.shutdown_signal.trigger_graceful_stop();
                return;
            }
        }
    }

    let mut step_idx = 0usize;
    let mut jump_count = 0usize;
    while step_idx < scenario.steps.len() {
        let step = &scenario.steps[step_idx];
        if rt.shutdown_signal.stage() >= 1 {
            break;
        }
        if rt.limiter.load().check().is_err() {
            rt.policy_throttled_total.fetch_add(1, Ordering::Relaxed);
            record_agg_counters(
                &rt.histogram_aggregator,
                stamp,
                CounterDelta {
                    policy_throttled_total: 1,
                    ..Default::default()
                },
            );
            step_idx += 1;
            continue;
        }

        let mut step_failed = false;
        let mut aborted_by_extract = false;

        match dispatch::dispatch_step_iteration(&mut dispatch::IterStepCtx {
            rt: &rt,
            scenario_idx,
            scenario,
            sc_metrics,
            step,
            stamp,
            record_metrics,
            vu_id,
            cookies: &cookies,
            iter_ctx: &mut iter_ctx,
            ctx: &mut ctx,
            taint_guard: &mut taint_guard,
            step_idx: &mut step_idx,
            jump_count: &mut jump_count,
            step_failed: &mut step_failed,
            aborted_by_extract: &mut aborted_by_extract,
        })
        .await
        {
            dispatch::StepDispatchFlow::Continue => {}
            dispatch::StepDispatchFlow::NextStep => continue,
            dispatch::StepDispatchFlow::BreakLoop => break,
            #[cfg(feature = "protocols")]
            dispatch::StepDispatchFlow::ReturnIteration => return,
        }

        if aborted_by_extract {
            if let Some(tracker) = &rt.abort_on
                && tracker.record(true)
            {
                rt.shutdown_signal.trigger_graceful_stop();
            }
            break;
        }

        if let Some(tracker) = &rt.abort_on
            && tracker.record(step_failed)
        {
            rt.shutdown_signal.trigger_graceful_stop();
            break;
        }

        if let Some(think) = step.think_time {
            let dur = {
                let mut rng = rand::rng();
                think.sample(&mut rng)
            };
            if !dur.is_zero() {
                let mut sig_rx = rt.shutdown_signal.subscribe();
                tokio::select! {
                    biased;
                    _ = wait_for_stop(&mut sig_rx) => break,
                    _ = tokio::time::sleep(dur) => {}
                }
            }
        }
        step_idx += 1;
    }

    if rt.shutdown_signal.stage() >= 1 {
        tokio::task::yield_now().await;
        return;
    }

    rt.completed_iterations.fetch_add(1, Ordering::Relaxed);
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

#[cfg(feature = "protocols")]
async fn ensure_grpc_pool(rt: &RunnerRuntime) -> Result<(), RunnerError> {
    let Some(grpc_state) = rt.grpc.as_ref() else {
        return Ok(());
    };
    for (base, target) in &grpc_state.targets {
        if target.descriptor_pool.get().is_some() {
            continue;
        }
        if !grpc_state.reflection_enabled {
            return Err(RunnerError::Protocol(ProtocolError::Proto(
                "gRPC descriptors unavailable and reflection is disabled".to_string(),
            )));
        }
        let steps: Vec<&CompiledStep> = rt
            .scenarios
            .iter()
            .flat_map(|sc| &sc.steps)
            .map(|st| &st.compiled)
            .filter(|st| {
                st.protocol == SpecKind::Grpc && st.target_base(&rt.target_base) == base.as_str()
            })
            .collect();
        let connector = rt
            .target_connectors
            .get(base)
            .unwrap_or(&rt.protocol_connector);
        target
            .descriptor_pool
            .get_or_try_init(|| async {
                let client = DynamicGrpcClient::connect_with_reflection(
                    Arc::clone(connector),
                    &target.uri,
                    &[],
                    0,
                )
                .await?;
                let pool = client.descriptor_pool().clone();
                let mut first_calls_per_conn = None;
                for step in &steps {
                    if let CompiledStepKind::Grpc {
                        method,
                        calls_per_connection,
                        ..
                    } = &step.kind
                    {
                        resolve_method_in_pool(&pool, method)?;
                        first_calls_per_conn = first_calls_per_conn.or(*calls_per_connection);
                    }
                }
                if first_calls_per_conn != Some(1) {
                    let slot = grpc_state.clients.slot(0, &target.uri);
                    let mut guard = slot.lock().await;
                    if guard.is_none() {
                        *guard = Some(CachedGrpcClient {
                            client,
                            calls_used: 0,
                        });
                    }
                }
                Ok::<prost_reflect::DescriptorPool, ProtocolError>(pool)
            })
            .await?;
    }
    Ok(())
}

fn record_agg_sample(
    agg: &Mutex<HistogramAggregator>,
    stamp: PhaseStamp,
    key: MetricKey,
    latency: Duration,
) {
    let us = (latency.as_micros() as u64).clamp(HISTOGRAM_MIN_US, HISTOGRAM_MAX_US);
    let mut guard = agg.lock().unwrap_or_else(|p| p.into_inner());
    let _ = guard.record_sample(stamp, key, us);
}

/// Record many samples for one series under a single lock.
#[cfg(feature = "protocols")]
fn record_agg_samples(
    agg: &Mutex<HistogramAggregator>,
    stamp: PhaseStamp,
    key: &MetricKey,
    latencies: &[Duration],
) {
    if latencies.is_empty() {
        return;
    }
    let mut guard = agg.lock().unwrap_or_else(|p| p.into_inner());
    for latency in latencies {
        let us = (latency.as_micros() as u64).clamp(HISTOGRAM_MIN_US, HISTOGRAM_MAX_US);
        let _ = guard.record_sample(stamp, key.clone(), us);
    }
}

fn record_agg_counters(agg: &Mutex<HistogramAggregator>, stamp: PhaseStamp, delta: CounterDelta) {
    let mut guard = agg.lock().unwrap_or_else(|p| p.into_inner());
    guard.record_counters(stamp, delta);
}

#[cfg(any(feature = "protocols", feature = "http3"))]
fn truncate_utf8(s: &str, max_bytes: usize) -> &str {
    if s.len() <= max_bytes {
        return s;
    }
    let mut end = max_bytes;
    while end > 0 && !s.is_char_boundary(end) {
        end -= 1;
    }
    &s[..end]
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

fn register_step_sensitive_headers(step: &crate::config::StepConfig, redactor: &Redactor) {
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

fn register_spec_sensitive_headers(spec: &Spec, redactor: &Redactor) {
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

fn taint_step_request_headers(
    rt: &RunnerRuntime,
    headers: &[(String, String)],
    taint_guard: &mut EphemeralTaintGuard<'_>,
) {
    for (k, v) in headers {
        if (is_sensitive_header_name(k) || is_sensitive_field_name(k))
            && !rt.redactor.is_globally_tainted(v.trim())
        {
            taint_guard.taint_header_secret(k, v);
        }
    }
}

fn taint_and_apply_extracts(
    taint_guard: &mut EphemeralTaintGuard<'_>,
    ctx: &mut crate::feeders::template::TemplateContext,
    step_label: &str,
    extracts: &[CompiledExtractor],
    json_body: Option<&Value>,
    headers: &[(String, String)],
) -> Option<LifecycleError> {
    let (extracted, extract_err) =
        extract_from_response_partial(step_label, extracts, json_body, headers);
    for (name, val, is_secret) in &extracted {
        taint_guard.taint_extract(name, val, *is_secret);
        if *is_secret || is_sensitive_field_name(name) {
            taint_guard.add_ephemeral_header_secret(val);
        }
    }
    if extract_err.is_none() {
        for (name, val, _) in extracted {
            ctx.insert(name, val);
        }
    }
    extract_err
}

/// Taint secret extract values without binding them, for paths that may record an error before
/// extraction runs.
fn taint_secret_extracts(
    taint_guard: &mut EphemeralTaintGuard<'_>,
    extracts: &[CompiledExtractor],
    headers: &[(String, String)],
    json_body: Option<&Value>,
) {
    if !extracts.iter().any(|e| e.secret) {
        return;
    }
    let (extracted, _) = extract_from_response_partial("", extracts, json_body, headers);
    for (_, value, is_secret) in &extracted {
        if *is_secret {
            taint_guard.add_ephemeral_header_secret(value);
        }
    }
}

#[allow(clippy::too_many_arguments)]
fn record_step_error(
    rt: &RunnerRuntime,
    scenario_idx: usize,
    taint_guard: &EphemeralTaintGuard<'_>,
    scenario: &str,
    step: &str,
    method: &str,
    url: &str,
    status: Option<u16>,
    error: &str,
    req_hdrs: &[(String, String)],
    req_body: Option<&[u8]>,
    resp_hdrs: &[(String, String)],
    resp_body: Option<&[u8]>,
) {
    record_step_error_with_count(
        rt,
        scenario_idx,
        true,
        taint_guard,
        scenario,
        step,
        method,
        url,
        status,
        error,
        req_hdrs,
        req_body,
        resp_hdrs,
        resp_body,
    );
}

#[allow(clippy::too_many_arguments)]
fn record_step_error_with_count(
    rt: &RunnerRuntime,
    scenario_idx: usize,
    increment_failed: bool,
    taint_guard: &EphemeralTaintGuard<'_>,
    scenario: &str,
    step: &str,
    method: &str,
    url: &str,
    status: Option<u16>,
    error: &str,
    req_hdrs: &[(String, String)],
    req_body: Option<&[u8]>,
    resp_hdrs: &[(String, String)],
    resp_body: Option<&[u8]>,
) {
    if increment_failed {
        rt.http_req_failed.fetch_add(1, Ordering::Relaxed);
        if let Some(sc_metrics) = rt.scenario_metrics.get(scenario_idx) {
            sc_metrics.http_req_failed.fetch_add(1, Ordering::Relaxed);
        }
    }
    rt.error_ring.record_with_guard(
        RawErrorSample {
            scenario,
            step,
            method,
            url,
            status,
            error,
            request_headers: req_hdrs,
            request_body: req_body,
            response_headers: resp_hdrs,
            response_body: resp_body,
        },
        taint_guard,
    );
}

pub(crate) fn latency_stats_from_hist(hist: &Histogram<u64>) -> LatencyStatsMs {
    if hist.is_empty() {
        return LatencyStatsMs::default();
    }
    LatencyStatsMs {
        samples: hist.len(),
        min_ms: hist.min() as f64 / 1000.0,
        mean_ms: hist.mean() / 1000.0,
        p50_ms: hist.value_at_quantile(0.50) as f64 / 1000.0,
        p90_ms: hist.value_at_quantile(0.90) as f64 / 1000.0,
        p95_ms: hist.value_at_quantile(0.95) as f64 / 1000.0,
        p99_ms: hist.value_at_quantile(0.99) as f64 / 1000.0,
        p999_ms: hist.value_at_quantile(0.999) as f64 / 1000.0,
        max_ms: hist.max() as f64 / 1000.0,
    }
}

async fn wait_for_stop(rx: &mut watch::Receiver<u8>) {
    while *rx.borrow() == 0 {
        if rx.changed().await.is_err() {
            std::future::pending::<()>().await;
        }
    }
}

async fn wait_for_hard_stop(rx: &mut watch::Receiver<u8>) {
    while *rx.borrow() < 2 {
        if rx.changed().await.is_err() {
            std::future::pending::<()>().await;
        }
    }
}

struct AtomicCounterGuard<'a>(&'a AtomicU64);

impl<'a> AtomicCounterGuard<'a> {
    fn enter(counter: &'a AtomicU64) -> Self {
        counter.fetch_add(1, Ordering::Relaxed);
        Self(counter)
    }
}

impl Drop for AtomicCounterGuard<'_> {
    fn drop(&mut self) {
        self.0.fetch_sub(1, Ordering::Relaxed);
    }
}

/// Record an open-loop iteration's `IterationClock::dispatch_lag()`. Closed-loop iterations
/// (`scheduled_at == None`) and non-recording (warmup) phases are skipped, so the p99 stays
/// `0.0` for closed-loop executors.
fn record_dispatch_lag(
    hist: &Mutex<Histogram<u64>>,
    iter_ctx: &crate::engine::pacer::IterationContext,
    record_metrics: bool,
) {
    if record_metrics && iter_ctx.scheduled_at.is_some() {
        record_latency(hist, iter_ctx.clock.dispatch_lag());
    }
}

/// p99 of the dispatch-lag histogram in milliseconds (`0.0` when nothing was recorded).
fn dispatch_lag_p99_ms(hist: &Mutex<Histogram<u64>>) -> f64 {
    let h = hist.lock().unwrap_or_else(|p| p.into_inner());
    if h.is_empty() {
        0.0
    } else {
        h.value_at_quantile(0.99) as f64 / 1000.0
    }
}

fn record_latency(hist: &Mutex<Histogram<u64>>, d: Duration) {
    let us = (d.as_micros() as u64).clamp(HISTOGRAM_MIN_US, HISTOGRAM_MAX_US);
    let mut guard = hist.lock().unwrap_or_else(|p| p.into_inner());
    let _ = guard.record(us);
}

fn parse_retry_after(headers: &HeaderMap) -> Option<Duration> {
    headers
        .get(http::header::RETRY_AFTER)
        .and_then(|v| v.to_str().ok())
        .and_then(crate::engine::retry::parse_retry_after_seconds)
}

fn to_retry_policy(cfg: &RetryConfig) -> RetryPolicy {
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

fn phase_has_zero_workload(phase: &PhaseConfig) -> bool {
    match phase.executor {
        ExecutorKind::ConstantVus => phase.vus == Some(0),
        ExecutorKind::RampingVus => phase.start_vus == Some(0) && phase.end_vus == Some(0),
        ExecutorKind::ConstantArrivalRate => phase.rate == Some(0),
        ExecutorKind::RampingArrivalRate => {
            phase.start_rate == Some(0) && phase.end_rate == Some(0)
        }
    }
}

fn build_phase_schedule(
    phase: &PhaseConfig,
    phase_idx: usize,
    policy_max_in_flight: Option<u64>,
) -> Result<PhaseSchedule, ConfigError> {
    let dur = parse_duration(&phase.duration, &format!("/phases/{phase_idx}/duration"))?;
    let cap_in_flight = |configured: Option<u64>, default_val: usize| -> usize {
        let base = configured.map_or(default_val, |v| v as usize).max(1);
        match policy_max_in_flight {
            Some(cap) => base.min((cap as usize).max(1)),
            None => base,
        }
    };
    let cap_ramping_vus = |configured: Option<u64>, default_val: usize| -> usize {
        let base = configured.map_or(default_val, |v| v as usize);
        match policy_max_in_flight {
            Some(cap) => base.min(cap as usize),
            None => base,
        }
    };

    match phase.executor {
        ExecutorKind::ConstantArrivalRate => {
            let rate = phase.rate.unwrap_or(1) as f64;
            let max_in_flight = cap_in_flight(phase.max_in_flight, (rate as usize).max(64));
            Ok(PhaseSchedule::ConstantArrivalRate {
                rate,
                duration: dur,
                max_in_flight,
            })
        }
        ExecutorKind::RampingArrivalRate => {
            let start_rate = phase.start_rate.unwrap_or(0) as f64;
            let end_rate = phase.end_rate.unwrap_or(1) as f64;
            let peak = start_rate.max(end_rate) as usize;
            let max_in_flight = cap_in_flight(phase.max_in_flight, peak.max(64));
            Ok(PhaseSchedule::RampingArrivalRate {
                start_rate,
                end_rate,
                duration: dur,
                max_in_flight,
            })
        }
        ExecutorKind::ConstantVus => {
            let vus = cap_in_flight(phase.vus, 1);
            Ok(PhaseSchedule::ConstantVus { vus, duration: dur })
        }
        ExecutorKind::RampingVus => {
            let start_vus = cap_ramping_vus(phase.start_vus, 0);
            let end_vus = cap_ramping_vus(phase.end_vus, 1);
            Ok(PhaseSchedule::RampingVus {
                start_vus,
                end_vus,
                duration: dur,
            })
        }
    }
}

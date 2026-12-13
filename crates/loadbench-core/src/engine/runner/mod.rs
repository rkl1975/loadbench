//! Multi-scenario workload runner: weighted selection, `extract` chaining,
//! `think_time` distributions, per-VU cookie isolation, feeders, retries, and `abort_on`.

use std::collections::{BTreeMap, HashMap};
#[cfg(feature = "telemetry")]
use std::net::SocketAddr;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use arc_swap::ArcSwap;
#[cfg(any(feature = "protocols", feature = "scripting", feature = "wasm-hooks"))]
use bytes::Bytes;
use hdrhistogram::Histogram;
use http::HeaderMap;
#[cfg(any(feature = "scripting", feature = "wasm-hooks"))]
use http::{HeaderName, HeaderValue, Method, Uri};
use serde_json::Value;
use tokio::sync::watch;
#[cfg(feature = "protocols")]
use tokio_tungstenite::tungstenite::Message;

#[cfg(any(feature = "protocols", feature = "http3"))]
use crate::config::SpecKind;
use crate::config::{
    ConfigError, ExecutorKind, ExtractFailurePolicy, PhaseConfig, RetryConfig, Spec, parse_duration,
};
use crate::engine::lifecycle::{
    AuthRefresher, CompiledExtractor, CompiledStep, CompiledStepKind, LifecycleError,
    ShutdownSignal, evaluate_compiled_checks, execute_compiled_step, extract_from_response_partial,
    header_map_to_pairs, join_target_and_path, new_shared_vars, run_setup, run_teardown,
    start_auth_refresh,
};
#[cfg(feature = "protocols")]
use crate::engine::lifecycle::{
    WsFramePayload, evaluate_compiled_grpc_checks, evaluate_compiled_grpc_stream_checks,
    evaluate_compiled_sse_checks, evaluate_compiled_ws_checks,
    evaluate_compiled_ws_subscription_checks,
};
use crate::engine::pacer::{PacerConfig, PacerControl, PhaseSchedule, run_phase_controlled};
use crate::engine::retry::{
    AttemptOutcome, BackoffStrategy as EngineBackoff, RetryPolicy, execute_with_retry,
};
use crate::feeders::{Feeder, FeederError, FeederOutcome};
use crate::metrics::error_ring::{ErrorRingBuffer, RawErrorSample};
use crate::metrics::histogram::{
    HISTOGRAM_MAX_US, HISTOGRAM_MIN_US, HistogramAggregator, new_u64_aggregate,
};
use crate::metrics::{CounterDelta, MetricKey, PhaseStamp, StatusClass};
#[cfg(feature = "protocols")]
use crate::protocols::{
    DynamicGrpcClient, GraphQlWsOutcome, GraphQlWsRequest, GrpcJsonCallOutcome, GrpcStreamOptions,
    GrpcStreamOutcome, SseConfig, SseStreamSummary, WsConnection, grpc_code_to_status_class,
    load_descriptor_pool_from_bytes, load_descriptor_pool_from_proto_files,
    read_descriptor_set_file, resolve_method_in_pool, run_graphql_subscription, run_sse_stream,
};
#[cfg(feature = "http3")]
use crate::protocols::{H3Client, H3Config};
#[cfg(any(feature = "protocols", feature = "http3"))]
use crate::protocols::{ProtocolConnector, ProtocolError};
use crate::safety::{
    EffectivePolicy, EphemeralTaintGuard, MaxRpsLimiter, Redactor, SsrfPolicy,
    is_sensitive_field_name, is_sensitive_header_name, ssrf_policy_from_effective,
};
#[cfg(any(feature = "scripting", feature = "wasm-hooks"))]
use crate::scripting::{
    BranchAction, CompiledHook, DEFAULT_MAX_OPERATIONS, HookRequest, HookResponse,
};
#[cfg(feature = "scripting")]
use crate::scripting::{RhaiHook, RhaiHookConfig, RhaiHookError};
#[cfg(feature = "wasm-hooks")]
use crate::scripting::{WasmHook, WasmHookConfig, WasmHookError};
#[cfg(feature = "telemetry")]
use crate::telemetry::{
    GeneratorHealth, MetricsServer, OtlpConfig, OtlpExporter, RemoteWriteConfig,
    RemoteWriteExporter, TelemetryError, TelemetrySnapshot, validate_collector_url,
};
use crate::thresholds::{ThresholdExpr, ThresholdMetric, ThresholdValue};
#[cfg(any(feature = "scripting", feature = "wasm-hooks"))]
use crate::transport::RequestBody;
#[cfg(feature = "protocols")]
use crate::transport::TimeoutPhase;
use crate::transport::{
    ShutdownController, TransportConfig, TransportError, TransportPool, VuCookieJar,
};

mod runtime;
mod thresholds;
mod types;

#[cfg(test)]
mod tests;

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

#[cfg(feature = "protocols")]
use runtime::{
    CachedGrpcClient, CachedWsConnection, GrpcClientPool, GrpcRuntimeState, GrpcTarget,
    WsClientPool, WsRuntimeState,
};
#[cfg(feature = "telemetry")]
use runtime::{CompiledMetricsServer, CompiledOtlp, CompiledRemoteWrite, TelemetryRuntime};
use runtime::{
    CookieJarPool, LiveRunClock, RunnerRuntime, ScenarioMetricsRuntime, duration_ms_u64,
};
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

        #[cfg(any(feature = "scripting", feature = "wasm-hooks"))]
        let mut hook_cache = HookCompileCtx::new(
            &redactor,
            HookKindFilter::All,
            #[cfg(feature = "wasm-hooks")]
            options.preloaded_wasm_modules.as_deref(),
        );
        #[cfg(any(feature = "scripting", feature = "wasm-hooks"))]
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

                #[cfg(any(feature = "scripting", feature = "wasm-hooks"))]
                let CompiledStepHooks {
                    before_request,
                    after_response,
                } = compile_step_hooks(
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
                    #[cfg(any(feature = "scripting", feature = "wasm-hooks"))]
                    before_request,
                    #[cfg(any(feature = "scripting", feature = "wasm-hooks"))]
                    after_response,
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

        #[cfg(feature = "telemetry")]
        let allow_metrics_server = options.allow_metrics_server;
        #[cfg(feature = "telemetry")]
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
            #[cfg(feature = "telemetry")]
            allow_metrics_server,
            #[cfg(feature = "telemetry")]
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
    pub fn metrics_server_addr(&self) -> Option<SocketAddr> {
        self.runtime.telemetry.as_ref().and_then(|tel| {
            *tel.active_metrics_server_addr
                .lock()
                .unwrap_or_else(|p| p.into_inner())
        })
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
        #[cfg(feature = "telemetry")]
        if let Some(tel) = &self.runtime.telemetry {
            if !self.runtime.allow_metrics_server && tel.metrics_server.is_some() {
                return Err(RunnerError::Config(ConfigError::SemanticValidation {
                    instance_path: "/telemetry/metrics_server".to_string(),
                    message: "telemetry.metrics_server is disabled by runner policy".to_string(),
                }));
            }
            if let Some(rw) = &tel.remote_write {
                validate_collector_url(&rw.endpoint, &tel.ssrf_policy)?;
            }
            if let Some(otlp) = &tel.otlp {
                validate_collector_url(&otlp.endpoint, &tel.ssrf_policy)?;
            }
        }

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
            #[cfg(any(feature = "scripting", feature = "wasm-hooks"))]
            let mut jump_count = 0usize;
            while step_idx < sc.steps.len() {
                let st = &sc.steps[step_idx];
                let step_start = Instant::now();
                match &st.compiled.kind {
                    CompiledStepKind::Http { .. } => {
                        #[allow(unused_mut)]
                        let (mut req, mut url) = match st.compiled.render_request(
                            st.compiled.target_base(&self.runtime.target_base),
                            &ctx,
                        ) {
                            Ok(r) => r,
                            Err(err) => {
                                all_ok = false;
                                trace_steps.push(SmokeStepTrace {
                                    scenario: sc.name.clone(),
                                    step: taint_guard.scrub_url(&st.compiled.label),
                                    method: st.compiled.method_str().to_string(),
                                    url: taint_guard.scrub_url(
                                        st.compiled.target_base(&self.runtime.target_base),
                                    ),
                                    status: None,
                                    duration_ms: step_start.elapsed().as_secs_f64() * 1000.0,
                                    request_headers: Vec::new(),
                                    response_headers: Vec::new(),
                                    response_body_snippet: None,
                                    error: Some(taint_guard.scrub_str(&err.to_string())),
                                });
                                break;
                            }
                        };
                        #[allow(unused_mut)]
                        let mut req_hdrs = header_map_to_pairs(&req.headers);
                        taint_step_request_headers(&self.runtime, &req_hdrs, &mut taint_guard);

                        #[cfg(any(feature = "scripting", feature = "wasm-hooks"))]
                        if let Some(hook) = &st.before_request {
                            let orig_path = req
                                .uri
                                .path_and_query()
                                .map_or_else(|| "/".to_string(), |pq| pq.as_str().to_string());
                            let orig_body = match &req.body {
                                RequestBody::Bytes(b) => String::from_utf8_lossy(b).into_owned(),
                                _ => String::new(),
                            };
                            let hook_req = HookRequest {
                                method: req.method.as_str().to_string(),
                                path: orig_path.clone(),
                                headers: pairs_to_btree(&req_hdrs),
                                body: orig_body.clone(),
                                vars: template_ctx_to_btree(&ctx),
                            };
                            match invoke_before_request(
                                &self.runtime,
                                sc,
                                hook,
                                hook_req,
                                &mut ctx,
                                &mut taint_guard,
                                &mut jump_count,
                            ) {
                                Ok((mutated, HookStepControl::Proceed)) => {
                                    let apply_res: Result<(), LifecycleError> = (|| {
                                        req.method = Method::from_bytes(mutated.method.as_bytes())
                                            .map_err(|e| LifecycleError::InvalidMethod {
                                                method: mutated.method.clone(),
                                                detail: e.to_string(),
                                            })?;
                                        if mutated.path != orig_path {
                                            url = join_target_and_path(
                                                st.compiled.target_base(&self.runtime.target_base),
                                                &mutated.path,
                                            );
                                            req.uri = url.parse::<Uri>().map_err(|e| {
                                                LifecycleError::InvalidUri {
                                                    uri: url.clone(),
                                                    detail: e.to_string(),
                                                }
                                            })?;
                                        }
                                        req.headers = btree_to_header_map(&mutated.headers)?;
                                        if mutated.body != orig_body {
                                            req.body = if mutated.body.is_empty() {
                                                RequestBody::Empty
                                            } else {
                                                RequestBody::Bytes(Bytes::from(mutated.body))
                                            };
                                        }
                                        Ok(())
                                    })(
                                    );
                                    if let Err(err) = apply_res {
                                        all_ok = false;
                                        trace_steps.push(SmokeStepTrace {
                                            scenario: sc.name.clone(),
                                            step: taint_guard.scrub_url(&st.compiled.label),
                                            method: req.method.as_str().to_string(),
                                            url: taint_guard.scrub_url(&url),
                                            status: None,
                                            duration_ms: step_start.elapsed().as_secs_f64()
                                                * 1000.0,
                                            request_headers: taint_guard.scrub_headers(&req_hdrs),
                                            response_headers: Vec::new(),
                                            response_body_snippet: None,
                                            error: Some(taint_guard.scrub_str(&err.to_string())),
                                        });
                                        break;
                                    }
                                    req_hdrs = header_map_to_pairs(&req.headers);
                                }
                                Ok((_, HookStepControl::SkipStep)) => {
                                    step_idx += 1;
                                    continue;
                                }
                                Ok((_, HookStepControl::JumpTo(next_idx))) => {
                                    step_idx = next_idx;
                                    continue;
                                }
                                Ok((_, HookStepControl::AbortIteration(reason))) => {
                                    all_ok = false;
                                    trace_steps.push(SmokeStepTrace {
                                        scenario: sc.name.clone(),
                                        step: taint_guard.scrub_url(&st.compiled.label),
                                        method: req.method.as_str().to_string(),
                                        url: taint_guard.scrub_url(&url),
                                        status: None,
                                        duration_ms: step_start.elapsed().as_secs_f64() * 1000.0,
                                        request_headers: taint_guard.scrub_headers(&req_hdrs),
                                        response_headers: Vec::new(),
                                        response_body_snippet: None,
                                        error: Some(taint_guard.scrub_str(&reason)),
                                    });
                                    break;
                                }
                                Err(err_msg) => {
                                    all_ok = false;
                                    trace_steps.push(SmokeStepTrace {
                                        scenario: sc.name.clone(),
                                        step: taint_guard.scrub_url(&st.compiled.label),
                                        method: req.method.as_str().to_string(),
                                        url: taint_guard.scrub_url(&url),
                                        status: None,
                                        duration_ms: step_start.elapsed().as_secs_f64() * 1000.0,
                                        request_headers: taint_guard.scrub_headers(&req_hdrs),
                                        response_headers: Vec::new(),
                                        response_body_snippet: None,
                                        error: Some(taint_guard.scrub_str(&err_msg)),
                                    });
                                    break;
                                }
                            }
                        }

                        #[cfg(feature = "http3")]
                        if st.compiled.protocol == SpecKind::Http3
                            && let Some(h3_client) = self.runtime.h3_client_for(&st.compiled)
                        {
                            let h3_cfg = H3Config {
                                uri: req.uri,
                                method: req.method,
                                headers: req.headers,
                                body: match req.body {
                                    crate::transport::RequestBody::Bytes(b) => Some(b),
                                    _ => None,
                                },
                                scenario: sc.name.clone(),
                                step: st.compiled.label.clone(),
                            };
                            let mut sig_rx = self.runtime.shutdown_signal.subscribe();
                            let h3_res = tokio::select! {
                                biased;
                                _ = wait_for_stop(&mut sig_rx) => Err(H3AttemptError::Interrupted),
                                res = h3_client.send_request(&h3_cfg, 0) => {
                                    res.map_err(H3AttemptError::Protocol)
                                }
                            };
                            match h3_res {
                                Ok(resp) => {
                                    let status = resp.status.as_u16();
                                    let resp_hdrs = header_map_to_pairs(&resp.headers);
                                    #[cfg(any(feature = "scripting", feature = "wasm-hooks"))]
                                    let mut after_jump: Option<
                                        usize,
                                    > = None;
                                    #[cfg(any(feature = "scripting", feature = "wasm-hooks"))]
                                    let mut after_skip = false;
                                    #[cfg(any(feature = "scripting", feature = "wasm-hooks"))]
                                    if let Some(hook) = &st.after_response {
                                        // Hooks can abort before extraction runs; taint secret extracts first.
                                        taint_secret_extracts(
                                            &mut taint_guard,
                                            &st.compiled.extracts,
                                            &resp_hdrs,
                                            serde_json::from_slice::<Value>(&resp.body)
                                                .ok()
                                                .as_ref(),
                                        );
                                        let hook_resp = HookResponse {
                                            status,
                                            headers: pairs_to_btree(&resp_hdrs),
                                            body: String::from_utf8_lossy(&resp.body).into_owned(),
                                            vars: template_ctx_to_btree(&ctx),
                                        };
                                        match invoke_after_response(
                                            &self.runtime,
                                            sc,
                                            hook,
                                            hook_resp,
                                            &mut ctx,
                                            &mut taint_guard,
                                            &mut jump_count,
                                        ) {
                                            Ok(HookStepControl::Proceed) => {}
                                            Ok(HookStepControl::SkipStep) => {
                                                after_skip = true;
                                            }
                                            Ok(HookStepControl::JumpTo(next_idx)) => {
                                                after_jump = Some(next_idx);
                                            }
                                            Ok(HookStepControl::AbortIteration(reason)) => {
                                                all_ok = false;
                                                trace_steps.push(SmokeStepTrace {
                                                    scenario: sc.name.clone(),
                                                    step: taint_guard.scrub_url(&st.compiled.label),
                                                    method: h3_cfg.method.as_str().to_string(),
                                                    url: taint_guard.scrub_url(&url),
                                                    status: Some(status),
                                                    duration_ms: resp
                                                        .request_duration
                                                        .as_secs_f64()
                                                        * 1000.0,
                                                    request_headers: taint_guard
                                                        .scrub_headers(&req_hdrs),
                                                    response_headers: taint_guard
                                                        .scrub_headers(&resp_hdrs),
                                                    response_body_snippet: None,
                                                    error: Some(taint_guard.scrub_str(&reason)),
                                                });
                                                break;
                                            }
                                            Err(err_msg) => {
                                                all_ok = false;
                                                trace_steps.push(SmokeStepTrace {
                                                    scenario: sc.name.clone(),
                                                    step: taint_guard.scrub_url(&st.compiled.label),
                                                    method: h3_cfg.method.as_str().to_string(),
                                                    url: taint_guard.scrub_url(&url),
                                                    status: Some(status),
                                                    duration_ms: resp
                                                        .request_duration
                                                        .as_secs_f64()
                                                        * 1000.0,
                                                    request_headers: taint_guard
                                                        .scrub_headers(&req_hdrs),
                                                    response_headers: taint_guard
                                                        .scrub_headers(&resp_hdrs),
                                                    response_body_snippet: None,
                                                    error: Some(taint_guard.scrub_str(&err_msg)),
                                                });
                                                break;
                                            }
                                        }
                                    }

                                    #[cfg(any(feature = "scripting", feature = "wasm-hooks"))]
                                    let skip_eval = after_skip || after_jump.is_some();
                                    #[cfg(not(any(
                                        feature = "scripting",
                                        feature = "wasm-hooks"
                                    )))]
                                    let skip_eval = false;

                                    let mut step_err = None;
                                    if !skip_eval {
                                        let json_body: Option<Value> =
                                            serde_json::from_slice(&resp.body).ok();
                                        let extract_err = taint_and_apply_extracts(
                                            &mut taint_guard,
                                            &mut ctx,
                                            &st.compiled.label,
                                            &st.compiled.extracts,
                                            json_body.as_ref(),
                                            &resp_hdrs,
                                        );
                                        if let Err(chk_err) = evaluate_compiled_checks(
                                            &st.compiled.checks,
                                            status,
                                            json_body.as_ref(),
                                        ) {
                                            all_ok = false;
                                            step_err =
                                                Some(taint_guard.scrub_str(&chk_err.to_string()));
                                        } else if st.compiled.checks.is_empty() && status >= 400 {
                                            all_ok = false;
                                            step_err = Some(format!("HTTP {status}"));
                                        }

                                        if let Some(ext_err) = extract_err {
                                            all_ok = false;
                                            step_err =
                                                Some(taint_guard.scrub_str(&ext_err.to_string()));
                                        }
                                    }

                                    let body_text = if resp.body.is_empty() {
                                        None
                                    } else {
                                        let raw = String::from_utf8_lossy(
                                            &resp.body[..resp.body.len().min(512)],
                                        );
                                        let scrubbed = taint_guard.scrub_str(&raw);
                                        Some(truncate_utf8(&scrubbed, 512).to_owned())
                                    };
                                    let alt_svc_strs: Vec<String> = resp
                                        .headers
                                        .get_all(http::header::ALT_SVC)
                                        .iter()
                                        .filter_map(|v| v.to_str().ok())
                                        .map(|s| taint_guard.scrub_str(s))
                                        .collect();
                                    let summary_json = serde_json::json!({
                                        "negotiated_alpn": resp.negotiated_alpn,
                                        "quic_handshake_ms": resp.quic_handshake_duration.as_secs_f64() * 1000.0,
                                        "alt_svc": alt_svc_strs,
                                        "body": body_text,
                                    });
                                    let body_snip = serde_json::to_string(&summary_json)
                                        .ok()
                                        .map(|s| taint_guard.scrub_str(truncate_utf8(&s, 1024)));

                                    trace_steps.push(SmokeStepTrace {
                                        scenario: sc.name.clone(),
                                        step: taint_guard.scrub_url(&st.compiled.label),
                                        method: h3_cfg.method.as_str().to_string(),
                                        url: taint_guard.scrub_url(&url),
                                        status: Some(status),
                                        duration_ms: resp.request_duration.as_secs_f64() * 1000.0,
                                        request_headers: taint_guard.scrub_headers(&req_hdrs),
                                        response_headers: taint_guard.scrub_headers(&resp_hdrs),
                                        response_body_snippet: body_snip,
                                        error: step_err,
                                    });
                                    #[cfg(any(feature = "scripting", feature = "wasm-hooks"))]
                                    if let Some(next_idx) = after_jump {
                                        step_idx = next_idx;
                                        continue;
                                    }
                                }
                                Err(err) => {
                                    all_ok = false;
                                    let err_msg = match err {
                                        H3AttemptError::Interrupted => "interrupted".to_string(),
                                        H3AttemptError::Protocol(e) => e.to_string(),
                                    };
                                    trace_steps.push(SmokeStepTrace {
                                        scenario: sc.name.clone(),
                                        step: taint_guard.scrub_url(&st.compiled.label),
                                        method: h3_cfg.method.as_str().to_string(),
                                        url: taint_guard.scrub_url(&url),
                                        status: None,
                                        duration_ms: step_start.elapsed().as_secs_f64() * 1000.0,
                                        request_headers: taint_guard.scrub_headers(&req_hdrs),
                                        response_headers: Vec::new(),
                                        response_body_snippet: None,
                                        error: Some(taint_guard.scrub_str(&err_msg)),
                                    });
                                    break;
                                }
                            }
                            step_idx += 1;
                            continue;
                        }

                        let req_method_str = req.method.as_str().to_string();
                        match execute_compiled_step(
                            &self.runtime.pool,
                            0,
                            0,
                            req,
                            Some(&cookies),
                            self.runtime.ssrf_policy.as_ref(),
                        )
                        .await
                        {
                            Ok(resp) => {
                                let status = resp.status.as_u16();
                                let resp_hdrs = header_map_to_pairs(&resp.headers);
                                #[cfg(any(feature = "scripting", feature = "wasm-hooks"))]
                                let mut after_jump: Option<usize> = None;
                                #[cfg(any(feature = "scripting", feature = "wasm-hooks"))]
                                let mut after_skip = false;
                                #[cfg(any(feature = "scripting", feature = "wasm-hooks"))]
                                if let Some(hook) = &st.after_response {
                                    // Hooks can abort before extraction runs; taint secret extracts first.
                                    taint_secret_extracts(
                                        &mut taint_guard,
                                        &st.compiled.extracts,
                                        &resp_hdrs,
                                        serde_json::from_slice::<Value>(&resp.body).ok().as_ref(),
                                    );
                                    let hook_resp = HookResponse {
                                        status,
                                        headers: pairs_to_btree(&resp_hdrs),
                                        body: String::from_utf8_lossy(&resp.body).into_owned(),
                                        vars: template_ctx_to_btree(&ctx),
                                    };
                                    match invoke_after_response(
                                        &self.runtime,
                                        sc,
                                        hook,
                                        hook_resp,
                                        &mut ctx,
                                        &mut taint_guard,
                                        &mut jump_count,
                                    ) {
                                        Ok(HookStepControl::Proceed) => {}
                                        Ok(HookStepControl::SkipStep) => {
                                            after_skip = true;
                                        }
                                        Ok(HookStepControl::JumpTo(next_idx)) => {
                                            after_jump = Some(next_idx);
                                        }
                                        Ok(HookStepControl::AbortIteration(reason)) => {
                                            all_ok = false;
                                            trace_steps.push(SmokeStepTrace {
                                                scenario: sc.name.clone(),
                                                step: taint_guard.scrub_url(&st.compiled.label),
                                                method: req_method_str,
                                                url: taint_guard.scrub_url(&url),
                                                status: Some(status),
                                                duration_ms: resp.duration.as_secs_f64() * 1000.0,
                                                request_headers: taint_guard
                                                    .scrub_headers(&req_hdrs),
                                                response_headers: taint_guard
                                                    .scrub_headers(&resp_hdrs),
                                                response_body_snippet: None,
                                                error: Some(taint_guard.scrub_str(&reason)),
                                            });
                                            break;
                                        }
                                        Err(err_msg) => {
                                            all_ok = false;
                                            trace_steps.push(SmokeStepTrace {
                                                scenario: sc.name.clone(),
                                                step: taint_guard.scrub_url(&st.compiled.label),
                                                method: req_method_str,
                                                url: taint_guard.scrub_url(&url),
                                                status: Some(status),
                                                duration_ms: resp.duration.as_secs_f64() * 1000.0,
                                                request_headers: taint_guard
                                                    .scrub_headers(&req_hdrs),
                                                response_headers: taint_guard
                                                    .scrub_headers(&resp_hdrs),
                                                response_body_snippet: None,
                                                error: Some(taint_guard.scrub_str(&err_msg)),
                                            });
                                            break;
                                        }
                                    }
                                }

                                #[cfg(any(feature = "scripting", feature = "wasm-hooks"))]
                                let skip_eval = after_skip || after_jump.is_some();
                                #[cfg(not(any(feature = "scripting", feature = "wasm-hooks")))]
                                let skip_eval = false;

                                let mut step_err = None;
                                if !skip_eval {
                                    let json_body: Option<Value> =
                                        serde_json::from_slice(&resp.body).ok();
                                    let extract_err = taint_and_apply_extracts(
                                        &mut taint_guard,
                                        &mut ctx,
                                        &st.compiled.label,
                                        &st.compiled.extracts,
                                        json_body.as_ref(),
                                        &resp_hdrs,
                                    );
                                    if let Err(chk_err) = evaluate_compiled_checks(
                                        &st.compiled.checks,
                                        status,
                                        json_body.as_ref(),
                                    ) {
                                        all_ok = false;
                                        step_err =
                                            Some(taint_guard.scrub_str(&chk_err.to_string()));
                                    } else if st.compiled.checks.is_empty() && status >= 400 {
                                        all_ok = false;
                                        step_err = Some(format!("HTTP {status}"));
                                    }

                                    if let Some(ext_err) = extract_err {
                                        all_ok = false;
                                        step_err =
                                            Some(taint_guard.scrub_str(&ext_err.to_string()));
                                    }
                                }

                                let body_snip = if resp.body.is_empty() {
                                    None
                                } else {
                                    let s = String::from_utf8_lossy(
                                        &resp.body[..resp.body.len().min(1024)],
                                    );
                                    Some(taint_guard.scrub_str(&s))
                                };

                                trace_steps.push(SmokeStepTrace {
                                    scenario: sc.name.clone(),
                                    step: taint_guard.scrub_url(&st.compiled.label),
                                    method: req_method_str,
                                    url: taint_guard.scrub_url(&url),
                                    status: Some(status),
                                    duration_ms: resp.duration.as_secs_f64() * 1000.0,
                                    request_headers: taint_guard.scrub_headers(&req_hdrs),
                                    response_headers: taint_guard.scrub_headers(&resp_hdrs),
                                    response_body_snippet: body_snip,
                                    error: step_err,
                                });
                                #[cfg(any(feature = "scripting", feature = "wasm-hooks"))]
                                if let Some(next_idx) = after_jump {
                                    step_idx = next_idx;
                                    continue;
                                }
                            }
                            Err(err) => {
                                all_ok = false;
                                trace_steps.push(SmokeStepTrace {
                                    scenario: sc.name.clone(),
                                    step: taint_guard.scrub_url(&st.compiled.label),
                                    method: req_method_str,
                                    url: taint_guard.scrub_url(&url),
                                    status: None,
                                    duration_ms: step_start.elapsed().as_secs_f64() * 1000.0,
                                    request_headers: taint_guard.scrub_headers(&req_hdrs),
                                    response_headers: Vec::new(),
                                    response_body_snippet: None,
                                    error: Some(taint_guard.scrub_str(&err.to_string())),
                                });
                                break;
                            }
                        }
                    }
                    #[cfg(feature = "protocols")]
                    CompiledStepKind::Grpc {
                        method,
                        calls_per_connection,
                        ..
                    } => {
                        #[allow(unused_mut)]
                        let mut rpc_method = method.clone();
                        #[allow(unused_mut)]
                        let mut url = join_target_and_path(
                            st.compiled.target_base(&self.runtime.target_base),
                            &rpc_method,
                        );
                        let rows = match next_stream_rows(
                            &self.runtime,
                            &st.compiled,
                            0,
                            &mut taint_guard,
                        )
                        .await
                        {
                            StreamRows::Rows(rows) => rows,
                            stop_or_error => {
                                // Smoke must not report success for a step it never ran.
                                let message = match stop_or_error {
                                    StreamRows::Error(message) => message,
                                    _ => "stream_feeder is exhausted (on_exhausted: stop)"
                                        .to_string(),
                                };
                                all_ok = false;
                                trace_steps.push(SmokeStepTrace {
                                    scenario: sc.name.clone(),
                                    step: taint_guard.scrub_url(&st.compiled.label),
                                    method: "GRPC".to_string(),
                                    url: taint_guard.scrub_url(&url),
                                    status: None,
                                    duration_ms: step_start.elapsed().as_secs_f64() * 1000.0,
                                    request_headers: Vec::new(),
                                    response_headers: Vec::new(),
                                    response_body_snippet: None,
                                    error: Some(taint_guard.scrub_str(&message)),
                                });
                                break;
                            }
                        };
                        #[allow(unused_mut)]
                        let (mut req_headers, mut req_json) =
                            match st.compiled.render_grpc_request(&ctx, &rows) {
                                Ok(r) => r,
                                Err(err) => {
                                    all_ok = false;
                                    trace_steps.push(SmokeStepTrace {
                                        scenario: sc.name.clone(),
                                        step: taint_guard.scrub_url(&st.compiled.label),
                                        method: "GRPC".to_string(),
                                        url: taint_guard.scrub_url(&url),
                                        status: None,
                                        duration_ms: step_start.elapsed().as_secs_f64() * 1000.0,
                                        request_headers: Vec::new(),
                                        response_headers: Vec::new(),
                                        response_body_snippet: None,
                                        error: Some(taint_guard.scrub_str(&err.to_string())),
                                    });
                                    break;
                                }
                            };
                        #[allow(unused_mut)]
                        let mut req_hdrs = header_map_to_pairs(&req_headers);
                        taint_step_request_headers(&self.runtime, &req_hdrs, &mut taint_guard);

                        #[cfg(any(feature = "scripting", feature = "wasm-hooks"))]
                        if let Some(hook) = &st.before_request {
                            let orig_path = rpc_method.clone();
                            let orig_body = serde_json::to_string(&req_json)
                                .unwrap_or_else(|_| "{}".to_string());
                            let hook_req = HookRequest {
                                method: "GRPC".to_string(),
                                path: orig_path.clone(),
                                headers: pairs_to_btree(&req_hdrs),
                                body: orig_body.clone(),
                                vars: template_ctx_to_btree(&ctx),
                            };
                            match invoke_before_request(
                                &self.runtime,
                                sc,
                                hook,
                                hook_req,
                                &mut ctx,
                                &mut taint_guard,
                                &mut jump_count,
                            ) {
                                Ok((mutated, HookStepControl::Proceed)) => {
                                    let apply_res: Result<(), LifecycleError> = (|| {
                                        if mutated.path != orig_path {
                                            rpc_method = mutated.path;
                                            url = join_target_and_path(
                                                st.compiled.target_base(&self.runtime.target_base),
                                                &rpc_method,
                                            );
                                        }
                                        req_headers = btree_to_header_map(&mutated.headers)?;
                                        if mutated.body != orig_body {
                                            req_json = if mutated.body.trim().is_empty() {
                                                serde_json::json!({})
                                            } else {
                                                serde_json::from_str(&mutated.body).map_err(
                                                    |e| LifecycleError::InvalidJsonPayload {
                                                        field: format!(
                                                            "{}/grpc/json",
                                                            st.compiled.label
                                                        ),
                                                        detail: e.to_string(),
                                                    },
                                                )?
                                            };
                                        }
                                        Ok(())
                                    })(
                                    );
                                    if let Err(err) = apply_res {
                                        all_ok = false;
                                        trace_steps.push(SmokeStepTrace {
                                            scenario: sc.name.clone(),
                                            step: taint_guard.scrub_url(&st.compiled.label),
                                            method: "GRPC".to_string(),
                                            url: taint_guard.scrub_url(&url),
                                            status: None,
                                            duration_ms: step_start.elapsed().as_secs_f64()
                                                * 1000.0,
                                            request_headers: taint_guard.scrub_headers(&req_hdrs),
                                            response_headers: Vec::new(),
                                            response_body_snippet: None,
                                            error: Some(taint_guard.scrub_str(&err.to_string())),
                                        });
                                        break;
                                    }
                                    req_hdrs = header_map_to_pairs(&req_headers);
                                }
                                Ok((_, HookStepControl::SkipStep)) => {
                                    step_idx += 1;
                                    continue;
                                }
                                Ok((_, HookStepControl::JumpTo(next_idx))) => {
                                    step_idx = next_idx;
                                    continue;
                                }
                                Ok((_, HookStepControl::AbortIteration(reason))) => {
                                    all_ok = false;
                                    trace_steps.push(SmokeStepTrace {
                                        scenario: sc.name.clone(),
                                        step: taint_guard.scrub_url(&st.compiled.label),
                                        method: "GRPC".to_string(),
                                        url: taint_guard.scrub_url(&url),
                                        status: None,
                                        duration_ms: step_start.elapsed().as_secs_f64() * 1000.0,
                                        request_headers: taint_guard.scrub_headers(&req_hdrs),
                                        response_headers: Vec::new(),
                                        response_body_snippet: None,
                                        error: Some(taint_guard.scrub_str(&reason)),
                                    });
                                    break;
                                }
                                Err(err_msg) => {
                                    all_ok = false;
                                    trace_steps.push(SmokeStepTrace {
                                        scenario: sc.name.clone(),
                                        step: taint_guard.scrub_url(&st.compiled.label),
                                        method: "GRPC".to_string(),
                                        url: taint_guard.scrub_url(&url),
                                        status: None,
                                        duration_ms: step_start.elapsed().as_secs_f64() * 1000.0,
                                        request_headers: taint_guard.scrub_headers(&req_hdrs),
                                        response_headers: Vec::new(),
                                        response_body_snippet: None,
                                        error: Some(taint_guard.scrub_str(&err_msg)),
                                    });
                                    break;
                                }
                            }
                        }

                        let client = match get_or_connect_grpc_client(
                            &self.runtime,
                            &st.compiled,
                            0,
                            *calls_per_connection,
                        )
                        .await
                        {
                            Ok(c) => c,
                            Err(err) => {
                                all_ok = false;
                                trace_steps.push(SmokeStepTrace {
                                    scenario: sc.name.clone(),
                                    step: taint_guard.scrub_url(&st.compiled.label),
                                    method: "GRPC".to_string(),
                                    url: taint_guard.scrub_url(&url),
                                    status: None,
                                    duration_ms: step_start.elapsed().as_secs_f64() * 1000.0,
                                    request_headers: taint_guard.scrub_headers(&req_hdrs),
                                    response_headers: Vec::new(),
                                    response_body_snippet: None,
                                    error: Some(taint_guard.scrub_str(&err.to_string())),
                                });
                                break;
                            }
                        };

                        match execute_grpc_call(
                            &client,
                            &st.compiled,
                            &rpc_method,
                            &req_json,
                            &req_headers,
                            true,
                        )
                        .await
                        {
                            Ok(GrpcCallResult {
                                call: outcome,
                                stream,
                            }) => {
                                let status_u16 = u16::try_from(outcome.status_code).ok();
                                let resp_hdrs = header_map_to_pairs(&outcome.metadata);
                                let make_body_snip = |guard: &EphemeralTaintGuard<'_>| {
                                    if let Some(json) = &outcome.response_json {
                                        serde_json::to_string(json).ok().map(|s| {
                                            let trunc = truncate_utf8(&s, 1024);
                                            guard.scrub_str(trunc)
                                        })
                                    } else if !outcome.status_message.is_empty() {
                                        Some(guard.scrub_str(truncate_utf8(
                                            &outcome.status_message,
                                            1024,
                                        )))
                                    } else {
                                        None
                                    }
                                };

                                #[cfg(any(feature = "scripting", feature = "wasm-hooks"))]
                                let mut after_jump: Option<usize> = None;
                                #[cfg(any(feature = "scripting", feature = "wasm-hooks"))]
                                let mut after_skip = false;
                                #[cfg(any(feature = "scripting", feature = "wasm-hooks"))]
                                if let Some(hook) = &st.after_response {
                                    // Hooks can abort before extraction runs; taint secret extracts first.
                                    taint_secret_extracts(
                                        &mut taint_guard,
                                        &st.compiled.extracts,
                                        &resp_hdrs,
                                        outcome.response_json.as_ref(),
                                    );
                                    let resp_body_str = outcome
                                        .response_json
                                        .as_ref()
                                        .and_then(|v| serde_json::to_string(v).ok())
                                        .unwrap_or_else(|| outcome.status_message.clone());
                                    let hook_resp = HookResponse {
                                        status: status_u16.unwrap_or(u16::MAX),
                                        headers: pairs_to_btree(&resp_hdrs),
                                        body: resp_body_str,
                                        vars: template_ctx_to_btree(&ctx),
                                    };
                                    match invoke_after_response(
                                        &self.runtime,
                                        sc,
                                        hook,
                                        hook_resp,
                                        &mut ctx,
                                        &mut taint_guard,
                                        &mut jump_count,
                                    ) {
                                        Ok(HookStepControl::Proceed) => {}
                                        Ok(HookStepControl::SkipStep) => {
                                            after_skip = true;
                                        }
                                        Ok(HookStepControl::JumpTo(next_idx)) => {
                                            after_jump = Some(next_idx);
                                        }
                                        Ok(HookStepControl::AbortIteration(reason)) => {
                                            all_ok = false;
                                            trace_steps.push(SmokeStepTrace {
                                                scenario: sc.name.clone(),
                                                step: taint_guard.scrub_url(&st.compiled.label),
                                                method: "GRPC".to_string(),
                                                url: taint_guard.scrub_url(&url),
                                                status: status_u16,
                                                duration_ms: outcome.latency.as_secs_f64() * 1000.0,
                                                request_headers: taint_guard
                                                    .scrub_headers(&req_hdrs),
                                                response_headers: taint_guard
                                                    .scrub_headers(&resp_hdrs),
                                                response_body_snippet: make_body_snip(&taint_guard),
                                                error: Some(taint_guard.scrub_str(&reason)),
                                            });
                                            break;
                                        }
                                        Err(err_msg) => {
                                            all_ok = false;
                                            trace_steps.push(SmokeStepTrace {
                                                scenario: sc.name.clone(),
                                                step: taint_guard.scrub_url(&st.compiled.label),
                                                method: "GRPC".to_string(),
                                                url: taint_guard.scrub_url(&url),
                                                status: status_u16,
                                                duration_ms: outcome.latency.as_secs_f64() * 1000.0,
                                                request_headers: taint_guard
                                                    .scrub_headers(&req_hdrs),
                                                response_headers: taint_guard
                                                    .scrub_headers(&resp_hdrs),
                                                response_body_snippet: make_body_snip(&taint_guard),
                                                error: Some(taint_guard.scrub_str(&err_msg)),
                                            });
                                            break;
                                        }
                                    }
                                }

                                #[cfg(any(feature = "scripting", feature = "wasm-hooks"))]
                                let skip_eval = after_skip || after_jump.is_some();
                                #[cfg(not(any(feature = "scripting", feature = "wasm-hooks")))]
                                let skip_eval = false;

                                let mut step_err = None;
                                if !skip_eval {
                                    let extract_err = taint_and_apply_extracts(
                                        &mut taint_guard,
                                        &mut ctx,
                                        &st.compiled.label,
                                        &st.compiled.extracts,
                                        outcome.response_json.as_ref(),
                                        &resp_hdrs,
                                    );
                                    if let Err(chk_err) = evaluate_grpc_result_checks(
                                        &st.compiled.checks,
                                        &outcome,
                                        stream.as_ref(),
                                    ) {
                                        all_ok = false;
                                        step_err =
                                            Some(taint_guard.scrub_str(&chk_err.to_string()));
                                    } else if st.compiled.checks.is_empty()
                                        && outcome.status_code != 0
                                    {
                                        all_ok = false;
                                        let msg = if outcome.status_message.is_empty() {
                                            format!("gRPC status {}", outcome.status_code)
                                        } else {
                                            format!(
                                                "gRPC status {}: {}",
                                                outcome.status_code, outcome.status_message
                                            )
                                        };
                                        step_err = Some(taint_guard.scrub_str(&msg));
                                    }

                                    if let Some(ext_err) = extract_err {
                                        all_ok = false;
                                        step_err =
                                            Some(taint_guard.scrub_str(&ext_err.to_string()));
                                    }
                                }

                                trace_steps.push(SmokeStepTrace {
                                    scenario: sc.name.clone(),
                                    step: taint_guard.scrub_url(&st.compiled.label),
                                    method: "GRPC".to_string(),
                                    url: taint_guard.scrub_url(&url),
                                    status: status_u16,
                                    duration_ms: outcome.latency.as_secs_f64() * 1000.0,
                                    request_headers: taint_guard.scrub_headers(&req_hdrs),
                                    response_headers: taint_guard.scrub_headers(&resp_hdrs),
                                    response_body_snippet: make_body_snip(&taint_guard),
                                    error: step_err,
                                });
                                #[cfg(any(feature = "scripting", feature = "wasm-hooks"))]
                                if let Some(next_idx) = after_jump {
                                    step_idx = next_idx;
                                    continue;
                                }
                            }
                            Err(err) => {
                                invalidate_grpc_client(&self.runtime, &st.compiled, 0).await;
                                all_ok = false;
                                trace_steps.push(SmokeStepTrace {
                                    scenario: sc.name.clone(),
                                    step: taint_guard.scrub_url(&st.compiled.label),
                                    method: "GRPC".to_string(),
                                    url: taint_guard.scrub_url(&url),
                                    status: None,
                                    duration_ms: step_start.elapsed().as_secs_f64() * 1000.0,
                                    request_headers: taint_guard.scrub_headers(&req_hdrs),
                                    response_headers: Vec::new(),
                                    response_body_snippet: None,
                                    error: Some(taint_guard.scrub_str(&err.to_string())),
                                });
                                break;
                            }
                        }
                    }
                    #[cfg(feature = "protocols")]
                    CompiledStepKind::Ws {
                        frames,
                        ping_interval,
                        send_interval,
                        ..
                    } => {
                        #[allow(unused_mut)]
                        let (mut uri, mut req_headers, mut payload, mut url) =
                            match st.compiled.render_ws_request(
                                st.compiled.target_base(&self.runtime.target_base),
                                &ctx,
                            ) {
                                Ok(r) => r,
                                Err(err) => {
                                    all_ok = false;
                                    trace_steps.push(SmokeStepTrace {
                                        scenario: sc.name.clone(),
                                        step: taint_guard.scrub_url(&st.compiled.label),
                                        method: "WS".to_string(),
                                        url: taint_guard.scrub_url(
                                            st.compiled.target_base(&self.runtime.target_base),
                                        ),
                                        status: None,
                                        duration_ms: step_start.elapsed().as_secs_f64() * 1000.0,
                                        request_headers: Vec::new(),
                                        response_headers: Vec::new(),
                                        response_body_snippet: None,
                                        error: Some(taint_guard.scrub_str(&err.to_string())),
                                    });
                                    break;
                                }
                            };
                        #[allow(unused_mut)]
                        let mut req_hdrs = header_map_to_pairs(&req_headers);
                        taint_step_request_headers(&self.runtime, &req_hdrs, &mut taint_guard);

                        #[cfg(any(feature = "scripting", feature = "wasm-hooks"))]
                        if let Some(hook) = &st.before_request {
                            let orig_path = uri
                                .path_and_query()
                                .map_or_else(|| "/".to_string(), |pq| pq.as_str().to_string());
                            let orig_body = ws_payload_text(&payload);
                            let hook_req = HookRequest {
                                method: "WS".to_string(),
                                path: orig_path.clone(),
                                headers: pairs_to_btree(&req_hdrs),
                                body: orig_body.clone(),
                                vars: template_ctx_to_btree(&ctx),
                            };
                            match invoke_before_request(
                                &self.runtime,
                                sc,
                                hook,
                                hook_req,
                                &mut ctx,
                                &mut taint_guard,
                                &mut jump_count,
                            ) {
                                Ok((mutated, HookStepControl::Proceed)) => {
                                    let apply_res: Result<(), LifecycleError> = (|| {
                                        if mutated.path != orig_path {
                                            url = join_target_and_path(
                                                st.compiled.target_base(&self.runtime.target_base),
                                                &mutated.path,
                                            );
                                            uri = url.parse::<Uri>().map_err(|e| {
                                                LifecycleError::InvalidUri {
                                                    uri: url.clone(),
                                                    detail: e.to_string(),
                                                }
                                            })?;
                                        }
                                        req_headers = btree_to_header_map(&mutated.headers)?;
                                        if mutated.body != orig_body {
                                            payload = replace_ws_payload(&payload, mutated.body)?;
                                        }
                                        Ok(())
                                    })(
                                    );
                                    if let Err(err) = apply_res {
                                        all_ok = false;
                                        trace_steps.push(SmokeStepTrace {
                                            scenario: sc.name.clone(),
                                            step: taint_guard.scrub_url(&st.compiled.label),
                                            method: "WS".to_string(),
                                            url: taint_guard.scrub_url(&url),
                                            status: None,
                                            duration_ms: step_start.elapsed().as_secs_f64()
                                                * 1000.0,
                                            request_headers: taint_guard.scrub_headers(&req_hdrs),
                                            response_headers: Vec::new(),
                                            response_body_snippet: None,
                                            error: Some(taint_guard.scrub_str(&err.to_string())),
                                        });
                                        break;
                                    }
                                    req_hdrs = header_map_to_pairs(&req_headers);
                                }
                                Ok((_, HookStepControl::SkipStep)) => {
                                    step_idx += 1;
                                    continue;
                                }
                                Ok((_, HookStepControl::JumpTo(next_idx))) => {
                                    step_idx = next_idx;
                                    continue;
                                }
                                Ok((_, HookStepControl::AbortIteration(reason))) => {
                                    all_ok = false;
                                    trace_steps.push(SmokeStepTrace {
                                        scenario: sc.name.clone(),
                                        step: taint_guard.scrub_url(&st.compiled.label),
                                        method: "WS".to_string(),
                                        url: taint_guard.scrub_url(&url),
                                        status: None,
                                        duration_ms: step_start.elapsed().as_secs_f64() * 1000.0,
                                        request_headers: taint_guard.scrub_headers(&req_hdrs),
                                        response_headers: Vec::new(),
                                        response_body_snippet: None,
                                        error: Some(taint_guard.scrub_str(&reason)),
                                    });
                                    break;
                                }
                                Err(err_msg) => {
                                    all_ok = false;
                                    trace_steps.push(SmokeStepTrace {
                                        scenario: sc.name.clone(),
                                        step: taint_guard.scrub_url(&st.compiled.label),
                                        method: "WS".to_string(),
                                        url: taint_guard.scrub_url(&url),
                                        status: None,
                                        duration_ms: step_start.elapsed().as_secs_f64() * 1000.0,
                                        request_headers: taint_guard.scrub_headers(&req_hdrs),
                                        response_headers: Vec::new(),
                                        response_body_snippet: None,
                                        error: Some(taint_guard.scrub_str(&err_msg)),
                                    });
                                    break;
                                }
                            }
                        }

                        let sig_rx = self.runtime.shutdown_signal.subscribe();

                        if let WsFramePayload::GraphQl(sub) = &payload
                            && let Some(init) = &sub.init
                        {
                            taint_guard.taint_and_scrub_auth_json(init);
                        }
                        match execute_ws_step(
                            self.runtime.connector_for(&st.compiled),
                            None,
                            st.compiled.target_base(&self.runtime.target_base),
                            &uri,
                            &req_headers,
                            &payload,
                            *frames,
                            *ping_interval,
                            *send_interval,
                            0,
                            sig_rx,
                        )
                        .await
                        {
                            Ok(ws_out) => {
                                let resp_hdrs = header_map_to_pairs(&ws_out.upgrade_headers);
                                let make_body_snip = |guard: &EphemeralTaintGuard<'_>| {
                                    let last_frame = ws_out.last_frame_text.as_deref().map(|s| {
                                        let scrubbed = guard.scrub_str(s);
                                        truncate_utf8(&scrubbed, 512).to_owned()
                                    });
                                    let summary_json = serde_json::json!({
                                        "frames_sent": ws_out.frames_sent,
                                        "frames_received": ws_out.frames_received,
                                        "pings_sent": ws_out.pings_sent,
                                        "pongs_received": ws_out.pongs_received,
                                        "last_frame": last_frame,
                                    });
                                    serde_json::to_string(&summary_json)
                                        .ok()
                                        .map(|s| guard.scrub_str(truncate_utf8(&s, 1024)))
                                };

                                #[cfg(any(feature = "scripting", feature = "wasm-hooks"))]
                                let mut after_jump: Option<usize> = None;
                                #[cfg(any(feature = "scripting", feature = "wasm-hooks"))]
                                let mut after_skip = false;
                                #[cfg(any(feature = "scripting", feature = "wasm-hooks"))]
                                if let Some(hook) = &st.after_response {
                                    // Hooks can abort before extraction runs; taint secret extracts first.
                                    taint_secret_extracts(
                                        &mut taint_guard,
                                        &st.compiled.extracts,
                                        &resp_hdrs,
                                        ws_out
                                            .last_frame_text
                                            .as_deref()
                                            .and_then(|t| serde_json::from_str::<Value>(t).ok())
                                            .as_ref(),
                                    );
                                    let resp_body = ws_out
                                        .last_frame_text
                                        .clone()
                                        .or_else(|| {
                                            ws_out
                                                .last_frame_payload
                                                .as_deref()
                                                .map(|b| String::from_utf8_lossy(b).into_owned())
                                        })
                                        .unwrap_or_default();
                                    let hook_resp = HookResponse {
                                        status: 101,
                                        headers: pairs_to_btree(&resp_hdrs),
                                        body: resp_body,
                                        vars: template_ctx_to_btree(&ctx),
                                    };
                                    match invoke_after_response(
                                        &self.runtime,
                                        sc,
                                        hook,
                                        hook_resp,
                                        &mut ctx,
                                        &mut taint_guard,
                                        &mut jump_count,
                                    ) {
                                        Ok(HookStepControl::Proceed) => {}
                                        Ok(HookStepControl::SkipStep) => {
                                            after_skip = true;
                                        }
                                        Ok(HookStepControl::JumpTo(next_idx)) => {
                                            after_jump = Some(next_idx);
                                        }
                                        Ok(HookStepControl::AbortIteration(reason)) => {
                                            all_ok = false;
                                            trace_steps.push(SmokeStepTrace {
                                                scenario: sc.name.clone(),
                                                step: taint_guard.scrub_url(&st.compiled.label),
                                                method: "WS".to_string(),
                                                url: taint_guard.scrub_url(&url),
                                                status: Some(101),
                                                duration_ms: ws_out.total_duration.as_secs_f64()
                                                    * 1000.0,
                                                request_headers: taint_guard
                                                    .scrub_headers(&req_hdrs),
                                                response_headers: taint_guard
                                                    .scrub_headers(&resp_hdrs),
                                                response_body_snippet: make_body_snip(&taint_guard),
                                                error: Some(taint_guard.scrub_str(&reason)),
                                            });
                                            break;
                                        }
                                        Err(err_msg) => {
                                            all_ok = false;
                                            trace_steps.push(SmokeStepTrace {
                                                scenario: sc.name.clone(),
                                                step: taint_guard.scrub_url(&st.compiled.label),
                                                method: "WS".to_string(),
                                                url: taint_guard.scrub_url(&url),
                                                status: Some(101),
                                                duration_ms: ws_out.total_duration.as_secs_f64()
                                                    * 1000.0,
                                                request_headers: taint_guard
                                                    .scrub_headers(&req_hdrs),
                                                response_headers: taint_guard
                                                    .scrub_headers(&resp_hdrs),
                                                response_body_snippet: make_body_snip(&taint_guard),
                                                error: Some(taint_guard.scrub_str(&err_msg)),
                                            });
                                            break;
                                        }
                                    }
                                }

                                #[cfg(any(feature = "scripting", feature = "wasm-hooks"))]
                                let skip_eval = after_skip || after_jump.is_some();
                                #[cfg(not(any(feature = "scripting", feature = "wasm-hooks")))]
                                let skip_eval = false;

                                let mut step_err = None;
                                if !skip_eval {
                                    let json_body: Option<Value> = ws_out
                                        .last_frame_payload
                                        .as_deref()
                                        .and_then(|b| serde_json::from_slice(b).ok());
                                    let extract_err = taint_and_apply_extracts(
                                        &mut taint_guard,
                                        &mut ctx,
                                        &st.compiled.label,
                                        &st.compiled.extracts,
                                        json_body.as_ref(),
                                        &resp_hdrs,
                                    );
                                    let gql_check_res = if let Some(gql) = ws_out.graphql.as_ref() {
                                        evaluate_compiled_ws_subscription_checks(
                                            &st.compiled.checks,
                                            gql.events_total,
                                            gql.errored,
                                            gql.error_payload.as_ref(),
                                            json_body.as_ref(),
                                        )
                                    } else {
                                        evaluate_compiled_ws_checks(
                                            &st.compiled.checks,
                                            None,
                                            json_body.as_ref(),
                                        )
                                    };
                                    if let Err(chk_err) = gql_check_res {
                                        all_ok = false;
                                        step_err =
                                            Some(taint_guard.scrub_str(&chk_err.to_string()));
                                    } else if let Some(msg) = subscription_error(&ws_out) {
                                        all_ok = false;
                                        step_err = Some(taint_guard.scrub_str(&msg));
                                    }
                                    if let Some(ext_err) = extract_err {
                                        all_ok = false;
                                        step_err =
                                            Some(taint_guard.scrub_str(&ext_err.to_string()));
                                    }
                                }

                                trace_steps.push(SmokeStepTrace {
                                    scenario: sc.name.clone(),
                                    step: taint_guard.scrub_url(&st.compiled.label),
                                    method: "WS".to_string(),
                                    url: taint_guard.scrub_url(&url),
                                    status: Some(101),
                                    duration_ms: ws_out.total_duration.as_secs_f64() * 1000.0,
                                    request_headers: taint_guard.scrub_headers(&req_hdrs),
                                    response_headers: taint_guard.scrub_headers(&resp_hdrs),
                                    response_body_snippet: make_body_snip(&taint_guard),
                                    error: step_err,
                                });
                                #[cfg(any(feature = "scripting", feature = "wasm-hooks"))]
                                if let Some(next_idx) = after_jump {
                                    step_idx = next_idx;
                                    continue;
                                }
                            }
                            Err(WsAttemptError::Protocol(ProtocolError::WsUpgradeHttp {
                                status,
                                headers,
                                body_snippet,
                                message,
                            })) => {
                                all_ok = false;
                                let resp_hdrs = header_map_to_pairs(&headers);
                                let body_snip = body_snippet
                                    .as_deref()
                                    .map(|s| taint_guard.scrub_str(truncate_utf8(s, 1024)));
                                trace_steps.push(SmokeStepTrace {
                                    scenario: sc.name.clone(),
                                    step: taint_guard.scrub_url(&st.compiled.label),
                                    method: "WS".to_string(),
                                    url: taint_guard.scrub_url(&url),
                                    status: Some(status),
                                    duration_ms: step_start.elapsed().as_secs_f64() * 1000.0,
                                    request_headers: taint_guard.scrub_headers(&req_hdrs),
                                    response_headers: taint_guard.scrub_headers(&resp_hdrs),
                                    response_body_snippet: body_snip,
                                    error: Some(taint_guard.scrub_str(&message)),
                                });
                                break;
                            }
                            Err(err) => {
                                all_ok = false;
                                let err_msg = match err {
                                    WsAttemptError::Interrupted => "interrupted".to_string(),
                                    WsAttemptError::Protocol(e) => e.to_string(),
                                };
                                trace_steps.push(SmokeStepTrace {
                                    scenario: sc.name.clone(),
                                    step: taint_guard.scrub_url(&st.compiled.label),
                                    method: "WS".to_string(),
                                    url: taint_guard.scrub_url(&url),
                                    status: None,
                                    duration_ms: step_start.elapsed().as_secs_f64() * 1000.0,
                                    request_headers: taint_guard.scrub_headers(&req_hdrs),
                                    response_headers: Vec::new(),
                                    response_body_snippet: None,
                                    error: Some(taint_guard.scrub_str(&err_msg)),
                                });
                                break;
                            }
                        }
                    }
                    #[cfg(feature = "protocols")]
                    CompiledStepKind::Sse {
                        max_events,
                        collect_events,
                        graphql,
                        ..
                    } => {
                        #[allow(unused_mut)]
                        let (mut method, mut uri, mut req_headers, mut req_body, mut url) =
                            match st.compiled.render_sse_request(
                                st.compiled.target_base(&self.runtime.target_base),
                                &ctx,
                            ) {
                                Ok(r) => r,
                                Err(err) => {
                                    all_ok = false;
                                    trace_steps.push(SmokeStepTrace {
                                        scenario: sc.name.clone(),
                                        step: taint_guard.scrub_url(&st.compiled.label),
                                        method: st.compiled.method_str().to_string(),
                                        url: taint_guard.scrub_url(
                                            st.compiled.target_base(&self.runtime.target_base),
                                        ),
                                        status: None,
                                        duration_ms: step_start.elapsed().as_secs_f64() * 1000.0,
                                        request_headers: Vec::new(),
                                        response_headers: Vec::new(),
                                        response_body_snippet: None,
                                        error: Some(taint_guard.scrub_str(&err.to_string())),
                                    });
                                    break;
                                }
                            };
                        #[allow(unused_mut)]
                        let mut req_hdrs = header_map_to_pairs(&req_headers);
                        taint_step_request_headers(&self.runtime, &req_hdrs, &mut taint_guard);

                        #[cfg(any(feature = "scripting", feature = "wasm-hooks"))]
                        if let Some(hook) = &st.before_request {
                            let orig_path = uri
                                .path_and_query()
                                .map_or_else(|| "/".to_string(), |pq| pq.as_str().to_string());
                            let orig_body = req_body
                                .as_deref()
                                .map(|b| String::from_utf8_lossy(b).into_owned())
                                .unwrap_or_default();
                            let hook_req = HookRequest {
                                method: method.as_str().to_string(),
                                path: orig_path.clone(),
                                headers: pairs_to_btree(&req_hdrs),
                                body: orig_body.clone(),
                                vars: template_ctx_to_btree(&ctx),
                            };
                            match invoke_before_request(
                                &self.runtime,
                                sc,
                                hook,
                                hook_req,
                                &mut ctx,
                                &mut taint_guard,
                                &mut jump_count,
                            ) {
                                Ok((mutated, HookStepControl::Proceed)) => {
                                    let apply_res: Result<(), LifecycleError> = (|| {
                                        method = Method::from_bytes(mutated.method.as_bytes())
                                            .map_err(|e| LifecycleError::InvalidMethod {
                                                method: mutated.method.clone(),
                                                detail: e.to_string(),
                                            })?;
                                        if mutated.path != orig_path {
                                            url = join_target_and_path(
                                                st.compiled.target_base(&self.runtime.target_base),
                                                &mutated.path,
                                            );
                                            uri = url.parse::<Uri>().map_err(|e| {
                                                LifecycleError::InvalidUri {
                                                    uri: url.clone(),
                                                    detail: e.to_string(),
                                                }
                                            })?;
                                        }
                                        req_headers = btree_to_header_map(&mutated.headers)?;
                                        if mutated.body != orig_body {
                                            req_body = if mutated.body.is_empty() {
                                                None
                                            } else {
                                                Some(Bytes::from(mutated.body))
                                            };
                                        }
                                        Ok(())
                                    })(
                                    );
                                    if let Err(err) = apply_res {
                                        all_ok = false;
                                        trace_steps.push(SmokeStepTrace {
                                            scenario: sc.name.clone(),
                                            step: taint_guard.scrub_url(&st.compiled.label),
                                            method: method.as_str().to_string(),
                                            url: taint_guard.scrub_url(&url),
                                            status: None,
                                            duration_ms: step_start.elapsed().as_secs_f64()
                                                * 1000.0,
                                            request_headers: taint_guard.scrub_headers(&req_hdrs),
                                            response_headers: Vec::new(),
                                            response_body_snippet: None,
                                            error: Some(taint_guard.scrub_str(&err.to_string())),
                                        });
                                        break;
                                    }
                                    req_hdrs = header_map_to_pairs(&req_headers);
                                }
                                Ok((_, HookStepControl::SkipStep)) => {
                                    step_idx += 1;
                                    continue;
                                }
                                Ok((_, HookStepControl::JumpTo(next_idx))) => {
                                    step_idx = next_idx;
                                    continue;
                                }
                                Ok((_, HookStepControl::AbortIteration(reason))) => {
                                    all_ok = false;
                                    trace_steps.push(SmokeStepTrace {
                                        scenario: sc.name.clone(),
                                        step: taint_guard.scrub_url(&st.compiled.label),
                                        method: method.as_str().to_string(),
                                        url: taint_guard.scrub_url(&url),
                                        status: None,
                                        duration_ms: step_start.elapsed().as_secs_f64() * 1000.0,
                                        request_headers: taint_guard.scrub_headers(&req_hdrs),
                                        response_headers: Vec::new(),
                                        response_body_snippet: None,
                                        error: Some(taint_guard.scrub_str(&reason)),
                                    });
                                    break;
                                }
                                Err(err_msg) => {
                                    all_ok = false;
                                    trace_steps.push(SmokeStepTrace {
                                        scenario: sc.name.clone(),
                                        step: taint_guard.scrub_url(&st.compiled.label),
                                        method: method.as_str().to_string(),
                                        url: taint_guard.scrub_url(&url),
                                        status: None,
                                        duration_ms: step_start.elapsed().as_secs_f64() * 1000.0,
                                        request_headers: taint_guard.scrub_headers(&req_hdrs),
                                        response_headers: Vec::new(),
                                        response_body_snippet: None,
                                        error: Some(taint_guard.scrub_str(&err_msg)),
                                    });
                                    break;
                                }
                            }
                        }

                        let req_method_str = method.as_str().to_string();
                        let sse_cfg = SseConfig {
                            uri,
                            method,
                            headers: req_headers,
                            body: req_body,
                            max_events: *max_events,
                            collect_events: *collect_events,
                            graphql: *graphql,
                            scenario: sc.name.clone(),
                            step: st.compiled.label.clone(),
                        };
                        let mut sig_rx = self.runtime.shutdown_signal.subscribe();
                        let is_llm_step = step_is_llm(&st.compiled);
                        let sse_res = tokio::select! {
                            biased;
                            _ = wait_for_step_stop(&mut sig_rx, is_llm_step, self.runtime.graceful_stop) => Err(SseAttemptError::Interrupted),
                            res = run_sse_or_llm(&self.runtime, &st.compiled, &sse_cfg, 0, None) => res,
                        };

                        match sse_res {
                            Ok(summary) => {
                                let status = summary.status.as_u16();
                                let resp_hdrs = header_map_to_pairs(&summary.response_headers);
                                let json_body = sse_summary_to_json(&summary);
                                let make_body_snip = |guard: &EphemeralTaintGuard<'_>| {
                                    let last_event_data = summary
                                        .events
                                        .last()
                                        .and_then(|ev| std::str::from_utf8(&ev.data).ok())
                                        .map(|s| {
                                            let scrubbed = guard.scrub_str(s);
                                            truncate_utf8(&scrubbed, 512).to_owned()
                                        })
                                        .or_else(|| {
                                            summary.raw_error_body.as_deref().map(|b| {
                                                let raw = String::from_utf8_lossy(b);
                                                let scrubbed = guard.scrub_str(&raw);
                                                truncate_utf8(&scrubbed, 512).to_owned()
                                            })
                                        });
                                    let summary_json = serde_json::json!({
                                        "events_total": summary.events_total,
                                        "ttfe_ms": summary.ttfe.map(|d| d.as_secs_f64() * 1000.0),
                                        "completed_cleanly": summary.completed_cleanly,
                                        "bytes_received": summary.bytes_received,
                                        "last_event_data": last_event_data,
                                    });
                                    serde_json::to_string(&summary_json)
                                        .ok()
                                        .map(|s| guard.scrub_str(truncate_utf8(&s, 1024)))
                                };

                                #[cfg(any(feature = "scripting", feature = "wasm-hooks"))]
                                let mut after_jump: Option<usize> = None;
                                #[cfg(any(feature = "scripting", feature = "wasm-hooks"))]
                                let mut after_skip = false;
                                #[cfg(any(feature = "scripting", feature = "wasm-hooks"))]
                                if let Some(hook) = &st.after_response {
                                    // Hooks can abort before extraction runs; taint secret extracts first.
                                    taint_secret_extracts(
                                        &mut taint_guard,
                                        &st.compiled.extracts,
                                        &resp_hdrs,
                                        json_body.as_ref(),
                                    );
                                    let resp_body_str = json_body
                                        .as_ref()
                                        .and_then(|v| serde_json::to_string(v).ok())
                                        .or_else(|| {
                                            summary
                                                .raw_error_body
                                                .as_deref()
                                                .map(|b| String::from_utf8_lossy(b).into_owned())
                                        })
                                        .unwrap_or_default();
                                    let hook_resp = HookResponse {
                                        status,
                                        headers: pairs_to_btree(&resp_hdrs),
                                        body: resp_body_str,
                                        vars: template_ctx_to_btree(&ctx),
                                    };
                                    match invoke_after_response(
                                        &self.runtime,
                                        sc,
                                        hook,
                                        hook_resp,
                                        &mut ctx,
                                        &mut taint_guard,
                                        &mut jump_count,
                                    ) {
                                        Ok(HookStepControl::Proceed) => {}
                                        Ok(HookStepControl::SkipStep) => {
                                            after_skip = true;
                                        }
                                        Ok(HookStepControl::JumpTo(next_idx)) => {
                                            after_jump = Some(next_idx);
                                        }
                                        Ok(HookStepControl::AbortIteration(reason)) => {
                                            all_ok = false;
                                            trace_steps.push(SmokeStepTrace {
                                                scenario: sc.name.clone(),
                                                step: taint_guard.scrub_url(&st.compiled.label),
                                                method: req_method_str,
                                                url: taint_guard.scrub_url(&url),
                                                status: Some(status),
                                                duration_ms: summary.stream_duration.as_secs_f64()
                                                    * 1000.0,
                                                request_headers: taint_guard
                                                    .scrub_headers(&req_hdrs),
                                                response_headers: taint_guard
                                                    .scrub_headers(&resp_hdrs),
                                                response_body_snippet: make_body_snip(&taint_guard),
                                                error: Some(taint_guard.scrub_str(&reason)),
                                            });
                                            break;
                                        }
                                        Err(err_msg) => {
                                            all_ok = false;
                                            trace_steps.push(SmokeStepTrace {
                                                scenario: sc.name.clone(),
                                                step: taint_guard.scrub_url(&st.compiled.label),
                                                method: req_method_str,
                                                url: taint_guard.scrub_url(&url),
                                                status: Some(status),
                                                duration_ms: summary.stream_duration.as_secs_f64()
                                                    * 1000.0,
                                                request_headers: taint_guard
                                                    .scrub_headers(&req_hdrs),
                                                response_headers: taint_guard
                                                    .scrub_headers(&resp_hdrs),
                                                response_body_snippet: make_body_snip(&taint_guard),
                                                error: Some(taint_guard.scrub_str(&err_msg)),
                                            });
                                            break;
                                        }
                                    }
                                }

                                #[cfg(any(feature = "scripting", feature = "wasm-hooks"))]
                                let skip_eval = after_skip || after_jump.is_some();
                                #[cfg(not(any(feature = "scripting", feature = "wasm-hooks")))]
                                let skip_eval = false;

                                let mut step_err = None;
                                if !skip_eval {
                                    let extract_err = taint_and_apply_extracts(
                                        &mut taint_guard,
                                        &mut ctx,
                                        &st.compiled.label,
                                        &st.compiled.extracts,
                                        json_body.as_ref(),
                                        &resp_hdrs,
                                    );
                                    if let Err(chk_err) = evaluate_compiled_sse_checks(
                                        &st.compiled.checks,
                                        status,
                                        summary.events_total as usize,
                                        json_body.as_ref(),
                                    ) {
                                        all_ok = false;
                                        step_err =
                                            Some(taint_guard.scrub_str(&chk_err.to_string()));
                                    } else if !summary.completed_cleanly {
                                        all_ok = false;
                                        step_err =
                                            Some("SSE stream terminated prematurely".to_string());
                                    } else if st.compiled.checks.is_empty() && status >= 400 {
                                        all_ok = false;
                                        step_err = Some(format!("HTTP {status}"));
                                    }
                                    if let Some(ext_err) = extract_err {
                                        all_ok = false;
                                        step_err =
                                            Some(taint_guard.scrub_str(&ext_err.to_string()));
                                    }
                                }

                                trace_steps.push(SmokeStepTrace {
                                    scenario: sc.name.clone(),
                                    step: taint_guard.scrub_url(&st.compiled.label),
                                    method: req_method_str,
                                    url: taint_guard.scrub_url(&url),
                                    status: Some(status),
                                    duration_ms: summary.stream_duration.as_secs_f64() * 1000.0,
                                    request_headers: taint_guard.scrub_headers(&req_hdrs),
                                    response_headers: taint_guard.scrub_headers(&resp_hdrs),
                                    response_body_snippet: make_body_snip(&taint_guard),
                                    error: step_err,
                                });
                                #[cfg(any(feature = "scripting", feature = "wasm-hooks"))]
                                if let Some(next_idx) = after_jump {
                                    step_idx = next_idx;
                                    continue;
                                }
                            }
                            Err(err) => {
                                all_ok = false;
                                let err_msg = match err {
                                    SseAttemptError::Interrupted => "interrupted".to_string(),
                                    SseAttemptError::Protocol(e) => e.to_string(),
                                };
                                trace_steps.push(SmokeStepTrace {
                                    scenario: sc.name.clone(),
                                    step: taint_guard.scrub_url(&st.compiled.label),
                                    method: req_method_str,
                                    url: taint_guard.scrub_url(&url),
                                    status: None,
                                    duration_ms: step_start.elapsed().as_secs_f64() * 1000.0,
                                    request_headers: taint_guard.scrub_headers(&req_hdrs),
                                    response_headers: Vec::new(),
                                    response_body_snippet: None,
                                    error: Some(taint_guard.scrub_str(&err_msg)),
                                });
                                break;
                            }
                        }
                    }
                    #[cfg(not(feature = "protocols"))]
                    _ => {
                        all_ok = false;
                        trace_steps.push(SmokeStepTrace {
                            scenario: sc.name.clone(),
                            step: taint_guard.scrub_url(&st.compiled.label),
                            method: st.compiled.method_str().to_string(),
                            url: taint_guard.scrub_url(&join_target_and_path(
                                st.compiled.target_base(&self.runtime.target_base),
                                st.compiled.raw_target_path(),
                            )),
                            status: None,
                            duration_ms: step_start.elapsed().as_secs_f64() * 1000.0,
                            request_headers: Vec::new(),
                            response_headers: Vec::new(),
                            response_body_snippet: None,
                            error: Some(
                                "protocol execution is not enabled in this build".to_string(),
                            ),
                        });
                        break;
                    }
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

        #[cfg(feature = "telemetry")]
        let telemetry_handle = match start_telemetry_run(&self.runtime).await {
            Ok(h) => h,
            Err(err) => {
                if let Some(auth) = auth_refresher {
                    auth.stop().await;
                }
                if let Some(h) = ctrl_c_handle {
                    h.abort();
                }
                return Err(err.into());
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

        #[cfg(feature = "telemetry")]
        if let Some(handle) = telemetry_handle {
            handle.finish(&self.runtime, graceful_stop).await;
        }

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
    #[cfg(any(feature = "scripting", feature = "wasm-hooks"))]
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

        match &step.compiled.kind {
            CompiledStepKind::Http { .. } => {
                #[allow(unused_mut)]
                let (mut req, mut url) = match step
                    .compiled
                    .render_request(step.compiled.target_base(&rt.target_base), &ctx)
                {
                    Ok(r) => r,
                    Err(err) => {
                        rt.http_reqs_total.fetch_add(1, Ordering::Relaxed);
                        sc_metrics.http_reqs_total.fetch_add(1, Ordering::Relaxed);
                        rt.status_transport_error.fetch_add(1, Ordering::Relaxed);
                        record_step_error(
                            &rt,
                            scenario_idx,
                            &taint_guard,
                            &scenario.name,
                            &step.compiled.label,
                            step.compiled.method_str(),
                            step.compiled.target_base(&rt.target_base),
                            None,
                            &err.to_string(),
                            &[],
                            None,
                            &[],
                            None,
                        );
                        record_agg_counters(
                            &rt.histogram_aggregator,
                            stamp,
                            CounterDelta {
                                http_reqs_total: 1,
                                http_req_failed: 1,
                                ..Default::default()
                            },
                        );
                        break;
                    }
                };

                #[allow(unused_mut)]
                let mut req_hdrs = header_map_to_pairs(&req.headers);
                taint_step_request_headers(&rt, &req_hdrs, &mut taint_guard);

                #[cfg(any(feature = "scripting", feature = "wasm-hooks"))]
                if let Some(hook) = &step.before_request {
                    let orig_path = req
                        .uri
                        .path_and_query()
                        .map_or_else(|| "/".to_string(), |pq| pq.as_str().to_string());
                    let orig_body = match &req.body {
                        RequestBody::Bytes(b) => String::from_utf8_lossy(b).into_owned(),
                        _ => String::new(),
                    };
                    let hook_req = HookRequest {
                        method: req.method.as_str().to_string(),
                        path: orig_path.clone(),
                        headers: pairs_to_btree(&req_hdrs),
                        body: orig_body.clone(),
                        vars: template_ctx_to_btree(&ctx),
                    };
                    match invoke_before_request(
                        &rt,
                        scenario,
                        hook,
                        hook_req,
                        &mut ctx,
                        &mut taint_guard,
                        &mut jump_count,
                    ) {
                        Ok((mutated, HookStepControl::Proceed)) => {
                            let apply_res: Result<(), LifecycleError> = (|| {
                                req.method = Method::from_bytes(mutated.method.as_bytes())
                                    .map_err(|e| LifecycleError::InvalidMethod {
                                        method: mutated.method.clone(),
                                        detail: e.to_string(),
                                    })?;
                                if mutated.path != orig_path {
                                    url = join_target_and_path(
                                        step.compiled.target_base(&rt.target_base),
                                        &mutated.path,
                                    );
                                    req.uri = url.parse::<Uri>().map_err(|e| {
                                        LifecycleError::InvalidUri {
                                            uri: url.clone(),
                                            detail: e.to_string(),
                                        }
                                    })?;
                                }
                                req.headers = btree_to_header_map(&mutated.headers)?;
                                if mutated.body != orig_body {
                                    req.body = if mutated.body.is_empty() {
                                        RequestBody::Empty
                                    } else {
                                        RequestBody::Bytes(Bytes::from(mutated.body))
                                    };
                                }
                                Ok(())
                            })(
                            );
                            if let Err(err) = apply_res {
                                record_pre_dispatch_hook_error(
                                    &rt,
                                    scenario_idx,
                                    stamp,
                                    &taint_guard,
                                    scenario,
                                    step,
                                    req.method.as_str(),
                                    &url,
                                    &err.to_string(),
                                    &req_hdrs,
                                    (!orig_body.is_empty()).then_some(orig_body.as_bytes()),
                                );
                                break;
                            }
                            req_hdrs = header_map_to_pairs(&req.headers);
                        }
                        Ok((_, HookStepControl::SkipStep)) => {
                            step_idx += 1;
                            continue;
                        }
                        Ok((_, HookStepControl::JumpTo(next_idx))) => {
                            step_idx = next_idx;
                            continue;
                        }
                        Ok((_, HookStepControl::AbortIteration(reason))) => {
                            record_pre_dispatch_hook_error(
                                &rt,
                                scenario_idx,
                                stamp,
                                &taint_guard,
                                scenario,
                                step,
                                req.method.as_str(),
                                &url,
                                &reason,
                                &req_hdrs,
                                (!orig_body.is_empty()).then_some(orig_body.as_bytes()),
                            );
                            break;
                        }
                        Err(err_msg) => {
                            record_pre_dispatch_hook_error(
                                &rt,
                                scenario_idx,
                                stamp,
                                &taint_guard,
                                scenario,
                                step,
                                req.method.as_str(),
                                &url,
                                &err_msg,
                                &req_hdrs,
                                (!orig_body.is_empty()).then_some(orig_body.as_bytes()),
                            );
                            break;
                        }
                    }
                }

                #[cfg(feature = "http3")]
                let req_opt = if step.compiled.protocol == SpecKind::Http3
                    && let Some(h3_client) = rt.h3_client_for(&step.compiled)
                {
                    let req_body_owned = match &req.body {
                        crate::transport::RequestBody::Bytes(b) => Some(b.clone()),
                        _ => None,
                    };
                    let req_body_bytes = req_body_owned.as_deref();
                    let req_method_str = req.method.as_str().to_string();
                    let attempt_start = Instant::now();
                    let retry_res = execute_with_retry(scenario.retry_policy.as_ref(), |_attempt| {
                        let rt = Arc::clone(&rt);
                        let h3_client = Arc::clone(h3_client);
                        let h3_cfg = H3Config {
                            uri: req.uri.clone(),
                            method: req.method.clone(),
                            headers: req.headers.clone(),
                            body: req_body_owned.clone(),
                            scenario: scenario.name.clone(),
                            step: step.compiled.label.clone(),
                        };
                        async move {
                            let _in_flight_guard = AtomicCounterGuard::enter(&rt.protocol_in_flight);
                            let mut sig_rx = rt.shutdown_signal.subscribe();
                            let r = tokio::select! {
                                biased;
                                _ = wait_for_stop(&mut sig_rx) => Err(H3AttemptError::Interrupted),
                                res = h3_client.send_request(&h3_cfg, vu_id as u64) => {
                                    res.map_err(H3AttemptError::Protocol)
                                }
                            };
                            let outcome = match &r {
                                Ok(resp) => AttemptOutcome {
                                    status: Some(resp.status.as_u16()),
                                    retry_after: parse_retry_after(&resp.headers),
                                    transport_error: false,
                                },
                                Err(H3AttemptError::Protocol(_)) => AttemptOutcome {
                                    status: None,
                                    retry_after: None,
                                    transport_error: true,
                                },
                                Err(H3AttemptError::Interrupted) => AttemptOutcome {
                                    status: None,
                                    retry_after: None,
                                    transport_error: false,
                                },
                            };
                            (r, outcome)
                        }
                    })
                    .await;

                    let outcome = match retry_res.final_output {
                        Ok(ref resp) => {
                            let status = resp.status.as_u16();
                            let resp_hdrs = header_map_to_pairs(&resp.headers);
                            let json_body: Option<Value> = serde_json::from_slice(&resp.body).ok();
                            StepOutcome::Success(StepSuccessOutcome {
                                latencies: PrimaryLatencies::Single(resp.request_duration),
                                status_class: StatusClass::from_status(Some(status)),
                                status_for_error: Some(status),
                                hook_status: status,
                                extra_series: ExtraSeries::QuicHandshake(
                                    resp.quic_handshake_duration,
                                ),
                                resp_hdrs,
                                resp_body_bytes: Some(&resp.body),
                                err_resp_body: Some(&resp.body),
                                json_body,
                                hook_taint_json_override: None,
                                hook_body_override: None,
                                check_fn: move |jb: Option<&Value>| {
                                    if let Err(chk_err) =
                                        evaluate_compiled_checks(&step.compiled.checks, status, jb)
                                    {
                                        StepCheckResult::CheckFailed(chk_err.to_string())
                                    } else if step.compiled.checks.is_empty() && status >= 400 {
                                        StepCheckResult::ProtocolStatusFailed(format!(
                                            "HTTP status {status}"
                                        ))
                                    } else {
                                        StepCheckResult::Passed
                                    }
                                },
                            })
                        }
                        Err(H3AttemptError::Interrupted) => StepOutcome::Interrupted,
                        Err(H3AttemptError::Protocol(ref err)) => StepOutcome::ProtocolError {
                            status: None,
                            status_class: StatusClass::TransportError,
                            message: err.to_string(),
                            resp_hdrs: Vec::new(),
                            resp_body: None,
                        },
                    };
                    match account_step_outcome(
                        StepAccountingCtx {
                            rt: &rt,
                            scenario_idx,
                            scenario,
                            sc_metrics,
                            step,
                            stamp,
                            record_metrics,
                            url: &url,
                            req_method: &req_method_str,
                            req_hdrs: &req_hdrs,
                            req_body_bytes,
                            attempt_start,
                            http_reqs_total: retry_res.http_reqs_total,
                            retries_total: retry_res.retries_total,
                        },
                        StepAccountingState {
                            iter_ctx: &mut iter_ctx,
                            ctx: &mut ctx,
                            taint_guard: &mut taint_guard,
                            #[cfg(any(feature = "scripting", feature = "wasm-hooks"))]
                            jump_count: &mut jump_count,
                            step_idx: &mut step_idx,
                            step_failed: &mut step_failed,
                            aborted_by_extract: &mut aborted_by_extract,
                        },
                        outcome,
                    ) {
                        StepPostOutcome::Continue => {}
                        StepPostOutcome::NextStep => continue,
                        StepPostOutcome::BreakLoop => break,
                    }
                    None
                } else {
                    Some(req)
                };
                #[cfg(not(feature = "http3"))]
                let req_opt = Some(req);

                if let Some(req) = req_opt {
                    let req_method_str = req.method.as_str().to_string();
                    let req_body_bytes = match &req.body {
                        crate::transport::RequestBody::Bytes(b) => Some(b.as_ref()),
                        _ => None,
                    };

                    let pool = Arc::clone(&rt.pool);
                    let ssrf = rt.ssrf_policy.as_ref();
                    let cookies_ref = Some(cookies.as_ref());
                    let attempt_start = Instant::now();
                    let retry_res =
                        execute_with_retry(scenario.retry_policy.as_ref(), |_attempt| {
                            let req = req.clone();
                            let pool = Arc::clone(&pool);
                            async move {
                                let r = execute_compiled_step(
                                    &pool,
                                    vu_id as u64,
                                    vu_id,
                                    req,
                                    cookies_ref,
                                    ssrf,
                                )
                                .await;
                                let outcome = match &r {
                                    Ok(resp) => AttemptOutcome {
                                        status: Some(resp.status.as_u16()),
                                        retry_after: parse_retry_after(&resp.headers),
                                        transport_error: false,
                                    },
                                    Err(_) => AttemptOutcome {
                                        status: None,
                                        retry_after: None,
                                        transport_error: true,
                                    },
                                };
                                (r, outcome)
                            }
                        })
                        .await;

                    let outcome = match retry_res.final_output {
                        Ok(ref resp) => {
                            let status = resp.status.as_u16();
                            let resp_hdrs = header_map_to_pairs(&resp.headers);
                            let json_body: Option<Value> = serde_json::from_slice(&resp.body).ok();
                            StepOutcome::Success(StepSuccessOutcome {
                                latencies: PrimaryLatencies::Single(resp.duration),
                                status_class: StatusClass::from_status(Some(status)),
                                status_for_error: Some(status),
                                hook_status: status,
                                extra_series: ExtraSeries::None,
                                resp_hdrs,
                                resp_body_bytes: Some(&resp.body),
                                err_resp_body: Some(&resp.body),
                                json_body,
                                hook_taint_json_override: None,
                                hook_body_override: None,
                                check_fn: move |jb: Option<&Value>| {
                                    if let Err(chk_err) =
                                        evaluate_compiled_checks(&step.compiled.checks, status, jb)
                                    {
                                        StepCheckResult::CheckFailed(chk_err.to_string())
                                    } else if step.compiled.checks.is_empty() && status >= 400 {
                                        StepCheckResult::ProtocolStatusFailed(format!(
                                            "HTTP status {status}"
                                        ))
                                    } else {
                                        StepCheckResult::Passed
                                    }
                                },
                            })
                        }
                        Err(TransportError::Interrupted) => StepOutcome::Interrupted,
                        Err(ref err) => StepOutcome::ProtocolError {
                            status: None,
                            status_class: StatusClass::TransportError,
                            message: err.to_string(),
                            resp_hdrs: Vec::new(),
                            resp_body: None,
                        },
                    };
                    match account_step_outcome(
                        StepAccountingCtx {
                            rt: &rt,
                            scenario_idx,
                            scenario,
                            sc_metrics,
                            step,
                            stamp,
                            record_metrics,
                            url: &url,
                            req_method: &req_method_str,
                            req_hdrs: &req_hdrs,
                            req_body_bytes,
                            attempt_start,
                            http_reqs_total: retry_res.http_reqs_total,
                            retries_total: retry_res.retries_total,
                        },
                        StepAccountingState {
                            iter_ctx: &mut iter_ctx,
                            ctx: &mut ctx,
                            taint_guard: &mut taint_guard,
                            #[cfg(any(feature = "scripting", feature = "wasm-hooks"))]
                            jump_count: &mut jump_count,
                            step_idx: &mut step_idx,
                            step_failed: &mut step_failed,
                            aborted_by_extract: &mut aborted_by_extract,
                        },
                        outcome,
                    ) {
                        StepPostOutcome::Continue => {}
                        StepPostOutcome::NextStep => continue,
                        StepPostOutcome::BreakLoop => break,
                    }
                }
            }
            #[cfg(feature = "protocols")]
            CompiledStepKind::Grpc {
                method,
                calls_per_connection,
                ..
            } => {
                #[allow(unused_mut)]
                let mut rpc_method = method.clone();
                #[allow(unused_mut)]
                let mut url =
                    join_target_and_path(step.compiled.target_base(&rt.target_base), &rpc_method);
                let stream_rows =
                    match next_stream_rows(&rt, &step.compiled, vu_id, &mut taint_guard).await {
                        StreamRows::Rows(rows) => rows,
                        StreamRows::Stop => {
                            rt.shutdown_signal.trigger_graceful_stop();
                            return;
                        }
                        StreamRows::Error(message) => {
                            record_step_error(
                                &rt,
                                scenario_idx,
                                &taint_guard,
                                &scenario.name,
                                &step.compiled.label,
                                "FEEDER",
                                &url,
                                None,
                                &message,
                                &[],
                                None,
                                &[],
                                None,
                            );
                            rt.feeder_exhausted_error.store(true, Ordering::SeqCst);
                            rt.shutdown_signal.trigger_graceful_stop();
                            return;
                        }
                    };
                #[cfg(any(feature = "scripting", feature = "wasm-hooks"))]
                let has_after_hook = step.after_response.is_some();
                #[cfg(not(any(feature = "scripting", feature = "wasm-hooks")))]
                let has_after_hook = false;
                let collect_messages = has_after_hook
                    || !step.compiled.extracts.is_empty()
                    || step.compiled.checks.iter().any(|c| c.jsonpath.is_some());
                #[allow(unused_mut)]
                let (mut req_headers, mut req_json) =
                    match step.compiled.render_grpc_request(&ctx, &stream_rows) {
                        Ok(r) => r,
                        Err(err) => {
                            rt.http_reqs_total.fetch_add(1, Ordering::Relaxed);
                            sc_metrics.http_reqs_total.fetch_add(1, Ordering::Relaxed);
                            rt.status_transport_error.fetch_add(1, Ordering::Relaxed);
                            record_step_error(
                                &rt,
                                scenario_idx,
                                &taint_guard,
                                &scenario.name,
                                &step.compiled.label,
                                "GRPC",
                                &url,
                                None,
                                &err.to_string(),
                                &[],
                                None,
                                &[],
                                None,
                            );
                            record_agg_counters(
                                &rt.histogram_aggregator,
                                stamp,
                                CounterDelta {
                                    http_reqs_total: 1,
                                    http_req_failed: 1,
                                    ..Default::default()
                                },
                            );
                            break;
                        }
                    };
                #[allow(unused_mut)]
                let mut req_hdrs = header_map_to_pairs(&req_headers);
                taint_step_request_headers(&rt, &req_hdrs, &mut taint_guard);
                #[allow(unused_mut)]
                let mut req_body_vec = serde_json::to_vec(&req_json).ok();

                #[cfg(any(feature = "scripting", feature = "wasm-hooks"))]
                if let Some(hook) = &step.before_request {
                    let orig_path = rpc_method.clone();
                    let orig_body = req_body_vec
                        .as_deref()
                        .map(|b| String::from_utf8_lossy(b).into_owned())
                        .unwrap_or_else(|| "{}".to_string());
                    let hook_req = HookRequest {
                        method: "GRPC".to_string(),
                        path: orig_path.clone(),
                        headers: pairs_to_btree(&req_hdrs),
                        body: orig_body.clone(),
                        vars: template_ctx_to_btree(&ctx),
                    };
                    match invoke_before_request(
                        &rt,
                        scenario,
                        hook,
                        hook_req,
                        &mut ctx,
                        &mut taint_guard,
                        &mut jump_count,
                    ) {
                        Ok((mutated, HookStepControl::Proceed)) => {
                            let apply_res: Result<(), LifecycleError> = (|| {
                                if mutated.path != orig_path {
                                    rpc_method = mutated.path;
                                    url = join_target_and_path(
                                        step.compiled.target_base(&rt.target_base),
                                        &rpc_method,
                                    );
                                }
                                req_headers = btree_to_header_map(&mutated.headers)?;
                                if mutated.body != orig_body {
                                    req_json = if mutated.body.trim().is_empty() {
                                        serde_json::json!({})
                                    } else {
                                        serde_json::from_str(&mutated.body).map_err(|e| {
                                            LifecycleError::InvalidJsonPayload {
                                                field: format!("{}/grpc/json", step.compiled.label),
                                                detail: e.to_string(),
                                            }
                                        })?
                                    };
                                }
                                Ok(())
                            })(
                            );
                            if let Err(err) = apply_res {
                                record_pre_dispatch_hook_error(
                                    &rt,
                                    scenario_idx,
                                    stamp,
                                    &taint_guard,
                                    scenario,
                                    step,
                                    "GRPC",
                                    &url,
                                    &err.to_string(),
                                    &req_hdrs,
                                    req_body_vec.as_deref(),
                                );
                                break;
                            }
                            req_hdrs = header_map_to_pairs(&req_headers);
                            req_body_vec = serde_json::to_vec(&req_json).ok();
                        }
                        Ok((_, HookStepControl::SkipStep)) => {
                            step_idx += 1;
                            continue;
                        }
                        Ok((_, HookStepControl::JumpTo(next_idx))) => {
                            step_idx = next_idx;
                            continue;
                        }
                        Ok((_, HookStepControl::AbortIteration(reason))) => {
                            record_pre_dispatch_hook_error(
                                &rt,
                                scenario_idx,
                                stamp,
                                &taint_guard,
                                scenario,
                                step,
                                "GRPC",
                                &url,
                                &reason,
                                &req_hdrs,
                                req_body_vec.as_deref(),
                            );
                            break;
                        }
                        Err(err_msg) => {
                            record_pre_dispatch_hook_error(
                                &rt,
                                scenario_idx,
                                stamp,
                                &taint_guard,
                                scenario,
                                step,
                                "GRPC",
                                &url,
                                &err_msg,
                                &req_hdrs,
                                req_body_vec.as_deref(),
                            );
                            break;
                        }
                    }
                }

                let req_body_bytes = req_body_vec.as_deref();
                let attempt_start = Instant::now();
                let retry_res = execute_with_retry(scenario.retry_policy.as_ref(), |_attempt| {
                    let rt = Arc::clone(&rt);
                    let rpc_method = rpc_method.clone();
                    let req_headers = req_headers.clone();
                    let req_json = req_json.clone();
                    let calls_per_connection = *calls_per_connection;
                    async move {
                        let _in_flight_guard = AtomicCounterGuard::enter(&rt.protocol_in_flight);
                        let mut sig_rx = rt.shutdown_signal.subscribe();
                        let call_fut = async {
                            let client = get_or_connect_grpc_client(
                                &rt,
                                &step.compiled,
                                vu_id,
                                calls_per_connection,
                            )
                            .await?;
                            match execute_grpc_call(
                                &client,
                                &step.compiled,
                                &rpc_method,
                                &req_json,
                                &req_headers,
                                collect_messages,
                            )
                            .await
                            {
                                Ok(outcome) => Ok(outcome),
                                Err(err) => {
                                    invalidate_grpc_client(&rt, &step.compiled, vu_id).await;
                                    Err(err)
                                }
                            }
                        };

                        let r = tokio::select! {
                            biased;
                            _ = wait_for_stop(&mut sig_rx) => Err(GrpcAttemptError::Interrupted),
                            res = call_fut => res.map_err(GrpcAttemptError::Protocol),
                        };

                        let outcome = match &r {
                            Ok(result) => AttemptOutcome {
                                status: u16::try_from(result.call.status_code).ok(),
                                retry_after: None,
                                transport_error: false,
                            },
                            Err(_) => AttemptOutcome {
                                status: None,
                                retry_after: None,
                                transport_error: true,
                            },
                        };
                        (r, outcome)
                    }
                })
                .await;

                let grpc_resp_body_vec: Option<Vec<u8>>;
                let outcome = match retry_res.final_output {
                    Ok(GrpcCallResult {
                        ref call,
                        ref stream,
                    }) => {
                        let status_class = grpc_code_to_status_class(call.status_code);
                        let status_u16 = u16::try_from(call.status_code).ok();
                        let resp_hdrs = header_map_to_pairs(&call.metadata);
                        grpc_resp_body_vec = call
                            .response_json
                            .as_ref()
                            .and_then(|v| serde_json::to_vec(v).ok())
                            .or_else(|| {
                                (!call.status_message.is_empty())
                                    .then(|| call.status_message.as_bytes().to_vec())
                            });
                        let resp_body_bytes = grpc_resp_body_vec.as_deref();
                        StepOutcome::Success(StepSuccessOutcome {
                            latencies: PrimaryLatencies::Single(call.latency),
                            status_class,
                            status_for_error: status_u16,
                            hook_status: status_u16.unwrap_or(u16::MAX),
                            extra_series: match stream {
                                Some(s) => ExtraSeries::GrpcStream(s),
                                None => ExtraSeries::None,
                            },
                            resp_hdrs,
                            resp_body_bytes,
                            err_resp_body: resp_body_bytes,
                            json_body: call.response_json.clone(),
                            hook_taint_json_override: None,
                            hook_body_override: None,
                            check_fn: move |_jb: Option<&Value>| {
                                if let Err(chk_err) = evaluate_grpc_result_checks(
                                    &step.compiled.checks,
                                    call,
                                    stream.as_ref(),
                                ) {
                                    StepCheckResult::CheckFailed(chk_err.to_string())
                                } else if step.compiled.checks.is_empty() && call.status_code != 0 {
                                    let msg = if call.status_message.is_empty() {
                                        format!("gRPC status {}", call.status_code)
                                    } else {
                                        format!(
                                            "gRPC status {}: {}",
                                            call.status_code, call.status_message
                                        )
                                    };
                                    StepCheckResult::ProtocolStatusFailed(msg)
                                } else {
                                    StepCheckResult::Passed
                                }
                            },
                        })
                    }
                    Err(GrpcAttemptError::Interrupted) => StepOutcome::Interrupted,
                    Err(GrpcAttemptError::Protocol(ref err)) => StepOutcome::ProtocolError {
                        status: None,
                        status_class: StatusClass::TransportError,
                        message: err.to_string(),
                        resp_hdrs: Vec::new(),
                        resp_body: None,
                    },
                };
                match account_step_outcome(
                    StepAccountingCtx {
                        rt: &rt,
                        scenario_idx,
                        scenario,
                        sc_metrics,
                        step,
                        stamp,
                        record_metrics,
                        url: &url,
                        req_method: "GRPC",
                        req_hdrs: &req_hdrs,
                        req_body_bytes,
                        attempt_start,
                        http_reqs_total: retry_res.http_reqs_total,
                        retries_total: retry_res.retries_total,
                    },
                    StepAccountingState {
                        iter_ctx: &mut iter_ctx,
                        ctx: &mut ctx,
                        taint_guard: &mut taint_guard,
                        #[cfg(any(feature = "scripting", feature = "wasm-hooks"))]
                        jump_count: &mut jump_count,
                        step_idx: &mut step_idx,
                        step_failed: &mut step_failed,
                        aborted_by_extract: &mut aborted_by_extract,
                    },
                    outcome,
                ) {
                    StepPostOutcome::Continue => {}
                    StepPostOutcome::NextStep => continue,
                    StepPostOutcome::BreakLoop => break,
                }
            }
            #[cfg(feature = "protocols")]
            CompiledStepKind::Ws {
                frames,
                ping_interval,
                send_interval,
                ..
            } => {
                #[allow(unused_mut)]
                let (mut uri, mut req_headers, mut payload, mut url) = match step
                    .compiled
                    .render_ws_request(step.compiled.target_base(&rt.target_base), &ctx)
                {
                    Ok(r) => r,
                    Err(err) => {
                        rt.http_reqs_total.fetch_add(1, Ordering::Relaxed);
                        sc_metrics.http_reqs_total.fetch_add(1, Ordering::Relaxed);
                        rt.status_transport_error.fetch_add(1, Ordering::Relaxed);
                        record_step_error(
                            &rt,
                            scenario_idx,
                            &taint_guard,
                            &scenario.name,
                            &step.compiled.label,
                            "WS",
                            step.compiled.target_base(&rt.target_base),
                            None,
                            &err.to_string(),
                            &[],
                            None,
                            &[],
                            None,
                        );
                        record_agg_counters(
                            &rt.histogram_aggregator,
                            stamp,
                            CounterDelta {
                                http_reqs_total: 1,
                                http_req_failed: 1,
                                ..Default::default()
                            },
                        );
                        break;
                    }
                };
                #[allow(unused_mut)]
                let mut req_hdrs = header_map_to_pairs(&req_headers);
                taint_step_request_headers(&rt, &req_hdrs, &mut taint_guard);

                #[cfg(any(feature = "scripting", feature = "wasm-hooks"))]
                if let Some(hook) = &step.before_request {
                    let orig_path = uri
                        .path_and_query()
                        .map_or_else(|| "/".to_string(), |pq| pq.as_str().to_string());
                    let orig_body = ws_payload_text(&payload);
                    let hook_req = HookRequest {
                        method: "WS".to_string(),
                        path: orig_path.clone(),
                        headers: pairs_to_btree(&req_hdrs),
                        body: orig_body.clone(),
                        vars: template_ctx_to_btree(&ctx),
                    };
                    match invoke_before_request(
                        &rt,
                        scenario,
                        hook,
                        hook_req,
                        &mut ctx,
                        &mut taint_guard,
                        &mut jump_count,
                    ) {
                        Ok((mutated, HookStepControl::Proceed)) => {
                            let apply_res: Result<(), LifecycleError> = (|| {
                                if mutated.path != orig_path {
                                    url = join_target_and_path(
                                        step.compiled.target_base(&rt.target_base),
                                        &mutated.path,
                                    );
                                    uri = url.parse::<Uri>().map_err(|e| {
                                        LifecycleError::InvalidUri {
                                            uri: url.clone(),
                                            detail: e.to_string(),
                                        }
                                    })?;
                                }
                                req_headers = btree_to_header_map(&mutated.headers)?;
                                if mutated.body != orig_body {
                                    payload = replace_ws_payload(&payload, mutated.body)?;
                                }
                                Ok(())
                            })(
                            );
                            if let Err(err) = apply_res {
                                record_pre_dispatch_hook_error(
                                    &rt,
                                    scenario_idx,
                                    stamp,
                                    &taint_guard,
                                    scenario,
                                    step,
                                    "WS",
                                    &url,
                                    &err.to_string(),
                                    &req_hdrs,
                                    (!orig_body.is_empty()).then_some(orig_body.as_bytes()),
                                );
                                break;
                            }
                            req_hdrs = header_map_to_pairs(&req_headers);
                        }
                        Ok((_, HookStepControl::SkipStep)) => {
                            step_idx += 1;
                            continue;
                        }
                        Ok((_, HookStepControl::JumpTo(next_idx))) => {
                            step_idx = next_idx;
                            continue;
                        }
                        Ok((_, HookStepControl::AbortIteration(reason))) => {
                            record_pre_dispatch_hook_error(
                                &rt,
                                scenario_idx,
                                stamp,
                                &taint_guard,
                                scenario,
                                step,
                                "WS",
                                &url,
                                &reason,
                                &req_hdrs,
                                (!orig_body.is_empty()).then_some(orig_body.as_bytes()),
                            );
                            break;
                        }
                        Err(err_msg) => {
                            record_pre_dispatch_hook_error(
                                &rt,
                                scenario_idx,
                                stamp,
                                &taint_guard,
                                scenario,
                                step,
                                "WS",
                                &url,
                                &err_msg,
                                &req_hdrs,
                                (!orig_body.is_empty()).then_some(orig_body.as_bytes()),
                            );
                            break;
                        }
                    }
                }

                if let WsFramePayload::GraphQl(sub) = &payload
                    && let Some(init) = &sub.init
                {
                    taint_guard.taint_and_scrub_auth_json(init);
                }
                let graphql_body = match &payload {
                    WsFramePayload::GraphQl(_) => Some(ws_payload_text(&payload)),
                    _ => None,
                };
                let req_body_bytes = match &payload {
                    WsFramePayload::Text(t) => Some(t.as_bytes()),
                    WsFramePayload::Binary(b) => Some(b.as_ref()),
                    WsFramePayload::GraphQl(_) => graphql_body.as_deref().map(str::as_bytes),
                };

                let attempt_start = Instant::now();
                let retry_res = execute_with_retry(scenario.retry_policy.as_ref(), |_attempt| {
                    let rt = Arc::clone(&rt);
                    let uri = uri.clone();
                    let req_headers = req_headers.clone();
                    let payload = payload.clone();
                    let frames = *frames;
                    let ping_interval = *ping_interval;
                    let send_interval = *send_interval;
                    async move {
                        let _in_flight_guard = AtomicCounterGuard::enter(&rt.protocol_in_flight);
                        let sig_rx = rt.shutdown_signal.subscribe();
                        let r = execute_ws_step(
                            rt.connector_for(&step.compiled),
                            rt.ws.as_ref(),
                            step.compiled.target_base(&rt.target_base),
                            &uri,
                            &req_headers,
                            &payload,
                            frames,
                            ping_interval,
                            send_interval,
                            vu_id as u64,
                            sig_rx,
                        )
                        .await;
                        let outcome = match &r {
                            Ok(_) => AttemptOutcome {
                                status: Some(101),
                                retry_after: None,
                                transport_error: false,
                            },
                            Err(WsAttemptError::Protocol(ProtocolError::WsUpgradeHttp {
                                status,
                                headers,
                                ..
                            })) => AttemptOutcome {
                                status: Some(*status),
                                retry_after: parse_retry_after(headers),
                                transport_error: false,
                            },
                            Err(WsAttemptError::Protocol(_)) => AttemptOutcome {
                                status: None,
                                retry_after: None,
                                transport_error: true,
                            },
                            Err(WsAttemptError::Interrupted) => AttemptOutcome {
                                status: None,
                                retry_after: None,
                                transport_error: false,
                            },
                        };
                        (r, outcome)
                    }
                })
                .await;

                let gql_err_body_buf: Option<String>;
                let outcome = match retry_res.final_output {
                    Ok(ref ws_out) => {
                        let status_class = if ws_out.graphql.as_ref().is_some_and(|g| g.errored) {
                            StatusClass::ServerError5xx
                        } else {
                            StatusClass::Success2xx
                        };
                        let resp_hdrs = header_map_to_pairs(&ws_out.upgrade_headers);
                        let resp_body_bytes = ws_out.last_frame_payload.as_deref();
                        let json_body: Option<Value> =
                            resp_body_bytes.and_then(|b| serde_json::from_slice(b).ok());
                        gql_err_body_buf = ws_out
                            .graphql
                            .as_ref()
                            .filter(|g| g.errored)
                            .and_then(|g| g.error_payload.as_ref())
                            .map(ToString::to_string);
                        let err_resp_body = gql_err_body_buf
                            .as_deref()
                            .map(str::as_bytes)
                            .or(resp_body_bytes);
                        #[cfg(any(feature = "scripting", feature = "wasm-hooks"))]
                        let hook_taint_json_override = ws_out
                            .last_frame_text
                            .as_deref()
                            .and_then(|t| serde_json::from_str::<Value>(t).ok());
                        #[cfg(not(any(feature = "scripting", feature = "wasm-hooks")))]
                        let hook_taint_json_override = None;
                        #[cfg(any(feature = "scripting", feature = "wasm-hooks"))]
                        let hook_body_override = Some(
                            ws_out
                                .last_frame_text
                                .clone()
                                .or_else(|| {
                                    resp_body_bytes.map(|b| String::from_utf8_lossy(b).into_owned())
                                })
                                .unwrap_or_default(),
                        );
                        #[cfg(not(any(feature = "scripting", feature = "wasm-hooks")))]
                        let hook_body_override = None;
                        StepOutcome::Success(StepSuccessOutcome {
                            latencies: PrimaryLatencies::Slice(&ws_out.frame_rtts),
                            status_class,
                            status_for_error: Some(101),
                            hook_status: 101,
                            extra_series: ExtraSeries::Ws {
                                graphql: ws_out.graphql.as_ref(),
                                ping_rtts: &ws_out.ping_rtts,
                            },
                            resp_hdrs,
                            resp_body_bytes,
                            err_resp_body,
                            json_body,
                            hook_taint_json_override,
                            hook_body_override,
                            check_fn: move |jb: Option<&Value>| {
                                let gql_check_res = if let Some(gql) = ws_out.graphql.as_ref() {
                                    evaluate_compiled_ws_subscription_checks(
                                        &step.compiled.checks,
                                        gql.events_total,
                                        gql.errored,
                                        gql.error_payload.as_ref(),
                                        jb,
                                    )
                                } else {
                                    evaluate_compiled_ws_checks(&step.compiled.checks, None, jb)
                                };
                                if let Err(chk_err) = gql_check_res {
                                    StepCheckResult::CheckFailed(chk_err.to_string())
                                } else if let Some(msg) = subscription_error(ws_out) {
                                    StepCheckResult::ProtocolStatusFailed(msg)
                                } else {
                                    StepCheckResult::Passed
                                }
                            },
                        })
                    }
                    Err(WsAttemptError::Interrupted) => StepOutcome::Interrupted,
                    Err(WsAttemptError::Protocol(ProtocolError::WsUpgradeHttp {
                        status,
                        ref headers,
                        ref body_snippet,
                        ref message,
                    })) => StepOutcome::ProtocolError {
                        status: Some(status),
                        status_class: StatusClass::from_status(Some(status)),
                        message: message.clone(),
                        resp_hdrs: header_map_to_pairs(headers),
                        resp_body: body_snippet.as_deref().map(str::as_bytes),
                    },
                    Err(WsAttemptError::Protocol(ref err)) => StepOutcome::ProtocolError {
                        status: None,
                        status_class: StatusClass::TransportError,
                        message: err.to_string(),
                        resp_hdrs: Vec::new(),
                        resp_body: None,
                    },
                };
                match account_step_outcome(
                    StepAccountingCtx {
                        rt: &rt,
                        scenario_idx,
                        scenario,
                        sc_metrics,
                        step,
                        stamp,
                        record_metrics,
                        url: &url,
                        req_method: "WS",
                        req_hdrs: &req_hdrs,
                        req_body_bytes,
                        attempt_start,
                        http_reqs_total: retry_res.http_reqs_total,
                        retries_total: retry_res.retries_total,
                    },
                    StepAccountingState {
                        iter_ctx: &mut iter_ctx,
                        ctx: &mut ctx,
                        taint_guard: &mut taint_guard,
                        #[cfg(any(feature = "scripting", feature = "wasm-hooks"))]
                        jump_count: &mut jump_count,
                        step_idx: &mut step_idx,
                        step_failed: &mut step_failed,
                        aborted_by_extract: &mut aborted_by_extract,
                    },
                    outcome,
                ) {
                    StepPostOutcome::Continue => {}
                    StepPostOutcome::NextStep => continue,
                    StepPostOutcome::BreakLoop => break,
                }
            }
            #[cfg(feature = "protocols")]
            CompiledStepKind::Sse {
                max_events,
                collect_events,
                graphql,
                ..
            } => {
                #[allow(unused_mut)]
                let (mut method, mut uri, mut req_headers, mut req_body, mut url) = match step
                    .compiled
                    .render_sse_request(step.compiled.target_base(&rt.target_base), &ctx)
                {
                    Ok(r) => r,
                    Err(err) => {
                        rt.http_reqs_total.fetch_add(1, Ordering::Relaxed);
                        sc_metrics.http_reqs_total.fetch_add(1, Ordering::Relaxed);
                        rt.status_transport_error.fetch_add(1, Ordering::Relaxed);
                        record_step_error(
                            &rt,
                            scenario_idx,
                            &taint_guard,
                            &scenario.name,
                            &step.compiled.label,
                            step.compiled.method_str(),
                            step.compiled.target_base(&rt.target_base),
                            None,
                            &err.to_string(),
                            &[],
                            None,
                            &[],
                            None,
                        );
                        record_agg_counters(
                            &rt.histogram_aggregator,
                            stamp,
                            CounterDelta {
                                http_reqs_total: 1,
                                http_req_failed: 1,
                                ..Default::default()
                            },
                        );
                        break;
                    }
                };
                #[allow(unused_mut)]
                let mut req_hdrs = header_map_to_pairs(&req_headers);
                taint_step_request_headers(&rt, &req_hdrs, &mut taint_guard);

                #[cfg(any(feature = "scripting", feature = "wasm-hooks"))]
                if let Some(hook) = &step.before_request {
                    let orig_path = uri
                        .path_and_query()
                        .map_or_else(|| "/".to_string(), |pq| pq.as_str().to_string());
                    let orig_body = req_body
                        .as_deref()
                        .map(|b| String::from_utf8_lossy(b).into_owned())
                        .unwrap_or_default();
                    let hook_req = HookRequest {
                        method: method.as_str().to_string(),
                        path: orig_path.clone(),
                        headers: pairs_to_btree(&req_hdrs),
                        body: orig_body.clone(),
                        vars: template_ctx_to_btree(&ctx),
                    };
                    match invoke_before_request(
                        &rt,
                        scenario,
                        hook,
                        hook_req,
                        &mut ctx,
                        &mut taint_guard,
                        &mut jump_count,
                    ) {
                        Ok((mutated, HookStepControl::Proceed)) => {
                            let apply_res: Result<(), LifecycleError> =
                                (|| {
                                    method = Method::from_bytes(mutated.method.as_bytes())
                                        .map_err(|e| LifecycleError::InvalidMethod {
                                            method: mutated.method.clone(),
                                            detail: e.to_string(),
                                        })?;
                                    if mutated.path != orig_path {
                                        url = join_target_and_path(
                                            step.compiled.target_base(&rt.target_base),
                                            &mutated.path,
                                        );
                                        uri = url.parse::<Uri>().map_err(|e| {
                                            LifecycleError::InvalidUri {
                                                uri: url.clone(),
                                                detail: e.to_string(),
                                            }
                                        })?;
                                    }
                                    req_headers = btree_to_header_map(&mutated.headers)?;
                                    if mutated.body != orig_body {
                                        req_body = if mutated.body.is_empty() {
                                            None
                                        } else {
                                            Some(Bytes::from(mutated.body))
                                        };
                                    }
                                    Ok(())
                                })();
                            if let Err(err) = apply_res {
                                record_pre_dispatch_hook_error(
                                    &rt,
                                    scenario_idx,
                                    stamp,
                                    &taint_guard,
                                    scenario,
                                    step,
                                    method.as_str(),
                                    &url,
                                    &err.to_string(),
                                    &req_hdrs,
                                    (!orig_body.is_empty()).then_some(orig_body.as_bytes()),
                                );
                                break;
                            }
                            req_hdrs = header_map_to_pairs(&req_headers);
                        }
                        Ok((_, HookStepControl::SkipStep)) => {
                            step_idx += 1;
                            continue;
                        }
                        Ok((_, HookStepControl::JumpTo(next_idx))) => {
                            step_idx = next_idx;
                            continue;
                        }
                        Ok((_, HookStepControl::AbortIteration(reason))) => {
                            record_pre_dispatch_hook_error(
                                &rt,
                                scenario_idx,
                                stamp,
                                &taint_guard,
                                scenario,
                                step,
                                method.as_str(),
                                &url,
                                &reason,
                                &req_hdrs,
                                (!orig_body.is_empty()).then_some(orig_body.as_bytes()),
                            );
                            break;
                        }
                        Err(err_msg) => {
                            record_pre_dispatch_hook_error(
                                &rt,
                                scenario_idx,
                                stamp,
                                &taint_guard,
                                scenario,
                                step,
                                method.as_str(),
                                &url,
                                &err_msg,
                                &req_hdrs,
                                (!orig_body.is_empty()).then_some(orig_body.as_bytes()),
                            );
                            break;
                        }
                    }
                }

                let req_method_str = method.as_str().to_string();
                let req_body_bytes = req_body.as_deref();

                let attempt_start = Instant::now();
                let is_llm_step = step_is_llm(&step.compiled);
                let retry_res = execute_with_retry(scenario.retry_policy.as_ref(), |_attempt| {
                    let rt = Arc::clone(&rt);
                    let sse_cfg = SseConfig {
                        uri: uri.clone(),
                        method: method.clone(),
                        headers: req_headers.clone(),
                        body: req_body.clone(),
                        max_events: *max_events,
                        collect_events: *collect_events,
                        graphql: *graphql,
                        scenario: scenario.name.clone(),
                        step: step.compiled.label.clone(),
                    };
                    async move {
                        if rt.shutdown_signal.stage() >= 1 {
                            return (
                                Err(SseAttemptError::Interrupted),
                                AttemptOutcome {
                                    status: None,
                                    retry_after: None,
                                    transport_error: false,
                                },
                            );
                        }
                        let _in_flight_guard = AtomicCounterGuard::enter(&rt.protocol_in_flight);
                        let mut sig_rx = rt.shutdown_signal.subscribe();
                        let r = tokio::select! {
                            biased;
                            _ = wait_for_step_stop(&mut sig_rx, is_llm_step, rt.graceful_stop) => Err(SseAttemptError::Interrupted),
                            res = run_sse_or_llm(&rt, &step.compiled, &sse_cfg, vu_id as u64, Some(stamp)) => res,
                        };
                        let stop_requested = rt.shutdown_signal.stage() >= 1;
                        let outcome = match &r {
                            Ok(summary) => AttemptOutcome {
                                status: Some(summary.status.as_u16()),
                                retry_after: parse_retry_after(&summary.response_headers),
                                transport_error: stop_requested && !summary.status.is_success(),
                            },
                            Err(SseAttemptError::Protocol(_)) => AttemptOutcome {
                                status: None,
                                retry_after: None,
                                transport_error: true,
                            },
                            Err(SseAttemptError::Interrupted) => AttemptOutcome {
                                status: None,
                                retry_after: None,
                                transport_error: false,
                            },
                        };
                        (r, outcome)
                    }
                })
                .await;

                let sse_resp_body_vec: Option<Vec<u8>>;
                let outcome = match retry_res.final_output {
                    Ok(ref summary) => {
                        let status = summary.status.as_u16();
                        let resp_hdrs = header_map_to_pairs(&summary.response_headers);
                        let json_body = sse_summary_to_json(summary);
                        sse_resp_body_vec = summary
                            .raw_error_body
                            .as_ref()
                            .map(|b| b.to_vec())
                            .or_else(|| json_body.as_ref().and_then(|v| serde_json::to_vec(v).ok()))
                            .or_else(|| summary.events.last().map(|ev| ev.data.to_vec()));
                        let resp_body_bytes = sse_resp_body_vec.as_deref();
                        StepOutcome::Success(StepSuccessOutcome {
                            latencies: PrimaryLatencies::Single(summary.stream_duration),
                            status_class: StatusClass::from_status(Some(status)),
                            status_for_error: Some(status),
                            hook_status: status,
                            extra_series: ExtraSeries::Sse {
                                ttfe: summary.ttfe,
                                inter_event_shard: &summary.inter_event_shard,
                            },
                            resp_hdrs,
                            resp_body_bytes,
                            err_resp_body: resp_body_bytes,
                            json_body,
                            hook_taint_json_override: None,
                            hook_body_override: None,
                            check_fn: move |jb: Option<&Value>| {
                                if let Err(chk_err) = evaluate_compiled_sse_checks(
                                    &step.compiled.checks,
                                    status,
                                    summary.events_total as usize,
                                    jb,
                                ) {
                                    StepCheckResult::CheckFailed(chk_err.to_string())
                                } else if !summary.completed_cleanly {
                                    StepCheckResult::ProtocolStatusFailed(
                                        "SSE stream terminated prematurely".to_string(),
                                    )
                                } else if step.compiled.checks.is_empty() && status >= 400 {
                                    StepCheckResult::ProtocolStatusFailed(format!(
                                        "HTTP status {status}"
                                    ))
                                } else {
                                    StepCheckResult::Passed
                                }
                            },
                        })
                    }
                    Err(SseAttemptError::Interrupted) => StepOutcome::Interrupted,
                    Err(SseAttemptError::Protocol(ref err)) => StepOutcome::ProtocolError {
                        status: None,
                        status_class: StatusClass::TransportError,
                        message: err.to_string(),
                        resp_hdrs: Vec::new(),
                        resp_body: None,
                    },
                };
                match account_step_outcome(
                    StepAccountingCtx {
                        rt: &rt,
                        scenario_idx,
                        scenario,
                        sc_metrics,
                        step,
                        stamp,
                        record_metrics,
                        url: &url,
                        req_method: &req_method_str,
                        req_hdrs: &req_hdrs,
                        req_body_bytes,
                        attempt_start,
                        http_reqs_total: retry_res.http_reqs_total,
                        retries_total: retry_res.retries_total,
                    },
                    StepAccountingState {
                        iter_ctx: &mut iter_ctx,
                        ctx: &mut ctx,
                        taint_guard: &mut taint_guard,
                        #[cfg(any(feature = "scripting", feature = "wasm-hooks"))]
                        jump_count: &mut jump_count,
                        step_idx: &mut step_idx,
                        step_failed: &mut step_failed,
                        aborted_by_extract: &mut aborted_by_extract,
                    },
                    outcome,
                ) {
                    StepPostOutcome::Continue => {}
                    StepPostOutcome::NextStep => continue,
                    StepPostOutcome::BreakLoop => break,
                }
            }
            #[cfg(not(feature = "protocols"))]
            _ => {
                break;
            }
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

#[cfg(feature = "http3")]
enum H3AttemptError {
    Interrupted,
    Protocol(ProtocolError),
}

#[cfg(feature = "protocols")]
enum GrpcAttemptError {
    Interrupted,
    Protocol(ProtocolError),
}

#[cfg(feature = "protocols")]
enum WsAttemptError {
    Interrupted,
    Protocol(ProtocolError),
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

/// Run one SSE step. Steps carrying an LLM profile go through the single LLM choke point
/// ([`crate::engine::llm_exec::run_llm_call`]) and have their outcome folded into the run totals.
///
/// `stamp` is the dispatch-time phase stamp (`None` for smoke runs). LLM latency distributions
/// are only recorded when the phase records metrics; with a stamp, the per-step
/// `<step>:llm_ttft`, `<step>:llm_itl` and `<step>:llm_tpot` series are also recorded into the
/// run's [`HistogramAggregator`].
///
/// Steps with `sse.agentic_loop` run a whole agent task ([`crate::engine::agentic`]); each of
/// its turns goes through the same choke point and the step result covers the whole task.
#[cfg(feature = "protocols")]
async fn run_sse_or_llm(
    rt: &RunnerRuntime,
    step: &CompiledStep,
    cfg: &SseConfig,
    vu_id: u64,
    stamp: Option<PhaseStamp>,
) -> Result<crate::protocols::SseStreamSummary, SseAttemptError> {
    #[cfg(feature = "llm")]
    if let Some(spec) = step.llm_spec() {
        // One sink for every LLM request of this step (single call or every agentic turn):
        // run telemetry (#113, phase-gated distributions + per-step series), the 3-phase cost
        // ledger (#120) and the graceful stop when the ledger trips.
        let on_exhausted = || rt.shutdown_signal.trigger_graceful_stop();
        let sink = RunnerLlmSink {
            rt,
            cfg,
            stamp,
            on_exhausted: &on_exhausted,
        };
        if let Some(limits) = step.agentic_limits() {
            // Multi-turn agent task: every turn still goes through `run_llm_call` with `sink`.
            // Tool calls go to the step's `tool_handlers` over the run's SSRF-pinned connector
            // (or placeholders).
            let dispatcher =
                step.tool_handlers()
                    .map(|handlers| crate::engine::tool_dispatch::ToolDispatcher {
                        handlers,
                        connector: &rt.protocol_connector,
                        vu_id,
                        redactor: Some(&rt.redactor),
                    });
            let tools: &dyn crate::engine::agentic::ToolExecutor = match &dispatcher {
                Some(d) => d,
                None => &crate::engine::agentic::PlaceholderToolExecutor,
            };
            let run = crate::engine::agentic::run_agentic_loop(
                rt.connector_for(step),
                cfg,
                vu_id,
                spec,
                limits,
                tools,
                &sink,
                &rt.agentic_stats,
            )
            .await;
            // A turn refused by the cost ledger or stopped by graceful stop sent nothing: treat it like a stop.
            if matches!(
                run.termination,
                crate::engine::agentic::AgenticTermination::BudgetRefused
                    | crate::engine::agentic::AgenticTermination::Cancelled
            ) {
                return Err(SseAttemptError::Interrupted);
            }
            return run.stream.map_err(SseAttemptError::Protocol);
        }
        let call =
            crate::engine::llm_exec::run_llm_call(rt.connector_for(step), cfg, vu_id, spec, &sink)
                .await;
        // A call refused by the cost ledger or skipped due to graceful stop sent nothing: treat it like a stop, not a failure.
        if call.outcome.budget_refused
            || (call.outcome.cancelled && rt.shutdown_signal.stage() >= 1)
        {
            return Err(SseAttemptError::Interrupted);
        }
        return call.stream.map_err(SseAttemptError::Protocol);
    }
    #[cfg(not(feature = "llm"))]
    let _ = stamp;
    run_sse_stream(rt.connector_for(step), cfg, vu_id)
        .await
        .map_err(SseAttemptError::Protocol)
}

/// The runner's [`LlmOutcomeSink`](crate::engine::llm_exec::LlmOutcomeSink) for one LLM step
/// execution: folds every outcome into the run telemetry (distributions only in phases that
/// record metrics, plus the per-step `<step>:llm_*` aggregator series), exposes the run's cost
/// ledger to the choke point and triggers the graceful stop when the ledger trips.
#[cfg(feature = "llm")]
struct RunnerLlmSink<'a> {
    rt: &'a RunnerRuntime,
    cfg: &'a SseConfig,
    /// Dispatch-time phase stamp (`None` for smoke runs: run-level telemetry only).
    stamp: Option<PhaseStamp>,
    on_exhausted: &'a (dyn Fn() + Send + Sync),
}

#[cfg(feature = "llm")]
impl crate::engine::llm_exec::LlmOutcomeSink for RunnerLlmSink<'_> {
    fn record(&self, outcome: &crate::protocols::llm::LlmCallOutcome) {
        let record_distributions = self.stamp.is_none_or(|s| s.record_metrics);
        self.rt
            .llm_stats
            .record_phased(outcome, record_distributions);
        if let Some(stamp) = self.stamp.filter(|s| s.record_metrics) {
            record_llm_step_series(self.rt, stamp, self.cfg, outcome);
        }
    }

    fn cost_ledger(&self) -> Option<&crate::safety::CostLedger> {
        Some(&self.rt.cost_ledger)
    }

    fn budget_exhausted(&self) {
        (self.on_exhausted)();
    }

    fn stop_requested(&self) -> bool {
        self.rt.shutdown_signal.stage() >= 1
    }

    fn stop_watch(&self) -> Option<watch::Receiver<u8>> {
        Some(self.rt.shutdown_signal.subscribe())
    }

    fn redactor(&self) -> Option<&crate::safety::Redactor> {
        Some(&self.rt.redactor)
    }
}

/// Record one LLM call's TTFT/ITL/TPOT into the per-step aggregator series (2xx only).
#[cfg(feature = "llm")]
fn record_llm_step_series(
    rt: &RunnerRuntime,
    stamp: PhaseStamp,
    cfg: &SseConfig,
    outcome: &crate::protocols::llm::LlmCallOutcome,
) {
    let Some(status) = outcome.status.filter(|s| (200..300).contains(s)) else {
        return;
    };
    let timings = outcome.timings();
    let key = |suffix: &str| MetricKey {
        scenario: cfg.scenario.clone(),
        step: format!("{}:{suffix}", cfg.step),
        status_class: StatusClass::from_status(Some(status)),
        phase_id: None,
    };
    let [ttft_s, itl_s, tpot_s] = crate::metrics::LLM_STEP_SERIES;
    if let Some(ttft) = timings.ttft {
        record_agg_sample(&rt.histogram_aggregator, stamp, key(ttft_s), ttft);
    }
    record_agg_samples(&rt.histogram_aggregator, stamp, &key(itl_s), &timings.itl);
    if let Some(tpot) = timings.tpot {
        record_agg_sample(&rt.histogram_aggregator, stamp, key(tpot_s), tpot);
    }
}

#[cfg(feature = "protocols")]
enum SseAttemptError {
    Interrupted,
    Protocol(ProtocolError),
}

#[cfg(feature = "protocols")]
struct WsStepOutcome {
    upgrade_headers: HeaderMap,
    frame_rtts: Vec<Duration>,
    ping_rtts: Vec<Duration>,
    frames_sent: u64,
    frames_received: u64,
    pings_sent: u64,
    pongs_received: u64,
    last_frame_payload: Option<Bytes>,
    last_frame_text: Option<String>,
    graphql: Option<GraphQlWsOutcome>,
    total_duration: Duration,
}

/// Failure message for a subscription the server ended with an `error` message.
#[cfg(feature = "protocols")]
fn subscription_error(ws_out: &WsStepOutcome) -> Option<String> {
    let graphql = ws_out.graphql.as_ref().filter(|g| g.errored)?;
    let detail = graphql
        .error_payload
        .as_ref()
        .map(ToString::to_string)
        .unwrap_or_default();
    Some(format!("GraphQL subscription error: {detail}"))
}

/// Text form of a WebSocket payload for hooks and error records. `connection_init` is omitted.
#[cfg(feature = "protocols")]
fn ws_payload_text(payload: &WsFramePayload) -> String {
    match payload {
        WsFramePayload::Text(t) => t.clone(),
        WsFramePayload::Binary(b) => String::from_utf8_lossy(b).into_owned(),
        WsFramePayload::GraphQl(sub) => sub.subscribe.to_string(),
    }
}

/// Apply a hook-mutated body to a WebSocket payload.
#[cfg(all(
    feature = "protocols",
    any(feature = "scripting", feature = "wasm-hooks")
))]
fn replace_ws_payload(
    payload: &WsFramePayload,
    body: String,
) -> Result<WsFramePayload, LifecycleError> {
    Ok(match payload {
        WsFramePayload::Text(_) => WsFramePayload::Text(body),
        WsFramePayload::Binary(_) => WsFramePayload::Binary(Bytes::from(body)),
        WsFramePayload::GraphQl(sub) => {
            let mut sub = sub.clone();
            sub.subscribe =
                serde_json::from_str(&body).map_err(|e| LifecycleError::InvalidJsonPayload {
                    field: "ws/graphql".to_string(),
                    detail: e.to_string(),
                })?;
            WsFramePayload::GraphQl(sub)
        }
    })
}

#[cfg(feature = "protocols")]
async fn tick_opt(ticker: &mut Option<tokio::time::Interval>) {
    match ticker {
        Some(t) => {
            t.tick().await;
        }
        None => std::future::pending::<()>().await,
    }
}

#[cfg(feature = "protocols")]
#[allow(clippy::too_many_arguments)]
async fn execute_ws_frames(
    conn: &mut WsConnection,
    payload: &WsFramePayload,
    frames: usize,
    ping_interval: Option<Duration>,
    send_interval: Option<Duration>,
    request_timeout: Duration,
    sig_rx: &mut watch::Receiver<u8>,
) -> Result<(Vec<Duration>, Option<Bytes>, Option<String>), WsAttemptError> {
    let mut ping_ticker = ping_interval
        .filter(|d| !d.is_zero())
        .map(tokio::time::interval);
    if let Some(ticker) = &mut ping_ticker {
        ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
        ticker.tick().await;
    }

    let mut frame_rtts = Vec::with_capacity(frames);
    let mut last_frame_payload: Option<Bytes> = None;
    let mut last_frame_text: Option<String> = None;

    for _ in 0..frames {
        if let Some(interval) = send_interval {
            let send_deadline = tokio::time::Instant::now() + interval;
            let sleep = tokio::time::sleep_until(send_deadline);
            tokio::pin!(sleep);
            loop {
                tokio::select! {
                    biased;
                    _ = wait_for_stop(sig_rx) => {
                        return Err(WsAttemptError::Interrupted);
                    }
                    _ = &mut sleep => break,
                    _ = tick_opt(&mut ping_ticker) => {
                        conn.send_ping(Bytes::from_static(b"keepalive"))
                            .await
                            .map_err(WsAttemptError::Protocol)?;
                    }
                    recv = conn.recv_frame() => {
                        match recv.map_err(WsAttemptError::Protocol)? {
                            Some(Message::Close(_)) | None => {
                                return Err(WsAttemptError::Protocol(ProtocolError::WebSocket(
                                    "WebSocket closed during send_interval".to_string(),
                                )));
                            }
                            Some(
                                Message::Pong(_)
                                | Message::Ping(_)
                                | Message::Text(_)
                                | Message::Binary(_)
                                | Message::Frame(_),
                            ) => continue,
                        }
                    }
                }
            }
        }

        let frame_start = Instant::now();
        match payload {
            WsFramePayload::Text(t) => {
                conn.send_text(t.clone())
                    .await
                    .map_err(WsAttemptError::Protocol)?;
            }
            WsFramePayload::Binary(b) => {
                conn.send_binary(b.clone())
                    .await
                    .map_err(WsAttemptError::Protocol)?;
            }
            WsFramePayload::GraphQl(_) => {
                return Err(WsAttemptError::Protocol(ProtocolError::WebSocket(
                    "subscriptions are not sent as raw frames".to_string(),
                )));
            }
        }

        let deadline = tokio::time::Instant::from_std(frame_start + request_timeout);
        loop {
            tokio::select! {
                biased;
                _ = wait_for_stop(sig_rx) => {
                    return Err(WsAttemptError::Interrupted);
                }
                _ = tokio::time::sleep_until(deadline) => {
                    return Err(WsAttemptError::Protocol(ProtocolError::Timeout {
                        phase: TimeoutPhase::Request,
                        elapsed: frame_start.elapsed().min(request_timeout),
                    }));
                }
                _ = tick_opt(&mut ping_ticker) => {
                    conn.send_ping(Bytes::from_static(b"keepalive"))
                        .await
                        .map_err(WsAttemptError::Protocol)?;
                }
                recv = conn.recv_frame() => {
                    match recv.map_err(WsAttemptError::Protocol)? {
                        Some(Message::Text(txt)) => {
                            frame_rtts.push(frame_start.elapsed());
                            let raw = txt.as_bytes().to_vec();
                            last_frame_payload = Some(Bytes::from(raw));
                            last_frame_text = Some(txt.to_string());
                            break;
                        }
                        Some(Message::Binary(bin)) => {
                            frame_rtts.push(frame_start.elapsed());
                            last_frame_text = std::str::from_utf8(&bin).ok().map(ToOwned::to_owned);
                            last_frame_payload = Some(bin);
                            break;
                        }
                        Some(Message::Pong(_) | Message::Ping(_) | Message::Frame(_)) => continue,
                        Some(Message::Close(_)) | None => {
                            return Err(WsAttemptError::Protocol(ProtocolError::WebSocket(
                                "WebSocket closed before expected frame response".to_string(),
                            )));
                        }
                    }
                }
            }
        }
    }

    Ok((frame_rtts, last_frame_payload, last_frame_text))
}

#[cfg(feature = "protocols")]
#[allow(clippy::too_many_arguments)]
async fn execute_ws_step(
    connector: &ProtocolConnector,
    ws_pool: Option<&WsRuntimeState>,
    target: &str,
    uri: &http::Uri,
    headers: &HeaderMap,
    payload: &WsFramePayload,
    frames: usize,
    ping_interval: Option<Duration>,
    send_interval: Option<Duration>,
    vu_id: u64,
    mut sig_rx: watch::Receiver<u8>,
) -> Result<WsStepOutcome, WsAttemptError> {
    if *sig_rx.borrow() >= 1 {
        return Err(WsAttemptError::Interrupted);
    }

    let step_start = Instant::now();
    let mut slot_guard = if let Some(ws_state) = ws_pool {
        if ws_state.max_connections == Some(0) {
            return Err(WsAttemptError::Protocol(
                ProtocolError::MaxInFlightExceeded { max: 0 },
            ));
        }
        let slot = ws_state
            .clients
            .slot(ws_state.slot_id(vu_id as usize), target);
        let guard = tokio::select! {
            biased;
            _ = wait_for_stop(&mut sig_rx) => return Err(WsAttemptError::Interrupted),
            g = slot.lock_owned() => g,
        };
        if *sig_rx.borrow() >= 1 {
            return Err(WsAttemptError::Interrupted);
        }
        Some(guard)
    } else {
        None
    };

    let subscription = match payload {
        WsFramePayload::GraphQl(sub) => Some(sub),
        _ => None,
    };
    let mut conn = if let Some(cached) = slot_guard.as_mut().and_then(|g| g.take()) {
        // `connection_init` is allowed once per socket, so subscriptions never reuse one.
        if subscription.is_none() && cached.uri == *uri && cached.headers == *headers {
            cached.conn
        } else {
            let mut old_conn = cached.conn;
            let _ = tokio::time::timeout(Duration::from_millis(200), old_conn.close()).await;
            let (new_conn, _handshake) = tokio::select! {
                biased;
                _ = wait_for_stop(&mut sig_rx) => return Err(WsAttemptError::Interrupted),
                res = WsConnection::connect(connector, uri, headers, vu_id) => {
                    res.map_err(WsAttemptError::Protocol)?
                }
            };
            new_conn
        }
    } else {
        let (new_conn, _handshake) = tokio::select! {
            biased;
            _ = wait_for_stop(&mut sig_rx) => return Err(WsAttemptError::Interrupted),
            res = WsConnection::connect(connector, uri, headers, vu_id) => {
                res.map_err(WsAttemptError::Protocol)?
            }
        };
        new_conn
    };
    let upgrade_headers = conn.upgrade_headers().clone();
    let start_frames_sent = conn.frames_sent();
    let start_frames_received = conn.frames_received();
    let start_pings_sent = conn.pings_sent();
    let start_pongs_received = conn.pongs_received();

    let request_timeout = connector.timeouts().request;
    if let Some(sub) = subscription {
        let request = GraphQlWsRequest {
            init: sub.init.clone(),
            subscribe: sub.subscribe.clone(),
            max_events: sub.max_events,
        };
        let result = tokio::select! {
            biased;
            _ = wait_for_stop(&mut sig_rx) => Err(WsAttemptError::Interrupted),
            res = run_graphql_subscription(&mut conn, &request, request_timeout) => {
                res.map_err(WsAttemptError::Protocol)
            }
        };
        let _ = tokio::time::timeout(Duration::from_millis(200), conn.close()).await;
        let mut outcome = result?;
        let events = Value::Array(std::mem::take(&mut outcome.events)).to_string();
        return Ok(WsStepOutcome {
            upgrade_headers,
            frame_rtts: vec![outcome.duration],
            ping_rtts: Vec::new(),
            frames_sent: conn.frames_sent(),
            frames_received: conn.frames_received(),
            pings_sent: 0,
            pongs_received: 0,
            last_frame_payload: Some(Bytes::from(events.clone())),
            last_frame_text: Some(events),
            graphql: Some(outcome),
            total_duration: step_start.elapsed(),
        });
    }
    let (frame_rtts, last_frame_payload, last_frame_text) = match execute_ws_frames(
        &mut conn,
        payload,
        frames,
        ping_interval,
        send_interval,
        request_timeout,
        &mut sig_rx,
    )
    .await
    {
        Ok(res) => res,
        Err(err) => {
            let _ = tokio::time::timeout(Duration::from_millis(200), conn.close()).await;
            return Err(err);
        }
    };

    if conn.pings_sent() > conn.pongs_received() {
        let drain_deadline =
            tokio::time::Instant::now() + request_timeout.min(Duration::from_millis(100));
        while conn.pings_sent() > conn.pongs_received() {
            tokio::select! {
                biased;
                _ = wait_for_stop(&mut sig_rx) => break,
                _ = tokio::time::sleep_until(drain_deadline) => break,
                recv = conn.recv_frame() => {
                    match recv {
                        Ok(Some(_)) => continue,
                        Ok(None) | Err(_) => break,
                    }
                }
            }
        }
    }

    let ping_rtts = conn.drain_step_ping_rtts();
    let frames_sent = conn.frames_sent().saturating_sub(start_frames_sent);
    let frames_received = conn.frames_received().saturating_sub(start_frames_received);
    let pings_sent = conn.pings_sent().saturating_sub(start_pings_sent);
    let pongs_received = conn.pongs_received().saturating_sub(start_pongs_received);

    if let Some(mut guard) = slot_guard {
        if conn.is_clean_for_reuse() && *sig_rx.borrow() == 0 {
            *guard = Some(CachedWsConnection {
                uri: uri.clone(),
                headers: headers.clone(),
                conn,
            });
        } else {
            let _ = tokio::time::timeout(Duration::from_millis(200), conn.close()).await;
        }
    } else {
        let _ = conn.close().await;
    }

    Ok(WsStepOutcome {
        upgrade_headers,
        frame_rtts,
        ping_rtts,
        frames_sent,
        frames_received,
        pings_sent,
        pongs_received,
        last_frame_payload,
        last_frame_text,
        graphql: None,
        total_duration: step_start.elapsed(),
    })
}

#[cfg(feature = "protocols")]
fn sse_summary_to_json(summary: &SseStreamSummary) -> Option<Value> {
    let mut parsed_events = Vec::new();
    for ev in &summary.events {
        if let Ok(val) = serde_json::from_slice::<Value>(&ev.data) {
            parsed_events.push(val);
        }
    }
    match parsed_events.len() {
        0 => {
            if !summary.status.is_success() {
                summary
                    .raw_error_body
                    .as_deref()
                    .and_then(|b| serde_json::from_slice::<Value>(b).ok())
            } else {
                None
            }
        }
        1 => parsed_events.into_iter().next(),
        _ => Some(Value::Array(parsed_events)),
    }
}

enum StepPostOutcome {
    Continue,
    #[cfg_attr(
        not(any(feature = "scripting", feature = "wasm-hooks")),
        allow(dead_code)
    )]
    NextStep,
    BreakLoop,
}

enum PrimaryLatencies<'a> {
    Single(Duration),
    #[cfg(feature = "protocols")]
    Slice(&'a [Duration]),
    #[cfg(not(feature = "protocols"))]
    _Phantom(std::marker::PhantomData<&'a ()>),
}

enum ExtraSeries<'a> {
    None,
    #[cfg(feature = "http3")]
    QuicHandshake(Duration),
    #[cfg(feature = "protocols")]
    GrpcStream(&'a GrpcStreamOutcome),
    #[cfg(feature = "protocols")]
    Ws {
        graphql: Option<&'a GraphQlWsOutcome>,
        ping_rtts: &'a [Duration],
    },
    #[cfg(feature = "protocols")]
    Sse {
        ttfe: Option<Duration>,
        inter_event_shard: &'a crate::metrics::histogram::LatencyShard,
    },
    #[cfg(not(feature = "protocols"))]
    _Phantom(std::marker::PhantomData<&'a ()>),
}

enum StepCheckResult {
    Passed,
    CheckFailed(String),
    ProtocolStatusFailed(String),
}

struct StepSuccessOutcome<'a, F>
where
    F: FnOnce(Option<&Value>) -> StepCheckResult,
{
    latencies: PrimaryLatencies<'a>,
    status_class: StatusClass,
    status_for_error: Option<u16>,
    #[cfg_attr(
        not(any(feature = "scripting", feature = "wasm-hooks")),
        allow(dead_code)
    )]
    hook_status: u16,
    extra_series: ExtraSeries<'a>,
    resp_hdrs: Vec<(String, String)>,
    resp_body_bytes: Option<&'a [u8]>,
    err_resp_body: Option<&'a [u8]>,
    json_body: Option<Value>,
    #[cfg_attr(
        not(any(feature = "scripting", feature = "wasm-hooks")),
        allow(dead_code)
    )]
    hook_taint_json_override: Option<Value>,
    #[cfg_attr(
        not(any(feature = "scripting", feature = "wasm-hooks")),
        allow(dead_code)
    )]
    hook_body_override: Option<String>,
    check_fn: F,
}

enum StepOutcome<'a, F>
where
    F: FnOnce(Option<&Value>) -> StepCheckResult,
{
    Success(StepSuccessOutcome<'a, F>),
    Interrupted,
    ProtocolError {
        status: Option<u16>,
        status_class: StatusClass,
        message: String,
        resp_hdrs: Vec<(String, String)>,
        resp_body: Option<&'a [u8]>,
    },
}

struct StepAccountingCtx<'a> {
    rt: &'a RunnerRuntime,
    scenario_idx: usize,
    scenario: &'a CompiledScenario,
    sc_metrics: &'a ScenarioMetricsRuntime,
    step: &'a CompiledScenarioStep,
    stamp: PhaseStamp,
    record_metrics: bool,
    url: &'a str,
    req_method: &'a str,
    req_hdrs: &'a [(String, String)],
    req_body_bytes: Option<&'a [u8]>,
    attempt_start: Instant,
    http_reqs_total: u64,
    retries_total: u64,
}

struct StepAccountingState<'a, 't> {
    iter_ctx: &'a mut crate::engine::pacer::IterationContext,
    ctx: &'a mut crate::feeders::template::TemplateContext,
    taint_guard: &'a mut EphemeralTaintGuard<'t>,
    #[cfg(any(feature = "scripting", feature = "wasm-hooks"))]
    jump_count: &'a mut usize,
    step_idx: &'a mut usize,
    step_failed: &'a mut bool,
    aborted_by_extract: &'a mut bool,
}

fn account_step_outcome<'a, F>(
    ac: StepAccountingCtx<'a>,
    state: StepAccountingState<'a, '_>,
    outcome: StepOutcome<'a, F>,
) -> StepPostOutcome
where
    F: FnOnce(Option<&Value>) -> StepCheckResult,
{
    if matches!(outcome, StepOutcome::Interrupted) {
        return StepPostOutcome::BreakLoop;
    }

    if ac.retries_total > 0 {
        ac.rt
            .retries_total
            .fetch_add(ac.retries_total, Ordering::Relaxed);
    }
    ac.rt
        .http_reqs_total
        .fetch_add(ac.http_reqs_total, Ordering::Relaxed);
    ac.sc_metrics
        .http_reqs_total
        .fetch_add(ac.http_reqs_total, Ordering::Relaxed);

    let ok = match outcome {
        StepOutcome::Interrupted => unreachable!("handled above"),
        StepOutcome::ProtocolError {
            status,
            status_class,
            message,
            resp_hdrs,
            resp_body,
        } => {
            increment_status_class_counter(ac.rt, status_class);
            *state.step_failed = true;
            record_agg_sample(
                &ac.rt.histogram_aggregator,
                ac.stamp,
                MetricKey {
                    scenario: ac.scenario.name.clone(),
                    step: ac.step.compiled.label.clone(),
                    status_class,
                    phase_id: None,
                },
                ac.attempt_start.elapsed(),
            );
            record_agg_counters(
                &ac.rt.histogram_aggregator,
                ac.stamp,
                CounterDelta {
                    http_reqs_total: ac.http_reqs_total,
                    retries_total: ac.retries_total,
                    http_req_failed: 1,
                    policy_throttled_total: 0,
                },
            );
            record_step_error(
                ac.rt,
                ac.scenario_idx,
                state.taint_guard,
                &ac.scenario.name,
                &ac.step.compiled.label,
                ac.req_method,
                ac.url,
                status,
                &message,
                ac.req_hdrs,
                ac.req_body_bytes,
                &resp_hdrs,
                resp_body,
            );
            return StepPostOutcome::Continue;
        }
        StepOutcome::Success(ok) => ok,
    };

    let record_one = |dur: Duration, iter_ctx: &mut crate::engine::pacer::IterationContext| {
        let sample = iter_ctx.clock.record_step(*state.step_idx, dur);
        if ac.record_metrics {
            record_latency(&ac.rt.service_hist, sample.service_latency);
            record_latency(&ac.rt.co_hist, sample.co_corrected_latency);
            record_latency(&ac.sc_metrics.service_hist, sample.service_latency);
            record_latency(&ac.sc_metrics.co_hist, sample.co_corrected_latency);
        }
        record_agg_sample(
            &ac.rt.histogram_aggregator,
            ac.stamp,
            MetricKey {
                scenario: ac.scenario.name.clone(),
                step: ac.step.compiled.label.clone(),
                status_class: ok.status_class,
                phase_id: None,
            },
            sample.service_latency,
        );
    };
    match ok.latencies {
        PrimaryLatencies::Single(dur) => record_one(dur, state.iter_ctx),
        #[cfg(feature = "protocols")]
        PrimaryLatencies::Slice(durs) => {
            for dur in durs {
                record_one(*dur, state.iter_ctx);
            }
        }
        #[cfg(not(feature = "protocols"))]
        PrimaryLatencies::_Phantom(_) => {}
    }

    increment_status_class_counter(ac.rt, ok.status_class);

    match ok.extra_series {
        ExtraSeries::None => {}
        #[cfg(feature = "http3")]
        ExtraSeries::QuicHandshake(dur) => {
            record_agg_sample(
                &ac.rt.histogram_aggregator,
                ac.stamp,
                MetricKey {
                    scenario: ac.scenario.name.clone(),
                    step: format!("{}:quic_handshake", ac.step.compiled.label),
                    status_class: ok.status_class,
                    phase_id: None,
                },
                dur,
            );
        }
        #[cfg(feature = "protocols")]
        ExtraSeries::GrpcStream(stream) => {
            record_grpc_stream_series(
                ac.rt,
                ac.stamp,
                &ac.scenario.name,
                &ac.step.compiled.label,
                ok.status_class,
                stream,
            );
        }
        #[cfg(feature = "protocols")]
        ExtraSeries::Ws { graphql, ping_rtts } => {
            if let Some(graphql) = graphql {
                record_subscription_series(
                    ac.rt,
                    ac.stamp,
                    &ac.scenario.name,
                    &ac.step.compiled.label,
                    ok.status_class,
                    graphql,
                );
            }
            for ping_rtt in ping_rtts {
                record_agg_sample(
                    &ac.rt.histogram_aggregator,
                    ac.stamp,
                    MetricKey {
                        scenario: ac.scenario.name.clone(),
                        step: format!("{}:ping", ac.step.compiled.label),
                        status_class: ok.status_class,
                        phase_id: None,
                    },
                    *ping_rtt,
                );
            }
        }
        #[cfg(feature = "protocols")]
        ExtraSeries::Sse {
            ttfe,
            inter_event_shard,
        } => {
            if let Some(ttfe) = ttfe {
                record_agg_sample(
                    &ac.rt.histogram_aggregator,
                    ac.stamp,
                    MetricKey {
                        scenario: ac.scenario.name.clone(),
                        step: format!("{}:ttfe", ac.step.compiled.label),
                        status_class: ok.status_class,
                        phase_id: None,
                    },
                    ttfe,
                );
            }
            for iv in inter_event_shard.histogram().iter_recorded() {
                let count = iv.count_at_value();
                let us = iv.value_iterated_to();
                for _ in 0..count {
                    record_agg_sample(
                        &ac.rt.histogram_aggregator,
                        ac.stamp,
                        MetricKey {
                            scenario: ac.scenario.name.clone(),
                            step: format!("{}:inter_event", ac.step.compiled.label),
                            status_class: ok.status_class,
                            phase_id: None,
                        },
                        Duration::from_micros(us),
                    );
                }
            }
        }
        #[cfg(not(feature = "protocols"))]
        ExtraSeries::_Phantom(_) => {}
    }

    #[cfg(any(feature = "scripting", feature = "wasm-hooks"))]
    if let Some(hook) = &ac.step.after_response {
        // Hooks can abort before extraction runs; taint secret extracts first.
        let taint_json = ok
            .hook_taint_json_override
            .as_ref()
            .or(ok.json_body.as_ref());
        taint_secret_extracts(
            state.taint_guard,
            &ac.step.compiled.extracts,
            &ok.resp_hdrs,
            taint_json,
        );
        let body_str = ok.hook_body_override.unwrap_or_else(|| {
            ok.resp_body_bytes
                .map(|b| String::from_utf8_lossy(b).into_owned())
                .unwrap_or_default()
        });
        let hook_resp = HookResponse {
            status: ok.hook_status,
            headers: pairs_to_btree(&ok.resp_hdrs),
            body: body_str,
            vars: template_ctx_to_btree(state.ctx),
        };
        match invoke_after_response(
            ac.rt,
            ac.scenario,
            hook,
            hook_resp,
            state.ctx,
            state.taint_guard,
            state.jump_count,
        ) {
            Ok(HookStepControl::Proceed) => {}
            Ok(HookStepControl::SkipStep) => {
                record_agg_counters(
                    &ac.rt.histogram_aggregator,
                    ac.stamp,
                    CounterDelta {
                        http_reqs_total: ac.http_reqs_total,
                        retries_total: ac.retries_total,
                        http_req_failed: 0,
                        policy_throttled_total: 0,
                    },
                );
                if let Some(tracker) = &ac.rt.abort_on
                    && tracker.record(false)
                {
                    ac.rt.shutdown_signal.trigger_graceful_stop();
                    return StepPostOutcome::BreakLoop;
                }
                *state.step_idx += 1;
                return StepPostOutcome::NextStep;
            }
            Ok(HookStepControl::JumpTo(next_idx)) => {
                record_agg_counters(
                    &ac.rt.histogram_aggregator,
                    ac.stamp,
                    CounterDelta {
                        http_reqs_total: ac.http_reqs_total,
                        retries_total: ac.retries_total,
                        http_req_failed: 0,
                        policy_throttled_total: 0,
                    },
                );
                if let Some(tracker) = &ac.rt.abort_on
                    && tracker.record(false)
                {
                    ac.rt.shutdown_signal.trigger_graceful_stop();
                    return StepPostOutcome::BreakLoop;
                }
                *state.step_idx = next_idx;
                return StepPostOutcome::NextStep;
            }
            Ok(HookStepControl::AbortIteration(reason)) | Err(reason) => {
                record_step_error(
                    ac.rt,
                    ac.scenario_idx,
                    state.taint_guard,
                    &ac.scenario.name,
                    &ac.step.compiled.label,
                    ac.req_method,
                    ac.url,
                    ok.status_for_error,
                    &reason,
                    ac.req_hdrs,
                    ac.req_body_bytes,
                    &ok.resp_hdrs,
                    ok.resp_body_bytes,
                );
                record_agg_counters(
                    &ac.rt.histogram_aggregator,
                    ac.stamp,
                    CounterDelta {
                        http_reqs_total: ac.http_reqs_total,
                        retries_total: ac.retries_total,
                        http_req_failed: 1,
                        policy_throttled_total: 0,
                    },
                );
                if let Some(tracker) = &ac.rt.abort_on
                    && tracker.record(true)
                {
                    ac.rt.shutdown_signal.trigger_graceful_stop();
                }
                return StepPostOutcome::BreakLoop;
            }
        }
    }

    // Extract and taint `secret: true` fields before recording any step errors
    // so check failures on the same step scrub raw secrets in ErrorRingBuffer.
    let extract_err = taint_and_apply_extracts(
        state.taint_guard,
        state.ctx,
        &ac.step.compiled.label,
        &ac.step.compiled.extracts,
        ok.json_body.as_ref(),
        &ok.resp_hdrs,
    );

    match (ok.check_fn)(ok.json_body.as_ref()) {
        StepCheckResult::Passed => {}
        StepCheckResult::CheckFailed(msg) => {
            *state.step_failed = true;
            ac.rt.check_failures_total.fetch_add(1, Ordering::Relaxed);
            record_step_error(
                ac.rt,
                ac.scenario_idx,
                state.taint_guard,
                &ac.scenario.name,
                &ac.step.compiled.label,
                ac.req_method,
                ac.url,
                ok.status_for_error,
                &msg,
                ac.req_hdrs,
                ac.req_body_bytes,
                &ok.resp_hdrs,
                ok.err_resp_body,
            );
        }
        StepCheckResult::ProtocolStatusFailed(msg) => {
            *state.step_failed = true;
            record_step_error(
                ac.rt,
                ac.scenario_idx,
                state.taint_guard,
                &ac.scenario.name,
                &ac.step.compiled.label,
                ac.req_method,
                ac.url,
                ok.status_for_error,
                &msg,
                ac.req_hdrs,
                ac.req_body_bytes,
                &ok.resp_hdrs,
                ok.err_resp_body,
            );
        }
    }

    if let Some(ext_err) = extract_err {
        let count_failure = !*state.step_failed;
        *state.step_failed = true;
        ac.rt.extract_failures_total.fetch_add(1, Ordering::Relaxed);
        record_step_error_with_count(
            ac.rt,
            ac.scenario_idx,
            count_failure,
            state.taint_guard,
            &ac.scenario.name,
            &ac.step.compiled.label,
            ac.req_method,
            ac.url,
            ok.status_for_error,
            &ext_err.to_string(),
            ac.req_hdrs,
            ac.req_body_bytes,
            &ok.resp_hdrs,
            ok.resp_body_bytes,
        );
        if ac.scenario.on_extract_failure == ExtractFailurePolicy::AbortIteration {
            *state.aborted_by_extract = true;
        }
    }

    record_agg_counters(
        &ac.rt.histogram_aggregator,
        ac.stamp,
        CounterDelta {
            http_reqs_total: ac.http_reqs_total,
            retries_total: ac.retries_total,
            http_req_failed: u64::from(*state.step_failed),
            policy_throttled_total: 0,
        },
    );
    StepPostOutcome::Continue
}

fn increment_status_class_counter(rt: &RunnerRuntime, status_class: StatusClass) {
    match status_class {
        StatusClass::Info1xx => {
            rt.status_1xx.fetch_add(1, Ordering::Relaxed);
        }
        StatusClass::Success2xx => {
            rt.status_2xx.fetch_add(1, Ordering::Relaxed);
        }
        StatusClass::Redirect3xx => {
            rt.status_3xx.fetch_add(1, Ordering::Relaxed);
        }
        StatusClass::ClientError4xx => {
            rt.status_4xx.fetch_add(1, Ordering::Relaxed);
        }
        StatusClass::ServerError5xx => {
            rt.status_5xx.fetch_add(1, Ordering::Relaxed);
        }
        StatusClass::TransportError => {
            rt.status_transport_error.fetch_add(1, Ordering::Relaxed);
        }
    }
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

#[cfg(feature = "protocols")]
fn grpc_target_for<'a>(
    rt: &'a RunnerRuntime,
    step: &CompiledStep,
) -> Result<(&'a GrpcRuntimeState, &'a GrpcTarget), ProtocolError> {
    rt.grpc
        .as_ref()
        .and_then(|state| {
            let target = state.targets.get(step.target_base(&rt.target_base))?;
            Some((state, target))
        })
        .ok_or_else(|| ProtocolError::Grpc("gRPC runtime state is not initialized".to_string()))
}

/// Result of one gRPC step attempt; `stream` is set for streaming modes.
#[cfg(feature = "protocols")]
struct GrpcCallResult {
    call: GrpcJsonCallOutcome,
    stream: Option<GrpcStreamOutcome>,
}

/// Dispatch a gRPC step by its configured mode.
///
/// Streaming responses are exposed to checks and extraction as a JSON array of messages, except
/// client streaming, whose single reply is exposed as-is.
#[cfg(feature = "protocols")]
async fn execute_grpc_call(
    client: &DynamicGrpcClient,
    step: &CompiledStep,
    method: &str,
    payload: &Value,
    headers: &HeaderMap,
    collect_messages: bool,
) -> Result<GrpcCallResult, ProtocolError> {
    use crate::config::GrpcMode;

    let CompiledStepKind::Grpc {
        mode,
        send_interval,
        max_messages,
        ..
    } = &step.kind
    else {
        return Err(ProtocolError::Grpc("step is not a gRPC step".to_string()));
    };
    let options = GrpcStreamOptions {
        max_messages: *max_messages,
        collect_messages,
        send_interval: *send_interval,
    };
    // A hook may replace the message array with a single object.
    let requests = match payload {
        Value::Array(items) => items.as_slice(),
        single => std::slice::from_ref(single),
    };
    let mut outcome = match mode {
        GrpcMode::Unary => {
            let call = client
                .unary_json_outcome(method, payload, Some(headers))
                .await?;
            return Ok(GrpcCallResult { call, stream: None });
        }
        GrpcMode::ServerStreaming => {
            client
                .server_streaming_json_outcome(method, payload, Some(headers), options)
                .await?
        }
        GrpcMode::ClientStreaming => {
            client
                .client_streaming_json_outcome(method, requests, Some(headers), options)
                .await?
        }
        GrpcMode::BidiStreaming => {
            client
                .bidi_streaming_json_outcome(method, requests, Some(headers), options)
                .await?
        }
    };
    let messages = std::mem::take(&mut outcome.messages);
    let response_json = match mode {
        GrpcMode::ClientStreaming => messages.into_iter().next(),
        _ => collect_messages.then_some(Value::Array(messages)),
    };
    Ok(GrpcCallResult {
        call: GrpcJsonCallOutcome {
            status_code: outcome.status_code,
            status_message: outcome.status_message.clone(),
            response_json,
            metadata: outcome.metadata.clone(),
            latency: outcome.latency,
        },
        stream: Some(outcome),
    })
}

#[cfg(feature = "protocols")]
fn evaluate_grpc_result_checks(
    checks: &[crate::engine::lifecycle::CompiledCheck],
    call: &GrpcJsonCallOutcome,
    stream: Option<&GrpcStreamOutcome>,
) -> Result<(), crate::config::CheckFailure> {
    match stream {
        Some(stream) => evaluate_compiled_grpc_stream_checks(
            checks,
            call.status_code,
            usize::try_from(stream.message_count).unwrap_or(usize::MAX),
            call.response_json.as_ref(),
        ),
        None => {
            evaluate_compiled_grpc_checks(checks, call.status_code, call.response_json.as_ref())
        }
    }
}

/// Record `<step>:ttfm` and `<step>:inter_msg` for one streaming gRPC call.
#[cfg(feature = "protocols")]
fn record_grpc_stream_series(
    rt: &RunnerRuntime,
    stamp: PhaseStamp,
    scenario: &str,
    label: &str,
    status_class: StatusClass,
    stream: &GrpcStreamOutcome,
) {
    let key = |suffix: &str| MetricKey {
        scenario: scenario.to_string(),
        step: format!("{label}:{suffix}"),
        status_class,
        phase_id: None,
    };
    if let Some(ttfm) = stream.ttfm {
        record_agg_sample(&rt.histogram_aggregator, stamp, key("ttfm"), ttfm);
    }
    record_agg_samples(
        &rt.histogram_aggregator,
        stamp,
        &key("inter_msg"),
        &stream.inter_msg,
    );
}

/// Record `<step>:ttfe` and `<step>:inter_event` for one GraphQL subscription.
#[cfg(feature = "protocols")]
fn record_subscription_series(
    rt: &RunnerRuntime,
    stamp: PhaseStamp,
    scenario: &str,
    label: &str,
    status_class: StatusClass,
    outcome: &GraphQlWsOutcome,
) {
    let key = |suffix: &str| MetricKey {
        scenario: scenario.to_string(),
        step: format!("{label}:{suffix}"),
        status_class,
        phase_id: None,
    };
    if let Some(ttfe) = outcome.ttfe {
        record_agg_sample(&rt.histogram_aggregator, stamp, key("ttfe"), ttfe);
    }
    record_agg_samples(
        &rt.histogram_aggregator,
        stamp,
        &key("inter_event"),
        &outcome.inter_event,
    );
}

/// Rows drawn from a step's `stream_feeder`.
#[cfg(feature = "protocols")]
enum StreamRows {
    Rows(Vec<BTreeMap<String, String>>),
    /// `on_exhausted: stop` with no row left for this stream.
    Stop,
    Error(String),
}

/// Draw up to `max_messages` rows. A feeder that runs out part-way yields a shorter stream; the
/// next attempt reports the exhaustion.
#[cfg(feature = "protocols")]
async fn next_stream_rows(
    rt: &RunnerRuntime,
    step: &CompiledStep,
    vu_id: usize,
    taint_guard: &mut EphemeralTaintGuard<'_>,
) -> StreamRows {
    let CompiledStepKind::Grpc {
        stream_feeder: Some(name),
        max_messages,
        ..
    } = &step.kind
    else {
        return StreamRows::Rows(Vec::new());
    };
    let Some(feeder) = rt.stream_feeders.get(name) else {
        return StreamRows::Error(format!("stream_feeder '{name}' is not open"));
    };
    let mut rows = Vec::new();
    for _ in 0..max_messages.unwrap_or(1) {
        match feeder.next_row(vu_id).await {
            Ok(FeederOutcome::Row(row)) => {
                for val in row.sensitive_values() {
                    taint_guard.add_ephemeral_secret(val);
                }
                rows.push(row.values);
            }
            Ok(_) if !rows.is_empty() => break,
            Ok(FeederOutcome::ExhaustedStop) => return StreamRows::Stop,
            Ok(FeederOutcome::ExhaustedError) => {
                return StreamRows::Error(format!("stream_feeder '{name}' is exhausted"));
            }
            Err(err) => return StreamRows::Error(err.to_string()),
        }
    }
    StreamRows::Rows(rows)
}

/// Drop the cached channel so the next call on this slot and target reconnects.
#[cfg(feature = "protocols")]
async fn invalidate_grpc_client(rt: &RunnerRuntime, step: &CompiledStep, vu_id: usize) {
    if let Ok((state, target)) = grpc_target_for(rt, step) {
        state
            .clients
            .invalidate(state.slot_id(vu_id), &target.uri)
            .await;
    }
}

#[cfg(feature = "protocols")]
async fn get_or_connect_grpc_client(
    rt: &RunnerRuntime,
    step: &CompiledStep,
    vu_id: usize,
    calls_per_connection: Option<usize>,
) -> Result<DynamicGrpcClient, ProtocolError> {
    let (grpc_state, target) = grpc_target_for(rt, step)?;
    if grpc_state.max_connections == Some(0) {
        return Err(ProtocolError::MaxInFlightExceeded { max: 0 });
    }
    let pool = target.descriptor_pool.get().cloned().ok_or_else(|| {
        ProtocolError::Proto("gRPC DescriptorPool is not initialized".to_string())
    })?;

    let slot = grpc_state
        .clients
        .slot(grpc_state.slot_id(vu_id), &target.uri);
    let mut guard = slot.lock().await;

    if let Some(entry) = guard.as_mut() {
        let under_limit = calls_per_connection.is_none_or(|limit| entry.calls_used < limit);
        if under_limit {
            entry.calls_used = entry.calls_used.saturating_add(1);
            return Ok(entry.client.clone());
        }
        *guard = None;
    }

    let client = DynamicGrpcClient::connect(
        Arc::clone(rt.connector_for(step)),
        &target.uri,
        pool,
        vu_id as u64,
    )
    .await?;

    if calls_per_connection != Some(1) {
        *guard = Some(CachedGrpcClient {
            client: client.clone(),
            calls_used: 1,
        });
    }
    Ok(client)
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
#[cfg(any(feature = "scripting", feature = "wasm-hooks"))]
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

#[cfg(feature = "llm")]
async fn wait_for_llm_stop(rx: &mut watch::Receiver<u8>, graceful_stop: Duration) {
    wait_for_stop(rx).await;
    if *rx.borrow() >= 2 {
        return;
    }
    tokio::select! {
        biased;
        _ = wait_for_hard_stop(rx) => {}
        () = tokio::time::sleep(graceful_stop) => {}
    }
}

#[cfg(feature = "protocols")]
fn step_is_llm(step: &CompiledStep) -> bool {
    #[cfg(feature = "llm")]
    {
        step.llm_spec().is_some()
    }
    #[cfg(not(feature = "llm"))]
    {
        let _ = step;
        false
    }
}

#[cfg(feature = "protocols")]
async fn wait_for_step_stop(rx: &mut watch::Receiver<u8>, is_llm: bool, graceful_stop: Duration) {
    if is_llm {
        #[cfg(feature = "llm")]
        {
            wait_for_llm_stop(rx, graceful_stop).await;
            return;
        }
    }
    let _ = graceful_stop;
    wait_for_stop(rx).await;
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

#[cfg(feature = "telemetry")]
fn fallback_telemetry_ssrf_policy(effective: &EffectivePolicy) -> SsrfPolicy {
    SsrfPolicy {
        allow_hosts: Vec::new(),
        allow_loopback: if effective.cidrs.allow_loopback {
            Some(effective.cidrs.allow_loopback_ports.clone())
        } else {
            None
        },
        allow_private_cidrs: effective.cidrs.allow_private_cidrs,
        allow_metadata: effective.cidrs.allow_metadata,
        respect_proxy_env: effective.cidrs.allow_proxy_env,
        ..SsrfPolicy::default()
    }
}

#[cfg(feature = "telemetry")]
fn compile_telemetry_runtime(
    spec: &Spec,
    effective_policy: &EffectivePolicy,
    options: &RunnerOptions,
    redactor: &Redactor,
    dns: &crate::transport::SharedDnsResolver,
    tls: &crate::transport::TlsOptions,
) -> Result<Option<TelemetryRuntime>, RunnerError> {
    if !options.allow_telemetry_export {
        return Ok(None);
    }
    let Some(tel_cfg) = &spec.telemetry else {
        return Ok(None);
    };

    if !options.allow_metrics_server && tel_cfg.metrics_server.is_some() {
        return Err(RunnerError::Config(ConfigError::SemanticValidation {
            instance_path: "/telemetry/metrics_server".to_string(),
            message: "telemetry.metrics_server is disabled by runner policy".to_string(),
        }));
    }

    if let Some(ms) = &tel_cfg.metrics_server
        && let Some(tok) = &ms.auth_token
    {
        redactor.add_global_secret(tok);
    }
    if let Some(rw) = &tel_cfg.prometheus_remote_write {
        for val in rw.headers.values() {
            redactor.add_header_secret(val);
        }
    }
    if let Some(otlp) = &tel_cfg.otlp {
        for val in otlp.headers.values() {
            redactor.add_header_secret(val);
        }
    }

    let telemetry_ssrf = options
        .telemetry_ssrf_policy
        .clone()
        .unwrap_or_else(|| fallback_telemetry_ssrf_policy(effective_policy));

    let remote_write = if let Some(rw) = &tel_cfg.prometheus_remote_write {
        let timeout = parse_duration(&rw.timeout, "/telemetry/prometheus_remote_write/timeout")?;
        let interval = parse_duration(&rw.interval, "/telemetry/prometheus_remote_write/interval")?;
        if timeout.is_zero() || interval.is_zero() {
            return Err(RunnerError::Config(ConfigError::SemanticValidation {
                instance_path: "/telemetry/prometheus_remote_write".to_string(),
                message: "telemetry.prometheus_remote_write timeout and interval must be > 0"
                    .to_string(),
            }));
        }
        let headers: Vec<(String, String)> = rw
            .headers
            .iter()
            .map(|(k, v)| (k.clone(), v.clone()))
            .collect();
        let exporter = RemoteWriteExporter::new_with_transport(
            RemoteWriteConfig {
                endpoint: rw.endpoint.clone(),
                headers,
                timeout,
            },
            telemetry_ssrf.clone(),
            Arc::clone(dns),
            tls.clone(),
            redactor.clone(),
        )?;
        Some(CompiledRemoteWrite {
            endpoint: rw.endpoint.clone(),
            interval,
            exporter: Arc::new(exporter),
        })
    } else {
        None
    };

    let otlp = if let Some(otlp_cfg) = &tel_cfg.otlp {
        let timeout = parse_duration(&otlp_cfg.timeout, "/telemetry/otlp/timeout")?;
        let interval = parse_duration(&otlp_cfg.interval, "/telemetry/otlp/interval")?;
        if timeout.is_zero() || interval.is_zero() {
            return Err(RunnerError::Config(ConfigError::SemanticValidation {
                instance_path: "/telemetry/otlp".to_string(),
                message: "telemetry.otlp timeout and interval must be > 0".to_string(),
            }));
        }
        let headers: Vec<(String, String)> = otlp_cfg
            .headers
            .iter()
            .map(|(k, v)| (k.clone(), v.clone()))
            .collect();
        let exporter = OtlpExporter::new_with_transport(
            OtlpConfig {
                endpoint: otlp_cfg.endpoint.clone(),
                headers,
                timeout,
            },
            telemetry_ssrf.clone(),
            Arc::clone(dns),
            tls.clone(),
            redactor.clone(),
        )?;
        Some(CompiledOtlp {
            endpoint: otlp_cfg.endpoint.clone(),
            interval,
            exporter: Arc::new(exporter),
        })
    } else {
        None
    };

    let metrics_server = if let Some(ms) = &tel_cfg.metrics_server {
        let bind: SocketAddr = ms.bind.parse().map_err(|err| {
            RunnerError::Config(ConfigError::SemanticValidation {
                instance_path: "/telemetry/metrics_server/bind".to_string(),
                message: format!(
                    "invalid SocketAddr '{}' for telemetry.metrics_server.bind: {err}",
                    ms.bind
                ),
            })
        })?;
        Some(CompiledMetricsServer {
            bind,
            auth_token: ms.auth_token.clone(),
        })
    } else {
        None
    };

    Ok(Some(TelemetryRuntime {
        region: tel_cfg.region.clone(),
        ssrf_policy: telemetry_ssrf,
        remote_write,
        otlp,
        metrics_server,
        active_metrics_server_addr: Mutex::new(None),
    }))
}

#[cfg(feature = "telemetry")]
fn build_telemetry_snapshot(rt: &RunnerRuntime, region: &str) -> TelemetrySnapshot {
    let health = GeneratorHealth {
        active_vus: rt.active_vus.load(Ordering::Relaxed),
        in_flight_requests: (rt.pool.shutdown().in_flight() as u64)
            .saturating_add(rt.protocol_in_flight.load(Ordering::Relaxed)),
        retries_total: rt.retries_total.load(Ordering::Relaxed),
        policy_throttled_total: rt.policy_throttled_total.load(Ordering::Relaxed),
        histogram_overflow_total: 0,
        interrupted_iterations_total: rt.pool.shutdown().interrupted_iterations(),
    };
    let agg = rt
        .histogram_aggregator
        .lock()
        .unwrap_or_else(|p| p.into_inner());
    TelemetrySnapshot::from_aggregator(&agg, region, health)
}

#[cfg(feature = "telemetry")]
struct TelemetryRunHandle {
    snapshot_lock: Arc<tokio::sync::RwLock<TelemetrySnapshot>>,
    metrics_server: Option<MetricsServer>,
    stop_tx: watch::Sender<bool>,
    tasks: Vec<tokio::task::JoinHandle<()>>,
}

#[cfg(feature = "telemetry")]
async fn start_telemetry_run(
    rt: &Arc<RunnerRuntime>,
) -> Result<Option<TelemetryRunHandle>, TelemetryError> {
    let Some(tel) = &rt.telemetry else {
        return Ok(None);
    };

    let initial_snapshot = build_telemetry_snapshot(rt, &tel.region);
    let snapshot_lock = Arc::new(tokio::sync::RwLock::new(initial_snapshot));

    let metrics_server = if let Some(ms_cfg) = &tel.metrics_server {
        let server = MetricsServer::bind_with_auth(
            ms_cfg.bind,
            Arc::clone(&snapshot_lock),
            ms_cfg.auth_token.clone(),
        )
        .await?;
        let local_addr = server.local_addr();
        *tel.active_metrics_server_addr
            .lock()
            .unwrap_or_else(|p| p.into_inner()) = Some(local_addr);
        Some(server)
    } else {
        None
    };

    let (stop_tx, stop_rx) = watch::channel(false);
    let mut tasks = Vec::new();

    if let Some(rw) = &tel.remote_write {
        let rt_c = Arc::clone(rt);
        let snap_c = Arc::clone(&snapshot_lock);
        let exporter = Arc::clone(&rw.exporter);
        let region = tel.region.clone();
        let interval = rw.interval;
        let mut rx = stop_rx.clone();
        tasks.push(tokio::spawn(async move {
            let start = tokio::time::Instant::now() + interval;
            let mut ticker = tokio::time::interval_at(start, interval);
            ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
            loop {
                tokio::select! {
                    biased;
                    changed = rx.changed() => {
                        if changed.is_err() || *rx.borrow() {
                            break;
                        }
                    }
                    _ = ticker.tick() => {
                        let snapshot = build_telemetry_snapshot(&rt_c, &region);
                        {
                            let mut guard = snap_c.write().await;
                            *guard = snapshot.clone();
                        }
                        let export_res = tokio::select! {
                            biased;
                            changed = rx.changed() => {
                                if changed.is_err() || *rx.borrow() {
                                    break;
                                }
                                continue;
                            }
                            res = exporter.export(&snapshot) => res,
                        };
                        if let Err(err) = export_res {
                            rt_c.telemetry_export_errors_total.fetch_add(1, Ordering::Relaxed);
                            let scrubbed = rt_c.redactor.scrub_str(&err.to_string());
                            eprintln!("warning: prometheus_remote_write telemetry export failed: {scrubbed}");
                        }
                    }
                }
            }
        }));
    }

    if let Some(otlp) = &tel.otlp {
        let rt_c = Arc::clone(rt);
        let snap_c = Arc::clone(&snapshot_lock);
        let exporter = Arc::clone(&otlp.exporter);
        let region = tel.region.clone();
        let interval = otlp.interval;
        let mut rx = stop_rx.clone();
        tasks.push(tokio::spawn(async move {
            let start = tokio::time::Instant::now() + interval;
            let mut ticker = tokio::time::interval_at(start, interval);
            ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
            loop {
                tokio::select! {
                    biased;
                    changed = rx.changed() => {
                        if changed.is_err() || *rx.borrow() {
                            break;
                        }
                    }
                    _ = ticker.tick() => {
                        let snapshot = build_telemetry_snapshot(&rt_c, &region);
                        {
                            let mut guard = snap_c.write().await;
                            *guard = snapshot.clone();
                        }
                        let export_res = tokio::select! {
                            biased;
                            changed = rx.changed() => {
                                if changed.is_err() || *rx.borrow() {
                                    break;
                                }
                                continue;
                            }
                            res = exporter.export(&snapshot) => res,
                        };
                        if let Err(err) = export_res {
                            rt_c.telemetry_export_errors_total.fetch_add(1, Ordering::Relaxed);
                            let scrubbed = rt_c.redactor.scrub_str(&err.to_string());
                            eprintln!("warning: otlp telemetry export failed: {scrubbed}");
                        }
                    }
                }
            }
        }));
    }

    if metrics_server.is_some() {
        let rt_c = Arc::clone(rt);
        let snap_c = Arc::clone(&snapshot_lock);
        let region = tel.region.clone();
        let mut rx = stop_rx;
        tasks.push(tokio::spawn(async move {
            let refresh_interval = Duration::from_millis(100);
            let start = tokio::time::Instant::now() + refresh_interval;
            let mut ticker = tokio::time::interval_at(start, refresh_interval);
            ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
            loop {
                tokio::select! {
                    biased;
                    changed = rx.changed() => {
                        if changed.is_err() || *rx.borrow() {
                            break;
                        }
                    }
                    _ = ticker.tick() => {
                        let snapshot = build_telemetry_snapshot(&rt_c, &region);
                        let mut guard = snap_c.write().await;
                        *guard = snapshot;
                    }
                }
            }
        }));
    }

    Ok(Some(TelemetryRunHandle {
        snapshot_lock,
        metrics_server,
        stop_tx,
        tasks,
    }))
}

#[cfg(feature = "telemetry")]
impl TelemetryRunHandle {
    async fn finish(self, rt: &Arc<RunnerRuntime>, graceful_stop: Duration) {
        let _ = self.stop_tx.send(true);
        for handle in self.tasks {
            let abort_handle = handle.abort_handle();
            if tokio::time::timeout(Duration::from_millis(250), handle)
                .await
                .is_err()
            {
                abort_handle.abort();
            }
        }

        let Some(tel) = &rt.telemetry else {
            return;
        };

        let final_snapshot = build_telemetry_snapshot(rt, &tel.region);
        {
            let mut guard = self.snapshot_lock.write().await;
            *guard = final_snapshot.clone();
        }

        if tel.remote_write.is_some() || tel.otlp.is_some() {
            let mut sig_rx = rt.shutdown_signal.subscribe();
            let flush_fut = async {
                let rw_fut = async {
                    if let Some(rw) = &tel.remote_write
                        && let Err(err) = rw.exporter.export(&final_snapshot).await
                    {
                        rt.telemetry_export_errors_total
                            .fetch_add(1, Ordering::Relaxed);
                        let scrubbed = rt.redactor.scrub_str(&err.to_string());
                        eprintln!(
                            "warning: final prometheus_remote_write telemetry export failed: {scrubbed}"
                        );
                    }
                };
                let otlp_fut = async {
                    if let Some(otlp) = &tel.otlp
                        && let Err(err) = otlp.exporter.export(&final_snapshot).await
                    {
                        rt.telemetry_export_errors_total
                            .fetch_add(1, Ordering::Relaxed);
                        let scrubbed = rt.redactor.scrub_str(&err.to_string());
                        eprintln!("warning: final otlp telemetry export failed: {scrubbed}");
                    }
                };
                tokio::join!(rw_fut, otlp_fut);
            };
            tokio::select! {
                biased;
                _ = wait_for_hard_stop(&mut sig_rx) => {
                    rt.telemetry_export_errors_total.fetch_add(1, Ordering::Relaxed);
                    eprintln!("warning: final telemetry flush aborted by hard stop");
                }
                res = tokio::time::timeout(graceful_stop, flush_fut) => {
                    if res.is_err() {
                        rt.telemetry_export_errors_total.fetch_add(1, Ordering::Relaxed);
                        eprintln!(
                            "warning: final telemetry flush timed out after {:?}",
                            graceful_stop
                        );
                    }
                }
            }
        }

        if let Some(server) = self.metrics_server {
            server.shutdown().await;
            *tel.active_metrics_server_addr
                .lock()
                .unwrap_or_else(|p| p.into_inner()) = None;
        }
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

/// Reject hook runtimes disabled by the MCP sandbox (Rhai via `allow_scripting`, WASM via
/// `allow_wasm`, independently).
#[allow(clippy::fn_params_excessive_bools, unused_variables)]
fn hooks_sandbox_check(
    has_rhai: bool,
    allow_scripting: bool,
    has_wasm: bool,
    allow_wasm: bool,
) -> Result<(), RunnerError> {
    #[cfg(feature = "scripting")]
    if has_rhai && !allow_scripting {
        return Err(RunnerError::Scripting(RhaiHookError::McpSandboxRejected));
    }
    #[cfg(feature = "wasm-hooks")]
    if has_wasm && !allow_wasm {
        return Err(RunnerError::WasmHook(WasmHookError::McpSandboxRejected));
    }
    Ok(())
}

/// Whether any `hooks` block needs the Rhai runtime (any Rhai value, or a block with no WASM
/// value at all).
fn spec_has_rhai_hooks(spec: &Spec) -> bool {
    crate::config::spec_hooks_blocks(spec)
        .iter()
        .any(|(_, hooks)| hooks.needs_rhai())
}

#[allow(dead_code)]
fn spec_has_hooks(spec: &Spec) -> bool {
    spec.hooks.is_some()
        || spec.setup.iter().any(|s| s.hooks.is_some())
        || spec.teardown.iter().any(|s| s.hooks.is_some())
        || spec
            .auth
            .as_ref()
            .and_then(|a| a.step.as_ref())
            .is_some_and(|st| st.hooks.is_some())
        || spec
            .scenarios
            .iter()
            .any(|sc| sc.steps.iter().any(|st| st.hooks.is_some()))
}

#[cfg(any(feature = "scripting", feature = "wasm-hooks"))]
fn min_option_u64(a: Option<u64>, b: Option<u64>) -> Option<u64> {
    match (a, b) {
        (Some(x), Some(y)) => Some(x.min(y)),
        (Some(x), None) => Some(x),
        (None, Some(y)) => Some(y),
        (None, None) => None,
    }
}

#[cfg(any(feature = "scripting", feature = "wasm-hooks"))]
fn resolve_effective_max_hook_operations(
    operator_cap: Option<u64>,
    spec_cap: Option<u64>,
    instance_path: &str,
) -> Result<u64, RunnerError> {
    if operator_cap == Some(0) {
        return Err(RunnerError::Config(ConfigError::SemanticValidation {
            instance_path: "/safety/max_hook_operations".to_string(),
            message: "max_hook_operations must be greater than 0".to_string(),
        }));
    }
    if spec_cap == Some(0) {
        return Err(RunnerError::Config(ConfigError::SemanticValidation {
            instance_path: format!("{instance_path}/hooks/max_operations"),
            message: "hooks.max_operations must be greater than 0".to_string(),
        }));
    }
    let combined = min_option_u64(operator_cap, spec_cap).unwrap_or(DEFAULT_MAX_OPERATIONS);
    Ok(combined.clamp(1, DEFAULT_MAX_OPERATIONS))
}

#[cfg(feature = "scripting")]
fn scrub_rhai_error(err: RhaiHookError, redactor: &Redactor) -> RhaiHookError {
    match err {
        RhaiHookError::Compile(msg) => RhaiHookError::Compile(redactor.scrub_str(&msg)),
        RhaiHookError::Runtime(msg) => RhaiHookError::Runtime(redactor.scrub_str(&msg)),
        RhaiHookError::InvalidBranchResult(msg) => {
            RhaiHookError::InvalidBranchResult(redactor.scrub_str(&msg))
        }
        other => other,
    }
}

#[cfg(feature = "scripting")]
fn load_rhai_script_source(
    src: &crate::config::RhaiScriptSource,
    instance_path: &str,
) -> Result<String, RunnerError> {
    match (&src.script, &src.path) {
        (Some(script), None) => {
            if script.trim().is_empty() {
                return Err(RunnerError::Config(ConfigError::SemanticValidation {
                    instance_path: format!("{instance_path}/script"),
                    message: "rhai script source 'script' cannot be empty".to_string(),
                }));
            }
            Ok(script.clone())
        }
        (None, Some(path)) => {
            if path.trim().is_empty() {
                return Err(RunnerError::Config(ConfigError::SemanticValidation {
                    instance_path: format!("{instance_path}/path"),
                    message: "rhai script source 'path' cannot be empty".to_string(),
                }));
            }
            let meta = std::fs::metadata(path).map_err(|e| {
                RunnerError::Config(ConfigError::SemanticValidation {
                    instance_path: format!("{instance_path}/path"),
                    message: format!("failed to stat rhai script '{path}': {e}"),
                })
            })?;
            if meta.len() > crate::config::MAX_YAML_BYTES as u64 {
                return Err(RunnerError::Config(ConfigError::SemanticValidation {
                    instance_path: format!("{instance_path}/path"),
                    message: format!(
                        "rhai script '{path}' exceeds maximum size of {} bytes",
                        crate::config::MAX_YAML_BYTES
                    ),
                }));
            }
            let content = std::fs::read_to_string(path).map_err(|e| {
                RunnerError::Config(ConfigError::SemanticValidation {
                    instance_path: format!("{instance_path}/path"),
                    message: format!("failed to read rhai script '{path}': {e}"),
                })
            })?;
            if content.trim().is_empty() {
                return Err(RunnerError::Config(ConfigError::SemanticValidation {
                    instance_path: format!("{instance_path}/path"),
                    message: format!("rhai script '{path}' cannot be empty"),
                }));
            }
            Ok(content)
        }
        (Some(_), Some(_)) => Err(RunnerError::Config(ConfigError::SemanticValidation {
            instance_path: instance_path.to_string(),
            message: "rhai script source cannot specify both 'script' and 'path'".to_string(),
        })),
        (None, None) => Err(RunnerError::Config(ConfigError::SemanticValidation {
            instance_path: instance_path.to_string(),
            message: "rhai script source must specify either 'script' or 'path'".to_string(),
        })),
    }
}

/// Pre-loaded `.wasm` hook modules keyed by the spec's `wasm_path` value (MCP jail reads,
/// cluster `StreamWasmBundle`). When present, `wasm_path` never touches the filesystem.
#[cfg(feature = "wasm-hooks")]
type PreloadedWasmModules = BTreeMap<String, Arc<[u8]>>;

/// Load the bytes of a WASM hook value (`wasm_inline` or `wasm_path`). Errors never contain
/// module bytes.
#[cfg(feature = "wasm-hooks")]
fn load_wasm_module_bytes(
    src: &crate::config::RhaiScriptSource,
    instance_path: &str,
    preloaded: Option<&PreloadedWasmModules>,
) -> Result<Arc<[u8]>, RunnerError> {
    if let Some(inline) = &src.wasm_inline {
        let bytes = WasmHook::decode_inline(inline)?;
        return Ok(Arc::from(bytes));
    }
    let Some(path) = src.wasm_path.as_deref() else {
        return Err(RunnerError::Config(ConfigError::SemanticValidation {
            instance_path: instance_path.to_string(),
            message: "wasm hook source must specify either 'wasm_path' or 'wasm_inline'"
                .to_string(),
        }));
    };
    let path_err = |message: String| {
        RunnerError::Config(ConfigError::SemanticValidation {
            instance_path: format!("{instance_path}/wasm_path"),
            message,
        })
    };
    if let Some(modules) = preloaded {
        return modules.get(path).cloned().ok_or_else(|| {
            path_err(format!(
                "wasm hook module '{path}' was not pre-loaded (filesystem reads are disabled)"
            ))
        });
    }
    let limit = crate::scripting::MAX_WASM_MODULE_BYTES;
    let meta = std::fs::metadata(path)
        .map_err(|e| path_err(format!("failed to stat wasm hook module '{path}': {e}")))?;
    if meta.len() > limit as u64 {
        return Err(RunnerError::WasmHook(WasmHookError::ModuleTooLarge {
            size: usize::try_from(meta.len()).unwrap_or(usize::MAX),
            limit,
        }));
    }
    let bytes = std::fs::read(path)
        .map_err(|e| path_err(format!("failed to read wasm hook module '{path}': {e}")))?;
    Ok(Arc::from(bytes))
}

/// Which hook runtimes a compile pass should load.
#[cfg(any(feature = "scripting", feature = "wasm-hooks"))]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum HookKindFilter {
    All,
    #[cfg(feature = "scripting")]
    RhaiOnly,
    #[cfg(feature = "wasm-hooks")]
    WasmOnly,
}

#[cfg(any(feature = "scripting", feature = "wasm-hooks"))]
impl HookKindFilter {
    fn includes(self, src: &crate::config::RhaiScriptSource) -> bool {
        match self {
            Self::All => true,
            #[cfg(feature = "scripting")]
            Self::RhaiOnly => !src.is_wasm(),
            #[cfg(feature = "wasm-hooks")]
            Self::WasmOnly => src.is_wasm(),
        }
    }
}

/// Shared inputs for compiling every hook in a spec.
#[cfg(any(feature = "scripting", feature = "wasm-hooks"))]
struct HookCompileCtx<'a> {
    redactor: &'a Redactor,
    filter: HookKindFilter,
    #[cfg(feature = "wasm-hooks")]
    preloaded_wasm: Option<&'a PreloadedWasmModules>,
    cache: HashMap<(String, u64), Arc<CompiledHook>>,
}

#[cfg(any(feature = "scripting", feature = "wasm-hooks"))]
impl<'a> HookCompileCtx<'a> {
    fn new(
        redactor: &'a Redactor,
        filter: HookKindFilter,
        #[cfg(feature = "wasm-hooks")] preloaded_wasm: Option<&'a PreloadedWasmModules>,
    ) -> Self {
        Self {
            redactor,
            filter,
            #[cfg(feature = "wasm-hooks")]
            preloaded_wasm,
            cache: HashMap::new(),
        }
    }

    /// Compile one hook value (cached by source / module hash and fuel budget).
    fn compile_source(
        &mut self,
        src: &crate::config::RhaiScriptSource,
        hook_path: &str,
        effective_max_ops: u64,
    ) -> Result<Arc<CompiledHook>, RunnerError> {
        src.check_shape().map_err(|(suffix, message)| {
            RunnerError::Config(ConfigError::SemanticValidation {
                instance_path: format!("{hook_path}{suffix}"),
                message: message.to_string(),
            })
        })?;
        if src.is_wasm() {
            #[cfg(feature = "wasm-hooks")]
            {
                let bytes = load_wasm_module_bytes(src, hook_path, self.preloaded_wasm)?;
                let key = (
                    format!("wasm:{}", crate::scripting::sha256_hex_bytes(&bytes)),
                    effective_max_ops,
                );
                if let Some(cached) = self.cache.get(&key) {
                    return Ok(Arc::clone(cached));
                }
                let compiled =
                    WasmHook::compile(&bytes, WasmHookConfig::with_max_fuel(effective_max_ops))?;
                let arc = Arc::new(CompiledHook::Wasm(compiled));
                self.cache.insert(key, Arc::clone(&arc));
                return Ok(arc);
            }
            #[cfg(not(feature = "wasm-hooks"))]
            return Err(RunnerError::Config(ConfigError::UnsupportedFeature {
                feature: "wasm-hooks",
                capability: "wasm_hooks",
                path: hook_path.to_string(),
            }));
        }
        #[cfg(feature = "scripting")]
        {
            let script = load_rhai_script_source(src, hook_path)?;
            let key = (format!("rhai:{script}"), effective_max_ops);
            if let Some(cached) = self.cache.get(&key) {
                return Ok(Arc::clone(cached));
            }
            let compiled = RhaiHook::compile(
                &script,
                RhaiHookConfig::with_max_operations(effective_max_ops),
            )
            .map_err(|e| RunnerError::Scripting(scrub_rhai_error(e, self.redactor)))?;
            let arc = Arc::new(CompiledHook::Rhai(compiled));
            self.cache.insert(key, Arc::clone(&arc));
            Ok(arc)
        }
        #[cfg(not(feature = "scripting"))]
        {
            let _ = (self.redactor, effective_max_ops);
            Err(RunnerError::Config(ConfigError::UnsupportedFeature {
                feature: "scripting",
                capability: "hooks",
                path: hook_path.to_string(),
            }))
        }
    }
}

#[cfg(any(feature = "scripting", feature = "wasm-hooks"))]
fn compile_single_hook(
    src_opt: Option<&crate::config::RhaiScriptSource>,
    hook_field: &str,
    effective_max_ops: u64,
    step_path: &str,
    scenario_name: &str,
    step_index_by_name: &HashMap<String, usize>,
    hooks: &mut HookCompileCtx<'_>,
) -> Result<Option<Arc<CompiledHook>>, RunnerError> {
    let Some(src) = src_opt.filter(|src| hooks.filter.includes(src)) else {
        return Ok(None);
    };
    let hook_path = format!("{step_path}/hooks/{hook_field}");
    let hook = hooks.compile_source(src, &hook_path, effective_max_ops)?;
    for target in hook.static_jump_targets() {
        if !step_index_by_name.contains_key(&target) {
            return Err(RunnerError::Config(ConfigError::SemanticValidation {
                instance_path: hook_path,
                message: format!(
                    "rhai hook jump target '{target}' does not match any named step in scenario '{scenario_name}'"
                ),
            }));
        }
    }
    Ok(Some(hook))
}

#[cfg(any(feature = "scripting", feature = "wasm-hooks"))]
struct CompiledStepHooks {
    before_request: Option<Arc<CompiledHook>>,
    after_response: Option<Arc<CompiledHook>>,
}

#[cfg(any(feature = "scripting", feature = "wasm-hooks"))]
fn compile_step_hooks(
    spec_hooks: Option<&crate::config::HooksConfig>,
    step_hooks: Option<&crate::config::HooksConfig>,
    operator_cap: Option<u64>,
    step_path: &str,
    scenario_name: &str,
    step_index_by_name: &HashMap<String, usize>,
    hooks: &mut HookCompileCtx<'_>,
) -> Result<CompiledStepHooks, RunnerError> {
    let before_src = step_hooks
        .and_then(|h| h.before_request.as_ref())
        .or_else(|| spec_hooks.and_then(|h| h.before_request.as_ref()));
    let after_src = step_hooks
        .and_then(|h| h.after_response.as_ref())
        .or_else(|| spec_hooks.and_then(|h| h.after_response.as_ref()));
    let spec_cap = step_hooks
        .and_then(|h| h.max_operations)
        .or_else(|| spec_hooks.and_then(|h| h.max_operations));

    let effective_max_ops =
        resolve_effective_max_hook_operations(operator_cap, spec_cap, step_path)?;

    let before_request = compile_single_hook(
        before_src,
        "before_request",
        effective_max_ops,
        step_path,
        scenario_name,
        step_index_by_name,
        hooks,
    )?;
    let after_response = compile_single_hook(
        after_src,
        "after_response",
        effective_max_ops,
        step_path,
        scenario_name,
        step_index_by_name,
        hooks,
    )?;
    Ok(CompiledStepHooks {
        before_request,
        after_response,
    })
}

#[cfg(any(feature = "scripting", feature = "wasm-hooks"))]
fn validate_spec_hooks_filtered(
    spec: &Spec,
    hooks: &mut HookCompileCtx<'_>,
) -> Result<(), RunnerError> {
    for (sc_idx, sc) in spec.scenarios.iter().enumerate() {
        let mut step_index_by_name = HashMap::with_capacity(sc.steps.len());
        for (st_idx, st) in sc.steps.iter().enumerate() {
            if let Some(name) = st.name.as_deref().map(str::trim).filter(|s| !s.is_empty()) {
                step_index_by_name.entry(name.to_string()).or_insert(st_idx);
            }
        }
        for (st_idx, st) in sc.steps.iter().enumerate() {
            let path = format!("/scenarios/{sc_idx}/steps/{st_idx}");
            let _ = compile_step_hooks(
                spec.hooks.as_ref(),
                st.hooks.as_ref(),
                None,
                &path,
                &sc.name,
                &step_index_by_name,
                hooks,
            )?;
        }
    }
    Ok(())
}

/// Compile and statically validate all Rhai hooks (including `.rhai` file readability/size
/// and `jump_to` target step names) across `spec` without creating a full [`ScenarioRunner`].
/// WASM hook values are skipped (see [`validate_spec_wasm_hooks`]).
#[cfg(feature = "scripting")]
pub fn validate_spec_rhai_hooks(spec: &Spec, redactor: &Redactor) -> Result<(), RunnerError> {
    let mut hooks = HookCompileCtx::new(
        redactor,
        HookKindFilter::RhaiOnly,
        #[cfg(feature = "wasm-hooks")]
        None,
    );
    validate_spec_hooks_filtered(spec, &mut hooks)
}

/// Load and compile every WASM hook value (`wasm_path` file readability / size, `wasm_inline`
/// base64 and 1 MiB cap, ABI v1 imports/exports, store limits) across `spec` without creating a
/// full [`ScenarioRunner`]. Rhai hook values are skipped (see `validate_spec_rhai_hooks`).
///
/// # Errors
///
/// [`RunnerError::WasmHook`] for module errors (never containing module bytes) or
/// [`RunnerError::Config`] for unreadable paths / invalid hook shapes.
#[cfg(feature = "wasm-hooks")]
pub fn validate_spec_wasm_hooks(spec: &Spec, redactor: &Redactor) -> Result<(), RunnerError> {
    let mut hooks = HookCompileCtx::new(redactor, HookKindFilter::WasmOnly, None);
    validate_spec_hooks_filtered(spec, &mut hooks)?;
    // Scenario steps are covered above; also validate the spec-level, setup, teardown and
    // `auth.step` hook blocks so a broken module there fails at validate time, not at run.
    for (block_path, block) in crate::config::spec_hooks_blocks(spec) {
        if block_path.starts_with("/scenarios/") {
            continue;
        }
        let max_ops =
            resolve_effective_max_hook_operations(None, block.max_operations, &block_path)?;
        for (field, src) in [
            ("before_request", block.before_request.as_ref()),
            ("after_response", block.after_response.as_ref()),
        ] {
            if let Some(src) = src.filter(|src| hooks.filter.includes(src)) {
                hooks.compile_source(src, &format!("{block_path}/{field}"), max_ops)?;
            }
        }
    }
    Ok(())
}

#[cfg(any(feature = "scripting", feature = "wasm-hooks"))]
enum HookStepControl {
    Proceed,
    SkipStep,
    JumpTo(usize),
    AbortIteration(String),
}

#[cfg(any(feature = "scripting", feature = "wasm-hooks"))]
fn resolve_hook_branch_control(
    branch: BranchAction,
    scenario: &CompiledScenario,
    jump_count: &mut usize,
) -> HookStepControl {
    match branch {
        BranchAction::Continue => HookStepControl::Proceed,
        BranchAction::SkipStep => HookStepControl::SkipStep,
        BranchAction::AbortIteration(reason) => HookStepControl::AbortIteration(reason),
        BranchAction::JumpToStep(target) => {
            let Some(&target_idx) = scenario.step_index_by_name.get(&target) else {
                return HookStepControl::AbortIteration(format!(
                    "rhai hook jump target '{target}' does not match any named step in scenario '{}'",
                    scenario.name
                ));
            };
            *jump_count += 1;
            if *jump_count > MAX_STEP_JUMPS_PER_ITERATION {
                return HookStepControl::AbortIteration(format!(
                    "rhai hook exceeded maximum of {MAX_STEP_JUMPS_PER_ITERATION} step jumps per iteration"
                ));
            }
            HookStepControl::JumpTo(target_idx)
        }
    }
}

#[cfg(any(feature = "scripting", feature = "wasm-hooks"))]
fn template_ctx_to_btree(
    ctx: &crate::feeders::template::TemplateContext,
) -> BTreeMap<String, String> {
    ctx.iter()
        .map(|(k, v)| (k.to_string(), v.to_string()))
        .collect()
}

#[cfg(any(feature = "scripting", feature = "wasm-hooks"))]
fn pairs_to_btree(pairs: &[(String, String)]) -> BTreeMap<String, String> {
    let mut map = BTreeMap::new();
    for (k, v) in pairs {
        map.insert(k.clone(), v.clone());
    }
    map
}

#[cfg(any(feature = "scripting", feature = "wasm-hooks"))]
fn btree_to_header_map(headers: &BTreeMap<String, String>) -> Result<HeaderMap, LifecycleError> {
    let mut out = HeaderMap::with_capacity(headers.len());
    for (name, value) in headers {
        let hdr_name =
            HeaderName::from_bytes(name.as_bytes()).map_err(|e| LifecycleError::InvalidHeader {
                name: name.clone(),
                detail: e.to_string(),
            })?;
        let hdr_val = HeaderValue::from_str(value).map_err(|e| LifecycleError::InvalidHeader {
            name: name.clone(),
            detail: e.to_string(),
        })?;
        out.insert(hdr_name, hdr_val);
    }
    Ok(out)
}

#[cfg(any(feature = "scripting", feature = "wasm-hooks"))]
fn taint_hook_vars(
    prev_vars: &BTreeMap<String, String>,
    new_vars: &BTreeMap<String, String>,
    taint_guard: &mut EphemeralTaintGuard<'_>,
) {
    for (k, v) in new_vars {
        if prev_vars.get(k) != Some(v) {
            taint_guard.taint_header_secret(k, v);
        }
    }
}

#[cfg(any(feature = "scripting", feature = "wasm-hooks"))]
fn sync_hook_vars_into_ctx(
    prev_vars: &BTreeMap<String, String>,
    new_vars: &BTreeMap<String, String>,
    ctx: &mut crate::feeders::template::TemplateContext,
    taint_guard: &mut EphemeralTaintGuard<'_>,
) {
    for (k, v) in new_vars {
        if prev_vars.get(k) != Some(v) {
            taint_guard.taint_header_secret(k, v);
            ctx.insert(k.clone(), v.clone());
        }
    }
}

#[cfg(any(feature = "scripting", feature = "wasm-hooks"))]
fn taint_hook_headers(
    headers: &BTreeMap<String, String>,
    taint_guard: &mut EphemeralTaintGuard<'_>,
) {
    for (k, v) in headers {
        taint_guard.taint_header_secret(k, v);
    }
}

/// Runtime re-check of the MCP sandbox toggles for the hook's runtime.
#[cfg(any(feature = "scripting", feature = "wasm-hooks"))]
fn hook_runtime_allowed(rt: &RunnerRuntime, hook: &CompiledHook) -> Result<(), String> {
    match hook {
        #[cfg(feature = "scripting")]
        CompiledHook::Rhai(_) => {
            if !rt.allow_scripting.load(Ordering::Relaxed) {
                return Err(RhaiHookError::McpSandboxRejected.to_string());
            }
        }
        #[cfg(feature = "wasm-hooks")]
        CompiledHook::Wasm(_) => {
            if !rt.allow_wasm.load(Ordering::Relaxed) {
                return Err(WasmHookError::McpSandboxRejected.to_string());
            }
        }
    }
    Ok(())
}

#[cfg(any(feature = "scripting", feature = "wasm-hooks"))]
fn invoke_before_request(
    rt: &RunnerRuntime,
    scenario: &CompiledScenario,
    hook: &CompiledHook,
    mut hook_req: HookRequest,
    ctx: &mut crate::feeders::template::TemplateContext,
    taint_guard: &mut EphemeralTaintGuard<'_>,
    jump_count: &mut usize,
) -> Result<(HookRequest, HookStepControl), String> {
    hook_runtime_allowed(rt, hook)?;
    let prev_vars = hook_req.vars.clone();
    match hook.run_before_request(&mut hook_req) {
        Ok(branch) => {
            sync_hook_vars_into_ctx(&prev_vars, &hook_req.vars, ctx, taint_guard);
            taint_hook_headers(&hook_req.headers, taint_guard);
            let ctrl = resolve_hook_branch_control(branch, scenario, jump_count);
            Ok((hook_req, ctrl))
        }
        Err(err) => {
            taint_hook_vars(&prev_vars, &hook_req.vars, taint_guard);
            taint_hook_headers(&hook_req.headers, taint_guard);
            Err(taint_guard.scrub_str(&err.to_string()))
        }
    }
}

#[cfg(any(feature = "scripting", feature = "wasm-hooks"))]
fn invoke_after_response(
    rt: &RunnerRuntime,
    scenario: &CompiledScenario,
    hook: &CompiledHook,
    mut hook_resp: HookResponse,
    ctx: &mut crate::feeders::template::TemplateContext,
    taint_guard: &mut EphemeralTaintGuard<'_>,
    jump_count: &mut usize,
) -> Result<HookStepControl, String> {
    hook_runtime_allowed(rt, hook)?;
    let prev_vars = hook_resp.vars.clone();
    match hook.run_after_response(&mut hook_resp) {
        Ok(branch) => {
            sync_hook_vars_into_ctx(&prev_vars, &hook_resp.vars, ctx, taint_guard);
            Ok(resolve_hook_branch_control(branch, scenario, jump_count))
        }
        Err(err) => {
            taint_hook_vars(&prev_vars, &hook_resp.vars, taint_guard);
            Err(taint_guard.scrub_str(&err.to_string()))
        }
    }
}

#[cfg(any(feature = "scripting", feature = "wasm-hooks"))]
#[allow(clippy::too_many_arguments)]
fn record_pre_dispatch_hook_error(
    rt: &RunnerRuntime,
    scenario_idx: usize,
    stamp: PhaseStamp,
    taint_guard: &EphemeralTaintGuard<'_>,
    scenario: &CompiledScenario,
    step: &CompiledScenarioStep,
    method: &str,
    url: &str,
    error: &str,
    req_hdrs: &[(String, String)],
    req_body: Option<&[u8]>,
) {
    rt.http_reqs_total.fetch_add(1, Ordering::Relaxed);
    rt.scenario_metrics[scenario_idx]
        .http_reqs_total
        .fetch_add(1, Ordering::Relaxed);
    rt.status_transport_error.fetch_add(1, Ordering::Relaxed);
    record_step_error(
        rt,
        scenario_idx,
        taint_guard,
        &scenario.name,
        &step.compiled.label,
        method,
        url,
        None,
        error,
        req_hdrs,
        req_body,
        &[],
        None,
    );
    record_agg_counters(
        &rt.histogram_aggregator,
        stamp,
        CounterDelta {
            http_reqs_total: 1,
            http_req_failed: 1,
            ..Default::default()
        },
    );
    if let Some(tracker) = &rt.abort_on
        && tracker.record(true)
    {
        rt.shutdown_signal.trigger_graceful_stop();
    }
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

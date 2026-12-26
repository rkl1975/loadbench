//! Protocol client initialization (gRPC, WebSocket, SSE, HTTP/3, and LLM gRPC tool descriptors).

#[cfg(feature = "protocols")]
use std::collections::BTreeMap;
use std::collections::HashMap;
use std::sync::Arc;

#[cfg(feature = "protocols")]
use crate::config::ConfigError;
use crate::config::{Spec, SpecKind};
#[cfg(feature = "protocols")]
use crate::engine::lifecycle::CompiledStepKind;
#[cfg(feature = "http3")]
use crate::protocols::H3Client;
use crate::protocols::ProtocolConnector;
#[cfg(feature = "protocols")]
use crate::protocols::{
    load_descriptor_pool_from_bytes, load_descriptor_pool_from_proto_files,
    read_descriptor_set_file, resolve_method_in_pool,
};
use crate::safety::{EffectivePolicy, Redactor, SsrfPolicy, ssrf_policy_from_effective};
use crate::transport::{SharedDnsResolver, TransportConfig};

#[cfg(feature = "protocols")]
use super::super::runtime::{
    GrpcClientPool, GrpcRuntimeState, GrpcTarget, WsClientPool, WsRuntimeState,
};
use super::super::types::{CompiledScenario, RunnerError, RunnerOptions};

pub(super) struct ProtocolClients {
    #[cfg(feature = "protocols")]
    pub(super) protocol_connector: Arc<ProtocolConnector>,
    pub(super) target_connectors: HashMap<String, Arc<ProtocolConnector>>,
    #[cfg(feature = "http3")]
    pub(super) h3: Option<Arc<H3Client>>,
    #[cfg(feature = "http3")]
    pub(super) h3_targets: HashMap<String, Arc<H3Client>>,
    #[cfg(feature = "protocols")]
    pub(super) grpc: Option<GrpcRuntimeState>,
    #[cfg(feature = "protocols")]
    pub(super) ws: Option<WsRuntimeState>,
}

#[allow(clippy::too_many_arguments)]
pub(super) fn init_protocol_clients(
    spec: &Spec,
    effective_policy: &EffectivePolicy,
    runtime_ssrf_policy: Option<&SsrfPolicy>,
    redactor: &Redactor,
    transport_config: &TransportConfig,
    dns: &SharedDnsResolver,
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
        if desc_path == crate::config::WORKER_PRELOADED_GRPC_DESCRIPTOR_PATH {
            return Err(RunnerError::Config(ConfigError::SemanticValidation {
                instance_path: "/grpc/descriptor_set".to_string(),
                message: "gRPC descriptor set '<preloaded:grpc_descriptor>' was not pre-loaded"
                    .to_string(),
            }));
        }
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

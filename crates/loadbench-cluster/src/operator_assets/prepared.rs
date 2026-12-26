//! Run-scoped immutable [`PreparedAssetSet`] builder for strict operator mode (ADR-0022).

use std::collections::BTreeMap;
use std::sync::Arc;

use loadbench_core::config::{
    AuthConfig, HooksConfig, MAX_YAML_BYTES, RhaiScriptSource, Spec, spec_hooks_blocks,
};
use loadbench_core::engine::secret_files::SecretFileSource;
use loadbench_core::safety::Redactor;
use loadbench_core::transport::aws_credentials::EnvLookup;

use super::policy::OperatorAssetResolver;
use super::prepared_inputs::{prepare_auth_assets, prepare_feeders, prepare_grpc_assets};
#[cfg(feature = "protocols")]
use crate::data_sync::ProtoBundleData;
use crate::data_sync::{
    DataSyncError, FeederBundle, MAX_WASM_BUNDLE_MODULE_BYTES, WASM_CONTENT_REF_PREFIX, WasmBundle,
};
use crate::feeder_shard::{FeederShardSource, strip_feeder_object_store_secrets};
use crate::pb;

pub(super) const FEEDER_SECRET_URI_PREFIX: &str = "loadbench-feeder-secret://";

/// Filtered AWS env lookup blocking ambient `AWS_WEB_IDENTITY_TOKEN_FILE` and `AWS_ROLE_ARN`
/// so strict operator runs cannot fall back to pod-injected IRSA environment variables (ADR-0022).
#[must_use]
pub fn strict_aws_env_filter() -> EnvLookup {
    Arc::new(|name| match name {
        "AWS_WEB_IDENTITY_TOKEN_FILE" | "AWS_ROLE_ARN" => None,
        _ => std::env::var(name).ok(),
    })
}

/// Immutable one-shot coordinator asset snapshots captured before binding the control socket.
pub struct PreparedAssetSet {
    /// Spec with executable Rhai inlined and executable WASM rewritten to `sha256:<hex>` for
    /// zero-disk snapshot hook validation.
    pub validation_spec: Spec,
    /// Derived worker spec carrying only inline content, content hashes, and reserved sentinels.
    pub worker_spec: Spec,
    /// Serialized JSON payload for `StartRunCommand.spec_yaml` (preflighted against transport cap).
    pub worker_spec_json: String,
    pub wasm_bundle: WasmBundle,
    pub feeder_bundles: Vec<FeederBundle>,
    pub feeder_bundle_metas: Vec<pb::FeederBundleMeta>,
    pub local_feeder_shard_sources: Vec<FeederShardSource>,
    pub feeder_secrets: Vec<pb::SecretEntry>,
    /// Preloaded Secret-backed feeder `credentials_file` snapshot for coordinator remote `.idx` loads.
    pub feeder_secret_files: SecretFileSource,
    /// One-shot preloaded Secret-backed auth files (JWT private key, AWS web-identity token).
    pub auth_one_shot_secret_files: SecretFileSource,
    /// Capability-backed rotating source restricted to target mTLS client cert/key paths.
    pub auth_mtls_secret_files: Option<SecretFileSource>,
    #[cfg(feature = "protocols")]
    pub proto_bundle: Option<ProtoBundleData>,
}

impl std::fmt::Debug for PreparedAssetSet {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let mut s = f.debug_struct("PreparedAssetSet");
        s.field("worker_spec_bytes", &self.worker_spec_json.len())
            .field("wasm_bundle", &self.wasm_bundle)
            .field("feeder_bundle_metas", &self.feeder_bundle_metas)
            .field(
                "local_feeder_shard_count",
                &self.local_feeder_shard_sources.len(),
            )
            .field("feeder_secret_count", &self.feeder_secrets.len())
            .field("has_mtls_source", &self.auth_mtls_secret_files.is_some());
        #[cfg(feature = "protocols")]
        s.field("has_proto_bundle", &self.proto_bundle.is_some());
        s.finish_non_exhaustive()
    }
}

fn is_reserved_marker(raw: &str) -> bool {
    let lower = raw.trim().to_ascii_lowercase();
    lower.starts_with("<preloaded:") || lower.starts_with(FEEDER_SECRET_URI_PREFIX)
}

fn reject_tenant_reserved_markers(spec: &Spec) -> Result<(), DataSyncError> {
    for (block_path, hooks) in spec_hooks_blocks(spec) {
        for (field, src) in hooks.sources() {
            if let Some(p) = src.path.as_deref()
                && is_reserved_marker(p)
            {
                return Err(DataSyncError::InvalidConfig(format!(
                    "{block_path}/{field}/path must not contain reserved worker marker"
                )));
            }
            if let Some(wp) = src.wasm_path.as_deref()
                && (is_reserved_marker(wp) || wp.trim().to_ascii_lowercase().starts_with("sha256:"))
            {
                return Err(DataSyncError::InvalidConfig(format!(
                    "{block_path}/{field}/wasm_path must not contain reserved worker marker"
                )));
            }
        }
    }
    for (name, cfg) in &spec.feeders {
        if is_reserved_marker(&cfg.path) {
            return Err(DataSyncError::InvalidConfig(format!(
                "feeder '{name}' path must not contain reserved worker marker"
            )));
        }
        if let Some(cred) = cfg
            .object_store
            .as_ref()
            .and_then(|o| o.credentials_file.as_deref())
            && is_reserved_marker(cred)
        {
            return Err(DataSyncError::InvalidConfig(format!(
                "feeder '{name}' object_store.credentials_file must not contain reserved worker marker"
            )));
        }
    }
    if let Some(grpc) = &spec.grpc {
        if let Some(desc) = grpc.descriptor_set.as_deref()
            && is_reserved_marker(desc)
        {
            return Err(DataSyncError::InvalidConfig(
                "/grpc/descriptor_set must not contain reserved worker marker".to_string(),
            ));
        }
        for (idx, p) in grpc.proto_files.iter().enumerate() {
            if is_reserved_marker(p) {
                return Err(DataSyncError::InvalidConfig(format!(
                    "/grpc/proto_files/{idx} must not contain reserved worker marker"
                )));
            }
        }
        for (idx, p) in grpc.include_paths.iter().enumerate() {
            if is_reserved_marker(p) {
                return Err(DataSyncError::InvalidConfig(format!(
                    "/grpc/include_paths/{idx} must not contain reserved worker marker"
                )));
            }
        }
    }
    if let Some(auth) = &spec.auth {
        if let Some(jwt) = &auth.jwt_assertion
            && is_reserved_marker(&jwt.private_key_path)
        {
            return Err(DataSyncError::InvalidConfig(
                "/auth/jwt_assertion/private_key_path must not contain reserved worker marker"
                    .to_string(),
            ));
        }
        if let Some(mtls) = &auth.mtls_client_rotation
            && (is_reserved_marker(&mtls.client_cert) || is_reserved_marker(&mtls.client_key))
        {
            return Err(DataSyncError::InvalidConfig(
                "/auth/mtls_client_rotation must not contain reserved worker marker".to_string(),
            ));
        }
        if let Some(aws) = &auth.aws_sigv4
            && let Some(tok) = aws.web_identity_token_file.as_deref()
            && is_reserved_marker(tok)
        {
            return Err(DataSyncError::InvalidConfig(
                "/auth/aws_sigv4/web_identity_token_file must not contain reserved worker marker"
                    .to_string(),
            ));
        }
    }
    Ok(())
}

fn reject_inert_lifecycle_hook_paths(spec: &Spec) -> Result<(), DataSyncError> {
    let check_block = |path: &str, hooks: &HooksConfig| -> Result<(), DataSyncError> {
        for (field, src) in hooks.sources() {
            if src.path.is_some() || src.wasm_path.is_some() {
                return Err(DataSyncError::InvalidConfig(format!(
                    "file-based hook '{path}/{field}' is forbidden in inert lifecycle positions under strict operator mode"
                )));
            }
        }
        Ok(())
    };
    for (idx, step) in spec.setup.iter().enumerate() {
        if let Some(h) = &step.hooks {
            check_block(&format!("/setup/{idx}/hooks"), h)?;
        }
    }
    for (idx, step) in spec.teardown.iter().enumerate() {
        if let Some(h) = &step.hooks {
            check_block(&format!("/teardown/{idx}/hooks"), h)?;
        }
    }
    if let Some(h) = spec
        .auth
        .as_ref()
        .and_then(|a| a.step.as_ref())
        .and_then(|s| s.hooks.as_ref())
    {
        check_block("/auth/step/hooks", h)?;
    }
    Ok(())
}

fn prepare_executable_hook_source(
    src: &mut RhaiScriptSource,
    field: &str,
    resolver: &OperatorAssetResolver,
    rhai_cache: &mut BTreeMap<String, String>,
    wasm_cache: &mut BTreeMap<String, String>,
    wasm_bundle: &mut WasmBundle,
    aggregate_rhai_bytes: &mut usize,
) -> Result<(), DataSyncError> {
    if let Some(path) = src.path.take() {
        let content = if let Some(cached) = rhai_cache.get(&path) {
            cached.clone()
        } else {
            let (logical, text) =
                resolver.read_configmap_string_capped(&path, field, MAX_YAML_BYTES)?;
            if text.trim().is_empty() {
                return Err(DataSyncError::InvalidConfig(format!(
                    "{field}: rhai hook script '{logical}' must not be empty"
                )));
            }
            rhai_cache.insert(path, text.clone());
            text
        };
        *aggregate_rhai_bytes = aggregate_rhai_bytes.saturating_add(content.len());
        if *aggregate_rhai_bytes > MAX_YAML_BYTES {
            return Err(DataSyncError::InvalidConfig(format!(
                "aggregate inlined external rhai scripts exceed maximum size ({MAX_YAML_BYTES} bytes)"
            )));
        }
        src.script = Some(content);
    }
    if let Some(path) = src.wasm_path.as_ref() {
        let hash = if let Some(cached) = wasm_cache.get(path) {
            cached.clone()
        } else {
            let (_, bytes) =
                resolver.read_configmap_bytes_capped(path, field, MAX_WASM_BUNDLE_MODULE_BYTES)?;
            let hash = wasm_bundle.insert(&bytes)?;
            wasm_cache.insert(path.clone(), hash.clone());
            hash
        };
        src.wasm_path = Some(format!("{WASM_CONTENT_REF_PREFIX}{hash}"));
    }
    Ok(())
}

fn prepare_hooks_block(
    hooks: &mut HooksConfig,
    block_path: &str,
    resolver: &OperatorAssetResolver,
    rhai_cache: &mut BTreeMap<String, String>,
    wasm_cache: &mut BTreeMap<String, String>,
    wasm_bundle: &mut WasmBundle,
    aggregate_rhai_bytes: &mut usize,
) -> Result<(), DataSyncError> {
    if let Some(src) = &mut hooks.before_request {
        prepare_executable_hook_source(
            src,
            &format!("{block_path}/before_request"),
            resolver,
            rhai_cache,
            wasm_cache,
            wasm_bundle,
            aggregate_rhai_bytes,
        )?;
    }
    if let Some(src) = &mut hooks.after_response {
        prepare_executable_hook_source(
            src,
            &format!("{block_path}/after_response"),
            resolver,
            rhai_cache,
            wasm_cache,
            wasm_bundle,
            aggregate_rhai_bytes,
        )?;
    }
    Ok(())
}

impl PreparedAssetSet {
    /// Capture, validate, and transform all spec-controlled assets through `resolver` into an
    /// immutable run-scoped snapshot before the coordinator binds its control socket.
    pub fn prepare(
        spec: &Spec,
        resolver: &OperatorAssetResolver,
        redactor: &Redactor,
    ) -> Result<Self, DataSyncError> {
        reject_tenant_reserved_markers(spec)?;
        reject_inert_lifecycle_hook_paths(spec)?;

        let mut worker_spec = spec.clone();
        let mut rhai_cache = BTreeMap::new();
        let mut wasm_cache = BTreeMap::new();
        let mut wasm_bundle = WasmBundle::default();
        let mut aggregate_rhai_bytes = 0usize;

        if let Some(hooks) = &mut worker_spec.hooks {
            prepare_hooks_block(
                hooks,
                "/hooks",
                resolver,
                &mut rhai_cache,
                &mut wasm_cache,
                &mut wasm_bundle,
                &mut aggregate_rhai_bytes,
            )?;
        }
        for (sc_idx, scenario) in worker_spec.scenarios.iter_mut().enumerate() {
            for (st_idx, step) in scenario.steps.iter_mut().enumerate() {
                if let Some(hooks) = &mut step.hooks {
                    prepare_hooks_block(
                        hooks,
                        &format!("/scenarios/{sc_idx}/steps/{st_idx}/hooks"),
                        resolver,
                        &mut rhai_cache,
                        &mut wasm_cache,
                        &mut wasm_bundle,
                        &mut aggregate_rhai_bytes,
                    )?;
                }
            }
        }
        let validation_spec = worker_spec.clone();

        let (
            feeder_bundles,
            feeder_bundle_metas,
            local_feeder_shard_sources,
            mut feeder_secrets,
            feeder_secret_files,
        ) = prepare_feeders(&mut worker_spec, resolver, redactor)?;
        let inline_feeder_secrets = strip_feeder_object_store_secrets(&mut worker_spec);
        for entry in &inline_feeder_secrets {
            if entry.is_secret && !entry.value.is_empty() {
                redactor.add_global_secret(&entry.value);
            }
        }
        feeder_secrets.extend(inline_feeder_secrets);

        let desc_bytes = prepare_grpc_assets(spec, &mut worker_spec, resolver)?;
        #[cfg(feature = "protocols")]
        let proto_bundle = desc_bytes
            .as_deref()
            .map(|bytes| {
                ProtoBundleData::from_bytes(
                    "grpc-descriptors",
                    bytes,
                    resolver.policy().max_bundle_bytes,
                )
            })
            .transpose()?;
        #[cfg(not(feature = "protocols"))]
        let _ = desc_bytes;

        let (auth_one_shot_secret_files, auth_mtls_secret_files) =
            prepare_auth_assets(spec, resolver, redactor)?;

        worker_spec.setup.clear();
        worker_spec.teardown.clear();
        worker_spec.telemetry = None;
        worker_spec.auth = spec.auth.as_ref().and_then(AuthConfig::worker_side);

        let worker_spec_json = serde_json::to_string(&worker_spec).map_err(|e| {
            DataSyncError::InvalidConfig(format!("failed to serialize worker spec: {e}"))
        })?;
        let spec_cap = resolver.policy().max_worker_spec_bytes;
        if worker_spec_json.len() > spec_cap {
            return Err(DataSyncError::InvalidConfig(format!(
                "serialized worker spec is {} bytes, exceeding control-message budget ({spec_cap} bytes)",
                worker_spec_json.len()
            )));
        }

        Ok(Self {
            validation_spec,
            worker_spec,
            worker_spec_json,
            wasm_bundle,
            feeder_bundles,
            feeder_bundle_metas,
            local_feeder_shard_sources,
            feeder_secrets,
            feeder_secret_files,
            auth_one_shot_secret_files,
            auth_mtls_secret_files,
            #[cfg(feature = "protocols")]
            proto_bundle,
        })
    }
}

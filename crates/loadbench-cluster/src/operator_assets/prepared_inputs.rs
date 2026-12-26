//! Coordinator-side gRPC, auth, and feeder asset snapshot helpers (ADR-0022).

use std::collections::{BTreeMap, BTreeSet};
use std::path::Path;
use std::sync::Arc;

use loadbench_core::config::{
    AwsCredentialSource, ObjectStoreScheme, Spec, WORKER_PRELOADED_FEEDER_BYTES_PATH,
    WORKER_PRELOADED_GRPC_DESCRIPTOR_PATH,
};
use loadbench_core::engine::secret_files::{MAX_SECRET_FILE_BYTES, SecretFileSource};
use loadbench_core::feeders::idx::validate_and_index_feeder_bytes;
use loadbench_core::feeders::{FeederFormat, FeederShardPlan, is_remote_uri};
#[cfg(feature = "protocols")]
use loadbench_core::protocols::{
    MAX_DESCRIPTOR_BYTES, encode_descriptor_pool, load_descriptor_pool_from_bytes,
    load_descriptor_pool_from_cap_dir,
};
use loadbench_core::safety::Redactor;
use loadbench_core::safety::cap_fs::{CapFsError, PathPolicy};

use super::policy::{AssetRefKind, OperatorAssetResolver};
use crate::data_sync::{DataSyncError, FeederBundle};
use crate::feeder_shard::{FeederShardSource, feeder_credentials_file_key};
use crate::pb;

#[cfg(not(feature = "protocols"))]
const MAX_DESCRIPTOR_BYTES: usize = 16 * 1024 * 1024;

pub(super) type PreparedFeeders = (
    Vec<FeederBundle>,
    Vec<pb::FeederBundleMeta>,
    Vec<FeederShardSource>,
    Vec<pb::SecretEntry>,
    SecretFileSource,
);

pub(super) fn prepare_grpc_assets(
    spec: &Spec,
    worker_spec: &mut Spec,
    resolver: &OperatorAssetResolver,
) -> Result<Option<Vec<u8>>, DataSyncError> {
    let Some(grpc_cfg) = &spec.grpc else {
        return Ok(None);
    };
    let max_desc = (MAX_DESCRIPTOR_BYTES as u64).min(resolver.policy().max_bundle_bytes);
    let max_desc_usize = usize::try_from(max_desc).unwrap_or(MAX_DESCRIPTOR_BYTES);
    let scrub = |worker: &mut Spec| {
        if let Some(g) = &mut worker.grpc {
            g.descriptor_set = Some(WORKER_PRELOADED_GRPC_DESCRIPTOR_PATH.to_string());
            g.proto_files.clear();
            g.include_paths.clear();
            g.reflection = false;
        }
    };

    if let Some(desc_path) = grpc_cfg.descriptor_set.as_deref() {
        let (_, bytes) = resolver.read_configmap_bytes_capped(
            desc_path,
            "/grpc/descriptor_set",
            max_desc_usize,
        )?;
        scrub(worker_spec);
        #[cfg(feature = "protocols")]
        {
            let pool = load_descriptor_pool_from_bytes(&bytes)
                .map_err(|e| DataSyncError::InvalidConfig(format!("/grpc/descriptor_set: {e}")))?;
            return Ok(Some(encode_descriptor_pool(&pool)));
        }
        #[cfg(not(feature = "protocols"))]
        {
            let _ = bytes;
            return Ok(None);
        }
    }

    if !grpc_cfg.proto_files.is_empty() {
        let mut cap_dir_ref = None;
        let mut logical_protos = Vec::with_capacity(grpc_cfg.proto_files.len());
        for (idx, raw) in grpc_cfg.proto_files.iter().enumerate() {
            let (cap_dir, logical) = resolver.resolve_asset_path(
                raw,
                AssetRefKind::ConfigMap,
                &format!("/grpc/proto_files/{idx}"),
                false,
            )?;
            cap_dir_ref = Some(cap_dir);
            logical_protos.push(logical);
        }
        let mut logical_includes = Vec::with_capacity(grpc_cfg.include_paths.len());
        for (idx, raw) in grpc_cfg.include_paths.iter().enumerate() {
            let (_, logical) = resolver.resolve_asset_path(
                raw,
                AssetRefKind::ConfigMap,
                &format!("/grpc/include_paths/{idx}"),
                true,
            )?;
            logical_includes.push(logical);
        }
        scrub(worker_spec);
        #[cfg(feature = "protocols")]
        {
            let cap_dir = cap_dir_ref.expect("non-empty proto_files yielded cap_dir");
            let pool = load_descriptor_pool_from_cap_dir(
                cap_dir,
                &logical_protos,
                &logical_includes,
                PathPolicy::operator_strict(),
                max_desc_usize,
            )
            .map_err(|e| DataSyncError::InvalidConfig(format!("/grpc/proto_files: {e}")))?;
            return Ok(Some(encode_descriptor_pool(&pool)));
        }
        #[cfg(not(feature = "protocols"))]
        {
            let _ = (cap_dir_ref, logical_protos, logical_includes);
            return Ok(None);
        }
    }

    if !grpc_cfg.include_paths.is_empty() {
        for (idx, raw) in grpc_cfg.include_paths.iter().enumerate() {
            let _ = resolver.resolve_asset_path(
                raw,
                AssetRefKind::ConfigMap,
                &format!("/grpc/include_paths/{idx}"),
                true,
            )?;
        }
        if let Some(g) = &mut worker_spec.grpc {
            g.include_paths.clear();
        }
    }
    Ok(None)
}

fn read_secret_utf8_and_taint(
    resolver: &OperatorAssetResolver,
    raw_path: &str,
    field: &str,
    redactor: &Redactor,
    require_non_empty: bool,
) -> Result<(String, Vec<u8>), DataSyncError> {
    let (logical, bytes) =
        resolver.read_secret_zeroizing_capped(raw_path, field, MAX_SECRET_FILE_BYTES as usize)?;
    let text = std::str::from_utf8(&bytes)
        .map_err(|_| DataSyncError::InvalidConfig(format!("{field} is not valid UTF-8")))?;
    let trimmed = text.trim();
    if require_non_empty && trimmed.is_empty() {
        return Err(DataSyncError::InvalidConfig(format!(
            "{field} must not be empty"
        )));
    }
    if !trimmed.is_empty() {
        redactor.add_global_secret(text);
        if trimmed != text {
            redactor.add_global_secret(trimmed);
        }
    }
    Ok((logical, bytes.to_vec()))
}

pub(super) fn prepare_auth_assets(
    spec: &Spec,
    resolver: &OperatorAssetResolver,
    redactor: &Redactor,
) -> Result<(SecretFileSource, Option<SecretFileSource>), DataSyncError> {
    let mut one_shot = BTreeMap::new();
    let mut mtls_source = None;
    let Some(auth) = &spec.auth else {
        return Ok((SecretFileSource::preloaded(one_shot), None));
    };
    if let Some(jwt) = &auth.jwt_assertion {
        let (_, bytes) = read_secret_utf8_and_taint(
            resolver,
            &jwt.private_key_path,
            "/auth/jwt_assertion/private_key_path",
            redactor,
            true,
        )?;
        one_shot.insert(jwt.private_key_path.clone(), bytes);
    }
    if let Some(mtls) = &auth.mtls_client_rotation {
        let (_, cert_logical) = resolver.resolve_asset_path(
            &mtls.client_cert,
            AssetRefKind::Secret,
            "/auth/mtls_client_rotation/client_cert",
            false,
        )?;
        let (_, key_logical) = resolver.resolve_asset_path(
            &mtls.client_key,
            AssetRefKind::Secret,
            "/auth/mtls_client_rotation/client_key",
            false,
        )?;
        let mut allowed = BTreeSet::new();
        allowed.insert(cert_logical.clone());
        allowed.insert(key_logical.clone());
        let source = resolver.capability_secret_source(allowed)?;
        let reloader = loadbench_core::transport::RotatingClientCert::from_files(
            &cert_logical,
            &key_logical,
            source.clone(),
        )
        .map_err(|e| DataSyncError::InvalidConfig(redactor.scrub_str(&e.to_string())))?;
        if let Some((cert_pem, key_pem)) = reloader.current_pem() {
            if std::str::from_utf8(&cert_pem).is_err() {
                return Err(DataSyncError::InvalidConfig(
                    "auth.mtls_client_rotation.client_cert is not valid UTF-8 PEM".to_string(),
                ));
            }
            let Ok(key_str) = std::str::from_utf8(&key_pem) else {
                return Err(DataSyncError::InvalidConfig(
                    "auth.mtls_client_rotation.client_key is not valid UTF-8 PEM".to_string(),
                ));
            };
            redactor.add_global_secret(key_str);
            let trimmed = key_str.trim();
            if trimmed != key_str && !trimmed.is_empty() {
                redactor.add_global_secret(trimmed);
            }
        }
        mtls_source = Some(source);
    }
    if let Some(aws) = &auth.aws_sigv4 {
        let is_web_identity = aws.credential_source() == AwsCredentialSource::WebIdentity;
        if is_web_identity {
            if aws.role_arn.as_deref().is_none_or(|v| v.trim().is_empty()) {
                return Err(DataSyncError::InvalidConfig(
                    "auth.aws_sigv4.role_arn must be explicitly set for web_identity in strict operator mode"
                        .to_string(),
                ));
            }
            let tok_path = aws.web_identity_token_file.as_deref().ok_or_else(|| {
                DataSyncError::InvalidConfig(
                    "auth.aws_sigv4.web_identity_token_file must be explicitly set for web_identity in strict operator mode"
                        .to_string(),
                )
            })?;
            let (_, bytes) = read_secret_utf8_and_taint(
                resolver,
                tok_path,
                "/auth/aws_sigv4/web_identity_token_file",
                redactor,
                true,
            )?;
            one_shot.insert(tok_path.to_string(), bytes);
        } else if aws.web_identity_token_file.is_some() {
            return Err(DataSyncError::InvalidConfig(
                "auth.aws_sigv4.web_identity_token_file is only allowed with credentials: web_identity in strict operator mode"
                    .to_string(),
            ));
        }
    }
    Ok((SecretFileSource::preloaded(one_shot), mtls_source))
}

pub(super) fn prepare_feeders(
    worker_spec: &mut Spec,
    resolver: &OperatorAssetResolver,
    redactor: &Redactor,
) -> Result<PreparedFeeders, DataSyncError> {
    let mut feeder_bundles = Vec::new();
    let mut feeder_bundle_metas = Vec::new();
    let mut local_feeder_shard_sources = Vec::new();
    let mut feeder_secrets = Vec::new();
    let mut feeder_secret_map = BTreeMap::new();
    let mut aggregate_feeder_bytes = 0u64;
    let max_bundle_bytes = resolver.policy().max_bundle_bytes;

    for (name, cfg) in &mut worker_spec.feeders {
        if cfg.path != cfg.path.trim() || cfg.path.is_empty() {
            return Err(DataSyncError::InvalidConfig(format!(
                "feeder '{name}' path must be non-empty without surrounding whitespace"
            )));
        }
        let lower = cfg.path.to_ascii_lowercase();
        if lower.starts_with("file:") {
            return Err(DataSyncError::InvalidConfig(format!(
                "feeder '{name}' uses forbidden file: URI under strict operator mode"
            )));
        }
        if is_remote_uri(&cfg.path) {
            if let Some(os) = cfg.object_store.as_mut() {
                let is_s3_web_identity = ObjectStoreScheme::from_path(&cfg.path)
                    == Some(ObjectStoreScheme::S3)
                    && os
                        .credentials
                        .as_ref()
                        .and_then(|c| c.source)
                        .is_some_and(|s| s == AwsCredentialSource::WebIdentity);
                if is_s3_web_identity {
                    return Err(DataSyncError::InvalidConfig(format!(
                        "s3 web_identity feeder '{name}' is not supported in strict operator mode because FeederObjectStoreConfig has no explicit role_arn field"
                    )));
                }
                if let Some(cred_path) = os.credentials_file.clone() {
                    let (_, bytes) = read_secret_utf8_and_taint(
                        resolver,
                        &cred_path,
                        &format!("/feeders/{name}/object_store/credentials_file"),
                        redactor,
                        false,
                    )?;
                    let value = String::from_utf8(bytes.clone()).map_err(|_| {
                        DataSyncError::InvalidConfig(format!(
                            "feeder '{name}' object_store.credentials_file is not UTF-8"
                        ))
                    })?;
                    feeder_secret_map.insert(cred_path, bytes);
                    os.credentials_file = Some(feeder_credentials_file_key(name));
                    feeder_secrets.push(pb::SecretEntry {
                        name: format!("feeders/{name}/object_store/credentials_file"),
                        value,
                        is_secret: true,
                    });
                }
            }
            continue;
        }
        if cfg.object_store.is_some() {
            return Err(DataSyncError::InvalidConfig(format!(
                "local feeder '{name}' must not configure object_store"
            )));
        }
        let (cap_dir, logical) = resolver.resolve_asset_path(
            &cfg.path,
            AssetRefKind::ConfigMap,
            &format!("/feeders/{name}/path"),
            false,
        )?;
        let format = FeederFormat::from_path(Path::new(&logical))
            .map_err(|e| DataSyncError::InvalidConfig(format!("feeder '{name}': {e}")))?;
        let remaining = max_bundle_bytes.saturating_sub(aggregate_feeder_bytes);
        let remaining_usize = usize::try_from(remaining).unwrap_or(usize::MAX);
        let raw_bytes = cap_dir
            .read_bytes_capped(&logical, PathPolicy::operator_strict(), remaining_usize)
            .map_err(|err| match err {
                CapFsError::TooLarge { .. } => DataSyncError::BundleTooLarge {
                    path: logical.clone(),
                    size_bytes: aggregate_feeder_bytes
                        .saturating_add(remaining)
                        .saturating_add(1),
                    max_bytes: max_bundle_bytes,
                },
                other => DataSyncError::InvalidConfig(format!("/feeders/{name}/path: {other}")),
            })?;
        aggregate_feeder_bytes = aggregate_feeder_bytes
            .saturating_add(u64::try_from(raw_bytes.len()).unwrap_or(u64::MAX));
        let bytes: Arc<[u8]> = Arc::from(raw_bytes);
        let (_, offsets) = validate_and_index_feeder_bytes(Path::new(&logical), format, &bytes)
            .map_err(|e| DataSyncError::InvalidConfig(format!("feeder '{name}': {e}")))?;
        let file_name = logical
            .rsplit('/')
            .next()
            .unwrap_or("feeder.dat")
            .to_string();
        let bundle = FeederBundle::from_arc(
            name.clone(),
            file_name,
            Arc::clone(&bytes),
            max_bundle_bytes,
            false,
        )?;
        let format_str = match format {
            FeederFormat::Csv => "csv",
            FeederFormat::Jsonl => "jsonl",
        };
        feeder_bundle_metas.push(pb::FeederBundleMeta {
            feeder_name: name.clone(),
            format: format_str.to_string(),
            total_bytes: bundle.total_bytes,
            bundle_sha256: bundle.sha256_hex.clone(),
            diagnostic_label: logical,
        });
        if FeederShardPlan::is_sharded_mode(cfg.mode) {
            local_feeder_shard_sources.push(FeederShardSource {
                feeder_name: name.clone(),
                mode: cfg.mode,
                offsets: offsets.into(),
                file_len: bundle.total_bytes,
            });
        }
        feeder_bundles.push(bundle);
        cfg.path = WORKER_PRELOADED_FEEDER_BYTES_PATH.to_string();
    }

    Ok((
        feeder_bundles,
        feeder_bundle_metas,
        local_feeder_shard_sources,
        feeder_secrets,
        SecretFileSource::preloaded(feeder_secret_map),
    ))
}

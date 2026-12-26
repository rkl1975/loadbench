//! Strict worker-spec validation against the ADR-0022 reserved representation registry.

use std::collections::{BTreeMap, BTreeSet};

use loadbench_core::config::{
    AwsCredentialSource, Spec, WORKER_PRELOADED_FEEDER_BYTES_PATH,
    WORKER_PRELOADED_GRPC_DESCRIPTOR_PATH, WORKER_PRELOADED_MTLS_CERT_PATH,
    WORKER_PRELOADED_MTLS_KEY_PATH, WORKER_PRELOADED_WEB_IDENTITY_TOKEN_PATH, spec_hooks_blocks,
    spec_requires_grpc,
};
use loadbench_core::feeders::{FeederFormat, is_remote_uri};

use crate::data_sync::{
    DataSyncError, SECRET_KEY_AWS_WEB_IDENTITY_TOKEN, SECRET_KEY_MTLS_CLIENT_CERT_PEM,
    SECRET_KEY_MTLS_CLIENT_KEY_PEM, SecretSet, is_valid_sha256_hex, parse_wasm_content_ref,
};
use crate::feeder_shard::feeder_credentials_file_key;
use crate::pb;

/// Parse a `FeederBundleMeta.format` wire string into [`FeederFormat`].
pub fn parse_feeder_format(raw: &str) -> Result<FeederFormat, DataSyncError> {
    match raw {
        "csv" => Ok(FeederFormat::Csv),
        "jsonl" => Ok(FeederFormat::Jsonl),
        other => Err(DataSyncError::InvalidConfig(format!(
            "unsupported feeder bundle format '{other}' (expected 'csv' or 'jsonl')"
        ))),
    }
}

/// Validate `StartRunCommand.feeder_bundles` entries for uniqueness, format, digest, labels,
/// and per-feeder/aggregate size budgets, returning a lookup map keyed by feeder name.
pub fn validate_feeder_bundle_metas<'a>(
    spec: &Spec,
    metas: &'a [pb::FeederBundleMeta],
    max_bundle_bytes: u64,
) -> Result<BTreeMap<&'a str, &'a pb::FeederBundleMeta>, DataSyncError> {
    let mut out = BTreeMap::new();
    let mut aggregate = 0u64;
    for meta in metas {
        if meta.feeder_name.trim().is_empty() {
            return Err(DataSyncError::InvalidConfig(
                "feeder_bundles entry must have a non-empty feeder_name".to_string(),
            ));
        }
        let _ = parse_feeder_format(&meta.format)?;
        if !is_valid_sha256_hex(&meta.bundle_sha256) {
            return Err(DataSyncError::InvalidConfig(format!(
                "feeder_bundles '{}' bundle_sha256 must be 64 lowercase hex characters",
                meta.feeder_name
            )));
        }
        if meta.diagnostic_label.trim().is_empty() {
            return Err(DataSyncError::InvalidConfig(format!(
                "feeder_bundles '{}' diagnostic_label must not be empty",
                meta.feeder_name
            )));
        }
        if meta.total_bytes > max_bundle_bytes {
            return Err(DataSyncError::BundleTooLarge {
                path: meta.diagnostic_label.clone(),
                size_bytes: meta.total_bytes,
                max_bytes: max_bundle_bytes,
            });
        }
        aggregate = aggregate.checked_add(meta.total_bytes).ok_or_else(|| {
            DataSyncError::BundleTooLarge {
                path: "aggregate-feeders".to_string(),
                size_bytes: u64::MAX,
                max_bytes: max_bundle_bytes,
            }
        })?;
        if aggregate > max_bundle_bytes {
            return Err(DataSyncError::BundleTooLarge {
                path: "aggregate-feeders".to_string(),
                size_bytes: aggregate,
                max_bytes: max_bundle_bytes,
            });
        }
        let Some(cfg) = spec.feeders.get(&meta.feeder_name) else {
            return Err(DataSyncError::InvalidConfig(format!(
                "feeder_bundles names unknown feeder '{}'",
                meta.feeder_name
            )));
        };
        if cfg.path != WORKER_PRELOADED_FEEDER_BYTES_PATH {
            return Err(DataSyncError::InvalidConfig(format!(
                "feeder '{}' has feeder_bundles metadata but path is not '{WORKER_PRELOADED_FEEDER_BYTES_PATH}'",
                meta.feeder_name
            )));
        }
        if out.insert(meta.feeder_name.as_str(), meta).is_some() {
            return Err(DataSyncError::InvalidConfig(format!(
                "duplicate feeder_bundles entry for '{}'",
                meta.feeder_name
            )));
        }
    }
    Ok(out)
}

/// Validate a raw deserialized worker [`Spec`] against the ADR-0022 reserved representation
/// registry and delivered command/secret metadata before stripping lifecycle fields, injecting
/// feeder secrets, fetching bundles, or constructing `ScenarioRunner`.
pub fn validate_strict_worker_spec(
    worker_spec: &Spec,
    start: &pb::StartRunCommand,
    secret_set: &SecretSet,
    max_bundle_bytes: u64,
) -> Result<(), DataSyncError> {
    if !worker_spec.setup.is_empty() {
        return Err(DataSyncError::InvalidConfig(
            "strict worker spec must not retain setup steps".to_string(),
        ));
    }
    if !worker_spec.teardown.is_empty() {
        return Err(DataSyncError::InvalidConfig(
            "strict worker spec must not retain teardown steps".to_string(),
        ));
    }
    if worker_spec.telemetry.is_some() {
        return Err(DataSyncError::InvalidConfig(
            "strict worker spec must not retain telemetry configuration".to_string(),
        ));
    }
    let feeder_metas =
        validate_feeder_bundle_metas(worker_spec, &start.feeder_bundles, max_bundle_bytes)?;
    let feeder_secret_names: BTreeSet<&str> = start
        .feeder_secrets
        .iter()
        .map(|e| e.name.as_str())
        .collect();

    // 1. Hooks: zero lifecycle hooks, zero plain Rhai paths, content-addressed WASM only.
    for (block_path, hooks) in spec_hooks_blocks(worker_spec) {
        if block_path.starts_with("/setup/")
            || block_path.starts_with("/teardown/")
            || block_path == "/auth/step/hooks"
        {
            return Err(DataSyncError::InvalidConfig(format!(
                "strict worker spec must not retain lifecycle hooks at '{block_path}'"
            )));
        }
        for (field, src) in hooks.sources() {
            if src.path.is_some() {
                return Err(DataSyncError::InvalidConfig(format!(
                    "{block_path}/{field}/path is forbidden on strict workers; expected inline script"
                )));
            }
            if let Some(wasm_path) = &src.wasm_path
                && parse_wasm_content_ref(wasm_path).is_none()
            {
                return Err(DataSyncError::InvalidConfig(format!(
                    "{block_path}/{field}/wasm_path must be 'sha256:<64 lowercase hex>' on strict workers"
                )));
            }
        }
    }

    // 2. Feeders: exact preloaded sentinel or policy-checked remote URI only.
    for (name, cfg) in &worker_spec.feeders {
        let lower = cfg.path.trim().to_ascii_lowercase();
        if lower.starts_with("file:") {
            return Err(DataSyncError::InvalidConfig(format!(
                "feeder '{name}' uses forbidden file: URI on strict worker"
            )));
        }
        if cfg.path == WORKER_PRELOADED_FEEDER_BYTES_PATH {
            if cfg.object_store.is_some() {
                return Err(DataSyncError::InvalidConfig(format!(
                    "local preloaded feeder '{name}' must not configure object_store"
                )));
            }
            if !feeder_metas.contains_key(name.as_str()) {
                return Err(DataSyncError::InvalidConfig(format!(
                    "local feeder '{name}' is missing authoritative feeder_bundles metadata"
                )));
            }
        } else if is_remote_uri(&cfg.path) {
            if let Some(os) = &cfg.object_store {
                let expected_key = feeder_credentials_file_key(name);
                let expected_secret_name = format!("feeders/{name}/object_store/credentials_file");
                if let Some(cred_file) = os.credentials_file.as_deref() {
                    if cred_file != expected_key {
                        return Err(DataSyncError::InvalidConfig(format!(
                            "feeder '{name}' object_store.credentials_file must equal '{expected_key}' on strict workers"
                        )));
                    }
                    if !feeder_secret_names.contains(expected_secret_name.as_str()) {
                        return Err(DataSyncError::InvalidConfig(format!(
                            "feeder '{name}' is missing preloaded credentials_file bytes"
                        )));
                    }
                }
                let is_s3 = lower.starts_with("s3://");
                let is_web_identity = os
                    .credentials
                    .as_ref()
                    .and_then(|c| c.source)
                    .is_some_and(|s| s == AwsCredentialSource::WebIdentity);
                if is_s3
                    && is_web_identity
                    && (os.credentials_file.as_deref() != Some(expected_key.as_str())
                        || !feeder_secret_names.contains(expected_secret_name.as_str()))
                {
                    return Err(DataSyncError::InvalidConfig(format!(
                        "s3 web_identity feeder '{name}' is missing explicit preloaded credentials_file sentinel or bytes"
                    )));
                }
            }
        } else {
            return Err(DataSyncError::InvalidConfig(format!(
                "feeder '{name}' carries forbidden plain path on strict worker"
            )));
        }
    }
    for entry in &start.feeder_secrets {
        if let Some(feeder_name) = entry
            .name
            .strip_prefix("feeders/")
            .and_then(|rest| rest.strip_suffix("/object_store/credentials_file"))
        {
            let expected_key = feeder_credentials_file_key(feeder_name);
            let matches_spec = worker_spec
                .feeders
                .get(feeder_name)
                .and_then(|f| f.object_store.as_ref())
                .and_then(|os| os.credentials_file.as_deref())
                == Some(expected_key.as_str());
            if !matches_spec {
                return Err(DataSyncError::InvalidConfig(format!(
                    "unreferenced feeder_secrets credentials_file entry for '{feeder_name}' on strict worker"
                )));
            }
        }
    }

    // 3. gRPC schema: zero proto_files/include_paths; sentinel only with proto_bundle.
    if let Some(grpc) = &worker_spec.grpc {
        if !grpc.proto_files.is_empty() {
            return Err(DataSyncError::InvalidConfig(
                "/grpc/proto_files must be empty on strict workers".to_string(),
            ));
        }
        if !grpc.include_paths.is_empty() {
            return Err(DataSyncError::InvalidConfig(
                "/grpc/include_paths must be empty on strict workers".to_string(),
            ));
        }
        match grpc.descriptor_set.as_deref() {
            Some(WORKER_PRELOADED_GRPC_DESCRIPTOR_PATH) => {
                if grpc.reflection {
                    return Err(DataSyncError::InvalidConfig(
                        "/grpc/reflection must be false when preloaded descriptor sentinel is set"
                            .to_string(),
                    ));
                }
                if start.proto_bundle.is_none() {
                    return Err(DataSyncError::InvalidConfig(
                        "/grpc/descriptor_set sentinel requires StartRunCommand.proto_bundle"
                            .to_string(),
                    ));
                }
            }
            Some(_) => {
                return Err(DataSyncError::InvalidConfig(
                    "/grpc/descriptor_set carries forbidden plain path on strict worker"
                        .to_string(),
                ));
            }
            None => {
                if spec_requires_grpc(worker_spec)
                    && !grpc.reflection
                    && start.proto_bundle.is_none()
                {
                    return Err(DataSyncError::InvalidConfig(
                        "strict gRPC worker requires reflection: true or StartRunCommand.proto_bundle"
                            .to_string(),
                    ));
                }
            }
        }
    }

    // 4. Auth: coordinator-only strategies stripped; sentinels backed by SecretSet.
    if let Some(auth) = &worker_spec.auth {
        if auth.step.is_some()
            || auth.oauth2_client_credentials.is_some()
            || auth.jwt_assertion.is_some()
        {
            return Err(DataSyncError::InvalidConfig(
                "strict worker spec must not contain coordinator-only auth strategies".to_string(),
            ));
        }
        let secret_keys: BTreeSet<&str> =
            secret_set.entries.iter().map(|e| e.name.as_str()).collect();
        if let Some(mtls) = &auth.mtls_client_rotation {
            if mtls.client_cert != WORKER_PRELOADED_MTLS_CERT_PATH
                || mtls.client_key != WORKER_PRELOADED_MTLS_KEY_PATH
            {
                return Err(DataSyncError::InvalidConfig(
                    "auth.mtls_client_rotation paths must use preloaded sentinels on strict workers"
                        .to_string(),
                ));
            }
            if !secret_keys.contains(SECRET_KEY_MTLS_CLIENT_CERT_PEM)
                || !secret_keys.contains(SECRET_KEY_MTLS_CLIENT_KEY_PEM)
            {
                return Err(DataSyncError::InvalidConfig(
                    "strict worker missing mTLS client certificate or key PEM in SecretSet"
                        .to_string(),
                ));
            }
        }
        if let Some(aws) = &auth.aws_sigv4 {
            match aws.credential_source() {
                AwsCredentialSource::WebIdentity => {
                    if aws.role_arn.as_deref().is_none_or(|v| v.trim().is_empty()) {
                        return Err(DataSyncError::InvalidConfig(
                            "auth.aws_sigv4.role_arn must be explicitly set for web_identity on strict workers"
                                .to_string(),
                        ));
                    }
                    if aws.web_identity_token_file.as_deref()
                        != Some(WORKER_PRELOADED_WEB_IDENTITY_TOKEN_PATH)
                    {
                        return Err(DataSyncError::InvalidConfig(
                            "auth.aws_sigv4.web_identity_token_file must use preloaded sentinel on strict workers"
                                .to_string(),
                        ));
                    }
                    if !secret_keys.contains(SECRET_KEY_AWS_WEB_IDENTITY_TOKEN) {
                        return Err(DataSyncError::InvalidConfig(
                            "strict worker missing AWS web-identity token in SecretSet".to_string(),
                        ));
                    }
                }
                _ => {
                    if aws.web_identity_token_file.is_some() {
                        return Err(DataSyncError::InvalidConfig(
                            "auth.aws_sigv4.web_identity_token_file is only allowed for web_identity on strict workers"
                                .to_string(),
                        ));
                    }
                }
            }
        }
    }

    Ok(())
}

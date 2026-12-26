//! Validation, namespace-local existence preflight, projected volume construction, and CLI
//! flag rendering for `LoadTest.spec.assetRefs` (ADR-0022).

use std::collections::{BTreeMap, BTreeSet};

use k8s_openapi::api::core::v1::{
    ConfigMap, ConfigMapProjection, KeyToPath, ProjectedVolumeSource, Secret, SecretProjection,
    Volume, VolumeProjection,
};
use k8s_openapi::apimachinery::pkg::apis::meta::v1::ObjectMeta;
use kube::Api;
use loadbench_cluster::operator_assets::{AssetRefKind, is_valid_asset_ref_name};

use crate::crd::AssetRef;
use crate::error::{OperatorError, Result};
use crate::naming::{FIELD_MANAGER, LABEL_CLUSTER, LABEL_LOADTEST};

/// Canonical read-only coordinator mount root for projected scenario assets (ADR-0022).
pub const ASSETS_MOUNT: &str = "/etc/loadbench/assets";
/// Maximum number of `assetRefs` entries permitted on a single `LoadTest`.
pub const MAX_ASSET_REFS: usize = 32;
/// Maximum number of projected items permitted within one `assetRef`.
pub const MAX_ASSET_ITEMS_PER_REF: usize = 64;
/// Maximum aggregate number of projected items permitted across all `assetRefs`.
pub const MAX_TOTAL_ASSET_ITEMS: usize = 128;

const MAX_OBJECT_NAME_BYTES: usize = 253;
const MAX_ITEM_KEY_BYTES: usize = 253;
const MAX_ITEM_PATH_BYTES: usize = 256;
const MAX_PATH_SEGMENT_BYTES: usize = 255;
const ASSET_FILE_MODE: i32 = 0o440;

/// Validated key-to-relative-path mapping inside one asset reference.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ValidatedAssetItem {
    pub key: String,
    pub path: String,
}

/// Validated `LoadTest.spec.assetRefs` entry ready for preflight and projection.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ValidatedAssetRef {
    pub name: String,
    pub kind: AssetRefKind,
    pub object_name: String,
    pub items: Vec<ValidatedAssetItem>,
}

fn is_valid_k8s_object_name(name: &str) -> bool {
    if name.is_empty() || name.len() > MAX_OBJECT_NAME_BYTES {
        return false;
    }
    name.split('.').all(|label| {
        let bytes = label.as_bytes();
        if bytes.is_empty() || bytes.len() > 63 {
            return false;
        }
        let is_alnum = |b: u8| b.is_ascii_lowercase() || b.is_ascii_digit();
        is_alnum(bytes[0])
            && is_alnum(bytes[bytes.len() - 1])
            && bytes.iter().all(|&b| is_alnum(b) || b == b'-')
    })
}

fn is_valid_item_key(key: &str) -> bool {
    if key.is_empty() || key.len() > MAX_ITEM_KEY_BYTES || key == "." || key == ".." {
        return false;
    }
    key.bytes()
        .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'.' | b'_'))
}

fn has_uri_scheme(s: &str) -> bool {
    let Some((scheme, _)) = s.split_once("://") else {
        return false;
    };
    let mut chars = scheme.chars();
    let Some(first) = chars.next() else {
        return false;
    };
    first.is_ascii_alphabetic()
        && chars.all(|c| c.is_ascii_alphanumeric() || matches!(c, '+' | '-' | '.'))
}

fn validate_item_path(path: &str) -> std::result::Result<(), &'static str> {
    if path.is_empty() {
        return Err("path must not be empty");
    }
    if path.len() > MAX_ITEM_PATH_BYTES {
        return Err("path exceeds 256 bytes");
    }
    if path.trim() != path {
        return Err("path must not have leading or trailing whitespace");
    }
    if path.bytes().any(|b| b < 0x20 || b == 0x7f) {
        return Err("path must not contain control characters or NUL bytes");
    }
    let lower = path.to_ascii_lowercase();
    if has_uri_scheme(path)
        || lower.starts_with("file:")
        || lower.starts_with("data:")
        || lower.starts_with("urn:")
    {
        return Err("path must not be a URI");
    }
    if path.starts_with('/') || path.ends_with('/') {
        return Err("path must not start or end with '/'");
    }
    if path.contains('\\') {
        return Err("path must not contain '\\'");
    }
    for (idx, seg) in path.split('/').enumerate() {
        if seg.is_empty() {
            return Err("path must not contain empty segments");
        }
        if seg.len() > MAX_PATH_SEGMENT_BYTES {
            return Err("path segment exceeds 255 bytes");
        }
        if seg == "." || seg == ".." {
            return Err("path must not contain '.' or '..' segments");
        }
        if idx == 0 && seg.starts_with("..") {
            return Err("first path segment must not start with '..'");
        }
    }
    Ok(())
}

/// Validate `LoadTest.spec.assetRefs` completely and return entries sorted by `name`.
pub fn validate_asset_refs(asset_refs: &[AssetRef]) -> Result<Vec<ValidatedAssetRef>> {
    if asset_refs.len() > MAX_ASSET_REFS {
        return Err(OperatorError::InvalidSpec(format!(
            "assetRefs count {} exceeds maximum {MAX_ASSET_REFS}",
            asset_refs.len()
        )));
    }
    let mut seen_names: BTreeSet<&str> = BTreeSet::new();
    let mut projected_paths: BTreeSet<String> = BTreeSet::new();
    let mut dir_prefixes: BTreeSet<String> = BTreeSet::new();
    let mut total_items = 0usize;
    let mut out = Vec::with_capacity(asset_refs.len());

    for r in asset_refs {
        if !is_valid_asset_ref_name(&r.name) {
            return Err(OperatorError::InvalidSpec(format!(
                "invalid assetRefs[].name '{}': must match ^[a-z0-9]([-a-z0-9]{{0,61}}[a-z0-9])?$",
                r.name
            )));
        }
        if !seen_names.insert(r.name.as_str()) {
            return Err(OperatorError::InvalidSpec(format!(
                "duplicate assetRefs[].name '{}'",
                r.name
            )));
        }
        let (kind, obj) = match (&r.config_map, &r.secret) {
            (Some(cm), None) => (AssetRefKind::ConfigMap, cm),
            (None, Some(sec)) => (AssetRefKind::Secret, sec),
            _ => {
                return Err(OperatorError::InvalidSpec(format!(
                    "assetRef '{}' must set exactly one of configMap or secret",
                    r.name
                )));
            }
        };
        if !is_valid_k8s_object_name(&obj.name) {
            return Err(OperatorError::InvalidSpec(format!(
                "assetRef '{}' has invalid {} name '{}'",
                r.name,
                kind.as_str(),
                obj.name
            )));
        }
        if obj.items.is_empty() {
            return Err(OperatorError::InvalidSpec(format!(
                "assetRef '{}' items must not be empty",
                r.name
            )));
        }
        if obj.items.len() > MAX_ASSET_ITEMS_PER_REF {
            return Err(OperatorError::InvalidSpec(format!(
                "assetRef '{}' item count {} exceeds maximum {MAX_ASSET_ITEMS_PER_REF}",
                r.name,
                obj.items.len()
            )));
        }
        total_items = total_items.saturating_add(obj.items.len());
        if total_items > MAX_TOTAL_ASSET_ITEMS {
            return Err(OperatorError::InvalidSpec(format!(
                "total assetRefs item count {total_items} exceeds maximum {MAX_TOTAL_ASSET_ITEMS}"
            )));
        }
        let mut items = Vec::with_capacity(obj.items.len());
        for item in &obj.items {
            if !is_valid_item_key(&item.key) {
                return Err(OperatorError::InvalidSpec(format!(
                    "assetRef '{}' has invalid key '{}'",
                    r.name, item.key
                )));
            }
            if let Err(reason) = validate_item_path(&item.path) {
                return Err(OperatorError::InvalidSpec(format!(
                    "assetRef '{}' has invalid path '{}': {reason}",
                    r.name, item.path
                )));
            }
            let projected = format!("{}/{}", r.name, item.path);
            if !projected_paths.insert(projected.clone()) {
                return Err(OperatorError::InvalidSpec(format!(
                    "duplicate projected asset path '{projected}'"
                )));
            }
            for (idx, ch) in projected.char_indices() {
                if ch == '/' {
                    dir_prefixes.insert(projected[..idx].to_string());
                }
            }
            items.push(ValidatedAssetItem {
                key: item.key.clone(),
                path: item.path.clone(),
            });
        }
        out.push(ValidatedAssetRef {
            name: r.name.clone(),
            kind,
            object_name: obj.name.clone(),
            items,
        });
    }

    for projected in &projected_paths {
        if dir_prefixes.contains(projected) {
            return Err(OperatorError::InvalidSpec(format!(
                "projected asset path '{projected}' collides with a directory prefix"
            )));
        }
    }

    out.sort_by(|a, b| a.name.cmp(&b.name));
    Ok(out)
}

fn reject_operator_managed_object(
    kind: AssetRefKind,
    ref_name: &str,
    obj_name: &str,
    meta: &ObjectMeta,
    operator_policy_cm: &str,
) -> Result<()> {
    if kind == AssetRefKind::ConfigMap && obj_name == operator_policy_cm {
        return Err(OperatorError::InvalidSpec(format!(
            "assetRef '{ref_name}' cannot reference operator policy ConfigMap '{obj_name}'"
        )));
    }
    if let Some(labels) = meta.labels.as_ref() {
        let managed = labels
            .get("app.kubernetes.io/managed-by")
            .is_some_and(|v| v == FIELD_MANAGER);
        if managed || labels.contains_key(LABEL_LOADTEST) || labels.contains_key(LABEL_CLUSTER) {
            return Err(OperatorError::InvalidSpec(format!(
                "assetRef '{ref_name}' cannot reference operator-managed {} '{obj_name}'",
                kind.as_str()
            )));
        }
    }
    if meta.owner_references.as_deref().is_some_and(|refs| {
        refs.iter()
            .any(|owner| owner.api_version.starts_with("loadbench.dev/"))
    }) {
        return Err(OperatorError::InvalidSpec(format!(
            "assetRef '{ref_name}' cannot reference loadbench-owned {} '{obj_name}'",
            kind.as_str()
        )));
    }
    Ok(())
}

/// Verify that every referenced ConfigMap/Secret and explicit key exists in `ns` and is not
/// owned or managed by `loadbench-operator`.
///
/// Inspects metadata and key presence only; Secret values are never read, logged, or returned.
pub async fn verify_asset_refs_exist(
    client: &kube::Client,
    ns: &str,
    refs: &[ValidatedAssetRef],
    operator_policy_cm: &str,
) -> Result<()> {
    if refs.is_empty() {
        return Ok(());
    }
    let mut cm_keys: BTreeMap<&str, Vec<(&str, &str)>> = BTreeMap::new();
    let mut secret_keys: BTreeMap<&str, Vec<(&str, &str)>> = BTreeMap::new();
    for r in refs {
        let target = match r.kind {
            AssetRefKind::ConfigMap => cm_keys.entry(r.object_name.as_str()).or_default(),
            AssetRefKind::Secret => secret_keys.entry(r.object_name.as_str()).or_default(),
        };
        for item in &r.items {
            target.push((r.name.as_str(), item.key.as_str()));
        }
    }

    if !cm_keys.is_empty() {
        let cms: Api<ConfigMap> = Api::namespaced(client.clone(), ns);
        for (obj_name, entries) in cm_keys {
            let cm = cms.get_opt(obj_name).await?.ok_or_else(|| {
                let first_ref = entries[0].0;
                OperatorError::InvalidSpec(format!(
                    "assetRef '{first_ref}' references missing ConfigMap '{obj_name}' in namespace '{ns}'"
                ))
            })?;
            reject_operator_managed_object(
                AssetRefKind::ConfigMap,
                entries[0].0,
                obj_name,
                &cm.metadata,
                operator_policy_cm,
            )?;
            for (ref_name, key) in entries {
                let present = cm.data.as_ref().is_some_and(|m| m.contains_key(key))
                    || cm.binary_data.as_ref().is_some_and(|m| m.contains_key(key));
                if !present {
                    return Err(OperatorError::InvalidSpec(format!(
                        "assetRef '{ref_name}' references missing key '{key}' in ConfigMap '{obj_name}'"
                    )));
                }
            }
        }
    }

    if !secret_keys.is_empty() {
        let secrets: Api<Secret> = Api::namespaced(client.clone(), ns);
        for (obj_name, entries) in secret_keys {
            let secret = secrets.get_opt(obj_name).await?.ok_or_else(|| {
                let first_ref = entries[0].0;
                OperatorError::InvalidSpec(format!(
                    "assetRef '{first_ref}' references missing Secret '{obj_name}' in namespace '{ns}'"
                ))
            })?;
            reject_operator_managed_object(
                AssetRefKind::Secret,
                entries[0].0,
                obj_name,
                &secret.metadata,
                operator_policy_cm,
            )?;
            for (ref_name, key) in entries {
                // Key presence only: never inspect, log, or echo Secret values.
                let present = secret.data.as_ref().is_some_and(|m| m.contains_key(key))
                    || secret
                        .string_data
                        .as_ref()
                        .is_some_and(|m| m.contains_key(key));
                if !present {
                    return Err(OperatorError::InvalidSpec(format!(
                        "assetRef '{ref_name}' references missing key '{key}' in Secret '{obj_name}'"
                    )));
                }
            }
        }
    }

    Ok(())
}

/// Build the single read-only coordinator projected volume for `refs`, or `None` when empty.
#[must_use]
pub fn build_assets_volume(refs: &[ValidatedAssetRef]) -> Option<Volume> {
    if refs.is_empty() {
        return None;
    }
    let sources: Vec<VolumeProjection> = refs
        .iter()
        .map(|r| {
            let items: Vec<KeyToPath> = r
                .items
                .iter()
                .map(|item| KeyToPath {
                    key: item.key.clone(),
                    path: format!("{}/{}", r.name, item.path),
                    mode: Some(ASSET_FILE_MODE),
                })
                .collect();
            match r.kind {
                AssetRefKind::ConfigMap => VolumeProjection {
                    config_map: Some(ConfigMapProjection {
                        name: r.object_name.clone(),
                        items: Some(items),
                        optional: Some(false),
                    }),
                    ..Default::default()
                },
                AssetRefKind::Secret => VolumeProjection {
                    secret: Some(SecretProjection {
                        name: r.object_name.clone(),
                        items: Some(items),
                        optional: Some(false),
                    }),
                    ..Default::default()
                },
            }
        })
        .collect();
    Some(Volume {
        name: "assets".to_string(),
        projected: Some(ProjectedVolumeSource {
            default_mode: Some(ASSET_FILE_MODE),
            sources: Some(sources),
        }),
        ..Default::default()
    })
}

/// Render strict operator CLI arguments for the coordinator pod (ADR-0022).
#[must_use]
pub fn coordinator_asset_cli_args(
    refs: &[ValidatedAssetRef],
    max_bundle_bytes: u64,
) -> Vec<String> {
    let mut args = vec![
        "--operator-strict-assets".to_string(),
        "--operator-asset-root".to_string(),
        ASSETS_MOUNT.to_string(),
        "--max-bundle-bytes".to_string(),
        max_bundle_bytes.to_string(),
    ];
    for r in refs {
        args.push("--operator-asset-ref".to_string());
        args.push(format!("{}={}", r.name, r.kind.as_str()));
    }
    args
}

#[cfg(test)]
#[path = "assets_tests.rs"]
mod tests;

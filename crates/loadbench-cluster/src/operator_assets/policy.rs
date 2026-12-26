//! Operator asset policy, reference validation, and capability-backed resolver (ADR-0022).

use std::collections::{BTreeMap, BTreeSet};
use std::path::PathBuf;

use loadbench_core::engine::secret_files::SecretFileSource;
use loadbench_core::safety::cap_fs::{CapDir, CapFsError, PathPolicy, validate_relative_path};
use zeroize::Zeroizing;

use crate::data_sync::{DEFAULT_MAX_BUNDLE_BYTES, DataSyncError};

/// Control-message budget for serialized worker `spec_yaml` (2 MiB inside tonic's 4 MiB frame cap).
pub const MAX_WORKER_SPEC_BYTES: usize = 2 * 1024 * 1024;

/// Backing Kubernetes object class declared for an operator asset reference.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AssetRefKind {
    ConfigMap,
    Secret,
}

impl AssetRefKind {
    /// Lowercase label used in CLI flags and diagnostics.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::ConfigMap => "configmap",
            Self::Secret => "secret",
        }
    }
}

/// Process-controlled strict asset policy supplied by the operator or CLI.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OperatorAssetPolicy {
    pub asset_root: Option<PathBuf>,
    pub asset_refs: BTreeMap<String, AssetRefKind>,
    pub max_bundle_bytes: u64,
    pub max_worker_spec_bytes: usize,
}

impl Default for OperatorAssetPolicy {
    fn default() -> Self {
        Self {
            asset_root: None,
            asset_refs: BTreeMap::new(),
            max_bundle_bytes: DEFAULT_MAX_BUNDLE_BYTES,
            max_worker_spec_bytes: MAX_WORKER_SPEC_BYTES,
        }
    }
}

/// Validate a logical asset reference name against `^[a-z0-9]([-a-z0-9]{0,61}[a-z0-9])?$`.
#[must_use]
pub fn is_valid_asset_ref_name(name: &str) -> bool {
    let bytes = name.as_bytes();
    if bytes.is_empty() || bytes.len() > 63 {
        return false;
    }
    let is_alnum = |b: u8| b.is_ascii_lowercase() || b.is_ascii_digit();
    if !is_alnum(bytes[0]) || !is_alnum(bytes[bytes.len() - 1]) {
        return false;
    }
    bytes.iter().all(|&b| is_alnum(b) || b == b'-')
}

/// Parse one `--operator-asset-ref <name>=configmap|secret` flag value.
pub fn parse_operator_asset_ref(raw: &str) -> Result<(String, AssetRefKind), DataSyncError> {
    let (name, kind_raw) = raw.split_once('=').ok_or_else(|| {
        DataSyncError::InvalidConfig(format!(
            "invalid operator asset ref '{raw}': expected '<name>=configmap|secret'"
        ))
    })?;
    if !is_valid_asset_ref_name(name) {
        return Err(DataSyncError::InvalidConfig(format!(
            "invalid operator asset ref name '{name}': must match ^[a-z0-9]([-a-z0-9]{{0,61}}[a-z0-9])?$"
        )));
    }
    let kind = match kind_raw {
        "configmap" => AssetRefKind::ConfigMap,
        "secret" => AssetRefKind::Secret,
        other => {
            return Err(DataSyncError::InvalidConfig(format!(
                "invalid operator asset ref kind '{other}' for '{name}': expected 'configmap' or 'secret'"
            )));
        }
    };
    Ok((name.to_string(), kind))
}

/// Capability-backed resolver for spec-controlled file inputs under one operator asset root.
#[derive(Debug, Clone)]
pub struct OperatorAssetResolver {
    policy: OperatorAssetPolicy,
    cap_dir: Option<CapDir>,
}

impl OperatorAssetResolver {
    /// Open `policy.asset_root` once as a `cap-std` directory capability.
    ///
    /// When no `asset_refs` are declared, an absent `asset_root` is treated as containing no
    /// assets rather than failing coordinator startup (ADR-0022).
    pub fn open(policy: OperatorAssetPolicy) -> Result<Self, DataSyncError> {
        for name in policy.asset_refs.keys() {
            if !is_valid_asset_ref_name(name) {
                return Err(DataSyncError::InvalidConfig(format!(
                    "invalid operator asset ref name '{name}'"
                )));
            }
        }
        let cap_dir = match &policy.asset_root {
            Some(root) => match CapDir::open(root) {
                Ok(dir) => Some(dir),
                Err(CapFsError::OpenRoot { source, .. })
                    if source.kind() == std::io::ErrorKind::NotFound
                        && policy.asset_refs.is_empty() =>
                {
                    None
                }
                Err(err) => {
                    return Err(DataSyncError::InvalidConfig(format!(
                        "failed to open operator asset root '{}': {err}",
                        root.display()
                    )));
                }
            },
            None => {
                if !policy.asset_refs.is_empty() {
                    return Err(DataSyncError::InvalidConfig(
                        "operator asset refs require --operator-asset-root".to_string(),
                    ));
                }
                None
            }
        };
        Ok(Self { policy, cap_dir })
    }

    /// Configured asset policy.
    #[must_use]
    pub fn policy(&self) -> &OperatorAssetPolicy {
        &self.policy
    }

    /// Validate `raw_path` under strict operator rules, enforce its declared reference kind,
    /// and return the open capability directory plus validated logical relative path.
    pub fn resolve_asset_path(
        &self,
        raw_path: &str,
        expected: AssetRefKind,
        field: &str,
        allow_ref_root_dir: bool,
    ) -> Result<(&CapDir, String), DataSyncError> {
        let rel = validate_relative_path(raw_path, PathPolicy::operator_strict()).map_err(|e| {
            DataSyncError::InvalidConfig(format!(
                "{field} rejected by strict operator asset boundary: {e}"
            ))
        })?;
        let logical = rel
            .to_str()
            .ok_or_else(|| {
                DataSyncError::InvalidConfig(format!(
                    "{field} must be valid UTF-8 relative asset path"
                ))
            })?
            .to_string();
        let (ref_name, has_item) = match logical.split_once('/') {
            Some((r, rest)) => (r, !rest.is_empty()),
            None => (logical.as_str(), false),
        };
        if !allow_ref_root_dir && !has_item {
            return Err(DataSyncError::InvalidConfig(format!(
                "{field} must reference a file inside an assetRef ('<ref>/<path>'), got '{raw_path}'"
            )));
        }
        let Some(&declared) = self.policy.asset_refs.get(ref_name) else {
            return Err(DataSyncError::InvalidConfig(format!(
                "{field} references undeclared operator assetRef '{ref_name}'"
            )));
        };
        if declared != expected {
            return Err(DataSyncError::InvalidConfig(format!(
                "{field} requires a {}-backed assetRef, but '{ref_name}' is {}-backed",
                expected.as_str(),
                declared.as_str()
            )));
        }
        let cap_dir = self.cap_dir.as_ref().ok_or_else(|| {
            DataSyncError::InvalidConfig(format!(
                "{field} requires an available operator asset root, but none is mounted"
            ))
        })?;
        Ok((cap_dir, logical))
    }

    /// Read a ConfigMap-backed UTF-8 file capped at `max_bytes`.
    pub fn read_configmap_string_capped(
        &self,
        raw_path: &str,
        field: &str,
        max_bytes: usize,
    ) -> Result<(String, String), DataSyncError> {
        let (cap_dir, logical) =
            self.resolve_asset_path(raw_path, AssetRefKind::ConfigMap, field, false)?;
        let content = cap_dir
            .read_to_string_capped(&logical, PathPolicy::operator_strict(), max_bytes)
            .map_err(|err| DataSyncError::InvalidConfig(format!("{field}: {err}")))?;
        Ok((logical, content))
    }

    /// Read a ConfigMap-backed binary file capped at `max_bytes`.
    pub fn read_configmap_bytes_capped(
        &self,
        raw_path: &str,
        field: &str,
        max_bytes: usize,
    ) -> Result<(String, Vec<u8>), DataSyncError> {
        let (cap_dir, logical) =
            self.resolve_asset_path(raw_path, AssetRefKind::ConfigMap, field, false)?;
        let bytes = cap_dir
            .read_bytes_capped(&logical, PathPolicy::operator_strict(), max_bytes)
            .map_err(|err| match err {
                CapFsError::TooLarge { max_bytes, .. } => DataSyncError::BundleTooLarge {
                    path: logical.clone(),
                    size_bytes: (max_bytes as u64).saturating_add(1),
                    max_bytes: max_bytes as u64,
                },
                other => DataSyncError::InvalidConfig(format!("{field}: {other}")),
            })?;
        Ok((logical, bytes))
    }

    /// Read a Secret-backed file into a zeroizing buffer capped at `max_bytes`.
    pub fn read_secret_zeroizing_capped(
        &self,
        raw_path: &str,
        field: &str,
        max_bytes: usize,
    ) -> Result<(String, Zeroizing<Vec<u8>>), DataSyncError> {
        let (cap_dir, logical) =
            self.resolve_asset_path(raw_path, AssetRefKind::Secret, field, false)?;
        let bytes = cap_dir
            .read_zeroizing_capped(&logical, PathPolicy::operator_strict(), max_bytes)
            .map_err(|err| DataSyncError::InvalidConfig(format!("{field}: {err}")))?;
        Ok((logical, bytes))
    }

    /// Build a capability-backed [`SecretFileSource`] restricted strictly to `allowed_paths`.
    pub fn capability_secret_source(
        &self,
        allowed_paths: BTreeSet<String>,
    ) -> Result<SecretFileSource, DataSyncError> {
        let cap_dir = self.cap_dir.as_ref().ok_or_else(|| {
            DataSyncError::InvalidConfig(
                "capability SecretFileSource requires a mounted operator asset root".to_string(),
            )
        })?;
        Ok(SecretFileSource::capability(cap_dir.clone(), allowed_paths))
    }
}

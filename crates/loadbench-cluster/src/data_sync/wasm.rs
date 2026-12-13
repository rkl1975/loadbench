//! Content-addressed WASM hook module bundling and `StreamWasmBundle` chunking.

use std::collections::{BTreeMap, BTreeSet};
use std::fmt;
use std::sync::Arc;

use loadbench_core::config::{HooksConfig, RhaiScriptSource, Spec};
use ring::digest::SHA256;

use super::{DataSyncError, prepare_worker_spec};
use crate::pb;

/// Maximum size of one WASM hook module distributed through `StreamWasmBundle` (4 MiB).
pub const MAX_WASM_BUNDLE_MODULE_BYTES: usize = 4 * 1024 * 1024;
/// Chunk size used when streaming WASM modules to workers.
pub const WASM_BUNDLE_CHUNK_BYTES: usize = 256 * 1024;
/// Prefix of a content-addressed worker-spec `wasm_path` (`sha256:<64 lowercase hex>`).
pub const WASM_CONTENT_REF_PREFIX: &str = "sha256:";

/// Content-addressed WASM hook modules for a run (`sha256 hex -> bytes`).
///
/// Built on the coordinator by [`prepare_worker_spec_with_wasm`], served to workers by
/// `StreamWasmBundle`, and held per run on workers (cleared by `WorkerRuntimeState::reset`).
#[derive(Clone, Default, PartialEq, Eq)]
pub struct WasmBundle {
    modules: BTreeMap<String, Arc<[u8]>>,
}

impl fmt::Debug for WasmBundle {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        // Never print module bytes.
        f.debug_struct("WasmBundle")
            .field("modules", &self.modules.keys().collect::<Vec<_>>())
            .finish()
    }
}

impl WasmBundle {
    /// Insert `bytes` after enforcing [`MAX_WASM_BUNDLE_MODULE_BYTES`]; returns the sha256 hex.
    ///
    /// # Errors
    /// [`DataSyncError::InvalidConfig`] when the module exceeds the cap.
    pub fn insert(&mut self, bytes: &[u8]) -> Result<String, DataSyncError> {
        if bytes.len() > MAX_WASM_BUNDLE_MODULE_BYTES {
            return Err(DataSyncError::InvalidConfig(format!(
                "wasm hook module is {} bytes, exceeding the {MAX_WASM_BUNDLE_MODULE_BYTES} byte cluster bundle limit",
                bytes.len()
            )));
        }
        let hash = wasm_sha256_hex(bytes);
        self.modules
            .entry(hash.clone())
            .or_insert_with(|| Arc::from(bytes));
        Ok(hash)
    }

    /// Insert bytes that must hash to `expected` (worker side).
    ///
    /// # Errors
    /// [`DataSyncError::InvalidConfig`] on size-cap violation or hash mismatch.
    pub fn insert_verified(&mut self, expected: &str, bytes: &[u8]) -> Result<(), DataSyncError> {
        if bytes.len() > MAX_WASM_BUNDLE_MODULE_BYTES {
            return Err(DataSyncError::InvalidConfig(format!(
                "wasm bundle module is {} bytes, exceeding the {MAX_WASM_BUNDLE_MODULE_BYTES} byte limit",
                bytes.len()
            )));
        }
        let actual = wasm_sha256_hex(bytes);
        if !crate::constant_time_eq(actual.as_bytes(), expected.as_bytes()) {
            return Err(DataSyncError::InvalidConfig(format!(
                "wasm bundle module hash mismatch (expected sha256 {expected})"
            )));
        }
        self.modules.insert(actual, Arc::from(bytes));
        Ok(())
    }

    /// Module bytes by sha256 hex.
    #[must_use]
    pub fn get(&self, sha256: &str) -> Option<Arc<[u8]>> {
        self.modules.get(sha256).cloned()
    }

    /// Number of modules.
    #[must_use]
    pub fn len(&self) -> usize {
        self.modules.len()
    }

    /// `true` when no modules are held.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.modules.is_empty()
    }

    /// Remove every module, returning how many were held.
    pub fn clear(&mut self) -> usize {
        let n = self.modules.len();
        self.modules.clear();
        n
    }

    /// Runner pre-load map keyed by the worker-spec `wasm_path` (`sha256:<hex>`).
    #[must_use]
    pub fn to_preloaded_modules(&self) -> BTreeMap<String, Arc<[u8]>> {
        self.modules
            .iter()
            .map(|(h, b)| (format!("{WASM_CONTENT_REF_PREFIX}{h}"), Arc::clone(b)))
            .collect()
    }

    /// Split one module into `StreamWasmBundle` chunks.
    #[must_use]
    pub fn to_chunks(&self, run_id: &str, sha256: &str) -> Option<Vec<pb::WasmBundleChunk>> {
        let bytes = self.modules.get(sha256)?;
        let total_bytes = bytes.len() as u64;
        let parts: Vec<&[u8]> = if bytes.is_empty() {
            vec![&[][..]]
        } else {
            bytes.chunks(WASM_BUNDLE_CHUNK_BYTES).collect()
        };
        let total_chunks = parts.len() as u64;
        Some(
            parts
                .into_iter()
                .enumerate()
                .map(|(i, data)| pb::WasmBundleChunk {
                    run_id: run_id.to_string(),
                    sha256: sha256.to_string(),
                    chunk_index: i as u64,
                    total_chunks,
                    total_bytes,
                    data: data.to_vec(),
                    is_last: i as u64 + 1 == total_chunks,
                })
                .collect(),
        )
    }
}

/// Lowercase hex SHA-256 of `bytes`.
#[must_use]
pub fn wasm_sha256_hex(bytes: &[u8]) -> String {
    let digest = ring::digest::digest(&SHA256, bytes);
    digest.as_ref().iter().map(|b| format!("{b:02x}")).collect()
}

/// Parse a worker-spec `wasm_path` of the form `sha256:<64 lowercase hex>`.
#[must_use]
pub fn parse_wasm_content_ref(path: &str) -> Option<&str> {
    let hex = path.strip_prefix(WASM_CONTENT_REF_PREFIX)?;
    (hex.len() == 64
        && hex
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b)))
    .then_some(hex)
}

fn content_address_wasm_source(
    src: &mut RhaiScriptSource,
    bundle: &mut WasmBundle,
) -> Result<(), DataSyncError> {
    let Some(path) = src.wasm_path.clone() else {
        return Ok(());
    };
    if path.trim().is_empty() {
        return Err(DataSyncError::InvalidConfig(
            "wasm hook path must not be empty".to_string(),
        ));
    }
    let meta = std::fs::metadata(&path)?;
    if meta.len() > MAX_WASM_BUNDLE_MODULE_BYTES as u64 {
        return Err(DataSyncError::InvalidConfig(format!(
            "wasm hook module '{path}' exceeds the {MAX_WASM_BUNDLE_MODULE_BYTES} byte cluster bundle limit"
        )));
    }
    let bytes = std::fs::read(&path)?;
    let hash = bundle.insert(&bytes)?;
    src.wasm_path = Some(format!("{WASM_CONTENT_REF_PREFIX}{hash}"));
    Ok(())
}

fn content_address_hooks(
    hooks: &mut HooksConfig,
    bundle: &mut WasmBundle,
) -> Result<(), DataSyncError> {
    for src in [&mut hooks.before_request, &mut hooks.after_response]
        .into_iter()
        .flatten()
    {
        content_address_wasm_source(src, bundle)?;
    }
    Ok(())
}

/// [`prepare_worker_spec`] plus WASM distribution (M9 #155): every `hooks.*.wasm_path` is read
/// on the coordinator (<= [`MAX_WASM_BUNDLE_MODULE_BYTES`]), stored in the returned
/// [`WasmBundle`], and rewritten to `sha256:<hex>` so workers fetch module bytes by content
/// hash through `StreamWasmBundle` instead of opening paths. Register the bundle with
/// `CoordinatorState::register_wasm_bundle` before broadcasting the run.
///
/// # Errors
/// [`DataSyncError`] for unreadable / oversized modules or Rhai inlining failures.
pub fn prepare_worker_spec_with_wasm(spec: &Spec) -> Result<(Spec, WasmBundle), DataSyncError> {
    let mut worker_spec = prepare_worker_spec(spec)?;
    let mut bundle = WasmBundle::default();
    if let Some(hooks) = &mut worker_spec.hooks {
        content_address_hooks(hooks, &mut bundle)?;
    }
    for scenario in &mut worker_spec.scenarios {
        for step in &mut scenario.steps {
            if let Some(hooks) = &mut step.hooks {
                content_address_hooks(hooks, &mut bundle)?;
            }
        }
    }
    Ok((worker_spec, bundle))
}

/// Every content-addressed (`sha256:<hex>`) WASM hook hash referenced by a worker spec.
///
/// # Errors
/// [`DataSyncError::InvalidConfig`] when a worker spec still carries a plain `wasm_path`
/// (workers never read module paths).
pub fn worker_spec_wasm_hashes(spec: &Spec) -> Result<BTreeSet<String>, DataSyncError> {
    let mut out = BTreeSet::new();
    for (path, hooks) in loadbench_core::config::spec_hooks_blocks(spec) {
        for (field, src) in hooks.sources() {
            if let Some(wasm_path) = &src.wasm_path {
                let Some(hash) = parse_wasm_content_ref(wasm_path) else {
                    return Err(DataSyncError::InvalidConfig(format!(
                        "{path}/{field}/wasm_path must be a content-addressed 'sha256:<hex>' reference on workers"
                    )));
                };
                out.insert(hash.to_string());
            }
        }
    }
    Ok(out)
}

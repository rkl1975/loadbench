use std::sync::Arc;

use loadbench_core::config::{FeederConfig, FeederMode, Spec};
use loadbench_core::feeders::{Feeder, FeederOptions, FeederShardPlan, ObjectStoreAuthOptions};
use loadbench_core::safety::{Redactor, SsrfPolicy};
use ring::digest::{SHA256, digest};

use super::plan_proto::mode_name;
use super::secrets::taint_all_feeder_credentials;
use crate::data_sync::DataSyncError;

/// Coordinator-loaded row index of one shardable feeder.
#[derive(Debug, Clone)]
pub struct FeederShardSource {
    /// Feeder name (key under `feeders:`).
    pub feeder_name: String,
    /// Distribution mode (`unique` | `per_vu` | `zipf`).
    pub mode: FeederMode,
    /// Global row start offsets.
    pub offsets: Arc<[u64]>,
    /// Data object length in bytes.
    pub file_len: u64,
}

/// Deterministic per-run base seed for `zipf` shards: the first 8 bytes of `sha256(run_id)`.
#[must_use]
pub fn feeder_base_seed(run_id: &str) -> u64 {
    let d = digest(&SHA256, run_id.as_bytes());
    let mut b = [0u8; 8];
    b.copy_from_slice(&d.as_ref()[..8]);
    u64::from_be_bytes(b)
}

/// Load the row index of every shardable feeder of `spec` (mode `unique` / `per_vu` / `zipf`).
///
/// Remote (`s3://`, `gs://`, `az://`, `http(s)://`) feeders need the `object-store` feature and
/// a `<uri>.idx` sidecar, fetched with the feeder's own `object_store` credentials through
/// `ssrf_policy`. Local feeders are indexed from the file; local formats that cannot be indexed
/// (e.g. compressed streams) are skipped and opened in full by every worker.
///
/// # Errors
/// [`DataSyncError::InvalidConfig`] naming the feeder when a `unique` / `per_vu` feeder cannot
/// be indexed (missing or invalid `.idx`, fetch failure, unreadable local file), when any sharded
/// remote feeder is used without the `object-store` feature (`M4`), or when a `zipf` `.idx`
/// probe fails with a non-404 error (401/403/5xx/TLS/SSRF/decode) (`L2`). `zipf` feeders fall
/// back to full-range sampling on every worker with a warning only when the `.idx` sidecar is
/// absent (HTTP 404).
pub async fn load_feeder_shard_sources(
    spec: &Spec,
    ssrf_policy: &SsrfPolicy,
    redactor: &Redactor,
    auth: &ObjectStoreAuthOptions,
) -> Result<Vec<FeederShardSource>, DataSyncError> {
    load_feeder_shard_sources_inner(spec, ssrf_policy, redactor, auth, false).await
}

/// Like [`load_feeder_shard_sources`], skipping non-remote feeders so strict operator mode
/// never accesses the local filesystem during remote `.idx` probing (ADR-0022).
pub async fn load_remote_feeder_shard_sources(
    spec: &Spec,
    ssrf_policy: &SsrfPolicy,
    redactor: &Redactor,
    auth: &ObjectStoreAuthOptions,
) -> Result<Vec<FeederShardSource>, DataSyncError> {
    load_feeder_shard_sources_inner(spec, ssrf_policy, redactor, auth, true).await
}

async fn load_feeder_shard_sources_inner(
    spec: &Spec,
    ssrf_policy: &SsrfPolicy,
    redactor: &Redactor,
    auth: &ObjectStoreAuthOptions,
    remote_only: bool,
) -> Result<Vec<FeederShardSource>, DataSyncError> {
    // M5: taint credentials (inline + credentials_file) across ALL feeder modes before any
    // remote index probe can emit an error.
    taint_all_feeder_credentials(spec, &auth.secret_files, redactor);

    let mut out = Vec::new();
    for (name, cfg) in &spec.feeders {
        if !FeederShardPlan::is_sharded_mode(cfg.mode) {
            continue;
        }
        if remote_only && !loadbench_core::feeders::is_remote_uri(&cfg.path) {
            continue;
        }
        #[cfg(not(feature = "object-store"))]
        if loadbench_core::feeders::is_remote_uri(&cfg.path) || cfg.object_store.is_some() {
            return Err(DataSyncError::InvalidConfig(format!(
                "feeder '{name}' ({} mode) requires the 'object-store' (`object_store`) Cargo feature for remote object-store URIs",
                mode_name(cfg.mode)
            )));
        }
        match load_index(name, cfg, ssrf_policy, redactor, auth).await {
            Ok(Some((offsets, file_len))) => out.push(FeederShardSource {
                feeder_name: name.clone(),
                mode: cfg.mode,
                offsets: offsets.into(),
                file_len,
            }),
            Ok(None) => {}
            Err(ProbeError::NotFound(reason)) => {
                let reason = redactor.scrub_str(&reason);
                if cfg.mode == FeederMode::Zipf {
                    eprintln!(
                        "warning: zipf feeder '{name}' could not be indexed for sharding ({reason}); every worker samples the full range"
                    );
                    continue;
                }
                return Err(DataSyncError::InvalidConfig(format!(
                    "feeder '{name}' ({} mode) cannot be sharded across workers: {reason}",
                    mode_name(cfg.mode)
                )));
            }
            Err(ProbeError::Fatal(reason)) => {
                let reason = redactor.scrub_str(&reason);
                return Err(DataSyncError::InvalidConfig(format!(
                    "feeder '{name}' ({} mode) cannot be sharded across workers: {reason}",
                    mode_name(cfg.mode)
                )));
            }
        }
    }
    Ok(out)
}

enum ProbeError {
    #[cfg_attr(not(feature = "object-store"), allow(dead_code))]
    NotFound(String),
    Fatal(String),
}

/// `Ok(None)`: not indexable by design (stream-only local format). `Err`: indexing failed.
async fn load_index(
    name: &str,
    cfg: &FeederConfig,
    ssrf_policy: &SsrfPolicy,
    redactor: &Redactor,
    auth: &ObjectStoreAuthOptions,
) -> Result<Option<(Vec<u64>, u64)>, ProbeError> {
    #[cfg(feature = "object-store")]
    if loadbench_core::feeders::is_remote_uri(&cfg.path) {
        use loadbench_core::feeders::object_store::{
            HttpRangeStore, SidecarIndex, default_remote_sidecar_uri,
        };
        let auth = ObjectStoreAuthOptions {
            redactor: Some(redactor.clone()),
            ..auth.clone()
        };
        let store = HttpRangeStore::with_object_store(
            &cfg.path,
            ssrf_policy.clone(),
            cfg.object_store.as_ref(),
            &auth,
        )
        .map_err(|e| ProbeError::Fatal(format!("object store setup failed: {e}")))?;
        let sidecar = default_remote_sidecar_uri(&cfg.path);
        let idx_store = store
            .sibling(&sidecar)
            .map_err(|e| ProbeError::Fatal(format!("invalid .idx sidecar URI: {e}")))?;
        let raw = match idx_store.get_all_if_found().await {
            Ok(Some(bytes)) => bytes,
            Ok(None) => {
                return Err(ProbeError::NotFound(format!(
                    ".idx sidecar '{sidecar}' returned HTTP 404"
                )));
            }
            Err(e) => {
                return Err(ProbeError::Fatal(format!(".idx sidecar fetch failed: {e}")));
            }
        };
        let index = SidecarIndex::decode(&raw, std::path::Path::new(&sidecar))
            .map_err(|e| ProbeError::Fatal(format!("invalid .idx sidecar: {e}")))?;
        return Ok(Some((index.offsets, index.file_len)));
    }
    #[cfg(not(feature = "object-store"))]
    let _ = (ssrf_policy, redactor, auth);
    if cfg.path.contains("://") {
        return Err(ProbeError::Fatal(
            "remote feeders need a coordinator built with the object-store feature".to_string(),
        ));
    }
    let file_len = std::fs::metadata(&cfg.path)
        .map_err(|e| ProbeError::Fatal(format!("local feeder file unreadable: {e}")))?
        .len();
    let mut index_cfg = cfg.clone();
    index_cfg.mode = FeederMode::PerVu;
    let feeder = Feeder::open_with_options(name, index_cfg, FeederOptions::default())
        .await
        .map_err(|e| ProbeError::Fatal(format!("local feeder index failed: {e}")))?;
    Ok(feeder.row_offsets().map(|o| (o.to_vec(), file_len)))
}

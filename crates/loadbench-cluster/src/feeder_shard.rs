//! Cluster feeder sharding and feeder credential distribution (M9 #151 phase 2).
//!
//! The coordinator loads the row-offset index of every indexed `unique` / `per_vu` / `zipf`
//! feeder once (the `<uri>.idx` sidecar for object-store feeders, or the startup offset index of
//! a local file), plans one [`FeederShard`] per worker with [`FeederShardPlan`], and ships each
//! worker its slice inside `StartRunCommand.feeder_shards`. `shared` / `random` feeders and
//! feeders without an index keep today's behaviour (opened in full by every worker).
//!
//! Feeder `object_store.credentials` values never travel inside `spec_yaml`: the coordinator
//! strips them ([`strip_feeder_object_store_secrets`]) and sends them as
//! `StartRunCommand.feeder_secrets` [`pb::SecretEntry`] values; the worker re-injects them
//! ([`inject_feeder_object_store_secrets`]) and taints them in its `Redactor` before opening
//! feeders.

use std::collections::{BTreeMap, HashMap};
use std::sync::Arc;

use loadbench_core::config::{FeederConfig, FeederMode, ObjectStoreCredentials, Spec};
use loadbench_core::engine::secret_files::SecretFileSource;
use loadbench_core::feeders::{
    Feeder, FeederOptions, FeederShard, FeederShardPlan, ObjectStoreAuthOptions,
};
use loadbench_core::safety::{Redactor, SsrfPolicy};
use ring::digest::{SHA256, digest};

use crate::coordinator::WorkerSlice;
use crate::data_sync::DataSyncError;
use crate::pb;

/// Prefix of every `StartRunCommand.feeder_secrets` entry name.
pub const FEEDER_SECRET_PREFIX: &str = "feeders/";

const FEEDER_SECRET_INFIX: &str = "/object_store/credentials/";

/// Suffix of the entry carrying a feeder's `object_store.credentials_file` contents.
const FEEDER_CREDENTIALS_FILE_SUFFIX: &str = "/object_store/credentials_file";

/// Synthetic `credentials_file` value a worker spec carries instead of the coordinator path;
/// it only resolves inside the worker's pre-loaded feeder secret file source.
#[must_use]
pub fn feeder_credentials_file_key(feeder: &str) -> String {
    format!("loadbench-feeder-secret://{feeder}/credentials_file")
}

/// `feeders/<feeder>/object_store/credentials/<key>`: the name of one stripped credential.
#[must_use]
pub fn feeder_secret_name(feeder: &str, key: &str) -> String {
    format!("{FEEDER_SECRET_PREFIX}{feeder}{FEEDER_SECRET_INFIX}{key}")
}

fn credential_slot<'a>(
    creds: &'a mut ObjectStoreCredentials,
    key: &str,
) -> Option<&'a mut Option<String>> {
    match key {
        "access_key_id" => Some(&mut creds.access_key_id),
        "secret_access_key" => Some(&mut creds.secret_access_key),
        "session_token" => Some(&mut creds.session_token),
        "access_token" => Some(&mut creds.access_token),
        "account_key" => Some(&mut creds.account_key),
        "sas_token" => Some(&mut creds.sas_token),
        _ => None,
    }
}

/// Remove every resolved feeder `object_store.credentials` secret value
/// ([`OBJECT_STORE_SECRET_CREDENTIAL_KEYS`](loadbench_core::config::OBJECT_STORE_SECRET_CREDENTIAL_KEYS))
/// from `spec`, returning them as `is_secret` entries for `StartRunCommand.feeder_secrets`.
#[must_use]
pub fn strip_feeder_object_store_secrets(spec: &mut Spec) -> Vec<pb::SecretEntry> {
    let mut out = Vec::new();
    for (name, feeder) in &mut spec.feeders {
        let Some(creds) = feeder
            .object_store
            .as_mut()
            .and_then(|o| o.credentials.as_mut())
        else {
            continue;
        };
        for key in loadbench_core::config::OBJECT_STORE_SECRET_CREDENTIAL_KEYS {
            let Some(slot) = credential_slot(creds, key) else {
                continue;
            };
            if let Some(value) = slot.take() {
                out.push(pb::SecretEntry {
                    name: feeder_secret_name(name, key),
                    value,
                    is_secret: true,
                });
            }
        }
    }
    out
}

/// Coordinator side (S3-6): read every feeder `object_store.credentials_file` through
/// `secret_files`, replace the path in `spec` with [`feeder_credentials_file_key`], and return
/// the contents as `is_secret` entries for `StartRunCommand.feeder_secrets`, so workers never
/// read their own filesystem and the contents are tainted on every worker.
///
/// # Errors
/// [`DataSyncError::InvalidConfig`] naming the feeder when the file cannot be read or is not
/// UTF-8. Messages never contain file contents.
pub fn strip_feeder_credentials_files(
    spec: &mut Spec,
    secret_files: &loadbench_core::engine::secret_files::SecretFileSource,
) -> Result<Vec<pb::SecretEntry>, DataSyncError> {
    let mut out = Vec::new();
    for (name, feeder) in &mut spec.feeders {
        let Some(os) = feeder.object_store.as_mut() else {
            continue;
        };
        let Some(path) = os.credentials_file.as_deref() else {
            continue;
        };
        let bytes = secret_files.read(path).map_err(|e| {
            DataSyncError::InvalidConfig(format!(
                "feeder '{name}' object_store.credentials_file could not be read by the coordinator: {e}"
            ))
        })?;
        let value = std::str::from_utf8(&bytes)
            .map_err(|_| {
                DataSyncError::InvalidConfig(format!(
                    "feeder '{name}' object_store.credentials_file is not UTF-8"
                ))
            })?
            .to_string();
        os.credentials_file = Some(feeder_credentials_file_key(name));
        out.push(pb::SecretEntry {
            name: format!("{FEEDER_SECRET_PREFIX}{name}{FEEDER_CREDENTIALS_FILE_SUFFIX}"),
            value,
            is_secret: true,
        });
    }
    Ok(out)
}

/// Worker side: re-inject `StartRunCommand.feeder_secrets` into `spec` and taint every value in
/// `redactor` (so later errors / logs never echo them).
///
/// Returns the pre-loaded `credentials_file` contents keyed by [`feeder_credentials_file_key`],
/// for a feeder-only `SecretFileSource::preloaded` (S3-6).
///
/// # Errors
/// [`DataSyncError::InvalidConfig`] for a malformed entry name, an unknown feeder, a feeder
/// without an `object_store` block, or an unknown credential key. Messages never contain values.
pub fn inject_feeder_object_store_secrets(
    spec: &mut Spec,
    entries: &[pb::SecretEntry],
    redactor: &Redactor,
) -> Result<BTreeMap<String, Vec<u8>>, DataSyncError> {
    for entry in entries {
        if !entry.value.is_empty() {
            redactor.add_global_secret(&entry.value);
        }
    }
    let mut files = BTreeMap::new();
    for entry in entries {
        if let Some(feeder) = entry
            .name
            .strip_prefix(FEEDER_SECRET_PREFIX)
            .and_then(|rest| rest.strip_suffix(FEEDER_CREDENTIALS_FILE_SUFFIX))
        {
            let os = spec
                .feeders
                .get_mut(feeder)
                .and_then(|f| f.object_store.as_mut())
                .ok_or_else(|| {
                    DataSyncError::InvalidConfig(format!(
                        "feeder secret targets feeder '{feeder}' without an object_store block"
                    ))
                })?;
            let key = feeder_credentials_file_key(feeder);
            os.credentials_file = Some(key.clone());
            files.insert(key, entry.value.clone().into_bytes());
            continue;
        }
        let (feeder, key) = entry
            .name
            .strip_prefix(FEEDER_SECRET_PREFIX)
            .and_then(|rest| rest.rsplit_once(FEEDER_SECRET_INFIX))
            .ok_or_else(|| {
                DataSyncError::InvalidConfig(format!(
                    "malformed feeder secret name '{}'",
                    entry.name
                ))
            })?;
        let creds = spec
            .feeders
            .get_mut(feeder)
            .and_then(|f| f.object_store.as_mut())
            .ok_or_else(|| {
                DataSyncError::InvalidConfig(format!(
                    "feeder secret targets feeder '{feeder}' without an object_store block"
                ))
            })?
            .credentials
            .get_or_insert_with(ObjectStoreCredentials::default);
        let slot = credential_slot(creds, key).ok_or_else(|| {
            DataSyncError::InvalidConfig(format!(
                "feeder secret for '{feeder}' names unknown credential key '{key}'"
            ))
        })?;
        *slot = Some(entry.value.clone());
    }
    Ok(files)
}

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

/// Preload every feeder `object_store.credentials_file` from `secret_files` into an atomic
/// in-memory [`SecretFileSource::preloaded`] snapshot (`M5`).
///
/// # Errors
/// [`DataSyncError::InvalidConfig`] naming the feeder if a `credentials_file` cannot be read
/// or is not valid UTF-8.
pub fn preload_feeder_credentials_files(
    spec: &Spec,
    secret_files: &SecretFileSource,
) -> Result<SecretFileSource, DataSyncError> {
    let mut preloaded = BTreeMap::new();
    for (name, cfg) in &spec.feeders {
        let Some(path) = cfg
            .object_store
            .as_ref()
            .and_then(|o| o.credentials_file.as_deref())
        else {
            continue;
        };
        if preloaded.contains_key(path) {
            continue;
        }
        let bytes = secret_files.read(path).map_err(|e| {
            DataSyncError::InvalidConfig(format!(
                "feeder '{name}' object_store.credentials_file could not be read by the coordinator: {e}"
            ))
        })?;
        if std::str::from_utf8(&bytes).is_err() {
            return Err(DataSyncError::InvalidConfig(format!(
                "feeder '{name}' object_store.credentials_file is not UTF-8"
            )));
        }
        preloaded.insert(path.to_string(), bytes.to_vec());
    }
    Ok(SecretFileSource::preloaded(preloaded))
}

/// Register inline `object_store.credentials` and `object_store.credentials_file` contents
/// for every feeder in `spec` (all modes) with `redactor` (`M5`).
pub fn taint_all_feeder_credentials(
    spec: &Spec,
    secret_files: &SecretFileSource,
    redactor: &Redactor,
) {
    for cfg in spec.feeders.values() {
        taint_feeder_credentials(cfg, secret_files, redactor);
    }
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
    // M5: taint credentials (inline + credentials_file) across ALL feeder modes before any
    // remote index probe can emit an error.
    taint_all_feeder_credentials(spec, &auth.secret_files, redactor);

    let mut out = Vec::new();
    for (name, cfg) in &spec.feeders {
        if !FeederShardPlan::is_sharded_mode(cfg.mode) {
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

fn taint_feeder_credentials(
    cfg: &FeederConfig,
    secret_files: &SecretFileSource,
    redactor: &Redactor,
) {
    let Some(os) = cfg.object_store.as_ref() else {
        return;
    };
    if let Some(creds) = os.credentials.as_ref() {
        for value in [
            &creds.access_key_id,
            &creds.secret_access_key,
            &creds.session_token,
            &creds.access_token,
            &creds.account_key,
            &creds.sas_token,
        ]
        .into_iter()
        .flatten()
        {
            if !value.is_empty() {
                redactor.add_global_secret(value);
            }
        }
    }
    if let Some(path) = os.credentials_file.as_deref()
        && let Ok(bytes) = secret_files.read(path)
        && let Ok(text) = std::str::from_utf8(&bytes)
        && !text.is_empty()
    {
        redactor.add_global_secret(text);
    }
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

/// Plan every source across `slices` (workers ordered by `worker_id`, like
/// [`assign_global_vu_offsets`](crate::data_sync::assign_global_vu_offsets)) and return each
/// worker's `StartRunCommand.feeder_shards`.
///
/// For `per_vu` feeders, uses `slice.vus.max(slice.max_in_flight)` so constant-VU phases
/// (`vus > 0`), arrival-rate phases (`vus == 0, max_in_flight > 0`), and mixed-phase specs
/// (`max_in_flight > vus`) all receive enough disjoint slots (`H7`).
///
/// # Errors
/// [`DataSyncError::InvalidConfig`] when a plan cannot be built (e.g. more than
/// [`MAX_SHARD_WORKERS`](loadbench_core::feeders::shard::MAX_SHARD_WORKERS) workers, or
/// a `per_vu` feeder with `0` total VUs and `0` total `max_in_flight`).
pub fn plan_feeder_shards(
    sources: &[FeederShardSource],
    slices: &[WorkerSlice],
    base_seed: u64,
) -> Result<HashMap<String, Vec<pb::FeederShardMsg>>, DataSyncError> {
    let mut out: HashMap<String, Vec<pb::FeederShardMsg>> = HashMap::new();
    if sources.is_empty() || slices.is_empty() {
        return Ok(out);
    }
    let mut ordered: Vec<&WorkerSlice> = slices.iter().collect();
    ordered.sort_by(|a, b| a.worker_id.cmp(&b.worker_id));
    let mut vu_split = Vec::with_capacity(ordered.len());
    let mut total_slots = 0u64;
    for slice in &ordered {
        let slots = slice.vus.max(slice.max_in_flight.unwrap_or(0));
        let end = total_slots.saturating_add(slots);
        vu_split.push((total_slots, end));
        total_slots = end;
    }
    let workers = u32::try_from(ordered.len()).map_err(|_| {
        DataSyncError::InvalidConfig("too many workers for feeder sharding".to_string())
    })?;
    for source in sources {
        if source.mode == FeederMode::PerVu && total_slots == 0 {
            return Err(DataSyncError::InvalidConfig(
                "per_vu feeder requires non-zero worker vus or max_in_flight".to_string(),
            ));
        }
        let plan = FeederShardPlan::plan_offsets(
            &source.offsets,
            source.file_len,
            source.mode,
            workers,
            total_slots,
            &vu_split,
            base_seed,
        )
        .map_err(|e| {
            DataSyncError::InvalidConfig(format!(
                "feeder '{}' shard plan failed: {e}",
                source.feeder_name
            ))
        })?;
        for (slice, shard) in ordered.iter().zip(&plan.shards) {
            out.entry(slice.worker_id.clone())
                .or_default()
                .push(shard_to_msg(&source.feeder_name, shard));
        }
    }
    Ok(out)
}

fn mode_name(mode: FeederMode) -> &'static str {
    match mode {
        FeederMode::Shared => "shared",
        FeederMode::Unique => "unique",
        FeederMode::PerVu => "per_vu",
        FeederMode::Random => "random",
        FeederMode::Zipf => "zipf",
    }
}

/// Encode one [`FeederShard`] for the wire.
#[must_use]
pub fn shard_to_msg(feeder_name: &str, shard: &FeederShard) -> pb::FeederShardMsg {
    pb::FeederShardMsg {
        feeder_name: feeder_name.to_string(),
        worker_index: shard.worker_index,
        worker_count: shard.worker_count,
        mode: mode_name(shard.mode).to_string(),
        row_start: shard.row_start,
        row_end: shard.row_end,
        byte_start: shard.byte_start,
        byte_end: shard.byte_end,
        total_rows: shard.total_rows,
        file_len: shard.file_len,
        vu_start: shard.vu_start,
        seed: shard.seed,
    }
}

/// Decode wire shards into the runner's per-feeder map.
///
/// # Errors
/// [`DataSyncError::InvalidConfig`] for an unknown / non-sharded mode, inconsistent bounds, or
/// a duplicate feeder name. Row alignment against the worker's own index is checked again when
/// the feeder is opened.
pub fn shards_from_msgs(
    msgs: &[pb::FeederShardMsg],
) -> Result<BTreeMap<String, FeederShard>, DataSyncError> {
    let mut out = BTreeMap::new();
    for m in msgs {
        let mode = match m.mode.as_str() {
            "unique" => FeederMode::Unique,
            "per_vu" => FeederMode::PerVu,
            "zipf" => FeederMode::Zipf,
            other => {
                return Err(DataSyncError::InvalidConfig(format!(
                    "feeder '{}' shard has unsupported mode '{other}'",
                    m.feeder_name
                )));
            }
        };
        if m.worker_count == 0
            || m.worker_index >= m.worker_count
            || m.row_start > m.row_end
            || m.row_end > m.total_rows
            || m.byte_start > m.byte_end
            || m.byte_end > m.file_len
        {
            return Err(DataSyncError::InvalidConfig(format!(
                "feeder '{}' shard has inconsistent bounds",
                m.feeder_name
            )));
        }
        let shard = FeederShard {
            worker_index: m.worker_index,
            worker_count: m.worker_count,
            mode,
            row_start: m.row_start,
            row_end: m.row_end,
            byte_start: m.byte_start,
            byte_end: m.byte_end,
            total_rows: m.total_rows,
            file_len: m.file_len,
            vu_start: m.vu_start,
            seed: m.seed,
        };
        if out.insert(m.feeder_name.clone(), shard).is_some() {
            return Err(DataSyncError::InvalidConfig(format!(
                "duplicate shard for feeder '{}'",
                m.feeder_name
            )));
        }
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn slice(id: &str, vus: u64) -> WorkerSlice {
        WorkerSlice {
            worker_id: id.to_string(),
            rate_per_sec: 0,
            vus,
            max_in_flight: None,
            max_rps: None,
            connections: None,
        }
    }

    #[test]
    fn plan_orders_workers_by_id_and_round_trips() {
        let offsets: Arc<[u64]> = (0..10u64).map(|i| i * 10).collect::<Vec<_>>().into();
        let sources = vec![FeederShardSource {
            feeder_name: "users".into(),
            mode: FeederMode::Unique,
            offsets,
            file_len: 100,
        }];
        let slices = vec![slice("w-c", 1), slice("w-a", 1), slice("w-b", 1)];
        let plans = plan_feeder_shards(&sources, &slices, 7).unwrap();
        let a = shards_from_msgs(&plans["w-a"]).unwrap()["users"];
        let b = shards_from_msgs(&plans["w-b"]).unwrap()["users"];
        let c = shards_from_msgs(&plans["w-c"]).unwrap()["users"];
        assert_eq!((a.worker_index, a.row_start, a.row_end), (0, 0, 4));
        assert_eq!((b.worker_index, b.row_start, b.row_end), (1, 4, 7));
        assert_eq!((c.worker_index, c.row_start, c.row_end), (2, 7, 10));
        assert_eq!((a.byte_start, a.byte_end), (0, 40));
        assert_eq!((c.byte_start, c.byte_end), (70, 100));
    }

    #[test]
    fn per_vu_plan_uses_sorted_vu_split() {
        let offsets: Arc<[u64]> = (0..6u64).map(|i| i * 2).collect::<Vec<_>>().into();
        let sources = vec![FeederShardSource {
            feeder_name: "f".into(),
            mode: FeederMode::PerVu,
            offsets,
            file_len: 12,
        }];
        let slices = vec![slice("b", 4), slice("a", 2)];
        let plans = plan_feeder_shards(&sources, &slices, 0).unwrap();
        let a = shards_from_msgs(&plans["a"]).unwrap()["f"];
        let b = shards_from_msgs(&plans["b"]).unwrap()["f"];
        assert_eq!((a.vu_start, a.row_start, a.row_end), (0, 0, 2));
        assert_eq!((b.vu_start, b.row_start, b.row_end), (2, 2, 6));
    }

    #[test]
    fn shards_from_msgs_rejects_bad_input() {
        let ok = pb::FeederShardMsg {
            feeder_name: "f".into(),
            worker_index: 0,
            worker_count: 1,
            mode: "unique".into(),
            row_start: 0,
            row_end: 1,
            byte_start: 0,
            byte_end: 4,
            total_rows: 1,
            file_len: 4,
            vu_start: 0,
            seed: 1,
        };
        assert!(shards_from_msgs(std::slice::from_ref(&ok)).is_ok());
        let mut bad = ok.clone();
        bad.mode = "shared".into();
        assert!(shards_from_msgs(&[bad]).is_err());
        let mut bad = ok.clone();
        bad.worker_index = 1;
        assert!(shards_from_msgs(&[bad]).is_err());
        let mut bad = ok.clone();
        bad.byte_end = 5;
        assert!(shards_from_msgs(&[bad]).is_err());
        assert!(shards_from_msgs(&[ok.clone(), ok]).is_err());
    }

    #[test]
    fn credentials_file_travels_as_secret_entry_and_is_preloaded_on_worker() {
        use loadbench_core::config::FeederObjectStoreConfig;
        use loadbench_core::engine::secret_files::SecretFileSource;
        const CONTENTS: &str = r#"{"type":"service_account","private_key":"test-key-not-real"}"#;
        let mut spec: Spec = serde_json::from_value(serde_json::json!({
            "version": "1",
            "kind": "http",
            "target": "http://127.0.0.1:1",
            "phases": [{"name": "p", "executor": "constant-vus", "vus": 1, "duration": "1s"}],
            "scenarios": [{"name": "s", "steps": [{"name": "a", "get": "/"}]}],
        }))
        .unwrap();
        spec.feeders.insert(
            "users".into(),
            FeederConfig {
                path: "gs://bkt/users.csv".into(),
                mode: FeederMode::Shared,
                on_exhausted: loadbench_core::config::OnExhausted::Stop,
                sensitive_columns: Vec::new(),
                object_store: Some({
                    let mut os = FeederObjectStoreConfig::default();
                    os.credentials_file = Some("/coord/secret/sa.json".into());
                    os
                }),
            },
        );
        let coord_files = SecretFileSource::preloaded(BTreeMap::from([(
            "/coord/secret/sa.json".to_string(),
            CONTENTS.as_bytes().to_vec(),
        )]));
        let entries = strip_feeder_credentials_files(&mut spec, &coord_files).unwrap();
        assert_eq!(entries.len(), 1);
        assert_eq!(
            entries[0].name,
            "feeders/users/object_store/credentials_file"
        );
        assert!(entries[0].is_secret);
        assert_eq!(entries[0].value, CONTENTS);
        let wire = serde_json::to_string(&spec).unwrap();
        assert!(!wire.contains("/coord/secret/sa.json"), "{wire}");
        assert!(!wire.contains("test-key-not-real"), "{wire}");

        // Worker: contents become a pre-loaded file under the synthetic key, and are tainted.
        let mut worker_spec: Spec = serde_json::from_str(&wire).unwrap();
        let redactor = Redactor::new();
        let files =
            inject_feeder_object_store_secrets(&mut worker_spec, &entries, &redactor).unwrap();
        let key = feeder_credentials_file_key("users");
        assert_eq!(
            worker_spec.feeders["users"]
                .object_store
                .as_ref()
                .unwrap()
                .credentials_file
                .as_deref(),
            Some(key.as_str())
        );
        let source = SecretFileSource::preloaded(files);
        assert_eq!(&source.read(&key).unwrap()[..], CONTENTS.as_bytes());
        assert!(source.read("/coord/secret/sa.json").is_err());
        assert!(redactor.is_globally_tainted(CONTENTS));

        // Unreadable file -> error naming the feeder, never contents.
        let mut spec2: Spec = serde_json::from_str(&wire).unwrap();
        spec2
            .feeders
            .get_mut("users")
            .unwrap()
            .object_store
            .as_mut()
            .unwrap()
            .credentials_file = Some("/missing.json".into());
        let err = strip_feeder_credentials_files(
            &mut spec2,
            &SecretFileSource::preloaded(BTreeMap::new()),
        )
        .unwrap_err()
        .to_string();
        assert!(err.contains("feeder 'users'"), "{err}");
    }

    #[test]
    fn per_vu_plan_uses_max_in_flight_for_arrival_rate_and_rejects_zero_slots() {
        let offsets: Arc<[u64]> = (0..6u64).map(|i| i * 2).collect::<Vec<_>>().into();
        let sources = vec![FeederShardSource {
            feeder_name: "f".into(),
            mode: FeederMode::PerVu,
            offsets,
            file_len: 12,
        }];
        let arrival_slices = vec![
            WorkerSlice {
                worker_id: "w-b".to_string(),
                rate_per_sec: 10,
                vus: 0,
                max_in_flight: Some(4),
                max_rps: Some(10),
                connections: None,
            },
            WorkerSlice {
                worker_id: "w-a".to_string(),
                rate_per_sec: 10,
                vus: 0,
                max_in_flight: Some(2),
                max_rps: Some(10),
                connections: None,
            },
        ];
        let plans = plan_feeder_shards(&sources, &arrival_slices, 0).unwrap();
        let a = shards_from_msgs(&plans["w-a"]).unwrap()["f"];
        let b = shards_from_msgs(&plans["w-b"]).unwrap()["f"];
        assert_eq!((a.vu_start, a.row_start, a.row_end), (0, 0, 2));
        assert_eq!((b.vu_start, b.row_start, b.row_end), (2, 2, 6));

        let zero_slices = vec![slice("w-a", 0), slice("w-b", 0)];
        let err = plan_feeder_shards(&sources, &zero_slices, 0).unwrap_err();
        assert!(
            err.to_string()
                .contains("per_vu feeder requires non-zero worker vus or max_in_flight"),
            "{err}"
        );

        // Mixed-phase specs (e.g. constant-vus=1 and arrival-rate max_in_flight=3) use max(vus, max_in_flight).
        let mixed_slices = vec![
            WorkerSlice {
                worker_id: "w-a".to_string(),
                rate_per_sec: 10,
                vus: 1,
                max_in_flight: Some(3),
                max_rps: Some(10),
                connections: None,
            },
            WorkerSlice {
                worker_id: "w-b".to_string(),
                rate_per_sec: 10,
                vus: 1,
                max_in_flight: Some(3),
                max_rps: Some(10),
                connections: None,
            },
        ];
        let mixed_plans = plan_feeder_shards(&sources, &mixed_slices, 0).unwrap();
        let ma = shards_from_msgs(&mixed_plans["w-a"]).unwrap()["f"];
        let mb = shards_from_msgs(&mixed_plans["w-b"]).unwrap()["f"];
        assert_eq!((ma.vu_start, ma.row_start, ma.row_end), (0, 0, 3));
        assert_eq!((mb.vu_start, mb.row_start, mb.row_end), (3, 3, 6));
    }

    #[cfg(not(feature = "object-store"))]
    #[tokio::test]
    async fn slim_build_fails_fast_for_remote_zipf_per_vu_and_unique_feeders() {
        for mode in [FeederMode::Zipf, FeederMode::PerVu, FeederMode::Unique] {
            let mut spec: Spec = serde_json::from_value(serde_json::json!({
                "version": "1",
                "kind": "http",
                "target": "http://127.0.0.1:1",
                "phases": [{"name": "p", "executor": "constant-vus", "vus": 1, "duration": "1s"}],
                "scenarios": [{"name": "s", "steps": [{"name": "a", "get": "/"}]}],
            }))
            .unwrap();
            spec.feeders.insert(
                "users".into(),
                FeederConfig {
                    path: "s3://bucket/users.csv".into(),
                    mode,
                    on_exhausted: loadbench_core::config::OnExhausted::Stop,
                    sensitive_columns: Vec::new(),
                    object_store: None,
                },
            );
            let err = load_feeder_shard_sources(
                &spec,
                &SsrfPolicy::default(),
                &Redactor::new(),
                &ObjectStoreAuthOptions::default(),
            )
            .await
            .expect_err("remote sharded feeder must fail fast without object-store feature");
            assert!(
                err.to_string().contains("object-store"),
                "{mode:?}: expected object-store error, got {err}"
            );
        }
    }

    #[test]
    fn base_seed_is_deterministic_per_run() {
        assert_eq!(feeder_base_seed("run-1"), feeder_base_seed("run-1"));
        assert_ne!(feeder_base_seed("run-1"), feeder_base_seed("run-2"));
    }
}

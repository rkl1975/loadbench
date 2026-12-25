use std::collections::{BTreeMap, HashMap};

use loadbench_core::config::FeederMode;
use loadbench_core::feeders::{FeederShard, FeederShardPlan};

use super::probe::FeederShardSource;
use crate::coordinator::WorkerSlice;
use crate::data_sync::DataSyncError;
use crate::pb;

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

pub(super) fn mode_name(mode: FeederMode) -> &'static str {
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

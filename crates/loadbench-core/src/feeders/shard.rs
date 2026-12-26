//! Cluster feeder sharding (ADR-0015, #151 phase 1).
//!
//! The coordinator computes a [`FeederShardPlan`] from a feeder's row-offset index (the `.idx`
//! sidecar for object-store feeders, or the startup offset index of a local file) and hands each
//! worker its [`FeederShard`]. The worker then opens the feeder with
//! [`Feeder::open_shard`](super::Feeder::open_shard), which reads only rows
//! `[row_start, row_end)` — i.e. bytes `[byte_start, byte_end)` — of the data object.
//!
//! Per-mode semantics:
//! - `shared` / `random`: not sharded (the coordinator relay keeps serving them);
//!   [`FeederShardPlan::plan_offsets`] rejects them.
//! - `unique`: the row space is split into contiguous ranges, one per worker. With `n` workers
//!   and `r` rows, the first `r % n` shards get one extra row. Shards may be empty when
//!   `r < n`; such a worker reports exhaustion immediately (per `on_exhausted`).
//! - `per_vu`: each worker owns a global VU slice `[vu_start, vu_end)`; its row range is the
//!   rows those VUs map to (`row = global_vu`, or `global_vu % rows` when wrapping). When the
//!   wrapped rows are not contiguous the shard covers all rows (rows are still fetched lazily,
//!   one Range GET per row actually used).
//! - `zipf`: every worker gets the full row range and a distinct, deterministic seed derived
//!   from the base seed and its worker index.
//!
//! Shards always align to row boundaries: byte bounds are taken from the row offsets, so a row
//! is never split between workers.

mod plan;
mod runtime;

#[cfg(feature = "object-store")]
pub(crate) use plan::check_offsets;
pub use plan::{FeederShard, FeederShardPlan, MAX_SHARD_WORKERS, worker_seed};
pub(crate) use runtime::{ShardPick, ShardRuntime};

#[cfg(test)]
use super::{FeederError, FeederOutcome};
#[cfg(test)]
use crate::config::{FeederMode, OnExhausted};
#[cfg(test)]
use plan::per_vu_rows;

#[cfg(test)]
#[path = "shard_tests.rs"]
mod tests;

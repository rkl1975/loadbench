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

use std::sync::Mutex;
use std::sync::atomic::{AtomicU64, Ordering};

use rand::SeedableRng;
use rand::rngs::StdRng;
use serde::{Deserialize, Serialize};

use super::{FeederError, FeederOutcome, exhausted_outcome, sample_zipf};
use crate::config::{FeederMode, OnExhausted};

/// Maximum number of workers a single [`FeederShardPlan`] may cover.
pub const MAX_SHARD_WORKERS: u32 = 10_000;

/// One worker's slice of a sharded feeder.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct FeederShard {
    /// Zero-based worker index within the plan.
    pub worker_index: u32,
    /// Number of workers in the plan.
    pub worker_count: u32,
    /// Feeder distribution mode the plan was computed for.
    pub mode: FeederMode,
    /// First global row (inclusive) owned by this worker.
    pub row_start: u64,
    /// Last global row (exclusive) owned by this worker.
    pub row_end: u64,
    /// First byte (inclusive) of the data object this worker may read.
    pub byte_start: u64,
    /// Last byte (exclusive) of the data object this worker may read.
    pub byte_end: u64,
    /// Total rows in the full feeder (from the index the plan was built from).
    pub total_rows: u64,
    /// Total data object length in bytes (from the index the plan was built from).
    pub file_len: u64,
    /// Global index of this worker's first VU (`per_vu`; `0` for other modes). The worker
    /// passes worker-local VU ids to `next_row`; the global VU is `vu_start + vu_id`.
    pub vu_start: u64,
    /// RNG seed for this worker (`zipf`; recorded for every mode for reproducibility).
    pub seed: u64,
}

impl FeederShard {
    /// Number of rows in this shard.
    #[must_use]
    pub fn row_count(&self) -> u64 {
        self.row_end.saturating_sub(self.row_start)
    }

    /// `true` when this shard owns no rows.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.row_count() == 0
    }

    /// Check that this shard is consistent with the worker's own row index (the worker must
    /// see the same `.idx` the coordinator planned from) and that its bounds are row-aligned.
    pub fn validate_against(&self, offsets: &[u64], file_len: u64) -> Result<(), FeederError> {
        if !FeederShardPlan::is_sharded_mode(self.mode) {
            return Err(FeederError::InvalidConfig(format!(
                "feeder mode {:?} is not sharded",
                self.mode
            )));
        }
        if self.worker_count == 0
            || self.worker_count > MAX_SHARD_WORKERS
            || self.worker_index >= self.worker_count
        {
            return Err(FeederError::InvalidConfig(format!(
                "invalid feeder shard worker {}/{}",
                self.worker_index, self.worker_count
            )));
        }
        if self.total_rows != offsets.len() as u64 || self.file_len != file_len {
            return Err(FeederError::InvalidConfig(format!(
                "feeder shard was planned for {} rows / {} bytes but the worker index has {} rows / {} bytes",
                self.total_rows,
                self.file_len,
                offsets.len(),
                file_len
            )));
        }
        if self.row_start > self.row_end || self.row_end > self.total_rows {
            return Err(FeederError::InvalidConfig(format!(
                "feeder shard rows [{}, {}) out of bounds for {} rows",
                self.row_start, self.row_end, self.total_rows
            )));
        }
        let (bs, be) = byte_bounds(offsets, file_len, self.row_start, self.row_end);
        if bs != self.byte_start || be != self.byte_end {
            return Err(FeederError::InvalidConfig(format!(
                "feeder shard bytes [{}, {}) are not aligned to rows [{}, {}) (expected [{bs}, {be}))",
                self.byte_start, self.byte_end, self.row_start, self.row_end
            )));
        }
        Ok(())
    }
}

/// Coordinator-side plan splitting one feeder across `worker_count` workers.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FeederShardPlan {
    /// Feeder distribution mode.
    pub mode: FeederMode,
    /// Total rows in the feeder.
    pub total_rows: u64,
    /// Total data object length in bytes.
    pub file_len: u64,
    /// Base seed the per-worker seeds were derived from.
    pub base_seed: u64,
    /// One shard per worker, ordered by `worker_index`.
    pub shards: Vec<FeederShard>,
}

impl FeederShardPlan {
    /// `true` for modes that are sharded across workers (`unique`, `per_vu`, `zipf`);
    /// `shared` and `random` stay on the coordinator relay.
    #[must_use]
    pub fn is_sharded_mode(mode: FeederMode) -> bool {
        matches!(
            mode,
            FeederMode::Unique | FeederMode::PerVu | FeederMode::Zipf
        )
    }

    /// Plan shards from an object-store `.idx` [`SidecarIndex`](super::object_store::SidecarIndex).
    ///
    /// `vu_split` is the per-worker global VU range `[vu_start, vu_end)` (required for
    /// `per_vu`, ignored otherwise).
    #[cfg(feature = "object-store")]
    pub fn plan(
        index: &super::object_store::SidecarIndex,
        mode: FeederMode,
        workers: u32,
        total_vus: u64,
        vu_split: &[(u64, u64)],
        base_seed: u64,
    ) -> Result<Self, FeederError> {
        Self::plan_offsets(
            &index.offsets,
            index.file_len,
            mode,
            workers,
            total_vus,
            vu_split,
            base_seed,
        )
    }

    /// Plan shards from raw row start offsets and the data object length.
    pub fn plan_offsets(
        offsets: &[u64],
        file_len: u64,
        mode: FeederMode,
        workers: u32,
        total_vus: u64,
        vu_split: &[(u64, u64)],
        base_seed: u64,
    ) -> Result<Self, FeederError> {
        if !Self::is_sharded_mode(mode) {
            return Err(FeederError::InvalidConfig(format!(
                "feeder mode {mode:?} is not sharded across workers (served by the coordinator relay)"
            )));
        }
        if workers == 0 {
            return Err(FeederError::InvalidConfig(
                "feeder shard plan requires at least one worker".to_string(),
            ));
        }
        if workers > MAX_SHARD_WORKERS {
            return Err(FeederError::InvalidConfig(format!(
                "feeder shard plan supports at most {MAX_SHARD_WORKERS} workers (got {workers})"
            )));
        }
        validate_offsets(offsets, file_len)?;

        let rows = offsets.len() as u64;
        let ranges: Vec<(u64, u64, u64)> = match mode {
            FeederMode::Unique => {
                let n = u64::from(workers);
                let base = rows / n;
                let extra = rows % n;
                let mut start = 0u64;
                (0..n)
                    .map(|w| {
                        let len = base + u64::from(w < extra);
                        let r = (start, start + len, 0);
                        start += len;
                        r
                    })
                    .collect()
            }
            FeederMode::PerVu => {
                validate_vu_split(vu_split, workers, total_vus)?;
                vu_split
                    .iter()
                    .map(|&(a, b)| {
                        let (rs, re) = per_vu_rows(a, b, rows);
                        (rs, re, a)
                    })
                    .collect()
            }
            FeederMode::Zipf => (0..workers).map(|_| (0, rows, 0)).collect(),
            FeederMode::Shared | FeederMode::Random => unreachable!("checked above"),
        };

        let shards = ranges
            .into_iter()
            .enumerate()
            .map(|(w, (row_start, row_end, vu_start))| {
                let worker_index = w as u32;
                let (byte_start, byte_end) = byte_bounds(offsets, file_len, row_start, row_end);
                FeederShard {
                    worker_index,
                    worker_count: workers,
                    mode,
                    row_start,
                    row_end,
                    byte_start,
                    byte_end,
                    total_rows: rows,
                    file_len,
                    vu_start,
                    seed: worker_seed(base_seed, worker_index),
                }
            })
            .collect();

        Ok(Self {
            mode,
            total_rows: rows,
            file_len,
            base_seed,
            shards,
        })
    }

    /// The shard for `worker_index`, if any.
    #[must_use]
    pub fn shard(&self, worker_index: u32) -> Option<&FeederShard> {
        self.shards.get(worker_index as usize)
    }
}

/// Deterministic per-worker seed: SplitMix64 of `base_seed` offset by the (odd-multiplied)
/// worker index, so distinct workers always get distinct seeds for a fixed base seed.
#[must_use]
pub fn worker_seed(base_seed: u64, worker_index: u32) -> u64 {
    splitmix64(
        base_seed.wrapping_add((u64::from(worker_index) + 1).wrapping_mul(0x9E37_79B9_7F4A_7C15)),
    )
}

fn splitmix64(mut z: u64) -> u64 {
    z = z.wrapping_add(0x9E37_79B9_7F4A_7C15);
    z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
    z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
    z ^ (z >> 31)
}

fn validate_offsets(offsets: &[u64], file_len: u64) -> Result<(), FeederError> {
    let mut prev: Option<u64> = None;
    for (i, &off) in offsets.iter().enumerate() {
        if off >= file_len {
            return Err(FeederError::InvalidConfig(format!(
                "feeder index row {i} starts at byte {off}, beyond the object length {file_len}"
            )));
        }
        if let Some(p) = prev
            && off <= p
        {
            return Err(FeederError::InvalidConfig(format!(
                "feeder index offsets are not strictly increasing at row {i}"
            )));
        }
        prev = Some(off);
    }
    Ok(())
}

fn validate_vu_split(
    vu_split: &[(u64, u64)],
    workers: u32,
    total_vus: u64,
) -> Result<(), FeederError> {
    if total_vus == 0 {
        return Err(FeederError::InvalidConfig(
            "per_vu shard plan requires non-zero total VUs/slots".to_string(),
        ));
    }
    if vu_split.len() != workers as usize {
        return Err(FeederError::InvalidConfig(format!(
            "per_vu shard plan needs one VU range per worker ({} ranges for {workers} workers)",
            vu_split.len()
        )));
    }
    let mut prev_end = 0u64;
    let mut assigned_total = 0u64;
    for (w, &(a, b)) in vu_split.iter().enumerate() {
        if a > b || b > total_vus || a < prev_end {
            return Err(FeederError::InvalidConfig(format!(
                "per_vu VU range [{a}, {b}) for worker {w} is invalid (total VUs {total_vus}; ranges must be ordered and disjoint)"
            )));
        }
        assigned_total += b - a;
        prev_end = b;
    }
    if assigned_total == 0 {
        return Err(FeederError::InvalidConfig(
            "per_vu shard plan requires at least one worker with non-zero VUs/slots".to_string(),
        ));
    }
    Ok(())
}

/// Rows `[start, end)` needed by global VUs `[a, b)` over `rows` rows (wrapping as needed).
fn per_vu_rows(a: u64, b: u64, rows: u64) -> (u64, u64) {
    if a >= b || rows == 0 {
        let p = a.min(rows);
        return (p, p);
    }
    if b <= rows {
        return (a, b);
    }
    if b - a >= rows {
        return (0, rows);
    }
    let s = a % rows;
    let e = (b - 1) % rows;
    if s <= e { (s, e + 1) } else { (0, rows) }
}

/// Row-aligned byte bounds of rows `[row_start, row_end)`.
fn byte_bounds(offsets: &[u64], file_len: u64, row_start: u64, row_end: u64) -> (u64, u64) {
    let at = |r: u64| offsets.get(r as usize).copied().unwrap_or(file_len);
    if row_start >= row_end {
        let p = at(row_start);
        return (p, p);
    }
    (at(row_start), at(row_end))
}

/// Result of choosing the next row inside a shard.
pub(crate) enum ShardPick {
    /// Shard-local row index (global row = `row_start + idx`).
    Local(usize),
    /// Exhaustion outcome.
    Outcome(FeederOutcome),
}

/// Worker-side row selection state for an opened shard.
pub(crate) struct ShardRuntime {
    pub(crate) shard: FeederShard,
    cursor: AtomicU64,
    rng: Mutex<StdRng>,
}

impl ShardRuntime {
    pub(crate) fn new(shard: FeederShard) -> Self {
        Self {
            shard,
            cursor: AtomicU64::new(0),
            rng: Mutex::new(StdRng::seed_from_u64(shard.seed)),
        }
    }

    /// Pick the next shard-local row for worker-local `vu_id`.
    pub(crate) fn pick(
        &self,
        vu_id: usize,
        on_exhausted: OnExhausted,
        zipf_exponent: f64,
        zipf_cdf: Option<&[f64]>,
    ) -> Result<ShardPick, FeederError> {
        self.select(vu_id, on_exhausted, zipf_exponent, zipf_cdf, true)
    }

    /// Like [`Self::pick`] but without consuming anything: the `unique` cursor and the `zipf`
    /// RNG are left untouched (`zipf` previews the most popular row, local index 0).
    pub(crate) fn peek(
        &self,
        vu_id: usize,
        on_exhausted: OnExhausted,
    ) -> Result<ShardPick, FeederError> {
        self.select(vu_id, on_exhausted, 1.0, None, false)
    }

    fn select(
        &self,
        vu_id: usize,
        on_exhausted: OnExhausted,
        zipf_exponent: f64,
        zipf_cdf: Option<&[f64]>,
        advance: bool,
    ) -> Result<ShardPick, FeederError> {
        let s = &self.shard;
        let n = s.row_count();
        match s.mode {
            FeederMode::Unique => {
                if n == 0 {
                    return Ok(ShardPick::Outcome(exhausted_outcome(on_exhausted)));
                }
                let i = if advance {
                    self.cursor.fetch_add(1, Ordering::Relaxed)
                } else {
                    self.cursor.load(Ordering::Relaxed)
                };
                if i < n {
                    return Ok(ShardPick::Local(i as usize));
                }
                Ok(match on_exhausted {
                    OnExhausted::Wrap => ShardPick::Local((i % n) as usize),
                    OnExhausted::Stop => ShardPick::Outcome(FeederOutcome::ExhaustedStop),
                    OnExhausted::Error => ShardPick::Outcome(FeederOutcome::ExhaustedError),
                })
            }
            FeederMode::PerVu => {
                // An empty shard (e.g. a worker with zero VUs) has no row for any VU: report
                // exhaustion instead of an out-of-shard error.
                if s.total_rows == 0 || n == 0 {
                    return Ok(ShardPick::Outcome(exhausted_outcome(on_exhausted)));
                }
                let g = s.vu_start.saturating_add(vu_id as u64);
                let row = if g < s.total_rows {
                    g
                } else {
                    match on_exhausted {
                        OnExhausted::Wrap => g % s.total_rows,
                        OnExhausted::Stop => {
                            return Ok(ShardPick::Outcome(FeederOutcome::ExhaustedStop));
                        }
                        OnExhausted::Error => {
                            return Ok(ShardPick::Outcome(FeederOutcome::ExhaustedError));
                        }
                    }
                };
                if row < s.row_start || row >= s.row_end {
                    return Err(FeederError::InvalidConfig(format!(
                        "per_vu VU {g} maps to row {row}, outside this worker's shard [{}, {})",
                        s.row_start, s.row_end
                    )));
                }
                Ok(ShardPick::Local((row - s.row_start) as usize))
            }
            FeederMode::Zipf => {
                if n == 0 {
                    return Ok(ShardPick::Outcome(exhausted_outcome(on_exhausted)));
                }
                if !advance {
                    return Ok(ShardPick::Local(0));
                }
                let mut rng = self
                    .rng
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner);
                Ok(ShardPick::Local(sample_zipf(
                    n as usize,
                    zipf_exponent,
                    zipf_cdf,
                    &mut *rng,
                )))
            }
            FeederMode::Shared | FeederMode::Random => Err(FeederError::InvalidConfig(format!(
                "feeder mode {:?} is not sharded",
                s.mode
            ))),
        }
    }
}

#[cfg(test)]
#[path = "shard_tests.rs"]
mod tests;

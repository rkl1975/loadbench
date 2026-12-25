//! Worker-side row selection state for an opened feeder shard.

use std::sync::Mutex;
use std::sync::atomic::{AtomicU64, Ordering};

use rand::SeedableRng;
use rand::rngs::StdRng;

use crate::config::{FeederMode, OnExhausted};
use crate::feeders::{FeederError, FeederOutcome, exhausted_outcome, sample_zipf};

use super::plan::FeederShard;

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

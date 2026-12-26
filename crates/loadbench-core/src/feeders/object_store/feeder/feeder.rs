//! Indexed remote object-store feeder and remote feeder/shard openers.

use std::path::PathBuf;
use std::sync::Arc;

use rand::RngExt;

use super::cache::HotRowCache;
#[cfg(test)]
use super::cache::HotRowCacheStats;
use super::stream::open_remote_stream;
use crate::config::{FeederConfig, FeederMode, OnExhausted};
use crate::feeders::object_store::range_store::HttpRangeStore;
use crate::feeders::object_store::sidecar::{
    SidecarIndex, build_remote_sidecar_index_with_store, load_remote_sidecar,
    validate_remote_format,
};
use crate::feeders::shard::{FeederShard, ShardPick, ShardRuntime};
use crate::feeders::{
    Feeder, FeederBackend, FeederError, FeederFormat, FeederOptions, FeederOutcome, FeederRow,
    MAX_EXACT_ZIPF_CDF, build_feeder_row, build_zipf_cdf, exhausted_outcome, parse_csv_row_bytes,
    parse_jsonl_line_bytes, sample_zipf,
};

const DEFAULT_CHUNK_SIZE: usize = 64 * 1024;
const DEFAULT_CACHE_CAPACITY: usize = 4096;

/// Indexed remote object-store feeder backed by a `.idx` sidecar and bounded [`HotRowCache`].
pub struct ObjectStoreIndexedFeeder {
    path: PathBuf,
    store: HttpRangeStore,
    index: SidecarIndex,
    mode: FeederMode,
    on_exhausted: OnExhausted,
    sensitive_columns: Vec<String>,
    zipf_cdf: Option<Vec<f64>>,
    zipf_exponent: f64,
    cache: HotRowCache,
    /// Global row index of `index.offsets[0]` (non-zero only for shards).
    row_base: u64,
    /// Exclusive end byte of the readable window (`file_len`, or the shard's `byte_end`).
    end_byte: u64,
    /// Worker shard state when opened via [`Feeder::open_shard`].
    shard: Option<ShardRuntime>,
    /// Read-ahead window (bytes) for sequential `unique` shards.
    readahead_bytes: u64,
}

impl ObjectStoreIndexedFeeder {
    /// The worker shard this feeder was opened with, if any.
    pub fn shard(&self) -> Option<&FeederShard> {
        self.shard.as_ref().map(|s| &s.shard)
    }

    /// Return the row byte offsets from the loaded `.idx` sidecar.
    pub fn offsets(&self) -> &[u64] {
        &self.index.offsets
    }

    /// Return bounded hot-row cache statistics.
    #[cfg(test)]
    pub(crate) fn cache_stats(&self) -> HotRowCacheStats {
        self.cache.stats()
    }

    /// Preview the row [`Self::next_row`] would return without advancing a shard's `unique`
    /// cursor or `zipf` RNG (unsharded indexed modes keep no cursor).
    pub async fn peek_row(&self, vu_id: usize) -> Result<FeederOutcome, FeederError> {
        match &self.shard {
            Some(shard) => match shard.peek(vu_id, self.on_exhausted)? {
                ShardPick::Local(idx) => Ok(FeederOutcome::Row(self.fetch_row(idx).await?)),
                ShardPick::Outcome(outcome) => Ok(outcome),
            },
            None => self.next_row(vu_id).await,
        }
    }

    /// Fetch the next row for `vu_id`, serving from [`HotRowCache`] on hit or issuing a
    /// single HTTP Range GET on miss.
    pub async fn next_row(&self, vu_id: usize) -> Result<FeederOutcome, FeederError> {
        if let Some(shard) = &self.shard {
            return match shard.pick(
                vu_id,
                self.on_exhausted,
                self.zipf_exponent,
                self.zipf_cdf.as_deref(),
            )? {
                ShardPick::Local(idx) => Ok(FeederOutcome::Row(self.fetch_row(idx).await?)),
                ShardPick::Outcome(outcome) => Ok(outcome),
            };
        }
        if self.index.offsets.is_empty() {
            return Ok(exhausted_outcome(self.on_exhausted));
        }

        let idx = match self.mode {
            FeederMode::PerVu => {
                if vu_id < self.index.offsets.len() {
                    vu_id
                } else {
                    match self.on_exhausted {
                        OnExhausted::Wrap => vu_id % self.index.offsets.len(),
                        OnExhausted::Stop => return Ok(FeederOutcome::ExhaustedStop),
                        OnExhausted::Error => return Ok(FeederOutcome::ExhaustedError),
                    }
                }
            }
            FeederMode::Random => {
                let mut rng = rand::rng();
                rng.random_range(0..self.index.offsets.len())
            }
            FeederMode::Zipf => {
                let mut rng = rand::rng();
                sample_zipf(
                    self.index.offsets.len(),
                    self.zipf_exponent,
                    self.zipf_cdf.as_deref(),
                    &mut rng,
                )
            }
            FeederMode::Shared | FeederMode::Unique => unreachable!(),
        };

        Ok(FeederOutcome::Row(self.fetch_row(idx).await?))
    }

    /// End byte (exclusive) of local row `idx`.
    fn row_end_byte(&self, idx: usize) -> u64 {
        self.index
            .offsets
            .get(idx + 1)
            .copied()
            .unwrap_or(self.end_byte)
    }

    /// Fetch local row `idx` (cache first). Sequential `unique` shards read ahead whole rows
    /// up to `readahead_bytes`, never past the shard's `byte_end`.
    async fn fetch_row(&self, idx: usize) -> Result<FeederRow, FeederError> {
        if let Some(cached) = self.cache.get(idx as u64) {
            return Ok(cached);
        }

        let n = self.index.offsets.len();
        let start = self.index.offsets[idx];
        let mut last = idx + 1;
        if self
            .shard
            .as_ref()
            .is_some_and(|s| s.shard.mode == FeederMode::Unique)
        {
            let max_rows = (self.cache.stats().capacity / 4).max(1);
            while last < n
                && last - idx < max_rows
                && self
                    .row_end_byte(last)
                    .checked_sub(start)
                    .is_some_and(|len| len <= self.readahead_bytes)
            {
                last += 1;
            }
        }
        let end = self.row_end_byte(last - 1);
        if start >= end || end > self.end_byte {
            return Err(FeederError::InvalidIndex {
                path: self.path.clone(),
                detail: format!(
                    "row {} byte range [{start}, {end}) is outside the readable window",
                    self.row_base + idx as u64
                ),
            });
        }
        let bytes = self.store.get_range(start, end).await?;

        let mut wanted = None;
        for k in idx..last {
            let a_u64 = self.index.offsets[k].checked_sub(start).ok_or_else(|| {
                FeederError::InvalidIndex {
                    path: self.path.clone(),
                    detail: format!("row {} offset underflow", self.row_base + k as u64),
                }
            })?;
            let b_u64 = self.row_end_byte(k).checked_sub(start).ok_or_else(|| {
                FeederError::InvalidIndex {
                    path: self.path.clone(),
                    detail: format!("row {} end offset underflow", self.row_base + k as u64),
                }
            })?;
            let a = usize::try_from(a_u64)
                .unwrap_or(usize::MAX)
                .min(bytes.len());
            let b = usize::try_from(b_u64)
                .unwrap_or(usize::MAX)
                .min(bytes.len());
            if a > b {
                return Err(FeederError::InvalidIndex {
                    path: self.path.clone(),
                    detail: format!("row {} inverted byte bounds", self.row_base + k as u64),
                });
            }
            let slice = &bytes[a..b];
            let global = self.row_base + k as u64;
            let values = match self.index.format {
                FeederFormat::Csv => parse_csv_row_bytes(&self.path, &self.index.headers, slice)?,
                FeederFormat::Jsonl => {
                    let line = slice.split(|&b| b == b'\n').next().unwrap_or(slice);
                    parse_jsonl_line_bytes(&self.path, global as usize + 1, line)?
                }
            };
            let row = build_feeder_row(global, values, &self.sensitive_columns);
            self.cache.insert(k as u64, row.clone());
            if k == idx {
                wanted = Some(row);
            }
        }
        wanted.ok_or_else(|| FeederError::InvalidIndex {
            path: self.path.clone(),
            detail: "row fetch produced no row".to_string(),
        })
    }
}

/// Open a remote `object_store` [`Feeder`] using SSRF-pinned HTTP Range GETs.
pub(crate) async fn open_remote_feeder(
    name: String,
    config: FeederConfig,
    options: FeederOptions,
) -> Result<Feeder, FeederError> {
    let format = validate_remote_format(&config.path, options.format)?;
    let ssrf_policy = options.ssrf_policy.clone().unwrap_or_default();
    let store = HttpRangeStore::with_object_store(
        &config.path,
        ssrf_policy,
        config.object_store.as_ref(),
        &options.object_store_auth,
    )?;
    let chunk_size = if options.range_chunk_size == 0 {
        DEFAULT_CHUNK_SIZE
    } else {
        options.range_chunk_size
    };

    match config.mode {
        FeederMode::Shared | FeederMode::Unique => {
            open_remote_stream(
                name,
                config,
                format,
                store,
                options.channel_capacity,
                chunk_size,
            )
            .await
        }
        FeederMode::PerVu | FeederMode::Random | FeederMode::Zipf => {
            open_remote_indexed(
                name,
                config,
                format,
                store,
                options.idx_path,
                chunk_size,
                options.hot_row_cache_capacity,
                options.zipf_exponent,
            )
            .await
        }
    }
}

#[allow(clippy::too_many_arguments)]
async fn open_remote_indexed(
    name: String,
    config: FeederConfig,
    format: FeederFormat,
    store: HttpRangeStore,
    idx_path: Option<PathBuf>,
    chunk_size: usize,
    cache_capacity: usize,
    zipf_exponent: f64,
) -> Result<Feeder, FeederError> {
    let path_buf = PathBuf::from(&config.path);
    // Probe `<uri>.idx` (or the explicit idx_path); if absent, build via streaming Range GETs.
    let index = match load_remote_sidecar(&config.path, &store, idx_path).await? {
        Some(index) => index,
        None => build_remote_sidecar_index_with_store(&store, Some(format), chunk_size).await?,
    };

    let zipf_cdf = if config.mode == FeederMode::Zipf && index.offsets.len() <= MAX_EXACT_ZIPF_CDF {
        Some(build_zipf_cdf(index.offsets.len(), zipf_exponent))
    } else {
        None
    };

    let headers = index.headers.clone();
    let file_len = index.file_len;
    let cap = if cache_capacity == 0 {
        DEFAULT_CACHE_CAPACITY
    } else {
        cache_capacity
    };

    let indexed = ObjectStoreIndexedFeeder {
        path: path_buf,
        store,
        index,
        mode: config.mode,
        on_exhausted: config.on_exhausted,
        sensitive_columns: config.sensitive_columns.clone(),
        zipf_cdf,
        zipf_exponent,
        cache: HotRowCache::new(cap),
        row_base: 0,
        end_byte: file_len,
        shard: None,
        readahead_bytes: chunk_size as u64,
    };

    Ok(Feeder {
        name,
        config,
        format,
        headers,
        backend: FeederBackend::ObjectStoreIndexed(Arc::new(indexed)),
    })
}

/// Open one worker's [`FeederShard`] of a remote indexed feeder. Requires a `.idx` sidecar
/// (never scans the whole object) and only issues Range GETs inside
/// `[shard.byte_start, shard.byte_end)`.
pub(crate) async fn open_remote_shard(
    name: String,
    config: FeederConfig,
    shard: FeederShard,
    options: FeederOptions,
) -> Result<Feeder, FeederError> {
    let format = validate_remote_format(&config.path, options.format)?;
    let ssrf_policy = options.ssrf_policy.clone().unwrap_or_default();
    let store = HttpRangeStore::with_object_store(
        &config.path,
        ssrf_policy,
        config.object_store.as_ref(),
        &options.object_store_auth,
    )?;
    let chunk_size = if options.range_chunk_size == 0 {
        DEFAULT_CHUNK_SIZE
    } else {
        options.range_chunk_size
    };
    let mut index = load_remote_sidecar(&config.path, &store, options.idx_path.clone())
        .await?
        .ok_or_else(|| {
            FeederError::InvalidConfig(format!(
                "sharded feeder '{name}' requires a .idx sidecar (idx_path or '<uri>.idx')"
            ))
        })?;
    if index.format != format {
        return Err(FeederError::InvalidIndex {
            path: PathBuf::from(&config.path),
            detail: "sidecar format does not match the feeder format".to_string(),
        });
    }
    shard.validate_against(&index.offsets, index.file_len)?;
    index.offsets = index.offsets[shard.row_start as usize..shard.row_end as usize].to_vec();

    let rows = index.offsets.len();
    let zipf_cdf = if config.mode == FeederMode::Zipf && rows > 1 && rows <= MAX_EXACT_ZIPF_CDF {
        Some(build_zipf_cdf(rows, options.zipf_exponent))
    } else {
        None
    };
    let cap = if options.hot_row_cache_capacity == 0 {
        DEFAULT_CACHE_CAPACITY
    } else {
        options.hot_row_cache_capacity
    };
    let headers = index.headers.clone();
    let indexed = ObjectStoreIndexedFeeder {
        path: PathBuf::from(&config.path),
        store,
        index,
        mode: config.mode,
        on_exhausted: config.on_exhausted,
        sensitive_columns: config.sensitive_columns.clone(),
        zipf_cdf,
        zipf_exponent: options.zipf_exponent,
        cache: HotRowCache::new(cap),
        row_base: shard.row_start,
        end_byte: shard.byte_end,
        shard: Some(ShardRuntime::new(shard)),
        readahead_bytes: chunk_size as u64,
    };

    Ok(Feeder {
        name,
        config,
        format,
        headers,
        backend: FeederBackend::ObjectStoreIndexed(Arc::new(indexed)),
    })
}

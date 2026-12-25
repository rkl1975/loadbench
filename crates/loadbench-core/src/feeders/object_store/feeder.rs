//! Bounded hot-row LRU cache, indexed remote object-store feeder, and remote feeder openers.

use std::collections::{HashMap, VecDeque};
use std::path::PathBuf;
use std::sync::Arc;
use std::sync::atomic::{AtomicU8, AtomicU64, Ordering};

use rand::RngExt;
use tokio::sync::{Mutex, mpsc};

use super::range_store::HttpRangeStore;
use super::sidecar::{
    SidecarIndex, build_remote_sidecar_index_with_store, load_remote_sidecar,
    parse_csv_header_line, validate_remote_format,
};
use crate::config::{FeederConfig, FeederMode, OnExhausted};
use crate::feeders::shard::{FeederShard, ShardPick, ShardRuntime};
use crate::feeders::{
    Feeder, FeederBackend, FeederError, FeederFormat, FeederOptions, FeederOutcome, FeederRow,
    MAX_EXACT_ZIPF_CDF, STREAM_OPEN, StreamFeeder, build_feeder_row, build_zipf_cdf,
    exhausted_outcome, parse_csv_row_bytes, parse_jsonl_line_bytes, sample_zipf,
};

const DEFAULT_CHUNK_SIZE: usize = 64 * 1024;
const DEFAULT_CACHE_CAPACITY: usize = 4096;

/// Runtime statistics for [`HotRowCache`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct HotRowCacheStats {
    pub hits: u64,
    pub misses: u64,
    pub len: usize,
    pub capacity: usize,
}

struct HotRowCacheInner {
    capacity: usize,
    map: HashMap<u64, FeederRow>,
    lru: VecDeque<u64>,
}

/// Bounded LRU cache for hot rows fetched via HTTP Range GETs (`zipf`, `random`, `per_vu`).
pub struct HotRowCache {
    inner: std::sync::Mutex<HotRowCacheInner>,
    hits: AtomicU64,
    misses: AtomicU64,
}

impl HotRowCache {
    /// Create a new bounded [`HotRowCache`] holding at most `capacity` rows.
    pub fn new(capacity: usize) -> Self {
        Self {
            inner: std::sync::Mutex::new(HotRowCacheInner {
                capacity,
                map: HashMap::with_capacity(capacity.min(1024)),
                lru: VecDeque::with_capacity(capacity.min(1024)),
            }),
            hits: AtomicU64::new(0),
            misses: AtomicU64::new(0),
        }
    }

    /// Look up `row_idx`, promoting it to most-recently-used on hit.
    pub fn get(&self, row_idx: u64) -> Option<FeederRow> {
        let mut guard = self.inner.lock().expect("hot-row cache mutex poisoned");
        if guard.capacity == 0 {
            self.misses.fetch_add(1, Ordering::Relaxed);
            return None;
        }
        if let Some(row) = guard.map.get(&row_idx).cloned() {
            if let Some(pos) = guard.lru.iter().position(|&k| k == row_idx) {
                guard.lru.remove(pos);
                guard.lru.push_back(row_idx);
            }
            self.hits.fetch_add(1, Ordering::Relaxed);
            Some(row)
        } else {
            self.misses.fetch_add(1, Ordering::Relaxed);
            None
        }
    }

    /// Insert `row` for `row_idx`, evicting the least-recently-used entry if at capacity.
    pub fn insert(&self, row_idx: u64, row: FeederRow) {
        let mut guard = self.inner.lock().expect("hot-row cache mutex poisoned");
        if guard.capacity == 0 {
            return;
        }
        if let std::collections::hash_map::Entry::Occupied(mut entry) = guard.map.entry(row_idx) {
            entry.insert(row);
            if let Some(pos) = guard.lru.iter().position(|&k| k == row_idx) {
                guard.lru.remove(pos);
                guard.lru.push_back(row_idx);
            }
            return;
        }
        while guard.map.len() >= guard.capacity {
            if let Some(evict_key) = guard.lru.pop_front() {
                guard.map.remove(&evict_key);
            } else {
                break;
            }
        }
        guard.lru.push_back(row_idx);
        guard.map.insert(row_idx, row);
    }

    /// Return current hit/miss/occupancy statistics.
    pub fn stats(&self) -> HotRowCacheStats {
        let guard = self.inner.lock().expect("hot-row cache mutex poisoned");
        HotRowCacheStats {
            hits: self.hits.load(Ordering::Relaxed),
            misses: self.misses.load(Ordering::Relaxed),
            len: guard.map.len(),
            capacity: guard.capacity,
        }
    }
}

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
                && self.row_end_byte(last) - start <= self.readahead_bytes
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
            let a = usize::try_from(self.index.offsets[k] - start).unwrap_or(usize::MAX);
            let b = usize::try_from(self.row_end_byte(k) - start).unwrap_or(usize::MAX);
            let slice = &bytes[a.min(bytes.len())..b.min(bytes.len())];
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

async fn open_remote_stream(
    name: String,
    config: FeederConfig,
    format: FeederFormat,
    store: HttpRangeStore,
    channel_capacity: usize,
    chunk_size: usize,
) -> Result<Feeder, FeederError> {
    let file_len = store.head_len().await?;
    let path_buf = PathBuf::from(&config.path);

    let (headers, data_start) = if format == FeederFormat::Csv && file_len > 0 {
        let mut cursor = 0u64;
        let mut buf = Vec::new();
        loop {
            let end = (cursor + chunk_size as u64).min(file_len);
            let chunk = store.get_range(cursor, end).await?;
            if chunk.is_empty() {
                break;
            }
            buf.extend_from_slice(&chunk);
            cursor = end;
            if buf.contains(&b'\n') || cursor >= file_len {
                break;
            }
        }
        let nl = buf.iter().position(|&b| b == b'\n');
        let header_end = nl.map_or(buf.len(), |p| p + 1);
        let headers = parse_csv_header_line(&path_buf, &buf[..header_end])?;
        (headers, header_end as u64)
    } else {
        (Vec::new(), 0)
    };

    let (tx, rx) = mpsc::channel(channel_capacity);
    let mode = config.mode;
    let on_exhausted = config.on_exhausted;
    let sensitive_columns = config.sensitive_columns.clone();

    let headers_for_task = headers.clone();
    tokio::spawn(async move {
        stream_remote_range_loop(
            path_buf,
            store,
            format,
            headers_for_task,
            data_start,
            file_len,
            chunk_size,
            mode,
            on_exhausted,
            sensitive_columns,
            tx,
        )
        .await;
    });

    Ok(Feeder {
        name,
        config,
        format,
        headers,
        backend: FeederBackend::Stream(StreamFeeder {
            rx: Arc::new(Mutex::new(rx)),
            exhausted_state: AtomicU8::new(STREAM_OPEN),
            _reader_thread: None,
        }),
    })
}

#[allow(clippy::too_many_arguments)]
async fn stream_remote_range_loop(
    path: PathBuf,
    store: HttpRangeStore,
    format: FeederFormat,
    headers: Vec<String>,
    data_start: u64,
    file_len: u64,
    chunk_size: usize,
    mode: FeederMode,
    on_exhausted: OnExhausted,
    sensitive_columns: Vec<String>,
    tx: mpsc::Sender<Result<FeederOutcome, FeederError>>,
) {
    let should_wrap =
        matches!(mode, FeederMode::Shared) || matches!(on_exhausted, OnExhausted::Wrap);
    let mut row_index: u64 = 0;

    loop {
        let mut cursor = data_start;
        let mut carry: Vec<u8> = Vec::new();
        let mut delivered_in_pass = 0usize;

        while cursor < file_len {
            let end = (cursor + chunk_size as u64).min(file_len);
            let bytes = match store.get_range(cursor, end).await {
                Ok(b) => b,
                Err(err) => {
                    let _ = tx.send(Err(err)).await;
                    return;
                }
            };
            if bytes.is_empty() {
                break;
            }
            carry.extend_from_slice(&bytes);
            cursor = end;

            // Split only at `\n` unless we reached EOF, guaranteeing UTF-8 lines are never split.
            let split_at = if cursor >= file_len {
                carry.len()
            } else if let Some(last_nl) = carry.iter().rposition(|&b| b == b'\n') {
                last_nl + 1
            } else {
                continue;
            };

            let mut pos = 0usize;
            while pos < split_at {
                let line_end = carry[pos..split_at]
                    .iter()
                    .position(|&b| b == b'\n')
                    .map_or(split_at, |rel| pos + rel + 1);
                let line = &carry[pos..line_end];
                pos = line_end;

                if line.iter().all(|b| b.is_ascii_whitespace()) {
                    continue;
                }

                let parsed = match format {
                    FeederFormat::Csv => parse_csv_row_bytes(&path, &headers, line),
                    FeederFormat::Jsonl => {
                        parse_jsonl_line_bytes(&path, row_index as usize + 1, line)
                    }
                };
                match parsed {
                    Ok(values) => {
                        let row = build_feeder_row(row_index, values, &sensitive_columns);
                        row_index += 1;
                        delivered_in_pass += 1;
                        if tx.send(Ok(FeederOutcome::Row(row))).await.is_err() {
                            return;
                        }
                    }
                    Err(err) => {
                        let _ = tx.send(Err(err)).await;
                        return;
                    }
                }
            }
            carry.drain(..split_at);
        }

        if !should_wrap || delivered_in_pass == 0 {
            let _ = tx.send(Ok(exhausted_outcome(on_exhausted))).await;
            return;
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

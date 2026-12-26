//! `Feeder` dispatcher and backend openers for local and remote feeders.

use std::fs::File;
use std::path::PathBuf;
use std::sync::Arc;
use std::sync::atomic::AtomicU8;

use tokio::sync::{Mutex, mpsc};

use crate::config::{FeederConfig, FeederMode};
use crate::feeders::idx::{
    IndexedFeeder, build_indexed_feeder, build_indexed_feeder_from_bytes, index_feeder_bytes,
};
#[cfg(feature = "object-store")]
use crate::feeders::object_store;
use crate::feeders::shard::{FeederShard, FeederShardPlan};

use super::bytes::InMemoryStreamFeeder;
use super::stream::{STREAM_OPEN, StreamFeeder, read_initial_headers, run_stream_reader};
use super::types::{
    FeederError, FeederFormat, FeederOptions, FeederOutcome, PreloadedFeederBytes, is_remote_uri,
};

#[cfg(not(feature = "object-store"))]
fn reject_remote_or_object_store(config: &FeederConfig) -> Result<(), FeederError> {
    if is_remote_uri(&config.path) || config.object_store.is_some() {
        return Err(FeederError::InvalidConfig(
            "remote object-store feeders require the 'object-store' (`object_store`) Cargo feature; rebuild with '--features object-store' or '--all-features'".to_string(),
        ));
    }
    Ok(())
}

/// Safe, `memmap2`-free test-data feeder supporting `shared`, `unique`, `per_vu`, `random`, and `zipf`.
pub struct Feeder {
    pub(in crate::feeders) name: String,
    pub(in crate::feeders) config: FeederConfig,
    pub(in crate::feeders) format: FeederFormat,
    pub(in crate::feeders) headers: Vec<String>,
    pub(in crate::feeders) backend: FeederBackend,
}

pub(in crate::feeders) enum FeederBackend {
    Stream(StreamFeeder),
    InMemoryStream(InMemoryStreamFeeder),
    Indexed(Arc<IndexedFeeder>),
    #[cfg(feature = "object-store")]
    ObjectStoreIndexed(Arc<object_store::ObjectStoreIndexedFeeder>),
}

impl Feeder {
    /// Open a feeder from [`FeederConfig`] with default options.
    pub async fn open(name: impl Into<String>, config: FeederConfig) -> Result<Self, FeederError> {
        Self::open_with_options(name, config, FeederOptions::default()).await
    }

    /// Open a feeder from a pre-opened [`std::fs::File`] with explicit [`FeederOptions`].
    pub async fn open_std_file_with_options(
        name: impl Into<String>,
        config: FeederConfig,
        file: File,
        options: FeederOptions,
    ) -> Result<Self, FeederError> {
        let name = name.into();
        if options.channel_capacity == 0 {
            return Err(FeederError::InvalidConfig(
                "channel_capacity must be greater than 0".to_string(),
            ));
        }
        if !options.zipf_exponent.is_finite() || options.zipf_exponent <= 0.0 {
            return Err(FeederError::InvalidConfig(
                "zipf_exponent must be a finite number > 0".to_string(),
            ));
        }

        #[cfg(feature = "object-store")]
        if is_remote_uri(&config.path) {
            return object_store::open_remote_feeder(name, config, options).await;
        }
        #[cfg(not(feature = "object-store"))]
        reject_remote_or_object_store(&config)?;

        let path = PathBuf::from(&config.path);
        let format = match options.format {
            Some(fmt) => fmt,
            None => FeederFormat::from_path(&path)?,
        };

        match config.mode {
            FeederMode::Shared | FeederMode::Unique => {
                Self::open_stream(
                    name,
                    config,
                    path,
                    format,
                    options.channel_capacity,
                    Some(file),
                )
                .await
            }
            FeederMode::PerVu | FeederMode::Random | FeederMode::Zipf => {
                Self::open_indexed(
                    name,
                    config,
                    path,
                    format,
                    options.zipf_exponent,
                    Some(file),
                )
                .await
            }
        }
    }

    /// Open a feeder with explicit [`FeederOptions`].
    pub async fn open_with_options(
        name: impl Into<String>,
        config: FeederConfig,
        options: FeederOptions,
    ) -> Result<Self, FeederError> {
        let name = name.into();
        if options.channel_capacity == 0 {
            return Err(FeederError::InvalidConfig(
                "channel_capacity must be greater than 0".to_string(),
            ));
        }
        if !options.zipf_exponent.is_finite() || options.zipf_exponent <= 0.0 {
            return Err(FeederError::InvalidConfig(
                "zipf_exponent must be a finite number > 0".to_string(),
            ));
        }

        #[cfg(feature = "object-store")]
        if is_remote_uri(&config.path) {
            return object_store::open_remote_feeder(name, config, options).await;
        }
        #[cfg(not(feature = "object-store"))]
        reject_remote_or_object_store(&config)?;

        let path = PathBuf::from(&config.path);
        let format = match options.format {
            Some(fmt) => fmt,
            None => FeederFormat::from_path(&path)?,
        };

        match config.mode {
            FeederMode::Shared | FeederMode::Unique => {
                Self::open_stream(name, config, path, format, options.channel_capacity, None).await
            }
            FeederMode::PerVu | FeederMode::Random | FeederMode::Zipf => {
                Self::open_indexed(name, config, path, format, options.zipf_exponent, None).await
            }
        }
    }

    async fn open_stream(
        name: String,
        config: FeederConfig,
        path: PathBuf,
        format: FeederFormat,
        channel_capacity: usize,
        preopened: Option<File>,
    ) -> Result<Self, FeederError> {
        let path_clone = path.clone();
        let header_file = match &preopened {
            Some(f) => Some(f.try_clone().map_err(|source| FeederError::Io {
                path: path.clone(),
                source,
            })?),
            None => None,
        };
        let headers = tokio::task::spawn_blocking(move || {
            read_initial_headers(&path_clone, format, header_file)
        })
        .await
        .map_err(|e| FeederError::TaskJoin(e.to_string()))??;

        let (tx, rx) = mpsc::channel(channel_capacity);
        let thread_name = format!("loadbench-feeder-{name}");
        let mode = config.mode;
        let on_exhausted = config.on_exhausted;
        let sensitive_columns = config.sensitive_columns.clone();

        let handle = std::thread::Builder::new()
            .name(thread_name)
            .spawn(move || {
                run_stream_reader(
                    path,
                    format,
                    mode,
                    on_exhausted,
                    sensitive_columns,
                    tx,
                    preopened,
                );
            })
            .map_err(|source| FeederError::Io {
                path: PathBuf::from(&config.path),
                source,
            })?;

        Ok(Self {
            name,
            config,
            format,
            headers,
            backend: FeederBackend::Stream(StreamFeeder {
                rx: Arc::new(Mutex::new(rx)),
                exhausted_state: AtomicU8::new(STREAM_OPEN),
                _reader_thread: Some(handle),
            }),
        })
    }

    async fn open_indexed(
        name: String,
        config: FeederConfig,
        path: PathBuf,
        format: FeederFormat,
        zipf_exponent: f64,
        preopened: Option<File>,
    ) -> Result<Self, FeederError> {
        let mode = config.mode;
        let on_exhausted = config.on_exhausted;
        let sensitive_columns = config.sensitive_columns.clone();

        let indexed = tokio::task::spawn_blocking(move || {
            build_indexed_feeder(
                path,
                format,
                mode,
                on_exhausted,
                sensitive_columns,
                zipf_exponent,
                preopened,
            )
        })
        .await
        .map_err(|e| FeederError::TaskJoin(e.to_string()))??;

        let headers = indexed.headers.clone();
        Ok(Self {
            name,
            config,
            format,
            headers,
            backend: FeederBackend::Indexed(Arc::new(indexed)),
        })
    }

    /// Open one worker's [`FeederShard`] of an indexed feeder (cluster sharding, #151).
    ///
    /// Only rows `[shard.row_start, shard.row_end)` (bytes `[shard.byte_start,
    /// shard.byte_end)`) of the data are ever read. Remote object-store shards require a `.idx`
    /// sidecar (`options.idx_path` or `<uri>.idx`) so the worker never scans the whole
    /// object. The worker's index must match the one the plan was built from
    /// ([`FeederShard::validate_against`]). Rows keep their global `row_index`; `next_row`
    /// takes worker-local VU ids (`per_vu` adds `shard.vu_start`).
    pub async fn open_shard(
        name: impl Into<String>,
        config: FeederConfig,
        shard: FeederShard,
        options: FeederOptions,
    ) -> Result<Self, FeederError> {
        let name = name.into();
        if !options.zipf_exponent.is_finite() || options.zipf_exponent <= 0.0 {
            return Err(FeederError::InvalidConfig(
                "zipf_exponent must be a finite number > 0".to_string(),
            ));
        }
        if config.mode != shard.mode || !FeederShardPlan::is_sharded_mode(shard.mode) {
            return Err(FeederError::InvalidConfig(format!(
                "feeder '{name}' mode {:?} cannot be opened as a {:?} shard",
                config.mode, shard.mode
            )));
        }

        #[cfg(feature = "object-store")]
        if is_remote_uri(&config.path) {
            return object_store::open_remote_shard(name, config, shard, options).await;
        }
        #[cfg(not(feature = "object-store"))]
        reject_remote_or_object_store(&config)?;

        let path = PathBuf::from(&config.path);
        let format = match options.format {
            Some(fmt) => fmt,
            None => FeederFormat::from_path(&path)?,
        };
        let mode = config.mode;
        let on_exhausted = config.on_exhausted;
        let sensitive_columns = config.sensitive_columns.clone();
        let zipf_exponent = options.zipf_exponent;
        let indexed = tokio::task::spawn_blocking(move || {
            let mut indexed = build_indexed_feeder(
                path,
                format,
                mode,
                on_exhausted,
                sensitive_columns,
                zipf_exponent,
                None,
            )?;
            indexed.apply_shard(shard)?;
            Ok::<_, FeederError>(indexed)
        })
        .await
        .map_err(|e| FeederError::TaskJoin(e.to_string()))??;

        let headers = indexed.headers.clone();
        Ok(Self {
            name,
            config,
            format,
            headers,
            backend: FeederBackend::Indexed(Arc::new(indexed)),
        })
    }

    /// Open a local feeder strictly from an immutable in-memory snapshot (ADR-0022).
    ///
    /// Never touches the filesystem or infers format from `config.path`.
    pub async fn open_bytes_with_options(
        name: impl Into<String>,
        config: FeederConfig,
        preloaded: PreloadedFeederBytes,
        options: FeederOptions,
    ) -> Result<Self, FeederError> {
        let name = name.into();
        if options.channel_capacity == 0 {
            return Err(FeederError::InvalidConfig(
                "channel_capacity must be greater than 0".to_string(),
            ));
        }
        if !options.zipf_exponent.is_finite() || options.zipf_exponent <= 0.0 {
            return Err(FeederError::InvalidConfig(
                "zipf_exponent must be a finite number > 0".to_string(),
            ));
        }

        let label = PathBuf::from(preloaded.diagnostic_label);
        let format = preloaded.format;
        let bytes = preloaded.bytes;
        match config.mode {
            FeederMode::Shared | FeederMode::Unique => {
                let label_clone = label.clone();
                let (headers, offsets, bytes) = tokio::task::spawn_blocking(move || {
                    let (headers, offsets) = index_feeder_bytes(&label_clone, format, &bytes)?;
                    Ok::<_, FeederError>((headers, offsets, bytes))
                })
                .await
                .map_err(|e| FeederError::TaskJoin(e.to_string()))??;
                let stream = InMemoryStreamFeeder::new(
                    label,
                    format,
                    config.mode,
                    config.on_exhausted,
                    headers.clone(),
                    config.sensitive_columns.clone(),
                    bytes,
                    offsets,
                );
                Ok(Self {
                    name,
                    config,
                    format,
                    headers,
                    backend: FeederBackend::InMemoryStream(stream),
                })
            }
            FeederMode::PerVu | FeederMode::Random | FeederMode::Zipf => {
                let mode = config.mode;
                let on_exhausted = config.on_exhausted;
                let sensitive_columns = config.sensitive_columns.clone();
                let zipf_exponent = options.zipf_exponent;
                let indexed = tokio::task::spawn_blocking(move || {
                    build_indexed_feeder_from_bytes(
                        label,
                        format,
                        mode,
                        on_exhausted,
                        sensitive_columns,
                        zipf_exponent,
                        bytes,
                    )
                })
                .await
                .map_err(|e| FeederError::TaskJoin(e.to_string()))??;
                let headers = indexed.headers.clone();
                Ok(Self {
                    name,
                    config,
                    format,
                    headers,
                    backend: FeederBackend::Indexed(Arc::new(indexed)),
                })
            }
        }
    }

    /// Open one worker's [`FeederShard`] strictly from an immutable in-memory snapshot (ADR-0022).
    pub async fn open_shard_bytes(
        name: impl Into<String>,
        config: FeederConfig,
        preloaded: PreloadedFeederBytes,
        shard: FeederShard,
        options: FeederOptions,
    ) -> Result<Self, FeederError> {
        let name = name.into();
        if !options.zipf_exponent.is_finite() || options.zipf_exponent <= 0.0 {
            return Err(FeederError::InvalidConfig(
                "zipf_exponent must be a finite number > 0".to_string(),
            ));
        }
        if config.mode != shard.mode || !FeederShardPlan::is_sharded_mode(shard.mode) {
            return Err(FeederError::InvalidConfig(format!(
                "feeder '{name}' mode {:?} cannot be opened as a {:?} shard",
                config.mode, shard.mode
            )));
        }

        let label = PathBuf::from(preloaded.diagnostic_label);
        let format = preloaded.format;
        let bytes = preloaded.bytes;
        let mode = config.mode;
        let on_exhausted = config.on_exhausted;
        let sensitive_columns = config.sensitive_columns.clone();
        let zipf_exponent = options.zipf_exponent;
        let indexed = tokio::task::spawn_blocking(move || {
            let mut indexed = build_indexed_feeder_from_bytes(
                label,
                format,
                mode,
                on_exhausted,
                sensitive_columns,
                zipf_exponent,
                bytes,
            )?;
            indexed.apply_shard(shard)?;
            Ok::<_, FeederError>(indexed)
        })
        .await
        .map_err(|e| FeederError::TaskJoin(e.to_string()))??;

        let headers = indexed.headers.clone();
        Ok(Self {
            name,
            config,
            format,
            headers,
            backend: FeederBackend::Indexed(Arc::new(indexed)),
        })
    }

    /// The worker shard this feeder was opened with, if any.
    pub fn shard(&self) -> Option<&FeederShard> {
        match &self.backend {
            FeederBackend::Stream(_) | FeederBackend::InMemoryStream(_) => None,
            FeederBackend::Indexed(indexed) => indexed.shard.as_ref().map(|s| &s.shard),
            #[cfg(feature = "object-store")]
            FeederBackend::ObjectStoreIndexed(indexed) => indexed.shard(),
        }
    }

    /// Fetch the next row for virtual user `vu_id`.
    pub async fn next_row(&self, vu_id: usize) -> Result<FeederOutcome, FeederError> {
        match &self.backend {
            FeederBackend::Stream(stream) => stream.next_row(self.config.on_exhausted).await,
            FeederBackend::InMemoryStream(stream) => stream.next_row(),
            FeederBackend::Indexed(indexed) => {
                let indexed = Arc::clone(indexed);
                tokio::task::spawn_blocking(move || indexed.next_row(vu_id))
                    .await
                    .map_err(|e| FeederError::TaskJoin(e.to_string()))?
            }
            #[cfg(feature = "object-store")]
            FeederBackend::ObjectStoreIndexed(indexed) => indexed.next_row(vu_id).await,
        }
    }

    /// Preview the row [`Self::next_row`] would return for `vu_id`, without consuming it where
    /// the backend allows: indexed and object-store feeders (including cluster shards) leave the
    /// `unique` cursor and the shard `zipf` RNG untouched (a sharded `zipf` preview returns the
    /// most popular row). Streaming (`shared` / non-indexed `unique`) feeders cannot peek and
    /// consume one row, as before. An empty shard yields an exhaustion outcome, never an error.
    pub async fn peek_row(&self, vu_id: usize) -> Result<FeederOutcome, FeederError> {
        match &self.backend {
            FeederBackend::Stream(stream) => stream.next_row(self.config.on_exhausted).await,
            FeederBackend::InMemoryStream(stream) => stream.next_row(),
            FeederBackend::Indexed(indexed) => {
                let indexed = Arc::clone(indexed);
                tokio::task::spawn_blocking(move || indexed.peek_row(vu_id))
                    .await
                    .map_err(|e| FeederError::TaskJoin(e.to_string()))?
            }
            #[cfg(feature = "object-store")]
            FeederBackend::ObjectStoreIndexed(indexed) => indexed.peek_row(vu_id).await,
        }
    }

    /// Feeder name.
    pub fn name(&self) -> &str {
        &self.name
    }

    /// Configured distribution mode.
    pub fn mode(&self) -> FeederMode {
        self.config.mode
    }

    /// Detected or configured file format.
    pub fn format(&self) -> FeederFormat {
        self.format
    }

    /// Column headers (for CSV) or empty for JSONL.
    pub fn headers(&self) -> &[String] {
        &self.headers
    }

    /// Sensitive column names configured for taint scrubbing.
    pub fn sensitive_columns(&self) -> &[String] {
        &self.config.sensitive_columns
    }

    /// Startup `Vec<u64>` byte-offset index for `per_vu`, `random`, and `zipf` modes.
    pub fn row_offsets(&self) -> Option<&[u64]> {
        match &self.backend {
            FeederBackend::Stream(_) | FeederBackend::InMemoryStream(_) => None,
            FeederBackend::Indexed(indexed) => Some(&indexed.offsets),
            #[cfg(feature = "object-store")]
            FeederBackend::ObjectStoreIndexed(indexed) => Some(indexed.offsets()),
        }
    }

    /// Hot-row cache statistics for indexed remote `object_store` feeders.
    #[cfg(all(test, feature = "object-store"))]
    pub(crate) fn hot_row_cache_stats(&self) -> Option<object_store::HotRowCacheStats> {
        match &self.backend {
            FeederBackend::ObjectStoreIndexed(indexed) => Some(indexed.cache_stats()),
            _ => None,
        }
    }

    /// Total indexed row count for `per_vu`, `random`, and `zipf` modes.
    pub fn row_count(&self) -> Option<usize> {
        self.row_offsets().map(<[u64]>::len)
    }
}

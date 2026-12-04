//! Safe buffered `pread` / reader-thread test-data feeders and pre-compiled templates.
//!
//! Zero `unsafe` `memmap2` is used anywhere in this module:
//! - Sequential modes (`shared`, `unique`) run a dedicated OS reader thread over a buffered
//!   `std::fs::File` feeding a bounded `tokio::sync::mpsc` channel.
//! - Indexed modes (`per_vu`, `random`, `zipf`) build a startup `Vec<u64>` byte-offset index
//!   using a buffered `std::fs::File` and serve rows via `pread` (`FileExt::read_at` on Unix).

#[cfg(feature = "llm")]
pub mod llm_prompt;
#[cfg(feature = "object-store")]
pub mod object_store;
#[cfg(feature = "object-store")]
pub mod object_store_auth;
pub mod shard;
pub mod template;

pub use shard::{FeederShard, FeederShardPlan};
pub use template::{CompiledTemplate, Generator, TemplateContext, TemplateError, TemplateSegment};

use crate::config::{FeederConfig, FeederMode, OnExhausted};
use crate::safety::SsrfPolicy;
use rand::Rng;
use std::collections::BTreeMap;
use std::fs::File;
#[cfg(not(unix))]
use std::io::Read;
use std::io::{BufRead, BufReader, Seek, SeekFrom};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicU8, Ordering};
use thiserror::Error;
use tokio::sync::{Mutex, mpsc};

#[cfg(unix)]
use std::os::unix::fs::FileExt;

const DEFAULT_CHANNEL_CAPACITY: usize = 256;
pub(crate) const MAX_EXACT_ZIPF_CDF: usize = 100_000;
const DEFAULT_RANGE_CHUNK_SIZE: usize = 64 * 1024;
const DEFAULT_HOT_ROW_CACHE_CAPACITY: usize = 4096;

/// Remote URI schemes supported by the `object-store` feeder.
const REMOTE_SCHEMES: &[&str] = &["http://", "https://", "s3://", "gs://", "az://"];

/// Returns `true` if `raw` looks like a supported remote object-store URI.
///
/// Unconditionally compiled (not gated on the `object-store` Cargo feature) so slim builds
/// and sandbox validators classify `http://`, `https://`, `s3://`, `gs://`, and `az://` URIs
/// identically.
#[must_use]
pub fn is_remote_uri(raw: &str) -> bool {
    let lower = raw.trim().to_ascii_lowercase();
    REMOTE_SCHEMES.iter().any(|s| lower.starts_with(s))
}

#[cfg(not(feature = "object-store"))]
fn reject_remote_or_object_store(config: &FeederConfig) -> Result<(), FeederError> {
    if is_remote_uri(&config.path) || config.object_store.is_some() {
        return Err(FeederError::InvalidConfig(
            "remote object-store feeders require the 'object-store' (`object_store`) Cargo feature; rebuild with '--features object-store' or '--all-features'".to_string(),
        ));
    }
    Ok(())
}

/// Supported local feeder file formats.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FeederFormat {
    Csv,
    Jsonl,
}

impl FeederFormat {
    /// Infer the feeder format from a file path extension.
    pub fn from_path(path: &Path) -> Result<Self, FeederError> {
        let ext = path
            .extension()
            .and_then(|e| e.to_str())
            .map(str::to_ascii_lowercase);
        match ext.as_deref() {
            Some("csv") => Ok(Self::Csv),
            Some("jsonl") | Some("ndjson") => Ok(Self::Jsonl),
            _ => Err(FeederError::UnsupportedFormat {
                path: path.to_path_buf(),
            }),
        }
    }
}

/// Errors produced while opening, indexing, or reading a feeder.
#[derive(Debug, Error)]
pub enum FeederError {
    #[error("failed to read feeder '{path}': {source}")]
    Io {
        path: PathBuf,
        #[source]
        source: std::io::Error,
    },
    #[error("failed to parse CSV feeder '{path}': {source}")]
    Csv {
        path: PathBuf,
        #[source]
        source: csv::Error,
    },
    #[error("failed to parse JSONL feeder '{path}' at line {line}: {source}")]
    Json {
        path: PathBuf,
        line: usize,
        #[source]
        source: serde_json::Error,
    },
    #[error("unsupported feeder format for '{path}' (expected .csv, .jsonl, or .ndjson)")]
    UnsupportedFormat { path: PathBuf },
    #[error("compressed remote object '{path}' (.gz/.zst) cannot be split via HTTP Range GETs")]
    UnsupportedCompressedRange { path: PathBuf },
    #[error("invalid feeder header in '{path}': {detail}")]
    InvalidHeader { path: PathBuf, detail: String },
    #[error("invalid feeder row in '{path}': {detail}")]
    InvalidRow { path: PathBuf, detail: String },
    #[error("invalid feeder index '{path}': {detail}")]
    InvalidIndex { path: PathBuf, detail: String },
    #[error("invalid feeder configuration: {0}")]
    InvalidConfig(String),
    #[error("SSRF policy blocked remote feeder: {0}")]
    Ssrf(#[from] crate::safety::SsrfError),
    #[error("remote feeder transport error: {0}")]
    Transport(#[from] crate::transport::TransportError),
    #[error("feeder reader task failed: {0}")]
    TaskJoin(String),
    /// Authenticated object-store failure (credentials, token exchange, signing, or a
    /// transport error on an authenticated store). Messages are scrubbed and never contain
    /// credentials.
    #[error("object-store feeder error: {0}")]
    ObjectStore(String),
}

impl FeederError {
    /// Deterministic CLI exit code for feeder errors (exit `3` for configuration/input/SSRF).
    pub fn exit_code(&self) -> u8 {
        3
    }
}

/// A single row delivered by a feeder, along with extracted sensitive column values
/// ready for registration in an ephemeral taint scrubber.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FeederRow {
    pub row_index: u64,
    pub values: BTreeMap<String, String>,
    pub sensitive_values: Vec<String>,
}

impl FeederRow {
    /// Look up a column value by name.
    pub fn get(&self, column: &str) -> Option<&str> {
        self.values.get(column).map(String::as_str)
    }

    /// Return all non-empty values from `sensitive_columns` for ephemeral taint registration.
    pub fn sensitive_values(&self) -> &[String] {
        &self.sensitive_values
    }
}

/// Result of requesting the next row from a [`Feeder`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum FeederOutcome {
    /// A valid data row was delivered.
    Row(FeederRow),
    /// The feeder is exhausted and configured with `on_exhausted: stop` (exit code `0`).
    ExhaustedStop,
    /// The feeder is exhausted and configured with `on_exhausted: error` (exit code `1`).
    ExhaustedError,
}

impl FeederOutcome {
    /// Returns the deterministic CLI exit code when exhausted (`Some(0)` or `Some(1)`),
    /// or `None` when a row was delivered.
    pub fn exit_code(&self) -> Option<u8> {
        match self {
            Self::Row(_) => None,
            Self::ExhaustedStop => Some(0),
            Self::ExhaustedError => Some(1),
        }
    }
}

/// Optional tuning parameters for opening a [`Feeder`].
#[derive(Debug, Clone)]
pub struct FeederOptions {
    pub format: Option<FeederFormat>,
    pub channel_capacity: usize,
    pub zipf_exponent: f64,
    pub ssrf_policy: Option<SsrfPolicy>,
    pub idx_path: Option<PathBuf>,
    pub range_chunk_size: usize,
    pub hot_row_cache_capacity: usize,
    /// Credential plumbing for feeders with an `object_store` block (secret files, redactor,
    /// DNS, AWS credential endpoints). Ignored for local / anonymous feeders.
    pub object_store_auth: ObjectStoreAuthOptions,
}

/// Context used to authenticate `s3://` / `gs://` / `az://` feeders configured with an
/// `object_store` block.
#[derive(Clone, Default)]
pub struct ObjectStoreAuthOptions {
    /// Source for `object_store.credentials_file` reads (pre-loaded + jailed in MCP mode).
    pub secret_files: crate::engine::secret_files::SecretFileSource,
    /// Redactor that receives every credential / fetched token (a private one is used when
    /// `None`; error messages are always scrubbed).
    pub redactor: Option<crate::safety::Redactor>,
    /// Shared DNS resolver (a fresh caching resolver when `None`).
    pub dns: Option<crate::transport::SharedDnsResolver>,
    /// AWS credential provider options (env lookup, clock, IMDS / STS endpoint overrides).
    /// `redactor` / `dns` inside are filled from the fields above when unset.
    pub aws: crate::transport::AwsCredentialProviderOptions,
    /// Extra PEM CA certificates trusted (alongside `webpki-roots`) for object-store and token
    /// endpoint HTTPS fetches — the runner passes its own `--tls-ca` bundle here so private
    /// endpoints (e.g. MinIO behind an internal CA) verify like the load target does.
    pub custom_ca_pem: Option<Vec<u8>>,
}

impl std::fmt::Debug for ObjectStoreAuthOptions {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ObjectStoreAuthOptions")
            .field("secret_files", &self.secret_files)
            .field("redactor", &self.redactor.as_ref().map(|_| "[REDACTED]"))
            .field("dns", &self.dns.is_some())
            .field("aws", &self.aws)
            .field("custom_ca_pem", &self.custom_ca_pem.is_some())
            .finish()
    }
}

impl Default for FeederOptions {
    fn default() -> Self {
        Self {
            format: None,
            channel_capacity: DEFAULT_CHANNEL_CAPACITY,
            zipf_exponent: 1.0,
            ssrf_policy: None,
            idx_path: None,
            range_chunk_size: DEFAULT_RANGE_CHUNK_SIZE,
            hot_row_cache_capacity: DEFAULT_HOT_ROW_CACHE_CAPACITY,
            object_store_auth: ObjectStoreAuthOptions::default(),
        }
    }
}

/// Safe, `memmap2`-free test-data feeder supporting `shared`, `unique`, `per_vu`, `random`, and `zipf`.
pub struct Feeder {
    name: String,
    config: FeederConfig,
    format: FeederFormat,
    headers: Vec<String>,
    backend: FeederBackend,
}

enum FeederBackend {
    Stream(StreamFeeder),
    Indexed(Arc<IndexedFeeder>),
    #[cfg(feature = "object-store")]
    ObjectStoreIndexed(Arc<object_store::ObjectStoreIndexedFeeder>),
}

const STREAM_OPEN: u8 = 0;
const STREAM_EXHAUSTED_STOP: u8 = 1;
const STREAM_EXHAUSTED_ERROR: u8 = 2;

struct StreamFeeder {
    rx: Arc<Mutex<mpsc::Receiver<Result<FeederOutcome, FeederError>>>>,
    exhausted_state: AtomicU8,
    _reader_thread: Option<std::thread::JoinHandle<()>>,
}

struct IndexedFeeder {
    path: PathBuf,
    format: FeederFormat,
    mode: FeederMode,
    on_exhausted: OnExhausted,
    headers: Vec<String>,
    sensitive_columns: Vec<String>,
    offsets: Vec<u64>,
    file_len: u64,
    #[cfg(unix)]
    file: File,
    #[cfg(not(unix))]
    file: std::sync::Mutex<File>,
    zipf_cdf: Option<Vec<f64>>,
    zipf_exponent: f64,
    /// Global row index of `offsets[0]` (non-zero only for shards).
    row_base: u64,
    /// Worker shard state when opened via [`Feeder::open_shard`].
    shard: Option<shard::ShardRuntime>,
}

impl Feeder {
    /// Open a feeder from [`FeederConfig`] with default options.
    pub async fn open(name: impl Into<String>, config: FeederConfig) -> Result<Self, FeederError> {
        Self::open_with_options(name, config, FeederOptions::default()).await
    }

    /// Open a feeder from a pre-opened [`std::fs::File`] (e.g. opened via `cap-std`).
    pub async fn open_std_file(
        name: impl Into<String>,
        config: FeederConfig,
        file: File,
    ) -> Result<Self, FeederError> {
        Self::open_std_file_with_options(name, config, file, FeederOptions::default()).await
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

    /// The worker shard this feeder was opened with, if any.
    pub fn shard(&self) -> Option<&FeederShard> {
        match &self.backend {
            FeederBackend::Stream(_) => None,
            FeederBackend::Indexed(indexed) => indexed.shard.as_ref().map(|s| &s.shard),
            #[cfg(feature = "object-store")]
            FeederBackend::ObjectStoreIndexed(indexed) => indexed.shard(),
        }
    }

    /// Fetch the next row for virtual user `vu_id`.
    pub async fn next_row(&self, vu_id: usize) -> Result<FeederOutcome, FeederError> {
        match &self.backend {
            FeederBackend::Stream(stream) => stream.next_row(self.config.on_exhausted).await,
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
            FeederBackend::Stream(_) => None,
            FeederBackend::Indexed(indexed) => Some(&indexed.offsets),
            #[cfg(feature = "object-store")]
            FeederBackend::ObjectStoreIndexed(indexed) => Some(indexed.offsets()),
        }
    }

    /// Hot-row cache statistics for indexed remote `object_store` feeders.
    #[cfg(feature = "object-store")]
    pub fn hot_row_cache_stats(&self) -> Option<object_store::HotRowCacheStats> {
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

impl StreamFeeder {
    async fn next_row(&self, on_exhausted: OnExhausted) -> Result<FeederOutcome, FeederError> {
        match self.exhausted_state.load(Ordering::Acquire) {
            STREAM_EXHAUSTED_STOP => return Ok(FeederOutcome::ExhaustedStop),
            STREAM_EXHAUSTED_ERROR => return Ok(FeederOutcome::ExhaustedError),
            _ => {}
        }

        let mut rx = self.rx.lock().await;
        match self.exhausted_state.load(Ordering::Acquire) {
            STREAM_EXHAUSTED_STOP => return Ok(FeederOutcome::ExhaustedStop),
            STREAM_EXHAUSTED_ERROR => return Ok(FeederOutcome::ExhaustedError),
            _ => {}
        }

        match rx.recv().await {
            Some(Ok(FeederOutcome::ExhaustedStop)) => {
                self.exhausted_state
                    .store(STREAM_EXHAUSTED_STOP, Ordering::Release);
                Ok(FeederOutcome::ExhaustedStop)
            }
            Some(Ok(FeederOutcome::ExhaustedError)) => {
                self.exhausted_state
                    .store(STREAM_EXHAUSTED_ERROR, Ordering::Release);
                Ok(FeederOutcome::ExhaustedError)
            }
            Some(other) => other,
            None => match on_exhausted {
                OnExhausted::Error => {
                    self.exhausted_state
                        .store(STREAM_EXHAUSTED_ERROR, Ordering::Release);
                    Ok(FeederOutcome::ExhaustedError)
                }
                OnExhausted::Stop | OnExhausted::Wrap => {
                    self.exhausted_state
                        .store(STREAM_EXHAUSTED_STOP, Ordering::Release);
                    Ok(FeederOutcome::ExhaustedStop)
                }
            },
        }
    }
}

impl IndexedFeeder {
    /// Restrict this feeder to `shard` (validated against the full index), rebasing offsets.
    fn apply_shard(&mut self, shard: FeederShard) -> Result<(), FeederError> {
        shard.validate_against(&self.offsets, self.file_len)?;
        let start = shard.row_start as usize;
        let end = shard.row_end as usize;
        self.offsets = self.offsets[start..end].to_vec();
        self.file_len = shard.byte_end;
        self.row_base = shard.row_start;
        self.zipf_cdf = if self.mode == FeederMode::Zipf
            && self.offsets.len() > 1
            && self.offsets.len() <= MAX_EXACT_ZIPF_CDF
        {
            Some(build_zipf_cdf(self.offsets.len(), self.zipf_exponent))
        } else {
            None
        };
        self.shard = Some(shard::ShardRuntime::new(shard));
        Ok(())
    }

    fn peek_row(&self, vu_id: usize) -> Result<FeederOutcome, FeederError> {
        match &self.shard {
            Some(shard) => match shard.peek(vu_id, self.on_exhausted)? {
                shard::ShardPick::Local(idx) => Ok(FeederOutcome::Row(self.read_row_at(idx)?)),
                shard::ShardPick::Outcome(outcome) => Ok(outcome),
            },
            // Unsharded indexed modes (`per_vu` / `random` / `zipf`) keep no cursor.
            None => self.next_row(vu_id),
        }
    }

    fn next_row(&self, vu_id: usize) -> Result<FeederOutcome, FeederError> {
        if let Some(shard) = &self.shard {
            return match shard.pick(
                vu_id,
                self.on_exhausted,
                self.zipf_exponent,
                self.zipf_cdf.as_deref(),
            )? {
                shard::ShardPick::Local(idx) => Ok(FeederOutcome::Row(self.read_row_at(idx)?)),
                shard::ShardPick::Outcome(outcome) => Ok(outcome),
            };
        }
        if self.offsets.is_empty() {
            return Ok(exhausted_outcome(self.on_exhausted));
        }

        let idx = match self.mode {
            FeederMode::PerVu => {
                if vu_id < self.offsets.len() {
                    vu_id
                } else {
                    match self.on_exhausted {
                        OnExhausted::Wrap => vu_id % self.offsets.len(),
                        OnExhausted::Stop => return Ok(FeederOutcome::ExhaustedStop),
                        OnExhausted::Error => return Ok(FeederOutcome::ExhaustedError),
                    }
                }
            }
            FeederMode::Random => {
                let mut rng = rand::rng();
                rng.random_range(0..self.offsets.len())
            }
            FeederMode::Zipf => {
                let mut rng = rand::rng();
                sample_zipf(
                    self.offsets.len(),
                    self.zipf_exponent,
                    self.zipf_cdf.as_deref(),
                    &mut rng,
                )
            }
            FeederMode::Shared | FeederMode::Unique => unreachable!(),
        };

        let row = self.read_row_at(idx)?;
        Ok(FeederOutcome::Row(row))
    }

    fn read_row_at(&self, idx: usize) -> Result<FeederRow, FeederError> {
        let start = self.offsets[idx];
        let end = self.offsets.get(idx + 1).copied().unwrap_or(self.file_len);
        let len =
            usize::try_from(end.saturating_sub(start)).map_err(|_| FeederError::InvalidRow {
                path: self.path.clone(),
                detail: format!("row {idx} exceeds addressable memory"),
            })?;

        let mut buf = vec![0u8; len];
        self.pread_exact(start, &mut buf)?;

        let values = match self.format {
            FeederFormat::Csv => parse_csv_row_bytes(&self.path, &self.headers, &buf)?,
            FeederFormat::Jsonl => {
                let line = buf.split(|&b| b == b'\n').next().unwrap_or(&buf);
                parse_jsonl_line_bytes(&self.path, self.row_base as usize + idx + 1, line)?
            }
        };

        Ok(build_feeder_row(
            self.row_base + idx as u64,
            values,
            &self.sensitive_columns,
        ))
    }

    #[cfg(unix)]
    fn pread_exact(&self, mut offset: u64, mut buf: &mut [u8]) -> Result<(), FeederError> {
        while !buf.is_empty() {
            match self.file.read_at(buf, offset) {
                Ok(0) => {
                    return Err(FeederError::Io {
                        path: self.path.clone(),
                        source: std::io::Error::new(
                            std::io::ErrorKind::UnexpectedEof,
                            "unexpected EOF during pread",
                        ),
                    });
                }
                Ok(n) => {
                    offset += n as u64;
                    buf = &mut buf[n..];
                }
                Err(e) if e.kind() == std::io::ErrorKind::Interrupted => continue,
                Err(source) => {
                    return Err(FeederError::Io {
                        path: self.path.clone(),
                        source,
                    });
                }
            }
        }
        Ok(())
    }

    #[cfg(not(unix))]
    fn pread_exact(&self, offset: u64, buf: &mut [u8]) -> Result<(), FeederError> {
        let mut file = self.file.lock().expect("feeder file mutex poisoned");
        file.seek(SeekFrom::Start(offset))
            .map_err(|source| FeederError::Io {
                path: self.path.clone(),
                source,
            })?;
        file.read_exact(buf).map_err(|source| FeederError::Io {
            path: self.path.clone(),
            source,
        })
    }
}

pub(crate) fn exhausted_outcome(on_exhausted: OnExhausted) -> FeederOutcome {
    match on_exhausted {
        OnExhausted::Error => FeederOutcome::ExhaustedError,
        OnExhausted::Stop | OnExhausted::Wrap => FeederOutcome::ExhaustedStop,
    }
}

fn read_initial_headers(
    path: &Path,
    format: FeederFormat,
    preopened: Option<File>,
) -> Result<Vec<String>, FeederError> {
    let mut file = match preopened {
        Some(f) => f,
        None => File::open(path).map_err(|source| FeederError::Io {
            path: path.to_path_buf(),
            source,
        })?,
    };
    file.seek(SeekFrom::Start(0))
        .map_err(|source| FeederError::Io {
            path: path.to_path_buf(),
            source,
        })?;
    match format {
        FeederFormat::Csv => {
            let mut rdr = csv::Reader::from_reader(BufReader::new(file));
            let headers = rdr.headers().map_err(|source| FeederError::Csv {
                path: path.to_path_buf(),
                source,
            })?;
            if headers.is_empty() {
                return Err(FeederError::InvalidHeader {
                    path: path.to_path_buf(),
                    detail: "CSV header row is empty".to_string(),
                });
            }
            Ok(headers.iter().map(str::to_string).collect())
        }
        FeederFormat::Jsonl => Ok(Vec::new()),
    }
}

fn run_stream_reader(
    path: PathBuf,
    format: FeederFormat,
    mode: FeederMode,
    on_exhausted: OnExhausted,
    sensitive_columns: Vec<String>,
    tx: mpsc::Sender<Result<FeederOutcome, FeederError>>,
    preopened: Option<File>,
) {
    let should_wrap =
        matches!(mode, FeederMode::Shared) || matches!(on_exhausted, OnExhausted::Wrap);
    let mut row_index: u64 = 0;

    loop {
        let file = match &preopened {
            Some(f) => match f.try_clone().and_then(|mut cloned| {
                cloned.seek(SeekFrom::Start(0))?;
                Ok(cloned)
            }) {
                Ok(cloned) => cloned,
                Err(source) => {
                    let _ = tx.blocking_send(Err(FeederError::Io { path, source }));
                    return;
                }
            },
            None => match File::open(&path) {
                Ok(f) => f,
                Err(source) => {
                    let _ = tx.blocking_send(Err(FeederError::Io { path, source }));
                    return;
                }
            },
        };

        let delivered_in_pass = match format {
            FeederFormat::Csv => {
                stream_csv_pass(&path, file, &sensitive_columns, &mut row_index, &tx)
            }
            FeederFormat::Jsonl => {
                stream_jsonl_pass(&path, file, &sensitive_columns, &mut row_index, &tx)
            }
        };

        let delivered = match delivered_in_pass {
            Ok(Some(count)) => count,
            Ok(None) => return, // Receiver dropped.
            Err(err) => {
                let _ = tx.blocking_send(Err(err));
                return;
            }
        };

        if !should_wrap || delivered == 0 {
            let _ = tx.blocking_send(Ok(exhausted_outcome(on_exhausted)));
            return;
        }
    }
}

fn stream_csv_pass(
    path: &Path,
    file: File,
    sensitive_columns: &[String],
    row_index: &mut u64,
    tx: &mpsc::Sender<Result<FeederOutcome, FeederError>>,
) -> Result<Option<usize>, FeederError> {
    let mut rdr = csv::Reader::from_reader(BufReader::new(file));
    let headers: Vec<String> = rdr
        .headers()
        .map_err(|source| FeederError::Csv {
            path: path.to_path_buf(),
            source,
        })?
        .iter()
        .map(str::to_string)
        .collect();

    let mut count = 0usize;
    let mut record = csv::StringRecord::new();
    while rdr
        .read_record(&mut record)
        .map_err(|source| FeederError::Csv {
            path: path.to_path_buf(),
            source,
        })?
    {
        let values = record_to_map(&headers, &record);
        let row = build_feeder_row(*row_index, values, sensitive_columns);
        *row_index += 1;
        count += 1;
        if tx.blocking_send(Ok(FeederOutcome::Row(row))).is_err() {
            return Ok(None);
        }
    }

    Ok(Some(count))
}

fn stream_jsonl_pass(
    path: &Path,
    file: File,
    sensitive_columns: &[String],
    row_index: &mut u64,
    tx: &mpsc::Sender<Result<FeederOutcome, FeederError>>,
) -> Result<Option<usize>, FeederError> {
    let mut reader = BufReader::new(file);
    let mut buf = Vec::new();
    let mut line_no = 0usize;
    let mut count = 0usize;

    loop {
        buf.clear();
        let bytes_read = reader
            .read_until(b'\n', &mut buf)
            .map_err(|source| FeederError::Io {
                path: path.to_path_buf(),
                source,
            })?;
        if bytes_read == 0 {
            break;
        }
        line_no += 1;
        if buf.iter().all(|b| b.is_ascii_whitespace()) {
            continue;
        }
        let values = parse_jsonl_line_bytes(path, line_no, &buf)?;
        let row = build_feeder_row(*row_index, values, sensitive_columns);
        *row_index += 1;
        count += 1;
        if tx.blocking_send(Ok(FeederOutcome::Row(row))).is_err() {
            return Ok(None);
        }
    }

    Ok(Some(count))
}

fn build_indexed_feeder(
    path: PathBuf,
    format: FeederFormat,
    mode: FeederMode,
    on_exhausted: OnExhausted,
    sensitive_columns: Vec<String>,
    zipf_exponent: f64,
    preopened: Option<File>,
) -> Result<IndexedFeeder, FeederError> {
    let mut index_file = match &preopened {
        Some(f) => f.try_clone().map_err(|source| FeederError::Io {
            path: path.clone(),
            source,
        })?,
        None => File::open(&path).map_err(|source| FeederError::Io {
            path: path.clone(),
            source,
        })?,
    };
    index_file
        .seek(SeekFrom::Start(0))
        .map_err(|source| FeederError::Io {
            path: path.clone(),
            source,
        })?;
    let file_len = index_file
        .metadata()
        .map_err(|source| FeederError::Io {
            path: path.clone(),
            source,
        })?
        .len();

    let (headers, offsets) = match format {
        FeederFormat::Csv => index_csv_offsets(&path, index_file)?,
        FeederFormat::Jsonl => (Vec::new(), index_jsonl_offsets(&path, index_file)?),
    };

    let zipf_cdf = if matches!(mode, FeederMode::Zipf)
        && offsets.len() > 1
        && offsets.len() <= MAX_EXACT_ZIPF_CDF
    {
        Some(build_zipf_cdf(offsets.len(), zipf_exponent))
    } else {
        None
    };

    let read_file = match preopened {
        Some(f) => f,
        None => File::open(&path).map_err(|source| FeederError::Io {
            path: path.clone(),
            source,
        })?,
    };

    Ok(IndexedFeeder {
        path,
        format,
        mode,
        on_exhausted,
        headers,
        sensitive_columns,
        offsets,
        file_len,
        #[cfg(unix)]
        file: read_file,
        #[cfg(not(unix))]
        file: std::sync::Mutex::new(read_file),
        zipf_cdf,
        zipf_exponent,
        row_base: 0,
        shard: None,
    })
}

fn index_csv_offsets(path: &Path, file: File) -> Result<(Vec<String>, Vec<u64>), FeederError> {
    let mut rdr = csv::Reader::from_reader(BufReader::new(file));
    let headers: Vec<String> = rdr
        .headers()
        .map_err(|source| FeederError::Csv {
            path: path.to_path_buf(),
            source,
        })?
        .iter()
        .map(str::to_string)
        .collect();

    if headers.is_empty() {
        return Err(FeederError::InvalidHeader {
            path: path.to_path_buf(),
            detail: "CSV header row is empty".to_string(),
        });
    }

    let mut offsets = Vec::new();
    let mut record = csv::ByteRecord::new();
    while rdr
        .read_byte_record(&mut record)
        .map_err(|source| FeederError::Csv {
            path: path.to_path_buf(),
            source,
        })?
    {
        if let Some(pos) = record.position() {
            offsets.push(pos.byte());
        }
    }

    Ok((headers, offsets))
}

fn index_jsonl_offsets(path: &Path, file: File) -> Result<Vec<u64>, FeederError> {
    let mut reader = BufReader::new(file);
    let mut buf = Vec::new();
    let mut offsets = Vec::new();
    let mut cursor: u64 = 0;

    loop {
        buf.clear();
        let bytes_read = reader
            .read_until(b'\n', &mut buf)
            .map_err(|source| FeederError::Io {
                path: path.to_path_buf(),
                source,
            })?;
        if bytes_read == 0 {
            break;
        }
        if !buf.iter().all(|b| b.is_ascii_whitespace()) {
            offsets.push(cursor);
        }
        cursor += bytes_read as u64;
    }

    Ok(offsets)
}

pub(crate) fn parse_csv_row_bytes(
    path: &Path,
    headers: &[String],
    bytes: &[u8],
) -> Result<BTreeMap<String, String>, FeederError> {
    let mut rdr = csv::ReaderBuilder::new()
        .has_headers(false)
        .from_reader(bytes);
    let mut record = csv::StringRecord::new();
    if !rdr
        .read_record(&mut record)
        .map_err(|source| FeederError::Csv {
            path: path.to_path_buf(),
            source,
        })?
    {
        return Err(FeederError::InvalidRow {
            path: path.to_path_buf(),
            detail: "empty CSV record at indexed offset".to_string(),
        });
    }
    Ok(record_to_map(headers, &record))
}

fn record_to_map(headers: &[String], record: &csv::StringRecord) -> BTreeMap<String, String> {
    headers
        .iter()
        .enumerate()
        .map(|(i, col)| {
            let val = record.get(i).unwrap_or_default().to_string();
            (col.clone(), val)
        })
        .collect()
}

pub(crate) fn parse_jsonl_line_bytes(
    path: &Path,
    line: usize,
    bytes: &[u8],
) -> Result<BTreeMap<String, String>, FeederError> {
    let value: serde_json::Value =
        serde_json::from_slice(bytes).map_err(|source| FeederError::Json {
            path: path.to_path_buf(),
            line,
            source,
        })?;
    let Some(obj) = value.as_object() else {
        return Err(FeederError::InvalidRow {
            path: path.to_path_buf(),
            detail: format!("JSONL line {line} must be a JSON object"),
        });
    };

    let mut map = BTreeMap::new();
    for (k, v) in obj {
        let s = match v {
            serde_json::Value::Null => String::new(),
            serde_json::Value::String(s) => s.clone(),
            serde_json::Value::Bool(b) => b.to_string(),
            serde_json::Value::Number(n) => n.to_string(),
            other => other.to_string(),
        };
        map.insert(k.clone(), s);
    }
    Ok(map)
}

pub(crate) fn build_feeder_row(
    row_index: u64,
    values: BTreeMap<String, String>,
    sensitive_columns: &[String],
) -> FeederRow {
    let mut sensitive_values = Vec::new();
    for col in sensitive_columns {
        if let Some(val) = values.get(col)
            && !val.is_empty()
        {
            sensitive_values.push(val.clone());
        }
    }
    FeederRow {
        row_index,
        values,
        sensitive_values,
    }
}

pub(crate) fn build_zipf_cdf(n: usize, exponent: f64) -> Vec<f64> {
    let mut cdf = Vec::with_capacity(n);
    let mut sum = 0.0_f64;
    for rank in 1..=n {
        sum += 1.0 / (rank as f64).powf(exponent);
        cdf.push(sum);
    }
    for v in &mut cdf {
        *v /= sum;
    }
    if let Some(last) = cdf.last_mut() {
        *last = 1.0;
    }
    cdf
}

pub(crate) fn sample_zipf<R: Rng + ?Sized>(
    n: usize,
    exponent: f64,
    cdf: Option<&[f64]>,
    rng: &mut R,
) -> usize {
    if n <= 1 {
        return 0;
    }
    let u: f64 = rng.random_range(0.0..1.0);
    if let Some(cdf) = cdf {
        let idx = cdf.partition_point(|&p| p <= u);
        return idx.min(n - 1);
    }
    // O(1) continuous inverse-CDF fallback for huge N (> 100k).
    let n_f = n as f64;
    let rank = if (exponent - 1.0).abs() < 1e-9 {
        n_f.powf(u)
    } else {
        let one_minus_s = 1.0 - exponent;
        ((n_f.powf(one_minus_s) - 1.0) * u + 1.0).powf(1.0 / one_minus_s)
    };
    let idx = (rank.floor() as usize).saturating_sub(1);
    idx.min(n - 1)
}

#[cfg(test)]
mod tests {
    use super::*;
    use rand::SeedableRng;
    use rand::rngs::StdRng;
    use std::collections::{BTreeSet, HashMap};
    use std::sync::atomic::{AtomicU64, Ordering as AtomicOrdering};

    static TEMP_SEQ: AtomicU64 = AtomicU64::new(0);

    struct TempFeederFile {
        path: PathBuf,
    }

    impl TempFeederFile {
        fn new(ext: &str, contents: &str) -> Self {
            let seq = TEMP_SEQ.fetch_add(1, AtomicOrdering::Relaxed);
            let path = std::env::temp_dir().join(format!(
                "loadbench_feeder_test_{}_{}.{}",
                std::process::id(),
                seq,
                ext
            ));
            std::fs::write(&path, contents).expect("write temp feeder file");
            Self { path }
        }

        fn path_str(&self) -> String {
            self.path.to_string_lossy().into_owned()
        }
    }

    impl Drop for TempFeederFile {
        fn drop(&mut self) {
            let _ = std::fs::remove_file(&self.path);
        }
    }

    fn ten_row_csv() -> String {
        let mut s = String::from("id,email,ssn,api_key\n");
        for i in 0..10 {
            s.push_str(&format!(
                "{i},user{i}@example.com,000-00-{i:04},key_secret_{i:04}\n"
            ));
        }
        s
    }

    #[tokio::test]
    async fn unique_mode_delivers_each_row_once_and_honors_stop_vs_error() {
        let csv_file = TempFeederFile::new("csv", &ten_row_csv());

        // 1. on_exhausted: stop -> 12 iterations across 4 VUs delivers 10 unique rows, then ExhaustedStop (exit 0)
        let feeder_stop = Arc::new(
            Feeder::open(
                "users",
                FeederConfig {
                    path: csv_file.path_str(),
                    mode: FeederMode::Unique,
                    on_exhausted: OnExhausted::Stop,
                    sensitive_columns: vec![],
                    object_store: None,
                },
            )
            .await
            .expect("open unique stop feeder"),
        );

        let mut handles = Vec::new();
        for vu in 0..4 {
            let feeder = Arc::clone(&feeder_stop);
            handles.push(tokio::spawn(async move {
                let mut outcomes = Vec::new();
                for _ in 0..3 {
                    outcomes.push(feeder.next_row(vu).await.expect("next_row"));
                }
                outcomes
            }));
        }

        let mut seen_ids = BTreeSet::new();
        let mut stop_count = 0usize;
        for h in handles {
            for outcome in h.await.expect("join") {
                match outcome {
                    FeederOutcome::Row(row) => {
                        let id = row.get("id").expect("id").to_string();
                        assert!(
                            seen_ids.insert(id),
                            "duplicate row delivered in unique mode"
                        );
                    }
                    FeederOutcome::ExhaustedStop => {
                        assert_eq!(outcome.exit_code(), Some(0));
                        stop_count += 1;
                    }
                    FeederOutcome::ExhaustedError => panic!("unexpected ExhaustedError"),
                }
            }
        }
        assert_eq!(seen_ids.len(), 10);
        assert_eq!(stop_count, 2);

        // 2. on_exhausted: error -> 12 iterations across 4 VUs delivers 10 unique rows, then ExhaustedError (exit 1)
        let feeder_err = Arc::new(
            Feeder::open(
                "users",
                FeederConfig {
                    path: csv_file.path_str(),
                    mode: FeederMode::Unique,
                    on_exhausted: OnExhausted::Error,
                    sensitive_columns: vec![],
                    object_store: None,
                },
            )
            .await
            .expect("open unique error feeder"),
        );

        let mut handles = Vec::new();
        for vu in 0..4 {
            let feeder = Arc::clone(&feeder_err);
            handles.push(tokio::spawn(async move {
                let mut outcomes = Vec::new();
                for _ in 0..3 {
                    outcomes.push(feeder.next_row(vu).await.expect("next_row"));
                }
                outcomes
            }));
        }

        let mut seen_ids = BTreeSet::new();
        let mut err_count = 0usize;
        for h in handles {
            for outcome in h.await.expect("join") {
                match outcome {
                    FeederOutcome::Row(row) => {
                        let id = row.get("id").expect("id").to_string();
                        assert!(
                            seen_ids.insert(id),
                            "duplicate row delivered in unique mode"
                        );
                    }
                    FeederOutcome::ExhaustedError => {
                        assert_eq!(outcome.exit_code(), Some(1));
                        err_count += 1;
                    }
                    FeederOutcome::ExhaustedStop => panic!("unexpected ExhaustedStop"),
                }
            }
        }
        assert_eq!(seen_ids.len(), 10);
        assert_eq!(err_count, 2);
    }

    #[tokio::test]
    async fn shared_mode_cycles_round_robin_and_unique_wrap_wraps() {
        let csv_file = TempFeederFile::new("csv", "id,name\n0,a\n1,b\n2,c\n");

        let shared = Feeder::open(
            "items",
            FeederConfig {
                path: csv_file.path_str(),
                mode: FeederMode::Shared,
                on_exhausted: OnExhausted::Stop,
                sensitive_columns: vec![],
                object_store: None,
            },
        )
        .await
        .expect("open shared");

        let mut ids = Vec::new();
        for i in 0..7 {
            match shared.next_row(i % 2).await.expect("next") {
                FeederOutcome::Row(r) => ids.push(r.get("id").unwrap().to_string()),
                other => panic!("unexpected outcome: {other:?}"),
            }
        }
        assert_eq!(ids, vec!["0", "1", "2", "0", "1", "2", "0"]);

        let unique_wrap = Feeder::open(
            "items_wrap",
            FeederConfig {
                path: csv_file.path_str(),
                mode: FeederMode::Unique,
                on_exhausted: OnExhausted::Wrap,
                sensitive_columns: vec![],
                object_store: None,
            },
        )
        .await
        .expect("open unique wrap");

        let mut wrap_ids = Vec::new();
        for i in 0..5 {
            match unique_wrap.next_row(i).await.expect("next") {
                FeederOutcome::Row(r) => wrap_ids.push(r.get("id").unwrap().to_string()),
                other => panic!("unexpected outcome: {other:?}"),
            }
        }
        assert_eq!(wrap_ids, vec!["0", "1", "2", "0", "1"]);
    }

    #[tokio::test]
    async fn per_vu_maps_vu_to_row_and_handles_exhaustion() {
        let csv_file = TempFeederFile::new("csv", "id,name\n0,alice\n1,bob\n");

        let per_vu_stop = Feeder::open(
            "users",
            FeederConfig {
                path: csv_file.path_str(),
                mode: FeederMode::PerVu,
                on_exhausted: OnExhausted::Stop,
                sensitive_columns: vec![],
                object_store: None,
            },
        )
        .await
        .expect("open per_vu");

        assert_eq!(per_vu_stop.row_count(), Some(2));
        match per_vu_stop.next_row(0).await.unwrap() {
            FeederOutcome::Row(r) => assert_eq!(r.get("name"), Some("alice")),
            other => panic!("unexpected {other:?}"),
        }
        match per_vu_stop.next_row(1).await.unwrap() {
            FeederOutcome::Row(r) => assert_eq!(r.get("name"), Some("bob")),
            other => panic!("unexpected {other:?}"),
        }
        assert_eq!(
            per_vu_stop.next_row(2).await.unwrap(),
            FeederOutcome::ExhaustedStop
        );

        let per_vu_wrap = Feeder::open(
            "users_wrap",
            FeederConfig {
                path: csv_file.path_str(),
                mode: FeederMode::PerVu,
                on_exhausted: OnExhausted::Wrap,
                sensitive_columns: vec![],
                object_store: None,
            },
        )
        .await
        .expect("open per_vu wrap");
        match per_vu_wrap.next_row(3).await.unwrap() {
            FeederOutcome::Row(r) => assert_eq!(r.get("name"), Some("bob")),
            other => panic!("unexpected {other:?}"),
        }
    }

    #[tokio::test]
    async fn random_and_zipf_build_offset_index_and_serve_valid_rows() {
        let csv_file = TempFeederFile::new("csv", &ten_row_csv());

        let random_feeder = Feeder::open(
            "rand_users",
            FeederConfig {
                path: csv_file.path_str(),
                mode: FeederMode::Random,
                on_exhausted: OnExhausted::Stop,
                sensitive_columns: vec![],
                object_store: None,
            },
        )
        .await
        .expect("open random");

        assert_eq!(random_feeder.row_offsets().map(<[u64]>::len), Some(10));
        for _ in 0..20 {
            match random_feeder.next_row(0).await.unwrap() {
                FeederOutcome::Row(r) => {
                    let id: usize = r.get("id").unwrap().parse().unwrap();
                    assert!(id < 10);
                }
                other => panic!("unexpected {other:?}"),
            }
        }

        let zipf_feeder = Feeder::open(
            "zipf_users",
            FeederConfig {
                path: csv_file.path_str(),
                mode: FeederMode::Zipf,
                on_exhausted: OnExhausted::Stop,
                sensitive_columns: vec![],
                object_store: None,
            },
        )
        .await
        .expect("open zipf");

        assert_eq!(zipf_feeder.row_offsets().map(<[u64]>::len), Some(10));
        let mut counts: HashMap<String, usize> = HashMap::new();
        for _ in 0..200 {
            match zipf_feeder.next_row(0).await.unwrap() {
                FeederOutcome::Row(r) => {
                    *counts.entry(r.get("id").unwrap().to_string()).or_default() += 1;
                }
                other => panic!("unexpected {other:?}"),
            }
        }
        // Rank 0 ("0") should be sampled significantly more often than rank 9 ("9").
        assert!(
            counts.get("0").copied().unwrap_or(0) > counts.get("9").copied().unwrap_or(0),
            "expected Zipf head '0' to outnumber tail '9': {counts:?}"
        );
    }

    #[tokio::test]
    async fn jsonl_feeder_supports_indexed_and_streaming_modes() {
        let jsonl = concat!(
            "{\"id\":1,\"user\":\"alice\",\"role\":\"admin\"}\n",
            "\n",
            "{\"id\":2,\"user\":\"bob\",\"role\":\"member\"}\n",
            "{\"id\":3,\"user\":\"carol\",\"role\":\"guest\"}\n"
        );
        let jsonl_file = TempFeederFile::new("jsonl", jsonl);

        let indexed = Feeder::open(
            "events",
            FeederConfig {
                path: jsonl_file.path_str(),
                mode: FeederMode::PerVu,
                on_exhausted: OnExhausted::Stop,
                sensitive_columns: vec![],
                object_store: None,
            },
        )
        .await
        .expect("open jsonl indexed");

        assert_eq!(indexed.row_count(), Some(3));
        match indexed.next_row(1).await.unwrap() {
            FeederOutcome::Row(r) => {
                assert_eq!(r.get("id"), Some("2"));
                assert_eq!(r.get("user"), Some("bob"));
            }
            other => panic!("unexpected {other:?}"),
        }

        let stream = Feeder::open(
            "events_stream",
            FeederConfig {
                path: jsonl_file.path_str(),
                mode: FeederMode::Unique,
                on_exhausted: OnExhausted::Stop,
                sensitive_columns: vec![],
                object_store: None,
            },
        )
        .await
        .expect("open jsonl unique");

        let mut users = Vec::new();
        while let FeederOutcome::Row(r) = stream.next_row(0).await.unwrap() {
            users.push(r.get("user").unwrap().to_string());
        }
        assert_eq!(users, vec!["alice", "bob", "carol"]);
    }

    #[tokio::test]
    async fn sensitive_columns_extracts_taint_values_for_redaction() {
        let csv_file = TempFeederFile::new("csv", &ten_row_csv());
        let feeder = Feeder::open(
            "users",
            FeederConfig {
                path: csv_file.path_str(),
                mode: FeederMode::Unique,
                on_exhausted: OnExhausted::Stop,
                sensitive_columns: vec!["ssn".to_string(), "api_key".to_string()],
                object_store: None,
            },
        )
        .await
        .expect("open feeder");

        let FeederOutcome::Row(row) = feeder.next_row(0).await.unwrap() else {
            panic!("expected row");
        };

        assert_eq!(
            row.sensitive_values(),
            &["000-00-0000".to_string(), "key_secret_0000".to_string()]
        );

        // Simulate ephemeral taint scrubbing on an error report using extracted values.
        let mut report = format!(
            "request failed for email={} ssn={} key={}",
            row.get("email").unwrap(),
            row.get("ssn").unwrap(),
            row.get("api_key").unwrap()
        );
        for taint in row.sensitive_values() {
            report = report.replace(taint, "[REDACTED]");
        }
        assert!(report.contains("user0@example.com"));
        assert!(!report.contains("000-00-0000"));
        assert!(!report.contains("key_secret_0000"));
        assert_eq!(
            report,
            "request failed for email=user0@example.com ssn=[REDACTED] key=[REDACTED]"
        );
    }

    #[test]
    fn template_compiler_and_generators_render_correctly() {
        let tpl = CompiledTemplate::compile(
            "email={{users.email}}&id={{uuid()}}&gen={{email()}}&n={{int(10, 20)}}&ts={{timestamp()}}&role={{choice([\"admin\", \"user\"])}}",
        )
        .expect("compile template");

        assert!(!tpl.is_static());
        assert_eq!(tpl.referenced_variables(), vec!["users.email"]);

        let mut ctx = TemplateContext::new();
        let mut row = BTreeMap::new();
        row.insert("email".to_string(), "alice@example.com".to_string());
        ctx.insert_feeder_row("users", &row);

        let mut rng = StdRng::seed_from_u64(42);
        let rendered = tpl
            .render_with_rng(|k| ctx.get(k), &mut rng)
            .expect("render template");

        assert!(rendered.starts_with("email=alice@example.com&id="));
        let parts: HashMap<&str, &str> = rendered
            .split('&')
            .filter_map(|kv| kv.split_once('='))
            .collect();
        assert!(uuid::Uuid::parse_str(parts["id"]).is_ok());
        assert!(parts["gen"].contains('@'));
        let n: i64 = parts["n"].parse().expect("int");
        assert!((10..=20).contains(&n));
        let ts: u64 = parts["ts"].parse().expect("timestamp");
        assert!(ts > 1_700_000_000);
        assert!(parts["role"] == "admin" || parts["role"] == "user");
    }

    #[test]
    fn template_compiler_rejects_invalid_syntax_and_args() {
        assert!(matches!(
            CompiledTemplate::compile("hello {{unclosed"),
            Err(TemplateError::UnclosedPlaceholder { .. })
        ));
        assert!(matches!(
            CompiledTemplate::compile("hello {{}}"),
            Err(TemplateError::EmptyPlaceholder { .. })
        ));
        assert!(matches!(
            CompiledTemplate::compile("{{unknown()}}"),
            Err(TemplateError::UnknownGenerator { .. })
        ));
        assert!(matches!(
            CompiledTemplate::compile("{{int(20, 10)}}"),
            Err(TemplateError::InvalidGeneratorArgs { .. })
        ));
        assert!(matches!(
            CompiledTemplate::compile("{{choice([])}}"),
            Err(TemplateError::InvalidGeneratorArgs { .. })
        ));
    }

    #[tokio::test]
    async fn local_unique_shards_are_disjoint_and_cover_all_rows() {
        let csv_file = TempFeederFile::new("csv", &ten_row_csv());
        let config = |mode| FeederConfig {
            path: csv_file.path_str(),
            mode,
            on_exhausted: OnExhausted::Stop,
            sensitive_columns: vec!["api_key".to_string()],
            object_store: None,
        };
        // The coordinator plans from the same offset index the workers build.
        let full = Feeder::open("users", config(FeederMode::PerVu))
            .await
            .expect("open full feeder");
        let offsets = full.row_offsets().expect("indexed").to_vec();
        let file_len = std::fs::metadata(&csv_file.path).unwrap().len();
        let plan =
            FeederShardPlan::plan_offsets(&offsets, file_len, FeederMode::Unique, 3, 0, &[], 1)
                .expect("plan");

        let mut seen = BTreeSet::new();
        for shard in &plan.shards {
            let feeder = Feeder::open_shard(
                "users",
                config(FeederMode::Unique),
                *shard,
                FeederOptions::default(),
            )
            .await
            .expect("open shard");
            assert_eq!(feeder.shard(), Some(shard));
            loop {
                match feeder.next_row(0).await.expect("next_row") {
                    FeederOutcome::Row(row) => {
                        assert!((shard.row_start..shard.row_end).contains(&row.row_index));
                        assert_eq!(row.get("id"), Some(row.row_index.to_string().as_str()));
                        assert_eq!(row.sensitive_values().len(), 1);
                        assert!(seen.insert(row.row_index), "duplicate row");
                    }
                    FeederOutcome::ExhaustedStop => break,
                    FeederOutcome::ExhaustedError => panic!("unexpected error outcome"),
                }
            }
        }
        assert_eq!(seen, (0..10).collect::<BTreeSet<u64>>());

        // A shard whose plan does not match the worker's index is refused.
        let mut stale = plan.shards[0];
        stale.file_len += 1;
        let err = Feeder::open_shard(
            "users",
            config(FeederMode::Unique),
            stale,
            FeederOptions::default(),
        )
        .await
        .err()
        .expect("stale shard rejected");
        assert!(err.to_string().contains("planned for"), "{err}");
    }

    #[test]
    fn is_remote_uri_classifies_schemes_consistently() {
        for uri in [
            "http://example.com/a.csv",
            "https://example.com/a.csv?sig=1#frag",
            "  S3://bucket/key.csv  ",
            "gs://bucket/key.jsonl",
            "AZ://account/container/blob.ndjson",
        ] {
            assert!(is_remote_uri(uri), "expected remote URI: {uri}");
        }
        for local in [
            "data/users.csv",
            "/tmp/users.csv",
            "file:///tmp/users.csv",
            "ftp://example.com/a.csv",
            "abfs://container@account/blob.csv",
            "",
        ] {
            assert!(!is_remote_uri(local), "expected non-remote path: {local}");
        }
    }

    #[cfg(not(feature = "object-store"))]
    #[tokio::test]
    async fn slim_build_rejects_remote_feeder_and_object_store_fast() {
        use crate::config::types::FeederObjectStoreConfig;

        let dummy_file = TempFeederFile::new("csv", "id\n1\n");
        let remote_cfg = FeederConfig {
            path: "s3://bucket/users.csv".to_string(),
            mode: FeederMode::Unique,
            on_exhausted: OnExhausted::Stop,
            sensitive_columns: vec![],
            object_store: None,
        };
        let https_cfg = FeederConfig {
            path: "https://example.com/users.csv".to_string(),
            mode: FeederMode::Shared,
            on_exhausted: OnExhausted::Stop,
            sensitive_columns: vec![],
            object_store: None,
        };
        let local_with_store_cfg = FeederConfig {
            path: dummy_file.path_str(),
            mode: FeederMode::Shared,
            on_exhausted: OnExhausted::Stop,
            sensitive_columns: vec![],
            object_store: Some(FeederObjectStoreConfig::default()),
        };

        for cfg in [
            remote_cfg.clone(),
            https_cfg.clone(),
            local_with_store_cfg.clone(),
        ] {
            let err = Feeder::open_with_options("u", cfg, FeederOptions::default())
                .await
                .err()
                .expect("slim build must fail fast");
            let msg = err.to_string();
            assert!(
                matches!(err, FeederError::InvalidConfig(_)),
                "expected InvalidConfig, got {err:?}"
            );
            assert!(
                msg.contains("object-store") && msg.contains("object_store"),
                "{msg}"
            );

            let std_file = File::open(&dummy_file.path).unwrap();
            let err_std = Feeder::open_std_file_with_options(
                "u",
                remote_cfg.clone(),
                std_file,
                FeederOptions::default(),
            )
            .await
            .err()
            .expect("open_std_file_with_options must fail fast");
            assert!(matches!(err_std, FeederError::InvalidConfig(_)));
            assert!(err_std.to_string().contains("object-store"));
        }

        let dummy_shard = FeederShard {
            worker_index: 0,
            worker_count: 1,
            mode: FeederMode::Unique,
            row_start: 0,
            row_end: 1,
            byte_start: 0,
            byte_end: 5,
            total_rows: 1,
            file_len: 5,
            vu_start: 0,
            seed: 0,
        };
        let err_shard = Feeder::open_shard("u", remote_cfg, dummy_shard, FeederOptions::default())
            .await
            .err()
            .expect("open_shard must fail fast");
        assert!(matches!(err_shard, FeederError::InvalidConfig(_)));
        assert!(err_shard.to_string().contains("object-store"));
    }
}

//! Local CSV/JSONL feeder types, streaming reader thread, and `Feeder` dispatcher.

use std::collections::BTreeMap;
use std::fs::File;
use std::io::{BufRead, BufReader, Seek, SeekFrom};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicU8, Ordering};

use thiserror::Error;
use tokio::sync::{Mutex, mpsc};

use crate::config::{FeederConfig, FeederMode, OnExhausted};
use crate::safety::SsrfPolicy;

use super::idx::{IndexedFeeder, build_indexed_feeder};
#[cfg(feature = "object-store")]
use super::object_store;
use super::shard::{FeederShard, FeederShardPlan};

const DEFAULT_CHANNEL_CAPACITY: usize = 256;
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
    pub(super) name: String,
    pub(super) config: FeederConfig,
    pub(super) format: FeederFormat,
    pub(super) headers: Vec<String>,
    pub(super) backend: FeederBackend,
}

pub(super) enum FeederBackend {
    Stream(StreamFeeder),
    Indexed(Arc<IndexedFeeder>),
    #[cfg(feature = "object-store")]
    ObjectStoreIndexed(Arc<object_store::ObjectStoreIndexedFeeder>),
}

pub(super) const STREAM_OPEN: u8 = 0;
const STREAM_EXHAUSTED_STOP: u8 = 1;
const STREAM_EXHAUSTED_ERROR: u8 = 2;

pub(super) struct StreamFeeder {
    pub(super) rx: Arc<Mutex<mpsc::Receiver<Result<FeederOutcome, FeederError>>>>,
    pub(super) exhausted_state: AtomicU8,
    pub(super) _reader_thread: Option<std::thread::JoinHandle<()>>,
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

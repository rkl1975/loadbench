//! Public types, errors, options, and URI classification helpers for feeders.

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::sync::Arc;

use thiserror::Error;

use crate::config::OnExhausted;
use crate::safety::SsrfPolicy;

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

/// Pre-loaded immutable feeder snapshot distributed to strict cluster workers (ADR-0022).
#[derive(Clone)]
pub struct PreloadedFeederBytes {
    pub format: FeederFormat,
    pub bytes: Arc<[u8]>,
    pub diagnostic_label: String,
}

impl std::fmt::Debug for PreloadedFeederBytes {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("PreloadedFeederBytes")
            .field("format", &self.format)
            .field("byte_len", &self.bytes.len())
            .field("diagnostic_label", &self.diagnostic_label)
            .finish()
    }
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

/// Result of requesting the next row from a [`Feeder`](super::Feeder).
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

/// Optional tuning parameters for opening a [`Feeder`](super::Feeder).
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
    /// endpoint HTTPS fetches; the runner passes its own `--tls-ca` bundle here so private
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

pub(crate) fn exhausted_outcome(on_exhausted: OnExhausted) -> FeederOutcome {
    match on_exhausted {
        OnExhausted::Error => FeederOutcome::ExhaustedError,
        OnExhausted::Stop | OnExhausted::Wrap => FeederOutcome::ExhaustedStop,
    }
}

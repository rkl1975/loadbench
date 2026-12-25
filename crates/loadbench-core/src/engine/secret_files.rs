//! Bounded, jail-aware loading of auth secret files (JWT keys, mTLS PEMs, SA keys, web-identity
//! tokens) for M9 auth strategies (ADR-0015).
//!
//! In MCP mode every secret file is pre-read through `WorkspaceJail::read_bytes_capped` and
//! handed to the runner as bytes; filesystem reads are then forbidden so a spec cannot escape
//! the jail through a time-of-check / time-of-use race.

use std::collections::BTreeMap;
use std::io::Read as _;
use std::sync::Arc;

use thiserror::Error;
use zeroize::Zeroizing;

/// Maximum size of a single auth secret file.
pub const MAX_SECRET_FILE_BYTES: u64 = 1024 * 1024;

/// Errors raised while loading an auth secret file. Messages never contain file contents.
#[derive(Debug, Error, PartialEq, Eq)]
pub enum SecretFileError {
    #[error("secret file '{path}' was not pre-loaded (filesystem reads are disabled in MCP mode)")]
    NotPreloaded { path: String },
    #[error("failed to read secret file '{path}': {detail}")]
    Io { path: String, detail: String },
    #[error("secret file '{path}' exceeds {limit} bytes")]
    TooLarge { path: String, limit: u64 },
}

/// Source of auth secret file bytes: the local filesystem, or a pre-loaded jailed snapshot.
#[derive(Clone, Default)]
pub struct SecretFileSource {
    preloaded: Arc<BTreeMap<String, Zeroizing<Vec<u8>>>>,
    forbid_fs: bool,
}

impl std::fmt::Debug for SecretFileSource {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("SecretFileSource")
            .field(
                "preloaded_paths",
                &self.preloaded.keys().collect::<Vec<_>>(),
            )
            .field("forbid_fs", &self.forbid_fs)
            .finish()
    }
}

impl SecretFileSource {
    /// Read secret files from the local filesystem (CLI / cluster mode).
    #[must_use]
    pub fn filesystem() -> Self {
        Self::default()
    }

    /// Serve only the given pre-loaded `path -> bytes` map; any other path is an error
    /// (MCP mode).
    #[must_use]
    pub fn preloaded(files: BTreeMap<String, Vec<u8>>) -> Self {
        Self {
            preloaded: Arc::new(
                files
                    .into_iter()
                    .map(|(k, v)| (k, Zeroizing::new(v)))
                    .collect(),
            ),
            forbid_fs: true,
        }
    }

    /// Whether filesystem reads are forbidden (MCP mode).
    #[must_use]
    pub fn forbids_filesystem(&self) -> bool {
        self.forbid_fs
    }

    /// Read `path`, capped at [`MAX_SECRET_FILE_BYTES`]. The returned buffer zeroizes on drop.
    pub fn read(&self, path: &str) -> Result<Zeroizing<Vec<u8>>, SecretFileError> {
        if let Some(bytes) = self.preloaded.get(path) {
            return Ok(bytes.clone());
        }
        if self.forbid_fs {
            return Err(SecretFileError::NotPreloaded {
                path: path.to_string(),
            });
        }
        let io = |e: std::io::Error| SecretFileError::Io {
            path: path.to_string(),
            detail: e.kind().to_string(),
        };
        if !std::fs::metadata(path).map_err(io)?.is_file() {
            return Err(SecretFileError::Io {
                path: path.to_string(),
                detail: "secret file must be a regular file".to_string(),
            });
        }
        let file = std::fs::File::open(path).map_err(io)?;
        if !file.metadata().map_err(io)?.is_file() {
            return Err(SecretFileError::Io {
                path: path.to_string(),
                detail: "secret file must be a regular file".to_string(),
            });
        }
        let mut buf = Zeroizing::new(Vec::new());
        file.take(MAX_SECRET_FILE_BYTES + 1)
            .read_to_end(&mut buf)
            .map_err(io)?;
        if buf.len() as u64 > MAX_SECRET_FILE_BYTES {
            return Err(SecretFileError::TooLarge {
                path: path.to_string(),
                limit: MAX_SECRET_FILE_BYTES,
            });
        }
        Ok(buf)
    }
}

#[cfg(test)]
#[path = "secret_files_tests.rs"]
mod tests;

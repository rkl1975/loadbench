//! Bounded, jail-aware loading of auth secret files (JWT keys, mTLS PEMs, SA keys, web-identity
//! tokens) for M9 auth strategies (ADR-0015) and strict operator asset boundaries (ADR-0022).
//!
//! - In local CLI mode, reads come from the ambient filesystem.
//! - In MCP mode, every secret file is pre-read through `WorkspaceJail` and handed to the runner
//!   as immutable bytes; filesystem reads are forbidden.
//! - In operator strict mode, reads come exclusively through a `cap-std` [`CapDir`] restricted
//!   to an explicit allowlist of logical asset paths, with SHA-256 content-hash change detection
//!   for rotating mTLS PEMs.

use std::collections::BTreeMap;
#[cfg(feature = "cap-fs")]
use std::collections::BTreeSet;
use std::io::Read as _;
use std::sync::Arc;
use std::time::SystemTime;

use thiserror::Error;
use zeroize::Zeroizing;

#[cfg(feature = "cap-fs")]
use crate::safety::cap_fs::{CapDir, CapFsError, PathPolicy};

/// Maximum size of a single auth secret file.
pub const MAX_SECRET_FILE_BYTES: u64 = 1024 * 1024;

/// Errors raised while loading an auth secret file. Messages never contain file contents.
#[derive(Debug, Error, PartialEq, Eq)]
pub enum SecretFileError {
    #[error("secret file '{path}' was not pre-loaded (filesystem reads are disabled in this mode)")]
    NotPreloaded { path: String },
    #[error("failed to read secret file '{path}': {detail}")]
    Io { path: String, detail: String },
    #[error("secret file '{path}' exceeds {limit} bytes")]
    TooLarge { path: String, limit: u64 },
}

/// Change-detection stamp for rotating secret files.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SecretFileStamp {
    /// Ambient filesystem metadata stamp (local CLI mode).
    Metadata {
        modified: Option<SystemTime>,
        len: u64,
    },
    /// Content hash stamp for capability-backed projected Secrets (ADR-0022).
    #[cfg(feature = "cap-fs")]
    ContentHash { len: u64, sha256: [u8; 32] },
}

#[derive(Clone, Default)]
enum SecretFileBackend {
    #[default]
    Filesystem,
    Preloaded(Arc<BTreeMap<String, Zeroizing<Vec<u8>>>>),
    #[cfg(feature = "cap-fs")]
    Capability {
        cap_dir: CapDir,
        allowed_paths: Arc<BTreeSet<String>>,
    },
}

/// Source of auth secret file bytes: ambient filesystem, pre-loaded snapshot, or capability dir.
#[derive(Clone, Default)]
pub struct SecretFileSource {
    backend: SecretFileBackend,
}

impl std::fmt::Debug for SecretFileSource {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let mut s = f.debug_struct("SecretFileSource");
        match &self.backend {
            SecretFileBackend::Filesystem => s.field("mode", &"filesystem"),
            SecretFileBackend::Preloaded(files) => s
                .field("mode", &"preloaded")
                .field("preloaded_paths", &files.keys().collect::<Vec<_>>()),
            #[cfg(feature = "cap-fs")]
            SecretFileBackend::Capability {
                cap_dir,
                allowed_paths,
            } => s
                .field("mode", &"capability")
                .field("root", &cap_dir.root())
                .field("allowed_paths", &allowed_paths),
        };
        s.field("forbid_fs", &self.forbids_filesystem()).finish()
    }
}

impl SecretFileSource {
    /// Read secret files from the local filesystem (non-operator CLI mode).
    #[must_use]
    pub fn filesystem() -> Self {
        Self::default()
    }

    /// Serve only the given pre-loaded `path -> bytes` map; any other path is an error
    /// (MCP mode / cluster worker preloaded snapshots).
    #[must_use]
    pub fn preloaded(files: BTreeMap<String, Vec<u8>>) -> Self {
        Self {
            backend: SecretFileBackend::Preloaded(Arc::new(
                files
                    .into_iter()
                    .map(|(k, v)| (k, Zeroizing::new(v)))
                    .collect(),
            )),
        }
    }

    /// Serve only `allowed_paths` through `cap_dir` using strict operator relative-path rules
    /// (ADR-0022). Never touches ambient `std::fs`.
    #[cfg(feature = "cap-fs")]
    #[must_use]
    // allow-public-api: consumed by loadbench-cluster strict operator asset boundary (#403)
    pub fn capability(cap_dir: CapDir, allowed_paths: BTreeSet<String>) -> Self {
        Self {
            backend: SecretFileBackend::Capability {
                cap_dir,
                allowed_paths: Arc::new(allowed_paths),
            },
        }
    }

    /// Whether ambient filesystem reads are forbidden (`true` for pre-loaded and capability modes).
    #[must_use]
    pub fn forbids_filesystem(&self) -> bool {
        !matches!(self.backend, SecretFileBackend::Filesystem)
    }

    /// Whether underlying files can be re-read for rotation (`true` for filesystem and capability).
    #[must_use]
    pub fn supports_reload(&self) -> bool {
        match &self.backend {
            SecretFileBackend::Filesystem => true,
            SecretFileBackend::Preloaded(_) => false,
            #[cfg(feature = "cap-fs")]
            SecretFileBackend::Capability { .. } => true,
        }
    }

    /// Compute a change-detection stamp for `path` without leaking contents.
    #[must_use]
    pub fn content_stamp(&self, path: &str) -> Option<SecretFileStamp> {
        match &self.backend {
            SecretFileBackend::Filesystem => {
                let meta = std::fs::metadata(path).ok()?;
                Some(SecretFileStamp::Metadata {
                    modified: meta.modified().ok(),
                    len: meta.len(),
                })
            }
            SecretFileBackend::Preloaded(_) => None,
            #[cfg(feature = "cap-fs")]
            SecretFileBackend::Capability { .. } => {
                let bytes = self.read(path).ok()?;
                Some(sha256_content_stamp(&bytes))
            }
        }
    }

    /// Compute a stamp matching the exact bytes just read (avoids mid-reload races in capability mode).
    pub(crate) fn stamp_for_loaded(&self, path: &str, bytes: &[u8]) -> Option<SecretFileStamp> {
        match &self.backend {
            SecretFileBackend::Filesystem => {
                let _ = bytes;
                self.content_stamp(path)
            }
            SecretFileBackend::Preloaded(_) => None,
            #[cfg(feature = "cap-fs")]
            SecretFileBackend::Capability { .. } => Some(sha256_content_stamp(bytes)),
        }
    }

    /// Read `path`, capped at [`MAX_SECRET_FILE_BYTES`]. The returned buffer zeroizes on drop.
    pub fn read(&self, path: &str) -> Result<Zeroizing<Vec<u8>>, SecretFileError> {
        match &self.backend {
            SecretFileBackend::Preloaded(files) => {
                files
                    .get(path)
                    .cloned()
                    .ok_or_else(|| SecretFileError::NotPreloaded {
                        path: path.to_string(),
                    })
            }
            #[cfg(feature = "cap-fs")]
            SecretFileBackend::Capability {
                cap_dir,
                allowed_paths,
            } => {
                if !allowed_paths.contains(path) {
                    return Err(SecretFileError::NotPreloaded {
                        path: path.to_string(),
                    });
                }
                cap_dir
                    .read_zeroizing_capped(
                        path,
                        PathPolicy::operator_strict(),
                        MAX_SECRET_FILE_BYTES as usize,
                    )
                    .map_err(|err| match err {
                        CapFsError::TooLarge { max_bytes, .. } => SecretFileError::TooLarge {
                            path: path.to_string(),
                            limit: max_bytes as u64,
                        },
                        other => SecretFileError::Io {
                            path: path.to_string(),
                            detail: other.to_string(),
                        },
                    })
            }
            SecretFileBackend::Filesystem => read_ambient_filesystem(path),
        }
    }
}

#[cfg(feature = "cap-fs")]
fn sha256_content_stamp(bytes: &[u8]) -> SecretFileStamp {
    let digest = ring::digest::digest(&ring::digest::SHA256, bytes);
    let mut sha256 = [0u8; 32];
    sha256.copy_from_slice(digest.as_ref());
    SecretFileStamp::ContentHash {
        len: bytes.len() as u64,
        sha256,
    }
}

fn read_ambient_filesystem(path: &str) -> Result<Zeroizing<Vec<u8>>, SecretFileError> {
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

#[cfg(test)]
#[path = "secret_files_tests.rs"]
mod tests;

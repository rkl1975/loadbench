//! Shared `cap-std` directory-capability jail primitives (ADR-0022).
//!
//! Reused by `loadbench-mcp`'s `WorkspaceJail` and `loadbench-cluster`'s strict operator
//! asset boundary so symlink-escape and TOCTOU handling live in one auditable module.

use std::io::Read as _;
use std::path::{Component, Path, PathBuf};
use std::sync::Arc;

use cap_std::ambient_authority;
use cap_std::fs::{Dir, File as CapFile};
use thiserror::Error;
use zeroize::Zeroizing;

const REMOTE_URI_SCHEMES: &[&str] = &[
    "s3://", "gs://", "az://", "abfs://", "abfss://", "http://", "https://", "file://", "ftp://",
];

/// Relative-path validation policy enforced before opening through [`CapDir`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PathPolicy {
    /// Whether `.` components, empty `//` segments, and trailing slashes are allowed.
    pub allow_cur_dir: bool,
    /// Whether first segments starting with `..` (e.g. Kubernetes `..data` or `..<timestamp>`)
    /// are rejected.
    pub reject_projected_internal_segments: bool,
}

impl PathPolicy {
    /// Policy for MCP workspace jails (permits `.` and relative subpaths, forbids escapes).
    #[must_use]
    pub const fn workspace() -> Self {
        Self {
            allow_cur_dir: true,
            reject_projected_internal_segments: false,
        }
    }

    /// Strict policy for operator-managed `/etc/loadbench/assets` (ADR-0022).
    #[must_use]
    pub const fn operator_strict() -> Self {
        Self {
            allow_cur_dir: false,
            reject_projected_internal_segments: true,
        }
    }
}

/// Errors produced by [`validate_relative_path`] and [`CapDir`].
#[derive(Debug, Error)]
pub enum CapFsError {
    #[error("failed to open capability root '{path}': {source}")]
    OpenRoot {
        path: String,
        #[source]
        source: std::io::Error,
    },
    #[error("remote URI '{path}' cannot be opened as a local file")]
    RemoteUri { path: String },
    #[error("invalid relative path '{path}': {reason}")]
    InvalidPath { path: String, reason: String },
    #[error("file '{path}' exceeds {max_bytes} bytes")]
    TooLarge { path: String, max_bytes: usize },
    #[error("file '{path}' is not valid UTF-8: {reason}")]
    InvalidUtf8 { path: String, reason: String },
    #[error("capability I/O failed for '{path}': {reason}")]
    Io { path: String, reason: String },
}

/// Validate that `raw_path` is a relative, non-escaping path under `policy`.
pub fn validate_relative_path(raw_path: &str, policy: PathPolicy) -> Result<PathBuf, CapFsError> {
    let trimmed = raw_path.trim();
    if trimmed.is_empty() || trimmed.contains('\0') {
        return Err(CapFsError::InvalidPath {
            path: raw_path.to_string(),
            reason: "path must be non-empty and must not contain NUL bytes".to_string(),
        });
    }
    if !policy.allow_cur_dir && raw_path != trimmed {
        return Err(CapFsError::InvalidPath {
            path: raw_path.to_string(),
            reason: "leading or trailing whitespace is forbidden in strict asset paths".to_string(),
        });
    }

    let lower = trimmed.to_ascii_lowercase();
    if REMOTE_URI_SCHEMES
        .iter()
        .any(|scheme| lower.starts_with(scheme))
        || (!policy.allow_cur_dir && lower.starts_with("file:"))
    {
        return Err(CapFsError::RemoteUri {
            path: raw_path.to_string(),
        });
    }

    if !policy.allow_cur_dir
        && (has_uri_scheme(trimmed) || lower.starts_with("data:") || lower.starts_with("urn:"))
    {
        return Err(CapFsError::InvalidPath {
            path: raw_path.to_string(),
            reason: "URI schemes are forbidden as local asset paths".to_string(),
        });
    }

    let rel = Path::new(trimmed);
    if rel.is_absolute() || trimmed.starts_with('/') || trimmed.starts_with('\\') {
        return Err(CapFsError::InvalidPath {
            path: raw_path.to_string(),
            reason: "absolute paths are forbidden outside capability root".to_string(),
        });
    }

    if !policy.allow_cur_dir {
        if trimmed.contains('\\') {
            return Err(CapFsError::InvalidPath {
                path: raw_path.to_string(),
                reason: "backslashes are forbidden in strict asset paths".to_string(),
            });
        }
        // Check raw `/`-split segments because `Path::components()` normalizes `.` and `//`.
        for (idx, seg) in trimmed.split('/').enumerate() {
            if seg.is_empty() {
                return Err(CapFsError::InvalidPath {
                    path: raw_path.to_string(),
                    reason: "empty path segments and trailing slashes are forbidden".to_string(),
                });
            }
            if seg == "." {
                return Err(CapFsError::InvalidPath {
                    path: raw_path.to_string(),
                    reason: "current-directory ('.') segments are forbidden".to_string(),
                });
            }
            if seg == ".." {
                return Err(CapFsError::InvalidPath {
                    path: raw_path.to_string(),
                    reason: "parent directory traversal ('..') is forbidden".to_string(),
                });
            }
            if idx == 0 && policy.reject_projected_internal_segments && seg.starts_with("..") {
                return Err(CapFsError::InvalidPath {
                    path: raw_path.to_string(),
                    reason: "projected-volume internal segment prefix '..' is forbidden"
                        .to_string(),
                });
            }
        }
    }

    let mut first_normal_checked = false;
    for component in rel.components() {
        match component {
            Component::ParentDir | Component::RootDir | Component::Prefix(_) => {
                return Err(CapFsError::InvalidPath {
                    path: raw_path.to_string(),
                    reason: "parent directory traversal ('..') is forbidden".to_string(),
                });
            }
            Component::CurDir => {
                if !policy.allow_cur_dir {
                    return Err(CapFsError::InvalidPath {
                        path: raw_path.to_string(),
                        reason: "current-directory ('.') segments are forbidden".to_string(),
                    });
                }
            }
            Component::Normal(seg) => {
                if !first_normal_checked {
                    first_normal_checked = true;
                    if policy.reject_projected_internal_segments
                        && seg.to_str().is_some_and(|s| s.starts_with(".."))
                    {
                        return Err(CapFsError::InvalidPath {
                            path: raw_path.to_string(),
                            reason: "projected-volume internal segment prefix '..' is forbidden"
                                .to_string(),
                        });
                    }
                }
            }
        }
    }

    Ok(rel.to_path_buf())
}

fn has_uri_scheme(trimmed: &str) -> bool {
    let Some((scheme, _)) = trimmed.split_once("://") else {
        return false;
    };
    let mut chars = scheme.chars();
    let Some(first) = chars.next() else {
        return false;
    };
    first.is_ascii_alphabetic()
        && chars.all(|c| c.is_ascii_alphanumeric() || matches!(c, '+' | '-' | '.'))
}

/// Symlink-safe directory capability handle backed by `cap_std::fs::Dir`.
#[derive(Clone)]
pub struct CapDir {
    root: PathBuf,
    dir: Arc<Dir>,
}

impl std::fmt::Debug for CapDir {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("CapDir")
            .field("root", &self.root)
            .finish_non_exhaustive()
    }
}

impl CapDir {
    /// Open `root` once as a `cap-std` directory capability handle.
    pub fn open(root: impl AsRef<Path>) -> Result<Self, CapFsError> {
        let root_path = root.as_ref().to_path_buf();
        let dir = Dir::open_ambient_dir(&root_path, ambient_authority()).map_err(|source| {
            CapFsError::OpenRoot {
                path: root_path.display().to_string(),
                source,
            }
        })?;
        Ok(Self {
            root: root_path,
            dir: Arc::new(dir),
        })
    }

    /// Configured capability root path.
    #[must_use]
    pub fn root(&self) -> &Path {
        &self.root
    }

    /// Validate `raw_path` under `policy`, open it via `cap-std`, and require a regular file.
    pub fn open_file(&self, raw_path: &str, policy: PathPolicy) -> Result<CapFile, CapFsError> {
        self.open_file_with_meta(raw_path, policy)
            .map(|(file, _)| file)
    }

    fn open_file_with_meta(
        &self,
        raw_path: &str,
        policy: PathPolicy,
    ) -> Result<(CapFile, cap_std::fs::Metadata), CapFsError> {
        let rel = validate_relative_path(raw_path, policy)?;
        // Check metadata via the directory capability before opening so FIFOs/named pipes reject
        // immediately without blocking in `open()`.
        let pre_meta = self.dir.metadata(&rel).map_err(|err| CapFsError::Io {
            path: raw_path.to_string(),
            reason: format!("cap-std rejected path under capability root: {err}"),
        })?;
        if !pre_meta.is_file() {
            return Err(CapFsError::InvalidPath {
                path: raw_path.to_string(),
                reason: "path must refer to a regular file".to_string(),
            });
        }
        let file = self.dir.open(&rel).map_err(|err| CapFsError::Io {
            path: raw_path.to_string(),
            reason: format!("cap-std rejected path under capability root: {err}"),
        })?;
        let meta = file.metadata().map_err(|err| CapFsError::Io {
            path: raw_path.to_string(),
            reason: format!("failed to inspect jailed file metadata: {err}"),
        })?;
        if !meta.is_file() {
            return Err(CapFsError::InvalidPath {
                path: raw_path.to_string(),
                reason: "path must refer to a regular file".to_string(),
            });
        }
        Ok((file, meta))
    }

    /// Open a regular file inside the capability root and enforce `meta.len() <= max_bytes`
    /// in one open (no TOCTOU reopen).
    pub fn open_file_capped(
        &self,
        raw_path: &str,
        policy: PathPolicy,
        max_bytes: usize,
    ) -> Result<CapFile, CapFsError> {
        let (file, meta) = self.open_file_with_meta(raw_path, policy)?;
        if meta.len() > max_bytes as u64 {
            return Err(CapFsError::TooLarge {
                path: raw_path.to_string(),
                max_bytes,
            });
        }
        Ok(file)
    }

    /// Validate `raw_path` under `policy` and open it as a `cap_std::fs::Dir`.
    pub fn open_dir(&self, raw_path: &str, policy: PathPolicy) -> Result<Dir, CapFsError> {
        let rel = validate_relative_path(raw_path, policy)?;
        if policy.allow_cur_dir && rel.components().all(|c| matches!(c, Component::CurDir)) {
            return self.dir.try_clone().map_err(|err| CapFsError::Io {
                path: raw_path.to_string(),
                reason: format!("cap-std rejected directory path under capability root: {err}"),
            });
        }
        self.dir.open_dir(&rel).map_err(|err| CapFsError::Io {
            path: raw_path.to_string(),
            reason: format!("cap-std rejected directory path under capability root: {err}"),
        })
    }

    /// Read raw bytes from a regular file inside the capability root, capped at `max_bytes`.
    pub fn read_bytes_capped(
        &self,
        raw_path: &str,
        policy: PathPolicy,
        max_bytes: usize,
    ) -> Result<Vec<u8>, CapFsError> {
        let mut buf = Vec::new();
        self.read_into_vec_capped(raw_path, policy, max_bytes, &mut buf)?;
        Ok(buf)
    }

    /// Read raw bytes from a regular file inside the capability root into a zeroizing buffer,
    /// capped at `max_bytes`.
    pub fn read_zeroizing_capped(
        &self,
        raw_path: &str,
        policy: PathPolicy,
        max_bytes: usize,
    ) -> Result<Zeroizing<Vec<u8>>, CapFsError> {
        let mut buf = Zeroizing::new(Vec::new());
        self.read_into_vec_capped(raw_path, policy, max_bytes, &mut buf)?;
        Ok(buf)
    }

    /// Read UTF-8 text from a regular file inside the capability root, capped at `max_bytes`.
    pub fn read_to_string_capped(
        &self,
        raw_path: &str,
        policy: PathPolicy,
        max_bytes: usize,
    ) -> Result<String, CapFsError> {
        let buf = self.read_bytes_capped(raw_path, policy, max_bytes)?;
        String::from_utf8(buf).map_err(|err| CapFsError::InvalidUtf8 {
            path: raw_path.to_string(),
            reason: err.to_string(),
        })
    }

    /// Return the byte length of a regular file opened through the capability root.
    // allow-public-api: consumed by loadbench-cluster strict operator asset boundary (#403)
    pub fn metadata_len(&self, raw_path: &str, policy: PathPolicy) -> Result<u64, CapFsError> {
        let (_, meta) = self.open_file_with_meta(raw_path, policy)?;
        Ok(meta.len())
    }

    fn read_into_vec_capped(
        &self,
        raw_path: &str,
        policy: PathPolicy,
        max_bytes: usize,
        buf: &mut Vec<u8>,
    ) -> Result<(), CapFsError> {
        let (file, meta) = self.open_file_with_meta(raw_path, policy)?;
        if meta.len() > max_bytes as u64 {
            return Err(CapFsError::TooLarge {
                path: raw_path.to_string(),
                max_bytes,
            });
        }
        buf.reserve((meta.len() as usize).min(max_bytes));
        file.take((max_bytes as u64).saturating_add(1))
            .read_to_end(buf)
            .map_err(|err| CapFsError::Io {
                path: raw_path.to_string(),
                reason: format!("failed to read jailed file: {err}"),
            })?;
        if buf.len() > max_bytes {
            return Err(CapFsError::TooLarge {
                path: raw_path.to_string(),
                max_bytes,
            });
        }
        Ok(())
    }
}

#[cfg(test)]
#[path = "cap_fs_tests.rs"]
mod tests;

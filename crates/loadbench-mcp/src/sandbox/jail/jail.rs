use std::io::Read as _;
use std::path::{Component, Path, PathBuf};
use std::sync::Arc;

use cap_std::ambient_authority;
use cap_std::fs::{Dir, File as CapFile};

use crate::sandbox::SandboxError;

const REMOTE_URI_SCHEMES: &[&str] = &[
    "s3://", "gs://", "az://", "abfs://", "abfss://", "http://", "https://", "file://", "ftp://",
];

/// Maximum number of bytes read by [`WorkspaceJail::read_to_string`] (16 MiB).
pub const MAX_JAILED_READ_BYTES: usize = 16 * 1024 * 1024;

/// Symlink-safe workspace jail backed by `cap_std::fs::Dir`.
#[derive(Clone)]
pub struct WorkspaceJail {
    root: PathBuf,
    dir: Arc<Dir>,
}

impl std::fmt::Debug for WorkspaceJail {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("WorkspaceJail")
            .field("root", &self.root)
            .finish_non_exhaustive()
    }
}

impl WorkspaceJail {
    /// Open `root` as a `cap-std` directory capability handle.
    pub fn open(root: impl AsRef<Path>) -> Result<Self, SandboxError> {
        let root_path = root.as_ref().to_path_buf();
        let dir = Dir::open_ambient_dir(&root_path, ambient_authority()).map_err(|source| {
            SandboxError::WorkspaceOpen {
                path: root_path.display().to_string(),
                source,
            }
        })?;
        Ok(Self {
            root: root_path,
            dir: Arc::new(dir),
        })
    }

    /// Configured workspace root path.
    #[must_use]
    pub fn root(&self) -> &Path {
        &self.root
    }

    /// Validate that `raw_path` is a relative, non-escaping regular file inside the workspace jail,
    /// and open it via `cap-std` (`Dir::open`) to prevent symlink escapes and TOCTOU races.
    pub fn open_file(
        &self,
        raw_path: &str,
        allow_object_store: bool,
    ) -> Result<CapFile, SandboxError> {
        let rel = validate_jail_relative_path(
            raw_path,
            allow_object_store,
            "remote URI cannot be opened as a local workspace file",
        )?;

        let file = self
            .dir
            .open(rel)
            .map_err(|err| SandboxError::PathTraversal {
                path: raw_path.to_string(),
                reason: format!("cap-std rejected path under workspace root: {err}"),
            })?;

        let meta = file.metadata().map_err(|err| SandboxError::PathTraversal {
            path: raw_path.to_string(),
            reason: format!("failed to inspect jailed file metadata: {err}"),
        })?;
        if !meta.is_file() {
            return Err(SandboxError::PathTraversal {
                path: raw_path.to_string(),
                reason: "path must refer to a regular file".to_string(),
            });
        }

        Ok(file)
    }

    /// Verify that `raw_path` is a readable regular file inside the workspace jail.
    pub fn validate_readable(
        &self,
        raw_path: &str,
        allow_object_store: bool,
    ) -> Result<(), SandboxError> {
        let _ = self.open_file(raw_path, allow_object_store)?;
        Ok(())
    }

    /// Open a regular file inside the workspace jail via `cap-std` after verifying its byte
    /// length does not exceed `max_bytes` (single open, zero TOCTOU re-open).
    pub fn open_file_capped(
        &self,
        raw_path: &str,
        allow_object_store: bool,
        max_bytes: usize,
    ) -> Result<CapFile, SandboxError> {
        let file = self.open_file(raw_path, allow_object_store)?;
        let meta = file.metadata().map_err(|err| SandboxError::PathTraversal {
            path: raw_path.to_string(),
            reason: format!("failed to inspect jailed file metadata: {err}"),
        })?;
        if !meta.is_file() {
            return Err(SandboxError::PathTraversal {
                path: raw_path.to_string(),
                reason: "path must refer to a regular file".to_string(),
            });
        }
        if meta.len() > max_bytes as u64 {
            return Err(SandboxError::FileTooLarge {
                path: raw_path.to_string(),
                max_bytes,
            });
        }
        Ok(file)
    }

    /// Verify that `raw_path` is a readable regular file inside the workspace jail whose
    /// byte length does not exceed `max_bytes`.
    pub fn validate_readable_capped(
        &self,
        raw_path: &str,
        allow_object_store: bool,
        max_bytes: usize,
    ) -> Result<(), SandboxError> {
        let _ = self.open_file_capped(raw_path, allow_object_store, max_bytes)?;
        Ok(())
    }

    /// Validate that `raw_path` is a relative, non-escaping directory inside the workspace jail,
    /// and open it via `cap-std` (`Dir::open_dir`) to prevent symlink escapes and TOCTOU races.
    pub fn open_dir(&self, raw_path: &str, allow_object_store: bool) -> Result<Dir, SandboxError> {
        let rel = validate_jail_relative_path(
            raw_path,
            allow_object_store,
            "remote URI cannot be opened as a local workspace directory",
        )?;

        if rel.components().all(|c| matches!(c, Component::CurDir)) {
            return self
                .dir
                .try_clone()
                .map_err(|err| SandboxError::PathTraversal {
                    path: raw_path.to_string(),
                    reason: format!("cap-std rejected directory path under workspace root: {err}"),
                });
        }

        self.dir
            .open_dir(rel)
            .map_err(|err| SandboxError::PathTraversal {
                path: raw_path.to_string(),
                reason: format!("cap-std rejected directory path under workspace root: {err}"),
            })
    }

    /// Verify that `raw_path` is a readable directory inside the workspace jail.
    pub fn validate_dir_readable(
        &self,
        raw_path: &str,
        allow_object_store: bool,
    ) -> Result<(), SandboxError> {
        let _ = self.open_dir(raw_path, allow_object_store)?;
        Ok(())
    }

    /// Read a UTF-8 file inside the workspace jail via `cap-std`, capped at [`MAX_JAILED_READ_BYTES`].
    pub fn read_to_string(
        &self,
        raw_path: &str,
        allow_object_store: bool,
    ) -> Result<String, SandboxError> {
        self.read_to_string_capped(raw_path, allow_object_store, MAX_JAILED_READ_BYTES)
    }

    /// Read raw bytes from a regular file inside the workspace jail via `cap-std`, enforcing a
    /// strict `max_bytes` upper bound on both metadata length and bytes read.
    pub fn read_bytes_capped(
        &self,
        raw_path: &str,
        allow_object_store: bool,
        max_bytes: usize,
    ) -> Result<Vec<u8>, SandboxError> {
        let file = self.open_file(raw_path, allow_object_store)?;
        let meta = file.metadata().map_err(|err| SandboxError::PathTraversal {
            path: raw_path.to_string(),
            reason: format!("failed to inspect jailed file metadata: {err}"),
        })?;
        if !meta.is_file() {
            return Err(SandboxError::PathTraversal {
                path: raw_path.to_string(),
                reason: "path must refer to a regular file".to_string(),
            });
        }
        if meta.len() > max_bytes as u64 {
            return Err(SandboxError::FileTooLarge {
                path: raw_path.to_string(),
                max_bytes,
            });
        }

        let mut buf = Vec::with_capacity((meta.len() as usize).min(max_bytes));
        file.take((max_bytes as u64).saturating_add(1))
            .read_to_end(&mut buf)
            .map_err(|err| SandboxError::PathTraversal {
                path: raw_path.to_string(),
                reason: format!("failed to read jailed file: {err}"),
            })?;
        if buf.len() > max_bytes {
            return Err(SandboxError::FileTooLarge {
                path: raw_path.to_string(),
                max_bytes,
            });
        }

        Ok(buf)
    }

    /// Read a regular UTF-8 file inside the workspace jail via `cap-std`, enforcing a strict
    /// `max_bytes` upper bound on both metadata length and bytes read.
    pub fn read_to_string_capped(
        &self,
        raw_path: &str,
        allow_object_store: bool,
        max_bytes: usize,
    ) -> Result<String, SandboxError> {
        let buf = self.read_bytes_capped(raw_path, allow_object_store, max_bytes)?;
        String::from_utf8(buf).map_err(|err| SandboxError::PathTraversal {
            path: raw_path.to_string(),
            reason: format!("jailed file is not valid UTF-8: {err}"),
        })
    }
}

fn validate_jail_relative_path<'a>(
    raw_path: &'a str,
    allow_object_store: bool,
    remote_reason: &str,
) -> Result<&'a Path, SandboxError> {
    let trimmed = raw_path.trim();
    if trimmed.is_empty() || trimmed.contains('\0') {
        return Err(SandboxError::PathTraversal {
            path: raw_path.to_string(),
            reason: "path must be non-empty and must not contain NUL bytes".to_string(),
        });
    }

    let lower = trimmed.to_ascii_lowercase();
    if REMOTE_URI_SCHEMES
        .iter()
        .any(|scheme| lower.starts_with(scheme))
    {
        if !allow_object_store {
            return Err(SandboxError::ObjectStoreDisabled(raw_path.to_string()));
        }
        return Err(SandboxError::PathTraversal {
            path: raw_path.to_string(),
            reason: remote_reason.to_string(),
        });
    }

    let rel = Path::new(trimmed);
    if rel.is_absolute() || trimmed.starts_with('/') || trimmed.starts_with('\\') {
        return Err(SandboxError::PathTraversal {
            path: raw_path.to_string(),
            reason: "absolute paths are forbidden outside --workspace-root".to_string(),
        });
    }

    for component in rel.components() {
        if matches!(
            component,
            Component::ParentDir | Component::RootDir | Component::Prefix(_)
        ) {
            return Err(SandboxError::PathTraversal {
                path: raw_path.to_string(),
                reason: "parent directory traversal ('..') is forbidden".to_string(),
            });
        }
    }

    Ok(rel)
}

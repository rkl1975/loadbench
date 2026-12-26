use std::path::Path;

use cap_std::fs::{Dir, File as CapFile};
use loadbench_core::safety::cap_fs::{CapDir, CapFsError, PathPolicy};

use crate::sandbox::SandboxError;

/// Maximum number of bytes read by [`WorkspaceJail::read_to_string`] (16 MiB).
pub const MAX_JAILED_READ_BYTES: usize = 16 * 1024 * 1024;

/// Symlink-safe workspace jail backed by `loadbench_core::safety::cap_fs::CapDir` (`cap-std`).
#[derive(Clone)]
pub struct WorkspaceJail {
    cap_dir: CapDir,
}

impl std::fmt::Debug for WorkspaceJail {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("WorkspaceJail")
            .field("root", &self.cap_dir.root())
            .finish_non_exhaustive()
    }
}

impl WorkspaceJail {
    /// Open `root` as a `cap-std` directory capability handle.
    pub fn open(root: impl AsRef<Path>) -> Result<Self, SandboxError> {
        let cap_dir = CapDir::open(root).map_err(|err| match err {
            CapFsError::OpenRoot { path, source } => SandboxError::WorkspaceOpen { path, source },
            other => SandboxError::PathTraversal {
                path: String::new(),
                reason: other.to_string(),
            },
        })?;
        Ok(Self { cap_dir })
    }

    /// Configured workspace root path.
    #[must_use]
    pub fn root(&self) -> &Path {
        self.cap_dir.root()
    }

    /// Validate that `raw_path` is a relative, non-escaping regular file inside the workspace jail,
    /// and open it via `cap-std` (`Dir::open`) to prevent symlink escapes and TOCTOU races.
    pub fn open_file(
        &self,
        raw_path: &str,
        allow_object_store: bool,
    ) -> Result<CapFile, SandboxError> {
        self.cap_dir
            .open_file(raw_path, PathPolicy::workspace())
            .map_err(|err| {
                map_cap_err(
                    err,
                    allow_object_store,
                    "remote URI cannot be opened as a local workspace file",
                )
            })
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
        self.cap_dir
            .open_file_capped(raw_path, PathPolicy::workspace(), max_bytes)
            .map_err(|err| {
                map_cap_err(
                    err,
                    allow_object_store,
                    "remote URI cannot be opened as a local workspace file",
                )
            })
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
        self.cap_dir
            .open_dir(raw_path, PathPolicy::workspace())
            .map_err(|err| {
                map_cap_err(
                    err,
                    allow_object_store,
                    "remote URI cannot be opened as a local workspace directory",
                )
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
        self.cap_dir
            .read_bytes_capped(raw_path, PathPolicy::workspace(), max_bytes)
            .map_err(|err| {
                map_cap_err(
                    err,
                    allow_object_store,
                    "remote URI cannot be opened as a local workspace file",
                )
            })
    }

    /// Read a regular UTF-8 file inside the workspace jail via `cap-std`, enforcing a strict
    /// `max_bytes` upper bound on both metadata length and bytes read.
    pub fn read_to_string_capped(
        &self,
        raw_path: &str,
        allow_object_store: bool,
        max_bytes: usize,
    ) -> Result<String, SandboxError> {
        self.cap_dir
            .read_to_string_capped(raw_path, PathPolicy::workspace(), max_bytes)
            .map_err(|err| {
                map_cap_err(
                    err,
                    allow_object_store,
                    "remote URI cannot be opened as a local workspace file",
                )
            })
    }
}

fn map_cap_err(err: CapFsError, allow_object_store: bool, remote_reason: &str) -> SandboxError {
    match err {
        CapFsError::OpenRoot { path, source } => SandboxError::WorkspaceOpen { path, source },
        CapFsError::RemoteUri { path } => {
            if !allow_object_store {
                SandboxError::ObjectStoreDisabled(path)
            } else {
                SandboxError::PathTraversal {
                    path,
                    reason: remote_reason.to_string(),
                }
            }
        }
        CapFsError::TooLarge { path, max_bytes } => SandboxError::FileTooLarge { path, max_bytes },
        CapFsError::InvalidPath { path, reason } | CapFsError::Io { path, reason } => {
            SandboxError::PathTraversal { path, reason }
        }
        CapFsError::InvalidUtf8 { path, reason } => SandboxError::PathTraversal {
            path,
            reason: format!("jailed file is not valid UTF-8: {reason}"),
        },
    }
}

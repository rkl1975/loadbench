use std::path::Path;
use std::sync::Arc;

use loadbench_core::util::crypto::sha256_hex;

use crate::data_sync::DataSyncError;
use crate::pb;

/// Default maximum local feeder bundle size (`50 MB`).
pub const DEFAULT_MAX_BUNDLE_BYTES: u64 = 50 * 1024 * 1024;

/// Maximum gRPC feeder bundle chunk size (`1 MB`).
pub const MAX_FEEDER_CHUNK_BYTES: usize = 1024 * 1024;

/// Returns `true` when `raw` is an exact 64-character lowercase hex SHA-256 digest.
pub(crate) fn is_valid_sha256_hex(raw: &str) -> bool {
    raw.len() == 64
        && raw
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}

/// Returns `true` if `path_or_uri` refers to a remote/object-store URI rather than a local file.
#[must_use]
pub fn is_remote_feeder_uri(path_or_uri: &str) -> bool {
    let lower = path_or_uri.trim().to_ascii_lowercase();
    lower.starts_with("s3://")
        || lower.starts_with("gs://")
        || lower.starts_with("az://")
        || lower.starts_with("http://")
        || lower.starts_with("https://")
        || lower.starts_with("file://")
}

/// Pre-flight check for local feeder bundle size against `--max-bundle-bytes` (default `50 MB`).
///
/// Rejects local files `> max_bundle_bytes` when `has_shared_storage` is `false`
/// with [`DataSyncError::BundleTooLarge`] (CLI exit code `3`).
pub fn validate_local_bundle_size(
    path: &Path,
    max_bundle_bytes: u64,
    has_shared_storage: bool,
) -> Result<u64, DataSyncError> {
    let path_str = path.to_string_lossy();
    if has_shared_storage || is_remote_feeder_uri(&path_str) {
        return Ok(0);
    }
    let meta = std::fs::metadata(path)?;
    let size_bytes = meta.len();
    if size_bytes > max_bundle_bytes {
        return Err(DataSyncError::BundleTooLarge {
            path: path_str.into_owned(),
            size_bytes,
            max_bytes: max_bundle_bytes,
        });
    }
    Ok(size_bytes)
}

/// A local feeder bundle backed by reference-counted immutable bytes for zero-copy chunking.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FeederBundle {
    pub feeder_name: String,
    pub file_name: String,
    pub total_bytes: u64,
    pub sha256_hex: String,
    pub data: Arc<[u8]>,
}

impl FeederBundle {
    /// Wrap an immutable `Arc<[u8]>` feeder snapshot without copying payload bytes, enforcing
    /// `max_bundle_bytes` when `has_shared_storage` is `false`.
    pub fn from_arc(
        feeder_name: impl Into<String>,
        file_name: impl Into<String>,
        data: Arc<[u8]>,
        max_bundle_bytes: u64,
        has_shared_storage: bool,
    ) -> Result<Self, DataSyncError> {
        let feeder_name = feeder_name.into();
        let file_name = file_name.into();
        let total_bytes = u64::try_from(data.len()).unwrap_or(u64::MAX);
        if !has_shared_storage && total_bytes > max_bundle_bytes {
            return Err(DataSyncError::BundleTooLarge {
                path: file_name,
                size_bytes: total_bytes,
                max_bytes: max_bundle_bytes,
            });
        }
        let sha256_hex = sha256_hex(&data);
        Ok(Self {
            feeder_name,
            file_name,
            total_bytes,
            sha256_hex,
            data,
        })
    }

    /// Split in-memory feeder `data` into a reference-counted bundle, enforcing `max_bundle_bytes`
    /// when `has_shared_storage` is `false`.
    pub fn from_bytes(
        feeder_name: impl Into<String>,
        file_name: impl Into<String>,
        data: &[u8],
        max_bundle_bytes: u64,
        has_shared_storage: bool,
    ) -> Result<Self, DataSyncError> {
        Self::from_arc(
            feeder_name,
            file_name,
            Arc::from(data),
            max_bundle_bytes,
            has_shared_storage,
        )
    }

    /// Read a local feeder file into a reference-counted bundle, rejecting files
    /// `> max_bundle_bytes` without shared/object storage.
    pub fn from_file(
        feeder_name: impl Into<String>,
        path: &Path,
        max_bundle_bytes: u64,
        has_shared_storage: bool,
    ) -> Result<Self, DataSyncError> {
        validate_local_bundle_size(path, max_bundle_bytes, has_shared_storage)?;
        let data = std::fs::read(path)?;
        let file_name = path
            .file_name()
            .and_then(|n| n.to_str())
            .unwrap_or("feeder.dat")
            .to_string();
        Self::from_arc(
            feeder_name,
            file_name,
            Arc::from(data),
            max_bundle_bytes,
            has_shared_storage,
        )
    }

    /// Number of `<= 1 MB` chunks required to stream this bundle (at least 1 for empty payloads).
    #[must_use]
    pub fn chunk_count(&self) -> u64 {
        if self.data.is_empty() {
            1
        } else {
            u64::try_from(self.data.len().div_ceil(MAX_FEEDER_CHUNK_BYTES)).unwrap_or(u64::MAX)
        }
    }

    /// Materialize one `<= 1 MB` protobuf [`pb::FeederBundleChunk`] directly from `self.data`.
    #[must_use]
    pub fn chunk_at(&self, run_id: &str, chunk_index: u64) -> Option<pb::FeederBundleChunk> {
        let total_chunks = self.chunk_count();
        if chunk_index >= total_chunks {
            return None;
        }
        let slice = if self.data.is_empty() {
            &[][..]
        } else {
            let start = usize::try_from(chunk_index)
                .ok()?
                .checked_mul(MAX_FEEDER_CHUNK_BYTES)?;
            let end = start
                .saturating_add(MAX_FEEDER_CHUNK_BYTES)
                .min(self.data.len());
            self.data.get(start..end)?
        };
        Some(pb::FeederBundleChunk {
            run_id: run_id.to_string(),
            feeder_name: self.feeder_name.clone(),
            file_name: self.file_name.clone(),
            chunk_index,
            total_chunks,
            total_bytes: self.total_bytes,
            bundle_sha256: self.sha256_hex.clone(),
            data: slice.to_vec(),
            is_last: chunk_index + 1 == total_chunks,
        })
    }

    /// Convert this bundle into protobuf [`pb::FeederBundleChunk`] messages (`<= 1 MB` each).
    #[must_use]
    pub fn to_proto_chunks(&self, run_id: &str) -> Vec<pb::FeederBundleChunk> {
        let total_chunks = self.chunk_count();
        (0..total_chunks)
            .filter_map(|idx| self.chunk_at(run_id, idx))
            .collect()
    }
}

/// Hardened worker-side reassembler for `<= 1 MB` [`pb::FeederBundleChunk`] gRPC streams.
#[derive(Debug)]
pub struct FeederBundleAssembler {
    max_bundle_bytes: u64,
    expected_run_id: Option<String>,
    expected_feeder_name: Option<String>,
    expected_file_name: Option<String>,
    expected_total_chunks: Option<u64>,
    expected_chunk_index: u64,
    expected_total_bytes: Option<u64>,
    expected_sha256: Option<String>,
    buffer: Vec<u8>,
    finished: bool,
}

impl Default for FeederBundleAssembler {
    fn default() -> Self {
        Self::new()
    }
}

impl FeederBundleAssembler {
    /// Create a new empty assembler capped at [`DEFAULT_MAX_BUNDLE_BYTES`].
    #[must_use]
    pub fn new() -> Self {
        Self {
            max_bundle_bytes: DEFAULT_MAX_BUNDLE_BYTES,
            expected_run_id: None,
            expected_feeder_name: None,
            expected_file_name: None,
            expected_total_chunks: None,
            expected_chunk_index: 0,
            expected_total_bytes: None,
            expected_sha256: None,
            buffer: Vec::new(),
            finished: false,
        }
    }

    /// Create an assembler bound to authoritative `StartRunCommand.feeder_bundles` metadata.
    pub fn with_expected(
        max_bundle_bytes: u64,
        run_id: impl Into<String>,
        feeder_name: impl Into<String>,
        total_bytes: u64,
        sha256_hex: impl Into<String>,
    ) -> Result<Self, DataSyncError> {
        let run_id = run_id.into();
        let feeder_name = feeder_name.into();
        let sha256_hex = sha256_hex.into();
        if run_id.trim().is_empty() {
            return Err(DataSyncError::InvalidConfig(
                "FeederBundle expected run_id must not be empty".to_string(),
            ));
        }
        if feeder_name.trim().is_empty() {
            return Err(DataSyncError::InvalidConfig(
                "FeederBundle expected feeder_name must not be empty".to_string(),
            ));
        }
        if !is_valid_sha256_hex(&sha256_hex) {
            return Err(DataSyncError::InvalidConfig(format!(
                "FeederBundle '{feeder_name}' expected bundle_sha256 must be 64 lowercase hex characters"
            )));
        }
        if total_bytes > max_bundle_bytes {
            return Err(DataSyncError::BundleTooLarge {
                path: format!("feeder:{feeder_name}"),
                size_bytes: total_bytes,
                max_bytes: max_bundle_bytes,
            });
        }
        Ok(Self {
            max_bundle_bytes,
            expected_run_id: Some(run_id),
            expected_feeder_name: Some(feeder_name),
            expected_file_name: None,
            expected_total_chunks: None,
            expected_chunk_index: 0,
            expected_total_bytes: Some(total_bytes),
            expected_sha256: Some(sha256_hex),
            buffer: Vec::new(),
            finished: false,
        })
    }

    /// Number of payload bytes accepted so far.
    #[must_use]
    pub fn received_bytes(&self) -> u64 {
        u64::try_from(self.buffer.len()).unwrap_or(u64::MAX)
    }

    fn validate_header_consistency(
        &mut self,
        chunk: &pb::FeederBundleChunk,
    ) -> Result<(), DataSyncError> {
        if chunk.run_id.trim().is_empty()
            || chunk.feeder_name.trim().is_empty()
            || chunk.file_name.trim().is_empty()
        {
            return Err(DataSyncError::InvalidConfig(
                "FeederBundleChunk run_id, feeder_name, and file_name must be non-empty"
                    .to_string(),
            ));
        }
        if chunk.total_chunks == 0 {
            return Err(DataSyncError::InvalidConfig(
                "FeederBundleChunk total_chunks must be greater than 0".to_string(),
            ));
        }
        if (chunk.total_bytes == 0 && chunk.total_chunks != 1)
            || (chunk.total_bytes > 0 && chunk.total_chunks > chunk.total_bytes)
        {
            return Err(DataSyncError::InvalidConfig(format!(
                "FeederBundleChunk total_chunks {} is inconsistent with total_bytes {}",
                chunk.total_chunks, chunk.total_bytes
            )));
        }
        if chunk.data.is_empty() && !chunk.is_last {
            return Err(DataSyncError::InvalidConfig(format!(
                "non-final FeederBundleChunk {} must carry non-empty data",
                chunk.chunk_index
            )));
        }
        if !is_valid_sha256_hex(&chunk.bundle_sha256) {
            return Err(DataSyncError::InvalidConfig(
                "FeederBundleChunk bundle_sha256 must be 64 lowercase hex characters".to_string(),
            ));
        }
        if chunk.total_bytes > self.max_bundle_bytes {
            return Err(DataSyncError::BundleTooLarge {
                path: format!("feeder:{}", chunk.feeder_name),
                size_bytes: chunk.total_bytes,
                max_bytes: self.max_bundle_bytes,
            });
        }

        match &self.expected_run_id {
            Some(exp) if chunk.run_id != *exp => {
                return Err(DataSyncError::InvalidConfig(format!(
                    "FeederBundleChunk run_id '{}' does not match expected '{exp}'",
                    chunk.run_id
                )));
            }
            Some(_) => {}
            None => self.expected_run_id = Some(chunk.run_id.clone()),
        }
        match &self.expected_feeder_name {
            Some(exp) if chunk.feeder_name != *exp => {
                return Err(DataSyncError::InvalidConfig(format!(
                    "FeederBundleChunk feeder_name '{}' does not match expected '{exp}'",
                    chunk.feeder_name
                )));
            }
            Some(_) => {}
            None => self.expected_feeder_name = Some(chunk.feeder_name.clone()),
        }
        match &self.expected_file_name {
            Some(exp) if chunk.file_name != *exp => {
                return Err(DataSyncError::InvalidConfig(format!(
                    "FeederBundleChunk file_name '{}' does not match expected '{exp}'",
                    chunk.file_name
                )));
            }
            Some(_) => {}
            None => self.expected_file_name = Some(chunk.file_name.clone()),
        }
        match self.expected_total_chunks {
            Some(exp) if chunk.total_chunks != exp => {
                return Err(DataSyncError::InvalidConfig(format!(
                    "FeederBundleChunk total_chunks {} does not match expected {exp}",
                    chunk.total_chunks
                )));
            }
            Some(_) => {}
            None => self.expected_total_chunks = Some(chunk.total_chunks),
        }
        match self.expected_total_bytes {
            Some(exp) if chunk.total_bytes != exp => {
                return Err(DataSyncError::InvalidConfig(format!(
                    "FeederBundleChunk total_bytes {} does not match expected {exp}",
                    chunk.total_bytes
                )));
            }
            Some(_) => {}
            None => self.expected_total_bytes = Some(chunk.total_bytes),
        }
        match &self.expected_sha256 {
            Some(exp) if chunk.bundle_sha256 != *exp => {
                return Err(DataSyncError::BundleChecksumMismatch {
                    expected: exp.clone(),
                    actual: chunk.bundle_sha256.clone(),
                });
            }
            Some(_) => {}
            None => self.expected_sha256 = Some(chunk.bundle_sha256.clone()),
        }

        if chunk.chunk_index >= chunk.total_chunks {
            return Err(DataSyncError::InvalidConfig(format!(
                "FeederBundleChunk index {} is out of bounds for total_chunks {}",
                chunk.chunk_index, chunk.total_chunks
            )));
        }
        let expect_last = chunk.chunk_index + 1 == chunk.total_chunks;
        if chunk.is_last != expect_last {
            return Err(DataSyncError::InvalidConfig(format!(
                "FeederBundleChunk is_last={} inconsistent with index {} / total_chunks {}",
                chunk.is_last, chunk.chunk_index, chunk.total_chunks
            )));
        }
        Ok(())
    }

    /// Push a received [`pb::FeederBundleChunk`].
    ///
    /// Returns `Ok(Some(bytes))` once the final chunk arrives and SHA-256 + length verify,
    /// or `Ok(None)` if more chunks are expected. Calling again after `is_last` fails closed.
    pub fn push_chunk(
        &mut self,
        chunk: pb::FeederBundleChunk,
    ) -> Result<Option<Vec<u8>>, DataSyncError> {
        if self.finished {
            return Err(DataSyncError::InvalidConfig(
                "unexpected trailing FeederBundleChunk after final chunk".to_string(),
            ));
        }
        if chunk.data.len() > MAX_FEEDER_CHUNK_BYTES {
            return Err(DataSyncError::ChunkTooLarge {
                chunk_index: chunk.chunk_index,
                size_bytes: chunk.data.len(),
                max_bytes: MAX_FEEDER_CHUNK_BYTES,
            });
        }
        if chunk.chunk_index != self.expected_chunk_index {
            return Err(DataSyncError::UnexpectedChunkIndex {
                expected: self.expected_chunk_index,
                actual: chunk.chunk_index,
            });
        }
        self.validate_header_consistency(&chunk)?;

        let expected_total = self.expected_total_bytes.unwrap_or(0);
        let chunk_len = u64::try_from(chunk.data.len()).unwrap_or(u64::MAX);
        let next_len = self.received_bytes().saturating_add(chunk_len);
        if next_len > self.max_bundle_bytes {
            return Err(DataSyncError::BundleTooLarge {
                path: format!("feeder:{}", chunk.feeder_name),
                size_bytes: next_len,
                max_bytes: self.max_bundle_bytes,
            });
        }
        if next_len > expected_total {
            return Err(DataSyncError::IncompleteBundle {
                received: next_len,
                expected: expected_total,
            });
        }

        if chunk.chunk_index == 0 {
            let cap = usize::try_from(
                expected_total
                    .min(self.max_bundle_bytes)
                    .min(MAX_FEEDER_CHUNK_BYTES as u64),
            )
            .unwrap_or(0);
            if cap > self.buffer.capacity() {
                self.buffer.reserve(cap - self.buffer.len());
            }
        }

        self.buffer.extend_from_slice(&chunk.data);
        self.expected_chunk_index = self.expected_chunk_index.saturating_add(1);

        if chunk.is_last {
            self.finished = true;
            let received = self.received_bytes();
            if received != expected_total {
                return Err(DataSyncError::IncompleteBundle {
                    received,
                    expected: expected_total,
                });
            }
            if let Some(total_chunks) = self.expected_total_chunks
                && self.expected_chunk_index != total_chunks
            {
                return Err(DataSyncError::IncompleteBundle {
                    received,
                    expected: expected_total,
                });
            }
            let expected_sha = self.expected_sha256.as_deref().ok_or_else(|| {
                DataSyncError::InvalidConfig(
                    "FeederBundleChunk missing expected bundle_sha256".to_string(),
                )
            })?;
            let actual_sha = sha256_hex(&self.buffer);
            if actual_sha != expected_sha {
                return Err(DataSyncError::BundleChecksumMismatch {
                    expected: expected_sha.to_string(),
                    actual: actual_sha,
                });
            }
            return Ok(Some(std::mem::take(&mut self.buffer)));
        }

        Ok(None)
    }
}

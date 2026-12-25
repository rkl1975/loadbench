use std::path::Path;

use loadbench_core::util::crypto::sha256_hex;

use crate::data_sync::DataSyncError;
use crate::pb;

/// Default maximum local feeder bundle size (`50 MB`).
pub const DEFAULT_MAX_BUNDLE_BYTES: u64 = 50 * 1024 * 1024;

/// Maximum gRPC feeder bundle chunk size (`1 MB`).
pub const MAX_FEEDER_CHUNK_BYTES: usize = 1024 * 1024;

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

/// A local feeder bundle split into `<= 1 MB` chunks for gRPC streaming.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FeederBundle {
    pub feeder_name: String,
    pub file_name: String,
    pub total_bytes: u64,
    pub sha256_hex: String,
    pub chunks: Vec<Vec<u8>>,
}

impl FeederBundle {
    /// Split in-memory feeder `data` into `<= 1 MB` chunks, enforcing `max_bundle_bytes`
    /// when `has_shared_storage` is `false`.
    pub fn from_bytes(
        feeder_name: impl Into<String>,
        file_name: impl Into<String>,
        data: &[u8],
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

        let sha256_hex = sha256_hex(data);
        let chunks = if data.is_empty() {
            vec![Vec::new()]
        } else {
            data.chunks(MAX_FEEDER_CHUNK_BYTES)
                .map(|c| c.to_vec())
                .collect()
        };

        Ok(Self {
            feeder_name,
            file_name,
            total_bytes,
            sha256_hex,
            chunks,
        })
    }

    /// Read a local feeder file and split it into `<= 1 MB` chunks, rejecting files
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
        Self::from_bytes(
            feeder_name,
            file_name,
            &data,
            max_bundle_bytes,
            has_shared_storage,
        )
    }

    /// Convert this bundle into protobuf [`pb::FeederBundleChunk`] messages (`<= 1 MB` each).
    #[must_use]
    pub fn to_proto_chunks(&self, run_id: &str) -> Vec<pb::FeederBundleChunk> {
        let total_chunks = u64::try_from(self.chunks.len()).unwrap_or(u64::MAX);
        self.chunks
            .iter()
            .enumerate()
            .map(|(idx, data)| {
                let chunk_index = u64::try_from(idx).unwrap_or(u64::MAX);
                pb::FeederBundleChunk {
                    run_id: run_id.to_string(),
                    feeder_name: self.feeder_name.clone(),
                    file_name: self.file_name.clone(),
                    chunk_index,
                    total_chunks,
                    total_bytes: self.total_bytes,
                    bundle_sha256: self.sha256_hex.clone(),
                    data: data.clone(),
                    is_last: idx + 1 == self.chunks.len(),
                }
            })
            .collect()
    }
}

/// Worker-side reassembler for `<= 1 MB` [`pb::FeederBundleChunk`] gRPC streams.
#[derive(Debug, Default)]
pub struct FeederBundleAssembler {
    expected_chunk_index: u64,
    expected_total_bytes: Option<u64>,
    expected_sha256: Option<String>,
    buffer: Vec<u8>,
}

impl FeederBundleAssembler {
    /// Create a new empty assembler.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Push a received [`pb::FeederBundleChunk`].
    ///
    /// Returns `Ok(Some(bytes))` once the final chunk arrives and SHA-256 + length verify,
    /// or `Ok(None)` if more chunks are expected.
    pub fn push_chunk(
        &mut self,
        chunk: pb::FeederBundleChunk,
    ) -> Result<Option<Vec<u8>>, DataSyncError> {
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
        if self.expected_total_bytes.is_none() {
            self.expected_total_bytes = Some(chunk.total_bytes);
            self.expected_sha256 = Some(chunk.bundle_sha256.clone());
            if let Ok(cap) = usize::try_from(chunk.total_bytes) {
                self.buffer.reserve(cap);
            }
        }

        self.buffer.extend_from_slice(&chunk.data);
        self.expected_chunk_index = self.expected_chunk_index.saturating_add(1);

        if chunk.is_last {
            let received = u64::try_from(self.buffer.len()).unwrap_or(u64::MAX);
            let expected = self.expected_total_bytes.unwrap_or(0);
            if received != expected {
                return Err(DataSyncError::IncompleteBundle { received, expected });
            }
            let actual_sha = sha256_hex(&self.buffer);
            if let Some(expected_sha) = &self.expected_sha256
                && !expected_sha.is_empty()
                && actual_sha != *expected_sha
            {
                return Err(DataSyncError::BundleChecksumMismatch {
                    expected: expected_sha.clone(),
                    actual: actual_sha,
                });
            }
            return Ok(Some(std::mem::take(&mut self.buffer)));
        }

        Ok(None)
    }
}

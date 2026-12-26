use loadbench_core::util::crypto::sha256_hex;

use super::feeder_bundle::{DEFAULT_MAX_BUNDLE_BYTES, MAX_FEEDER_CHUNK_BYTES};
use crate::data_sync::DataSyncError;
use crate::pb;

/// Maximum inline `ProtoBundle` size embedded directly in `StartRunCommand` (`1 MB`).
pub const MAX_PROTO_INLINE_BYTES: usize = MAX_FEEDER_CHUNK_BYTES;

/// Pre-compiled gRPC `FileDescriptorSet` bundle, inlineable `<= 1 MiB` or chunked `> 1 MiB`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ProtoBundleData {
    pub bundle_id: String,
    pub total_bytes: u64,
    pub sha256_hex: String,
    pub chunks: Vec<Vec<u8>>,
}

impl ProtoBundleData {
    /// Package compiled `FileDescriptorSet` bytes, enforcing `max_bundle_bytes`.
    pub fn from_bytes(
        bundle_id: impl Into<String>,
        data: &[u8],
        max_bundle_bytes: u64,
    ) -> Result<Self, DataSyncError> {
        let bundle_id = bundle_id.into();
        let total_bytes = u64::try_from(data.len()).unwrap_or(u64::MAX);
        if total_bytes > max_bundle_bytes {
            return Err(DataSyncError::BundleTooLarge {
                path: format!("proto-bundle:{bundle_id}"),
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
            bundle_id,
            total_bytes,
            sha256_hex,
            chunks,
        })
    }

    /// Build a [`pb::ProtoBundle`] descriptor: inline if `<= 1 MiB`, otherwise `streamed = true`.
    #[must_use]
    pub fn to_proto_bundle(&self) -> pb::ProtoBundle {
        if self.total_bytes <= MAX_PROTO_INLINE_BYTES as u64 && self.chunks.len() == 1 {
            pb::ProtoBundle {
                bundle_id: self.bundle_id.clone(),
                total_bytes: self.total_bytes,
                bundle_sha256: self.sha256_hex.clone(),
                descriptor_set_bytes: self.chunks[0].clone(),
                streamed: false,
            }
        } else {
            pb::ProtoBundle {
                bundle_id: self.bundle_id.clone(),
                total_bytes: self.total_bytes,
                bundle_sha256: self.sha256_hex.clone(),
                descriptor_set_bytes: Vec::new(),
                streamed: true,
            }
        }
    }

    /// Convert this bundle into `<= 1 MiB` [`pb::ProtoBundleChunk`] messages for `StreamProtoBundle`.
    #[must_use]
    pub fn to_proto_chunks(&self, run_id: &str) -> Vec<pb::ProtoBundleChunk> {
        let total_chunks = u64::try_from(self.chunks.len()).unwrap_or(u64::MAX);
        self.chunks
            .iter()
            .enumerate()
            .map(|(idx, data)| {
                let chunk_index = u64::try_from(idx).unwrap_or(u64::MAX);
                pb::ProtoBundleChunk {
                    run_id: run_id.to_string(),
                    bundle_id: self.bundle_id.clone(),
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

/// Verify an inline [`pb::ProtoBundle`] length, bounds, and non-empty SHA-256 checksum and return its bytes.
pub fn verify_inline_proto_bundle(bundle: &pb::ProtoBundle) -> Result<Vec<u8>, DataSyncError> {
    verify_inline_proto_bundle_with_limit(bundle, DEFAULT_MAX_BUNDLE_BYTES)
}

/// Like [`verify_inline_proto_bundle`], enforcing an explicit `max_bundle_bytes` ceiling.
pub fn verify_inline_proto_bundle_with_limit(
    bundle: &pb::ProtoBundle,
    max_bundle_bytes: u64,
) -> Result<Vec<u8>, DataSyncError> {
    if bundle.streamed {
        return Err(DataSyncError::InvalidConfig(
            "inline ProtoBundle cannot have streamed=true".to_string(),
        ));
    }
    if bundle.bundle_sha256.trim().is_empty() {
        return Err(DataSyncError::InvalidConfig(
            "ProtoBundle must include a non-empty bundle_sha256".to_string(),
        ));
    }
    if bundle.total_bytes > max_bundle_bytes {
        return Err(DataSyncError::BundleTooLarge {
            path: format!("proto-bundle:{}", bundle.bundle_id),
            size_bytes: bundle.total_bytes,
            max_bytes: max_bundle_bytes,
        });
    }
    let received = u64::try_from(bundle.descriptor_set_bytes.len()).unwrap_or(u64::MAX);
    if received > max_bundle_bytes {
        return Err(DataSyncError::BundleTooLarge {
            path: format!("proto-bundle:{}", bundle.bundle_id),
            size_bytes: received,
            max_bytes: max_bundle_bytes,
        });
    }
    if received != bundle.total_bytes {
        return Err(DataSyncError::IncompleteBundle {
            received,
            expected: bundle.total_bytes,
        });
    }
    let actual_sha = sha256_hex(&bundle.descriptor_set_bytes);
    if actual_sha != bundle.bundle_sha256 {
        return Err(DataSyncError::BundleChecksumMismatch {
            expected: bundle.bundle_sha256.clone(),
            actual: actual_sha,
        });
    }
    Ok(bundle.descriptor_set_bytes.clone())
}

/// Worker-side reassembler for `<= 1 MiB` [`pb::ProtoBundleChunk`] gRPC streams.
#[derive(Debug)]
pub struct ProtoBundleAssembler {
    max_bundle_bytes: u64,
    expected_chunk_index: u64,
    expected_total_bytes: Option<u64>,
    expected_sha256: Option<String>,
    buffer: Vec<u8>,
}

impl Default for ProtoBundleAssembler {
    fn default() -> Self {
        Self::new()
    }
}

impl ProtoBundleAssembler {
    #[must_use]
    pub fn new() -> Self {
        Self::with_max_bundle_bytes(DEFAULT_MAX_BUNDLE_BYTES)
    }

    #[must_use]
    pub fn with_max_bundle_bytes(max_bundle_bytes: u64) -> Self {
        Self {
            max_bundle_bytes,
            expected_chunk_index: 0,
            expected_total_bytes: None,
            expected_sha256: None,
            buffer: Vec::new(),
        }
    }

    pub fn with_expected(
        max_bundle_bytes: u64,
        total_bytes: u64,
        sha256_hex: impl Into<String>,
    ) -> Result<Self, DataSyncError> {
        let sha256 = sha256_hex.into();
        if sha256.trim().is_empty() {
            return Err(DataSyncError::InvalidConfig(
                "ProtoBundle must include a non-empty bundle_sha256".to_string(),
            ));
        }
        if total_bytes > max_bundle_bytes {
            return Err(DataSyncError::BundleTooLarge {
                path: "proto-bundle".to_string(),
                size_bytes: total_bytes,
                max_bytes: max_bundle_bytes,
            });
        }
        Ok(Self {
            max_bundle_bytes,
            expected_chunk_index: 0,
            expected_total_bytes: Some(total_bytes),
            expected_sha256: Some(sha256),
            buffer: Vec::new(),
        })
    }

    #[must_use]
    pub fn received_bytes(&self) -> u64 {
        u64::try_from(self.buffer.len()).unwrap_or(u64::MAX)
    }

    /// Push a received [`pb::ProtoBundleChunk`].
    ///
    /// Returns `Ok(Some(bytes))` once the final chunk arrives and SHA-256 + length verify.
    pub fn push_chunk(
        &mut self,
        chunk: pb::ProtoBundleChunk,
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
        if chunk.bundle_sha256.trim().is_empty() {
            return Err(DataSyncError::InvalidConfig(
                "ProtoBundleChunk must include a non-empty bundle_sha256".to_string(),
            ));
        }
        if chunk.total_bytes > self.max_bundle_bytes {
            return Err(DataSyncError::BundleTooLarge {
                path: format!("proto-bundle:{}", chunk.bundle_id),
                size_bytes: chunk.total_bytes,
                max_bytes: self.max_bundle_bytes,
            });
        }

        if let Some(expected_total) = self.expected_total_bytes {
            if chunk.total_bytes != expected_total {
                return Err(DataSyncError::InvalidConfig(format!(
                    "ProtoBundleChunk total_bytes {} does not match expected {}",
                    chunk.total_bytes, expected_total
                )));
            }
        } else {
            self.expected_total_bytes = Some(chunk.total_bytes);
        }

        if let Some(expected_sha) = &self.expected_sha256 {
            if chunk.bundle_sha256 != *expected_sha {
                return Err(DataSyncError::BundleChecksumMismatch {
                    expected: expected_sha.clone(),
                    actual: chunk.bundle_sha256,
                });
            }
        } else {
            self.expected_sha256 = Some(chunk.bundle_sha256);
        }

        if chunk.chunk_index == 0
            && let Ok(cap) = usize::try_from(chunk.total_bytes.min(self.max_bundle_bytes))
            && cap > self.buffer.capacity()
        {
            self.buffer.reserve(cap - self.buffer.len());
        }

        let expected_total = self.expected_total_bytes.unwrap_or(0);
        let chunk_len = u64::try_from(chunk.data.len()).unwrap_or(u64::MAX);
        let next_len = self.received_bytes().saturating_add(chunk_len);
        if next_len > self.max_bundle_bytes {
            return Err(DataSyncError::BundleTooLarge {
                path: format!("proto-bundle:{}", chunk.bundle_id),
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

        self.buffer.extend_from_slice(&chunk.data);
        self.expected_chunk_index = self.expected_chunk_index.saturating_add(1);

        if chunk.is_last {
            let received = self.received_bytes();
            if received != expected_total {
                return Err(DataSyncError::IncompleteBundle {
                    received,
                    expected: expected_total,
                });
            }
            if chunk.total_chunks > 0 && self.expected_chunk_index != chunk.total_chunks {
                return Err(DataSyncError::IncompleteBundle {
                    received,
                    expected: expected_total,
                });
            }
            let expected_sha = self.expected_sha256.as_deref().ok_or_else(|| {
                DataSyncError::InvalidConfig(
                    "ProtoBundleChunk missing expected bundle_sha256".to_string(),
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

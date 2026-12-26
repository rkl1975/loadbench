//! Cluster data synchronization:
//! - Coordinator-side `setup` / `teardown` / `auth.refresh_interval` orchestration
//!   propagating secrets via [`SecretSet`] into worker `arc-swap` taint sets.
//! - `<= 1 MB` chunked gRPC feeder bundle streaming (`--max-bundle-bytes` default 50 MB,
//!   rejecting `> 50 MB` local files without shared/object storage with exit code `3`).
//! - `per_vu` `global_vu_offset` assignment across workers.
//! - `unique` dynamic batch leasing with crashed-lease quarantine.

mod bundles;
mod lifecycle;
mod llm_policy;
mod secrets;
mod unique_lease;
mod wasm;

#[cfg(test)]
mod tests;

use loadbench_core::config::ConfigError;
use loadbench_core::engine::lifecycle::LifecycleError;
use thiserror::Error;

pub(crate) use bundles::is_valid_sha256_hex;
pub use bundles::{
    DEFAULT_MAX_BUNDLE_BYTES, FeederBundle, FeederBundleAssembler, MAX_FEEDER_CHUNK_BYTES,
    MAX_PROTO_INLINE_BYTES, ProtoBundleAssembler, ProtoBundleData, is_remote_feeder_uri,
    prepare_worker_spec, validate_local_bundle_size, verify_inline_proto_bundle,
    verify_inline_proto_bundle_with_limit,
};
pub use lifecycle::{CoordinatorAuthHandle, CoordinatorLifecycleOrchestrator};
pub use llm_policy::{
    apply_coordinator_llm_policy, apply_worker_llm_policy, assign_global_vu_offsets,
    coordinator_llm_preflight, llm_pricing_to_proto, shard_cost_cap_nano,
};
pub use loadbench_core::util::crypto::{sha256_hex, sha256_hex as wasm_sha256_hex};
pub use secrets::{
    SECRET_KEY_AWS_ACCESS_KEY_ID, SECRET_KEY_AWS_SECRET_ACCESS_KEY, SECRET_KEY_AWS_SESSION_TOKEN,
    SECRET_KEY_AWS_WEB_IDENTITY_TOKEN, SECRET_KEY_MTLS_CLIENT_CERT_PEM,
    SECRET_KEY_MTLS_CLIENT_KEY_PEM, SecretEntry, SecretSet, WorkerSecretStore,
    collect_aws_sigv4_secret_entries, collect_worker_spec_secrets,
};
pub use unique_lease::{
    BatchLease, LeaseExpiryReport, QuarantinedBatch, RowRange, UniqueBatchLeaser,
};
pub use wasm::{
    MAX_WASM_BUNDLE_MODULE_BYTES, WASM_BUNDLE_CHUNK_BYTES, WASM_CONTENT_REF_PREFIX, WasmBundle,
    parse_wasm_content_ref, prepare_worker_spec_with_wasm, worker_spec_wasm_hashes,
};

/// Deterministic CLI exit code for pre-flight rejections (e.g. `> 50 MB` local feeder).
pub const EXIT_CODE_PREFLIGHT_REJECTED: u8 = 3;

/// Errors raised during cluster data synchronization, bundle streaming, or lifecycle orchestration.
#[derive(Debug, Error)]
pub enum DataSyncError {
    #[error(
        "local feeder '{path}' is {size_bytes} bytes, exceeding --max-bundle-bytes ({max_bytes} bytes) without shared/object storage"
    )]
    BundleTooLarge {
        path: String,
        size_bytes: u64,
        max_bytes: u64,
    },

    #[error("feeder chunk {chunk_index} size {size_bytes} exceeds 1 MB limit ({max_bytes})")]
    ChunkTooLarge {
        chunk_index: u64,
        size_bytes: usize,
        max_bytes: usize,
    },

    #[error("unexpected chunk index {actual}, expected {expected}")]
    UnexpectedChunkIndex { expected: u64, actual: u64 },

    #[error("feeder bundle SHA-256 mismatch: expected '{expected}', got '{actual}'")]
    BundleChecksumMismatch { expected: String, actual: String },

    #[error("incomplete feeder bundle: received {received} bytes, expected {expected} bytes")]
    IncompleteBundle { received: u64, expected: u64 },

    #[error("lifecycle error: {0}")]
    Lifecycle(#[from] LifecycleError),

    #[error("configuration error: {0}")]
    Config(#[from] ConfigError),

    #[error("I/O error: {0}")]
    Io(#[from] std::io::Error),

    #[error("invalid data sync configuration: {0}")]
    InvalidConfig(String),
}

impl DataSyncError {
    /// Deterministic CLI exit code for this error (`3` for pre-flight rejections, `4` otherwise).
    #[must_use]
    pub const fn exit_code(&self) -> u8 {
        match self {
            Self::BundleTooLarge { .. } | Self::InvalidConfig(_) => EXIT_CODE_PREFLIGHT_REJECTED,
            _ => 4,
        }
    }
}

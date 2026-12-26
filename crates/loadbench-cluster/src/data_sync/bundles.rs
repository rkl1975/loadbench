//! Chunked feeder and gRPC `ProtoBundle` streaming, SHA-256 verification, and worker spec sanitization.

mod feeder_bundle;
mod proto_bundle;
mod rhai_inline;

pub(crate) use feeder_bundle::is_valid_sha256_hex;
pub use feeder_bundle::{
    DEFAULT_MAX_BUNDLE_BYTES, FeederBundle, FeederBundleAssembler, MAX_FEEDER_CHUNK_BYTES,
    is_remote_feeder_uri, validate_local_bundle_size,
};
pub use proto_bundle::{
    MAX_PROTO_INLINE_BYTES, ProtoBundleAssembler, ProtoBundleData, verify_inline_proto_bundle,
    verify_inline_proto_bundle_with_limit,
};
pub use rhai_inline::prepare_worker_spec;

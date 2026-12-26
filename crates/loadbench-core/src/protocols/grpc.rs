//! Zero-compile dynamic gRPC client via `protox`, `prost-reflect` (`DynamicMessage`),
//! and `tonic-reflection` with a custom `tonic::codec::Codec` supporting unary and
//! streaming RPCs, routed through `loadbench-core`'s SSRF-pinned `ProtocolConnector`
//! and `EffectivePolicy`.

mod cap_descriptors;
mod client;
mod codec;
mod connector;
mod descriptors;
mod reflection;
mod runner;

pub use protox::file::{
    ChainFileResolver, File as ProtoxFile, FileResolver as ProtoxFileResolver, GoogleFileResolver,
};

pub use cap_descriptors::load_descriptor_pool_from_cap_dir;
pub use client::{
    DynamicGrpcClient, DynamicGrpcStream, GrpcJsonCallOutcome, GrpcStreamOptions,
    GrpcStreamOutcome, GrpcUnaryResponse, MAX_INTERVAL_SAMPLES, MAX_RETAINED_STREAM_BYTES,
    MAX_RETAINED_STREAM_MESSAGES, grpc_code_to_status_class,
};
pub use codec::{
    DynamicCodec, DynamicDecoder, DynamicEncoder, dynamic_message_to_json, json_to_dynamic_message,
};
pub use descriptors::{
    CapStdFileResolver, MAX_DESCRIPTOR_BYTES, encode_descriptor_pool,
    load_descriptor_pool_from_bytes, load_descriptor_pool_from_cap_handles,
    load_descriptor_pool_from_proto_files, load_descriptor_pool_from_proto_source,
    load_descriptor_pool_with_resolver, merge_descriptor_sets, read_descriptor_set_file,
    resolve_grpc_descriptor_bytes, resolve_method_in_pool,
};
pub use reflection::{MAX_REFLECTION_BYTES, MAX_REFLECTION_FILES, MAX_REFLECTION_ROUNDS};
pub use runner::{GrpcConfig, GrpcRunSummary, run_grpc_scenario};

#[cfg(test)]
#[path = "grpc_tests.rs"]
mod tests;

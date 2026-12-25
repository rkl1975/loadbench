#[allow(clippy::module_inception)]
mod client;
mod stream;

pub use client::DynamicGrpcClient;
pub(super) use stream::status_to_protocol_error;
pub use stream::{
    DynamicGrpcStream, GrpcJsonCallOutcome, GrpcStreamOptions, GrpcStreamOutcome,
    GrpcUnaryResponse, MAX_INTERVAL_SAMPLES, MAX_RETAINED_STREAM_BYTES,
    MAX_RETAINED_STREAM_MESSAGES, grpc_code_to_status_class,
};

//! Protocol extensions behind the `protocols` Cargo feature:
//! WebSockets (`ws`) via `tokio-tungstenite` and zero-copy General SSE (`sse`) over `hyper`,
//! both routed through `loadbench-core`'s SSRF-pinned connector and `EffectivePolicy`.

pub mod connector;
#[cfg(feature = "protocols")]
pub mod grpc;
#[cfg(feature = "http3")]
pub mod h3;
#[cfg(feature = "llm")]
pub mod llm;
#[cfg(feature = "llm")]
pub use llm::{conversation as llm_conversation, request as llm_request, tools as llm_tools};
#[cfg(feature = "llm")]
pub mod mcp_client;
#[cfg(feature = "protocols")]
pub mod sse;
#[cfg(feature = "protocols")]
pub mod ws;

pub use crate::safety::ssrf_policy_from_effective;
#[cfg(feature = "protocols")]
pub use connector::{CappedResponse, StreamingResponse};
pub use connector::{PinnedDial, PinnedStream, ProtocolConnector, ProtocolError};
#[cfg(feature = "protocols")]
pub use grpc::{
    CapStdFileResolver, ChainFileResolver, DynamicCodec, DynamicGrpcClient, DynamicGrpcStream,
    GoogleFileResolver, GrpcConfig, GrpcJsonCallOutcome, GrpcRunSummary, GrpcStreamOptions,
    GrpcStreamOutcome, GrpcUnaryResponse, MAX_DESCRIPTOR_BYTES, MAX_REFLECTION_BYTES,
    MAX_REFLECTION_FILES, MAX_REFLECTION_ROUNDS, MAX_RETAINED_STREAM_MESSAGES, ProtoxFile,
    ProtoxFileResolver, dynamic_message_to_json, encode_descriptor_pool, grpc_code_to_status_class,
    json_to_dynamic_message, load_descriptor_pool_from_bytes, load_descriptor_pool_from_cap_dir,
    load_descriptor_pool_from_cap_handles, load_descriptor_pool_from_proto_files,
    load_descriptor_pool_from_proto_source, load_descriptor_pool_with_resolver,
    merge_descriptor_sets, read_descriptor_set_file, resolve_grpc_descriptor_bytes,
    resolve_method_in_pool,
};
#[cfg(feature = "http3")]
pub use h3::{
    AltSvcEntry, H3Client, H3Config, H3Response, H3RunSummary, H3TimingRecorder,
    MAX_H3_RESPONSE_BODY_BYTES, parse_alt_svc, parse_alt_svc_headers, run_h3_request,
    run_h3_requests, supports_h3_alt_svc,
};
#[cfg(feature = "protocols")]
pub use sse::{
    MAX_RETAINED_SSE_BYTES, MAX_RETAINED_SSE_EVENTS, SseConfig, SseEvent, SseFramer, SseObserver,
    SseStreamSummary, run_sse_stream, run_sse_stream_observed,
};
#[cfg(feature = "protocols")]
pub use ws::{
    GRAPHQL_TRANSPORT_WS, GraphQlWsOutcome, GraphQlWsRequest, MAX_RETAINED_SUBSCRIPTION_BYTES,
    MAX_RETAINED_SUBSCRIPTION_EVENTS, WsConfig, WsConnection, WsRunSummary,
    run_graphql_subscription, run_ws_scenario,
};

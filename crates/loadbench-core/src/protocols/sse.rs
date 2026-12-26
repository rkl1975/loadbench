//! Zero-copy General SSE framer over `hyper` (`Accept-Encoding: identity`)
//! timestamping events at `poll_frame()` arrival for TTFE, inter-event latency,
//! event throughput, and stream completion.

mod framer;
mod stream;

pub use framer::{
    MAX_RETAINED_SSE_BYTES, MAX_RETAINED_SSE_EVENTS, MAX_SSE_EVENT_BYTES, SseEvent, SseFramer,
};
#[cfg(feature = "llm")]
pub(crate) use stream::run_sse_stream_observed_with_loopback;
pub use stream::{
    SseConfig, SseObserver, SseStreamSummary, run_sse_stream, run_sse_stream_observed,
};

#[cfg(test)]
use {
    bytes::Bytes,
    std::time::{Duration, Instant},
};

#[cfg(test)]
#[path = "sse_tests.rs"]
mod tests;

//! Shared SSRF-pinned stream connector and `ProtocolError` for WebSocket, SSE, gRPC, and HTTP/3.

mod dialer;
mod types;

pub use dialer::ProtocolConnector;
#[cfg(feature = "protocols")]
pub use types::{CappedResponse, StreamingResponse};
pub use types::{PinnedDial, PinnedStream, ProtocolError};

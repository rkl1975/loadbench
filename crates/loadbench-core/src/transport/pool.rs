//! Explicit `hyper::client::conn::{http1, http2}` transport, `tokio-rustls` (`ring`),
//! connection pooling, `cookie_store`, multipart bodies, cold-handshake timings, and timeouts.

mod client;
mod cookies;
mod multipart;
mod shutdown;
mod types;

#[cfg(feature = "protocols")]
pub(crate) use client::TokioExecutor;
#[cfg(any(feature = "protocols", feature = "telemetry"))]
pub(crate) use client::TokioIo;
#[cfg(feature = "telemetry")]
pub(crate) use client::TokioTimer;
#[cfg(any(feature = "protocols", feature = "http3"))]
pub(crate) use client::build_client_config;
pub use client::{TransportPool, validate_tls_options};
pub use cookies::VuCookieJar;
pub use multipart::{MultipartForm, MultipartPart};
pub use shutdown::ShutdownController;
pub use types::{
    HandshakeTimings, HttpProtocol, MAX_RESPONSE_BODY_BYTES, PoolMode, RequestBody, TimeoutPhase,
    TlsOptions, TransportConfig, TransportError, TransportRequest, TransportResponse,
    TransportTimeouts, header_map_from_pairs, install_rustls_ring_provider, rustls_ring_provider,
};

#[cfg(test)]
mod reset_tests;
#[cfg(test)]
mod scheme_isolation_tests;

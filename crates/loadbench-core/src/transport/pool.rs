//! Explicit `hyper::client::conn::{http1, http2}` transport, `tokio-rustls` (`ring`),
//! connection pooling, `cookie_store`, multipart bodies, cold-handshake timings, and timeouts.

mod client;
mod multipart;
mod shutdown;
mod types;

pub(crate) use client::{
    TokioExecutor, TokioIo, build_client_config, build_client_config_with_resolver,
};
pub use client::{TransportPool, validate_tls_options};
pub use multipart::{MultipartForm, MultipartPart, VuCookieJar};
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

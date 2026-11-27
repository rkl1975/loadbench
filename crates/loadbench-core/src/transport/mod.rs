//! Instrumented `hyper` 1.x HTTP/1.1 + H2 transport with `tokio-rustls` (`ring`),
//! `hickory-resolver`, `cookie_store`, cold-handshake-only timings, and timeouts.

pub mod dns;
pub mod pool;
pub mod redirect;

pub use dns::{DnsError, DnsMode, DnsResolver, ResolvedAddress, SharedDnsResolver};
pub use pool::{
    HandshakeTimings, HttpProtocol, MultipartForm, MultipartPart, PoolMode, RequestBody,
    ShutdownController, TimeoutPhase, TlsOptions, TransportConfig, TransportError, TransportPool,
    TransportRequest, TransportResponse, TransportTimeouts, VuCookieJar, header_map_from_pairs,
    install_rustls_ring_provider,
};
pub use redirect::execute_with_redirects;

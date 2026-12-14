//! Instrumented `hyper` 1.x HTTP/1.1 + H2 transport with `tokio-rustls` (`ring`),
//! `hickory-resolver`, `cookie_store`, cold-handshake-only timings, and timeouts.

pub mod aws_credentials;
pub mod azure;
pub mod client_cert;
pub mod dns;
pub mod pool;
pub mod redirect;
pub mod sigv4;
pub mod trace;
pub mod transport_auth;

pub use aws_credentials::{
    AwsCredentialEndpoints, AwsCredentialError, AwsCredentialProvider, AwsCredentialProviderOptions,
};
pub use client_cert::{ClientCertError, RotatingClientCert};
pub use transport_auth::{
    SigV4RequestSigner, TransportAuth, TransportAuthError, TransportAuthOptions,
    TransportAuthTasks, build_transport_auth,
};

pub use dns::{DnsError, DnsMode, DnsResolver, ResolvedAddress, SharedDnsResolver};
pub use pool::{
    HandshakeTimings, HttpProtocol, MAX_RESPONSE_BODY_BYTES, MultipartForm, MultipartPart,
    PoolMode, RequestBody, ShutdownController, TimeoutPhase, TlsOptions, TransportConfig,
    TransportError, TransportPool, TransportRequest, TransportResponse, TransportTimeouts,
    VuCookieJar, header_map_from_pairs, install_rustls_ring_provider, rustls_ring_provider,
    validate_tls_options,
};
pub use redirect::{RedirectHop, execute_with_redirects, prepare_redirect_hop};
pub use trace::{
    TRACEPARENT_HEADER, TraceContext, X_REQUEST_ID_HEADER, generate_request_id,
    generate_traceparent, inject_trace_headers, is_valid_traceparent,
};

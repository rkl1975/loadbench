//! `hyper` 1.x HTTP/1.1 + H2 connection pool, TLS client builder, and Tokio I/O adapters.

#[allow(clippy::module_inception)]
mod client;
mod dial;
mod hyper_io;
mod tls;

#[cfg(test)]
pub(super) use self::client::PoolKey;
pub use self::client::TransportPool;
#[cfg(feature = "protocols")]
pub(crate) use self::hyper_io::TokioExecutor;
#[cfg(any(feature = "protocols", feature = "telemetry"))]
pub(crate) use self::hyper_io::TokioIo;
#[cfg(feature = "telemetry")]
pub(crate) use self::hyper_io::TokioTimer;
#[cfg(any(feature = "protocols", feature = "http3"))]
pub(crate) use self::tls::build_client_config;
pub use self::tls::validate_tls_options;

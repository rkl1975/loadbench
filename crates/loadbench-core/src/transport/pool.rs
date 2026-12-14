//! Explicit `hyper::client::conn::{http1, http2}` transport, `tokio-rustls` (`ring`),
//! connection pooling, `cookie_store`, multipart bodies, cold-handshake timings, and timeouts.

mod client;
mod multipart;
mod shutdown;
mod types;

#[cfg(feature = "protocols")]
pub(crate) use client::TokioExecutor;
#[cfg(any(feature = "protocols", feature = "telemetry"))]
pub(crate) use client::TokioIo;
#[cfg(any(feature = "protocols", feature = "http3"))]
pub(crate) use client::build_client_config;
pub use client::{TransportPool, validate_tls_options};
pub use multipart::{MultipartForm, MultipartPart, VuCookieJar};
pub use shutdown::ShutdownController;
pub use types::{
    HandshakeTimings, HttpProtocol, MAX_RESPONSE_BODY_BYTES, PoolMode, RequestBody, TimeoutPhase,
    TlsOptions, TransportConfig, TransportError, TransportRequest, TransportResponse,
    TransportTimeouts, header_map_from_pairs, install_rustls_ring_provider, rustls_ring_provider,
};

#[cfg(test)]
use client::PoolKey;
#[cfg(test)]
use http::header::{COOKIE, SET_COOKIE};
#[cfg(test)]
use http::{HeaderMap, HeaderValue};
#[cfg(test)]
use std::sync::Arc;
#[cfg(test)]
use tokio::sync::Mutex;
#[cfg(test)]
use url::Url;

#[cfg(test)]
mod reset_tests {
    use super::*;
    use crate::transport::dns::{DnsMode, DnsResolver};

    #[test]
    fn cookie_jar_clear_drops_all_cookies() {
        let jar = VuCookieJar::new();
        let url = Url::parse("https://api.example.com/x").unwrap();
        let mut resp = HeaderMap::new();
        resp.append(SET_COOKIE, HeaderValue::from_static("sid=abc123; Path=/"));
        jar.store_response_cookies(&url, &resp);
        let mut req = HeaderMap::new();
        jar.apply_request_cookies(&url, &mut req);
        assert!(req.contains_key(COOKIE));

        jar.clear();
        let mut req = HeaderMap::new();
        jar.apply_request_cookies(&url, &mut req);
        assert!(!req.contains_key(COOKIE));
    }

    #[tokio::test]
    async fn transport_pool_clear_drops_slots_and_tls_configs() {
        let dns = Arc::new(DnsResolver::new(DnsMode::Cache).unwrap());
        let pool =
            TransportPool::new(TransportConfig::default(), dns, ShutdownController::new()).unwrap();
        pool.tls_config_for_origin("api.example.com", 443).unwrap();
        pool.pool.lock().await.insert(
            PoolKey::Pooled {
                slot: 0,
                authority: "api.example.com:443".to_string(),
            },
            Arc::new(Mutex::new(None)),
        );
        assert_eq!(pool.open_connections(), 1);

        assert_eq!(pool.clear().await, 1);
        assert_eq!(pool.open_connections(), 0);
        assert!(pool.origin_tls_configs.read().unwrap().is_empty());
        assert_eq!(pool.clear().await, 0);
    }
}

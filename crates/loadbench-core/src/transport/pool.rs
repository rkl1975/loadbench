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
                scheme: "https".to_string(),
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

#[cfg(test)]
mod scheme_isolation_tests {
    use super::*;
    use crate::transport::dns::{DnsMode, DnsResolver};

    #[tokio::test]
    async fn transport_pool_does_not_reuse_plaintext_connection_for_https() {
        use std::collections::HashMap;
        use std::net::{IpAddr, Ipv4Addr};

        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        use tokio::net::TcpListener;

        install_rustls_ring_provider();

        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let server = tokio::spawn(async move {
            while let Ok((mut stream, _)) = listener.accept().await {
                tokio::spawn(async move {
                    let mut buf = [0u8; 4096];
                    loop {
                        match stream.read(&mut buf).await {
                            Ok(0) | Err(_) => break,
                            Ok(_) => {
                                if stream
                                    .write_all(
                                        b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: keep-alive\r\n\r\nok",
                                    )
                                    .await
                                    .is_err()
                                {
                                    break;
                                }
                            }
                        }
                    }
                });
            }
        });

        let dns = Arc::new(DnsResolver::with_static_records(
            DnsMode::Cache,
            HashMap::from([(
                "example.test".to_string(),
                vec![IpAddr::V4(Ipv4Addr::LOCALHOST)],
            )]),
        ));
        let make_req = |scheme: &str, path: &str| TransportRequest {
            method: http::Method::GET,
            uri: format!("{scheme}://example.test:{}{path}", addr.port())
                .parse()
                .unwrap(),
            headers: HeaderMap::new(),
            body: RequestBody::Empty,
        };

        for pool_mode in [
            PoolMode::PerVu,
            PoolMode::Pooled {
                h2_connections_per_host: 1,
            },
        ] {
            let pool = TransportPool::new(
                TransportConfig {
                    pool_mode,
                    ..TransportConfig::default()
                },
                Arc::clone(&dns),
                ShutdownController::new(),
            )
            .unwrap();

            let http_resp = pool
                .execute(0, 0, make_req("http", "/insecure"), None)
                .await
                .unwrap();
            assert_eq!(http_resp.status, http::StatusCode::OK);

            let https_result = pool.execute(0, 0, make_req("https", "/secure"), None).await;
            assert!(
                matches!(https_result, Err(TransportError::TlsHandshake { .. })),
                "HTTPS must start a separate TLS handshake instead of reusing plaintext for {pool_mode:?}: {https_result:?}"
            );
        }

        server.abort();
    }
}

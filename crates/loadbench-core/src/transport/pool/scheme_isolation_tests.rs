use std::sync::Arc;

use http::HeaderMap;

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

use std::time::Duration;

use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;

use super::*;

#[test]
fn validate_transport_rejects_non_loopback_cleartext_without_opt_in() {
    let auth = HttpAuthConfig {
        bearer_token: Some("synthetic-mcp-tok".to_string()),
        require_mtls: false,
        allowed_hosts: vec!["127.0.0.1".to_string()],
        allowed_origins: vec![],
    };
    for addr in ["0.0.0.0:8080", "[::]:8080", "[::ffff:10.0.0.1]:8080"] {
        let cfg = HttpServerConfig {
            bind_addr: addr.parse().unwrap(),
            auth: auth.clone(),
            mtls: None,
            allow_insecure_http: false,
        };
        assert!(matches!(
            cfg.validate_transport(),
            Err(HttpAuthError::InsecureNonLoopbackBind { .. })
        ));
    }
    let loopback = HttpServerConfig {
        bind_addr: "[::ffff:127.0.0.1]:0".parse().unwrap(),
        auth,
        mtls: None,
        allow_insecure_http: false,
    };
    assert!(loopback.validate_transport().is_ok());
}

#[tokio::test]
async fn serve_http_with_limits_enforces_header_timeout_and_connection_cap() {
    let std_listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let bind_addr = std_listener.local_addr().unwrap();
    drop(std_listener);

    let cfg = HttpServerConfig {
        bind_addr,
        auth: HttpAuthConfig {
            bearer_token: Some("synthetic-mcp-tok".to_string()),
            require_mtls: false,
            allowed_hosts: HttpAuthConfig::default_loopback_hosts(bind_addr),
            allowed_origins: vec![],
        },
        mtls: None,
        allow_insecure_http: false,
    };
    let srv = tokio::spawn(async move {
        let _ = serve_http_with_limits(
            LoadbenchMcpServer::new(),
            cfg,
            HttpServerLimits {
                max_connections: 1,
                tls_handshake_timeout: Duration::from_millis(120),
                header_read_timeout: Duration::from_millis(120),
                h2_keepalive_interval: Duration::from_secs(5),
                h2_keepalive_timeout: Duration::from_millis(120),
            },
        )
        .await;
    });
    tokio::time::sleep(Duration::from_millis(30)).await;

    // 1. Partial HTTP/1 headers stall and get closed by header_read_timeout.
    let mut stalled = TcpStream::connect(bind_addr).await.unwrap();
    stalled.write_all(b"POST /mcp HTTP/1.1\r\n").await.unwrap();
    // 2. While permit 1 is held, a second connection is dropped immediately.
    let mut excess = TcpStream::connect(bind_addr).await.unwrap();
    let mut buf = [0u8; 64];
    let n = tokio::time::timeout(Duration::from_millis(250), excess.read(&mut buf))
        .await
        .expect("excess socket should close immediately")
        .unwrap_or(0);
    assert_eq!(n, 0);

    let n = tokio::time::timeout(Duration::from_millis(400), stalled.read(&mut buf))
        .await
        .expect("stalled header client should time out")
        .unwrap_or(0);
    assert_eq!(n, 0);

    // 3. Permit was released after timeout; a valid request completes cleanly.
    tokio::time::sleep(Duration::from_millis(20)).await;
    let mut ok = TcpStream::connect(bind_addr).await.unwrap();
    let req = format!(
        "GET /mcp HTTP/1.1\r\nHost: 127.0.0.1:{}\r\nAuthorization: Bearer synthetic-mcp-tok\r\nConnection: close\r\n\r\n",
        bind_addr.port()
    );
    ok.write_all(req.as_bytes()).await.unwrap();
    let mut resp = Vec::new();
    tokio::time::timeout(Duration::from_secs(2), ok.read_to_end(&mut resp))
        .await
        .unwrap()
        .unwrap();
    assert!(
        String::from_utf8_lossy(&resp).starts_with("HTTP/1.1 "),
        "unexpected response: {}",
        String::from_utf8_lossy(&resp)
    );

    srv.abort();
}

#[tokio::test]
async fn serve_http_with_limits_times_out_stalled_tls_handshake() {
    let cert = rcgen::generate_simple_self_signed(vec!["127.0.0.1".to_string()]).unwrap();
    let cert_pem = cert.cert.pem().into_bytes();
    let key_pem = cert.signing_key.serialize_pem().into_bytes();
    let mtls = MtlsConfig {
        server_cert_pem: cert_pem.clone(),
        server_key_pem: key_pem,
        client_ca_pem: cert_pem,
    };
    let std_listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let bind_addr = std_listener.local_addr().unwrap();
    drop(std_listener);

    let cfg = HttpServerConfig {
        bind_addr,
        auth: HttpAuthConfig {
            bearer_token: None,
            require_mtls: true,
            allowed_hosts: HttpAuthConfig::default_loopback_hosts(bind_addr),
            allowed_origins: vec![],
        },
        mtls: Some(mtls),
        allow_insecure_http: false,
    };
    let srv = tokio::spawn(async move {
        let _ = serve_http_with_limits(
            LoadbenchMcpServer::new(),
            cfg,
            HttpServerLimits {
                max_connections: 2,
                tls_handshake_timeout: Duration::from_millis(120),
                header_read_timeout: Duration::from_millis(120),
                h2_keepalive_interval: Duration::from_secs(5),
                h2_keepalive_timeout: Duration::from_millis(120),
            },
        )
        .await;
    });
    tokio::time::sleep(Duration::from_millis(30)).await;

    let mut stalled = TcpStream::connect(bind_addr).await.unwrap();
    let mut buf = [0u8; 32];
    let n = tokio::time::timeout(Duration::from_millis(400), stalled.read(&mut buf))
        .await
        .expect("stalled TLS handshake should close promptly")
        .unwrap_or(0);
    assert_eq!(n, 0);

    srv.abort();
}

#[tokio::test]
async fn serve_http_with_limits_closes_stalled_h2c_connection_and_releases_permit() {
    async fn read_until_eof(stream: &mut TcpStream) {
        let mut buf = [0u8; 256];
        loop {
            match stream.read(&mut buf).await {
                Ok(0) | Err(_) => return,
                Ok(_) => {}
            }
        }
    }

    // (a) h2c preface + empty SETTINGS closes via HTTP/2 keepalive timeout well before header deadline.
    let std_listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let bind_addr = std_listener.local_addr().unwrap();
    drop(std_listener);
    let cfg = HttpServerConfig {
        bind_addr,
        auth: HttpAuthConfig {
            bearer_token: Some("synthetic-mcp-tok".to_string()),
            require_mtls: false,
            allowed_hosts: HttpAuthConfig::default_loopback_hosts(bind_addr),
            allowed_origins: vec![],
        },
        mtls: None,
        allow_insecure_http: false,
    };
    let srv = tokio::spawn(async move {
        let _ = serve_http_with_limits(
            LoadbenchMcpServer::new(),
            cfg,
            HttpServerLimits {
                max_connections: 1,
                tls_handshake_timeout: Duration::from_secs(5),
                header_read_timeout: Duration::from_secs(5),
                h2_keepalive_interval: Duration::from_millis(80),
                h2_keepalive_timeout: Duration::from_millis(80),
            },
        )
        .await;
    });
    tokio::time::sleep(Duration::from_millis(30)).await;

    let mut h2_idle = TcpStream::connect(bind_addr).await.unwrap();
    h2_idle
        .write_all(b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n\x00\x00\x00\x04\x00\x00\x00\x00\x00")
        .await
        .unwrap();
    tokio::time::timeout(Duration::from_secs(1), read_until_eof(&mut h2_idle))
        .await
        .expect("idle h2c connection should close on HTTP/2 keepalive timeout");

    tokio::time::sleep(Duration::from_millis(20)).await;
    let mut ok = TcpStream::connect(bind_addr).await.unwrap();
    let req = format!(
        "GET /mcp HTTP/1.1\r\nHost: 127.0.0.1:{}\r\nAuthorization: Bearer synthetic-mcp-tok\r\nConnection: close\r\n\r\n",
        bind_addr.port()
    );
    ok.write_all(req.as_bytes()).await.unwrap();
    let mut resp = Vec::new();
    tokio::time::timeout(Duration::from_secs(2), ok.read_to_end(&mut resp))
        .await
        .unwrap()
        .unwrap();
    assert!(String::from_utf8_lossy(&resp).starts_with("HTTP/1.1 "));
    srv.abort();

    // (b) h2c preface-only (no SETTINGS) closes promptly via the first-request deadline.
    let std_listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let bind_addr = std_listener.local_addr().unwrap();
    drop(std_listener);
    let cfg = HttpServerConfig {
        bind_addr,
        auth: HttpAuthConfig {
            bearer_token: Some("synthetic-mcp-tok".to_string()),
            require_mtls: false,
            allowed_hosts: HttpAuthConfig::default_loopback_hosts(bind_addr),
            allowed_origins: vec![],
        },
        mtls: None,
        allow_insecure_http: false,
    };
    let srv = tokio::spawn(async move {
        let _ = serve_http_with_limits(
            LoadbenchMcpServer::new(),
            cfg,
            HttpServerLimits {
                max_connections: 1,
                tls_handshake_timeout: Duration::from_secs(5),
                header_read_timeout: Duration::from_millis(120),
                h2_keepalive_interval: Duration::from_secs(5),
                h2_keepalive_timeout: Duration::from_millis(120),
            },
        )
        .await;
    });
    tokio::time::sleep(Duration::from_millis(30)).await;

    let mut preface_only = TcpStream::connect(bind_addr).await.unwrap();
    preface_only
        .write_all(b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n")
        .await
        .unwrap();
    tokio::time::timeout(
        Duration::from_millis(400),
        read_until_eof(&mut preface_only),
    )
    .await
    .expect("preface-only h2c connection should close on first-request deadline");
    srv.abort();
}

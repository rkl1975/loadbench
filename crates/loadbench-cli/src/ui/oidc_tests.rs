use super::*;

#[test]
fn oidc_flags_require_issuer_jwks_and_audience_together() {
    assert_eq!(oidc_config_from_flags(None, None, None, "roles"), Ok(None));
    for (i, j, a) in [
        (Some("https://idp.example.com"), None, Some("lb")),
        (
            Some("https://idp.example.com"),
            Some("https://idp.example.com/k"),
            None,
        ),
        (None, Some("https://idp.example.com/k"), Some("lb")),
    ] {
        let err = oidc_config_from_flags(i, j, a, "roles").unwrap_err();
        assert!(err.contains("--jwks-url"), "{err}");
    }
    let cfg = oidc_config_from_flags(
        Some("https://idp.example.com"),
        Some("https://keys.example.com/jwks"),
        Some("lb"),
        "realm_access.roles",
    )
    .unwrap()
    .unwrap();
    assert_eq!(cfg.role_claim, "realm_access.roles");
    assert!(
        oidc_config_from_flags(
            Some("https://idp.example.com"),
            Some("http://keys.example.com/jwks"),
            Some("lb"),
            "roles",
        )
        .is_err(),
        "non-loopback http:// JWKS must be refused"
    );
}

#[test]
fn jwks_host_not_in_pinned_set_is_refused() {
    let pinned = ssrf_policy_for_idp(&OperatorPolicy::default(), &["idp.example.com".to_string()]);
    assert_eq!(pinned.max_redirects, 0);
    let err = transport_jwks_fetcher(
        "https://evil.example.net/jwks",
        pinned.clone(),
        TlsOptions::default(),
    )
    .err()
    .unwrap();
    assert!(err.contains("refused"), "{err}");
    assert!(
        transport_jwks_fetcher(
            "https://idp.example.com/jwks",
            pinned,
            TlsOptions::default()
        )
        .is_ok()
    );
    // Extra IdP hosts only come from `OperatorPolicy.allow_idp_hosts`.
    let widened = OperatorPolicy {
        allow_idp_hosts: Some(vec!["keys.example.net".to_string()]),
        ..OperatorPolicy::default()
    };
    let ssrf = ssrf_policy_for_idp(&widened, &["idp.example.com".to_string()]);
    assert!(
        transport_jwks_fetcher("https://keys.example.net/jwks", ssrf, TlsOptions::default())
            .is_ok()
    );
    // Loopback JWKS needs the operator policy's loopback opt-in.
    let cfg = OidcConfig::new("http://127.0.0.1:9", "http://127.0.0.1:9/jwks", "lb");
    assert!(UiOidcVerifier::for_idp(cfg, &OperatorPolicy::default()).is_err());
}

#[test]
fn route_roles() {
    assert_eq!(required_role(&Method::GET), Role::Viewer);
    assert_eq!(required_role(&Method::HEAD), Role::Viewer);
    assert_eq!(required_role(&Method::POST), Role::Operator);
    assert_eq!(required_role(&Method::DELETE), Role::Operator);
}

#[test]
fn tls_flags_and_debug_redaction() {
    assert!(UiTlsConfig::from_flags(None, None).unwrap().is_none());
    assert!(UiTlsConfig::from_flags(Some(Path::new("/x")), None).is_err());
    assert!(UiTlsConfig::from_pem(b"", b"").is_err());
    let ck = rcgen::generate_simple_self_signed(vec!["localhost".to_string()]).unwrap();
    let tls = UiTlsConfig::from_pem(
        ck.cert.pem().as_bytes(),
        ck.signing_key.serialize_pem().as_bytes(),
    )
    .unwrap();
    let dbg = format!("{tls:?}");
    assert!(dbg.contains("[REDACTED]") && !dbg.contains("PRIVATE"));
}

#[tokio::test]
async fn serve_bounded_enforces_header_timeout_and_connection_cap() {
    use axum::routing::get;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::TcpStream;

    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let app = Router::new().route("/health", get(|| async { "ok" }));
    let (tx, rx) = watch::channel(false);
    let srv = tokio::spawn(async move {
        let _ = serve_bounded(
            listener,
            app,
            None,
            rx,
            DashboardServerLimits {
                max_connections: 1,
                tls_handshake_timeout: Duration::from_millis(120),
                header_read_timeout: Duration::from_millis(120),
                h2_keepalive_interval: Duration::from_secs(5),
                h2_keepalive_timeout: Duration::from_millis(120),
            },
        )
        .await;
    });

    let mut stalled = TcpStream::connect(addr).await.unwrap();
    stalled
        .write_all(b"GET /health HTTP/1.1\r\n")
        .await
        .unwrap();

    let mut excess = TcpStream::connect(addr).await.unwrap();
    let mut buf = [0u8; 64];
    let n = tokio::time::timeout(Duration::from_millis(250), excess.read(&mut buf))
        .await
        .expect("excess socket must close immediately")
        .unwrap_or(0);
    assert_eq!(n, 0);

    let n = tokio::time::timeout(Duration::from_millis(400), stalled.read(&mut buf))
        .await
        .expect("stalled header client must time out")
        .unwrap_or(0);
    assert_eq!(n, 0);

    tokio::time::sleep(Duration::from_millis(20)).await;
    let mut ok = TcpStream::connect(addr).await.unwrap();
    ok.write_all(b"GET /health HTTP/1.1\r\nHost: 127.0.0.1\r\nConnection: close\r\n\r\n")
        .await
        .unwrap();
    let mut resp = Vec::new();
    ok.read_to_end(&mut resp).await.unwrap();
    assert!(String::from_utf8_lossy(&resp).starts_with("HTTP/1.1 200"));

    let _ = tx.send(true);
    let _ = srv.await;
}

#[tokio::test]
async fn serve_bounded_times_out_stalled_tls_handshake() {
    use axum::routing::get;
    use tokio::io::AsyncReadExt;
    use tokio::net::TcpStream;

    let ck = rcgen::generate_simple_self_signed(vec!["127.0.0.1".to_string()]).unwrap();
    let tls = UiTlsConfig::from_pem(
        ck.cert.pem().as_bytes(),
        ck.signing_key.serialize_pem().as_bytes(),
    )
    .unwrap();
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let app = Router::new().route("/health", get(|| async { "ok" }));
    let (tx, rx) = watch::channel(false);
    let srv = tokio::spawn(async move {
        let _ = serve_bounded(
            listener,
            app,
            Some(&tls),
            rx,
            DashboardServerLimits {
                max_connections: 1,
                tls_handshake_timeout: Duration::from_millis(120),
                header_read_timeout: Duration::from_secs(5),
                h2_keepalive_interval: Duration::from_secs(5),
                h2_keepalive_timeout: Duration::from_millis(120),
            },
        )
        .await;
    });

    let mut stalled = TcpStream::connect(addr).await.unwrap();
    let mut buf = [0u8; 32];
    let n = tokio::time::timeout(Duration::from_millis(400), stalled.read(&mut buf))
        .await
        .expect("stalled TLS handshake must close promptly")
        .unwrap_or(0);
    assert_eq!(n, 0);

    let _ = tx.send(true);
    let _ = srv.await;
}

#[tokio::test]
async fn serve_bounded_closes_stalled_h2c_connection_and_releases_permit() {
    use axum::routing::get;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::TcpStream;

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
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let app = Router::new().route("/health", get(|| async { "ok" }));
    let (tx, rx) = watch::channel(false);
    let srv = tokio::spawn(async move {
        let _ = serve_bounded(
            listener,
            app,
            None,
            rx,
            DashboardServerLimits {
                max_connections: 1,
                tls_handshake_timeout: Duration::from_secs(5),
                header_read_timeout: Duration::from_secs(5),
                h2_keepalive_interval: Duration::from_millis(80),
                h2_keepalive_timeout: Duration::from_millis(80),
            },
        )
        .await;
    });

    let mut h2_idle = TcpStream::connect(addr).await.unwrap();
    h2_idle
        .write_all(b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n\x00\x00\x00\x04\x00\x00\x00\x00\x00")
        .await
        .unwrap();
    tokio::time::timeout(Duration::from_secs(1), read_until_eof(&mut h2_idle))
        .await
        .expect("idle h2c connection must close on HTTP/2 keepalive timeout");

    tokio::time::sleep(Duration::from_millis(20)).await;
    let mut ok = TcpStream::connect(addr).await.unwrap();
    ok.write_all(b"GET /health HTTP/1.1\r\nHost: 127.0.0.1\r\nConnection: close\r\n\r\n")
        .await
        .unwrap();
    let mut resp = Vec::new();
    ok.read_to_end(&mut resp).await.unwrap();
    assert!(String::from_utf8_lossy(&resp).starts_with("HTTP/1.1 200"));
    let _ = tx.send(true);
    let _ = srv.await;

    // (b) h2c preface-only (no SETTINGS) closes promptly via the first-request deadline.
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let app = Router::new().route("/health", get(|| async { "ok" }));
    let (tx, rx) = watch::channel(false);
    let srv = tokio::spawn(async move {
        let _ = serve_bounded(
            listener,
            app,
            None,
            rx,
            DashboardServerLimits {
                max_connections: 1,
                tls_handshake_timeout: Duration::from_secs(5),
                header_read_timeout: Duration::from_millis(120),
                h2_keepalive_interval: Duration::from_secs(5),
                h2_keepalive_timeout: Duration::from_millis(120),
            },
        )
        .await;
    });

    let mut preface_only = TcpStream::connect(addr).await.unwrap();
    preface_only
        .write_all(b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n")
        .await
        .unwrap();
    tokio::time::timeout(
        Duration::from_millis(400),
        read_until_eof(&mut preface_only),
    )
    .await
    .expect("preface-only h2c connection must close on first-request deadline");
    let _ = tx.send(true);
    let _ = srv.await;
}

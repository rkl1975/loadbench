use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::sync::Arc;
use std::time::Duration;

use axum::body::Body;
use axum::http::{Request, StatusCode, Version, header};
use http_body_util::BodyExt;
use hyper_util::rt::{TokioExecutor, TokioIo};
use loadbench_mcp::{
    HttpAuthConfig, HttpServerConfig, LoadbenchMcpServer, MtlsConfig, MtlsPeerVerified,
    build_http_router, serve_http, serve_rw,
};
use rcgen::{BasicConstraints, CertificateParams, IsCa, KeyPair};
use rustls::pki_types::pem::PemObject;
use rustls::pki_types::{CertificateDer, PrivateKeyDer, ServerName};
use rustls::{ClientConfig, RootCertStore};
use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
use tokio::net::TcpStream;
use tokio_rustls::TlsConnector;
use tower::ServiceExt;

fn test_auth_config() -> HttpAuthConfig {
    let addr = SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 8080);
    HttpAuthConfig {
        bearer_token: Some("secret-test-token".to_string()),
        require_mtls: false,
        allowed_hosts: HttpAuthConfig::default_loopback_hosts(addr),
        allowed_origins: vec![],
    }
}

fn initialize_body() -> Body {
    Body::from(
        serde_json::json!({
            "jsonrpc": "2.0",
            "id": 1,
            "method": "initialize",
            "params": {
                "protocolVersion": "2025-03-26",
                "capabilities": {},
                "clientInfo": {
                    "name": "test-client",
                    "version": "0.1.0"
                }
            }
        })
        .to_string(),
    )
}

#[test]
fn auth_config_rejects_unauthenticated_http() {
    let addr = SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 8080);
    let cfg = HttpAuthConfig {
        bearer_token: None,
        require_mtls: false,
        allowed_hosts: HttpAuthConfig::default_loopback_hosts(addr),
        allowed_origins: vec![],
    };
    assert!(cfg.validate().is_err());

    let empty_tok = HttpAuthConfig {
        bearer_token: Some("   ".to_string()),
        require_mtls: false,
        allowed_hosts: HttpAuthConfig::default_loopback_hosts(addr),
        allowed_origins: vec![],
    };
    assert!(empty_tok.validate().is_err());
}

#[tokio::test]
async fn http_rejects_missing_or_invalid_bearer_token_with_401() {
    let router = build_http_router(LoadbenchMcpServer::new(), test_auth_config()).unwrap();

    // Missing Authorization header -> 401
    let req_missing = Request::builder()
        .method("POST")
        .uri("/mcp")
        .header(header::HOST, "127.0.0.1:8080")
        .header(header::CONTENT_TYPE, "application/json")
        .header(header::ACCEPT, "application/json, text/event-stream")
        .body(initialize_body())
        .unwrap();
    let resp = router.clone().oneshot(req_missing).await.unwrap();
    assert_eq!(resp.status(), StatusCode::UNAUTHORIZED);
    assert_eq!(
        resp.headers().get(header::WWW_AUTHENTICATE).unwrap(),
        "Bearer"
    );

    // Invalid bearer token -> 401
    let req_invalid = Request::builder()
        .method("POST")
        .uri("/mcp")
        .header(header::HOST, "127.0.0.1:8080")
        .header(header::AUTHORIZATION, "Bearer wrong-token")
        .header(header::CONTENT_TYPE, "application/json")
        .header(header::ACCEPT, "application/json, text/event-stream")
        .body(initialize_body())
        .unwrap();
    let resp = router.oneshot(req_invalid).await.unwrap();
    assert_eq!(resp.status(), StatusCode::UNAUTHORIZED);
}

#[tokio::test]
async fn http_rejects_mismatched_host_and_origin_with_403() {
    let router = build_http_router(LoadbenchMcpServer::new(), test_auth_config()).unwrap();

    // Missing Host header -> 403
    let req_no_host = Request::builder()
        .method("POST")
        .uri("/mcp")
        .header(header::AUTHORIZATION, "Bearer secret-test-token")
        .header(header::CONTENT_TYPE, "application/json")
        .header(header::ACCEPT, "application/json, text/event-stream")
        .body(initialize_body())
        .unwrap();
    let resp = router.clone().oneshot(req_no_host).await.unwrap();
    assert_eq!(resp.status(), StatusCode::FORBIDDEN);

    // Mismatched Host header (DNS rebinding attempt) -> 403
    let req_bad_host = Request::builder()
        .method("POST")
        .uri("/mcp")
        .header(header::HOST, "evil.example.com:8080")
        .header(header::AUTHORIZATION, "Bearer secret-test-token")
        .header(header::CONTENT_TYPE, "application/json")
        .header(header::ACCEPT, "application/json, text/event-stream")
        .body(initialize_body())
        .unwrap();
    let resp = router.clone().oneshot(req_bad_host).await.unwrap();
    assert_eq!(resp.status(), StatusCode::FORBIDDEN);

    // Disallowed Origin header -> 403
    let req_bad_origin = Request::builder()
        .method("POST")
        .uri("/mcp")
        .header(header::HOST, "127.0.0.1:8080")
        .header(header::ORIGIN, "https://evil.example.com")
        .header(header::AUTHORIZATION, "Bearer secret-test-token")
        .header(header::CONTENT_TYPE, "application/json")
        .header(header::ACCEPT, "application/json, text/event-stream")
        .body(initialize_body())
        .unwrap();
    let resp = router.oneshot(req_bad_origin).await.unwrap();
    assert_eq!(resp.status(), StatusCode::FORBIDDEN);
}

#[tokio::test]
async fn http_accepts_valid_bearer_host_and_allowed_origin() {
    let mut cfg = test_auth_config();
    cfg.allowed_origins = vec!["https://trusted.example.com".to_string()];
    let router = build_http_router(LoadbenchMcpServer::new(), cfg).unwrap();

    let req = Request::builder()
        .method("POST")
        .uri("/mcp")
        .header(header::HOST, "127.0.0.1:8080")
        .header(header::ORIGIN, "https://trusted.example.com")
        .header(header::AUTHORIZATION, "Bearer secret-test-token")
        .header(header::CONTENT_TYPE, "application/json")
        .header(header::ACCEPT, "application/json, text/event-stream")
        .body(initialize_body())
        .unwrap();
    let resp = router.oneshot(req).await.unwrap();
    assert_eq!(resp.status(), StatusCode::OK);
}

#[tokio::test]
async fn http_mtls_requires_verified_peer_extension_and_builds_rustls_config() {
    let mut ca_params = CertificateParams::default();
    ca_params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
    let ca_key = KeyPair::generate().unwrap();
    let ca_cert = ca_params.self_signed(&ca_key).unwrap();
    let ca_issuer = rcgen::Issuer::new(ca_params, &ca_key);

    let srv_params = CertificateParams::new(vec!["localhost".to_string()]).unwrap();
    let srv_key = KeyPair::generate().unwrap();
    let srv_cert = srv_params.signed_by(&srv_key, &ca_issuer).unwrap();

    let mtls = MtlsConfig {
        server_cert_pem: srv_cert.pem().into_bytes(),
        server_key_pem: srv_key.serialize_pem().into_bytes(),
        client_ca_pem: ca_cert.pem().into_bytes(),
    };
    assert!(mtls.build_rustls_server_config().is_ok());

    let addr = SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 8080);
    let cfg = HttpAuthConfig {
        bearer_token: None,
        require_mtls: true,
        allowed_hosts: HttpAuthConfig::default_loopback_hosts(addr),
        allowed_origins: vec![],
    };
    let router = build_http_router(LoadbenchMcpServer::new(), cfg).unwrap();

    // Without MtlsPeerVerified extension -> 401
    let req_unverified = Request::builder()
        .method("POST")
        .uri("/mcp")
        .header(header::HOST, "localhost:8080")
        .header(header::CONTENT_TYPE, "application/json")
        .header(header::ACCEPT, "application/json, text/event-stream")
        .body(initialize_body())
        .unwrap();
    let resp = router.clone().oneshot(req_unverified).await.unwrap();
    assert_eq!(resp.status(), StatusCode::UNAUTHORIZED);

    // With MtlsPeerVerified extension -> 200
    let mut req_verified = Request::builder()
        .method("POST")
        .uri("/mcp")
        .header(header::HOST, "localhost:8080")
        .header(header::CONTENT_TYPE, "application/json")
        .header(header::ACCEPT, "application/json, text/event-stream")
        .body(initialize_body())
        .unwrap();
    req_verified.extensions_mut().insert(MtlsPeerVerified);
    let resp = router.oneshot(req_verified).await.unwrap();
    assert_eq!(resp.status(), StatusCode::OK);
}

#[tokio::test]
async fn stdio_json_rpc_framing_and_validate_spec_tool() {
    let (client_read, server_write) = tokio::io::duplex(8192);
    let (server_read, mut client_write) = tokio::io::duplex(8192);

    let server_handle = tokio::spawn(async move {
        serve_rw(LoadbenchMcpServer::new(), server_read, server_write).await
    });

    let mut reader = BufReader::new(client_read);

    // 1. Send initialize
    let init_req = serde_json::json!({
        "jsonrpc": "2.0",
        "id": 1,
        "method": "initialize",
        "params": {
            "protocolVersion": "2025-03-26",
            "capabilities": {},
            "clientInfo": { "name": "stdio-test", "version": "0.1.0" }
        }
    });
    client_write
        .write_all(format!("{init_req}\n").as_bytes())
        .await
        .unwrap();
    client_write.flush().await.unwrap();

    let mut line = String::new();
    reader.read_line(&mut line).await.unwrap();
    let init_resp: serde_json::Value = serde_json::from_str(line.trim()).unwrap();
    assert_eq!(init_resp["jsonrpc"], "2.0");
    assert_eq!(init_resp["id"], 1);
    assert_eq!(init_resp["result"]["serverInfo"]["name"], "loadbench-mcp");

    // 2. Send notifications/initialized
    let initialized_notif = serde_json::json!({
        "jsonrpc": "2.0",
        "method": "notifications/initialized"
    });
    client_write
        .write_all(format!("{initialized_notif}\n").as_bytes())
        .await
        .unwrap();

    // 3. Call tools/list
    let list_req = serde_json::json!({
        "jsonrpc": "2.0",
        "id": 2,
        "method": "tools/list",
        "params": {}
    });
    client_write
        .write_all(format!("{list_req}\n").as_bytes())
        .await
        .unwrap();
    client_write.flush().await.unwrap();

    line.clear();
    reader.read_line(&mut line).await.unwrap();
    let list_resp: serde_json::Value = serde_json::from_str(line.trim()).unwrap();
    assert_eq!(list_resp["jsonrpc"], "2.0");
    assert_eq!(list_resp["id"], 2);
    let tools = list_resp["result"]["tools"].as_array().unwrap();
    assert!(tools.iter().any(|t| t["name"] == "validate_spec"));

    // 4. Call validate_spec
    let valid_yaml = "version: \"1\"\nkind: \"http\"\ntarget: \"https://staging.example.com\"\nphases:\n  - name: \"p1\"\n    executor: \"constant-arrival-rate\"\n    rate: 10\n    duration: \"10s\"\nscenarios:\n  - name: \"s1\"\n    steps:\n      - get: \"/\"";
    let call_req = serde_json::json!({
        "jsonrpc": "2.0",
        "id": 3,
        "method": "tools/call",
        "params": {
            "name": "validate_spec",
            "arguments": {
                "spec_yaml": valid_yaml
            }
        }
    });
    client_write
        .write_all(format!("{call_req}\n").as_bytes())
        .await
        .unwrap();
    client_write.flush().await.unwrap();

    line.clear();
    reader.read_line(&mut line).await.unwrap();
    let call_resp: serde_json::Value = serde_json::from_str(line.trim()).unwrap();
    assert_eq!(call_resp["jsonrpc"], "2.0");
    assert_eq!(call_resp["id"], 3);
    let text = call_resp["result"]["content"][0]["text"].as_str().unwrap();
    let parsed: serde_json::Value = serde_json::from_str(text).unwrap();
    assert_eq!(parsed["valid"], true);

    // 5. Call validate_spec with Rhai hooks -> rejected cleanly over JSON-RPC
    let rhai_yaml = "version: \"1\"\nkind: \"http\"\ntarget: \"https://staging.example.com\"\nhooks:\n  before_request: \"req.set_header(\\\"X-Test\\\", \\\"1\\\");\"\nphases:\n  - name: \"p1\"\n    executor: \"constant-arrival-rate\"\n    rate: 10\n    duration: \"10s\"\nscenarios:\n  - name: \"s1\"\n    steps:\n      - get: \"/\"";
    let rhai_req = serde_json::json!({
        "jsonrpc": "2.0",
        "id": 4,
        "method": "tools/call",
        "params": {
            "name": "validate_spec",
            "arguments": {
                "spec_yaml": rhai_yaml
            }
        }
    });
    client_write
        .write_all(format!("{rhai_req}\n").as_bytes())
        .await
        .unwrap();
    client_write.flush().await.unwrap();

    line.clear();
    reader.read_line(&mut line).await.unwrap();
    let rhai_resp: serde_json::Value = serde_json::from_str(line.trim()).unwrap();
    assert_eq!(rhai_resp["id"], 4);
    let rhai_text = rhai_resp["result"]["content"][0]["text"].as_str().unwrap();
    let rhai_parsed: serde_json::Value = serde_json::from_str(rhai_text).unwrap();
    assert_eq!(rhai_parsed["valid"], false);
    assert!(
        rhai_parsed["error"]
            .as_str()
            .unwrap_or_default()
            .contains("rhai")
    );

    #[cfg(feature = "telemetry")]
    {
        let ms_yaml = "version: \"1\"\nkind: \"http\"\ntarget: \"https://staging.example.com\"\ntelemetry:\n  metrics_server: {}\nphases:\n  - name: \"p1\"\n    executor: \"constant-arrival-rate\"\n    rate: 10\n    duration: \"10s\"\nscenarios:\n  - name: \"s1\"\n    steps:\n      - get: \"/\"";
        let ms_req = serde_json::json!({
            "jsonrpc": "2.0",
            "id": 5,
            "method": "tools/call",
            "params": {
                "name": "validate_spec",
                "arguments": {
                    "spec_yaml": ms_yaml
                }
            }
        });
        client_write
            .write_all(format!("{ms_req}\n").as_bytes())
            .await
            .unwrap();
        client_write.flush().await.unwrap();

        line.clear();
        reader.read_line(&mut line).await.unwrap();
        let ms_resp: serde_json::Value = serde_json::from_str(line.trim()).unwrap();
        assert_eq!(ms_resp["id"], 5);
        let ms_text = ms_resp["result"]["content"][0]["text"].as_str().unwrap();
        let ms_parsed: serde_json::Value = serde_json::from_str(ms_text).unwrap();
        assert_eq!(ms_parsed["valid"], false);
        assert!(
            ms_parsed["error"]
                .as_str()
                .unwrap_or_default()
                .contains("metrics_server")
        );
    }

    drop(client_write);
    server_handle.await.unwrap().unwrap();
}

#[tokio::test]
async fn ephemeral_port_zero_resolve_updates_host_allowlist_and_blocks_evil_host() {
    let bind_zero: SocketAddr = "127.0.0.1:0".parse().unwrap();
    let mut cfg = HttpAuthConfig {
        bearer_token: Some("ephemeral-tok".to_string()),
        require_mtls: false,
        allowed_hosts: HttpAuthConfig::default_loopback_hosts(bind_zero),
        allowed_origins: vec![],
    };
    assert!(cfg.allowed_hosts.iter().any(|h| h == "127.0.0.1:0"));
    cfg.resolve_ephemeral_port(58481);
    assert!(!cfg.allowed_hosts.iter().any(|h| h.ends_with(":0")));
    assert!(cfg.allowed_hosts.iter().any(|h| h == "127.0.0.1:58481"));
    assert!(cfg.allowed_hosts.iter().any(|h| h == "localhost:58481"));
    assert!(cfg.allowed_hosts.iter().any(|h| h == "[::1]:58481"));

    let router = build_http_router(LoadbenchMcpServer::new(), cfg).unwrap();

    let ok_req = Request::builder()
        .method("POST")
        .uri("/mcp")
        .header(header::HOST, "127.0.0.1:58481")
        .header(header::AUTHORIZATION, "Bearer ephemeral-tok")
        .header(header::CONTENT_TYPE, "application/json")
        .header(header::ACCEPT, "application/json, text/event-stream")
        .body(initialize_body())
        .unwrap();
    let ok_resp = router.clone().oneshot(ok_req).await.unwrap();
    assert_eq!(ok_resp.status(), StatusCode::OK);

    let evil_req = Request::builder()
        .method("POST")
        .uri("/mcp")
        .header(header::HOST, "evil.test:58481")
        .header(header::AUTHORIZATION, "Bearer ephemeral-tok")
        .header(header::CONTENT_TYPE, "application/json")
        .header(header::ACCEPT, "application/json, text/event-stream")
        .body(initialize_body())
        .unwrap();
    let evil_resp = router.oneshot(evil_req).await.unwrap();
    assert_eq!(evil_resp.status(), StatusCode::FORBIDDEN);
}

#[tokio::test]
async fn http_rejects_duplicate_origin_headers() {
    let mut cfg = test_auth_config();
    cfg.allowed_origins = vec!["https://good.example".to_string()];
    let router = build_http_router(LoadbenchMcpServer::new(), cfg).unwrap();

    // Allowed Origin followed by disallowed Origin -> 403 Forbidden
    let req_mixed = Request::builder()
        .method("POST")
        .uri("/mcp")
        .header(header::HOST, "127.0.0.1:8080")
        .header(header::ORIGIN, "https://good.example")
        .header(header::ORIGIN, "https://evil.example")
        .header(header::AUTHORIZATION, "Bearer secret-test-token")
        .header(header::CONTENT_TYPE, "application/json")
        .header(header::ACCEPT, "application/json, text/event-stream")
        .body(initialize_body())
        .unwrap();
    let resp_mixed = router.clone().oneshot(req_mixed).await.unwrap();
    assert_eq!(resp_mixed.status(), StatusCode::FORBIDDEN);

    // Duplicate identical allowed Origin headers -> 403 Forbidden
    let req_dup_good = Request::builder()
        .method("POST")
        .uri("/mcp")
        .header(header::HOST, "127.0.0.1:8080")
        .header(header::ORIGIN, "https://good.example")
        .header(header::ORIGIN, "https://good.example")
        .header(header::AUTHORIZATION, "Bearer secret-test-token")
        .header(header::CONTENT_TYPE, "application/json")
        .header(header::ACCEPT, "application/json, text/event-stream")
        .body(initialize_body())
        .unwrap();
    let resp_dup_good = router.oneshot(req_dup_good).await.unwrap();
    assert_eq!(resp_dup_good.status(), StatusCode::FORBIDDEN);
}

#[tokio::test]
async fn http2_and_http3_authority_and_desync_validation() {
    let addr = SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 8080);
    let cfg = HttpAuthConfig {
        bearer_token: Some("h2-test-token".to_string()),
        require_mtls: false,
        allowed_hosts: HttpAuthConfig::default_loopback_hosts(addr),
        allowed_origins: vec![],
    };
    let router = build_http_router(LoadbenchMcpServer::new(), cfg).unwrap();

    // 1. HTTP/2 with allowlisted :authority and no Host header -> 200 OK
    for uri in ["https://127.0.0.1:8080/mcp", "https://[::1]:8080/mcp"] {
        let req = Request::builder()
            .method("POST")
            .version(Version::HTTP_2)
            .uri(uri)
            .header(header::AUTHORIZATION, "Bearer h2-test-token")
            .header(header::CONTENT_TYPE, "application/json")
            .header(header::ACCEPT, "application/json, text/event-stream")
            .body(initialize_body())
            .unwrap();
        let resp = router.clone().oneshot(req).await.unwrap();
        assert_eq!(resp.status(), StatusCode::OK, "uri={uri}");
    }

    // 2. HTTP/3 with allowlisted :authority and no Host header -> 200 OK
    let req_h3_ok = Request::builder()
        .method("POST")
        .version(Version::HTTP_3)
        .uri("https://127.0.0.1:8080/mcp")
        .header(header::AUTHORIZATION, "Bearer h2-test-token")
        .header(header::CONTENT_TYPE, "application/json")
        .header(header::ACCEPT, "application/json, text/event-stream")
        .body(initialize_body())
        .unwrap();
    let resp_h3_ok = router.clone().oneshot(req_h3_ok).await.unwrap();
    assert_eq!(resp_h3_ok.status(), StatusCode::OK);

    // 3. HTTP/2 and HTTP/3 with missing :authority and missing Host -> 403 Forbidden
    for ver in [Version::HTTP_2, Version::HTTP_3] {
        let req_missing = Request::builder()
            .method("POST")
            .version(ver)
            .uri("/mcp")
            .header(header::AUTHORIZATION, "Bearer h2-test-token")
            .header(header::CONTENT_TYPE, "application/json")
            .header(header::ACCEPT, "application/json, text/event-stream")
            .body(initialize_body())
            .unwrap();
        let resp = router.clone().oneshot(req_missing).await.unwrap();
        assert_eq!(resp.status(), StatusCode::FORBIDDEN, "ver={ver:?}");
    }

    // 4. HTTP/2 with disallowed :authority -> 403 Forbidden
    let req_bad_auth = Request::builder()
        .method("POST")
        .version(Version::HTTP_2)
        .uri("https://evil.example:8080/mcp")
        .header(header::AUTHORIZATION, "Bearer h2-test-token")
        .header(header::CONTENT_TYPE, "application/json")
        .header(header::ACCEPT, "application/json, text/event-stream")
        .body(initialize_body())
        .unwrap();
    let resp_bad_auth = router.clone().oneshot(req_bad_auth).await.unwrap();
    assert_eq!(resp_bad_auth.status(), StatusCode::FORBIDDEN);

    // 5. HTTP/2 authority/Host desync (both allowlisted separately, but mismatched) -> 403 Forbidden
    let req_mismatch = Request::builder()
        .method("POST")
        .version(Version::HTTP_2)
        .uri("https://127.0.0.1:8080/mcp")
        .header(header::HOST, "localhost:8080")
        .header(header::AUTHORIZATION, "Bearer h2-test-token")
        .header(header::CONTENT_TYPE, "application/json")
        .header(header::ACCEPT, "application/json, text/event-stream")
        .body(initialize_body())
        .unwrap();
    let resp_mismatch = router.clone().oneshot(req_mismatch).await.unwrap();
    assert_eq!(resp_mismatch.status(), StatusCode::FORBIDDEN);

    // 6. HTTP/2 authority/Host desync (evil :authority + allowlisted Host) -> 403 Forbidden
    let req_smuggle = Request::builder()
        .method("POST")
        .version(Version::HTTP_2)
        .uri("https://evil.example:8080/mcp")
        .header(header::HOST, "127.0.0.1:8080")
        .header(header::AUTHORIZATION, "Bearer h2-test-token")
        .header(header::CONTENT_TYPE, "application/json")
        .header(header::ACCEPT, "application/json, text/event-stream")
        .body(initialize_body())
        .unwrap();
    let resp_smuggle = router.clone().oneshot(req_smuggle).await.unwrap();
    assert_eq!(resp_smuggle.status(), StatusCode::FORBIDDEN);

    // 7. HTTP/2 duplicate Host headers -> 403 Forbidden
    let req_dup_host = Request::builder()
        .method("POST")
        .version(Version::HTTP_2)
        .uri("https://127.0.0.1:8080/mcp")
        .header(header::HOST, "127.0.0.1:8080")
        .header(header::HOST, "127.0.0.1:8080")
        .header(header::AUTHORIZATION, "Bearer h2-test-token")
        .header(header::CONTENT_TYPE, "application/json")
        .header(header::ACCEPT, "application/json, text/event-stream")
        .body(initialize_body())
        .unwrap();
    let resp_dup_host = router.clone().oneshot(req_dup_host).await.unwrap();
    assert_eq!(resp_dup_host.status(), StatusCode::FORBIDDEN);

    // 8. HTTP/1.1 absolute-form URI mismatch with Host -> 403 Forbidden
    let req_h1_desync = Request::builder()
        .method("POST")
        .version(Version::HTTP_11)
        .uri("http://evil.example/mcp")
        .header(header::HOST, "127.0.0.1:8080")
        .header(header::AUTHORIZATION, "Bearer h2-test-token")
        .header(header::CONTENT_TYPE, "application/json")
        .header(header::ACCEPT, "application/json, text/event-stream")
        .body(initialize_body())
        .unwrap();
    let resp_h1_desync = router.clone().oneshot(req_h1_desync).await.unwrap();
    assert_eq!(resp_h1_desync.status(), StatusCode::FORBIDDEN);

    // 9. HTTP/1.1 absolute-form URI without Host -> 403 Forbidden
    let req_h1_no_host = Request::builder()
        .method("POST")
        .version(Version::HTTP_11)
        .uri("http://127.0.0.1:8080/mcp")
        .header(header::AUTHORIZATION, "Bearer h2-test-token")
        .header(header::CONTENT_TYPE, "application/json")
        .header(header::ACCEPT, "application/json, text/event-stream")
        .body(initialize_body())
        .unwrap();
    let resp_h1_no_host = router.oneshot(req_h1_no_host).await.unwrap();
    assert_eq!(resp_h1_no_host.status(), StatusCode::FORBIDDEN);
}

struct McpTestPki {
    mtls: MtlsConfig,
    ca_pem: Vec<u8>,
    client_cert_pem: Vec<u8>,
    client_key_pem: Vec<u8>,
}

fn generate_mcp_test_pki() -> McpTestPki {
    loadbench_core::transport::install_rustls_ring_provider();
    let mut ca_params = CertificateParams::default();
    ca_params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
    let ca_key = KeyPair::generate().unwrap();
    let ca_cert = ca_params.self_signed(&ca_key).unwrap();
    let ca_issuer = rcgen::Issuer::new(ca_params, &ca_key);

    let srv_params = CertificateParams::new(vec![
        "127.0.0.1".to_string(),
        "::1".to_string(),
        "localhost".to_string(),
    ])
    .unwrap();
    let srv_key = KeyPair::generate().unwrap();
    let srv_cert = srv_params.signed_by(&srv_key, &ca_issuer).unwrap();

    let cli_params = CertificateParams::new(vec!["mcp-h2-client".to_string()]).unwrap();
    let cli_key = KeyPair::generate().unwrap();
    let cli_cert = cli_params.signed_by(&cli_key, &ca_issuer).unwrap();

    let ca_pem = ca_cert.pem().into_bytes();
    let mtls = MtlsConfig {
        server_cert_pem: srv_cert.pem().into_bytes(),
        server_key_pem: srv_key.serialize_pem().into_bytes(),
        client_ca_pem: ca_pem.clone(),
    };
    McpTestPki {
        mtls,
        ca_pem,
        client_cert_pem: cli_cert.pem().into_bytes(),
        client_key_pem: cli_key.serialize_pem().into_bytes(),
    }
}

fn build_h2_mtls_connector(pki: &McpTestPki) -> TlsConnector {
    let mut roots = RootCertStore::empty();
    for cert in CertificateDer::pem_slice_iter(&pki.ca_pem) {
        roots.add(cert.unwrap()).unwrap();
    }
    let client_certs: Vec<CertificateDer<'static>> =
        CertificateDer::pem_slice_iter(&pki.client_cert_pem)
            .map(|c| c.unwrap())
            .collect();
    let client_key = PrivateKeyDer::from_pem_slice(&pki.client_key_pem).unwrap();

    let mut client_tls =
        ClientConfig::builder_with_provider(loadbench_core::transport::rustls_ring_provider())
            .with_safe_default_protocol_versions()
            .expect("tls protocol versions")
            .with_root_certificates(roots)
            .with_client_auth_cert(client_certs, client_key)
            .unwrap();
    client_tls.alpn_protocols = vec![b"h2".to_vec(), b"http/1.1".to_vec()];
    TlsConnector::from(Arc::new(client_tls))
}

async fn connect_h2_mtls_client(
    addr: SocketAddr,
    server_name: &str,
    connector: &TlsConnector,
) -> (
    hyper::client::conn::http2::SendRequest<Body>,
    tokio::task::JoinHandle<()>,
) {
    let mut tcp = None;
    for _ in 0..80 {
        if let Ok(stream) = TcpStream::connect(addr).await {
            tcp = Some(stream);
            break;
        }
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    let tcp = tcp.expect("connect to serve_http listener");
    let sni = ServerName::try_from(server_name.to_string()).expect("valid server name");
    let tls_stream = connector.connect(sni, tcp).await.expect("mTLS handshake");
    assert_eq!(
        tls_stream.get_ref().1.alpn_protocol(),
        Some(b"h2".as_slice()),
        "expected HTTP/2 ALPN negotiation"
    );

    let (sender, conn) =
        hyper::client::conn::http2::handshake(TokioExecutor::new(), TokioIo::new(tls_stream))
            .await
            .expect("http2 client handshake");
    let conn_task = tokio::spawn(async move {
        let _ = conn.await;
    });
    (sender, conn_task)
}

#[tokio::test]
async fn serve_http_mtls_http2_validates_authority_and_rejects_desync() {
    let pki = generate_mcp_test_pki();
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
        mtls: Some(pki.mtls.clone()),
        allow_insecure_http: false,
    };

    let srv_handle = tokio::spawn(async move {
        let _ = serve_http(LoadbenchMcpServer::new(), cfg).await;
    });

    let connector = build_h2_mtls_connector(&pki);
    let (mut sender, conn_task) = connect_h2_mtls_client(bind_addr, "127.0.0.1", &connector).await;

    // 1. Allowlisted :authority without Host header -> 200 OK
    let valid_uri = format!("https://127.0.0.1:{}/mcp", bind_addr.port());
    let req_ok = Request::builder()
        .method("POST")
        .uri(&valid_uri)
        .header(header::CONTENT_TYPE, "application/json")
        .header(header::ACCEPT, "application/json, text/event-stream")
        .body(initialize_body())
        .unwrap();
    let resp_ok = sender.send_request(req_ok).await.unwrap();
    assert_eq!(resp_ok.status(), StatusCode::OK);
    let body_bytes = resp_ok.into_body().collect().await.unwrap().to_bytes();
    let body_text = String::from_utf8_lossy(&body_bytes);
    assert!(
        body_text.contains("loadbench-mcp"),
        "expected initialize response body, got: {body_text}"
    );

    // 2. Disallowed :authority (evil.example) without Host header -> 403 Forbidden
    let req_evil = Request::builder()
        .method("POST")
        .uri("https://evil.example/mcp")
        .header(header::CONTENT_TYPE, "application/json")
        .header(header::ACCEPT, "application/json, text/event-stream")
        .body(initialize_body())
        .unwrap();
    let resp_evil = sender.send_request(req_evil).await.unwrap();
    assert_eq!(resp_evil.status(), StatusCode::FORBIDDEN);

    // 3. Mismatched Host vs :authority -> 403 Forbidden
    let req_mismatch = Request::builder()
        .method("POST")
        .uri(&valid_uri)
        .header(header::HOST, format!("localhost:{}", bind_addr.port()))
        .header(header::CONTENT_TYPE, "application/json")
        .header(header::ACCEPT, "application/json, text/event-stream")
        .body(initialize_body())
        .unwrap();
    let resp_mismatch = sender.send_request(req_mismatch).await.unwrap();
    assert_eq!(resp_mismatch.status(), StatusCode::FORBIDDEN);

    // 4. Missing both :authority and Host on HTTP/2 -> 403 Forbidden (or rejected by hyper client if relative)
    let req_no_auth = Request::builder()
        .method("POST")
        .uri("/mcp")
        .header(header::CONTENT_TYPE, "application/json")
        .header(header::ACCEPT, "application/json, text/event-stream")
        .body(initialize_body())
        .unwrap();
    if let Ok(resp_no_auth) = sender.send_request(req_no_auth).await {
        assert_eq!(resp_no_auth.status(), StatusCode::FORBIDDEN);
    }

    conn_task.abort();
    srv_handle.abort();
}

#[tokio::test]
async fn serve_http_mtls_http2_ipv6_loopback_authority_succeeds() {
    let Ok(std_listener) = std::net::TcpListener::bind("[::1]:0") else {
        return;
    };
    let bind_addr = std_listener.local_addr().unwrap();
    drop(std_listener);

    let pki = generate_mcp_test_pki();
    let cfg = HttpServerConfig {
        bind_addr: SocketAddr::new(IpAddr::V6(Ipv6Addr::LOCALHOST), bind_addr.port()),
        auth: HttpAuthConfig {
            bearer_token: None,
            require_mtls: true,
            allowed_hosts: HttpAuthConfig::default_loopback_hosts(bind_addr),
            allowed_origins: vec![],
        },
        mtls: Some(pki.mtls.clone()),
        allow_insecure_http: false,
    };

    let srv_handle = tokio::spawn(async move {
        let _ = serve_http(LoadbenchMcpServer::new(), cfg).await;
    });

    let connector = build_h2_mtls_connector(&pki);
    let (mut sender, conn_task) = connect_h2_mtls_client(bind_addr, "::1", &connector).await;

    let valid_v6_uri = format!("https://[::1]:{}/mcp", bind_addr.port());
    let req_ok = Request::builder()
        .method("POST")
        .uri(&valid_v6_uri)
        .header(header::CONTENT_TYPE, "application/json")
        .header(header::ACCEPT, "application/json, text/event-stream")
        .body(initialize_body())
        .unwrap();
    let resp_ok = sender.send_request(req_ok).await.unwrap();
    assert_eq!(resp_ok.status(), StatusCode::OK);
    let body_bytes = resp_ok.into_body().collect().await.unwrap().to_bytes();
    assert!(String::from_utf8_lossy(&body_bytes).contains("loadbench-mcp"));

    let req_evil = Request::builder()
        .method("POST")
        .uri("https://evil.example/mcp")
        .header(header::CONTENT_TYPE, "application/json")
        .header(header::ACCEPT, "application/json, text/event-stream")
        .body(initialize_body())
        .unwrap();
    let resp_evil = sender.send_request(req_evil).await.unwrap();
    assert_eq!(resp_evil.status(), StatusCode::FORBIDDEN);

    conn_task.abort();
    srv_handle.abort();
}

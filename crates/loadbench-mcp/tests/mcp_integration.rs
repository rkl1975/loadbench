use std::net::{IpAddr, Ipv4Addr, SocketAddr};

use axum::body::Body;
use axum::http::{Request, StatusCode, header};
use loadbench_mcp::{
    HttpAuthConfig, LoadbenchMcpServer, MtlsConfig, MtlsPeerVerified, build_http_router, serve_rw,
};
use rcgen::{BasicConstraints, CertificateParams, IsCa, KeyPair};
use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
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

    let srv_params = CertificateParams::new(vec!["localhost".to_string()]).unwrap();
    let srv_key = KeyPair::generate().unwrap();
    let srv_cert = srv_params.signed_by(&srv_key, &ca_cert, &ca_key).unwrap();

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

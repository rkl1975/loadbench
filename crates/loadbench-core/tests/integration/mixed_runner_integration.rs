//! `kind: mixed` journeys across HTTP, gRPC, WebSocket, and SSE mocks (M5-F1).

use crate::support;

use std::net::SocketAddr;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};

use futures_util::{SinkExt, StreamExt};
use loadbench_core::config::{EnvOptions, ProcessEnv, Spec, validate_str_with_env};
use loadbench_core::engine::{RunnerError, RunnerOptions, ScenarioRunner};
use loadbench_core::safety::{OperatorCliOverrides, OperatorPolicy, Redactor, SsrfPolicy};
use loadbench_core::transport::{DnsMode, DnsResolver, TransportConfig};
use support::{StreamProto, spawn_stream_server};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;
use tokio_tungstenite::tungstenite::Message;

/// Minimal HTTP/1.1 mock: `/events` is an SSE stream, everything else a JSON login response.
async fn spawn_http() -> (SocketAddr, Arc<Mutex<Vec<String>>>) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let seen = Arc::new(Mutex::new(Vec::new()));
    let log = Arc::clone(&seen);
    tokio::spawn(async move {
        while let Ok((mut sock, _)) = listener.accept().await {
            let log = Arc::clone(&log);
            tokio::spawn(async move {
                let mut buf = vec![0u8; 8192];
                let n = sock.read(&mut buf).await.unwrap_or(0);
                let head = String::from_utf8_lossy(&buf[..n]).into_owned();
                let sse = head.contains(" /events");
                log.lock().unwrap().push(head);
                let (ctype, body) = if sse {
                    (
                        "text/event-stream",
                        "data: {\"n\":1}\n\ndata: {\"n\":2}\n\n",
                    )
                } else {
                    ("application/json", "{\"token\":\"journey-token-4242\"}")
                };
                let resp = format!(
                    "HTTP/1.1 200 OK\r\ncontent-type: {ctype}\r\nx-session-id: sess-778899\r\ncontent-length: {}\r\nconnection: close\r\n\r\n{body}",
                    body.len()
                );
                let _ = sock.write_all(resp.as_bytes()).await;
                let _ = sock.shutdown().await;
            });
        }
    });
    (addr, seen)
}

#[derive(Default)]
struct WsLog {
    connections: AtomicUsize,
    texts: Mutex<Vec<String>>,
    auth: Mutex<Vec<String>>,
}

async fn spawn_ws() -> (SocketAddr, Arc<WsLog>) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let log = Arc::new(WsLog::default());
    let shared = Arc::clone(&log);
    tokio::spawn(async move {
        while let Ok((sock, _)) = listener.accept().await {
            let log = Arc::clone(&shared);
            tokio::spawn(async move {
                let hdr_log = Arc::clone(&log);
                #[allow(clippy::result_large_err)]
                let on_headers = move |req: &http::Request<()>, resp: http::Response<()>| {
                    if let Some(v) = req.headers().get("authorization") {
                        let auth = v.to_str().unwrap_or("").to_string();
                        hdr_log.auth.lock().unwrap().push(auth);
                    }
                    Ok(resp)
                };
                let Ok(mut ws) = tokio_tungstenite::accept_hdr_async(sock, on_headers).await else {
                    return;
                };
                log.connections.fetch_add(1, Ordering::SeqCst);
                while let Some(Ok(msg)) = ws.next().await {
                    if let Message::Text(t) = msg {
                        log.texts.lock().unwrap().push(t.to_string());
                        if ws.send(Message::Text(t)).await.is_err() {
                            break;
                        }
                    }
                }
            });
        }
    });
    (addr, log)
}

fn spec_from(yaml: &str) -> Spec {
    validate_str_with_env(yaml, &ProcessEnv, EnvOptions::default())
        .expect("valid mixed spec")
        .spec
        .expect("materialized")
}

async fn build(spec: Spec, options: RunnerOptions) -> Result<ScenarioRunner, RunnerError> {
    let op = OperatorPolicy::from_cli(&OperatorCliOverrides {
        allow_loopback: Some(true),
        ..Default::default()
    });
    let effective = op.intersect(&spec.safety);
    let ssrf = SsrfPolicy {
        allow_hosts: effective.allow_hosts.clone(),
        allow_loopback: Some(Vec::new()),
        ..Default::default()
    };
    ScenarioRunner::new_with_options(
        spec,
        effective,
        Some(ssrf),
        Redactor::new(),
        TransportConfig::default(),
        Arc::new(DnsResolver::new(DnsMode::Cache).unwrap()),
        16,
        options,
    )
    .await
}

fn header(http: SocketAddr, grpc: &str) -> String {
    format!(
        "version: \"1\"\nkind: \"mixed\"\ntarget: \"http://{http}\"\n{grpc}phases:\n  - name: \"p\"\n    executor: \"constant-vus\"\n    vus: 2\n    duration: \"200ms\"\nscenarios:\n  - name: \"journey\"\n    steps:\n"
    )
}

#[tokio::test]
async fn http_token_flows_into_grpc_ws_and_sse_steps() {
    let proto = StreamProto::new("journey");
    let grpc = spawn_stream_server(proto.pool.clone()).await;
    let (http, http_log) = spawn_http().await;
    let (ws, ws_log) = spawn_ws().await;
    let yaml = format!(
        r#"{}      - name: "login"
        post: "/login"
        json: {{ user: "a" }}
        extract:
          token: {{ path: "$.token", secret: true }}
          session: {{ header: "X-Session-Id", secret: true }}
      - name: "rpc"
        target: "http://{}"
        grpc:
          method: "stream.v1.StreamService/Echo"
          metadata: {{ authorization: "Bearer {{{{token}}}}" }}
          json: {{ text: "{{{{session}}}}" }}
        extract:
          grpc_session: {{ grpc_metadata: "x-session-token" }}
        checks:
          - grpc_status: 0
      - name: "live"
        target: "ws://{ws}"
        ws:
          path: "/live"
          headers: {{ authorization: "Bearer {{{{token}}}}" }}
          send_text: "{{{{grpc_session}}}}"
      - name: "events"
        sse:
          path: "/events"
          headers: {{ x-from-grpc: "{{{{grpc_session}}}}" }}
        checks:
          - status: 200
          - min_events: 2
"#,
        header(
            http,
            &format!("grpc:\n  proto_files: [\"{}\"]\n", proto.file.display())
        ),
        grpc.addr,
    );
    let runner = build(spec_from(&yaml), RunnerOptions::default())
        .await
        .expect("runner");
    let summary = runner.run(false).await.expect("run");
    assert!(summary.completed_iterations >= 1);
    assert_eq!(summary.http_req_failed, 0, "{:?}", summary.errors);

    assert!(
        grpc.stats
            .auth
            .lock()
            .unwrap()
            .iter()
            .all(|a| a == "Bearer journey-token-4242")
    );
    assert!(
        grpc.stats
            .received
            .lock()
            .unwrap()
            .iter()
            .all(|t| t == "sess-778899")
    );
    assert!(!ws_log.texts.lock().unwrap().is_empty());
    assert!(
        ws_log
            .texts
            .lock()
            .unwrap()
            .iter()
            .all(|t| t == "meta-session-5511")
    );
    assert!(
        ws_log
            .auth
            .lock()
            .unwrap()
            .iter()
            .all(|a| a == "Bearer journey-token-4242")
    );
    assert!(
        http_log
            .lock()
            .unwrap()
            .iter()
            .any(|h| h.contains("/events") && h.contains("x-from-grpc: meta-session-5511"))
    );

    // Every series is recorded under its own step, within the per-step cardinality estimate.
    let agg = runner.histogram_aggregator().lock().unwrap();
    for label in [
        "login",
        "rpc",
        "live",
        "events",
        "events:ttfe",
        "events:inter_event",
    ] {
        let key = loadbench_core::metrics::MetricKey {
            scenario: "journey".to_string(),
            step: label.to_string(),
            status_class: loadbench_core::metrics::StatusClass::Success2xx,
            phase_id: None,
        };
        assert!(agg.by_key(&key).is_some_and(|h| !h.is_empty()), "{label}");
    }
}

#[tokio::test]
async fn extracted_header_and_metadata_values_are_redacted_in_errors() {
    let proto = StreamProto::new("redact");
    let grpc = spawn_stream_server(proto.pool.clone()).await;
    let (http, _) = spawn_http().await;
    let yaml = format!(
        r#"{}      - name: "rpc"
        target: "http://{}"
        grpc:
          method: "stream.v1.StreamService/Echo"
          json: {{ text: "x" }}
        extract:
          opaque: {{ grpc_metadata: "x-session-token" }}
      - name: "leak"
        target: "http://{}"
        grpc:
          method: "stream.v1.StreamService/Echo"
          json: {{ text: "{{{{opaque}}}}", fail_code: 7 }}
        checks:
          - grpc_status: 0
"#,
        header(http, "grpc:\n  reflection: true\n"),
        grpc.addr,
        grpc.addr,
    );
    let runner = build(spec_from(&yaml), RunnerOptions::default())
        .await
        .unwrap();
    let summary = runner.run(false).await.unwrap();
    assert!(summary.check_failures_total >= 1);
    assert!(
        grpc.stats
            .received
            .lock()
            .unwrap()
            .iter()
            .any(|t| t == "meta-session-5511")
    );
    let errors = serde_json::to_string(&summary.errors).unwrap();
    assert!(!errors.contains("meta-session-5511"), "{errors}");
}

#[tokio::test]
async fn distinct_targets_never_share_connections() {
    let proto = StreamProto::new("isolate");
    let grpc_a = spawn_stream_server(proto.pool.clone()).await;
    let grpc_b = spawn_stream_server(proto.pool.clone()).await;
    let (http, _) = spawn_http().await;
    let (ws_a, log_a) = spawn_ws().await;
    let (ws_b, log_b) = spawn_ws().await;
    let mut steps = String::new();
    for (name, addr) in [("a", grpc_a.addr), ("b", grpc_b.addr)] {
        steps += &format!(
            "      - target: \"http://{addr}\"\n        grpc: {{ method: \"stream.v1.StreamService/Echo\", json: {{ text: \"{name}\" }} }}\n"
        );
    }
    for (name, addr) in [("a", ws_a), ("b", ws_b)] {
        steps +=
            &format!("      - target: \"ws://{addr}\"\n        ws: {{ send_text: \"{name}\" }}\n");
    }
    let yaml = header(http, "grpc:\n  reflection: true\n") + steps.as_str();
    // One pooled slot: target isolation must come from the key, not from slot count.
    let options = RunnerOptions::default()
        .with_max_grpc_connections(1)
        .with_max_ws_connections(1);
    let runner = build(spec_from(&yaml), options).await.unwrap();
    let summary = runner.run(false).await.unwrap();
    assert_eq!(summary.http_req_failed, 0, "{:?}", summary.errors);
    assert!(summary.completed_iterations >= 2);
    for (server, name) in [(&grpc_a, "a"), (&grpc_b, "b")] {
        assert!(
            server
                .stats
                .received
                .lock()
                .unwrap()
                .iter()
                .all(|t| t == name)
        );
        // Reflection seeds the pooled channel, so one connection serves the whole run.
        assert_eq!(server.stats.connections.load(Ordering::SeqCst), 1);
    }
    for (log, name) in [(&log_a, "a"), (&log_b, "b")] {
        assert!(log.texts.lock().unwrap().iter().all(|t| t == name));
        assert!(!log.texts.lock().unwrap().is_empty());
        assert_eq!(log.connections.load(Ordering::SeqCst), 1);
    }
}

#[tokio::test]
async fn step_target_outside_policy_fails_before_dialing() {
    let (http, log) = spawn_http().await;
    let (other, other_log) = spawn_http().await;
    // The step targets a live mock on another loopback port that the policy does not allow.
    let yaml = format!(
        "{}      - get: \"/\"\n        target: \"http://{other}\"\n",
        header(http, "")
    );
    let op = OperatorPolicy::from_cli(&OperatorCliOverrides {
        allow_loopback: Some(true),
        ..Default::default()
    });
    let spec = spec_from(&yaml);
    let ssrf = SsrfPolicy {
        allow_loopback: Some(vec![http.port()]),
        ..Default::default()
    };
    let err = ScenarioRunner::new_with_options(
        spec.clone(),
        op.intersect(&spec.safety),
        Some(ssrf),
        Redactor::new(),
        TransportConfig::default(),
        Arc::new(DnsResolver::new(DnsMode::Cache).unwrap()),
        16,
        RunnerOptions::default(),
    )
    .await
    .err();
    assert!(matches!(err, Some(RunnerError::Config(_))), "{err:?}");
    assert!(log.lock().unwrap().is_empty() && other_log.lock().unwrap().is_empty());
}

#[tokio::test]
async fn mixed_full_url_sse_steps_isolate_tls_sessions_across_ports() {
    use loadbench_core::transport::{TlsOptions, install_rustls_ring_provider};
    use rcgen::{CertificateParams, KeyPair};
    use rustls::pki_types::pem::PemObject;
    use rustls::pki_types::{CertificateDer, PrivateKeyDer};
    use rustls::server::ServerSessionMemoryCache;
    use rustls::{HandshakeKind, ServerConfig};
    use tokio_rustls::TlsAcceptor;

    install_rustls_ring_provider();
    let key = KeyPair::generate().unwrap();
    let params = CertificateParams::new(vec!["127.0.0.1".to_owned()]).unwrap();
    let cert = params.self_signed(&key).unwrap();
    let cert_pem = cert.pem().into_bytes();
    let key_pem = key.serialize_pem().into_bytes();
    let server_certs: Vec<CertificateDer<'static>> = CertificateDer::pem_slice_iter(&cert_pem)
        .map(|c| c.unwrap())
        .collect();
    let server_key = PrivateKeyDer::from_pem_slice(&key_pem).unwrap();
    let shared_sessions = ServerSessionMemoryCache::new(32);

    let spawn_tls_sse = |label: &'static str| {
        let certs = server_certs.clone();
        let key = server_key.clone_key();
        let cache = Arc::clone(&shared_sessions);
        async move {
            let mut srv_cfg = ServerConfig::builder_with_provider(
                loadbench_core::transport::rustls_ring_provider(),
            )
            .with_safe_default_protocol_versions()
            .expect("tls protocol versions")
            .with_no_client_auth()
            .with_single_cert(certs, key)
            .unwrap();
            srv_cfg.session_storage = cache;
            srv_cfg.alpn_protocols = vec![b"http/1.1".to_vec()];
            let acceptor = TlsAcceptor::from(Arc::new(srv_cfg));
            let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
            let addr = listener.local_addr().unwrap();
            let handshakes: Arc<Mutex<Vec<Option<HandshakeKind>>>> =
                Arc::new(Mutex::new(Vec::new()));
            let log = Arc::clone(&handshakes);
            let handle = tokio::spawn(async move {
                while let Ok((tcp, _)) = listener.accept().await {
                    let acceptor = acceptor.clone();
                    let log = Arc::clone(&log);
                    tokio::spawn(async move {
                        let Ok(mut tls) = acceptor.accept(tcp).await else {
                            return;
                        };
                        log.lock().unwrap().push(tls.get_ref().1.handshake_kind());
                        let mut buf = [0u8; 2048];
                        let _ = tls.read(&mut buf).await;
                        let body = format!("data: {{\"srv\":\"{label}\"}}\n\n");
                        let resp = format!(
                            "HTTP/1.1 200 OK\r\nContent-Type: text/event-stream\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                            body.len()
                        );
                        let _ = tls.write_all(resp.as_bytes()).await;
                        let _ = tls.shutdown().await;
                    });
                }
            });
            (addr, handshakes, handle)
        }
    };

    let (p1, hs1, h1) = spawn_tls_sse("p1").await;
    let (p2, hs2, h2) = spawn_tls_sse("p2").await;

    // Neither step sets `step.target`; both use full URLs in `sse.path`.
    let yaml = format!(
        r#"
version: "1"
kind: "mixed"
target: "https://{p1}"
phases:
  - name: "p"
    executor: "constant-vus"
    vus: 1
    duration: "100ms"
scenarios:
  - name: "s"
    steps:
      - name: "s1"
        sse:
          path: "https://{p1}/s1"
        checks:
          - status: 200
          - min_events: 1
      - name: "s2"
        sse:
          path: "https://{p2}/s2"
        checks:
          - status: 200
          - min_events: 1
"#
    );

    let spec = spec_from(&yaml);
    let op = OperatorPolicy::from_cli(&OperatorCliOverrides {
        allow_loopback: Some(true),
        ..Default::default()
    });
    let effective = op.intersect(&spec.safety);
    let ssrf = SsrfPolicy {
        allow_hosts: effective.allow_hosts.clone(),
        allow_loopback: Some(Vec::new()),
        ..Default::default()
    };
    let tcfg = TransportConfig {
        tls: TlsOptions {
            custom_ca_pem: Some(cert_pem),
            ..Default::default()
        },
        ..Default::default()
    };
    let runner = ScenarioRunner::new_with_options(
        spec,
        effective,
        Some(ssrf),
        Redactor::new(),
        tcfg,
        Arc::new(DnsResolver::new(DnsMode::Cache).unwrap()),
        8,
        RunnerOptions::default(),
    )
    .await
    .unwrap();

    let smoke = runner.run_smoke().await.unwrap();
    assert!(smoke.passed, "{:?}", smoke.steps);
    assert_eq!(*hs1.lock().unwrap(), vec![Some(HandshakeKind::Full)]);
    assert_eq!(*hs2.lock().unwrap(), vec![Some(HandshakeKind::Full)]);

    h1.abort();
    h2.abort();
}

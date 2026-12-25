use std::collections::HashMap;
use std::convert::Infallible;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::pin::Pin;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::task::{Context, Poll};
use std::time::Duration;

use base64::Engine as _;
use bytes::Bytes;
use futures_util::{SinkExt, StreamExt};
use http::header::ACCEPT_ENCODING;
use http::{Response, StatusCode};
use http_body_util::{BodyExt, Full, StreamBody};
use hyper::body::Frame;
use hyper::server::conn::http1;
use hyper::service::service_fn;
use loadbench_core::config::{EnvOptions, ProcessEnv, validate_str_with_env};
use loadbench_core::engine::{RunnerOptions, ScenarioRunner};
use loadbench_core::metrics::{MetricKey, StatusClass};
use loadbench_core::safety::{
    OperatorCliOverrides, OperatorPolicy, REDACTED, Redactor, SsrfPolicy,
};
use loadbench_core::transport::{
    DnsMode, DnsResolver, PoolMode, TlsOptions, TransportConfig, TransportTimeouts,
    install_rustls_ring_provider,
};
use rcgen::{CertificateParams, KeyPair};
use rustls::ServerConfig;
use rustls::pki_types::pem::PemObject;
use rustls::pki_types::{CertificateDer, PrivateKeyDer};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;
use tokio::sync::mpsc;
use tokio_rustls::TlsAcceptor;
use tokio_tungstenite::tungstenite::Message;

struct TestHyperIo<T>(T);

impl<T: tokio::io::AsyncRead + Unpin> hyper::rt::Read for TestHyperIo<T> {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        mut buf: hyper::rt::ReadBufCursor<'_>,
    ) -> Poll<Result<(), std::io::Error>> {
        let n = unsafe {
            let mut tbuf = tokio::io::ReadBuf::uninit(buf.as_mut());
            match Pin::new(&mut self.0).poll_read(cx, &mut tbuf) {
                Poll::Ready(Ok(())) => tbuf.filled().len(),
                Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                Poll::Pending => return Poll::Pending,
            }
        };
        unsafe {
            buf.advance(n);
        }
        Poll::Ready(Ok(()))
    }
}

impl<T: tokio::io::AsyncWrite + Unpin> hyper::rt::Write for TestHyperIo<T> {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<Result<usize, std::io::Error>> {
        Pin::new(&mut self.0).poll_write(cx, buf)
    }

    fn poll_flush(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<Result<(), std::io::Error>> {
        Pin::new(&mut self.0).poll_flush(cx)
    }

    fn poll_shutdown(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<Result<(), std::io::Error>> {
        Pin::new(&mut self.0).poll_shutdown(cx)
    }
}

fn build_policy(
    allow_loopback: bool,
    allow_hosts: Option<Vec<String>>,
) -> (loadbench_core::safety::EffectivePolicy, SsrfPolicy) {
    let op = OperatorPolicy::from_cli(&OperatorCliOverrides {
        allow_loopback: Some(allow_loopback),
        allow_hosts,
        ..Default::default()
    });
    let effective = op.intersect(&Default::default());
    let ssrf = SsrfPolicy {
        allow_hosts: effective.allow_hosts.clone(),
        allow_loopback: if effective.cidrs.allow_loopback {
            Some(effective.cidrs.allow_loopback_ports.clone())
        } else {
            None
        },
        allow_private_cidrs: effective.cidrs.allow_private_cidrs,
        allow_metadata: effective.cidrs.allow_metadata,
        respect_proxy_env: effective.cidrs.allow_proxy_env,
        ..Default::default()
    };
    (effective, ssrf)
}

fn default_transport(request_timeout: Duration) -> TransportConfig {
    TransportConfig {
        pool_mode: PoolMode::PerVu,
        timeouts: TransportTimeouts {
            connect: Duration::from_secs(2),
            tls: Duration::from_secs(2),
            request: request_timeout,
            graceful_stop: Duration::from_millis(500),
        },
        ..Default::default()
    }
}

#[derive(Default)]
struct WsTestStats {
    connections: AtomicUsize,
    seen_texts: std::sync::Mutex<Vec<String>>,
    seen_binaries: std::sync::Mutex<Vec<Vec<u8>>>,
    seen_pings: AtomicUsize,
}

async fn spawn_ws_app_server() -> (SocketAddr, Arc<WsTestStats>, tokio::task::JoinHandle<()>) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let stats = Arc::new(WsTestStats::default());
    let stats_clone = Arc::clone(&stats);

    let handle = tokio::spawn(async move {
        while let Ok((tcp, _)) = listener.accept().await {
            let stats_conn = Arc::clone(&stats_clone);
            tokio::spawn(async move {
                let mut req_path = String::new();
                let mut seen_auth = None::<String>;
                #[allow(clippy::result_large_err)]
                let ws = tokio_tungstenite::accept_hdr_async(
                    tcp,
                    |req: &http::Request<()>, mut resp: http::Response<()>| {
                        req_path = req.uri().path().to_string();
                        if let Some(auth) = req.headers().get("authorization") {
                            seen_auth = auth.to_str().ok().map(ToOwned::to_owned);
                        }
                        resp.headers_mut()
                            .insert("x-ws-upgrade", http::HeaderValue::from_static("accepted"));
                        resp.headers_mut().insert(
                            "set-cookie",
                            http::HeaderValue::from_static("ws_sid=secret_cookie_999"),
                        );
                        Ok(resp)
                    },
                )
                .await;
                let Ok(mut ws) = ws else {
                    return;
                };
                stats_conn.connections.fetch_add(1, Ordering::SeqCst);

                while let Some(Ok(msg)) = ws.next().await {
                    match msg {
                        Message::Text(txt) => {
                            stats_conn.seen_texts.lock().unwrap().push(txt.to_string());
                            let reply = if req_path.starts_with("/auth") {
                                let b64_msg = base64::engine::general_purpose::STANDARD
                                    .encode(b"binary-secret-payload");
                                serde_json::json!({
                                    "token": "ws_secret_tok_12345",
                                    "b64": b64_msg,
                                    "echo": txt.as_str(),
                                })
                                .to_string()
                            } else {
                                serde_json::json!({
                                    "path": req_path,
                                    "auth": seen_auth,
                                    "echo": txt.as_str(),
                                    "secret_leak": "ws_secret_tok_12345",
                                })
                                .to_string()
                            };
                            if ws.send(Message::Text(reply.into())).await.is_err() {
                                break;
                            }
                        }
                        Message::Binary(bin) => {
                            stats_conn.seen_binaries.lock().unwrap().push(bin.to_vec());
                            if ws.send(Message::Binary(bin)).await.is_err() {
                                break;
                            }
                        }
                        Message::Ping(p) => {
                            stats_conn.seen_pings.fetch_add(1, Ordering::SeqCst);
                            if ws.send(Message::Pong(p)).await.is_err() {
                                break;
                            }
                        }
                        Message::Close(_) => {
                            let _ = ws.close(None).await;
                            break;
                        }
                        _ => {}
                    }
                }
            });
        }
    });

    (addr, stats, handle)
}

async fn spawn_ws_http_reject_server(
    status: u16,
    body: impl Into<String>,
) -> (SocketAddr, Arc<AtomicUsize>, tokio::task::JoinHandle<()>) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let hits = Arc::new(AtomicUsize::new(0));
    let hits_clone = Arc::clone(&hits);
    let body = Arc::new(body.into());

    let handle = tokio::spawn(async move {
        while let Ok((mut stream, _)) = listener.accept().await {
            let hits_conn = Arc::clone(&hits_clone);
            let body_conn = Arc::clone(&body);
            tokio::spawn(async move {
                let mut buf = Vec::new();
                let mut tmp = [0u8; 1024];
                loop {
                    let Ok(n) = stream.read(&mut tmp).await else {
                        return;
                    };
                    if n == 0 {
                        return;
                    }
                    buf.extend_from_slice(&tmp[..n]);
                    if buf.windows(4).any(|w| w == b"\r\n\r\n") {
                        break;
                    }
                }
                hits_conn.fetch_add(1, Ordering::SeqCst);
                let resp = format!(
                    "HTTP/1.1 {status} Rejected\r\nContent-Type: application/json\r\nX-Reject-Reason: denied\r\nSet-Cookie: sess=top_secret_upgrade_cookie\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                    body_conn.len(),
                    body_conn
                );
                let _ = stream.write_all(resp.as_bytes()).await;
                let _ = stream.shutdown().await;
            });
        }
    });

    (addr, hits, handle)
}

#[tokio::test]
async fn ws_text_binary_base64_ping_histograms_and_invariants() {
    let (addr, stats, server) = spawn_ws_app_server().await;
    let yaml = format!(
        r#"
version: "1"
kind: "ws"
target: "ws://{addr}"
phases:
  - name: "steady"
    executor: "constant-vus"
    vus: 1
    duration: "120ms"
thresholds:
  - "http_req_failed == 0"
scenarios:
  - name: "ws_flow"
    steps:
      - name: "auth_ws"
        ws:
          path: "/auth/{{{{int(1, 999)}}}}"
          send_text: '{{"hello":"{{{{uuid()}}}}"}}'
          frames: 1
        extract:
          ws_token:
            path: "$.token"
            secret: true
          b64_payload:
            path: "$.b64"
        checks:
          - jsonpath: "$.token"
            min_len: 5
      - name: "bin_stream"
        ws:
          path: "/stream"
          headers:
            authorization: "Bearer {{{{ws_token}}}}"
          send_binary_base64: "{{{{b64_payload}}}}"
          frames: 3
          send_interval: "15ms"
          ping_interval: "10ms"
"#
    );

    let spec = validate_str_with_env(&yaml, &ProcessEnv, EnvOptions::default())
        .expect("valid ws spec")
        .spec
        .expect("materialized");
    let (effective, ssrf) = build_policy(true, None);
    let dns = Arc::new(DnsResolver::new(DnsMode::Cache).unwrap());
    let runner = ScenarioRunner::new(
        spec,
        effective,
        Some(ssrf),
        Redactor::new(),
        default_transport(Duration::from_secs(2)),
        dns,
        16,
    )
    .await
    .expect("build ws runner");

    let dry = runner.dry_run().await.expect("dry run");
    assert_eq!(dry.rendered_preview_urls.len(), 2);
    assert!(dry.rendered_preview_urls[0].contains("/auth/"));
    assert_eq!(stats.connections.load(Ordering::SeqCst), 0);

    let smoke = runner.run_smoke().await.expect("smoke");
    assert!(smoke.passed, "smoke failed: {smoke:?}");
    assert_eq!(smoke.steps.len(), 2);
    assert_eq!(smoke.steps[0].status, Some(101));
    let snip0 = smoke.steps[0]
        .response_body_snippet
        .as_deref()
        .expect("ws smoke snippet");
    assert!(
        !snip0.contains("ws_secret_tok_12345"),
        "secret token leaked in smoke snippet: {snip0}"
    );
    assert!(snip0.contains(REDACTED));

    let details = runner.run_with_details(false).await.expect("run");
    assert!(details.thresholds_passed);
    assert_eq!(details.summary.http_req_failed, 0);
    assert!(details.summary.http_reqs_total >= 2);
    assert!(details.summary.http_req_failed <= details.summary.http_reqs_total);

    let live = runner.live_metrics();
    let status_sum = live.status_1xx
        + live.status_2xx
        + live.status_3xx
        + live.status_4xx
        + live.status_5xx
        + live.status_transport_error;
    assert_eq!(live.http_reqs_total, status_sum);

    let binaries = stats.seen_binaries.lock().unwrap();
    assert!(!binaries.is_empty());
    assert!(binaries.iter().all(|b| b == b"binary-secret-payload"));
    assert!(stats.seen_pings.load(Ordering::SeqCst) >= 1);

    let agg = runner.histogram_aggregator().lock().unwrap();
    let bin_key = MetricKey {
        scenario: "ws_flow".to_string(),
        step: "bin_stream".to_string(),
        status_class: StatusClass::Success2xx,
        phase_id: None,
    };
    let ping_key = MetricKey {
        scenario: "ws_flow".to_string(),
        step: "bin_stream:ping".to_string(),
        status_class: StatusClass::Success2xx,
        phase_id: None,
    };
    assert!(agg.by_key(&bin_key).is_some_and(|h| h.len() >= 3));
    assert!(
        agg.by_key(&ping_key).is_some_and(|h| !h.is_empty()),
        "expected bin_stream:ping histogram entries"
    );

    server.abort();
}

#[tokio::test]
async fn wss_custom_ca_and_upgrade_http_4xx_5xx_status_mapping() {
    install_rustls_ring_provider();
    let key = KeyPair::generate().unwrap();
    let params = CertificateParams::new(vec!["wss.loadbench.test".to_owned()]).unwrap();
    let cert = params.self_signed(&key).unwrap();
    let cert_pem = cert.pem().into_bytes();
    let key_pem = key.serialize_pem().into_bytes();

    let server_certs: Vec<CertificateDer<'static>> = CertificateDer::pem_slice_iter(&cert_pem)
        .map(|c| c.unwrap())
        .collect();
    let server_key = PrivateKeyDer::from_pem_slice(&key_pem).unwrap();
    let server_cfg = Arc::new(
        ServerConfig::builder_with_provider(loadbench_core::transport::rustls_ring_provider())
            .with_safe_default_protocol_versions()
            .expect("tls protocol versions")
            .with_no_client_auth()
            .with_single_cert(server_certs, server_key)
            .unwrap(),
    );
    let acceptor = TlsAcceptor::from(server_cfg);

    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let wss_addr = listener.local_addr().unwrap();
    let wss_server = tokio::spawn(async move {
        while let Ok((tcp, _)) = listener.accept().await {
            let acceptor = acceptor.clone();
            tokio::spawn(async move {
                if let Ok(tls) = acceptor.accept(tcp).await
                    && let Ok(mut ws) = tokio_tungstenite::accept_async(tls).await
                {
                    while let Some(Ok(msg)) = ws.next().await {
                        if matches!(msg, Message::Text(_) | Message::Binary(_))
                            && ws.send(msg).await.is_err()
                        {
                            break;
                        }
                    }
                }
            });
        }
    });

    let mut records = HashMap::new();
    records.insert(
        "wss.loadbench.test".to_owned(),
        vec![IpAddr::V4(Ipv4Addr::LOCALHOST)],
    );
    let dns = Arc::new(DnsResolver::with_static_records(DnsMode::Cache, records));
    let (effective, ssrf) = build_policy(true, Some(vec!["wss.loadbench.test".to_owned()]));
    let mut transport = default_transport(Duration::from_secs(2));
    transport.tls = TlsOptions {
        custom_ca_pem: Some(cert_pem),
        ..Default::default()
    };

    let wss_yaml = format!(
        r#"
version: "1"
kind: "ws"
target: "wss://wss.loadbench.test:{}"
phases:
  - name: "p1"
    executor: "constant-vus"
    vus: 1
    duration: "50ms"
scenarios:
  - name: "tls_ws"
    steps:
      - name: "echo"
        ws:
          path: "/tls"
          send_text: '{{"tls":"ok"}}'
        checks:
          - jsonpath: "$.tls"
"#,
        wss_addr.port()
    );
    let wss_spec = validate_str_with_env(&wss_yaml, &ProcessEnv, EnvOptions::default())
        .unwrap()
        .spec
        .unwrap();
    let runner = ScenarioRunner::new(
        wss_spec,
        effective,
        Some(ssrf),
        Redactor::new(),
        transport,
        dns,
        16,
    )
    .await
    .unwrap();
    let res = runner.run_with_details(false).await.unwrap();
    assert!(res.summary.http_reqs_total >= 1);
    assert_eq!(res.summary.http_req_failed, 0);
    wss_server.abort();

    // 401 and 503 WS upgrade rejections map to 4xx and 5xx StatusClass + scrubbed ErrorRingBuffer.
    for (code, expected_class) in [
        (401u16, StatusClass::ClientError4xx),
        (503u16, StatusClass::ServerError5xx),
    ] {
        let (rej_addr, rej_hits, rej_server) =
            spawn_ws_http_reject_server(code, r#"{"error":"upgrade denied"}"#).await;
        let yaml = format!(
            r#"
version: "1"
kind: "ws"
target: "ws://{rej_addr}"
phases:
  - name: "p1"
    executor: "constant-vus"
    vus: 1
    duration: "50ms"
scenarios:
  - name: "reject"
    steps:
      - name: "upgrade"
        ws:
          path: "/ws"
          headers:
            authorization: "Bearer secret_ws_hdr_123"
"#
        );
        let spec = validate_str_with_env(&yaml, &ProcessEnv, EnvOptions::default())
            .unwrap()
            .spec
            .unwrap();
        let (eff, ssrf_rej) = build_policy(true, None);
        let dns_rej = Arc::new(DnsResolver::new(DnsMode::Cache).unwrap());
        let rej_runner = ScenarioRunner::new(
            spec,
            eff,
            Some(ssrf_rej),
            Redactor::new(),
            default_transport(Duration::from_secs(2)),
            dns_rej,
            16,
        )
        .await
        .unwrap();

        let smoke = rej_runner.run_smoke().await.unwrap();
        assert!(!smoke.passed);
        assert_eq!(smoke.steps[0].status, Some(code));

        let summary = rej_runner.run_with_details(false).await.unwrap();
        assert!(summary.summary.http_reqs_total >= 1);
        assert_eq!(
            summary.summary.http_req_failed,
            summary.summary.http_reqs_total
        );
        assert!(rej_hits.load(Ordering::SeqCst) >= 2);
        let live = rej_runner.live_metrics();
        if code == 401 {
            assert_eq!(live.status_4xx, summary.summary.http_reqs_total);
        } else {
            assert_eq!(live.status_5xx, summary.summary.http_reqs_total);
        }
        assert!(!summary.summary.errors.is_empty());
        let err_rec = &summary.summary.errors[0];
        assert_eq!(err_rec.status, Some(code));
        assert!(
            !format!("{:?}", err_rec.request_headers).contains("secret_ws_hdr_123"),
            "authorization header was not redacted"
        );
        assert!(
            !format!("{:?}", err_rec.response_headers).contains("top_secret_upgrade_cookie"),
            "set-cookie header was not redacted"
        );
        let agg = rej_runner.histogram_aggregator().lock().unwrap();
        assert!(
            agg.by_key(&MetricKey {
                scenario: "reject".to_string(),
                step: "upgrade".to_string(),
                status_class: expected_class,
                phase_id: None,
            })
            .is_some()
        );
        rej_server.abort();
    }
}

#[tokio::test]
async fn ws_extract_secret_redaction_and_shutdown_cancellation() {
    let (addr, _stats, server) = spawn_ws_app_server().await;
    let yaml = format!(
        r#"
version: "1"
kind: "ws"
target: "ws://{addr}"
phases:
  - name: "p1"
    executor: "constant-vus"
    vus: 1
    duration: "50ms"
scenarios:
  - name: "redact"
    steps:
      - name: "fail_chk"
        ws:
          path: "/auth/1"
          send_text: "hi"
        extract:
          tok:
            path: "$.token"
            secret: true
          missing:
            path: "$.does_not_exist"
        checks:
          - jsonpath: "$.nonexistent"
"#
    );
    let spec = validate_str_with_env(&yaml, &ProcessEnv, EnvOptions::default())
        .unwrap()
        .spec
        .unwrap();
    let (eff, ssrf) = build_policy(true, None);
    let dns = Arc::new(DnsResolver::new(DnsMode::Cache).unwrap());
    let runner = ScenarioRunner::new(
        spec,
        eff,
        Some(ssrf),
        Redactor::new(),
        default_transport(Duration::from_secs(2)),
        dns,
        16,
    )
    .await
    .unwrap();

    let res = runner.run_with_details(false).await.unwrap();
    assert!(res.summary.http_reqs_total >= 1);
    assert_eq!(
        res.summary.http_req_failed, res.summary.http_reqs_total,
        "check + extract failure on same step must not double-count http_req_failed"
    );
    assert_eq!(
        res.summary.check_failures_total,
        res.summary.http_reqs_total
    );
    assert_eq!(
        res.summary.extract_failures_total,
        res.summary.http_reqs_total
    );
    for err in &res.summary.errors {
        let snip = err.response_body_snippet.as_deref().unwrap_or("");
        assert!(
            !snip.contains("ws_secret_tok_12345"),
            "leaked secret: {snip}"
        );
        assert!(snip.contains(REDACTED));
    }
    server.abort();

    // ShutdownSignal cancels an in-flight stalled WS frame wait cleanly.
    let stalled_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let stalled_addr = stalled_listener.local_addr().unwrap();
    let stalled_server = tokio::spawn(async move {
        if let Ok((tcp, _)) = stalled_listener.accept().await
            && let Ok(mut ws) = tokio_tungstenite::accept_async(tcp).await
        {
            // Accept and never reply to frames until closed.
            while let Some(Ok(_)) = ws.next().await {
                tokio::time::sleep(Duration::from_secs(10)).await;
            }
        }
    });

    let stall_yaml = format!(
        r#"
version: "1"
kind: "ws"
target: "ws://{stalled_addr}"
phases:
  - name: "p1"
    executor: "constant-vus"
    vus: 1
    duration: "50ms"
scenarios:
  - name: "stall"
    steps:
      - name: "wait_forever"
        ws:
          path: "/stall"
          send_text: "ping"
"#
    );
    let stall_spec = validate_str_with_env(&stall_yaml, &ProcessEnv, EnvOptions::default())
        .unwrap()
        .spec
        .unwrap();
    let (eff2, ssrf2) = build_policy(true, None);
    let dns2 = Arc::new(DnsResolver::new(DnsMode::Cache).unwrap());
    let stall_runner = Arc::new(
        ScenarioRunner::new(
            stall_spec,
            eff2,
            Some(ssrf2),
            Redactor::new(),
            default_transport(Duration::from_secs(10)),
            dns2,
            16,
        )
        .await
        .unwrap(),
    );
    let sig = Arc::clone(stall_runner.shutdown_signal());
    tokio::spawn(async move {
        tokio::time::sleep(Duration::from_millis(60)).await;
        sig.trigger_graceful_stop();
    });
    let elapsed =
        tokio::time::timeout(Duration::from_secs(2), stall_runner.run_with_details(false))
            .await
            .expect("ShutdownSignal must cancel stalled WS step well before 10s request timeout")
            .unwrap();
    assert_eq!(elapsed.summary.http_reqs_total, 0);
    stalled_server.abort();
}

async fn spawn_sse_test_server() -> (
    SocketAddr,
    Arc<AtomicUsize>,
    Arc<std::sync::Mutex<Vec<(String, Option<String>, String)>>>,
    tokio::task::JoinHandle<()>,
) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let hits = Arc::new(AtomicUsize::new(0));
    let recorded = Arc::new(std::sync::Mutex::new(Vec::new()));
    let hits_clone = Arc::clone(&hits);
    let recorded_clone = Arc::clone(&recorded);

    let handle = tokio::spawn(async move {
        while let Ok((tcp, _)) = listener.accept().await {
            let hits_c = Arc::clone(&hits_clone);
            let rec_c = Arc::clone(&recorded_clone);
            tokio::spawn(async move {
                let svc = service_fn(move |req: http::Request<hyper::body::Incoming>| {
                    let hits_r = Arc::clone(&hits_c);
                    let rec_r = Arc::clone(&rec_c);
                    async move {
                        hits_r.fetch_add(1, Ordering::SeqCst);
                        let method = req.method().as_str().to_owned();
                        let path = req.uri().path().to_owned();
                        let accept_enc = req
                            .headers()
                            .get(ACCEPT_ENCODING)
                            .and_then(|v| v.to_str().ok())
                            .map(ToOwned::to_owned);
                        let body_bytes = req
                            .into_body()
                            .collect()
                            .await
                            .map(|c| c.to_bytes())
                            .unwrap_or_default();
                        let body_str = String::from_utf8_lossy(&body_bytes).into_owned();
                        rec_r
                            .lock()
                            .unwrap()
                            .push((method.clone(), accept_enc, body_str));

                        if path == "/err" {
                            let err_json = r#"{"error":"unauthorized","detail":"bad key"}"#;
                            return Ok::<_, Infallible>(
                                Response::builder()
                                    .status(StatusCode::UNAUTHORIZED)
                                    .header("content-type", "application/json")
                                    .header("set-cookie", "sse_secret=cookie_secret_42")
                                    .body(
                                        Full::new(Bytes::from_static(err_json.as_bytes())).boxed(),
                                    )
                                    .unwrap(),
                            );
                        }

                        if path == "/single" {
                            let ev = "data: {\"token\":\"sse_secret_tok_98765\",\"ok\":true}\n\n";
                            return Ok(Response::builder()
                                .status(StatusCode::OK)
                                .header("content-type", "text/event-stream")
                                .header("x-sse-hdr", "ok")
                                .body(Full::new(Bytes::from_static(ev.as_bytes())).boxed())
                                .unwrap());
                        }

                        let (tx, rx) = mpsc::channel::<Result<Frame<Bytes>, Infallible>>(8);
                        tokio::spawn(async move {
                            let _ = tx
                                .send(Ok(Frame::data(Bytes::from_static(
                                    b"data: {\"seq\":1,\"done\":false}\n\n",
                                ))))
                                .await;
                            tokio::time::sleep(Duration::from_millis(12)).await;
                            let _ = tx
                                .send(Ok(Frame::data(Bytes::from_static(
                                    b"data: {\"seq\":2,\"done\":true}\n\n",
                                ))))
                                .await;
                        });
                        let stream = tokio_stream::wrappers::ReceiverStream::new(rx);
                        Ok(Response::builder()
                            .status(StatusCode::OK)
                            .header("content-type", "text/event-stream")
                            .body(BodyExt::boxed(StreamBody::new(stream)))
                            .unwrap())
                    }
                });
                let _ = http1::Builder::new()
                    .serve_connection(TestHyperIo(tcp), svc)
                    .await;
            });
        }
    });

    (addr, hits, recorded, handle)
}

#[tokio::test]
async fn sse_get_post_identity_histograms_checks_and_redaction() {
    let (addr, hits, recorded, server) = spawn_sse_test_server().await;

    let yaml = format!(
        r#"
version: "1"
kind: "sse"
target: "http://{addr}"
phases:
  - name: "steady"
    executor: "constant-vus"
    vus: 1
    duration: "100ms"
thresholds:
  - "http_req_failed == 0"
scenarios:
  - name: "sse_flow"
    steps:
      - name: "get_token"
        sse:
          method: "GET"
          path: "/single"
        extract:
          sse_tok:
            path: "$.token"
            secret: true
        checks:
          - status: 200
          - min_events: 1
          - max_events: 1
          - jsonpath: "$.ok"
      - name: "post_stream"
        sse:
          method: "POST"
          path: "/stream"
          headers:
            authorization: "Bearer {{{{sse_tok}}}}"
          json:
            prompt: "hello"
        checks:
          - status: 200
          - min_events: 2
          - max_events: 2
          - jsonpath: "$[-1].done"
"#
    );

    let spec = validate_str_with_env(&yaml, &ProcessEnv, EnvOptions::default())
        .unwrap()
        .spec
        .unwrap();
    let (eff, ssrf) = build_policy(true, None);
    let dns = Arc::new(DnsResolver::new(DnsMode::Cache).unwrap());
    let runner = ScenarioRunner::new(
        spec,
        eff,
        Some(ssrf),
        Redactor::new(),
        default_transport(Duration::from_secs(2)),
        dns,
        16,
    )
    .await
    .unwrap();

    let dry = runner.dry_run().await.unwrap();
    assert_eq!(dry.rendered_preview_urls.len(), 2);
    assert_eq!(hits.load(Ordering::SeqCst), 0);

    let smoke = runner.run_smoke().await.unwrap();
    assert!(smoke.passed, "sse smoke failed: {smoke:?}");
    assert_eq!(smoke.steps[0].status, Some(200));
    let snip0 = smoke.steps[0].response_body_snippet.as_deref().unwrap();
    assert!(!snip0.contains("sse_secret_tok_98765"));
    assert!(snip0.contains(REDACTED));

    let res = runner.run_with_details(false).await.unwrap();
    assert!(res.thresholds_passed);
    assert_eq!(res.summary.http_req_failed, 0);
    assert!(res.summary.http_reqs_total >= 2);

    {
        let recs = recorded.lock().unwrap();
        assert!(
            recs.iter()
                .all(|(_, enc, _)| enc.as_deref() == Some("identity"))
        );
        assert!(
            recs.iter()
                .any(|(m, _, b)| m == "POST" && b.contains("hello"))
        );
    }

    {
        let agg = runner.histogram_aggregator().lock().unwrap();
        for step_suffix in ["post_stream", "post_stream:ttfe", "post_stream:inter_event"] {
            let key = MetricKey {
                scenario: "sse_flow".to_string(),
                step: step_suffix.to_string(),
                status_class: StatusClass::Success2xx,
                phase_id: None,
            };
            assert!(
                agg.by_key(&key).is_some_and(|h| !h.is_empty()),
                "missing SSE metric key {step_suffix}"
            );
        }
    }

    // Check failure + extract failure redaction without double-counting, plus non-2xx JSON body fallback.
    let fail_yaml = format!(
        r#"
version: "1"
kind: "sse"
target: "http://{addr}"
phases:
  - name: "p1"
    executor: "constant-vus"
    vus: 1
    duration: "50ms"
scenarios:
  - name: "sse_fail"
    steps:
      - name: "too_few"
        sse:
          path: "/single"
        extract:
          tok:
            path: "$.token"
            secret: true
          missing:
            path: "$.nope"
        checks:
          - status: 200
          - min_events: 5
"#
    );
    let fail_spec = validate_str_with_env(&fail_yaml, &ProcessEnv, EnvOptions::default())
        .unwrap()
        .spec
        .unwrap();
    let (eff_f, ssrf_f) = build_policy(true, None);
    let dns_f = Arc::new(DnsResolver::new(DnsMode::Cache).unwrap());
    let fail_runner = ScenarioRunner::new(
        fail_spec,
        eff_f,
        Some(ssrf_f),
        Redactor::new(),
        default_transport(Duration::from_secs(2)),
        dns_f,
        16,
    )
    .await
    .unwrap();
    let fail_res = fail_runner.run_with_details(false).await.unwrap();
    assert!(fail_res.summary.http_reqs_total >= 1);
    assert_eq!(
        fail_res.summary.http_req_failed, fail_res.summary.http_reqs_total,
        "check + extract failure on same step must not double-count http_req_failed"
    );
    assert_eq!(
        fail_res.summary.check_failures_total,
        fail_res.summary.http_reqs_total
    );
    assert_eq!(
        fail_res.summary.extract_failures_total,
        fail_res.summary.http_reqs_total
    );
    let err_snip = fail_res.summary.errors[0]
        .response_body_snippet
        .as_deref()
        .unwrap_or("");
    assert!(!err_snip.contains("sse_secret_tok_98765"));
    assert!(err_snip.contains(REDACTED));

    // Non-2xx SSE JSON error body fallback evaluated by checks and extract.
    let err_yaml = format!(
        r#"
version: "1"
kind: "sse"
target: "http://{addr}"
phases:
  - name: "p1"
    executor: "constant-vus"
    vus: 1
    duration: "50ms"
scenarios:
  - name: "sse_err_body"
    steps:
      - name: "err_body"
        sse:
          path: "/err"
        extract:
          err_code:
            path: "$.error"
        checks:
          - status: 401
          - jsonpath: "$.error"
"#
    );
    let err_spec = validate_str_with_env(&err_yaml, &ProcessEnv, EnvOptions::default())
        .unwrap()
        .spec
        .unwrap();
    let (eff_e, ssrf_e) = build_policy(true, None);
    let dns_e = Arc::new(DnsResolver::new(DnsMode::Cache).unwrap());
    let err_runner = ScenarioRunner::new(
        err_spec,
        eff_e,
        Some(ssrf_e),
        Redactor::new(),
        default_transport(Duration::from_secs(2)),
        dns_e,
        16,
    )
    .await
    .unwrap();
    let err_res = err_runner.run_with_details(false).await.unwrap();
    assert!(err_res.summary.http_reqs_total >= 1);
    assert_eq!(err_res.summary.http_req_failed, 0);
    assert_eq!(
        err_runner.live_metrics().status_4xx,
        err_res.summary.http_reqs_total
    );

    server.abort();
}

#[tokio::test]
async fn sse_stalled_handshake_hits_unified_request_timeout() {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let server = tokio::spawn(async move {
        while let Ok((tcp, _)) = listener.accept().await {
            tokio::spawn(async move {
                let _keep = tcp;
                tokio::time::sleep(Duration::from_secs(5)).await;
            });
        }
    });

    let yaml = format!(
        r#"
version: "1"
kind: "sse"
target: "http://{addr}"
phases:
  - name: "p1"
    executor: "constant-vus"
    vus: 1
    duration: "150ms"
scenarios:
  - name: "timeout"
    steps:
      - name: "stall"
        sse:
          path: "/events"
"#
    );
    let spec = validate_str_with_env(&yaml, &ProcessEnv, EnvOptions::default())
        .unwrap()
        .spec
        .unwrap();
    let (eff, ssrf) = build_policy(true, None);
    let dns = Arc::new(DnsResolver::new(DnsMode::Cache).unwrap());
    let runner = ScenarioRunner::new(
        spec,
        eff,
        Some(ssrf),
        Redactor::new(),
        default_transport(Duration::from_millis(50)),
        dns,
        16,
    )
    .await
    .unwrap();

    let smoke = tokio::time::timeout(Duration::from_secs(2), runner.run_smoke())
        .await
        .expect("smoke stalled SSE handshake must time out cleanly")
        .unwrap();
    assert!(!smoke.passed);
    assert!(
        smoke.steps[0]
            .error
            .as_deref()
            .unwrap_or("")
            .contains("timeout")
    );

    let res = tokio::time::timeout(Duration::from_secs(2), runner.run_with_details(false))
        .await
        .expect("stalled SSE handshake must time out cleanly")
        .unwrap();
    assert!(res.summary.http_reqs_total >= 1);
    assert_eq!(res.summary.http_req_failed, res.summary.http_reqs_total);
    assert_eq!(
        runner.live_metrics().status_transport_error,
        res.summary.http_reqs_total
    );
    assert!(res.summary.errors[0].error.contains("timeout"));

    server.abort();
}

#[tokio::test]
async fn ws_and_sse_ssrf_denies_loopback_metadata_v4_mapped_and_rebinding_before_dialing() {
    let (ws_addr, ws_stats, ws_server) = spawn_ws_app_server().await;
    let (sse_addr, sse_hits, _rec, sse_server) = spawn_sse_test_server().await;

    let mut records = HashMap::new();
    records.insert(
        "rebind.example.test".to_owned(),
        vec![IpAddr::V4(Ipv4Addr::LOCALHOST)],
    );
    let dns = Arc::new(DnsResolver::with_static_records(DnsMode::Cache, records));

    let ws_targets = [
        format!("ws://{ws_addr}"),
        "ws://169.254.169.254:80".to_string(),
        format!("ws://[::ffff:127.0.0.1]:{}", ws_addr.port()),
        "ws://[::ffff:169.254.169.254]:80".to_string(),
        format!("ws://rebind.example.test:{}", ws_addr.port()),
    ];
    for target in ws_targets {
        let yaml = format!(
            r#"
version: "1"
kind: "ws"
target: "{target}"
phases:
  - name: "p1"
    executor: "constant-vus"
    vus: 1
    duration: "50ms"
scenarios:
  - name: "ssrf"
    steps:
      - name: "dial"
        ws:
          path: "/ws"
"#
        );
        let spec = validate_str_with_env(&yaml, &ProcessEnv, EnvOptions::default())
            .unwrap()
            .spec
            .unwrap();
        let (eff, ssrf) = build_policy(false, None);
        let runner = ScenarioRunner::new(
            spec,
            eff,
            Some(ssrf),
            Redactor::new(),
            default_transport(Duration::from_secs(1)),
            Arc::clone(&dns),
            8,
        )
        .await
        .unwrap();
        let res = runner.run_with_details(false).await.unwrap();
        assert!(res.summary.http_reqs_total >= 1);
        assert_eq!(
            res.summary.http_req_failed, res.summary.http_reqs_total,
            "expected SSRF failure for {target}"
        );
        assert_eq!(
            runner.live_metrics().status_transport_error,
            res.summary.http_reqs_total
        );
    }
    assert_eq!(ws_stats.connections.load(Ordering::SeqCst), 0);

    let sse_targets = [
        format!("http://{sse_addr}"),
        "http://169.254.169.254:80".to_string(),
        format!("http://[::ffff:127.0.0.1]:{}", sse_addr.port()),
        "http://[::ffff:169.254.169.254]:80".to_string(),
        format!("http://rebind.example.test:{}", sse_addr.port()),
    ];
    for target in sse_targets {
        let yaml = format!(
            r#"
version: "1"
kind: "sse"
target: "{target}"
phases:
  - name: "p1"
    executor: "constant-vus"
    vus: 1
    duration: "50ms"
scenarios:
  - name: "ssrf"
    steps:
      - name: "dial"
        sse:
          path: "/stream"
"#
        );
        let spec = validate_str_with_env(&yaml, &ProcessEnv, EnvOptions::default())
            .unwrap()
            .spec
            .unwrap();
        let (eff, ssrf) = build_policy(false, None);
        let runner = ScenarioRunner::new(
            spec,
            eff,
            Some(ssrf),
            Redactor::new(),
            default_transport(Duration::from_secs(1)),
            Arc::clone(&dns),
            8,
        )
        .await
        .unwrap();
        let res = runner.run_with_details(false).await.unwrap();
        assert!(res.summary.http_reqs_total >= 1);
        assert_eq!(
            res.summary.http_req_failed, res.summary.http_reqs_total,
            "expected SSRF failure for {target}"
        );
        assert_eq!(
            runner.live_metrics().status_transport_error,
            res.summary.http_reqs_total
        );
    }
    assert_eq!(sse_hits.load(Ordering::SeqCst), 0);

    ws_server.abort();
    sse_server.abort();
}

#[tokio::test]
async fn ws_render_error_invalid_base64_counts_total_failed_transport_and_fails_threshold() {
    let ws_yaml = r#"
version: "1"
kind: "ws"
target: "ws://127.0.0.1:1"
phases:
  - name: "p1"
    executor: "constant-vus"
    vus: 1
    duration: "40ms"
thresholds:
  - "http_req_failed < 1%"
scenarios:
  - name: "bad_b64"
    steps:
      - name: "send_bad"
        ws:
          path: "/ws"
          send_binary_base64: "{{uuid()}}"
"#;
    let spec = validate_str_with_env(ws_yaml, &ProcessEnv, EnvOptions::default())
        .unwrap()
        .spec
        .unwrap();
    let (eff, ssrf) = build_policy(true, None);
    let dns = Arc::new(DnsResolver::new(DnsMode::Cache).unwrap());
    let runner = ScenarioRunner::new(
        spec,
        eff,
        Some(ssrf),
        Redactor::new(),
        default_transport(Duration::from_secs(1)),
        dns,
        16,
    )
    .await
    .unwrap();

    let res = runner.run_with_details(false).await.unwrap();
    assert!(res.summary.http_reqs_total > 0);
    assert_eq!(res.summary.http_req_failed, res.summary.http_reqs_total);
    assert!(
        (res.summary.error_rate - 1.0).abs() < 1e-9,
        "expected error_rate == 1.0, got {}",
        res.summary.error_rate
    );
    assert!(
        !res.thresholds_passed,
        "http_req_failed < 1% threshold must fail on render error"
    );

    let live = runner.live_metrics();
    assert_eq!(live.http_reqs_total, res.summary.http_reqs_total);
    assert_eq!(live.http_req_failed, res.summary.http_reqs_total);
    assert_eq!(live.status_transport_error, res.summary.http_reqs_total);

    let agg = runner.histogram_aggregator().lock().unwrap();
    let counters = agg.recorded_counters();
    assert_eq!(counters.http_reqs_total, res.summary.http_reqs_total);
    assert_eq!(counters.http_req_failed, res.summary.http_reqs_total);
}

#[tokio::test]
async fn ws_ping_rtt_not_inflated_when_ping_interval_less_than_send_interval() {
    let (addr, stats, server) = spawn_ws_app_server().await;
    let yaml = format!(
        r#"
version: "1"
kind: "ws"
target: "ws://{addr}"
phases:
  - name: "p1"
    executor: "constant-vus"
    vus: 1
    duration: "200ms"
scenarios:
  - name: "ping_rtt"
    steps:
      - name: "ping_probe"
        ws:
          path: "/ws"
          send_text: '{{"hi":true}}'
          frames: 2
          send_interval: "60ms"
          ping_interval: "10ms"
"#
    );
    let spec = validate_str_with_env(&yaml, &ProcessEnv, EnvOptions::default())
        .unwrap()
        .spec
        .unwrap();
    let (eff, ssrf) = build_policy(true, None);
    let dns = Arc::new(DnsResolver::new(DnsMode::Cache).unwrap());
    let runner = ScenarioRunner::new(
        spec,
        eff,
        Some(ssrf),
        Redactor::new(),
        default_transport(Duration::from_secs(2)),
        dns,
        16,
    )
    .await
    .unwrap();

    let res = runner.run_with_details(false).await.unwrap();
    assert!(res.summary.http_reqs_total >= 1);
    assert_eq!(res.summary.http_req_failed, 0);
    assert!(stats.seen_pings.load(Ordering::SeqCst) >= 4);

    let agg = runner.histogram_aggregator().lock().unwrap();
    let ping_key = MetricKey {
        scenario: "ping_rtt".to_string(),
        step: "ping_probe:ping".to_string(),
        status_class: StatusClass::Success2xx,
        phase_id: None,
    };
    let ping_hist = agg
        .by_key(&ping_key)
        .expect("expected ping_probe:ping histogram");
    assert!(
        ping_hist.len() >= 4,
        "expected >= 4 ping samples, got {}",
        ping_hist.len()
    );
    let mean_ms = ping_hist.mean() / 1000.0;
    assert!(
        mean_ms < 15.0,
        "expected loopback <step>:ping mean RTT < 15ms (not inflated by 60ms send_interval), got {mean_ms:.3}ms"
    );

    server.abort();
}

#[tokio::test]
async fn sse_plain_body_omits_json_content_type_and_smoke_scrubs_quoted_secrets() {
    // 1. Plain sse.body must not force Content-Type: application/json.
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let sse_addr = listener.local_addr().unwrap();
    let seen_content_types = Arc::new(std::sync::Mutex::new(Vec::<Option<String>>::new()));
    let seen_ct_clone = Arc::clone(&seen_content_types);
    let sse_server = tokio::spawn(async move {
        while let Ok((tcp, _)) = listener.accept().await {
            let ct_store = Arc::clone(&seen_ct_clone);
            tokio::spawn(async move {
                let svc = service_fn(move |req: http::Request<hyper::body::Incoming>| {
                    let ct_store = Arc::clone(&ct_store);
                    async move {
                        let ct = req
                            .headers()
                            .get(http::header::CONTENT_TYPE)
                            .and_then(|v| v.to_str().ok())
                            .map(ToOwned::to_owned);
                        ct_store.lock().unwrap().push(ct);
                        let path = req.uri().path().to_owned();
                        let body = if path == "/secret" {
                            "data: {\"sec_q\":\"raw\\\"sse\\\\sec_77\",\"sec_plain\":\"raw_sse_plain_66\"}\n\n"
                        } else {
                            "data: {\"ok\":true}\n\n"
                        };
                        Ok::<_, Infallible>(
                            Response::builder()
                                .status(StatusCode::OK)
                                .header("content-type", "text/event-stream")
                                .body(Full::new(Bytes::from(body.as_bytes().to_vec())))
                                .unwrap(),
                        )
                    }
                });
                let _ = http1::Builder::new()
                    .serve_connection(TestHyperIo(tcp), svc)
                    .await;
            });
        }
    });

    let plain_yaml = format!(
        r#"
version: "1"
kind: "sse"
target: "http://{sse_addr}"
phases:
  - name: "p1"
    executor: "constant-vus"
    vus: 1
    duration: "50ms"
scenarios:
  - name: "plain_body"
    steps:
      - name: "post_plain"
        sse:
          method: "POST"
          path: "/plain"
          body: "hello=world"
        checks:
          - status: 200
          - min_events: 1
"#
    );
    let plain_spec = validate_str_with_env(&plain_yaml, &ProcessEnv, EnvOptions::default())
        .unwrap()
        .spec
        .unwrap();
    let (eff, ssrf) = build_policy(true, None);
    let dns = Arc::new(DnsResolver::new(DnsMode::Cache).unwrap());
    let plain_runner = ScenarioRunner::new(
        plain_spec,
        eff,
        Some(ssrf),
        Redactor::new(),
        default_transport(Duration::from_secs(2)),
        dns,
        16,
    )
    .await
    .unwrap();
    let plain_res = plain_runner.run_with_details(false).await.unwrap();
    assert!(plain_res.summary.http_reqs_total >= 1);
    assert_eq!(plain_res.summary.http_req_failed, 0);
    {
        let cts = seen_content_types.lock().unwrap();
        assert!(!cts.is_empty());
        assert!(
            cts.iter().all(Option::is_none),
            "plain sse.body must not force Content-Type header, saw: {cts:?}"
        );
    }

    // 2. SmokeStepTrace scrubs secret: true values containing quotes and backslashes (SSE).
    let sse_smoke_yaml = format!(
        r#"
version: "1"
kind: "sse"
target: "http://{sse_addr}"
phases:
  - name: "p1"
    executor: "constant-vus"
    vus: 1
    duration: "50ms"
scenarios:
  - name: "sse_sec"
    steps:
      - name: "sec"
        sse:
          path: "/secret"
        extract:
          sec_q:
            path: "$.sec_q"
            secret: true
          sec_plain:
            path: "$.sec_plain"
            secret: true
"#
    );
    let sse_smoke_spec = validate_str_with_env(&sse_smoke_yaml, &ProcessEnv, EnvOptions::default())
        .unwrap()
        .spec
        .unwrap();
    let (eff_s, ssrf_s) = build_policy(true, None);
    let dns_s = Arc::new(DnsResolver::new(DnsMode::Cache).unwrap());
    let sse_smoke_runner = ScenarioRunner::new(
        sse_smoke_spec,
        eff_s,
        Some(ssrf_s),
        Redactor::new(),
        default_transport(Duration::from_secs(2)),
        dns_s,
        16,
    )
    .await
    .unwrap();
    let sse_smoke = sse_smoke_runner.run_smoke().await.unwrap();
    assert!(sse_smoke.passed, "sse smoke failed: {sse_smoke:?}");
    let sse_snip = sse_smoke.steps[0]
        .response_body_snippet
        .as_deref()
        .expect("sse smoke snippet");
    assert!(
        !sse_snip.contains("sec_77") && !sse_snip.contains("raw_sse_plain_66"),
        "quoted/escaped SSE secret leaked in smoke snippet: {sse_snip}"
    );
    assert!(sse_snip.contains(REDACTED));
    sse_server.abort();

    // 3. SmokeStepTrace scrubs secret: true values containing quotes and backslashes (WS).
    let ws_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let ws_addr = ws_listener.local_addr().unwrap();
    let ws_server = tokio::spawn(async move {
        while let Ok((tcp, _)) = ws_listener.accept().await {
            tokio::spawn(async move {
                let Ok(mut ws) = tokio_tungstenite::accept_async(tcp).await else {
                    return;
                };
                while let Some(Ok(msg)) = ws.next().await {
                    if matches!(msg, Message::Text(_)) {
                        let reply = serde_json::json!({
                            "sec_q": "raw\"secret\\q_99",
                            "sec_plain": "raw_plain_secret_88",
                        })
                        .to_string();
                        if ws.send(Message::Text(reply.into())).await.is_err() {
                            break;
                        }
                    } else if matches!(msg, Message::Close(_)) {
                        let _ = ws.close(None).await;
                        break;
                    }
                }
            });
        }
    });

    let ws_smoke_yaml = format!(
        r#"
version: "1"
kind: "ws"
target: "ws://{ws_addr}"
phases:
  - name: "p1"
    executor: "constant-vus"
    vus: 1
    duration: "50ms"
scenarios:
  - name: "ws_sec"
    steps:
      - name: "sec"
        ws:
          path: "/ws"
          send_text: "hi"
        extract:
          sec_q:
            path: "$.sec_q"
            secret: true
          sec_plain:
            path: "$.sec_plain"
            secret: true
"#
    );
    let ws_smoke_spec = validate_str_with_env(&ws_smoke_yaml, &ProcessEnv, EnvOptions::default())
        .unwrap()
        .spec
        .unwrap();
    let (eff_w, ssrf_w) = build_policy(true, None);
    let dns_w = Arc::new(DnsResolver::new(DnsMode::Cache).unwrap());
    let ws_smoke_runner = ScenarioRunner::new(
        ws_smoke_spec,
        eff_w,
        Some(ssrf_w),
        Redactor::new(),
        default_transport(Duration::from_secs(2)),
        dns_w,
        16,
    )
    .await
    .unwrap();
    let ws_smoke = ws_smoke_runner.run_smoke().await.unwrap();
    assert!(ws_smoke.passed, "ws smoke failed: {ws_smoke:?}");
    let ws_snip = ws_smoke.steps[0]
        .response_body_snippet
        .as_deref()
        .expect("ws smoke snippet");
    assert!(
        !ws_snip.contains("q_99") && !ws_snip.contains("raw_plain_secret_88"),
        "quoted/escaped WS secret leaked in smoke snippet: {ws_snip}"
    );
    assert!(ws_snip.contains(REDACTED));
    ws_server.abort();
}

#[tokio::test]
async fn ws_connection_pooling_caps_live_connections_skips_zero_and_evicts_broken_sockets() {
    let (addr, stats, server) = spawn_ws_app_server().await;
    let yaml = format!(
        r#"
version: "1"
kind: "ws"
target: "ws://{addr}"
phases:
  - name: "p1"
    executor: "constant-vus"
    vus: 4
    duration: "220ms"
scenarios:
  - name: "pooled_ws"
    steps:
      - name: "echo"
        ws:
          path: "/ws"
          send_text: '{{"ping":1}}'
          frames: 1
          ping_interval: "15ms"
"#
    );
    let spec = validate_str_with_env(&yaml, &ProcessEnv, EnvOptions::default())
        .unwrap()
        .spec
        .unwrap();
    let (eff, ssrf) = build_policy(true, None);
    let dns = Arc::new(DnsResolver::new(DnsMode::Cache).unwrap());

    // 1. max_ws_connections = 2 with vus = 4 caps live WS connections <= 2 across many iterations.
    let runner_capped = ScenarioRunner::new_with_options(
        spec.clone(),
        eff.clone(),
        Some(ssrf.clone()),
        Redactor::new(),
        default_transport(Duration::from_secs(2)),
        Arc::clone(&dns),
        16,
        RunnerOptions::default().with_max_ws_connections(2),
    )
    .await
    .unwrap();
    let res_capped = runner_capped.run_with_details(false).await.unwrap();
    assert!(
        res_capped.summary.http_reqs_total >= 4,
        "expected >= 4 pooled WS iterations, got {}",
        res_capped.summary.http_reqs_total
    );
    assert_eq!(res_capped.summary.http_req_failed, 0);
    let conns_opened = stats.connections.load(Ordering::SeqCst);
    assert!(
        (1..=2).contains(&conns_opened),
        "expected 1..=2 pooled WS connections for max_ws_connections=2, got {conns_opened}"
    );

    // 2. max_ws_connections = 0 with vus > 0 skips all phases and opens 0 WS connections.
    let before_zero = stats.connections.load(Ordering::SeqCst);
    let runner_zero = ScenarioRunner::new_with_options(
        spec,
        eff.clone(),
        Some(ssrf.clone()),
        Redactor::new(),
        default_transport(Duration::from_secs(2)),
        Arc::clone(&dns),
        16,
        RunnerOptions::default().with_max_ws_connections(0),
    )
    .await
    .unwrap();
    let res_zero = runner_zero.run_with_details(false).await.unwrap();
    assert_eq!(res_zero.summary.http_reqs_total, 0);
    assert_eq!(stats.connections.load(Ordering::SeqCst), before_zero);
    server.abort();

    // 3. Server-initiated close mid-run evicts the broken socket and reconnects cleanly.
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let flaky_addr = listener.local_addr().unwrap();
    let flaky_conns = Arc::new(AtomicUsize::new(0));
    let flaky_conns_srv = Arc::clone(&flaky_conns);
    let flaky_server = tokio::spawn(async move {
        while let Ok((tcp, _)) = listener.accept().await {
            let conn_idx = flaky_conns_srv.fetch_add(1, Ordering::SeqCst);
            tokio::spawn(async move {
                let Ok(mut ws) = tokio_tungstenite::accept_async(tcp).await else {
                    return;
                };
                if let Some(Ok(Message::Text(txt))) = ws.next().await {
                    let _ = ws.send(Message::Text(txt)).await;
                }
                if conn_idx == 0 {
                    // Drop the first connection immediately after serving 1 frame so the next
                    // pooled reuse detects EOF/close, evicts it, and reconnects on conn_idx >= 1.
                    let _ = ws.close(None).await;
                    return;
                }
                while let Some(Ok(msg)) = ws.next().await {
                    match msg {
                        Message::Text(txt) => {
                            let _ = ws.send(Message::Text(txt)).await;
                        }
                        Message::Ping(p) => {
                            let _ = ws.send(Message::Pong(p)).await;
                        }
                        Message::Close(_) => {
                            let _ = ws.close(None).await;
                            break;
                        }
                        _ => {}
                    }
                }
            });
        }
    });

    let flaky_yaml = format!(
        r#"
version: "1"
kind: "ws"
target: "ws://{flaky_addr}"
phases:
  - name: "p1"
    executor: "constant-vus"
    vus: 1
    duration: "220ms"
scenarios:
  - name: "evict_broken"
    steps:
      - name: "echo"
        ws:
          path: "/ws"
          send_text: "hello"
          frames: 1
"#
    );
    let flaky_spec = validate_str_with_env(&flaky_yaml, &ProcessEnv, EnvOptions::default())
        .unwrap()
        .spec
        .unwrap();
    let runner_flaky = ScenarioRunner::new_with_options(
        flaky_spec,
        eff,
        Some(ssrf),
        Redactor::new(),
        default_transport(Duration::from_secs(2)),
        dns,
        16,
        RunnerOptions::default().with_max_ws_connections(1),
    )
    .await
    .unwrap();
    let res_flaky = runner_flaky.run_with_details(false).await.unwrap();
    assert!(
        flaky_conns.load(Ordering::SeqCst) >= 2,
        "expected broken pooled socket to be evicted and reconnected, conns={}",
        flaky_conns.load(Ordering::SeqCst)
    );
    let succeeded = res_flaky
        .summary
        .http_reqs_total
        .saturating_sub(res_flaky.summary.http_req_failed);
    assert!(
        succeeded >= 2,
        "expected subsequent iterations to succeed after evicting broken socket, total={}, failed={}",
        res_flaky.summary.http_reqs_total,
        res_flaky.summary.http_req_failed
    );

    flaky_server.abort();
}

#[tokio::test]
async fn ws_smoke_and_error_ring_scrub_secrets_across_1024_and_4096_caps() {
    let (eff, ssrf) = build_policy(true, None);
    let dns = Arc::new(DnsResolver::new(DnsMode::Cache).unwrap());

    // 1. Normal WS frame: tainted secret straddling the 512-byte last_frame cap in smoke trace.
    {
        let (ws_addr, _stats, ws_server) = spawn_ws_app_server().await;
        let frame_secret = "ws_frame_boundary_val_000000_tail";
        // `spawn_ws_app_server` wraps echoes in `{"auth":null,"echo":"..."}` (21-byte prefix),
        // so 481 padding bytes places `frame_secret` at byte 502, straddling the 512-byte cap.
        let payload = format!("{}{frame_secret}_after", "p".repeat(481));
        let yaml = format!(
            r#"
version: "1"
kind: "ws"
target: "ws://{ws_addr}"
phases:
  - name: "p1"
    executor: "constant-vus"
    vus: 1
    duration: "50ms"
scenarios:
  - name: "ws_frame_cap"
    steps:
      - name: "echo"
        ws:
          path: "/ws"
          send_text: "{payload}"
          frames: 1
"#
        );
        let spec = validate_str_with_env(&yaml, &ProcessEnv, EnvOptions::default())
            .unwrap()
            .spec
            .unwrap();
        let redactor = Redactor::new();
        assert!(redactor.add_global_secret(frame_secret));
        let runner = ScenarioRunner::new(
            spec,
            eff.clone(),
            Some(ssrf.clone()),
            redactor,
            default_transport(Duration::from_secs(2)),
            Arc::clone(&dns),
            16,
        )
        .await
        .unwrap();
        let smoke = runner.run_smoke().await.unwrap();
        assert!(smoke.passed, "ws smoke failed: {smoke:?}");
        let snip = smoke.steps[0]
            .response_body_snippet
            .as_deref()
            .expect("ws smoke snippet");
        assert!(
            !snip.contains(&frame_secret[..8]),
            "ws frame secret prefix leaked across 512-byte cap: {snip}"
        );
        assert!(snip.contains(REDACTED), "expected [REDACTED] in {snip}");
        ws_server.abort();
    }

    // 2. WS upgrade error: tainted secret straddling the 1024-byte snippet cap (smoke + load).
    {
        let upgrade_secret = "ws_upgrade_1024_val_000000_tail";
        let reject_body = format!("{}{upgrade_secret}_after", "q".repeat(1014));
        let (rej_addr, _hits, rej_server) = spawn_ws_http_reject_server(401, reject_body).await;
        let yaml = format!(
            r#"
version: "1"
kind: "ws"
target: "ws://{rej_addr}"
phases:
  - name: "p1"
    executor: "constant-vus"
    vus: 1
    duration: "50ms"
scenarios:
  - name: "ws_upgrade_1024"
    steps:
      - name: "upgrade"
        ws:
          path: "/ws"
"#
        );
        let spec = validate_str_with_env(&yaml, &ProcessEnv, EnvOptions::default())
            .unwrap()
            .spec
            .unwrap();
        let redactor = Redactor::new();
        assert!(redactor.add_global_secret(upgrade_secret));
        let runner = ScenarioRunner::new(
            spec,
            eff.clone(),
            Some(ssrf.clone()),
            redactor,
            default_transport(Duration::from_secs(2)),
            Arc::clone(&dns),
            16,
        )
        .await
        .unwrap();

        let smoke = runner.run_smoke().await.unwrap();
        assert!(!smoke.passed);
        let smoke_snip = smoke.steps[0]
            .response_body_snippet
            .as_deref()
            .expect("ws upgrade smoke snippet");
        assert!(
            !smoke_snip.contains(&upgrade_secret[..8]),
            "ws upgrade secret prefix leaked across 1024-byte cap in smoke: {smoke_snip}"
        );
        assert!(
            smoke_snip.contains(REDACTED),
            "expected [REDACTED] in smoke snippet: {smoke_snip}"
        );

        let res = runner.run_with_details(false).await.unwrap();
        assert!(!res.summary.errors.is_empty());
        let err_snip = res.summary.errors[0]
            .response_body_snippet
            .as_deref()
            .expect("ws upgrade error ring snippet");
        assert!(
            !err_snip.contains(&upgrade_secret[..8]),
            "ws upgrade secret prefix leaked across 1024-byte cap in error ring: {err_snip}"
        );
        assert!(
            err_snip.contains(REDACTED),
            "expected [REDACTED] in error ring snippet: {err_snip}"
        );
        rej_server.abort();
    }

    // 3. WS upgrade error: shrinking redactions followed by a secret crossing the 4096-byte cap.
    {
        let long_secret = format!("long_ws_cap_val_{}", "a".repeat(112)); // 128 bytes
        let tail_secret = "tail_ws_4096_val_crossing_cap_end";
        let mut reject_body = long_secret.repeat(31); // 3968 bytes -> 310 bytes after redaction
        reject_body.push_str(&"x".repeat(4096 - reject_body.len() - 10)); // 4086 bytes -> 428 bytes
        reject_body.push_str(tail_secret); // bytes 4086..4096 carry 10-byte prefix

        let (rej_addr, _hits, rej_server) = spawn_ws_http_reject_server(401, reject_body).await;
        let yaml = format!(
            r#"
version: "1"
kind: "ws"
target: "ws://{rej_addr}"
phases:
  - name: "p1"
    executor: "constant-vus"
    vus: 1
    duration: "50ms"
scenarios:
  - name: "ws_upgrade_4096"
    steps:
      - name: "upgrade"
        ws:
          path: "/ws"
"#
        );
        let spec = validate_str_with_env(&yaml, &ProcessEnv, EnvOptions::default())
            .unwrap()
            .spec
            .unwrap();
        let redactor = Redactor::new();
        assert!(redactor.add_global_secret(&long_secret));
        assert!(redactor.add_global_secret(tail_secret));
        let runner = ScenarioRunner::new(
            spec,
            eff.clone(),
            Some(ssrf.clone()),
            redactor,
            default_transport(Duration::from_secs(2)),
            Arc::clone(&dns),
            16,
        )
        .await
        .unwrap();

        let smoke = runner.run_smoke().await.unwrap();
        assert!(!smoke.passed);
        let smoke_snip = smoke.steps[0]
            .response_body_snippet
            .as_deref()
            .expect("ws 4096 smoke snippet");
        assert!(
            !smoke_snip.contains(&tail_secret[..6]),
            "ws 4096-capped tail prefix leaked in smoke: {smoke_snip}"
        );
        assert!(
            smoke_snip.contains(REDACTED),
            "expected [REDACTED] in smoke snippet: {smoke_snip}"
        );

        let res = runner.run_with_details(false).await.unwrap();
        assert!(!res.summary.errors.is_empty());
        let err_snip = res.summary.errors[0]
            .response_body_snippet
            .as_deref()
            .expect("ws 4096 error ring snippet");
        assert!(
            !err_snip.contains(&tail_secret[..6]),
            "ws 4096-capped tail prefix leaked in summary.errors: {err_snip}"
        );
        assert!(
            err_snip.contains(REDACTED),
            "expected [REDACTED] in summary.errors snippet: {err_snip}"
        );
        rej_server.abort();
    }
}

#[tokio::test]
async fn sse_smoke_and_error_ring_scrub_secrets_across_1024_and_4096_caps() {
    let (eff, ssrf) = build_policy(true, None);
    let dns = Arc::new(DnsResolver::new(DnsMode::Cache).unwrap());

    let event_secret = "sse_event_boundary_val_000000_tail";
    let err_512_secret = "sse_err_512_val_000000_tail";
    let err_1024_secret = "sse_err_1024_val_000000_tail";
    let long_secret = format!("long_sse_cap_val_{}", "b".repeat(111)); // 128 bytes
    let tail_secret = "tail_sse_4096_val_crossing_cap_end";

    let sse_event_data = format!("{}{event_secret}_after", "e".repeat(502));
    let mut err_1024_body = format!("{}{err_512_secret}", "m".repeat(502));
    err_1024_body.push_str(&"n".repeat(1014 - err_1024_body.len()));
    err_1024_body.push_str(err_1024_secret);
    err_1024_body.push_str("_after");

    let mut err_4096_body = long_secret.repeat(31); // 3968 bytes -> 310 bytes after redaction
    err_4096_body.push_str(&"x".repeat(4096 - err_4096_body.len() - 10)); // 4086 bytes -> 428 bytes
    err_4096_body.push_str(tail_secret); // bytes 4086..4096 carry 10-byte prefix

    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let event_body_arc = Arc::new(format!("data: {sse_event_data}\n\n"));
    let err_1024_arc = Arc::new(err_1024_body);
    let err_4096_arc = Arc::new(err_4096_body);

    let server = tokio::spawn(async move {
        while let Ok((stream, _)) = listener.accept().await {
            let ev_b = Arc::clone(&event_body_arc);
            let e1024_b = Arc::clone(&err_1024_arc);
            let e4096_b = Arc::clone(&err_4096_arc);
            tokio::spawn(async move {
                let svc = service_fn(move |req: hyper::Request<hyper::body::Incoming>| {
                    let ev_b = Arc::clone(&ev_b);
                    let e1024_b = Arc::clone(&e1024_b);
                    let e4096_b = Arc::clone(&e4096_b);
                    async move {
                        let resp = match req.uri().path() {
                            "/event" => Response::builder()
                                .status(StatusCode::OK)
                                .header("content-type", "text/event-stream")
                                .body(Full::new(Bytes::from(ev_b.as_bytes().to_vec())))
                                .unwrap(),
                            "/err-1024" => Response::builder()
                                .status(StatusCode::INTERNAL_SERVER_ERROR)
                                .header("content-type", "text/plain")
                                .body(Full::new(Bytes::from(e1024_b.as_bytes().to_vec())))
                                .unwrap(),
                            "/err-4096" => Response::builder()
                                .status(StatusCode::INTERNAL_SERVER_ERROR)
                                .header("content-type", "text/plain")
                                .body(Full::new(Bytes::from(e4096_b.as_bytes().to_vec())))
                                .unwrap(),
                            _ => Response::builder()
                                .status(StatusCode::NOT_FOUND)
                                .body(Full::new(Bytes::new()))
                                .unwrap(),
                        };
                        Ok::<_, Infallible>(resp)
                    }
                });
                let _ = http1::Builder::new()
                    .serve_connection(TestHyperIo(stream), svc)
                    .await;
            });
        }
    });

    // 1. Normal SSE event: secret straddling the 512-byte last_event_data cap in smoke trace.
    {
        let yaml = format!(
            r#"
version: "1"
kind: "sse"
target: "http://{addr}"
phases:
  - name: "p1"
    executor: "constant-vus"
    vus: 1
    duration: "50ms"
scenarios:
  - name: "sse_event_cap"
    steps:
      - name: "stream"
        sse:
          method: "GET"
          path: "/event"
"#
        );
        let spec = validate_str_with_env(&yaml, &ProcessEnv, EnvOptions::default())
            .unwrap()
            .spec
            .unwrap();
        let redactor = Redactor::new();
        assert!(redactor.add_global_secret(event_secret));
        let runner = ScenarioRunner::new(
            spec,
            eff.clone(),
            Some(ssrf.clone()),
            redactor,
            default_transport(Duration::from_secs(2)),
            Arc::clone(&dns),
            16,
        )
        .await
        .unwrap();
        let smoke = runner.run_smoke().await.unwrap();
        assert!(smoke.passed, "sse event smoke failed: {smoke:?}");
        let snip = smoke.steps[0]
            .response_body_snippet
            .as_deref()
            .expect("sse event smoke snippet");
        assert!(
            !snip.contains(&event_secret[..8]),
            "sse event secret prefix leaked across 512-byte cap: {snip}"
        );
        assert!(snip.contains(REDACTED), "expected [REDACTED] in {snip}");
    }

    // 2. SSE error body: secrets straddling 512-byte (smoke) and 1024-byte (error ring) caps.
    {
        let yaml = format!(
            r#"
version: "1"
kind: "sse"
target: "http://{addr}"
phases:
  - name: "p1"
    executor: "constant-vus"
    vus: 1
    duration: "50ms"
scenarios:
  - name: "sse_err_1024"
    steps:
      - name: "stream"
        sse:
          method: "GET"
          path: "/err-1024"
"#
        );
        let spec = validate_str_with_env(&yaml, &ProcessEnv, EnvOptions::default())
            .unwrap()
            .spec
            .unwrap();
        let redactor = Redactor::new();
        assert!(redactor.add_global_secret(err_512_secret));
        assert!(redactor.add_global_secret(err_1024_secret));
        let runner = ScenarioRunner::new(
            spec,
            eff.clone(),
            Some(ssrf.clone()),
            redactor,
            default_transport(Duration::from_secs(2)),
            Arc::clone(&dns),
            16,
        )
        .await
        .unwrap();

        let smoke = runner.run_smoke().await.unwrap();
        assert!(!smoke.passed);
        let smoke_snip = smoke.steps[0]
            .response_body_snippet
            .as_deref()
            .expect("sse err 1024 smoke snippet");
        assert!(
            !smoke_snip.contains(&err_512_secret[..8]),
            "sse 512-byte secret prefix leaked in smoke: {smoke_snip}"
        );
        assert!(
            !smoke_snip.contains(&err_1024_secret[..8]),
            "sse 1024-byte secret prefix leaked in smoke: {smoke_snip}"
        );
        assert!(
            smoke_snip.contains(REDACTED),
            "expected [REDACTED] in smoke snippet: {smoke_snip}"
        );

        let res = runner.run_with_details(false).await.unwrap();
        assert!(!res.summary.errors.is_empty());
        let err_snip = res.summary.errors[0]
            .response_body_snippet
            .as_deref()
            .expect("sse err 1024 error ring snippet");
        assert!(
            !err_snip.contains(&err_512_secret[..8]),
            "sse 512-byte secret prefix leaked in summary.errors: {err_snip}"
        );
        assert!(
            !err_snip.contains(&err_1024_secret[..8]),
            "sse 1024-byte secret prefix leaked in summary.errors: {err_snip}"
        );
        assert!(
            err_snip.contains(REDACTED),
            "expected [REDACTED] in summary.errors snippet: {err_snip}"
        );
    }

    // 3. SSE error body: shrinking redactions followed by a secret crossing the 4096-byte cap.
    {
        let yaml = format!(
            r#"
version: "1"
kind: "sse"
target: "http://{addr}"
phases:
  - name: "p1"
    executor: "constant-vus"
    vus: 1
    duration: "50ms"
scenarios:
  - name: "sse_err_4096"
    steps:
      - name: "stream"
        sse:
          method: "GET"
          path: "/err-4096"
"#
        );
        let spec = validate_str_with_env(&yaml, &ProcessEnv, EnvOptions::default())
            .unwrap()
            .spec
            .unwrap();
        let redactor = Redactor::new();
        assert!(redactor.add_global_secret(&long_secret));
        assert!(redactor.add_global_secret(tail_secret));
        let runner = ScenarioRunner::new(
            spec,
            eff.clone(),
            Some(ssrf.clone()),
            redactor,
            default_transport(Duration::from_secs(2)),
            Arc::clone(&dns),
            16,
        )
        .await
        .unwrap();

        let smoke = runner.run_smoke().await.unwrap();
        assert!(!smoke.passed);
        let smoke_snip = smoke.steps[0]
            .response_body_snippet
            .as_deref()
            .expect("sse err 4096 smoke snippet");
        assert!(
            !smoke_snip.contains(&tail_secret[..6]),
            "sse 4096-capped tail prefix leaked in smoke: {smoke_snip}"
        );
        assert!(
            smoke_snip.contains(REDACTED),
            "expected [REDACTED] in smoke snippet: {smoke_snip}"
        );

        let res = runner.run_with_details(false).await.unwrap();
        assert!(!res.summary.errors.is_empty());
        let err_snip = res.summary.errors[0]
            .response_body_snippet
            .as_deref()
            .expect("sse err 4096 error ring snippet");
        assert!(
            !err_snip.contains(&tail_secret[..6]),
            "sse 4096-capped tail prefix leaked in summary.errors: {err_snip}"
        );
        assert!(
            err_snip.contains(REDACTED),
            "expected [REDACTED] in summary.errors snippet: {err_snip}"
        );
    }

    server.abort();
}

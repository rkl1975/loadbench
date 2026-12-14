use std::collections::HashMap;
use std::convert::Infallible;
use std::net::{IpAddr, SocketAddr};
use std::pin::Pin;
use std::sync::Arc;
use std::task::{Context, Poll};
use std::time::{Duration, Instant};

use bytes::Bytes;
use http::{HeaderMap, Method, Request, Response, StatusCode};
use http_body_util::{BodyExt, Full};
use hyper::body::Incoming;
use hyper::server::conn::http1;
use hyper::service::service_fn;
use loadbench_core::config::{EnvOptions, ProcessEnv, validate_str_with_env};
use loadbench_core::engine::{RunnerError, RunnerOptions, ScenarioRunner};
use loadbench_core::safety::{
    CidrPermissions, OperatorCliOverrides, OperatorPolicy, Redactor, SsrfPolicy,
    ssrf_policy_for_telemetry,
};
use loadbench_core::telemetry::{
    MAX_COLLECTOR_ERROR_BODY_BYTES, TelemetryError, otlp_proto, prom_proto,
};
use loadbench_core::transport::{
    DnsMode, DnsResolver, PoolMode, RequestBody, ShutdownController, TlsOptions, TransportConfig,
    TransportPool, TransportRequest, TransportTimeouts,
};
use prost::Message;
use rustls::ServerConfig;
use rustls_pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer};
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use tokio::net::TcpListener;
use tokio::sync::Mutex;
use tokio::task::JoinHandle;
use tokio_rustls::TlsAcceptor;

struct TokioIo<T>(T);

impl<T: AsyncRead + Unpin> hyper::rt::Read for TokioIo<T> {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        mut buf: hyper::rt::ReadBufCursor<'_>,
    ) -> Poll<Result<(), std::io::Error>> {
        let slice = unsafe { buf.as_mut() };
        let mut read_buf = ReadBuf::uninit(slice);
        match Pin::new(&mut self.0).poll_read(cx, &mut read_buf) {
            Poll::Ready(Ok(())) => {
                let filled = read_buf.filled().len();
                unsafe {
                    buf.advance(filled);
                }
                Poll::Ready(Ok(()))
            }
            Poll::Ready(Err(e)) => Poll::Ready(Err(e)),
            Poll::Pending => Poll::Pending,
        }
    }
}

impl<T: AsyncWrite + Unpin> hyper::rt::Write for TokioIo<T> {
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

async fn spawn_ok_target() -> (SocketAddr, JoinHandle<()>) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let handle = tokio::spawn(async move {
        loop {
            let Ok((stream, _)) = listener.accept().await else {
                break;
            };
            tokio::spawn(async move {
                let svc = service_fn(|_req: Request<Incoming>| async move {
                    Ok::<_, Infallible>(
                        Response::builder()
                            .status(StatusCode::OK)
                            .header("content-type", "application/json")
                            .body(Full::new(Bytes::from_static(b"{\"ok\":true}")))
                            .unwrap(),
                    )
                });
                let _ = http1::Builder::new()
                    .serve_connection(TokioIo(stream), svc)
                    .await;
            });
        }
    });
    (addr, handle)
}

#[derive(Clone)]
struct CapturedRequest {
    path: String,
    headers: HeaderMap,
    body: Bytes,
}

async fn spawn_mock_collector(
    status: StatusCode,
    resp_body: Bytes,
    delay: Duration,
) -> (SocketAddr, Arc<Mutex<Vec<CapturedRequest>>>, JoinHandle<()>) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let captured = Arc::new(Mutex::new(Vec::new()));
    let captured_clone = Arc::clone(&captured);

    let handle = tokio::spawn(async move {
        loop {
            let Ok((stream, _)) = listener.accept().await else {
                break;
            };
            let cap = Arc::clone(&captured_clone);
            let resp_body = resp_body.clone();
            tokio::spawn(async move {
                let svc = service_fn(move |req: Request<Incoming>| {
                    let cap = Arc::clone(&cap);
                    let resp_body = resp_body.clone();
                    async move {
                        let path = req.uri().path().to_string();
                        let headers = req.headers().clone();
                        let body = req.into_body().collect().await.unwrap().to_bytes();
                        cap.lock().await.push(CapturedRequest {
                            path,
                            headers,
                            body,
                        });
                        if !delay.is_zero() {
                            tokio::time::sleep(delay).await;
                        }
                        Ok::<_, Infallible>(
                            Response::builder()
                                .status(status)
                                .body(Full::new(resp_body))
                                .unwrap(),
                        )
                    }
                });
                let _ = http1::Builder::new()
                    .serve_connection(TokioIo(stream), svc)
                    .await;
            });
        }
    });

    (addr, captured, handle)
}

fn build_loopback_operator_policy() -> OperatorPolicy {
    OperatorPolicy::from_cli(&OperatorCliOverrides {
        allow_loopback: Some(true),
        ..Default::default()
    })
}

fn default_transport() -> TransportConfig {
    TransportConfig {
        pool_mode: PoolMode::PerVu,
        timeouts: TransportTimeouts {
            connect: Duration::from_secs(2),
            tls: Duration::from_secs(2),
            request: Duration::from_secs(2),
            graceful_stop: Duration::from_millis(500),
        },
        ..TransportConfig::default()
    }
}

#[tokio::test]
async fn telemetry_periodic_and_final_flush_with_remote_write_otlp_and_metrics_auth() {
    let (target_addr, target_handle) = spawn_ok_target().await;
    let (collector_addr, captured, collector_handle) =
        spawn_mock_collector(StatusCode::NO_CONTENT, Bytes::new(), Duration::ZERO).await;

    // Note: spec.safety.allow_hosts ONLY allows `127.0.0.1`, NOT `prom.collector.test`.
    // Swarm Note N1 requires telemetry collectors to use `OperatorPolicy`, not `spec.safety.allow_hosts`.
    let yaml = format!(
        r#"
version: "1"
kind: "http"
target: "http://{target_addr}"
safety:
  allow_hosts: ["127.0.0.1"]
telemetry:
  region: "us-west-2"
  prometheus_remote_write:
    endpoint: "http://prom.collector.test:{}/api/v1/write"
    headers:
      Authorization: "Bearer prom_write_secret_token_99"
    interval: "60ms"
    timeout: "2s"
  otlp:
    endpoint: "http://127.0.0.1:{}/v1/metrics"
    headers:
      x-otlp-key: "otlp_secret_token_88"
    interval: "80ms"
    timeout: "2s"
  metrics_server:
    bind: "127.0.0.1:0"
    auth_token: "scrape_bearer_token_77"
phases:
  - name: "steady"
    executor: "constant-vus"
    vus: 1
    duration: "250ms"
scenarios:
  - name: "checkout"
    steps:
      - name: "health"
        get: "/healthz"
        checks:
          - status: 200
"#,
        collector_addr.port(),
        collector_addr.port()
    );

    let spec = validate_str_with_env(&yaml, &ProcessEnv, EnvOptions::default())
        .unwrap()
        .spec
        .unwrap();
    let op_policy = build_loopback_operator_policy();
    let effective = op_policy.intersect(&spec.safety);
    let target_ssrf = SsrfPolicy {
        allow_hosts: effective.allow_hosts.clone(),
        allow_loopback: Some(Vec::new()),
        ..SsrfPolicy::default()
    };
    let telemetry_ssrf = ssrf_policy_for_telemetry(&op_policy);

    let dns = Arc::new(DnsResolver::with_static_records(
        DnsMode::Cache,
        HashMap::from([(
            "prom.collector.test".to_string(),
            vec!["127.0.0.1".parse::<IpAddr>().unwrap()],
        )]),
    ));

    let runner_opts = RunnerOptions::default()
        .with_telemetry_ssrf_policy(telemetry_ssrf)
        .with_allow_metrics_server(true);

    let runner = Arc::new(
        ScenarioRunner::new_with_options(
            spec,
            effective,
            Some(target_ssrf),
            Redactor::new(),
            default_transport(),
            Arc::clone(&dns),
            16,
            runner_opts,
        )
        .await
        .expect("runner must init"),
    );

    let runner_bg = Arc::clone(&runner);
    let run_task = tokio::spawn(async move { runner_bg.run(false).await });

    // Poll until MetricsServer binds and scrape `/metrics` with & without auth.
    let mut metrics_addr = None;
    for _ in 0..50 {
        if let Some(addr) = runner.metrics_server_addr() {
            metrics_addr = Some(addr);
            break;
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    let metrics_addr = metrics_addr.expect("metrics server must bind during run()");

    let scrape_pool = TransportPool::new(
        TransportConfig::default(),
        Arc::clone(&dns),
        ShutdownController::new(),
    )
    .unwrap()
    .with_ssrf_policy(SsrfPolicy {
        allow_loopback: Some(vec![metrics_addr.port()]),
        ..SsrfPolicy::default()
    });

    let unauth = scrape_pool
        .execute(
            0,
            0,
            TransportRequest {
                method: Method::GET,
                uri: format!("http://{metrics_addr}/metrics").parse().unwrap(),
                headers: HeaderMap::new(),
                body: RequestBody::Empty,
            },
            None,
        )
        .await
        .unwrap();
    assert_eq!(unauth.status, StatusCode::UNAUTHORIZED);

    let mut auth_hdrs = HeaderMap::new();
    auth_hdrs.insert(
        http::header::AUTHORIZATION,
        http::HeaderValue::from_static("Bearer scrape_bearer_token_77"),
    );
    let auth_ok = scrape_pool
        .execute(
            0,
            0,
            TransportRequest {
                method: Method::GET,
                uri: format!("http://{metrics_addr}/metrics").parse().unwrap(),
                headers: auth_hdrs,
                body: RequestBody::Empty,
            },
            None,
        )
        .await
        .unwrap();
    assert_eq!(auth_ok.status, StatusCode::OK);
    let metrics_text = String::from_utf8(auth_ok.body.to_vec()).unwrap();
    assert!(metrics_text.contains("region=\"us-west-2\""));

    let summary = run_task.await.unwrap().expect("run must succeed");
    assert!(summary.http_reqs_total > 0);
    assert_eq!(summary.http_req_failed, 0);
    assert_eq!(runner.telemetry_export_errors_total(), 0);
    assert!(
        runner.metrics_server_addr().is_none(),
        "metrics server must shut down after run()"
    );

    let reqs = captured.lock().await;
    let rw_reqs: Vec<&CapturedRequest> =
        reqs.iter().filter(|r| r.path == "/api/v1/write").collect();
    let otlp_reqs: Vec<&CapturedRequest> =
        reqs.iter().filter(|r| r.path == "/v1/metrics").collect();

    assert!(
        rw_reqs.len() >= 2,
        "expected periodic + final Remote Write exports, got {}",
        rw_reqs.len()
    );
    assert!(
        otlp_reqs.len() >= 2,
        "expected periodic + final OTLP exports, got {}",
        otlp_reqs.len()
    );

    // Final Remote Write payload must match completed request totals and carry headers & region.
    let last_rw = rw_reqs.last().unwrap();
    assert_eq!(
        last_rw.headers.get(http::header::AUTHORIZATION).unwrap(),
        "Bearer prom_write_secret_token_99"
    );
    let decompressed = snap::raw::Decoder::new()
        .decompress_vec(&last_rw.body)
        .unwrap();
    let decoded_rw = prom_proto::WriteRequest::decode(decompressed.as_slice()).unwrap();
    let rw_total_series = decoded_rw
        .timeseries
        .iter()
        .find(|ts| {
            ts.labels
                .iter()
                .any(|l| l.name == "__name__" && l.value == "loadbench_http_requests_total")
                && ts
                    .labels
                    .iter()
                    .any(|l| l.name == "region" && l.value == "us-west-2")
        })
        .expect("final remote write must contain loadbench_http_requests_total with region");
    assert_eq!(
        rw_total_series.samples[0].value as u64,
        summary.http_reqs_total
    );

    // Final OTLP payload must carry x-otlp-key and matching request total.
    let last_otlp = otlp_reqs.last().unwrap();
    assert_eq!(
        last_otlp.headers.get("x-otlp-key").unwrap(),
        "otlp_secret_token_88"
    );
    let decoded_otlp =
        otlp_proto::ExportMetricsServiceRequest::decode(last_otlp.body.as_ref()).unwrap();
    let scope = &decoded_otlp.resource_metrics[0].scope_metrics[0];
    let req_metric = scope
        .metrics
        .iter()
        .find(|m| m.name == "loadbench_http_requests_total")
        .unwrap();
    match &req_metric.data {
        Some(otlp_proto::metric::Data::Sum(sum)) => {
            let point_val = match sum.data_points[0].value.as_ref().unwrap() {
                otlp_proto::number_data_point::Value::AsInt(v) => *v as u64,
                _ => panic!("expected integer OTLP point"),
            };
            assert_eq!(point_val, summary.http_reqs_total);
        }
        other => panic!("unexpected OTLP metric data: {other:?}"),
    }

    target_handle.abort();
    collector_handle.abort();
}

#[tokio::test]
async fn telemetry_export_failures_are_non_fatal_and_increment_error_counter() {
    let (target_addr, target_handle) = spawn_ok_target().await;
    let err_body = format!(
        "bad collector: Authorization: Bearer rw_tok_555666 x-otlp-key: otlp_key_777888 {}",
        "x".repeat(3000)
    );
    let (collector_addr, captured, collector_handle) = spawn_mock_collector(
        StatusCode::INTERNAL_SERVER_ERROR,
        Bytes::from(err_body),
        Duration::ZERO,
    )
    .await;

    let yaml = format!(
        r#"
version: "1"
kind: "http"
target: "http://{target_addr}"
telemetry:
  prometheus_remote_write:
    endpoint: "http://127.0.0.1:{}/api/v1/write"
    headers:
      Authorization: "Bearer rw_tok_555666"
    interval: "50ms"
  otlp:
    endpoint: "http://127.0.0.1:{}/v1/metrics"
    headers:
      x-otlp-key: "otlp_key_777888"
    interval: "50ms"
phases:
  - name: "p1"
    executor: "constant-vus"
    vus: 1
    duration: "120ms"
scenarios:
  - name: "s1"
    steps:
      - get: "/ok"
"#,
        collector_addr.port(),
        collector_addr.port()
    );

    let spec = validate_str_with_env(&yaml, &ProcessEnv, EnvOptions::default())
        .unwrap()
        .spec
        .unwrap();
    let op_policy = build_loopback_operator_policy();
    let effective = op_policy.intersect(&spec.safety);
    let ssrf = SsrfPolicy {
        allow_loopback: Some(Vec::new()),
        ..SsrfPolicy::default()
    };
    let dns = Arc::new(DnsResolver::new(DnsMode::Cache).unwrap());

    let opts = RunnerOptions::default()
        .with_telemetry_ssrf_policy(ssrf_policy_for_telemetry(&op_policy))
        .with_allow_metrics_server(true);
    let runner = ScenarioRunner::new_with_options(
        spec,
        effective,
        Some(ssrf),
        Redactor::new(),
        default_transport(),
        dns,
        8,
        opts,
    )
    .await
    .unwrap();

    let summary = runner
        .run(false)
        .await
        .expect("export failures must be non-fatal");
    assert!(summary.http_reqs_total > 0);
    assert_eq!(summary.http_req_failed, 0);
    assert!(
        runner.telemetry_export_errors_total() >= 2,
        "expected >= 2 telemetry export errors, got {}",
        runner.telemetry_export_errors_total()
    );
    assert!(!captured.lock().await.is_empty());

    // Confirm MAX_COLLECTOR_ERROR_BODY_BYTES constant is exposed and 1024.
    assert_eq!(MAX_COLLECTOR_ERROR_BODY_BYTES, 1024);

    target_handle.abort();
    collector_handle.abort();
}

#[tokio::test]
async fn telemetry_ssrf_n1_and_allow_metrics_server_rejected_at_startup_and_dry_run() {
    let op_policy = OperatorPolicy {
        allow_hosts: None,
        max_rps: None,
        max_in_flight: None,
        max_hook_operations: None,
        cidrs: CidrPermissions {
            allow_loopback: true,
            allow_loopback_ports: Vec::new(),
            allow_private_cidrs: false,
            allow_metadata: false,
            allow_proxy_env: false,
        },
        max_duration: None,
        ..Default::default()
    };
    let dns = Arc::new(DnsResolver::new(DnsMode::Cache).unwrap());

    // 1. Metadata IP in collector endpoint fails startup and dry_run with RunnerError::Telemetry(Ssrf)
    for bad_endpoint in [
        "http://169.254.169.254/v1/metrics",
        "http://[::ffff:169.254.169.254]/v1/metrics",
    ] {
        let yaml = format!(
            r#"
version: "1"
kind: "http"
target: "https://api.example.com"
safety:
  allow_hosts: ["api.example.com", "169.254.169.254"]
telemetry:
  otlp:
    endpoint: "{bad_endpoint}"
phases:
  - name: "p1"
    executor: "constant-vus"
    vus: 1
    duration: "1s"
scenarios:
  - name: "s1"
    steps:
      - get: "/"
"#
        );
        let spec = validate_str_with_env(&yaml, &ProcessEnv, EnvOptions::default())
            .unwrap()
            .spec
            .unwrap();
        let effective = op_policy.intersect(&spec.safety);

        // Even with fallback (telemetry_ssrf_policy: None), `spec.safety.allow_hosts` never widens telemetry.
        let err = ScenarioRunner::new(
            spec.clone(),
            effective.clone(),
            None,
            Redactor::new(),
            default_transport(),
            Arc::clone(&dns),
            8,
        )
        .await
        .err()
        .expect("metadata collector must fail startup");
        assert!(matches!(
            err,
            RunnerError::Telemetry(TelemetryError::Ssrf(_))
        ));

        let opts2 = RunnerOptions::default()
            .with_telemetry_ssrf_policy(ssrf_policy_for_telemetry(&op_policy))
            .with_allow_metrics_server(true);
        let err2 = ScenarioRunner::new_with_options(
            spec,
            effective,
            None,
            Redactor::new(),
            default_transport(),
            Arc::clone(&dns),
            8,
            opts2,
        )
        .await
        .err()
        .expect("metadata collector must fail with operator policy");
        assert!(matches!(
            err2,
            RunnerError::Telemetry(TelemetryError::Ssrf(_))
        ));
    }

    // 2. External collector host succeeds dry_run() even when `spec.safety.allow_hosts` restricts target
    //    AND when `telemetry_ssrf_policy` is None (fallback derives solely from effective.cidrs, empty allow_hosts).
    let ext_yaml = r#"
version: "1"
kind: "http"
target: "https://api.example.com"
safety:
  allow_hosts: ["api.example.com"]
telemetry:
  prometheus_remote_write:
    endpoint: "https://prom.external.example.org/api/v1/write"
  otlp:
    endpoint: "https://otel.external.example.org/v1/metrics"
phases:
  - name: "p1"
    executor: "constant-vus"
    vus: 1
    duration: "1s"
scenarios:
  - name: "s1"
    steps:
      - get: "/"
"#;
    let ext_spec = validate_str_with_env(ext_yaml, &ProcessEnv, EnvOptions::default())
        .unwrap()
        .spec
        .unwrap();
    let ext_effective = op_policy.intersect(&ext_spec.safety);
    let ext_opts = RunnerOptions::default().with_allow_metrics_server(false); // allowed when metrics_server is None
    let ext_runner = ScenarioRunner::new_with_options(
        ext_spec,
        ext_effective,
        None,
        Redactor::new(),
        default_transport(),
        Arc::clone(&dns),
        8,
        ext_opts,
    )
    .await
    .expect("external collector must not be blocked by spec.safety.allow_hosts");
    ext_runner.dry_run().await.expect("dry_run must pass");

    // 3. `allow_metrics_server: false` rejects `telemetry.metrics_server` cleanly at startup.
    let ms_yaml = r#"
version: "1"
kind: "http"
target: "https://api.example.com"
telemetry:
  metrics_server:
    bind: "127.0.0.1:0"
phases:
  - name: "p1"
    executor: "constant-vus"
    vus: 1
    duration: "1s"
scenarios:
  - name: "s1"
    steps:
      - get: "/"
"#;
    let ms_spec = validate_str_with_env(ms_yaml, &ProcessEnv, EnvOptions::default())
        .unwrap()
        .spec
        .unwrap();
    let ms_effective = op_policy.intersect(&ms_spec.safety);
    let ms_opts = RunnerOptions::default().with_allow_metrics_server(false);
    let ms_err = ScenarioRunner::new_with_options(
        ms_spec,
        ms_effective,
        None,
        Redactor::new(),
        default_transport(),
        dns,
        8,
        ms_opts,
    )
    .await
    .err()
    .expect("allow_metrics_server: false must reject metrics_server");
    assert!(ms_err.to_string().contains("metrics_server"));
}

#[tokio::test]
async fn telemetry_final_flush_is_bounded_by_graceful_stop() {
    let (target_addr, target_handle) = spawn_ok_target().await;
    let (slow_addr, _captured, slow_handle) =
        spawn_mock_collector(StatusCode::NO_CONTENT, Bytes::new(), Duration::from_secs(5)).await;

    let yaml = format!(
        r#"
version: "1"
kind: "http"
target: "http://{target_addr}"
timeouts:
  graceful_stop: "150ms"
telemetry:
  prometheus_remote_write:
    endpoint: "http://127.0.0.1:{}/api/v1/write"
    interval: "5s"
    timeout: "5s"
phases:
  - name: "p1"
    executor: "constant-vus"
    vus: 1
    duration: "80ms"
scenarios:
  - name: "s1"
    steps:
      - get: "/ok"
"#,
        slow_addr.port()
    );

    let spec = validate_str_with_env(&yaml, &ProcessEnv, EnvOptions::default())
        .unwrap()
        .spec
        .unwrap();
    let op_policy = build_loopback_operator_policy();
    let effective = op_policy.intersect(&spec.safety);
    let dns = Arc::new(DnsResolver::new(DnsMode::Cache).unwrap());
    let mut transport = default_transport();
    transport.timeouts.graceful_stop = Duration::from_millis(150);

    let slow_opts = RunnerOptions::default()
        .with_telemetry_ssrf_policy(ssrf_policy_for_telemetry(&op_policy))
        .with_allow_metrics_server(true);
    let runner = ScenarioRunner::new_with_options(
        spec,
        effective,
        Some(SsrfPolicy {
            allow_loopback: Some(Vec::new()),
            ..SsrfPolicy::default()
        }),
        Redactor::new(),
        transport,
        dns,
        8,
        slow_opts,
    )
    .await
    .unwrap();

    let started = Instant::now();
    let summary = runner.run(false).await.unwrap();
    let elapsed = started.elapsed();

    assert!(summary.http_reqs_total > 0);
    assert!(
        elapsed < Duration::from_secs(1),
        "final flush exceeded graceful_stop bound: {elapsed:?}"
    );
    assert!(runner.telemetry_export_errors_total() >= 1);

    target_handle.abort();
    slow_handle.abort();
}

#[tokio::test]
async fn telemetry_tls_ca_works_with_https_collector() {
    loadbench_core::transport::install_rustls_ring_provider();
    let certified =
        rcgen::generate_simple_self_signed(vec!["127.0.0.1".to_owned(), "localhost".to_owned()])
            .unwrap();
    let cert_pem = certified.cert.pem();
    let cert_der = CertificateDer::from(certified.cert.der().to_vec());
    let key_der = PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(
        certified.signing_key.serialize_der(),
    ));

    let server_cfg =
        ServerConfig::builder_with_provider(loadbench_core::transport::rustls_ring_provider())
            .with_safe_default_protocol_versions()
            .expect("tls protocol versions")
            .with_no_client_auth()
            .with_single_cert(vec![cert_der], key_der)
            .unwrap();
    let acceptor = TlsAcceptor::from(Arc::new(server_cfg));

    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let tls_addr = listener.local_addr().unwrap();
    let received = Arc::new(Mutex::new(Vec::<Bytes>::new()));
    let rec_clone = Arc::clone(&received);

    let tls_handle = tokio::spawn(async move {
        loop {
            let Ok((tcp, _)) = listener.accept().await else {
                break;
            };
            let acceptor = acceptor.clone();
            let rec = Arc::clone(&rec_clone);
            tokio::spawn(async move {
                let Ok(tls_stream) = acceptor.accept(tcp).await else {
                    return;
                };
                let svc = service_fn(move |req: Request<Incoming>| {
                    let rec = Arc::clone(&rec);
                    async move {
                        let body = req.into_body().collect().await.unwrap().to_bytes();
                        rec.lock().await.push(body);
                        Ok::<_, Infallible>(
                            Response::builder()
                                .status(StatusCode::NO_CONTENT)
                                .body(Full::new(Bytes::new()))
                                .unwrap(),
                        )
                    }
                });
                let _ = http1::Builder::new()
                    .serve_connection(TokioIo(tls_stream), svc)
                    .await;
            });
        }
    });

    let (target_addr, target_handle) = spawn_ok_target().await;
    let yaml = format!(
        r#"
version: "1"
kind: "http"
target: "http://{target_addr}"
telemetry:
  otlp:
    endpoint: "https://127.0.0.1:{}/v1/metrics"
    interval: "5s"
phases:
  - name: "p1"
    executor: "constant-vus"
    vus: 1
    duration: "80ms"
scenarios:
  - name: "s1"
    steps:
      - get: "/ok"
"#,
        tls_addr.port()
    );
    let spec = validate_str_with_env(&yaml, &ProcessEnv, EnvOptions::default())
        .unwrap()
        .spec
        .unwrap();
    let op_policy = build_loopback_operator_policy();
    let effective = op_policy.intersect(&spec.safety);
    let dns = Arc::new(DnsResolver::new(DnsMode::Cache).unwrap());
    let mut transport = default_transport();
    transport.tls = TlsOptions {
        custom_ca_pem: Some(cert_pem.into_bytes()),
        ..Default::default()
    };

    let slow_opts = RunnerOptions::default()
        .with_telemetry_ssrf_policy(ssrf_policy_for_telemetry(&op_policy))
        .with_allow_metrics_server(true);
    let runner = ScenarioRunner::new_with_options(
        spec,
        effective,
        Some(SsrfPolicy {
            allow_loopback: Some(Vec::new()),
            ..SsrfPolicy::default()
        }),
        Redactor::new(),
        transport,
        dns,
        8,
        slow_opts,
    )
    .await
    .unwrap();

    let summary = runner.run(false).await.unwrap();
    assert!(summary.http_reqs_total > 0);
    assert_eq!(runner.telemetry_export_errors_total(), 0);
    assert_eq!(received.lock().await.len(), 1);

    target_handle.abort();
    tls_handle.abort();
}

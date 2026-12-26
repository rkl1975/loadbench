use std::convert::Infallible;
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;

use bytes::Bytes;
use http::{HeaderMap, HeaderValue, Method, Request, Response, StatusCode};
use http_body_util::Full;
use hyper::body::Incoming;
use hyper::server::conn::http1;
use hyper::service::service_fn;
use prost::Message;
use tokio::net::TcpListener;
use tokio::sync::{Mutex, RwLock, watch};
use tokio::task::JoinHandle;

use crate::metrics::histogram::{HistogramAggregator, WorkerMetricsBuffer};
use crate::metrics::{CounterDelta, MetricKey, PhaseStamp, StatusClass};
use crate::safety::{Redactor, SsrfPolicy};
use crate::transport::pool::TokioIo;
use crate::transport::{
    DnsMode, DnsResolver, RequestBody, SharedDnsResolver, TlsOptions, TransportPool,
    TransportRequest,
};

use super::prometheus::{
    build_custom_headers, build_telemetry_pool_with_transport, format_collector_error_body,
};
use super::*;

fn build_telemetry_pool(
    timeout: Duration,
    ssrf_policy: SsrfPolicy,
) -> Result<TransportPool, TelemetryError> {
    let dns: SharedDnsResolver = Arc::new(DnsResolver::new(DnsMode::default())?);
    build_telemetry_pool_with_transport(timeout, ssrf_policy, dns, TlsOptions::default())
}

#[test]
fn collector_error_body_scrubs_llm_provider_credential_headers() {
    let redactor = Redactor::new();
    // Exporters taint every configured header value (see `OtlpExporter::new_with_transport`).
    for val in [
        "test-key-not-real-a",
        "test-key-not-real-b",
        "test-key-not-real-g",
        "org-test-not-real",
    ] {
        assert!(redactor.add_header_secret(val));
    }
    let body = b"denied\nx-api-key: test-key-not-real-a\nanthropic-api-key: test-key-not-real-b\nX-Goog-Api-Key: test-key-not-real-g\nopenai-organization: org-test-not-real\nechoed org-test-not-real";
    let out = format_collector_error_body(body, &redactor);
    for secret in [
        "test-key-not-real-a",
        "test-key-not-real-b",
        "test-key-not-real-g",
        "org-test-not-real",
    ] {
        assert!(!out.contains(secret), "{secret} leaked: {out}");
    }
    assert!(out.contains("openai-organization: [REDACTED]"), "{out}");

    let headers = build_custom_headers(
        &[(
            "OpenAI-Organization".to_string(),
            "org-test-not-real".to_string(),
        )],
        &redactor,
    )
    .unwrap();
    let mut scrubbed = headers.clone();
    redactor.scrub_http_headers(&mut scrubbed);
    assert_eq!(scrubbed.get("openai-organization").unwrap(), "[REDACTED]");
}

#[test]
fn collector_error_body_drops_secret_spanning_scrub_input_cap() {
    let redactor = Redactor::new();
    let filler_sec = ["pad_", &"p".repeat(1020)].concat();
    let edge_sec = ["edge_", &"e".repeat(120)].concat();
    assert!(redactor.add_global_secret(&filler_sec));
    assert!(redactor.add_global_secret(&edge_sec));

    // Shrink the pre-cap text well below MAX_COLLECTOR_ERROR_BODY_BYTES (1024) by repeating
    // `filler_sec` across almost the entire 64 KiB cap, then place `edge_sec` crossing the cap.
    let mut body = String::new();
    let target_before_edge = 64 * 1024 - 40;
    while body.len() + filler_sec.len() <= target_before_edge {
        body.push_str(&filler_sec);
    }
    let gap = target_before_edge - body.len();
    body.push_str(&"x".repeat(gap));
    body.push_str(&edge_sec);
    assert!(body.len() > 64 * 1024);

    let out = format_collector_error_body(body.as_bytes(), &redactor);
    assert!(!out.contains("edge_"), "cap-spanning secret leaked: {out}");
    assert!(!out.contains("pad_"), "filler secret leaked: {out}");
    assert!(out.len() <= MAX_COLLECTOR_ERROR_BODY_BYTES);
    assert!(out.ends_with("..."), "expected ellipsis: {out}");
}

fn sample_snapshot() -> TelemetrySnapshot {
    let mut worker = WorkerMetricsBuffer::new();
    let stamp = PhaseStamp {
        phase_id: 1,
        record_metrics: true,
    };
    let key_ok = MetricKey {
        scenario: "checkout".to_string(),
        step: "post_order".to_string(),
        status_class: StatusClass::Success2xx,
        phase_id: None,
    };
    let key_err = MetricKey {
        scenario: "checkout".to_string(),
        step: "post_order".to_string(),
        status_class: StatusClass::ServerError5xx,
        phase_id: None,
    };

    worker
        .record_latency(stamp, key_ok.clone(), 12_000)
        .expect("record_latency");
    worker
        .record_latency(stamp, key_ok, 45_000)
        .expect("record_latency");
    worker
        .record_latency(stamp, key_err, 250_000)
        .expect("record_latency");
    worker.record_counters(
        stamp,
        CounterDelta {
            http_reqs_total: 3,
            retries_total: 1,
            http_req_failed: 1,
            policy_throttled_total: 0,
        },
    );

    let payload = worker.drain_payload().expect("drain must succeed");
    let mut agg = HistogramAggregator::new().expect("agg must init");
    agg.ingest_payload(payload).expect("ingest must succeed");

    TelemetrySnapshot::from_aggregator_at(
        &agg,
        "us-east-1",
        GeneratorHealth {
            active_vus: 32,
            in_flight_requests: 8,
            retries_total: 1,
            policy_throttled_total: 0,
            histogram_overflow_total: 0,
            interrupted_iterations_total: 0,
        },
        1_700_000_000_000,
    )
}

#[test]
fn prometheus_text_format_contains_tags_and_metrics() {
    let snap = sample_snapshot();
    let text = snap.render_prometheus_text();

    assert!(text.contains("# TYPE loadbench_http_requests_total counter"));
    assert!(text.contains(
        "loadbench_http_requests_total{scenario=\"checkout\",step=\"post_order\",status_class=\"2xx\",region=\"us-east-1\"} 2"
    ));
    assert!(text.contains(
        "loadbench_http_requests_total{scenario=\"checkout\",step=\"post_order\",status_class=\"5xx\",region=\"us-east-1\"} 1"
    ));
    assert!(text.contains(
        "loadbench_http_request_errors_total{scenario=\"checkout\",step=\"post_order\",status_class=\"5xx\",region=\"us-east-1\"} 1"
    ));
    assert!(text.contains(
        "loadbench_http_request_duration_seconds_bucket{scenario=\"checkout\",step=\"post_order\",status_class=\"2xx\",region=\"us-east-1\",le=\"+Inf\"} 2"
    ));
    assert!(text.contains("loadbench_generator_active_vus{region=\"us-east-1\"} 32"));
    assert!(text.contains("loadbench_generator_in_flight_requests{region=\"us-east-1\"} 8"));
    assert!(text.contains("loadbench_generator_retries_total{region=\"us-east-1\"} 1"));
}

#[test]
fn remote_write_snappy_protobuf_roundtrips() {
    let snap = sample_snapshot();
    let compressed = encode_remote_write_snappy(&snap).expect("encode must succeed");
    let decompressed = snap::raw::Decoder::new()
        .decompress_vec(&compressed)
        .expect("snappy decode must succeed");
    let decoded = prom_proto::WriteRequest::decode(decompressed.as_slice()).expect("prost decode");

    assert!(!decoded.timeseries.is_empty());
    for ts in &decoded.timeseries {
        // Labels must be sorted lexicographically by name per Remote Write spec.
        let names: Vec<&str> = ts.labels.iter().map(|l| l.name.as_str()).collect();
        let mut sorted = names.clone();
        sorted.sort_unstable();
        assert_eq!(names, sorted);
    }

    let req_2xx = decoded
        .timeseries
        .iter()
        .find(|ts| {
            ts.labels
                .iter()
                .any(|l| l.name == "__name__" && l.value == "loadbench_http_requests_total")
                && ts
                    .labels
                    .iter()
                    .any(|l| l.name == "status_class" && l.value == "2xx")
        })
        .expect("2xx series must exist");
    assert!(
        req_2xx
            .labels
            .iter()
            .any(|l| l.name == "region" && l.value == "us-east-1")
    );
    assert_eq!(req_2xx.samples[0].value, 2.0);
    assert_eq!(req_2xx.samples[0].timestamp, 1_700_000_000_000);
}

#[test]
fn otlp_protobuf_roundtrips_with_tags() {
    let snap = sample_snapshot();
    let bytes = encode_otlp_metrics_protobuf(&snap);
    let decoded =
        otlp_proto::ExportMetricsServiceRequest::decode(bytes.as_slice()).expect("otlp decode");

    assert_eq!(decoded.resource_metrics.len(), 1);
    let scope = &decoded.resource_metrics[0].scope_metrics[0];
    let req_metric = scope
        .metrics
        .iter()
        .find(|m| m.name == "loadbench_http_requests_total")
        .expect("requests metric must exist");
    match &req_metric.data {
        Some(otlp_proto::metric::Data::Sum(sum)) => {
            assert_eq!(sum.data_points.len(), 2);
            assert!(sum.is_monotonic);
        }
        other => panic!("unexpected metric data: {other:?}"),
    }
}

#[tokio::test]
async fn metrics_http_server_serves_prometheus_text_and_404() {
    let snap = Arc::new(RwLock::new(sample_snapshot()));
    let server = MetricsServer::bind("127.0.0.1:0".parse().unwrap(), Arc::clone(&snap))
        .await
        .expect("metrics server must bind");
    let addr = server.local_addr();

    let policy = SsrfPolicy {
        allow_loopback: Some(vec![addr.port()]),
        ..SsrfPolicy::default()
    };
    let pool = build_telemetry_pool(Duration::from_secs(5), policy).expect("pool must build");

    let resp = pool
        .execute(
            0,
            0,
            TransportRequest {
                method: Method::GET,
                uri: format!("http://{addr}/metrics").parse().unwrap(),
                headers: HeaderMap::new(),
                body: RequestBody::Empty,
            },
            None,
        )
        .await
        .expect("GET /metrics must succeed");
    assert_eq!(resp.status, StatusCode::OK);
    let body = String::from_utf8(resp.body.to_vec()).expect("utf8");
    assert!(body.contains("loadbench_http_requests_total"));

    let not_found = pool
        .execute(
            0,
            0,
            TransportRequest {
                method: Method::GET,
                uri: format!("http://{addr}/other").parse().unwrap(),
                headers: HeaderMap::new(),
                body: RequestBody::Empty,
            },
            None,
        )
        .await
        .expect("GET /other must return 404");
    assert_eq!(not_found.status, StatusCode::NOT_FOUND);

    server.shutdown().await;
}

async fn spawn_mock_collector() -> (
    SocketAddr,
    Arc<Mutex<Vec<(HeaderMap, Bytes)>>>,
    watch::Sender<bool>,
    JoinHandle<()>,
) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let received = Arc::new(Mutex::new(Vec::new()));
    let received_clone = Arc::clone(&received);
    let (tx, mut rx) = watch::channel(false);

    let handle = tokio::spawn(async move {
        use http_body_util::BodyExt;
        loop {
            tokio::select! {
                biased;
                changed = rx.changed() => {
                    if changed.is_err() || *rx.borrow() {
                        break;
                    }
                }
                accepted = listener.accept() => {
                    let Ok((stream, _)) = accepted else { break };
                    let rec = Arc::clone(&received_clone);
                    tokio::spawn(async move {
                        let svc = service_fn(move |req: Request<Incoming>| {
                            let rec = Arc::clone(&rec);
                            async move {
                                let headers = req.headers().clone();
                                let body = req.into_body().collect().await.unwrap().to_bytes();
                                rec.lock().await.push((headers, body));
                                Ok::<_, Infallible>(
                                    Response::builder()
                                        .status(StatusCode::NO_CONTENT)
                                        .body(Full::new(Bytes::new()))
                                        .unwrap(),
                                )
                            }
                        });
                        let _ = http1::Builder::new()
                            .serve_connection(TokioIo::new(stream), svc)
                            .await;
                    });
                }
            }
        }
    });

    (addr, received, tx, handle)
}

#[tokio::test]
async fn remote_write_and_otlp_push_to_mock_collector_and_block_denied_cidrs() {
    let (addr, received, stop_tx, handle) = spawn_mock_collector().await;
    let snap = sample_snapshot();

    let allow_policy = SsrfPolicy {
        allow_loopback: Some(vec![addr.port()]),
        ..SsrfPolicy::default()
    };

    // 1. Remote Write push
    let rw = RemoteWriteExporter::new(
        RemoteWriteConfig::new(format!("http://{addr}/api/v1/write")),
        allow_policy.clone(),
    )
    .expect("remote write exporter must init");
    rw.export(&snap).await.expect("remote write push must pass");

    // 2. OTLP push
    let otlp = OtlpExporter::new(
        OtlpConfig::new(format!("http://{addr}/v1/metrics")),
        allow_policy,
    )
    .expect("otlp exporter must init");
    otlp.export(&snap).await.expect("otlp push must pass");

    let captured = received.lock().await;
    assert_eq!(captured.len(), 2);
    assert_eq!(
        captured[0].0.get(http::header::CONTENT_ENCODING).unwrap(),
        "snappy"
    );
    assert_eq!(
        captured[1].0.get(http::header::CONTENT_TYPE).unwrap(),
        "application/x-protobuf"
    );

    let _ = stop_tx.send(true);
    let _ = handle.await;

    // 3. Denied-CIDR collector URLs must be blocked by default SsrfPolicy
    let denied_rw = RemoteWriteExporter::new(
        RemoteWriteConfig::new("http://169.254.169.254/api/v1/write"),
        SsrfPolicy::default(),
    );
    assert!(matches!(denied_rw, Err(TelemetryError::Ssrf(_))));

    let denied_otlp = OtlpExporter::new(
        OtlpConfig::new("http://10.0.0.1:4318/v1/metrics"),
        SsrfPolicy::default(),
    );
    assert!(matches!(denied_otlp, Err(TelemetryError::Ssrf(_))));
}

#[test]
fn grafana_dashboard_json_is_valid_and_references_exported_metrics() {
    let raw = include_str!("../../../../dashboards/loadbench-grafana.json");
    let parsed: serde_json::Value =
        serde_json::from_str(raw).expect("dashboards/loadbench-grafana.json must be valid JSON");

    assert!(parsed.get("title").and_then(|v| v.as_str()).is_some());
    assert!(
        parsed
            .get("schemaVersion")
            .and_then(|v| v.as_u64())
            .is_some()
    );
    let panels = parsed
        .get("panels")
        .and_then(|v| v.as_array())
        .expect("panels array must exist");
    assert!(panels.len() >= 5);

    let serialized = parsed.to_string();
    for metric_name in [
        "loadbench_http_requests_total",
        "loadbench_http_request_duration_seconds_bucket",
        "loadbench_http_request_errors_total",
        "loadbench_generator_active_vus",
        "loadbench_generator_in_flight_requests",
        "loadbench_generator_retries_total",
        "loadbench_generator_policy_throttled_total",
        "loadbench_generator_histogram_overflow_total",
    ] {
        assert!(
            serialized.contains(metric_name),
            "Grafana dashboard must reference {metric_name}"
        );
    }
}

#[tokio::test]
async fn metrics_server_bind_with_auth_enforces_constant_time_bearer_token() {
    let snap = Arc::new(RwLock::new(sample_snapshot()));
    let server = MetricsServer::bind_with_auth(
        "127.0.0.1:0".parse().unwrap(),
        Arc::clone(&snap),
        Some("secret_scrape_token_123".to_string()),
    )
    .await
    .expect("metrics server with auth must bind");
    let addr = server.local_addr();

    let policy = SsrfPolicy {
        allow_loopback: Some(vec![addr.port()]),
        ..SsrfPolicy::default()
    };
    let pool = build_telemetry_pool(Duration::from_secs(5), policy).expect("pool must build");

    // 1. Missing Authorization -> 401 + WWW-Authenticate: Bearer
    let resp_missing = pool
        .execute(
            0,
            0,
            TransportRequest {
                method: Method::GET,
                uri: format!("http://{addr}/metrics").parse().unwrap(),
                headers: HeaderMap::new(),
                body: RequestBody::Empty,
            },
            None,
        )
        .await
        .expect("request must succeed");
    assert_eq!(resp_missing.status, StatusCode::UNAUTHORIZED);
    assert_eq!(
        resp_missing
            .headers
            .get(http::header::WWW_AUTHENTICATE)
            .unwrap(),
        "Bearer"
    );

    // 2. Wrong scheme -> 401
    let mut wrong_scheme = HeaderMap::new();
    wrong_scheme.insert(
        http::header::AUTHORIZATION,
        HeaderValue::from_static("Basic secret_scrape_token_123"),
    );
    let resp_scheme = pool
        .execute(
            0,
            0,
            TransportRequest {
                method: Method::GET,
                uri: format!("http://{addr}/metrics").parse().unwrap(),
                headers: wrong_scheme,
                body: RequestBody::Empty,
            },
            None,
        )
        .await
        .unwrap();
    assert_eq!(resp_scheme.status, StatusCode::UNAUTHORIZED);

    // 3. Mismatched token -> 401
    let mut wrong_tok = HeaderMap::new();
    wrong_tok.insert(
        http::header::AUTHORIZATION,
        HeaderValue::from_static("Bearer wrong_token_999"),
    );
    let resp_wrong = pool
        .execute(
            0,
            0,
            TransportRequest {
                method: Method::GET,
                uri: format!("http://{addr}/metrics").parse().unwrap(),
                headers: wrong_tok,
                body: RequestBody::Empty,
            },
            None,
        )
        .await
        .unwrap();
    assert_eq!(resp_wrong.status, StatusCode::UNAUTHORIZED);

    // 4. Case-insensitive Bearer + matching token -> 200 OK
    let mut ok_hdrs = HeaderMap::new();
    ok_hdrs.insert(
        http::header::AUTHORIZATION,
        HeaderValue::from_static("bearer secret_scrape_token_123"),
    );
    let resp_ok = pool
        .execute(
            0,
            0,
            TransportRequest {
                method: Method::GET,
                uri: format!("http://{addr}/metrics").parse().unwrap(),
                headers: ok_hdrs,
                body: RequestBody::Empty,
            },
            None,
        )
        .await
        .unwrap();
    assert_eq!(resp_ok.status, StatusCode::OK);
    let body = String::from_utf8(resp_ok.body.to_vec()).unwrap();
    assert!(body.contains("loadbench_http_requests_total"));

    server.shutdown().await;

    // 5. Empty expected token must reject all requests with 401
    let empty_server = MetricsServer::bind_with_auth(
        "127.0.0.1:0".parse().unwrap(),
        Arc::clone(&snap),
        Some(String::new()),
    )
    .await
    .unwrap();
    let empty_addr = empty_server.local_addr();
    let empty_policy = SsrfPolicy {
        allow_loopback: Some(vec![empty_addr.port()]),
        ..SsrfPolicy::default()
    };
    let empty_pool = build_telemetry_pool(Duration::from_secs(5), empty_policy).unwrap();
    let mut empty_hdrs = HeaderMap::new();
    empty_hdrs.insert(
        http::header::AUTHORIZATION,
        HeaderValue::from_static("Bearer "),
    );
    let resp_empty = empty_pool
        .execute(
            0,
            0,
            TransportRequest {
                method: Method::GET,
                uri: format!("http://{empty_addr}/metrics").parse().unwrap(),
                headers: empty_hdrs,
                body: RequestBody::Empty,
            },
            None,
        )
        .await
        .unwrap();
    assert_eq!(resp_empty.status, StatusCode::UNAUTHORIZED);
    empty_server.shutdown().await;
}

#[tokio::test]
async fn collector_http_status_body_is_bounded_and_scrubbed() {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let (tx, mut rx) = watch::channel(false);

    let err_payload = format!(
        "rejected:\nAuthorization: Bearer raw_hdr_tok_987\nx-otlp-key: otlp_test_00000\nsecret=env_secret_val_321\n{}\nend_marker",
        "é".repeat(2500)
    );
    let payload_bytes = Bytes::from(err_payload);

    let handle = tokio::spawn(async move {
        loop {
            tokio::select! {
                biased;
                changed = rx.changed() => {
                    if changed.is_err() || *rx.borrow() {
                        break;
                    }
                }
                accepted = listener.accept() => {
                    let Ok((stream, _)) = accepted else { break };
                    let p = payload_bytes.clone();
                    tokio::spawn(async move {
                        let svc = service_fn(move |_req: Request<Incoming>| {
                            let p = p.clone();
                            async move {
                                Ok::<_, Infallible>(
                                    Response::builder()
                                        .status(StatusCode::INTERNAL_SERVER_ERROR)
                                        .body(Full::new(p))
                                        .unwrap(),
                                )
                            }
                        });
                        let _ = http1::Builder::new()
                            .serve_connection(TokioIo::new(stream), svc)
                            .await;
                    });
                }
            }
        }
    });

    let allow_policy = SsrfPolicy {
        allow_loopback: Some(vec![addr.port()]),
        ..SsrfPolicy::default()
    };
    let redactor = Redactor::new();
    redactor.add_global_secret("env_secret_val_321");
    let dns: SharedDnsResolver = Arc::new(DnsResolver::new(DnsMode::default()).unwrap());

    let rw = RemoteWriteExporter::new_with_transport(
        RemoteWriteConfig {
            endpoint: format!("http://{addr}/api/v1/write"),
            headers: vec![(
                "Authorization".to_string(),
                "Bearer raw_hdr_tok_987".to_string(),
            )],
            timeout: Duration::from_secs(5),
        },
        allow_policy.clone(),
        Arc::clone(&dns),
        TlsOptions::default(),
        redactor.clone(),
    )
    .unwrap();

    let snap = sample_snapshot();
    let rw_err = rw.export(&snap).await.expect_err("500 must fail");
    match rw_err {
        TelemetryError::CollectorHttpStatus { status, body } => {
            assert_eq!(status, StatusCode::INTERNAL_SERVER_ERROR);
            assert!(body.len() <= MAX_COLLECTOR_ERROR_BODY_BYTES);
            assert!(body.ends_with("..."));
            assert!(!body.contains("raw_hdr_tok_987"));
            assert!(!body.contains("otlp_test_00000"));
            assert!(!body.contains("env_secret_val_321"));
            assert!(body.contains("[REDACTED]"));
        }
        other => panic!("unexpected error: {other:?}"),
    }

    let otlp = OtlpExporter::new_with_transport(
        OtlpConfig {
            endpoint: format!("http://{addr}/v1/metrics"),
            headers: vec![("x-otlp-key".to_string(), "otlp_test_00000".to_string())],
            timeout: Duration::from_secs(5),
        },
        allow_policy,
        dns,
        TlsOptions::default(),
        redactor,
    )
    .unwrap();
    let otlp_err = otlp.export(&snap).await.expect_err("500 must fail");
    match otlp_err {
        TelemetryError::CollectorHttpStatus { status, body } => {
            assert_eq!(status, StatusCode::INTERNAL_SERVER_ERROR);
            assert!(body.len() <= MAX_COLLECTOR_ERROR_BODY_BYTES);
            assert!(body.ends_with("..."));
            assert!(!body.contains("raw_hdr_tok_987"));
            assert!(!body.contains("otlp_test_00000"));
            assert!(!body.contains("env_secret_val_321"));
            assert!(body.contains("[REDACTED]"));
        }
        other => panic!("unexpected error: {other:?}"),
    }

    let _ = tx.send(true);
    let _ = handle.await;
}

#[tokio::test]
async fn metrics_server_enforces_header_timeout_and_connection_cap() {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::TcpStream;

    let snap = Arc::new(RwLock::new(sample_snapshot()));
    let server = MetricsServer::bind_with_limits(
        "127.0.0.1:0".parse().unwrap(),
        snap,
        None,
        1,
        Duration::from_millis(120),
    )
    .await
    .unwrap();
    let addr = server.local_addr();

    let mut stalled = TcpStream::connect(addr).await.unwrap();
    stalled
        .write_all(b"GET /metrics HTTP/1.1\r\n")
        .await
        .unwrap();

    // While the single permit is occupied, a second socket is shed immediately.
    let mut excess = TcpStream::connect(addr).await.unwrap();
    let mut buf = [0u8; 64];
    let n = tokio::time::timeout(Duration::from_millis(250), excess.read(&mut buf))
        .await
        .expect("excess socket must close immediately")
        .unwrap_or(0);
    assert_eq!(n, 0);

    // Stalled partial header times out and releases the permit.
    let n = tokio::time::timeout(Duration::from_millis(400), stalled.read(&mut buf))
        .await
        .expect("stalled header client must time out")
        .unwrap_or(0);
    assert_eq!(n, 0);

    tokio::time::sleep(Duration::from_millis(20)).await;
    let mut ok = TcpStream::connect(addr).await.unwrap();
    ok.write_all(b"GET /metrics HTTP/1.1\r\nHost: 127.0.0.1\r\nConnection: close\r\n\r\n")
        .await
        .unwrap();
    let mut resp = Vec::new();
    ok.read_to_end(&mut resp).await.unwrap();
    assert!(String::from_utf8_lossy(&resp).starts_with("HTTP/1.1 200"));

    server.shutdown().await;
}

#[tokio::test]
async fn metrics_server_rejects_duplicate_auth_header_and_wrong_length_token() {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::TcpStream;

    let snap = Arc::new(RwLock::new(sample_snapshot()));
    let server = MetricsServer::bind_with_auth(
        "127.0.0.1:0".parse().unwrap(),
        snap,
        Some("synthetic-metrics-tok".to_string()),
    )
    .await
    .unwrap();
    let addr = server.local_addr();

    let send = |raw_req: String| async move {
        let mut stream = TcpStream::connect(addr).await.unwrap();
        stream.write_all(raw_req.as_bytes()).await.unwrap();
        let mut resp = Vec::new();
        stream.read_to_end(&mut resp).await.unwrap();
        String::from_utf8_lossy(&resp).to_string()
    };

    let ok = send(
        "GET /metrics HTTP/1.1\r\nHost: 127.0.0.1\r\nAuthorization: Bearer synthetic-metrics-tok\r\nConnection: close\r\n\r\n"
            .to_string(),
    )
    .await;
    assert!(ok.starts_with("HTTP/1.1 200"), "{ok}");

    let dup = send(
        "GET /metrics HTTP/1.1\r\nHost: 127.0.0.1\r\nAuthorization: Bearer synthetic-metrics-tok\r\nAuthorization: Bearer synthetic-metrics-tok\r\nConnection: close\r\n\r\n"
            .to_string(),
    )
    .await;
    assert!(dup.starts_with("HTTP/1.1 401"), "{dup}");

    let short = send(
        "GET /metrics HTTP/1.1\r\nHost: 127.0.0.1\r\nAuthorization: Bearer short\r\nConnection: close\r\n\r\n"
            .to_string(),
    )
    .await;
    assert!(short.starts_with("HTTP/1.1 401"), "{short}");

    server.shutdown().await;
}

#[test]
fn cleartext_non_loopback_auth_warning_predicate() {
    use super::server::cleartext_non_loopback_auth_warning;
    for loopback in ["127.0.0.1:9090", "[::1]:9090", "[::ffff:127.0.0.1]:9090"] {
        assert!(
            cleartext_non_loopback_auth_warning(
                loopback.parse().unwrap(),
                Some("synthetic-metrics-tok")
            )
            .is_none(),
            "unexpected warning for {loopback}"
        );
    }
    for non_loopback in ["0.0.0.0:9090", "[::]:9090", "[::ffff:10.0.0.5]:9090"] {
        let addr: SocketAddr = non_loopback.parse().unwrap();
        assert!(cleartext_non_loopback_auth_warning(addr, None).is_none());
        assert!(cleartext_non_loopback_auth_warning(addr, Some("   ")).is_none());
        let warn = cleartext_non_loopback_auth_warning(addr, Some("synthetic-metrics-tok"))
            .expect("must warn on non-loopback plain HTTP with auth_token");
        assert!(warn.contains("cleartext"), "{warn}");
        assert!(!warn.contains("synthetic-metrics-tok"), "{warn}");
    }
}

#[test]
fn exporter_configs_redact_sensitive_debug_fields() {
    let secret_hdr = "synthetic-exp-hdr-val";
    let secret_q = "synthetic-exp-query-val";
    let otlp = OtlpConfig {
        endpoint: format!("https://otel.example.com/v1/metrics?api_key={secret_q}"),
        headers: vec![
            ("Authorization".to_string(), format!("Bearer {secret_hdr}")),
            ("X-Env".to_string(), "staging".to_string()),
        ],
        timeout: Duration::from_secs(7),
    };
    let rw = RemoteWriteConfig {
        endpoint: format!("https://prom.example.com/api/v1/write?api_key={secret_q}"),
        headers: vec![
            ("X-Api-Key".to_string(), secret_hdr.to_string()),
            ("X-Scope".to_string(), "tenant-a".to_string()),
        ],
        timeout: Duration::from_secs(9),
    };
    for out in [
        format!("{otlp:?}"),
        format!("{otlp:#?}"),
        format!("{rw:?}"),
        format!("{rw:#?}"),
    ] {
        assert!(!out.contains(secret_hdr), "{out}");
        assert!(!out.contains(secret_q), "{out}");
        assert!(out.contains("<redacted>"), "{out}");
    }
    assert!(format!("{otlp:?}").contains("staging"));
    assert!(format!("{rw:?}").contains("tenant-a"));
}

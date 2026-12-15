use std::collections::HashMap;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::Duration;

use bytes::Bytes;
use http::{Response, StatusCode};
use loadbench_core::config::{EnvOptions, ProcessEnv, validate_str_with_env};
use loadbench_core::engine::ScenarioRunner;
use loadbench_core::metrics::{MetricKey, StatusClass};
use loadbench_core::safety::{
    OperatorCliOverrides, OperatorPolicy, REDACTED, Redactor, SsrfPolicy,
};
use loadbench_core::transport::{
    DnsMode, DnsResolver, PoolMode, TlsOptions, TransportConfig, TransportTimeouts,
    install_rustls_ring_provider,
};
use quinn::crypto::rustls::QuicServerConfig;
use rustls::pki_types::pem::PemObject;
use rustls::pki_types::{CertificateDer, PrivateKeyDer};
use tokio::task::JoinHandle;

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

fn default_transport(request_timeout: Duration, cert_pem: Option<String>) -> TransportConfig {
    TransportConfig {
        pool_mode: PoolMode::PerVu,
        timeouts: TransportTimeouts {
            connect: Duration::from_secs(2),
            tls: Duration::from_secs(2),
            request: request_timeout,
            graceful_stop: Duration::from_millis(500),
        },
        tls: TlsOptions {
            custom_ca_pem: cert_pem.map(String::into_bytes),
            ..Default::default()
        },
        ..Default::default()
    }
}

#[derive(Default)]
struct H3TestServerStats {
    requests: AtomicUsize,
    retry_attempts: AtomicUsize,
    seen_auth_headers: std::sync::Mutex<Vec<Option<String>>>,
}

async fn spawn_h3_app_server(
    hang_on_hang_path: bool,
) -> (SocketAddr, String, Arc<H3TestServerStats>, JoinHandle<()>) {
    install_rustls_ring_provider();
    let cert =
        rcgen::generate_simple_self_signed(vec!["127.0.0.1".to_owned(), "localhost".to_owned()])
            .expect("generate self-signed cert");
    let cert_pem = cert.cert.pem();
    let key_pem = cert.signing_key.serialize_pem();
    let certs: Vec<CertificateDer<'static>> = CertificateDer::pem_slice_iter(cert_pem.as_bytes())
        .collect::<Result<Vec<_>, _>>()
        .expect("parse cert pem");
    let key = PrivateKeyDer::from_pem_slice(key_pem.as_bytes()).expect("parse key pem");

    let mut server_tls = rustls::ServerConfig::builder_with_provider(
        loadbench_core::transport::rustls_ring_provider(),
    )
    .with_safe_default_protocol_versions()
    .expect("tls protocol versions")
    .with_no_client_auth()
    .with_single_cert(certs, key)
    .expect("server tls config");
    server_tls.alpn_protocols = vec![b"h3".to_vec()];
    let quic_server_cfg = QuicServerConfig::try_from(server_tls).expect("quic server config");
    let server_cfg = quinn::ServerConfig::with_crypto(Arc::new(quic_server_cfg));

    let bind_addr = SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0);
    let server_endpoint = quinn::Endpoint::server(server_cfg, bind_addr).expect("bind h3 server");
    let server_addr = server_endpoint.local_addr().expect("local addr");
    let stats = Arc::new(H3TestServerStats::default());
    let stats_clone = Arc::clone(&stats);

    let handle = tokio::spawn(async move {
        while let Some(incoming) = server_endpoint.accept().await {
            let stats_conn = Arc::clone(&stats_clone);
            tokio::spawn(async move {
                let Ok(conn) = incoming.await else {
                    return;
                };
                let Ok(mut h3_conn) =
                    h3::server::Connection::new(h3_quinn::Connection::new(conn)).await
                else {
                    return;
                };
                while let Ok(Some(resolver)) = h3_conn.accept().await {
                    let Ok((req, mut stream)) = resolver.resolve_request().await else {
                        break;
                    };
                    stats_conn.requests.fetch_add(1, Ordering::SeqCst);
                    let path = req.uri().path().to_owned();
                    let auth = req
                        .headers()
                        .get("authorization")
                        .and_then(|v| v.to_str().ok())
                        .map(ToOwned::to_owned);
                    stats_conn
                        .seen_auth_headers
                        .lock()
                        .unwrap()
                        .push(auth.clone());

                    if hang_on_hang_path && path == "/hang" {
                        // Hold stream open until client closes connection on shutdown/timeout.
                        tokio::time::sleep(Duration::from_secs(10)).await;
                        break;
                    }

                    let alt_svc_val =
                        format!(r#"h3=":{port}"; ma=86400"#, port = server_addr.port());
                    let (status, body) = match path.as_str() {
                        "/login" => (
                            StatusCode::OK,
                            serde_json::json!({
                                "token": "sec_h3_tok_12345",
                                "user": "alice",
                            })
                            .to_string(),
                        ),
                        "/profile" => {
                            let ok = auth.as_deref() == Some("Bearer sec_h3_tok_12345");
                            (
                                if ok {
                                    StatusCode::OK
                                } else {
                                    StatusCode::UNAUTHORIZED
                                },
                                serde_json::json!({
                                    "ok": ok,
                                    "role": "admin",
                                })
                                .to_string(),
                            )
                        }
                        "/secret_smoke" => (
                            StatusCode::OK,
                            serde_json::json!({
                                "sec_q": "raw\"h3\\sec_99",
                                "sec_plain": "raw_h3_plain_88",
                            })
                            .to_string(),
                        ),
                        "/retry" => {
                            let n = stats_conn.retry_attempts.fetch_add(1, Ordering::SeqCst);
                            if n == 0 {
                                (
                                    StatusCode::SERVICE_UNAVAILABLE,
                                    r#"{"retry":true}"#.to_string(),
                                )
                            } else {
                                (StatusCode::OK, r#"{"recovered":true}"#.to_string())
                            }
                        }
                        "/fail500" => (
                            StatusCode::INTERNAL_SERVER_ERROR,
                            r#"{"err":"boom"}"#.to_string(),
                        ),
                        "/partial_secret" => (
                            StatusCode::BAD_REQUEST,
                            serde_json::json!({
                                "token": "partial_h3_secret_777",
                            })
                            .to_string(),
                        ),
                        _ => (
                            StatusCode::OK,
                            serde_json::json!({ "path": path, "ok": true }).to_string(),
                        ),
                    };

                    let mut resp_builder = Response::builder()
                        .status(status)
                        .header("content-type", "application/json")
                        .header("alt-svc", alt_svc_val);
                    if status == StatusCode::SERVICE_UNAVAILABLE {
                        resp_builder = resp_builder.header("retry-after", "0");
                    }
                    let resp = resp_builder.body(()).expect("response");
                    if stream.send_response(resp).await.is_err() {
                        break;
                    }
                    if stream.send_data(Bytes::from(body)).await.is_err() {
                        break;
                    }
                    let _ = stream.finish().await;
                }
            });
        }
    });

    (server_addr, cert_pem, stats, handle)
}

#[tokio::test]
async fn h3_runner_get_post_extract_checks_thresholds_and_quic_handshake_histogram() {
    let (addr, cert_pem, stats, server) = spawn_h3_app_server(false).await;
    let yaml = format!(
        r#"
version: "1"
kind: "http3"
target: "https://{addr}"
phases:
  - name: "p1"
    executor: "constant-vus"
    vus: 1
    duration: "150ms"
thresholds:
  - "http_req_failed == 0"
  - "http_req_duration{{quantile:p95}} < 5000ms"
scenarios:
  - name: "h3_flow"
    steps:
      - name: "login"
        post: "/login"
        json:
          username: "alice"
        extract:
          tok:
            path: "$.token"
            secret: true
          user: "$.user"
        checks:
          - status: 200
          - jsonpath: "$.user"
            min_len: 1
      - name: "profile"
        get: "/profile?u={{{{user}}}}"
        headers:
          Authorization: "Bearer {{{{tok}}}}"
        checks:
          - status: 200
          - jsonpath: "$.role"
            min_len: 1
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
        default_transport(Duration::from_secs(2), Some(cert_pem)),
        dns,
        16,
    )
    .await
    .unwrap();

    let res = runner.run_with_details(false).await.unwrap();
    assert!(res.thresholds_passed, "thresholds failed: {res:?}");
    assert_eq!(res.summary.http_req_failed, 0);
    assert!(res.summary.http_reqs_total >= 2);
    assert_eq!(res.service_latency.samples, res.summary.http_reqs_total);
    assert_eq!(res.co_latency.samples, res.summary.http_reqs_total);
    assert!(res.scenario_stats.contains_key("h3_flow"));
    assert!(stats.requests.load(Ordering::SeqCst) >= 2);
    assert!(
        stats
            .seen_auth_headers
            .lock()
            .unwrap()
            .iter()
            .any(|h| h.as_deref() == Some("Bearer sec_h3_tok_12345"))
    );

    // HistogramAggregator must record both `<step>` and `<step>:quic_handshake` series.
    let agg = runner.histogram_aggregator().lock().unwrap();
    let login_key = MetricKey {
        scenario: "h3_flow".to_string(),
        step: "login".to_string(),
        status_class: StatusClass::Success2xx,
        phase_id: None,
    };
    let login_hs_key = MetricKey {
        scenario: "h3_flow".to_string(),
        step: "login:quic_handshake".to_string(),
        status_class: StatusClass::Success2xx,
        phase_id: None,
    };
    let profile_key = MetricKey {
        scenario: "h3_flow".to_string(),
        step: "profile".to_string(),
        status_class: StatusClass::Success2xx,
        phase_id: None,
    };
    let profile_hs_key = MetricKey {
        scenario: "h3_flow".to_string(),
        step: "profile:quic_handshake".to_string(),
        status_class: StatusClass::Success2xx,
        phase_id: None,
    };
    assert!(agg.by_key(&login_key).is_some());
    assert!(agg.by_key(&login_hs_key).is_some());
    assert!(agg.by_key(&profile_key).is_some());
    assert!(agg.by_key(&profile_hs_key).is_some());

    server.abort();
}

#[tokio::test]
async fn h3_runner_dry_run_zero_dials_and_smoke_surfaces_alpn_alt_svc_and_scrubs_secrets() {
    let (addr, cert_pem, stats, server) = spawn_h3_app_server(false).await;
    let yaml = format!(
        r#"
version: "1"
kind: "http3"
target: "https://{addr}"
phases:
  - name: "p1"
    executor: "constant-vus"
    vus: 1
    duration: "250ms"
scenarios:
  - name: "smoke_h3"
    steps:
      - name: "sec"
        get: "/secret_smoke"
        extract:
          sec_q:
            path: "$.sec_q"
            secret: true
          sec_plain:
            path: "$.sec_plain"
            secret: true
        checks:
          - status: 200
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
        default_transport(Duration::from_secs(2), Some(cert_pem)),
        dns,
        16,
    )
    .await
    .unwrap();

    // 1. dry_run performs zero QUIC dials.
    let dry = runner.dry_run().await.unwrap();
    assert_eq!(dry.scenarios, 1);
    assert_eq!(dry.rendered_preview_urls.len(), 1);
    assert_eq!(stats.requests.load(Ordering::SeqCst), 0);

    // 2. run_smoke executes 1 iteration, exposes ALPN/Alt-Svc, and scrubs quoted/escaped secrets.
    let smoke = runner.run_smoke().await.unwrap();
    assert!(smoke.passed, "h3 smoke failed: {smoke:?}");
    assert_eq!(stats.requests.load(Ordering::SeqCst), 1);
    let step = &smoke.steps[0];
    assert_eq!(step.status, Some(200));
    assert!(
        step.response_headers
            .iter()
            .any(|(k, v)| k == "alt-svc" && v.contains("h3=")),
        "expected alt-svc in smoke response_headers: {:?}",
        step.response_headers
    );
    let snip = step
        .response_body_snippet
        .as_deref()
        .expect("smoke body snippet");
    let snip_json: serde_json::Value = serde_json::from_str(snip).expect("valid JSON snippet");
    assert_eq!(snip_json["negotiated_alpn"], "h3");
    assert!(snip_json["quic_handshake_ms"].as_f64().is_some());
    assert!(
        snip_json["alt_svc"]
            .as_array()
            .is_some_and(|arr| !arr.is_empty())
    );
    assert!(
        !snip.contains("sec_99") && !snip.contains("raw_h3_plain_88"),
        "secret leaked in smoke snippet: {snip}"
    );
    assert!(snip.contains(REDACTED));

    server.abort();
}

#[tokio::test]
async fn h3_runner_retry_on_abort_on_extract_failure_and_error_ring_redaction() {
    let (addr, cert_pem, stats, server) = spawn_h3_app_server(false).await;

    // 1. retry_on recovers from 503 -> 200.
    let retry_yaml = format!(
        r#"
version: "1"
kind: "http3"
target: "https://{addr}"
phases:
  - name: "p1"
    executor: "constant-vus"
    vus: 1
    duration: "250ms"
scenarios:
  - name: "retry_sc"
    retry_on:
      statuses: [503]
      max_retries: 2
      backoff: "fixed"
    steps:
      - name: "retry_step"
        get: "/retry"
        checks:
          - status: 200
"#
    );
    let retry_spec = validate_str_with_env(&retry_yaml, &ProcessEnv, EnvOptions::default())
        .unwrap()
        .spec
        .unwrap();
    let (eff, ssrf) = build_policy(true, None);
    let dns = Arc::new(DnsResolver::new(DnsMode::Cache).unwrap());
    let retry_runner = ScenarioRunner::new(
        retry_spec,
        eff,
        Some(ssrf),
        Redactor::new(),
        default_transport(Duration::from_secs(2), Some(cert_pem.clone())),
        dns,
        16,
    )
    .await
    .unwrap();
    let retry_res = retry_runner.run_with_details(false).await.unwrap();
    assert!(retry_res.summary.retries_total >= 1);
    assert_eq!(retry_res.summary.http_req_failed, 0);
    assert!(stats.retry_attempts.load(Ordering::SeqCst) >= 2);

    // 2. abort_on circuit breaker trips on sustained 500s.
    let abort_yaml = format!(
        r#"
version: "1"
kind: "http3"
target: "https://{addr}"
safety:
  abort_on:
    error_rate: 0.2
    window: "10s"
    min_samples: 3
phases:
  - name: "p1"
    executor: "constant-vus"
    vus: 1
    duration: "2s"
scenarios:
  - name: "abort_sc"
    steps:
      - name: "fail500"
        get: "/fail500"
"#
    );
    let abort_spec = validate_str_with_env(&abort_yaml, &ProcessEnv, EnvOptions::default())
        .unwrap()
        .spec
        .unwrap();
    let op_a = OperatorPolicy::from_cli(&OperatorCliOverrides {
        allow_loopback: Some(true),
        ..Default::default()
    });
    let eff_a = op_a.intersect(&abort_spec.safety);
    let (_, ssrf_a) = build_policy(true, None);
    let dns_a = Arc::new(DnsResolver::new(DnsMode::Cache).unwrap());
    let abort_runner = ScenarioRunner::new(
        abort_spec,
        eff_a,
        Some(ssrf_a),
        Redactor::new(),
        default_transport(Duration::from_secs(2), Some(cert_pem.clone())),
        dns_a,
        16,
    )
    .await
    .unwrap();
    let abort_res = abort_runner.run_with_details(false).await.unwrap();
    assert!(abort_res.summary.aborted_by_circuit_breaker);

    // 3. Partial-safe secret tainting + no double counting when check & extract both fail on 1 step.
    let partial_yaml = format!(
        r#"
version: "1"
kind: "http3"
target: "https://{addr}"
phases:
  - name: "p1"
    executor: "constant-vus"
    vus: 1
    duration: "250ms"
scenarios:
  - name: "partial_sc"
    on_extract_failure: "abort_iteration"
    steps:
      - name: "partial_step"
        get: "/partial_secret"
        extract:
          tok:
            path: "$.token"
            secret: true
          missing: "$.does_not_exist"
        checks:
          - status: 200
"#
    );
    let partial_spec = validate_str_with_env(&partial_yaml, &ProcessEnv, EnvOptions::default())
        .unwrap()
        .spec
        .unwrap();
    let (eff_p, ssrf_p) = build_policy(true, None);
    let dns_p = Arc::new(DnsResolver::new(DnsMode::Cache).unwrap());
    let partial_runner = ScenarioRunner::new(
        partial_spec,
        eff_p,
        Some(ssrf_p),
        Redactor::new(),
        default_transport(Duration::from_secs(2), Some(cert_pem)),
        dns_p,
        16,
    )
    .await
    .unwrap();
    let partial_res = partial_runner.run_with_details(false).await.unwrap();
    assert!(partial_res.summary.http_reqs_total >= 1);
    assert_eq!(
        partial_res.summary.http_req_failed, partial_res.summary.http_reqs_total,
        "step failure must not be double-counted when check and extract both fail"
    );
    assert!(!partial_res.summary.errors.is_empty());
    let serialized_errors = serde_json::to_string(&partial_res.summary.errors).unwrap();
    assert!(
        !serialized_errors.contains("partial_h3_secret_777"),
        "secret leaked into ErrorRingBuffer: {serialized_errors}"
    );
    assert!(serialized_errors.contains(REDACTED));

    server.abort();
}

#[tokio::test]
async fn h3_runner_single_rps_gate_and_shutdown_cancellation() {
    let (addr, cert_pem, stats, server) = spawn_h3_app_server(true).await;

    // 1. Single RPS gate (max_rps=2, refill=500ms/token) over 120ms allows exactly 2 requests
    // (double consumption would allow only 1) and records policy_throttled_total > 0.
    let rps_yaml = format!(
        r#"
version: "1"
kind: "http3"
target: "https://{addr}"
safety:
  max_rps: 2
phases:
  - name: "p1"
    executor: "constant-arrival-rate"
    rate: 50
    duration: "120ms"
scenarios:
  - name: "rps_sc"
    steps:
      - name: "ok"
        get: "/ok"
        checks:
          - status: 200
"#
    );
    let rps_spec = validate_str_with_env(&rps_yaml, &ProcessEnv, EnvOptions::default())
        .unwrap()
        .spec
        .unwrap();
    let op_r = OperatorPolicy::from_cli(&OperatorCliOverrides {
        allow_loopback: Some(true),
        ..Default::default()
    });
    let eff_r = op_r.intersect(&rps_spec.safety);
    let (_, ssrf_r) = build_policy(true, None);
    let dns_r = Arc::new(DnsResolver::new(DnsMode::Cache).unwrap());
    let rps_runner = ScenarioRunner::new(
        rps_spec,
        eff_r,
        Some(ssrf_r),
        Redactor::new(),
        default_transport(Duration::from_secs(2), Some(cert_pem.clone())),
        dns_r,
        16,
    )
    .await
    .unwrap();
    let rps_res = rps_runner.run_with_details(false).await.unwrap();
    assert_eq!(
        rps_res.summary.http_reqs_total, 2,
        "expected single RPS gate with max_rps=2 over 120ms to allow exactly 2 requests, got {}",
        rps_res.summary.http_reqs_total
    );
    assert!(
        rps_res.summary.policy_throttled_total > 0,
        "expected policy_throttled_total > 0"
    );
    assert_eq!(stats.requests.load(Ordering::SeqCst), 2);

    // 2. ShutdownSignal cancels stalled H3 stream promptly.
    let hang_yaml = format!(
        r#"
version: "1"
kind: "http3"
target: "https://{addr}"
phases:
  - name: "p1"
    executor: "constant-vus"
    vus: 1
    duration: "5s"
scenarios:
  - name: "hang_sc"
    steps:
      - name: "hang"
        get: "/hang"
"#
    );
    let hang_spec = validate_str_with_env(&hang_yaml, &ProcessEnv, EnvOptions::default())
        .unwrap()
        .spec
        .unwrap();
    let (eff_h, ssrf_h) = build_policy(true, None);
    let dns_h = Arc::new(DnsResolver::new(DnsMode::Cache).unwrap());
    let hang_runner = ScenarioRunner::new(
        hang_spec,
        eff_h,
        Some(ssrf_h),
        Redactor::new(),
        default_transport(Duration::from_secs(5), Some(cert_pem)),
        dns_h,
        16,
    )
    .await
    .unwrap();
    let sig = Arc::clone(hang_runner.shutdown_signal());
    tokio::spawn(async move {
        tokio::time::sleep(Duration::from_millis(60)).await;
        sig.handle_sigint();
    });
    let started = std::time::Instant::now();
    let hang_res = hang_runner.run_with_details(false).await.unwrap();
    assert!(
        started.elapsed() < Duration::from_secs(2),
        "ShutdownSignal must cancel stalled H3 request promptly"
    );
    assert!(hang_res.summary.aborted_by_sigint);

    server.abort();
}

#[tokio::test]
async fn h3_runner_ssrf_denies_loopback_metadata_v4_mapped_and_rebinding_before_dialing() {
    let (addr, cert_pem, stats, server) = spawn_h3_app_server(false).await;

    let mut records = HashMap::new();
    records.insert(
        "rebind.example.test".to_owned(),
        vec![IpAddr::V4(Ipv4Addr::LOCALHOST)],
    );
    records.insert(
        "rebind-v4m.example.test".to_owned(),
        vec!["::ffff:127.0.0.1".parse::<IpAddr>().unwrap()],
    );
    let dns = Arc::new(DnsResolver::with_static_records(DnsMode::Cache, records));

    let targets = [
        format!("https://{addr}"),
        "https://169.254.169.254".to_string(),
        format!("https://[::ffff:127.0.0.1]:{}", addr.port()),
        "https://[::ffff:169.254.169.254]".to_string(),
        format!("https://rebind.example.test:{}", addr.port()),
        format!("https://rebind-v4m.example.test:{}", addr.port()),
    ];

    for target in targets {
        let yaml = format!(
            r#"
version: "1"
kind: "http3"
target: "{target}"
phases:
  - name: "p1"
    executor: "constant-vus"
    vus: 1
    duration: "40ms"
scenarios:
  - name: "ssrf"
    steps:
      - name: "dial"
        get: "/healthz"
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
            default_transport(Duration::from_secs(1), Some(cert_pem.clone())),
            Arc::clone(&dns),
            8,
        )
        .await
        .unwrap();
        let res = runner.run_with_details(false).await.unwrap();
        assert!(res.summary.http_reqs_total >= 1);
        assert_eq!(
            res.summary.http_req_failed, res.summary.http_reqs_total,
            "expected SSRF denial for {target}"
        );
        assert_eq!(
            runner.live_metrics().status_transport_error,
            res.summary.http_reqs_total
        );
    }

    assert_eq!(
        stats.requests.load(Ordering::SeqCst),
        0,
        "SSRF-blocked H3 targets must never reach the UDP server"
    );

    server.abort();
}

#[tokio::test]
async fn mixed_journey_runs_http1_and_http3_steps_over_their_own_transports() {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    let (h3_addr, cert_pem, h3_stats, h3_handle) = spawn_h3_app_server(false).await;
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let http_addr = listener.local_addr().unwrap();
    let http_hits = Arc::new(std::sync::atomic::AtomicUsize::new(0));
    let hits = Arc::clone(&http_hits);
    let http_handle = tokio::spawn(async move {
        while let Ok((mut sock, _)) = listener.accept().await {
            hits.fetch_add(1, Ordering::SeqCst);
            let mut buf = [0u8; 2048];
            let _ = sock.read(&mut buf).await;
            let _ = sock
                .write_all(b"HTTP/1.1 200 OK\r\ncontent-length: 2\r\nconnection: close\r\n\r\n{}")
                .await;
        }
    });
    let yaml = format!(
        "version: \"1\"\nkind: mixed\ntarget: \"http://{http_addr}\"\nphases:\n  - {{ name: p, executor: constant-vus, vus: 1, duration: 200ms }}\nscenarios:\n  - name: s\n    steps:\n      - name: plain\n        get: /plain\n        checks: [{{ status: 200 }}]\n      - name: quic\n        protocol: http3\n        target: \"https://127.0.0.1:{}\"\n        get: /quic\n",
        h3_addr.port()
    );
    let spec = validate_str_with_env(&yaml, &ProcessEnv, EnvOptions::default())
        .expect("valid mixed spec")
        .spec
        .unwrap();
    let (effective, ssrf) = build_policy(true, None);
    let runner = ScenarioRunner::new(
        spec,
        effective,
        Some(ssrf),
        Redactor::new(),
        default_transport(Duration::from_secs(2), Some(cert_pem)),
        Arc::new(DnsResolver::new(DnsMode::Cache).unwrap()),
        16,
    )
    .await
    .expect("build mixed runner");
    let summary = runner.run(false).await.expect("run");
    assert!(summary.completed_iterations >= 1);
    let quic = h3_stats.requests.load(Ordering::SeqCst);
    let plain = http_hits.load(Ordering::SeqCst);
    assert!(plain >= 1 && quic >= 1, "plain={plain} quic={quic}");
    assert!(plain.abs_diff(quic) <= 1, "plain={plain} quic={quic}");
    http_handle.abort();
    h3_handle.abort();
}

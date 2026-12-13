use super::super::harness::*;

// ============================================================================
// Tier 2 — Area 7: Telemetry Export & `/metrics` Auth (5 tests)
// ============================================================================

#[cfg(feature = "telemetry")]
#[test]
fn t2_a7_01_non_loopback_metrics_server_rejected_without_flag() {
    let tmp = TempDir::new("t2_a7_01");

    for (name, bind) in [
        ("any.yaml", "0.0.0.0:9090"),
        ("private.yaml", "10.0.0.5:9090"),
    ] {
        let spec_path = tmp.write_file(
            name,
            format!(
                r#"
version: "1"
kind: "http"
target: "https://api.example.com"
telemetry:
  metrics_server:
    bind: "{bind}"
phases:
  - name: "p1"
    executor: "constant-arrival-rate"
    rate: 1
    duration: "1s"
scenarios:
  - name: "s1"
    steps:
      - get: "/"
"#
            ),
        );

        let r = run_cli(
            &["run", "--dry-run", spec_path.to_str().unwrap()],
            &[],
            None,
        );
        assert_eq!(r.code, Some(3), "{name} stderr={}", r.stderr);
        assert!(
            r.stderr.contains("--allow-non-loopback-metrics"),
            "{name} expected --allow-non-loopback-metrics hint in stderr: {}",
            r.stderr
        );

        let r2 = run_cli(&["run", spec_path.to_str().unwrap()], &[], None);
        assert_eq!(r2.code, Some(3), "{name} run stderr={}", r2.stderr);
        assert!(
            r2.stderr.contains("--allow-non-loopback-metrics"),
            "{name} run expected --allow-non-loopback-metrics hint in stderr: {}",
            r2.stderr
        );
    }
}

#[cfg(feature = "telemetry")]
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn t2_a7_02_metrics_server_auth_rejects_bad_headers_methods_paths() {
    let (target_addr, _cap, target_srv) =
        spawn_mock_http_router(|_| MockHttpReply::text(200, "ok")).await;
    let metrics_port = reserve_ephemeral_port();
    let addr: std::net::SocketAddr = format!("127.0.0.1:{metrics_port}").parse().unwrap();

    let tmp = TempDir::new("t2_a7_02");
    let spec_path = tmp.write_file(
        "metrics_auth_neg.yaml",
        format!(
            r#"
version: "1"
kind: "http"
target: "http://{target_addr}"
telemetry:
  region: "auth-test"
  metrics_server:
    bind: "{addr}"
    auth_token: "top-secret-123"
phases:
  - name: "p1"
    executor: "constant-arrival-rate"
    rate: 10
    duration: "1200ms"
scenarios:
  - name: "s1"
    steps:
      - get: "/ping"
"#
        ),
    );

    let child_fut = run_cli_async(
        vec![
            "run".into(),
            "--allow-loopback".into(),
            spec_path.to_string_lossy().into(),
        ],
        vec![],
        None,
    );
    tokio::pin!(child_fut);

    let mut probed = false;
    let poll_deadline = tokio::time::Instant::now() + std::time::Duration::from_secs(10);
    while tokio::time::Instant::now() < poll_deadline {
        tokio::select! {
            biased;
            res = &mut child_fut => {
                panic!("loadbench exited before /metrics auth probes: code={:?} stderr={}", res.code, res.stderr);
            }
            _ = tokio::time::sleep(std::time::Duration::from_millis(40)) => {}
        }
        if let Ok(Ok((c_none, _, _))) = tokio::time::timeout(
            std::time::Duration::from_millis(250),
            try_send_raw_http_request(addr, "GET", "/metrics", &[], b""),
        )
        .await
        {
            assert_eq!(c_none, 401);

            let (c_wrong, _, _) = send_raw_http_request(
                addr,
                "GET",
                "/metrics",
                &[("Authorization", "Bearer wrong")],
                b"",
            )
            .await;
            assert_eq!(c_wrong, 401);

            let (c_basic, _, _) = send_raw_http_request(
                addr,
                "GET",
                "/metrics",
                &[("Authorization", "Basic dG9wLXNlY3JldC0xMjM=")],
                b"",
            )
            .await;
            assert_eq!(c_basic, 401);

            let (c_post, _, _) = send_raw_http_request(
                addr,
                "POST",
                "/metrics",
                &[("Authorization", "Bearer top-secret-123")],
                b"",
            )
            .await;
            assert_eq!(c_post, 405);

            let (c_healthz, _, _) = send_raw_http_request(
                addr,
                "GET",
                "/healthz",
                &[("Authorization", "Bearer top-secret-123")],
                b"",
            )
            .await;
            assert_eq!(c_healthz, 404);

            let (c_ok, _, body_ok) = send_raw_http_request(
                addr,
                "GET",
                "/metrics",
                &[("Authorization", "Bearer top-secret-123")],
                b"",
            )
            .await;
            assert_eq!(c_ok, 200);
            assert!(body_ok.contains("loadbench_"));

            probed = true;
            break;
        }
    }
    assert!(probed, "timed out waiting to probe /metrics auth");

    let res = child_fut.await;
    assert_eq!(res.code, Some(0), "stderr={}", res.stderr);
    target_srv.abort();
}

#[cfg(feature = "telemetry")]
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn t2_a7_03_telemetry_collector_ssrf_swarm_note_n1() {
    let tmp = TempDir::new("t2_a7_03");

    // 1. spec.safety.allow_hosts MUST NOT permit SSRF-blocked telemetry metadata or private collector endpoints.
    let meta_spec = tmp.write_file(
        "meta_otlp.yaml",
        r#"
version: "1"
kind: "http"
target: "http://127.0.0.1:8080"
safety:
  allow_hosts: ["127.0.0.1", "169.254.169.254", "10.0.0.1"]
telemetry:
  otlp:
    endpoint: "http://169.254.169.254/v1/metrics"
phases:
  - name: "p1"
    executor: "constant-arrival-rate"
    rate: 1
    duration: "100ms"
scenarios:
  - name: "s1"
    steps:
      - get: "/"
"#,
    );
    let r_meta_dry = run_cli_async(
        vec![
            "run".into(),
            "--dry-run".into(),
            meta_spec.to_str().unwrap().into(),
        ],
        vec![],
        None,
    )
    .await;
    assert_eq!(r_meta_dry.code, Some(3), "stderr={}", r_meta_dry.stderr);

    let r_meta_run = run_cli_async(
        vec!["run".into(), meta_spec.to_str().unwrap().into()],
        vec![],
        None,
    )
    .await;
    assert_eq!(r_meta_run.code, Some(3), "stderr={}", r_meta_run.stderr);

    let priv_rw_spec = tmp.write_file(
        "priv_rw.yaml",
        r#"
version: "1"
kind: "http"
target: "http://127.0.0.1:8080"
safety:
  allow_hosts: ["10.0.0.1"]
telemetry:
  prometheus_remote_write:
    endpoint: "http://10.0.0.1/api/v1/write"
phases:
  - name: "p1"
    executor: "constant-arrival-rate"
    rate: 1
    duration: "100ms"
scenarios:
  - name: "s1"
    steps:
      - get: "/"
"#,
    );
    let r_priv = run_cli_async(
        vec![
            "run".into(),
            "--dry-run".into(),
            priv_rw_spec.to_str().unwrap().into(),
        ],
        vec![],
        None,
    )
    .await;
    assert_eq!(r_priv.code, Some(3), "stderr={}", r_priv.stderr);

    // 2. Conversely, operator-allowed loopback collector is NOT blocked just because spec.safety.allow_hosts only names target host.
    let (http_addr, _http_cap, http_srv) =
        spawn_mock_http_router(|_req| MockHttpReply::text(200, "ok")).await;
    let (otlp_addr, otlp_reqs, otlp_stop, otlp_srv) =
        spawn_mock_telemetry_collector(TelemetryMockResponse::default()).await;

    let policy_path = tmp.write_file(
        "op_policy.yaml",
        r#"
cidrs:
  allow_loopback: true
allow_hosts: ["127.0.0.1"]
"#,
    );
    let allowed_spec = tmp.write_file(
        "allowed_otlp.yaml",
        format!(
            r#"
version: "1"
kind: "http"
target: "http://{http_addr}"
safety:
  allow_hosts: ["127.0.0.1"]
telemetry:
  otlp:
    endpoint: "http://{otlp_addr}/v1/metrics"
    interval: "50ms"
phases:
  - name: "p1"
    executor: "constant-arrival-rate"
    rate: 4
    duration: "200ms"
scenarios:
  - name: "s1"
    steps:
      - get: "/"
"#
        ),
    );
    let r_ok = run_cli_async(
        vec![
            "run".into(),
            "--policy".into(),
            policy_path.to_str().unwrap().into(),
            allowed_spec.to_str().unwrap().into(),
        ],
        vec![],
        None,
    )
    .await;
    assert_eq!(r_ok.code, Some(0), "stderr={}", r_ok.stderr);
    assert!(!otlp_reqs.lock().await.is_empty());

    let _ = otlp_stop.send(true);
    let _ = otlp_srv.await;
    http_srv.abort();
}

#[cfg(feature = "telemetry")]
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn t2_a7_04_redactor_scrubs_otlp_key_and_bounded_error_body() {
    let tmp = TempDir::new("t2_a7_04");
    let (http_addr, _http_cap, http_srv) =
        spawn_mock_http_router(|_req| MockHttpReply::text(200, "ok")).await;

    // Mock OTLP collector returns HTTP 500 echoing secrets + >64KB oversized error body
    let mut big_body = String::from("Bearer prom_secret_999 otlp_api_key_888 ");
    big_body.push_str(&"X".repeat(96 * 1024));
    let (otlp_addr, otlp_reqs, otlp_stop, otlp_srv) =
        spawn_mock_telemetry_collector(TelemetryMockResponse {
            status: http::StatusCode::INTERNAL_SERVER_ERROR,
            body: bytes::Bytes::from(big_body),
            delay: std::time::Duration::ZERO,
        })
        .await;

    let report_path = tmp.path().join("redacted_telem.json");
    let spec_path = tmp.write_file(
        "otlp_500.yaml",
        format!(
            r#"
version: "1"
kind: "http"
target: "http://{http_addr}"
telemetry:
  otlp:
    endpoint: "http://{otlp_addr}/v1/metrics"
    interval: "50ms"
    headers:
      x-otlp-key: "${{OTLP_API_KEY}}"
      authorization: "Bearer prom_secret_999"
phases:
  - name: "p1"
    executor: "constant-arrival-rate"
    rate: 4
    duration: "200ms"
scenarios:
  - name: "s1"
    steps:
      - get: "/"
"#
        ),
    );

    let res = run_cli_async(
        vec![
            "run".into(),
            "--allow-loopback".into(),
            "--output-json".into(),
            report_path.to_str().unwrap().into(),
            spec_path.to_str().unwrap().into(),
        ],
        vec![("OTLP_API_KEY".into(), "otlp_api_key_888".into())],
        None,
    )
    .await;

    // Telemetry export failure is non-fatal to the load run itself
    assert_eq!(res.code, Some(0), "stderr={}", res.stderr);
    assert!(
        !otlp_reqs.lock().await.is_empty(),
        "expected OTLP collector to receive at least one export request; stderr={}",
        res.stderr
    );
    assert!(
        res.stderr.contains("[REDACTED]"),
        "expected [REDACTED] in OTLP 500 error stderr; stderr={}",
        res.stderr
    );
    assert!(
        res.stderr.contains("500"),
        "expected HTTP 500 status in OTLP error stderr; stderr={}",
        res.stderr
    );
    let report_text = std::fs::read_to_string(&report_path).unwrap();
    for secret in ["prom_secret_999", "otlp_api_key_888"] {
        assert!(
            !res.stderr.contains(secret)
                && !res.stdout.contains(secret)
                && !report_text.contains(secret),
            "secret `{secret}` leaked! stderr={}",
            res.stderr
        );
    }
    // Bounded stderr/logs even with 96KB response body
    assert!(
        res.stderr.len() < 32 * 1024,
        "expected bounded collector error body, got {} bytes",
        res.stderr.len()
    );

    let _ = otlp_stop.send(true);
    let _ = otlp_srv.await;
    http_srv.abort();
}

#[cfg(feature = "telemetry")]
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn t2_a7_05_slow_collector_never_aborts_load_test() {
    let tmp = TempDir::new("t2_a7_05");
    let (http_addr, http_cap, http_srv) =
        spawn_mock_http_router(|_req| MockHttpReply::text(200, "ok")).await;
    let (otlp_addr, _otlp_reqs, otlp_stop, otlp_srv) =
        spawn_mock_telemetry_collector(TelemetryMockResponse {
            status: http::StatusCode::OK,
            body: bytes::Bytes::new(),
            delay: std::time::Duration::from_secs(2),
        })
        .await;

    let spec_path = tmp.write_file(
        "slow_otlp.yaml",
        format!(
            r#"
version: "1"
kind: "http"
target: "http://{http_addr}"
telemetry:
  otlp:
    endpoint: "http://{otlp_addr}/v1/metrics"
    interval: "50ms"
    timeout: "100ms"
phases:
  - name: "p1"
    executor: "constant-arrival-rate"
    rate: 10
    duration: "300ms"
scenarios:
  - name: "s1"
    steps:
      - get: "/"
"#
        ),
    );

    let res = tokio::time::timeout(
        std::time::Duration::from_secs(10),
        run_cli_async(
            vec![
                "run".into(),
                "--allow-loopback".into(),
                spec_path.to_str().unwrap().into(),
            ],
            vec![],
            None,
        ),
    )
    .await
    .expect("load test finished cleanly despite slow collector");

    assert_eq!(res.code, Some(0), "stderr={}", res.stderr);
    assert!(!http_cap.lock().await.is_empty());

    let _ = otlp_stop.send(true);
    let _ = otlp_srv.await;
    http_srv.abort();
}

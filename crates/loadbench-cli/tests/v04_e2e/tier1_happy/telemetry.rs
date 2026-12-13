use super::super::harness::*;

// ============================================================================
// Tier 1 — Area 7: Telemetry Export & `/metrics` Auth (5 tests)
// ============================================================================

#[cfg(feature = "telemetry")]
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn t1_a7_01_loopback_metrics_exposition_without_auth() {
    let (target_addr, _cap, target_srv) =
        spawn_mock_http_router(|_| MockHttpReply::text(200, "ok")).await;
    let metrics_port = reserve_ephemeral_port();
    let metrics_addr: std::net::SocketAddr = format!("127.0.0.1:{metrics_port}").parse().unwrap();

    let tmp = TempDir::new("t1_a7_01");
    let spec_path = tmp.write_file(
        "metrics_noauth.yaml",
        format!(
            r#"
version: "1"
kind: "http"
target: "http://{target_addr}"
telemetry:
  region: "us-west-2"
  metrics_server:
    bind: "{metrics_addr}"
phases:
  - name: "p1"
    executor: "constant-arrival-rate"
    rate: 20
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

    let mut scraped_body = String::new();
    let mut scraped_ct = String::new();
    let poll_deadline = tokio::time::Instant::now() + std::time::Duration::from_secs(10);
    while tokio::time::Instant::now() < poll_deadline {
        tokio::select! {
            biased;
            res = &mut child_fut => {
                panic!("loadbench exited before mid-run scrape: code={:?} stderr={}", res.code, res.stderr);
            }
            _ = tokio::time::sleep(std::time::Duration::from_millis(40)) => {}
        }
        if let Ok(Ok((st, hdrs, body))) = tokio::time::timeout(
            std::time::Duration::from_millis(250),
            try_send_raw_http_request(metrics_addr, "GET", "/metrics", &[], &[]),
        )
        .await
            && st == 200
            && body.contains("loadbench_http_requests_total")
        {
            scraped_ct = hdrs.get("content-type").cloned().unwrap_or_default();
            scraped_body = body;
            break;
        }
    }

    assert!(
        scraped_ct.contains("text/plain; version=0.0.4"),
        "unexpected content-type: {scraped_ct}"
    );
    assert!(scraped_body.contains("region=\"us-west-2\""));
    assert!(scraped_body.contains("loadbench_http_requests_total"));

    let res = child_fut.await;
    assert_eq!(res.code, Some(0), "stderr={}", res.stderr);
    target_srv.abort();
}

#[cfg(feature = "telemetry")]
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn t1_a7_02_metrics_bearer_token_auth_constant_time() {
    let (target_addr, _cap, target_srv) =
        spawn_mock_http_router(|_| MockHttpReply::text(200, "ok")).await;
    let metrics_port = reserve_ephemeral_port();
    let metrics_addr: std::net::SocketAddr = format!("127.0.0.1:{metrics_port}").parse().unwrap();

    let tmp = TempDir::new("t1_a7_02");
    let spec_path = tmp.write_file(
        "metrics_auth.yaml",
        format!(
            r#"
version: "1"
kind: "http"
target: "http://{target_addr}"
telemetry:
  region: "us-east-1"
  metrics_server:
    bind: "{metrics_addr}"
    auth_token: "${{M_TOK}}"
phases:
  - name: "p1"
    executor: "constant-arrival-rate"
    rate: 15
    duration: "1000ms"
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
        vec![("M_TOK".into(), "prom-secret-token-42".into())],
        None,
    );
    tokio::pin!(child_fut);

    let mut got_200 = false;
    let poll_deadline = tokio::time::Instant::now() + std::time::Duration::from_secs(10);
    while tokio::time::Instant::now() < poll_deadline {
        tokio::select! {
            biased;
            res = &mut child_fut => {
                panic!("loadbench exited early: code={:?} stderr={}", res.code, res.stderr);
            }
            _ = tokio::time::sleep(std::time::Duration::from_millis(40)) => {}
        }
        if let Ok(Ok((st, _hdrs, body))) = tokio::time::timeout(
            std::time::Duration::from_millis(250),
            try_send_raw_http_request(
                metrics_addr,
                "GET",
                "/metrics",
                &[("Authorization", "Bearer prom-secret-token-42")],
                &[],
            ),
        )
        .await
            && st == 200
            && body.contains("loadbench_generator_active_vus")
        {
            got_200 = true;
            break;
        }
    }
    assert!(got_200, "expected 200 OK with valid Bearer token");
    let res = child_fut.await;
    assert_eq!(res.code, Some(0), "stderr={}", res.stderr);
    target_srv.abort();
}

#[cfg(feature = "telemetry")]
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn t1_a7_03_non_loopback_metrics_with_allow_non_loopback_metrics_flag() {
    let (target_addr, _cap, target_srv) =
        spawn_mock_http_router(|_| MockHttpReply::text(200, "ok")).await;
    let metrics_port = reserve_ephemeral_port();
    let probe_addr: std::net::SocketAddr = format!("127.0.0.1:{metrics_port}").parse().unwrap();

    let tmp = TempDir::new("t1_a7_03");
    let spec_path = tmp.write_file(
        "metrics_nonloopback.yaml",
        format!(
            r#"
version: "1"
kind: "http"
target: "http://{target_addr}"
telemetry:
  metrics_server:
    bind: "0.0.0.0:{metrics_port}"
phases:
  - name: "p1"
    executor: "constant-arrival-rate"
    rate: 10
    duration: "1000ms"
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
            "--allow-non-loopback-metrics".into(),
            spec_path.to_string_lossy().into(),
        ],
        vec![],
        None,
    );
    tokio::pin!(child_fut);

    let mut reachable = false;
    let poll_deadline = tokio::time::Instant::now() + std::time::Duration::from_secs(10);
    while tokio::time::Instant::now() < poll_deadline {
        tokio::select! {
            biased;
            res = &mut child_fut => {
                panic!("loadbench exited early: code={:?} stderr={}", res.code, res.stderr);
            }
            _ = tokio::time::sleep(std::time::Duration::from_millis(30)) => {}
        }
        if let Ok(Ok((st, _, _))) = tokio::time::timeout(
            std::time::Duration::from_millis(250),
            try_send_raw_http_request(probe_addr, "GET", "/metrics", &[], &[]),
        )
        .await
            && st == 200
        {
            reachable = true;
            break;
        }
    }
    assert!(
        reachable,
        "expected 0.0.0.0 metrics server reachable on loopback"
    );
    let res = child_fut.await;
    assert_eq!(res.code, Some(0), "stderr={}", res.stderr);
    target_srv.abort();
}

#[cfg(feature = "telemetry")]
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn t1_a7_04_prometheus_remote_write_snappy_push_and_shutdown_flush() {
    let (target_addr, _cap, target_srv) =
        spawn_mock_http_router(|_| MockHttpReply::text(200, "ok")).await;
    let (rw_addr, rw_reqs, rw_stop, rw_srv) =
        spawn_mock_telemetry_collector(TelemetryMockResponse::default()).await;

    let tmp = TempDir::new("t1_a7_04");
    let spec_path = tmp.write_file(
        "rw.yaml",
        format!(
            r#"
version: "1"
kind: "http"
target: "http://{target_addr}"
telemetry:
  region: "ap-south-1"
  prometheus_remote_write:
    endpoint: "http://{rw_addr}/api/v1/write"
    interval: "100ms"
    timeout: "2s"
phases:
  - name: "p1"
    executor: "constant-arrival-rate"
    rate: 20
    duration: "500ms"
scenarios:
  - name: "s1"
    steps:
      - name: "hit"
        get: "/ok"
"#
        ),
    );

    let out = run_cli_async(
        vec![
            "run".into(),
            "--allow-loopback".into(),
            spec_path.to_string_lossy().into(),
        ],
        vec![],
        None,
    )
    .await;
    assert_eq!(out.code, Some(0), "stderr={}", out.stderr);

    let captured = rw_reqs.lock().await;
    assert!(
        captured.len() >= 2,
        "expected periodic + final flush, got {}",
        captured.len()
    );
    let (hdrs, body) = captured.last().unwrap();
    assert_eq!(hdrs.get(http::header::CONTENT_ENCODING).unwrap(), "snappy");
    assert_eq!(
        hdrs.get("x-prometheus-remote-write-version").unwrap(),
        "0.1.0"
    );

    let decompressed = snap::raw::Decoder::new().decompress_vec(body).unwrap();
    let decoded = <loadbench_core::telemetry::prom_proto::WriteRequest as prost::Message>::decode(
        decompressed.as_slice(),
    )
    .unwrap();
    assert!(!decoded.timeseries.is_empty());
    for ts in &decoded.timeseries {
        let names: Vec<&str> = ts.labels.iter().map(|l| l.name.as_str()).collect();
        let mut sorted = names.clone();
        sorted.sort_unstable();
        assert_eq!(names, sorted, "Remote Write labels must be sorted");
    }
    let reqs_ts = decoded
        .timeseries
        .iter()
        .find(|ts| {
            ts.labels
                .iter()
                .any(|l| l.name == "__name__" && l.value == "loadbench_http_requests_total")
        })
        .expect("requests_total series");
    assert!(reqs_ts.samples[0].value > 0.0);

    let _ = rw_stop.send(true);
    let _ = rw_srv.await;
    target_srv.abort();
}

#[cfg(feature = "telemetry")]
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn t1_a7_05_otlp_protobuf_push_with_x_otlp_key() {
    let (target_addr, _cap, target_srv) =
        spawn_mock_http_router(|_| MockHttpReply::text(200, "ok")).await;
    let (otlp_addr, otlp_reqs, otlp_stop, otlp_srv) =
        spawn_mock_telemetry_collector(TelemetryMockResponse::default()).await;

    let tmp = TempDir::new("t1_a7_05");
    let spec_path = tmp.write_file(
        "otlp.yaml",
        format!(
            r#"
version: "1"
kind: "http"
target: "http://{target_addr}"
telemetry:
  region: "eu-central-1"
  otlp:
    endpoint: "http://{otlp_addr}/v1/metrics"
    headers:
      x-otlp-key: "${{OTLP_KEY}}"
    interval: "100ms"
    timeout: "2s"
phases:
  - name: "p1"
    executor: "constant-arrival-rate"
    rate: 15
    duration: "350ms"
scenarios:
  - name: "s1"
    steps:
      - name: "hit"
        get: "/ok"
"#
        ),
    );

    let out = run_cli_async(
        vec![
            "run".into(),
            "--allow-loopback".into(),
            spec_path.to_string_lossy().into(),
        ],
        vec![("OTLP_KEY".into(), "otlp-secret-key-999".into())],
        None,
    )
    .await;
    assert_eq!(out.code, Some(0), "stderr={}", out.stderr);

    let captured = otlp_reqs.lock().await;
    assert!(!captured.is_empty());
    let (hdrs, body) = captured.last().unwrap();
    assert_eq!(
        hdrs.get(http::header::CONTENT_TYPE).unwrap(),
        "application/x-protobuf"
    );
    assert_eq!(hdrs.get("x-otlp-key").unwrap(), "otlp-secret-key-999");

    let decoded =
        <loadbench_core::telemetry::otlp_proto::ExportMetricsServiceRequest as prost::Message>::decode(
            body.as_ref(),
        )
        .unwrap();
    let res_attrs = &decoded.resource_metrics[0]
        .resource
        .as_ref()
        .unwrap()
        .attributes;
    let has_svc = res_attrs
        .iter()
        .any(|kv| kv.key == "service.name" && format!("{:?}", kv.value).contains("loadbench"));
    let has_reg = res_attrs
        .iter()
        .any(|kv| kv.key == "cloud.region" && format!("{:?}", kv.value).contains("eu-central-1"));
    assert!(has_svc && has_reg, "attrs={res_attrs:?}");

    let _ = otlp_stop.send(true);
    let _ = otlp_srv.await;
    target_srv.abort();
}

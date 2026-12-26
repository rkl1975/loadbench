//! Coordinator merged telemetry export and cross-worker redacted error-tail streaming tests.

use std::sync::Arc;
use std::time::Duration;

use loadbench_cluster::EndpointSecurityConfig;
use loadbench_cluster::grpc::{
    CoordinatorState, connect_coordinator_client, spawn_coordinator_server,
};
use tokio::sync::watch;

#[cfg(feature = "telemetry")]
mod telemetry_cluster_tests {
    use super::*;
    use loadbench_cluster::data_sync::prepare_worker_spec;
    use loadbench_cluster::grpc::{
        CompiledCoordinatorTelemetry, CoordinatorTelemetryConfig, WorkerRuntimeState,
        run_worker_session,
    };
    use loadbench_cluster::pb::StartRunCommand;
    use loadbench_cluster::{ClusterError, WorkerPolicyCeiling};
    use loadbench_core::config::{EnvOptions, ProcessEnv, validate_str_with_env};
    use loadbench_core::metrics::StatusClass;
    use loadbench_core::safety::{OperatorCliOverrides, OperatorPolicy, Redactor};
    use loadbench_core::transport::{DnsMode, DnsResolver, TlsOptions};
    use std::sync::atomic::{AtomicUsize, Ordering};
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::TcpListener;

    #[tokio::test]
    async fn coordinator_merged_telemetry_single_export_zero_duplicate_writes_and_final_flush() {
        // 1. Target HTTP server
        let target_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let target_addr = target_listener.local_addr().unwrap();
        tokio::spawn(async move {
            loop {
                let Ok((mut stream, _)) = target_listener.accept().await else {
                    break;
                };
                tokio::spawn(async move {
                    let mut buf = [0u8; 2048];
                    let _ = stream.read(&mut buf).await;
                    let _ = stream
                        .write_all(
                            b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok",
                        )
                        .await;
                });
            }
        });

        // 2. Mock telemetry collector recording Remote Write & OTLP POST requests
        let collector_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let collector_addr = collector_listener.local_addr().unwrap();
        let rw_posts = Arc::new(AtomicUsize::new(0));
        let otlp_posts = Arc::new(AtomicUsize::new(0));
        let rw_posts_c = Arc::clone(&rw_posts);
        let otlp_posts_c = Arc::clone(&otlp_posts);
        tokio::spawn(async move {
            loop {
                let Ok((mut stream, _)) = collector_listener.accept().await else {
                    break;
                };
                let rw_c = Arc::clone(&rw_posts_c);
                let otlp_c = Arc::clone(&otlp_posts_c);
                tokio::spawn(async move {
                    let mut buf = vec![0u8; 65536];
                    let n = stream.read(&mut buf).await.unwrap_or(0);
                    let req = String::from_utf8_lossy(&buf[..n]);
                    if req.starts_with("POST /api/v1/write") {
                        rw_c.fetch_add(1, Ordering::SeqCst);
                    } else if req.starts_with("POST /v1/metrics") {
                        otlp_c.fetch_add(1, Ordering::SeqCst);
                    }
                    let _ = stream
                        .write_all(
                            b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
                        )
                        .await;
                });
            }
        });

        let yaml = format!(
            r#"
version: "1"
kind: "http"
target: "http://{target_addr}"
telemetry:
  region: "us-west-2"
  prometheus_remote_write:
    endpoint: "http://{collector_addr}/api/v1/write"
    interval: "150ms"
    timeout: "2s"
    headers:
      Authorization: "Bearer prom-coord-secret"
  otlp:
    endpoint: "http://{collector_addr}/v1/metrics"
    interval: "150ms"
    timeout: "2s"
    headers:
      x-otlp-key: "otlp-coord-secret"
  metrics_server:
    bind: "127.0.0.1:0"
    auth_token: "scrape-secret-tok"
phases:
  - name: "p1"
    executor: "constant-vus"
    vus: 2
    duration: "400ms"
scenarios:
  - name: "checkout"
    steps:
      - name: "ping"
        get: "/ping"
        checks:
          - status: 200
"#
        );
        let spec = validate_str_with_env(
            &yaml,
            &ProcessEnv,
            EnvOptions {
                allow_unresolved_env: false,
            },
        )
        .unwrap()
        .spec
        .unwrap();

        let dns = Arc::new(DnsResolver::new(DnsMode::Cache).unwrap());
        let tel_cfg = spec.telemetry.clone().unwrap();

        // SSRF check: default OperatorPolicy (allow_loopback = false) must reject loopback collector!
        let blocked_res = CompiledCoordinatorTelemetry::compile(CoordinatorTelemetryConfig {
            telemetry: tel_cfg.clone(),
            operator_policy: OperatorPolicy::default(),
            allow_non_loopback_metrics: false,
            redactor: Redactor::new(),
            dns: Arc::clone(&dns),
            tls: TlsOptions::default(),
        });
        assert!(matches!(blocked_res, Err(ClusterError::Telemetry(_))));

        // Permitted loopback OperatorPolicy compiles cleanly.
        let op_policy = OperatorPolicy::from_cli(&OperatorCliOverrides {
            allow_loopback: Some(true),
            ..Default::default()
        });
        let compiled_tel = CompiledCoordinatorTelemetry::compile(CoordinatorTelemetryConfig {
            telemetry: tel_cfg,
            operator_policy: op_policy,
            allow_non_loopback_metrics: false,
            redactor: Redactor::new(),
            dns,
            tls: TlsOptions::default(),
        })
        .unwrap();

        // Prepare sanitized worker spec: telemetry and collector secrets are stripped!
        let worker_spec = prepare_worker_spec(&spec).unwrap();
        assert!(worker_spec.telemetry.is_none());
        let spec_yaml = serde_json::to_string(&worker_spec).unwrap();
        assert!(!spec_yaml.contains("prom-coord-secret"));
        assert!(!spec_yaml.contains("otlp-coord-secret"));

        let coord_state = Arc::new(CoordinatorState::new(
            "run-coord-tel",
            Duration::from_millis(100),
            None,
        ));
        let tel_handle = compiled_tel.start(Arc::clone(&coord_state)).await.unwrap();
        let metrics_addr = coord_state.metrics_server_addr().expect("/metrics bound");

        let (coord_tx, coord_rx) = watch::channel(false);
        let (coord_addr, coord_handle) = spawn_coordinator_server(
            "127.0.0.1:0".parse().unwrap(),
            Arc::clone(&coord_state),
            None,
            coord_rx,
        )
        .await
        .unwrap();

        let sec = EndpointSecurityConfig {
            endpoint: format!("http://{coord_addr}"),
            token: None,
            allow_insecure_http: true,
            ca_cert_pem: None,
            client_cert_pem: None,
            client_key_pem: None,
            ca_pin_sha256: None,
        };
        let ceiling = WorkerPolicyCeiling::from_file_and_overrides(
            None,
            &OperatorCliOverrides {
                allow_loopback: Some(true),
                ..Default::default()
            },
        )
        .unwrap();

        let mut handles = Vec::new();
        for id in ["w1", "w2"] {
            let s = sec.clone();
            let c = ceiling.clone();
            let st = Arc::new(WorkerRuntimeState::new(id));
            let (_tx, rx) = watch::channel(false);
            handles.push(tokio::spawn(async move {
                run_worker_session(&s, id.to_string(), c, st, rx).await
            }));
        }

        tokio::time::timeout(Duration::from_secs(3), async {
            while coord_state.connected_control_count().await < 2 {
                tokio::time::sleep(Duration::from_millis(15)).await;
            }
        })
        .await
        .unwrap();

        coord_state
            .check_worker_feature_parity(&spec)
            .await
            .unwrap();

        coord_state
            .broadcast_start_run_scheduled(StartRunCommand {
                run_id: "run-coord-tel".to_string(),
                target_url: spec.target.clone(),
                rate_per_sec: 0,
                vus: 2,
                max_in_flight: 2,
                max_rps: 0,
                duration_ms: 400,
                start_at_unix_ms: 0,
                global_vu_offset: 0,
                spec_yaml,
                proto_bundle: None,
                connections: None,
                max_estimated_cost_nano_usd: None,
                llm_operator_managed: false,
                llm_operator_pricing: Vec::new(),
                feeder_shards: Vec::new(),
                feeder_secrets: Vec::new(),
                phase_allocations: Vec::new(),
                feeder_bundles: Vec::new(),
                ..StartRunCommand::default()
            })
            .await;

        tokio::time::timeout(Duration::from_secs(5), async {
            while !coord_state.all_workers_finished().await {
                tokio::time::sleep(Duration::from_millis(20)).await;
            }
        })
        .await
        .unwrap();

        // Wait briefly for /metrics 100ms refresh tick and scrape with & without auth.
        tokio::time::sleep(Duration::from_millis(150)).await;
        {
            let mut s = tokio::net::TcpStream::connect(metrics_addr).await.unwrap();
            s.write_all(b"GET /metrics HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n")
                .await
                .unwrap();
            let mut resp = String::new();
            s.read_to_string(&mut resp).await.unwrap();
            assert!(resp.starts_with("HTTP/1.1 401"));
        }
        {
            let mut s = tokio::net::TcpStream::connect(metrics_addr).await.unwrap();
            s.write_all(b"GET /metrics HTTP/1.1\r\nHost: localhost\r\nAuthorization: Bearer scrape-secret-tok\r\nConnection: close\r\n\r\n")
                .await
                .unwrap();
            let mut resp = String::new();
            s.read_to_string(&mut resp).await.unwrap();
            assert!(resp.starts_with("HTTP/1.1 200"));
            assert!(resp.contains("loadbench_http_requests_total{scenario=\"checkout\",step=\"ping\",status_class=\"2xx\",region=\"us-west-2\"}"));
        }

        let rw_before_finish = rw_posts.load(Ordering::SeqCst);
        let otlp_before_finish = otlp_posts.load(Ordering::SeqCst);

        // Final graceful_stop flush must emit exactly 1 final export per configured sink.
        tel_handle
            .finish(&coord_state, Duration::from_secs(2))
            .await;

        assert_eq!(rw_posts.load(Ordering::SeqCst), rw_before_finish + 1);
        assert_eq!(otlp_posts.load(Ordering::SeqCst), otlp_before_finish + 1);
        assert_eq!(coord_state.telemetry_export_errors_total(), 0);

        let snap = coord_state.build_telemetry_snapshot("us-west-2").await;
        assert_eq!(snap.series.len(), 1);
        assert_eq!(snap.series[0].scenario, "checkout");
        assert_eq!(snap.series[0].step, "ping");
        assert_eq!(snap.series[0].status_class, StatusClass::Success2xx);
        assert_eq!(snap.series[0].requests_total, coord_state.total_http_reqs());
        assert!(snap.series[0].requests_total >= 2);

        let _ = coord_state.broadcast_stop("run-coord-tel", "done").await;
        for h in handles {
            let _ = tokio::time::timeout(Duration::from_secs(2), h).await;
        }
        let _ = coord_tx.send(true);
        let _ = coord_handle.await;
    }
}

#[tokio::test]
async fn cross_worker_redacted_error_tails_stream_into_live_event_and_snapshot() {
    use loadbench_cluster::observe::live_event_to_snapshot;
    use loadbench_cluster::pb::{
        ErrorTailEntry as PbErrorTailEntry, MetricsDeltaMsg, RegisterWorkerRequest,
    };

    let coord_state = Arc::new(CoordinatorState::new(
        "run-err-tail",
        Duration::from_millis(100),
        None,
    ));
    coord_state
        .set_env_taint_secrets(vec!["cluster_super_secret_token_42".to_string()])
        .await;

    let (coord_tx, coord_rx) = watch::channel(false);
    let (addr, coord_handle) = spawn_coordinator_server(
        "127.0.0.1:0".parse().unwrap(),
        Arc::clone(&coord_state),
        None,
        coord_rx,
    )
    .await
    .unwrap();

    let sec = EndpointSecurityConfig {
        endpoint: format!("http://{addr}"),
        token: None,
        allow_insecure_http: true,
        ca_cert_pem: None,
        client_cert_pem: None,
        client_key_pem: None,
        ca_pin_sha256: None,
    };
    let (mut c1, _) = connect_coordinator_client(&sec).await.unwrap();
    let (mut c2, _) = connect_coordinator_client(&sec).await.unwrap();
    for (c, id) in [(&mut c1, "w-tail-1"), (&mut c2, "w-tail-2")] {
        assert!(
            c.register_worker(RegisterWorkerRequest {
                worker_id: id.to_string(),
                join_token: String::new(),
                max_rps_cap: 0,
                max_in_flight_cap: 0,
                client_time_unix_ms: 1,
                features: None,
            })
            .await
            .unwrap()
            .into_inner()
            .accepted
        );
    }

    let delta_1 = MetricsDeltaMsg {
        worker_id: "w-tail-1".to_string(),
        run_id: "run-err-tail".to_string(),
        bucket_seq: 1,
        elapsed_ms: 100,
        http_reqs: 1,
        http_req_failed: 1,
        recent_errors: vec![PbErrorTailEntry {
            timestamp_unix_ms: 1_001,
            scenario: "checkout".to_string(),
            step: "pay?token=cluster_super_secret_token_42".to_string(),
            status: Some(502),
            error: "gateway rejected cluster_super_secret_token_42".to_string(),
            worker_id: String::new(),
        }],
        ..Default::default()
    };
    let delta_2 = MetricsDeltaMsg {
        worker_id: "w-tail-2".to_string(),
        run_id: "run-err-tail".to_string(),
        bucket_seq: 1,
        elapsed_ms: 120,
        http_reqs: 1,
        http_req_failed: 1,
        recent_errors: vec![PbErrorTailEntry {
            timestamp_unix_ms: 1_002,
            scenario: "browse".to_string(),
            step: "list".to_string(),
            status: Some(503),
            error: "upstream busy".to_string(),
            worker_id: "w-tail-2".to_string(),
        }],
        ..Default::default()
    };

    c1.stream_metrics(tokio_stream::iter(vec![delta_1]))
        .await
        .unwrap();
    c2.stream_metrics(tokio_stream::iter(vec![delta_2]))
        .await
        .unwrap();

    let ev = coord_state.live_event().await;
    assert_eq!(ev.recent_errors.len(), 2);
    assert_eq!(ev.recent_errors[0].worker_id, "w-tail-1");
    assert!(
        !ev.recent_errors[0]
            .step
            .contains("cluster_super_secret_token_42")
    );
    assert!(ev.recent_errors[0].step.contains("[REDACTED]"));
    assert!(
        !ev.recent_errors[0]
            .error
            .contains("cluster_super_secret_token_42")
    );
    assert!(ev.recent_errors[0].error.contains("[REDACTED]"));
    assert_eq!(ev.recent_errors[1].worker_id, "w-tail-2");
    assert_eq!(ev.recent_errors[1].error, "upstream busy");

    let snap = live_event_to_snapshot(&ev);
    assert_eq!(snap.recent_errors.len(), 2);
    assert_eq!(snap.recent_errors[0].status, Some(502));
    assert!(snap.recent_errors[0].error.contains("[REDACTED]"));
    assert!(
        !snap.recent_errors[0]
            .error
            .contains("cluster_super_secret_token_42")
    );
    assert_eq!(snap.recent_errors[1].status, Some(503));
    assert_eq!(snap.recent_errors[1].error, "upstream busy");

    drop((c1, c2));
    let _ = coord_tx.send(true);
    let _ = coord_handle.await;
}

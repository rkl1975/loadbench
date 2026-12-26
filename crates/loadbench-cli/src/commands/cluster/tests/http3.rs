use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;

use tokio::sync::watch;

#[test]
fn cli_distributed_http3_merges_step_and_quic_handshake_series() {
    use std::net::{IpAddr, Ipv4Addr};
    use std::sync::atomic::{AtomicUsize, Ordering};

    use crate::commands::common::load_tls_ca_pem;
    use bytes::Bytes;
    use http::{Response, StatusCode};
    use loadbench_cluster::data_sync::prepare_worker_spec;
    use loadbench_cluster::grpc::{
        ConnectRetryConfig, CoordinatorState, WorkerRuntimeState, WorkerSessionOptions,
        run_worker_session_with_options, spawn_coordinator_server,
    };
    use loadbench_cluster::pb::StartRunCommand;
    use loadbench_cluster::{EndpointSecurityConfig, WorkerPolicyCeiling};
    use loadbench_core::config::{EnvOptions, ProcessEnv, validate_str_with_env};
    use loadbench_core::metrics::{MetricKey, StatusClass};
    use loadbench_core::safety::OperatorCliOverrides;
    use loadbench_core::transport::install_rustls_ring_provider;
    use quinn::crypto::rustls::QuicServerConfig;
    use rustls::pki_types::pem::PemObject;
    use rustls::pki_types::{CertificateDer, PrivateKeyDer};

    let rt = tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()
        .unwrap();

    rt.block_on(async move {
        install_rustls_ring_provider();
        let cert = rcgen::generate_simple_self_signed(vec![
            "127.0.0.1".to_owned(),
            "localhost".to_owned(),
        ])
        .expect("generate self-signed h3 cert");
        let cert_pem = cert.cert.pem();
        let key_pem = cert.signing_key.serialize_pem();
        let certs: Vec<CertificateDer<'static>> =
            CertificateDer::pem_slice_iter(cert_pem.as_bytes())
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
        let server_endpoint =
            quinn::Endpoint::server(server_cfg, bind_addr).expect("bind h3 server");
        let h3_addr = server_endpoint.local_addr().expect("local addr");
        let h3_hits = Arc::new(AtomicUsize::new(0));
        let h3_hits_srv = Arc::clone(&h3_hits);
        let server_handle = tokio::spawn(async move {
            while let Some(incoming) = server_endpoint.accept().await {
                let hits = Arc::clone(&h3_hits_srv);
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
                        let Ok((_req, mut stream)) = resolver.resolve_request().await else {
                            break;
                        };
                        hits.fetch_add(1, Ordering::SeqCst);
                        let resp = Response::builder()
                            .status(StatusCode::OK)
                            .header("content-type", "application/json")
                            .body(())
                            .unwrap();
                        if stream.send_response(resp).await.is_err() {
                            break;
                        }
                        if stream
                            .send_data(Bytes::from_static(br#"{"ok":true}"#))
                            .await
                            .is_err()
                        {
                            break;
                        }
                        let _ = stream.finish().await;
                    }
                });
            }
        });

        let dir = std::env::temp_dir().join(format!("lb_cli_h3_cluster_{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let ca_path = dir.join("h3_ca.pem");
        std::fs::write(&ca_path, cert_pem.as_bytes()).unwrap();
        let tls_ca_pem = load_tls_ca_pem(&ca_path).unwrap();

        let yaml = format!(
            r#"
version: "1"
kind: "http3"
target: "https://{h3_addr}"
phases:
  - name: "p1"
    executor: "constant-vus"
    vus: 2
    duration: "350ms"
scenarios:
  - name: "h3_flow"
    steps:
      - name: "ping"
        get: "/ping"
        checks:
          - status: 200
"#
        );
        let spec = validate_str_with_env(&yaml, &ProcessEnv, EnvOptions::default())
            .unwrap()
            .spec
            .unwrap();
        let worker_spec = prepare_worker_spec(&spec).unwrap();
        let spec_yaml = serde_json::to_string(&worker_spec).unwrap();

        let coord_state = Arc::new(CoordinatorState::new(
            "run-cli-h3",
            Duration::from_millis(100),
            None,
        ));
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

        let mut w_handles = Vec::new();
        for id in ["w1", "w2"] {
            let s = sec.clone();
            let c = ceiling.clone();
            let st = Arc::new(WorkerRuntimeState::new(id));
            let (_tx, rx) = watch::channel(false);
            let opts = WorkerSessionOptions {
                tls_ca_pem: Some(tls_ca_pem.clone()),
                metrics_flush_interval: Some(Duration::from_millis(50)),
                ..WorkerSessionOptions::default()
            };
            w_handles.push(tokio::spawn(async move {
                run_worker_session_with_options(
                    &s,
                    id.to_string(),
                    c,
                    st,
                    rx,
                    ConnectRetryConfig::default(),
                    opts,
                )
                .await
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
            .check_and_bind_feature_parity(&spec)
            .await
            .unwrap();

        coord_state
            .broadcast_start_run_scheduled(StartRunCommand {
                run_id: "run-cli-h3".to_string(),
                target_url: spec.target.clone(),
                rate_per_sec: 0,
                vus: 2,
                max_in_flight: 2,
                max_rps: 0,
                max_in_flight_limit: Some(2),
                max_rps_limit: None,
                duration_ms: 350,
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
            })
            .await;

        tokio::time::timeout(Duration::from_secs(5), async {
            while !coord_state.all_workers_finished().await {
                tokio::time::sleep(Duration::from_millis(20)).await;
            }
        })
        .await
        .unwrap();

        assert!(h3_hits.load(Ordering::SeqCst) >= 2);
        assert!(coord_state.total_http_reqs() >= 2);
        assert_eq!(coord_state.total_http_failed(), 0);

        let (step_count, handshake_count) = coord_state
            .with_merger(|merger| {
                let agg = merger.histogram_aggregator();
                let step_len = agg
                    .by_key(&MetricKey {
                        scenario: "h3_flow".to_string(),
                        step: "ping".to_string(),
                        status_class: StatusClass::Success2xx,
                        phase_id: None,
                    })
                    .map_or(0, |h| h.len());
                let hs_len = agg
                    .by_key(&MetricKey {
                        scenario: "h3_flow".to_string(),
                        step: "ping:quic_handshake".to_string(),
                        status_class: StatusClass::Success2xx,
                        phase_id: None,
                    })
                    .map_or(0, |h| h.len());
                (step_len, hs_len)
            })
            .await;
        assert!(
            step_count >= 2,
            "expected >= 2 h3 step samples, got {step_count}"
        );
        assert!(
            handshake_count >= 2,
            "expected >= 2 h3 quic_handshake samples, got {handshake_count}"
        );

        let _ = coord_state.broadcast_stop("run-cli-h3", "done").await;
        for h in w_handles {
            let _ = tokio::time::timeout(Duration::from_secs(2), h).await;
        }
        let _ = coord_tx.send(true);
        let _ = coord_handle.await;
        server_handle.abort();
        let _ = std::fs::remove_dir_all(&dir);
    });
}

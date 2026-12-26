//! Distributed gRPC, WebSocket, and mixed-protocol end-to-end cluster tests.

#[cfg(feature = "protocols")]
use crate::common;

use loadbench_cluster::ClusterError;
use tokio::sync::watch;

#[cfg(feature = "protocols")]
mod protocol_cluster_tests {
    use super::*;
    use loadbench_cluster::data_sync::{
        MAX_FEEDER_CHUNK_BYTES, ProtoBundleData, prepare_worker_spec,
    };
    use loadbench_cluster::grpc::{
        CoordinatorState, WorkerRuntimeState, resolve_spec_proto_bundle, run_worker_session,
        spawn_coordinator_server,
    };
    use loadbench_cluster::pb::StartRunCommand;
    use loadbench_cluster::{EndpointSecurityConfig, WorkerPolicyCeiling};
    use loadbench_core::config::{EnvOptions, ProcessEnv, validate_str_with_env};
    use loadbench_core::metrics::{MetricKey, StatusClass};
    use loadbench_core::safety::{OperatorCliOverrides, SsrfPolicy};
    use loadbench_core::transport::{DnsMode, DnsResolver, TlsOptions, TransportTimeouts};
    use std::sync::Arc;
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::time::Duration;
    use tokio::net::TcpListener;
    use tonic::codegen::{BoxFuture, Service, http};
    use tonic::transport::Server;

    #[derive(Clone, PartialEq, prost::Message)]
    struct EchoMsg {
        #[prost(string, tag = "1")]
        message: String,
    }

    #[derive(Clone)]
    struct EchoSvc {
        calls: Arc<AtomicUsize>,
    }

    impl tonic::server::NamedService for EchoSvc {
        const NAME: &'static str = "test.echo.v1.EchoService";
    }

    impl Service<http::Request<tonic::body::Body>> for EchoSvc {
        type Response = http::Response<tonic::body::Body>;
        type Error = std::convert::Infallible;
        type Future = BoxFuture<Self::Response, Self::Error>;

        fn poll_ready(
            &mut self,
            _cx: &mut std::task::Context<'_>,
        ) -> std::task::Poll<Result<(), Self::Error>> {
            std::task::Poll::Ready(Ok(()))
        }

        fn call(&mut self, req: http::Request<tonic::body::Body>) -> Self::Future {
            let calls = Arc::clone(&self.calls);
            Box::pin(async move {
                if req.uri().path() == "/test.echo.v1.EchoService/Echo" {
                    #[derive(Clone)]
                    struct UnaryImpl(Arc<AtomicUsize>);
                    impl tonic::server::UnaryService<EchoMsg> for UnaryImpl {
                        type Response = EchoMsg;
                        type Future = BoxFuture<tonic::Response<Self::Response>, tonic::Status>;
                        fn call(&mut self, request: tonic::Request<EchoMsg>) -> Self::Future {
                            let cnt = Arc::clone(&self.0);
                            Box::pin(async move {
                                cnt.fetch_add(1, Ordering::SeqCst);
                                let msg = request.into_inner().message;
                                Ok(tonic::Response::new(EchoMsg {
                                    message: format!("echo:{msg}"),
                                }))
                            })
                        }
                    }
                    let codec = tonic_prost::ProstCodec::<EchoMsg, EchoMsg>::default();
                    let mut grpc = tonic::server::Grpc::new(codec);
                    let resp = grpc.unary(UnaryImpl(calls), req).await;
                    Ok(resp)
                } else {
                    let mut resp = http::Response::new(tonic::body::Body::default());
                    resp.headers_mut().insert(
                        tonic::Status::GRPC_STATUS,
                        (tonic::Code::Unimplemented as i32).into(),
                    );
                    Ok(resp)
                }
            })
        }
    }

    async fn spawn_echo_grpc_server() -> (
        std::net::SocketAddr,
        Arc<AtomicUsize>,
        Arc<AtomicUsize>,
        watch::Sender<bool>,
    ) {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let calls = Arc::new(AtomicUsize::new(0));
        let tcp_conns = Arc::new(AtomicUsize::new(0));
        let calls_c = Arc::clone(&calls);
        let conns_c = Arc::clone(&tcp_conns);

        let (tx, mut rx) = watch::channel(false);
        let stream = async_stream_tcp_counter(listener, conns_c);
        tokio::spawn(async move {
            let _ = Server::builder()
                .add_service(EchoSvc { calls: calls_c })
                .serve_with_incoming_shutdown(stream, async move {
                    while !*rx.borrow() {
                        if rx.changed().await.is_err() {
                            break;
                        }
                    }
                })
                .await;
        });
        (addr, calls, tcp_conns, tx)
    }

    fn async_stream_tcp_counter(
        listener: TcpListener,
        counter: Arc<AtomicUsize>,
    ) -> tokio_stream::wrappers::ReceiverStream<Result<tokio::net::TcpStream, std::io::Error>> {
        let (tx, rx) = tokio::sync::mpsc::channel(64);
        tokio::spawn(async move {
            while let Ok((stream, _)) = listener.accept().await {
                counter.fetch_add(1, Ordering::SeqCst);
                if tx.send(Ok(stream)).await.is_err() {
                    break;
                }
            }
        });
        tokio_stream::wrappers::ReceiverStream::new(rx)
    }

    fn write_echo_proto(dir: &std::path::Path) -> std::path::PathBuf {
        let proto_path = dir.join("echo.proto");
        std::fs::write(
            &proto_path,
            r#"syntax = "proto3";
package test.echo.v1;

service EchoService {
  rpc Echo(EchoMsg) returns (EchoMsg);
}

message EchoMsg {
  string message = 1;
}
"#,
        )
        .unwrap();
        proto_path
    }

    #[tokio::test]
    async fn distributed_grpc_proto_bundle_inline_and_streamed_without_worker_proto_fs() {
        let (grpc_addr, calls, _conns, grpc_stop) = spawn_echo_grpc_server().await;

        let proto_dir = common::temp_certs_dir("coord_only_proto");
        let proto_path = write_echo_proto(&proto_dir);

        let yaml = format!(
            r#"
version: "1"
kind: "grpc"
target: "http://{grpc_addr}"
grpc:
  proto_files:
    - "{}"
phases:
  - name: "p1"
    executor: "constant-vus"
    vus: 2
    duration: "350ms"
scenarios:
  - name: "grpc_flow"
    steps:
      - name: "echo"
        grpc:
          method: "test.echo.v1.EchoService/Echo"
          json:
            message: "hello-cluster"
        checks:
          - grpc_status: 0
"#,
            proto_path.display()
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
        let ssrf = SsrfPolicy {
            allow_loopback: Some(Vec::new()),
            ..Default::default()
        };
        let inline_bundle = resolve_spec_proto_bundle(
            &spec,
            ssrf,
            TransportTimeouts::default(),
            dns,
            &TlsOptions::default(),
            50 * 1024 * 1024,
        )
        .await
        .unwrap()
        .expect("proto bundle resolved");

        // Delete the .proto directory completely BEFORE starting workers:
        // proves workers rely strictly on ProtoBundle, never local disk .proto files.
        std::fs::remove_dir_all(&proto_dir).unwrap();

        let worker_spec = prepare_worker_spec(&spec).unwrap();
        let spec_yaml = serde_json::to_string(&worker_spec).unwrap();

        let coord_state = Arc::new(CoordinatorState::new(
            "run-grpc-proto",
            Duration::from_millis(100),
            None,
        ));
        coord_state
            .register_proto_bundle(inline_bundle.clone())
            .await;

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

        // 1. Test inline ProtoBundle (<= 1 MiB) across 2 workers.
        let mut w_handles = Vec::new();
        for id in ["w1", "w2"] {
            let s = sec.clone();
            let c = ceiling.clone();
            let st = Arc::new(WorkerRuntimeState::new(id));
            let (_tx, rx) = watch::channel(false);
            w_handles.push(tokio::spawn(async move {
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

        let pb_inline = inline_bundle.to_proto_bundle();
        assert!(!pb_inline.streamed);

        coord_state
            .broadcast_start_run(StartRunCommand {
                run_id: "run-grpc-proto".to_string(),
                target_url: spec.target.clone(),
                rate_per_sec: 0,
                vus: 2,
                max_in_flight: 2,
                max_rps: 0,
                duration_ms: 350,
                start_at_unix_ms: 0,
                global_vu_offset: 0,
                spec_yaml: spec_yaml.clone(),
                proto_bundle: Some(pb_inline),
                connections: Some(2),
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

        assert!(calls.load(Ordering::SeqCst) >= 2);
        coord_state
            .with_merger(|m| {
                let key = MetricKey {
                    scenario: "grpc_flow".to_string(),
                    step: "echo".to_string(),
                    status_class: StatusClass::Success2xx,
                    phase_id: None,
                };
                assert!(m.histogram_aggregator().by_key(&key).unwrap().len() >= 2);
            })
            .await;

        let _ = coord_state.broadcast_stop("run-grpc-proto", "done").await;
        for h in w_handles {
            let _ = tokio::time::timeout(Duration::from_secs(2), h).await;
        }
        let _ = coord_tx.send(true);
        let _ = coord_handle.await;

        // 2. Test chunked StreamProtoBundle (> 1 MiB) using a valid FileDescriptorSet padded with
        // an additional > 1 MiB FileDescriptorProto so streamed=true is triggered end-to-end.
        #[derive(Clone, PartialEq, prost::Message)]
        struct RawFileDescriptorSet {
            #[prost(bytes = "vec", repeated, tag = "1")]
            file: Vec<Vec<u8>>,
        }
        #[derive(Clone, PartialEq, prost::Message)]
        struct RawFileDescriptorProto {
            #[prost(string, optional, tag = "1")]
            name: Option<String>,
            #[prost(string, optional, tag = "2")]
            package: Option<String>,
            #[prost(message, repeated, tag = "4")]
            message_type: Vec<RawDescriptorProto>,
            #[prost(string, optional, tag = "12")]
            syntax: Option<String>,
        }
        #[derive(Clone, PartialEq, prost::Message)]
        struct RawDescriptorProto {
            #[prost(string, optional, tag = "1")]
            name: Option<String>,
            #[prost(string, repeated, tag = "10")]
            reserved_name: Vec<String>,
        }

        let mut fds =
            <RawFileDescriptorSet as prost::Message>::decode(inline_bundle.chunks[0].as_slice())
                .unwrap();
        let pad_file = RawFileDescriptorProto {
            name: Some("padding_large.proto".to_string()),
            package: Some("test.padding.v1".to_string()),
            syntax: Some("proto3".to_string()),
            message_type: vec![RawDescriptorProto {
                name: Some("PadMsg".to_string()),
                reserved_name: (0..120)
                    .map(|i| format!("pad_{i:03}_{}", "x".repeat(10_000)))
                    .collect(),
            }],
        };
        fds.file.push(prost::Message::encode_to_vec(&pad_file));
        let large_bytes = prost::Message::encode_to_vec(&fds);
        assert!(large_bytes.len() > MAX_FEEDER_CHUNK_BYTES);

        let streamed_bundle =
            ProtoBundleData::from_bytes("grpc-descriptors-large", &large_bytes, 50 * 1024 * 1024)
                .unwrap();
        let pb_streamed = streamed_bundle.to_proto_bundle();
        assert!(pb_streamed.streamed);
        assert!(pb_streamed.descriptor_set_bytes.is_empty());

        let coord2 = Arc::new(CoordinatorState::new(
            "run-grpc-streamed",
            Duration::from_millis(100),
            None,
        ));
        coord2.register_proto_bundle(streamed_bundle).await;
        let (c2_tx, c2_rx) = watch::channel(false);
        let (c2_addr, c2_handle) = spawn_coordinator_server(
            "127.0.0.1:0".parse().unwrap(),
            Arc::clone(&coord2),
            None,
            c2_rx,
        )
        .await
        .unwrap();

        let sec2 = EndpointSecurityConfig {
            endpoint: format!("http://{c2_addr}"),
            ..sec
        };
        let w_st = Arc::new(WorkerRuntimeState::new("w-stream"));
        let w_st_check = Arc::clone(&w_st);
        let (_wt, wr) = watch::channel(false);
        let wh = tokio::spawn(async move {
            run_worker_session(&sec2, "w-stream".to_string(), ceiling, w_st, wr).await
        });
        tokio::time::timeout(Duration::from_secs(3), async {
            while coord2.connected_control_count().await < 1 {
                tokio::time::sleep(Duration::from_millis(15)).await;
            }
        })
        .await
        .unwrap();

        let before_calls = calls.load(Ordering::SeqCst);
        coord2
            .broadcast_start_run(StartRunCommand {
                run_id: "run-grpc-streamed".to_string(),
                target_url: spec.target.clone(),
                rate_per_sec: 0,
                vus: 1,
                max_in_flight: 1,
                max_rps: 0,
                duration_ms: 250,
                start_at_unix_ms: 0,
                global_vu_offset: 0,
                spec_yaml,
                proto_bundle: Some(pb_streamed),
                connections: Some(1),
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
            while !coord2.all_workers_finished().await {
                if let Some(err) = w_st_check.run_error.lock().unwrap().clone() {
                    panic!("streamed worker failed: {err}");
                }
                tokio::time::sleep(Duration::from_millis(20)).await;
            }
        })
        .await
        .unwrap();
        assert!(calls.load(Ordering::SeqCst) > before_calls);

        let _ = coord2.broadcast_stop("run-grpc-streamed", "done").await;
        let _ = tokio::time::timeout(Duration::from_secs(2), wh).await;
        let _ = c2_tx.send(true);
        let _ = c2_handle.await;
        let _ = grpc_stop.send(true);
    }

    #[tokio::test]
    async fn cluster_workload_connections_sharding_zero_slice_and_calls_per_connection() {
        let (grpc_addr, calls, tcp_conns, grpc_stop) = spawn_echo_grpc_server().await;

        let proto_dir = common::temp_certs_dir("conn_sharding_proto");
        let proto_path = write_echo_proto(&proto_dir);
        let yaml = format!(
            r#"
version: "1"
kind: "grpc"
target: "http://{grpc_addr}"
grpc:
  proto_files:
    - "{}"
phases:
  - name: "p1"
    executor: "constant-vus"
    vus: 2
    duration: "350ms"
scenarios:
  - name: "grpc_flow"
    steps:
      - name: "echo"
        grpc:
          method: "test.echo.v1.EchoService/Echo"
          calls_per_connection: 2
          json:
            message: "conn-test"
        checks:
          - grpc_status: 0
"#,
            proto_path.display()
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
        let ssrf = SsrfPolicy {
            allow_loopback: Some(Vec::new()),
            ..Default::default()
        };
        let bundle = resolve_spec_proto_bundle(
            &spec,
            ssrf,
            TransportTimeouts::default(),
            dns,
            &TlsOptions::default(),
            50 * 1024 * 1024,
        )
        .await
        .unwrap()
        .unwrap();
        let _ = std::fs::remove_dir_all(&proto_dir);

        let spec_yaml = serde_json::to_string(&prepare_worker_spec(&spec).unwrap()).unwrap();

        let coord_state = Arc::new(CoordinatorState::new(
            "run-conn-shard",
            Duration::from_millis(100),
            None,
        ));
        coord_state.register_proto_bundle(bundle.clone()).await;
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

        let mut states = Vec::new();
        let mut handles = Vec::new();
        for id in ["w1", "w2", "w3"] {
            let st = Arc::new(WorkerRuntimeState::new(id));
            states.push(Arc::clone(&st));
            let s = sec.clone();
            let c = ceiling.clone();
            let (_tx, rx) = watch::channel(false);
            handles.push(tokio::spawn(async move {
                run_worker_session(&s, id.to_string(), c, st, rx).await
            }));
        }

        tokio::time::timeout(Duration::from_secs(3), async {
            while coord_state.connected_control_count().await < 3 {
                tokio::time::sleep(Duration::from_millis(15)).await;
            }
        })
        .await
        .unwrap();

        // 2 VUs and 2 connections across 3 workers => [1, 1, 0]; w3 gets 0 VUs & 0 connections!
        coord_state
            .broadcast_start_run(StartRunCommand {
                run_id: "run-conn-shard".to_string(),
                target_url: spec.target.clone(),
                rate_per_sec: 0,
                vus: 2,
                max_in_flight: 2,
                max_rps: 0,
                duration_ms: 350,
                start_at_unix_ms: 0,
                global_vu_offset: 0,
                spec_yaml,
                proto_bundle: Some(bundle.to_proto_bundle()),
                connections: Some(2),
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

        assert_eq!(states[0].effective_vus.load(Ordering::SeqCst), 1);
        assert_eq!(states[1].effective_vus.load(Ordering::SeqCst), 1);
        assert_eq!(states[2].effective_vus.load(Ordering::SeqCst), 0);
        assert_eq!(states[0].effective_connections.load(Ordering::SeqCst), 1);
        assert_eq!(states[1].effective_connections.load(Ordering::SeqCst), 1);
        assert_eq!(states[2].effective_connections.load(Ordering::SeqCst), 0);

        let total_calls = calls.load(Ordering::SeqCst);
        let total_tcp_conns = tcp_conns.load(Ordering::SeqCst);
        assert!(total_calls >= 4);
        // With calls_per_connection=2 preserved on active workers, multiple connections are recycled
        // across the 350ms run rather than 1 connection forever or 1 per call.
        assert!(total_tcp_conns >= 2);
        assert!(total_tcp_conns < total_calls);

        let _ = coord_state.broadcast_stop("run-conn-shard", "done").await;
        for h in handles {
            let _ = tokio::time::timeout(Duration::from_secs(2), h).await;
        }
        let _ = coord_tx.send(true);
        let _ = coord_handle.await;
        let _ = grpc_stop.send(true);
    }

    fn base64_encode_std(input: &[u8]) -> String {
        const TABLE: &[u8; 64] =
            b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
        let mut out = String::with_capacity(input.len().div_ceil(3) * 4);
        for chunk in input.chunks(3) {
            let b0 = u32::from(chunk[0]);
            let b1 = chunk.get(1).copied().map_or(0, u32::from);
            let b2 = chunk.get(2).copied().map_or(0, u32::from);
            let triple = (b0 << 16) | (b1 << 8) | b2;
            out.push(TABLE[((triple >> 18) & 0x3F) as usize] as char);
            out.push(TABLE[((triple >> 12) & 0x3F) as usize] as char);
            if chunk.len() > 1 {
                out.push(TABLE[((triple >> 6) & 0x3F) as usize] as char);
            } else {
                out.push('=');
            }
            if chunk.len() > 2 {
                out.push(TABLE[(triple & 0x3F) as usize] as char);
            } else {
                out.push('=');
            }
        }
        out
    }

    async fn spawn_echo_ws_server() -> (
        std::net::SocketAddr,
        Arc<AtomicUsize>,
        Arc<AtomicUsize>,
        watch::Sender<bool>,
    ) {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};

        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let ws_conns = Arc::new(AtomicUsize::new(0));
        let ws_frames = Arc::new(AtomicUsize::new(0));
        let conns_c = Arc::clone(&ws_conns);
        let frames_c = Arc::clone(&ws_frames);
        let (stop_tx, mut stop_rx) = watch::channel(false);

        tokio::spawn(async move {
            loop {
                tokio::select! {
                    _ = stop_rx.changed() => {
                        if *stop_rx.borrow() {
                            break;
                        }
                    }
                    accept_res = listener.accept() => {
                        let Ok((mut stream, _)) = accept_res else {
                            break;
                        };
                        let conns_c = Arc::clone(&conns_c);
                        let frames_c = Arc::clone(&frames_c);
                        tokio::spawn(async move {
                            let mut buf = Vec::with_capacity(1024);
                            let mut tmp = [0u8; 512];
                            let header_end = loop {
                                let Ok(n) = stream.read(&mut tmp).await else {
                                    return;
                                };
                                if n == 0 {
                                    return;
                                }
                                buf.extend_from_slice(&tmp[..n]);
                                if let Some(pos) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
                                    break pos + 4;
                                }
                            };
                            let req_str = String::from_utf8_lossy(&buf[..header_end]);
                            let key = req_str
                                .lines()
                                .find_map(|line| {
                                    let (k, v) = line.split_once(':')?;
                                    if k.trim().eq_ignore_ascii_case("sec-websocket-key") {
                                        Some(v.trim().to_string())
                                    } else {
                                        None
                                    }
                                })
                                .unwrap_or_default();
                            let accept_input = format!("{key}258EAFA5-E914-47DA-95CA-C5AB0DC85B11");
                            let digest = ring::digest::digest(
                                &ring::digest::SHA1_FOR_LEGACY_USE_ONLY,
                                accept_input.as_bytes(),
                            );
                            let accept = base64_encode_std(digest.as_ref());
                            let resp = format!(
                                "HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Accept: {accept}\r\n\r\n"
                            );
                            if stream.write_all(resp.as_bytes()).await.is_err() {
                                return;
                            }
                            conns_c.fetch_add(1, Ordering::SeqCst);

                            let mut extra = buf.split_off(header_end);
                            let mut read_exact_ws = |n: usize| {
                                let _ = n;
                            };
                            let _ = &mut read_exact_ws;
                            loop {
                                while extra.len() < 2 {
                                    let Ok(n) = stream.read(&mut tmp).await else {
                                        return;
                                    };
                                    if n == 0 {
                                        return;
                                    }
                                    extra.extend_from_slice(&tmp[..n]);
                                }
                                let opcode = extra[0] & 0x0F;
                                let masked = (extra[1] & 0x80) != 0;
                                let mut len = (extra[1] & 0x7F) as usize;
                                let mut offset = 2usize;
                                if len == 126 {
                                    while extra.len() < offset + 2 {
                                        let Ok(n) = stream.read(&mut tmp).await else {
                                            return;
                                        };
                                        if n == 0 {
                                            return;
                                        }
                                        extra.extend_from_slice(&tmp[..n]);
                                    }
                                    len = u16::from_be_bytes([extra[offset], extra[offset + 1]])
                                        as usize;
                                    offset += 2;
                                }
                                let mask_len = if masked { 4 } else { 0 };
                                while extra.len() < offset + mask_len + len {
                                    let Ok(n) = stream.read(&mut tmp).await else {
                                        return;
                                    };
                                    if n == 0 {
                                        return;
                                    }
                                    extra.extend_from_slice(&tmp[..n]);
                                }
                                let mut payload =
                                    extra[offset + mask_len..offset + mask_len + len].to_vec();
                                if masked {
                                    let mask = &extra[offset..offset + 4];
                                    for (i, b) in payload.iter_mut().enumerate() {
                                        *b ^= mask[i % 4];
                                    }
                                }
                                extra.drain(..offset + mask_len + len);

                                match opcode {
                                    0x1 | 0x2 => {
                                        frames_c.fetch_add(1, Ordering::SeqCst);
                                        let mut out = Vec::with_capacity(4 + payload.len());
                                        out.push(0x80 | opcode);
                                        if payload.len() < 126 {
                                            out.push(payload.len() as u8);
                                        } else {
                                            out.push(126);
                                            out.extend_from_slice(&(payload.len() as u16).to_be_bytes());
                                        }
                                        out.extend_from_slice(&payload);
                                        if stream.write_all(&out).await.is_err() {
                                            return;
                                        }
                                    }
                                    0x9 => {
                                        let mut out = Vec::with_capacity(2 + payload.len());
                                        out.push(0x8A);
                                        out.push(payload.len() as u8);
                                        out.extend_from_slice(&payload);
                                        let _ = stream.write_all(&out).await;
                                    }
                                    0x8 => {
                                        let _ = stream.write_all(&[0x88, 0x00]).await;
                                        return;
                                    }
                                    _ => {}
                                }
                            }
                        });
                    }
                }
            }
        });
        (addr, ws_conns, ws_frames, stop_tx)
    }

    #[tokio::test]
    async fn grpc_connections_sharding_skips_zero_connection_workers_with_vus_gt_zero() {
        let (grpc_addr, calls, tcp_conns, grpc_stop) = spawn_echo_grpc_server().await;
        let proto_dir = common::temp_certs_dir("grpc_zero_conn_vus");
        let proto_path = write_echo_proto(&proto_dir);

        let yaml = format!(
            r#"
version: "1"
kind: "grpc"
target: "http://{grpc_addr}"
grpc:
  proto_files:
    - "{}"
phases:
  - name: "p1"
    executor: "constant-vus"
    vus: 4
    duration: "300ms"
scenarios:
  - name: "grpc_flow"
    steps:
      - name: "echo"
        grpc:
          method: "test.echo.v1.EchoService/Echo"
          json:
            message: "vus4-conn1"
        checks:
          - grpc_status: 0
"#,
            proto_path.display()
        );
        let spec = validate_str_with_env(&yaml, &ProcessEnv, EnvOptions::default())
            .unwrap()
            .spec
            .unwrap();
        let dns = Arc::new(DnsResolver::new(DnsMode::Cache).unwrap());
        let ssrf = SsrfPolicy {
            allow_loopback: Some(Vec::new()),
            ..Default::default()
        };
        let bundle = resolve_spec_proto_bundle(
            &spec,
            ssrf,
            TransportTimeouts::default(),
            dns,
            &TlsOptions::default(),
            50 * 1024 * 1024,
        )
        .await
        .unwrap()
        .unwrap();
        std::fs::remove_dir_all(&proto_dir).unwrap();

        let spec_yaml = serde_json::to_string(&prepare_worker_spec(&spec).unwrap()).unwrap();
        let coord_state = Arc::new(CoordinatorState::new(
            "run-grpc-conn1-w2",
            Duration::from_millis(100),
            None,
        ));
        coord_state.register_proto_bundle(bundle.clone()).await;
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
        let mut states = Vec::new();
        for id in ["w1", "w2"] {
            let s = sec.clone();
            let c = ceiling.clone();
            let st = Arc::new(WorkerRuntimeState::new(id));
            states.push(Arc::clone(&st));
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
            .check_and_bind_feature_parity(&spec)
            .await
            .unwrap();

        // vus: 4, connections: Some(1) across W = 2 => w1 gets (vus=4, conns=1), w2 gets (vus=0, conns=0).
        coord_state
            .broadcast_start_run(StartRunCommand {
                run_id: "run-grpc-conn1-w2".to_string(),
                target_url: spec.target.clone(),
                rate_per_sec: 0,
                vus: 4,
                max_in_flight: 4,
                max_rps: 0,
                duration_ms: 300,
                start_at_unix_ms: 0,
                global_vu_offset: 0,
                spec_yaml,
                proto_bundle: Some(bundle.to_proto_bundle()),
                connections: Some(1),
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

        assert_eq!(states[0].effective_vus.load(Ordering::SeqCst), 4);
        assert_eq!(states[0].effective_connections.load(Ordering::SeqCst), 1);
        assert_eq!(states[1].effective_vus.load(Ordering::SeqCst), 0);
        assert_eq!(states[1].effective_connections.load(Ordering::SeqCst), 0);
        assert_eq!(tcp_conns.load(Ordering::SeqCst), 1);
        assert!(calls.load(Ordering::SeqCst) >= 4);

        let _ = coord_state
            .broadcast_stop("run-grpc-conn1-w2", "done")
            .await;
        for h in handles {
            let _ = tokio::time::timeout(Duration::from_secs(2), h).await;
        }
        let _ = coord_tx.send(true);
        let _ = coord_handle.await;
        let _ = grpc_stop.send(true);
    }

    #[tokio::test]
    async fn mixed_spec_forwards_proto_bundle_and_shards_grpc_connections() {
        let (grpc_addr, calls, tcp_conns, grpc_stop) = spawn_echo_grpc_server().await;
        let proto_dir = common::temp_certs_dir("mixed_conn");
        let proto_path = write_echo_proto(&proto_dir);

        let yaml = format!(
            r#"
version: "1"
kind: "mixed"
target: "http://127.0.0.1:1"
grpc:
  proto_files:
    - "{}"
phases:
  - name: "p1"
    executor: "constant-vus"
    vus: 4
    duration: "300ms"
scenarios:
  - name: "grpc_flow"
    steps:
      - name: "echo"
        target: "http://{grpc_addr}"
        grpc:
          method: "test.echo.v1.EchoService/Echo"
          json:
            message: "vus4-conn1"
        checks:
          - grpc_status: 0
"#,
            proto_path.display()
        );
        let spec = validate_str_with_env(&yaml, &ProcessEnv, EnvOptions::default())
            .unwrap()
            .spec
            .unwrap();
        let dns = Arc::new(DnsResolver::new(DnsMode::Cache).unwrap());
        let ssrf = SsrfPolicy {
            allow_loopback: Some(Vec::new()),
            ..Default::default()
        };
        let bundle = resolve_spec_proto_bundle(
            &spec,
            ssrf,
            TransportTimeouts::default(),
            dns,
            &TlsOptions::default(),
            50 * 1024 * 1024,
        )
        .await
        .unwrap()
        .unwrap();
        std::fs::remove_dir_all(&proto_dir).unwrap();

        let worker_spec = prepare_worker_spec(&spec).unwrap();
        assert_eq!(worker_spec.scenarios, spec.scenarios);
        let spec_yaml = serde_json::to_string(&worker_spec).unwrap();
        let coord_state = Arc::new(CoordinatorState::new(
            "run-mixed-conn1-w2",
            Duration::from_millis(100),
            None,
        ));
        coord_state.register_proto_bundle(bundle.clone()).await;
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
        let mut states = Vec::new();
        for id in ["w1", "w2"] {
            let s = sec.clone();
            let c = ceiling.clone();
            let st = Arc::new(WorkerRuntimeState::new(id));
            states.push(Arc::clone(&st));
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
            .check_and_bind_feature_parity(&spec)
            .await
            .unwrap();

        // vus: 4, connections: Some(1) across W = 2 => w1 gets (vus=4, conns=1), w2 gets (vus=0, conns=0).
        coord_state
            .broadcast_start_run(StartRunCommand {
                run_id: "run-mixed-conn1-w2".to_string(),
                target_url: spec.target.clone(),
                rate_per_sec: 0,
                vus: 4,
                max_in_flight: 4,
                max_rps: 0,
                duration_ms: 300,
                start_at_unix_ms: 0,
                global_vu_offset: 0,
                spec_yaml,
                proto_bundle: Some(bundle.to_proto_bundle()),
                connections: Some(1),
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

        assert_eq!(states[0].effective_vus.load(Ordering::SeqCst), 4);
        assert_eq!(states[0].effective_connections.load(Ordering::SeqCst), 1);
        assert_eq!(states[1].effective_vus.load(Ordering::SeqCst), 0);
        assert_eq!(states[1].effective_connections.load(Ordering::SeqCst), 0);
        assert_eq!(tcp_conns.load(Ordering::SeqCst), 1);
        assert!(calls.load(Ordering::SeqCst) >= 4);

        let _ = coord_state
            .broadcast_stop("run-mixed-conn1-w2", "done")
            .await;
        for h in handles {
            let _ = tokio::time::timeout(Duration::from_secs(2), h).await;
        }
        let _ = coord_tx.send(true);
        let _ = coord_handle.await;
        let _ = grpc_stop.send(true);
    }

    /// Start a coordinator and `workers`, bind `spec`, dispatch one run, and wait for the worker
    /// sessions to end.
    async fn run_mixed_cluster(
        spec: &loadbench_core::config::Spec,
        ceiling: WorkerPolicyCeiling,
        workers: &[&str],
        vus: u64,
        connections: Option<u64>,
    ) -> (
        Vec<Result<(), ClusterError>>,
        Vec<Arc<WorkerRuntimeState>>,
        Arc<CoordinatorState>,
    ) {
        let spec_yaml = serde_json::to_string(&prepare_worker_spec(spec).unwrap()).unwrap();
        let coord_state = Arc::new(CoordinatorState::new(
            "run-mixed-cluster",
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
        let mut handles = Vec::new();
        let mut states = Vec::new();
        for id in workers {
            let (s, c) = (sec.clone(), ceiling.clone());
            let st = Arc::new(WorkerRuntimeState::new(*id));
            states.push(Arc::clone(&st));
            let (_tx, rx) = watch::channel(false);
            let id = (*id).to_string();
            handles.push(tokio::spawn(async move {
                let _keep_open = _tx;
                run_worker_session(&s, id, c, st, rx).await
            }));
        }
        tokio::time::timeout(Duration::from_secs(5), async {
            while coord_state.connected_control_count().await < workers.len() {
                tokio::time::sleep(Duration::from_millis(15)).await;
            }
        })
        .await
        .unwrap();
        coord_state
            .check_and_bind_feature_parity(spec)
            .await
            .unwrap();
        coord_state
            .broadcast_start_run(StartRunCommand {
                run_id: "run-mixed-cluster".to_string(),
                target_url: spec.target.clone(),
                rate_per_sec: 0,
                vus,
                max_in_flight: vus,
                max_rps: 0,
                duration_ms: 300,
                start_at_unix_ms: 0,
                global_vu_offset: 0,
                spec_yaml,
                proto_bundle: None,
                connections,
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
        let _ = tokio::time::timeout(Duration::from_secs(5), async {
            while !coord_state.all_workers_finished().await {
                if handles.iter().all(tokio::task::JoinHandle::is_finished) {
                    break;
                }
                tokio::time::sleep(Duration::from_millis(20)).await;
            }
        })
        .await;
        let _ = coord_state
            .broadcast_stop("run-mixed-cluster", "done")
            .await;
        let mut results = Vec::new();
        for h in handles {
            let joined = tokio::time::timeout(Duration::from_secs(5), h).await;
            results.push(joined.expect("worker session ends").expect("no panic"));
        }
        let _ = coord_tx.send(true);
        let _ = coord_handle.await;
        (results, states, coord_state)
    }

    fn mixed_spec(steps: &str) -> loadbench_core::config::Spec {
        let yaml = format!(
            "version: \"1\"\nkind: mixed\ntarget: \"http://127.0.0.1:1\"\nphases:\n  - {{ name: p, executor: constant-vus, vus: 4, duration: 300ms }}\nscenarios:\n  - name: s\n    steps:\n{steps}"
        );
        validate_str_with_env(&yaml, &ProcessEnv, EnvOptions::default())
            .unwrap()
            .spec
            .unwrap()
    }

    #[tokio::test]
    async fn worker_rejects_mixed_step_target_outside_its_allow_hosts() {
        let ceiling = WorkerPolicyCeiling::from_file_and_overrides(
            None,
            &OperatorCliOverrides {
                allow_hosts: Some(vec!["127.0.0.1".to_string()]),
                allow_loopback: Some(true),
                ..Default::default()
            },
        )
        .unwrap();
        // The spec-level target is allowed; only the per-step target is not.
        let spec = mixed_spec("      - get: /\n        target: \"http://evil.example.net\"\n");
        let (results, _, coord_state) = run_mixed_cluster(&spec, ceiling, &["w1"], 1, None).await;
        match &results[0] {
            Err(ClusterError::PolicyViolation(url)) => assert!(url.contains("evil.example.net")),
            other => panic!("expected PolicyViolation, got {other:?}"),
        }
        assert_eq!(coord_state.total_http_reqs(), 0);
    }

    #[tokio::test]
    async fn mixed_ws_steps_shard_connections_through_workers() {
        use futures_util::{SinkExt, StreamExt};

        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let ws_addr = listener.local_addr().unwrap();
        let conns = Arc::new(AtomicUsize::new(0));
        let frames = Arc::new(AtomicUsize::new(0));
        let (c, f) = (Arc::clone(&conns), Arc::clone(&frames));
        let server = tokio::spawn(async move {
            while let Ok((sock, _)) = listener.accept().await {
                c.fetch_add(1, Ordering::SeqCst);
                let f = Arc::clone(&f);
                tokio::spawn(async move {
                    let Ok(mut ws) = tokio_tungstenite::accept_async(sock).await else {
                        return;
                    };
                    while let Some(Ok(msg)) = ws.next().await {
                        if msg.is_text() {
                            f.fetch_add(1, Ordering::SeqCst);
                            if ws.send(msg).await.is_err() {
                                break;
                            }
                        }
                    }
                });
            }
        });
        let ceiling = WorkerPolicyCeiling::from_file_and_overrides(
            None,
            &OperatorCliOverrides {
                allow_loopback: Some(true),
                ..Default::default()
            },
        )
        .unwrap();
        let spec = mixed_spec(&format!(
            "      - target: \"ws://{ws_addr}\"\n        ws: {{ send_text: hi }}\n"
        ));
        // vus 4 and one connection across two workers: w1 gets the connection, w2 idles.
        let (results, states, _) =
            run_mixed_cluster(&spec, ceiling, &["w1", "w2"], 4, Some(1)).await;
        assert!(results.iter().all(Result::is_ok), "{results:?}");
        assert_eq!(states[0].effective_connections.load(Ordering::SeqCst), 1);
        assert_eq!(states[1].effective_connections.load(Ordering::SeqCst), 0);
        assert_eq!(conns.load(Ordering::SeqCst), 1);
        assert!(frames.load(Ordering::SeqCst) >= 4);
        server.abort();
    }

    #[tokio::test]
    async fn isolated_zero_connection_grpc_and_ws_workers_skip_execution_even_with_vus() {
        let (grpc_addr, grpc_calls, grpc_conns, grpc_stop) = spawn_echo_grpc_server().await;
        let (ws_addr, ws_conns, ws_frames, ws_stop) = spawn_echo_ws_server().await;

        let proto_dir = common::temp_certs_dir("isolated_zero_conn");
        let proto_path = write_echo_proto(&proto_dir);
        let grpc_yaml = format!(
            r#"
version: "1"
kind: "grpc"
target: "http://{grpc_addr}"
grpc:
  proto_files:
    - "{}"
phases:
  - name: "p1"
    executor: "constant-vus"
    vus: 2
    duration: "150ms"
scenarios:
  - name: "s1"
    steps:
      - name: "echo"
        grpc:
          method: "test.echo.v1.EchoService/Echo"
          json:
            message: "should-not-send"
"#,
            proto_path.display()
        );
        let grpc_spec = validate_str_with_env(&grpc_yaml, &ProcessEnv, EnvOptions::default())
            .unwrap()
            .spec
            .unwrap();
        let dns = Arc::new(DnsResolver::new(DnsMode::Cache).unwrap());
        let ssrf = SsrfPolicy {
            allow_loopback: Some(Vec::new()),
            ..Default::default()
        };
        let bundle = resolve_spec_proto_bundle(
            &grpc_spec,
            ssrf,
            TransportTimeouts::default(),
            dns,
            &TlsOptions::default(),
            50 * 1024 * 1024,
        )
        .await
        .unwrap()
        .unwrap();
        std::fs::remove_dir_all(&proto_dir).unwrap();

        let ws_yaml = format!(
            r#"
version: "1"
kind: "ws"
target: "ws://{ws_addr}"
phases:
  - name: "p1"
    executor: "constant-vus"
    vus: 2
    duration: "150ms"
scenarios:
  - name: "s1"
    steps:
      - name: "ws_echo"
        ws:
          path: "/ws"
          send_text: "should-not-send"
          frames: 1
"#
        );
        let ws_spec = validate_str_with_env(&ws_yaml, &ProcessEnv, EnvOptions::default())
            .unwrap()
            .spec
            .unwrap();

        let ceiling = WorkerPolicyCeiling::from_file_and_overrides(
            None,
            &OperatorCliOverrides {
                allow_loopback: Some(true),
                ..Default::default()
            },
        )
        .unwrap();

        // Test isolated gRPC worker receiving vus: 2, connections: Some(0) directly.
        {
            let coord = Arc::new(CoordinatorState::new(
                "run-iso-grpc-0",
                Duration::from_millis(100),
                None,
            ));
            coord.register_proto_bundle(bundle.clone()).await;
            let (tx, rx) = watch::channel(false);
            let (addr, ch) = spawn_coordinator_server(
                "127.0.0.1:0".parse().unwrap(),
                Arc::clone(&coord),
                None,
                rx,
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
            let st = Arc::new(WorkerRuntimeState::new("w-zero-grpc"));
            let (_wtx, wrx) = watch::channel(false);
            let wh = tokio::spawn({
                let st = Arc::clone(&st);
                let c = ceiling.clone();
                async move { run_worker_session(&sec, "w-zero-grpc".to_string(), c, st, wrx).await }
            });
            tokio::time::timeout(Duration::from_secs(3), async {
                while coord.connected_control_count().await < 1 {
                    tokio::time::sleep(Duration::from_millis(10)).await;
                }
            })
            .await
            .unwrap();

            coord
                .broadcast_start_run(StartRunCommand {
                    run_id: "run-iso-grpc-0".to_string(),
                    target_url: grpc_spec.target.clone(),
                    rate_per_sec: 0,
                    vus: 2,
                    max_in_flight: 2,
                    max_rps: 0,
                    duration_ms: 150,
                    start_at_unix_ms: 0,
                    global_vu_offset: 0,
                    spec_yaml: serde_json::to_string(&prepare_worker_spec(&grpc_spec).unwrap())
                        .unwrap(),
                    proto_bundle: Some(bundle.to_proto_bundle()),
                    connections: Some(0),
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
                while !coord.all_workers_finished().await {
                    tokio::time::sleep(Duration::from_millis(15)).await;
                }
            })
            .await
            .unwrap();
            assert_eq!(grpc_conns.load(Ordering::SeqCst), 0);
            assert_eq!(grpc_calls.load(Ordering::SeqCst), 0);
            let _ = coord.broadcast_stop("run-iso-grpc-0", "done").await;
            let _ = tokio::time::timeout(Duration::from_secs(2), wh).await;
            let _ = tx.send(true);
            let _ = ch.await;
        }

        // Test isolated WS worker receiving vus: 2, connections: Some(0) directly.
        {
            let coord = Arc::new(CoordinatorState::new(
                "run-iso-ws-0",
                Duration::from_millis(100),
                None,
            ));
            let (tx, rx) = watch::channel(false);
            let (addr, ch) = spawn_coordinator_server(
                "127.0.0.1:0".parse().unwrap(),
                Arc::clone(&coord),
                None,
                rx,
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
            let st = Arc::new(WorkerRuntimeState::new("w-zero-ws"));
            let (_wtx, wrx) = watch::channel(false);
            let wh = tokio::spawn({
                let st = Arc::clone(&st);
                async move { run_worker_session(&sec, "w-zero-ws".to_string(), ceiling, st, wrx).await }
            });
            tokio::time::timeout(Duration::from_secs(3), async {
                while coord.connected_control_count().await < 1 {
                    tokio::time::sleep(Duration::from_millis(10)).await;
                }
            })
            .await
            .unwrap();

            coord
                .broadcast_start_run(StartRunCommand {
                    run_id: "run-iso-ws-0".to_string(),
                    target_url: ws_spec.target.clone(),
                    rate_per_sec: 20,
                    vus: 2,
                    max_in_flight: 2,
                    max_rps: 20,
                    duration_ms: 150,
                    start_at_unix_ms: 0,
                    global_vu_offset: 0,
                    spec_yaml: serde_json::to_string(&prepare_worker_spec(&ws_spec).unwrap())
                        .unwrap(),
                    proto_bundle: None,
                    connections: Some(0),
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
                while !coord.all_workers_finished().await {
                    tokio::time::sleep(Duration::from_millis(15)).await;
                }
            })
            .await
            .unwrap();
            assert_eq!(ws_conns.load(Ordering::SeqCst), 0);
            assert_eq!(ws_frames.load(Ordering::SeqCst), 0);
            let _ = coord.broadcast_stop("run-iso-ws-0", "done").await;
            let _ = tokio::time::timeout(Duration::from_secs(2), wh).await;
            let _ = tx.send(true);
            let _ = ch.await;
        }

        let _ = grpc_stop.send(true);
        let _ = ws_stop.send(true);
    }

    #[tokio::test]
    async fn grpc_constant_arrival_rate_connections_less_than_workers_conserves_rps() {
        let (grpc_addr, calls, tcp_conns, grpc_stop) = spawn_echo_grpc_server().await;
        let proto_dir = common::temp_certs_dir("grpc_arrival_conserve");
        let proto_path = write_echo_proto(&proto_dir);

        let yaml = format!(
            r#"
version: "1"
kind: "grpc"
target: "http://{grpc_addr}"
grpc:
  proto_files:
    - "{}"
phases:
  - name: "p1"
    executor: "constant-arrival-rate"
    rate: 40
    duration: "500ms"
    max_in_flight: 20
scenarios:
  - name: "grpc_flow"
    steps:
      - name: "echo"
        grpc:
          method: "test.echo.v1.EchoService/Echo"
          json:
            message: "arrival"
        checks:
          - grpc_status: 0
"#,
            proto_path.display()
        );
        let spec = validate_str_with_env(&yaml, &ProcessEnv, EnvOptions::default())
            .unwrap()
            .spec
            .unwrap();
        let dns = Arc::new(DnsResolver::new(DnsMode::Cache).unwrap());
        let ssrf = SsrfPolicy {
            allow_loopback: Some(Vec::new()),
            ..Default::default()
        };
        let bundle = resolve_spec_proto_bundle(
            &spec,
            ssrf,
            TransportTimeouts::default(),
            dns,
            &TlsOptions::default(),
            50 * 1024 * 1024,
        )
        .await
        .unwrap()
        .unwrap();
        std::fs::remove_dir_all(&proto_dir).unwrap();

        let spec_yaml = serde_json::to_string(&prepare_worker_spec(&spec).unwrap()).unwrap();
        let coord_state = Arc::new(CoordinatorState::new(
            "run-arrival-conserve",
            Duration::from_millis(100),
            None,
        ));
        coord_state.register_proto_bundle(bundle.clone()).await;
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
        let mut states = Vec::new();
        for id in ["w1", "w2", "w3"] {
            let s = sec.clone();
            let c = ceiling.clone();
            let st = Arc::new(WorkerRuntimeState::new(id));
            states.push(Arc::clone(&st));
            let (_tx, rx) = watch::channel(false);
            handles.push(tokio::spawn(async move {
                run_worker_session(&s, id.to_string(), c, st, rx).await
            }));
        }
        tokio::time::timeout(Duration::from_secs(3), async {
            while coord_state.connected_control_count().await < 3 {
                tokio::time::sleep(Duration::from_millis(15)).await;
            }
        })
        .await
        .unwrap();

        // rate: 40, connections: Some(2) across W = 3 => w1,w2 get rate 20 & conns 1; w3 gets 0.
        coord_state
            .broadcast_start_run_scheduled(StartRunCommand {
                run_id: "run-arrival-conserve".to_string(),
                target_url: spec.target.clone(),
                rate_per_sec: 40,
                vus: 0,
                max_in_flight: 20,
                max_rps: 40,
                duration_ms: 500,
                start_at_unix_ms: 0,
                global_vu_offset: 0,
                spec_yaml,
                proto_bundle: Some(bundle.to_proto_bundle()),
                connections: Some(2),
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

        assert_eq!(states[0].effective_rate_per_sec.load(Ordering::SeqCst), 20);
        assert_eq!(states[1].effective_rate_per_sec.load(Ordering::SeqCst), 20);
        assert_eq!(states[2].effective_rate_per_sec.load(Ordering::SeqCst), 0);
        assert_eq!(states[0].effective_connections.load(Ordering::SeqCst), 1);
        assert_eq!(states[1].effective_connections.load(Ordering::SeqCst), 1);
        assert_eq!(states[2].effective_connections.load(Ordering::SeqCst), 0);
        assert_eq!(tcp_conns.load(Ordering::SeqCst), 2);
        // 40 RPS for 500ms => ~20 requests (with >=16 allowing pacer startup tolerance, well above 33%-dropped ~13).
        let total_calls = calls.load(Ordering::SeqCst);
        assert!(
            total_calls >= 16,
            "expected conserved ~40 RPS over 500ms (>= 16 calls), got {total_calls}"
        );

        let _ = coord_state
            .broadcast_stop("run-arrival-conserve", "done")
            .await;
        for h in handles {
            let _ = tokio::time::timeout(Duration::from_secs(2), h).await;
        }
        let _ = coord_tx.send(true);
        let _ = coord_handle.await;
        let _ = grpc_stop.send(true);
    }

    #[tokio::test]
    async fn ws_connection_pooling_and_sharding_across_workers() {
        let (ws_addr, ws_conns, ws_frames, ws_stop) = spawn_echo_ws_server().await;
        let yaml = format!(
            r#"
version: "1"
kind: "ws"
target: "ws://{ws_addr}"
phases:
  - name: "p1"
    executor: "constant-vus"
    vus: 4
    duration: "300ms"
scenarios:
  - name: "ws_flow"
    steps:
      - name: "echo"
        ws:
          path: "/ws"
          send_text: "hello-ws"
          frames: 1
"#
        );
        let spec = validate_str_with_env(&yaml, &ProcessEnv, EnvOptions::default())
            .unwrap()
            .spec
            .unwrap();
        let spec_yaml = serde_json::to_string(&prepare_worker_spec(&spec).unwrap()).unwrap();

        let coord_state = Arc::new(CoordinatorState::new(
            "run-ws-pool",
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

        let mut handles = Vec::new();
        let mut states = Vec::new();
        for id in ["w1", "w2"] {
            let s = sec.clone();
            let c = ceiling.clone();
            let st = Arc::new(WorkerRuntimeState::new(id));
            states.push(Arc::clone(&st));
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
            .check_and_bind_feature_parity(&spec)
            .await
            .unwrap();

        // vus: 4, connections: Some(1) across W = 2 => w1 pools 1 WS connection, w2 opens 0.
        coord_state
            .broadcast_start_run(StartRunCommand {
                run_id: "run-ws-pool".to_string(),
                target_url: spec.target.clone(),
                rate_per_sec: 0,
                vus: 4,
                max_in_flight: 4,
                max_rps: 0,
                duration_ms: 300,
                start_at_unix_ms: 0,
                global_vu_offset: 0,
                spec_yaml,
                proto_bundle: None,
                connections: Some(1),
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

        assert_eq!(states[0].effective_vus.load(Ordering::SeqCst), 4);
        assert_eq!(states[0].effective_connections.load(Ordering::SeqCst), 1);
        assert_eq!(states[1].effective_vus.load(Ordering::SeqCst), 0);
        assert_eq!(states[1].effective_connections.load(Ordering::SeqCst), 0);
        assert_eq!(ws_conns.load(Ordering::SeqCst), 1);
        assert!(
            ws_frames.load(Ordering::SeqCst) >= 4,
            "expected >= 4 WS frames over single pooled socket, got {}",
            ws_frames.load(Ordering::SeqCst)
        );

        let _ = coord_state.broadcast_stop("run-ws-pool", "done").await;
        for h in handles {
            let _ = tokio::time::timeout(Duration::from_secs(2), h).await;
        }
        let _ = coord_tx.send(true);
        let _ = coord_handle.await;
        let _ = ws_stop.send(true);
    }
}

#[tokio::test]
async fn truncated_proto_bundle_stream_returns_incomplete_bundle_error() {
    use loadbench_cluster::data_sync::{DataSyncError, sha256_hex};
    use loadbench_cluster::grpc::fetch_verified_proto_bundle;
    use loadbench_cluster::pb::cluster_service_client::ClusterServiceClient;
    use loadbench_cluster::pb::cluster_service_server::{ClusterService, ClusterServiceServer};
    use loadbench_cluster::pb::{
        AckUniqueBatchRequest, AckUniqueBatchResponse, ControlAck, ControlCommand,
        ControlSubscribeRequest, FeederBundleChunk, FeederBundleRequest, HeartbeatRequest,
        HeartbeatResponse, LeaseUniqueBatchRequest, LeaseUniqueBatchResponse, MetricsAck,
        MetricsDeltaMsg, ProtoBundle, ProtoBundleChunk, ProtoBundleRequest, RegisterWorkerRequest,
        RegisterWorkerResponse, ScaleRateRequest, StopRequest,
    };
    use loadbench_cluster::pb::{
        ClusterLiveEvent, ObserveClusterRequest, PauseRequest, ResumeRequest,
    };
    use tokio::net::TcpListener;
    use tokio_stream::wrappers::ReceiverStream;

    #[derive(Clone)]
    struct TruncatedProtoServer {
        sha: String,
    }

    #[tonic::async_trait]
    impl ClusterService for TruncatedProtoServer {
        async fn register_worker(
            &self,
            _: tonic::Request<RegisterWorkerRequest>,
        ) -> Result<tonic::Response<RegisterWorkerResponse>, tonic::Status> {
            Err(tonic::Status::unimplemented("unused"))
        }
        async fn heartbeat(
            &self,
            _: tonic::Request<HeartbeatRequest>,
        ) -> Result<tonic::Response<HeartbeatResponse>, tonic::Status> {
            Err(tonic::Status::unimplemented("unused"))
        }
        type ControlStreamStream = ReceiverStream<Result<ControlCommand, tonic::Status>>;
        async fn control_stream(
            &self,
            _: tonic::Request<ControlSubscribeRequest>,
        ) -> Result<tonic::Response<Self::ControlStreamStream>, tonic::Status> {
            Err(tonic::Status::unimplemented("unused"))
        }
        async fn stream_metrics(
            &self,
            _: tonic::Request<tonic::Streaming<MetricsDeltaMsg>>,
        ) -> Result<tonic::Response<MetricsAck>, tonic::Status> {
            Err(tonic::Status::unimplemented("unused"))
        }
        async fn scale_rate(
            &self,
            _: tonic::Request<ScaleRateRequest>,
        ) -> Result<tonic::Response<ControlAck>, tonic::Status> {
            Err(tonic::Status::unimplemented("unused"))
        }
        async fn stop(
            &self,
            _: tonic::Request<StopRequest>,
        ) -> Result<tonic::Response<ControlAck>, tonic::Status> {
            Err(tonic::Status::unimplemented("unused"))
        }
        async fn force_stop(
            &self,
            _: tonic::Request<StopRequest>,
        ) -> Result<tonic::Response<ControlAck>, tonic::Status> {
            Err(tonic::Status::unimplemented("unused"))
        }
        type StreamFeederBundleStream = ReceiverStream<Result<FeederBundleChunk, tonic::Status>>;
        async fn stream_feeder_bundle(
            &self,
            _: tonic::Request<FeederBundleRequest>,
        ) -> Result<tonic::Response<Self::StreamFeederBundleStream>, tonic::Status> {
            Err(tonic::Status::unimplemented("unused"))
        }
        type StreamWasmBundleStream =
            ReceiverStream<Result<loadbench_cluster::pb::WasmBundleChunk, tonic::Status>>;
        async fn stream_wasm_bundle(
            &self,
            _: tonic::Request<loadbench_cluster::pb::WasmBundleRequest>,
        ) -> Result<tonic::Response<Self::StreamWasmBundleStream>, tonic::Status> {
            Err(tonic::Status::unimplemented("unused"))
        }
        type StreamProtoBundleStream = ReceiverStream<Result<ProtoBundleChunk, tonic::Status>>;
        async fn stream_proto_bundle(
            &self,
            req: tonic::Request<ProtoBundleRequest>,
        ) -> Result<tonic::Response<Self::StreamProtoBundleStream>, tonic::Status> {
            let bundle_id = req.into_inner().bundle_id;
            let (tx, rx) = tokio::sync::mpsc::channel(4);
            if bundle_id != "empty-eof" {
                let _ = tx
                    .send(Ok(ProtoBundleChunk {
                        run_id: "r1".to_string(),
                        bundle_id,
                        chunk_index: 0,
                        total_chunks: 2,
                        total_bytes: 128,
                        bundle_sha256: self.sha.clone(),
                        data: vec![7u8; 64],
                        is_last: false,
                    }))
                    .await;
            }
            // Drop tx immediately => EOF without final is_last chunk.
            Ok(tonic::Response::new(ReceiverStream::new(rx)))
        }
        async fn lease_unique_batch(
            &self,
            _: tonic::Request<LeaseUniqueBatchRequest>,
        ) -> Result<tonic::Response<LeaseUniqueBatchResponse>, tonic::Status> {
            Err(tonic::Status::unimplemented("unused"))
        }
        async fn ack_unique_batch(
            &self,
            _: tonic::Request<AckUniqueBatchRequest>,
        ) -> Result<tonic::Response<AckUniqueBatchResponse>, tonic::Status> {
            Err(tonic::Status::unimplemented("unused"))
        }
        async fn pause(
            &self,
            _: tonic::Request<PauseRequest>,
        ) -> Result<tonic::Response<ControlAck>, tonic::Status> {
            Err(tonic::Status::unimplemented("unused"))
        }
        async fn resume(
            &self,
            _: tonic::Request<ResumeRequest>,
        ) -> Result<tonic::Response<ControlAck>, tonic::Status> {
            Err(tonic::Status::unimplemented("unused"))
        }
        type ObserveClusterStream = ReceiverStream<Result<ClusterLiveEvent, tonic::Status>>;
        async fn observe_cluster(
            &self,
            _: tonic::Request<ObserveClusterRequest>,
        ) -> Result<tonic::Response<Self::ObserveClusterStream>, tonic::Status> {
            Err(tonic::Status::unimplemented("unused"))
        }
    }

    let expected_sha = sha256_hex(&[7u8; 128]);
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let (stop_tx, mut stop_rx) = watch::channel(false);
    let svc = TruncatedProtoServer {
        sha: expected_sha.clone(),
    };
    tokio::spawn(async move {
        let incoming = tokio_stream::wrappers::TcpListenerStream::new(listener);
        let _ = tonic::transport::Server::builder()
            .add_service(ClusterServiceServer::new(svc))
            .serve_with_incoming_shutdown(incoming, async move {
                while !*stop_rx.borrow() {
                    if stop_rx.changed().await.is_err() {
                        break;
                    }
                }
            })
            .await;
    });

    let mut client = ClusterServiceClient::connect(format!("http://{addr}"))
        .await
        .unwrap();

    // 1. Mid-stream EOF after 64/128 bytes.
    let err_mid = fetch_verified_proto_bundle(
        &mut client,
        "w1",
        "r1",
        &ProtoBundle {
            bundle_id: "mid-eof".to_string(),
            total_bytes: 128,
            bundle_sha256: expected_sha.clone(),
            descriptor_set_bytes: Vec::new(),
            streamed: true,
        },
    )
    .await
    .unwrap_err();
    assert!(
        matches!(
            err_mid,
            ClusterError::DataSync(DataSyncError::IncompleteBundle {
                received: 64,
                expected: 128
            })
        ),
        "expected IncompleteBundle(64/128), got {err_mid:?}"
    );

    // 2. Zero-chunk EOF (0/128 bytes).
    let err_empty = fetch_verified_proto_bundle(
        &mut client,
        "w1",
        "r1",
        &ProtoBundle {
            bundle_id: "empty-eof".to_string(),
            total_bytes: 128,
            bundle_sha256: expected_sha,
            descriptor_set_bytes: Vec::new(),
            streamed: true,
        },
    )
    .await
    .unwrap_err();
    assert!(
        matches!(
            err_empty,
            ClusterError::DataSync(DataSyncError::IncompleteBundle {
                received: 0,
                expected: 128
            })
        ),
        "expected IncompleteBundle(0/128), got {err_empty:?}"
    );

    let _ = stop_tx.send(true);
}

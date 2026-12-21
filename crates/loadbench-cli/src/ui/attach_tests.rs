use super::*;

#[test]
fn live_event_maps_status_workers_and_policy() {
    let ev = pb::ClusterLiveEvent {
        run_id: "run-a".to_string(),
        timestamp_unix_ms: 10_000,
        status: "pending".to_string(),
        http_reqs_total: 42,
        http_req_failed: 2,
        target_rate_per_sec: 30,
        policy_max_rps: Some(50),
        paused: true,
        workers: vec![
            pb::WorkerLiveStatus {
                worker_id: "w1".to_string(),
                state: "running".to_string(),
                active_vus: 3,
                sent_requests: 40,
                last_heartbeat_unix_ms: 9_750,
                rate_per_sec: 15,
                finished: false,
            },
            pb::WorkerLiveStatus {
                worker_id: "w2".to_string(),
                state: "finished".to_string(),
                finished: true,
                ..Default::default()
            },
        ],
        ..Default::default()
    };
    let m = live_event_to_dashboard(&ev);
    assert_eq!(m.status, "idle");
    assert_eq!(m.run_id.as_deref(), Some("run-a"));
    assert_eq!(m.http_reqs_total, 42);
    assert_eq!(m.http_req_failed, 2);
    assert_eq!(m.target_rps, 30);
    assert_eq!(m.policy_max_rps, Some(50));
    assert!(m.paused);
    assert_eq!(m.active_workers, 1);
    assert_eq!(m.workers[0].last_heartbeat_ms, 250);
    assert_eq!(m.workers[0].active_vus, 3);
    assert_eq!(m.workers[0].sent_requests, 40);
    assert!((m.workers[0].rps - 15.0).abs() < f64::EPSILON);
    assert_eq!(m.workers[1].last_heartbeat_ms, 0);
    assert!(m.workers[1].finished);

    let running = pb::ClusterLiveEvent {
        status: "running".to_string(),
        ..Default::default()
    };
    assert_eq!(live_event_to_dashboard(&running).status, "running");
    assert_eq!(live_event_to_dashboard(&running).run_id, None);
}

#[test]
fn applied_rate_parsed_from_scale_ack() {
    assert_eq!(parse_applied_rate("scaled rate to 50 rps"), Some(50));
    assert_eq!(
        parse_applied_rate("scaled rate to 50 rps (requested 900 clamped to policy max_rps)"),
        Some(50)
    );
    assert_eq!(parse_applied_rate("stopped"), None);
}

#[test]
fn grpc_codes_map_to_http_semantics() {
    assert_eq!(
        status_control_error(CODE_FAILED_PRECONDITION, "no active run"),
        ControlError::NoActiveRun("no active run".to_string())
    );
    assert!(matches!(
        status_control_error(CODE_PERMISSION_DENIED, "denied"),
        ControlError::Upstream(_)
    ));
    assert!(matches!(
        status_attach_error(CODE_PERMISSION_DENIED, "x"),
        AttachError::Rejected(_)
    ));
    assert!(matches!(
        status_attach_error(CODE_UNAUTHENTICATED, "x"),
        AttachError::Rejected(_)
    ));
    assert!(matches!(
        status_attach_error(14, "unavailable"),
        AttachError::Upstream(_)
    ));
    assert_eq!(
        AttachError::Rejected(String::new()).exit_code(),
        ExitCode::from(3)
    );
    assert_eq!(
        AttachError::Upstream(String::new()).exit_code(),
        ExitCode::from(4)
    );
}

mod mock_mtls {
    use std::sync::atomic::{AtomicUsize, Ordering};

    use loadbench_cluster::certs::generate_cluster_pki_in_memory;
    use loadbench_cluster::pb::cluster_service_server::{ClusterService, ClusterServiceServer};
    use tokio_stream::wrappers::{ReceiverStream, TcpListenerStream};
    use tonic::transport::{Certificate, Identity, Server, ServerTlsConfig};
    use tonic::{Request, Response, Status, Streaming};

    use super::*;

    pub(super) type ObserveSender = mpsc::Sender<Result<pb::ClusterLiveEvent, Status>>;
    pub(super) type HeldObserveSenders = Arc<std::sync::Mutex<Vec<ObserveSender>>>;

    pub(super) struct MockCluster {
        pub stop_calls: Arc<AtomicUsize>,
        pub force_stop_calls: Arc<AtomicUsize>,
        pub stop_delay: Duration,
        pub pause_error: Option<String>,
        pub observe_calls: Arc<AtomicUsize>,
        pub drop_first_observe: bool,
        pub held_senders: HeldObserveSenders,
    }

    impl Default for MockCluster {
        fn default() -> Self {
            Self {
                stop_calls: Arc::new(AtomicUsize::new(0)),
                force_stop_calls: Arc::new(AtomicUsize::new(0)),
                stop_delay: Duration::ZERO,
                pause_error: None,
                observe_calls: Arc::new(AtomicUsize::new(0)),
                drop_first_observe: false,
                held_senders: Arc::new(std::sync::Mutex::new(Vec::new())),
            }
        }
    }

    #[tonic::async_trait]
    impl ClusterService for MockCluster {
        async fn register_worker(
            &self,
            _: Request<pb::RegisterWorkerRequest>,
        ) -> Result<Response<pb::RegisterWorkerResponse>, Status> {
            Err(Status::unimplemented("mock"))
        }

        async fn heartbeat(
            &self,
            _: Request<pb::HeartbeatRequest>,
        ) -> Result<Response<pb::HeartbeatResponse>, Status> {
            Err(Status::unimplemented("mock"))
        }

        type ControlStreamStream = ReceiverStream<Result<pb::ControlCommand, Status>>;
        async fn control_stream(
            &self,
            _: Request<pb::ControlSubscribeRequest>,
        ) -> Result<Response<Self::ControlStreamStream>, Status> {
            Err(Status::unimplemented("mock"))
        }

        async fn stream_metrics(
            &self,
            _: Request<Streaming<pb::MetricsDeltaMsg>>,
        ) -> Result<Response<pb::MetricsAck>, Status> {
            Err(Status::unimplemented("mock"))
        }

        async fn scale_rate(
            &self,
            req: Request<pb::ScaleRateRequest>,
        ) -> Result<Response<pb::ControlAck>, Status> {
            let rate = req.into_inner().new_rate_per_sec;
            Ok(Response::new(pb::ControlAck {
                ok: true,
                delivered_workers: 1,
                message: format!("scaled rate to {rate} rps"),
            }))
        }

        async fn stop(
            &self,
            _: Request<pb::StopRequest>,
        ) -> Result<Response<pb::ControlAck>, Status> {
            if !self.stop_delay.is_zero() {
                tokio::time::sleep(self.stop_delay).await;
            }
            self.stop_calls.fetch_add(1, Ordering::SeqCst);
            Ok(Response::new(pb::ControlAck {
                ok: true,
                delivered_workers: 1,
                message: "stopped".to_string(),
            }))
        }

        async fn force_stop(
            &self,
            _: Request<pb::StopRequest>,
        ) -> Result<Response<pb::ControlAck>, Status> {
            self.force_stop_calls.fetch_add(1, Ordering::SeqCst);
            Ok(Response::new(pb::ControlAck {
                ok: true,
                delivered_workers: 1,
                message: "force stopped".to_string(),
            }))
        }

        async fn pause(
            &self,
            _: Request<pb::PauseRequest>,
        ) -> Result<Response<pb::ControlAck>, Status> {
            if let Some(err) = &self.pause_error {
                return Err(Status::failed_precondition(err.clone()));
            }
            Ok(Response::new(pb::ControlAck {
                ok: true,
                delivered_workers: 1,
                message: "paused".to_string(),
            }))
        }

        async fn resume(
            &self,
            _: Request<pb::ResumeRequest>,
        ) -> Result<Response<pb::ControlAck>, Status> {
            Ok(Response::new(pb::ControlAck {
                ok: true,
                delivered_workers: 1,
                message: "resumed".to_string(),
            }))
        }

        type ObserveClusterStream = ReceiverStream<Result<pb::ClusterLiveEvent, Status>>;
        async fn observe_cluster(
            &self,
            _: Request<pb::ObserveClusterRequest>,
        ) -> Result<Response<Self::ObserveClusterStream>, Status> {
            let call_idx = self.observe_calls.fetch_add(1, Ordering::SeqCst);
            let (tx, rx) = mpsc::channel(8);
            let ev = pb::ClusterLiveEvent {
                run_id: "mock-run".to_string(),
                timestamp_unix_ms: 1_000 + call_idx as u64,
                status: "running".to_string(),
                target_rate_per_sec: if call_idx == 0 { 100 } else { 200 },
                ..Default::default()
            };
            let _ = tx.send(Ok(ev)).await;
            if self.drop_first_observe && call_idx == 0 {
                // Drop `tx` immediately so the client observes EOF after the 1st frame.
            } else {
                self.held_senders.lock().unwrap().push(tx);
            }
            Ok(Response::new(ReceiverStream::new(rx)))
        }

        type StreamFeederBundleStream = ReceiverStream<Result<pb::FeederBundleChunk, Status>>;
        async fn stream_feeder_bundle(
            &self,
            _: Request<pb::FeederBundleRequest>,
        ) -> Result<Response<Self::StreamFeederBundleStream>, Status> {
            Err(Status::unimplemented("mock"))
        }

        type StreamProtoBundleStream = ReceiverStream<Result<pb::ProtoBundleChunk, Status>>;
        async fn stream_proto_bundle(
            &self,
            _: Request<pb::ProtoBundleRequest>,
        ) -> Result<Response<Self::StreamProtoBundleStream>, Status> {
            Err(Status::unimplemented("mock"))
        }

        type StreamWasmBundleStream = ReceiverStream<Result<pb::WasmBundleChunk, Status>>;
        async fn stream_wasm_bundle(
            &self,
            _: Request<pb::WasmBundleRequest>,
        ) -> Result<Response<Self::StreamWasmBundleStream>, Status> {
            Err(Status::unimplemented("mock"))
        }

        async fn lease_unique_batch(
            &self,
            _: Request<pb::LeaseUniqueBatchRequest>,
        ) -> Result<Response<pb::LeaseUniqueBatchResponse>, Status> {
            Err(Status::unimplemented("mock"))
        }

        async fn ack_unique_batch(
            &self,
            _: Request<pb::AckUniqueBatchRequest>,
        ) -> Result<Response<pb::AckUniqueBatchResponse>, Status> {
            Err(Status::unimplemented("mock"))
        }
    }

    pub(super) async fn spawn_mock_mtls_server(
        svc: MockCluster,
    ) -> (
        EndpointSecurityConfig,
        watch::Sender<bool>,
        tokio::task::JoinHandle<()>,
    ) {
        loadbench_core::transport::install_rustls_ring_provider();
        let pki = generate_cluster_pki_in_memory(&[]).expect("generate test PKI");
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
            .await
            .expect("bind loopback");
        let addr = listener.local_addr().unwrap();
        let incoming = TcpListenerStream::new(listener);

        let tls = ServerTlsConfig::new()
            .identity(Identity::from_pem(
                &pki.coordinator.cert_pem,
                &pki.coordinator.key_pem,
            ))
            .client_ca_root(Certificate::from_pem(&pki.ca.cert_pem));
        let (shutdown_tx, mut shutdown_rx) = watch::channel(false);
        let server_handle = tokio::spawn(async move {
            let _ = Server::builder()
                .tls_config(tls)
                .expect("tls config")
                .add_service(ClusterServiceServer::new(svc))
                .serve_with_incoming_shutdown(incoming, async move {
                    while !*shutdown_rx.borrow() {
                        if shutdown_rx.changed().await.is_err() {
                            break;
                        }
                    }
                })
                .await;
        });

        let security = EndpointSecurityConfig {
            endpoint: format!("https://127.0.0.1:{}", addr.port()),
            token: None,
            allow_insecure_http: false,
            ca_cert_pem: Some(pki.ca.cert_pem.clone().into_bytes()),
            client_cert_pem: Some(pki.operator.cert_pem.clone().into_bytes()),
            client_key_pem: Some(pki.operator.key_pem.clone().into_bytes()),
            ca_pin_sha256: Some(pki.ca.fingerprint_sha256.clone()),
        };
        (security, shutdown_tx, server_handle)
    }
}

#[cfg(feature = "tui")]
#[tokio::test]
async fn attach_tui_controller_flushes_stop_when_dropped_and_awaited() {
    use std::sync::atomic::Ordering;

    let svc = mock_mtls::MockCluster {
        stop_delay: Duration::from_millis(50),
        ..Default::default()
    };
    let stop_calls = Arc::clone(&svc.stop_calls);
    let held_senders = Arc::clone(&svc.held_senders);
    let (security, shutdown_tx, server_handle) = mock_mtls::spawn_mock_mtls_server(svc).await;

    let remote = connect_remote(&security, "mock-run".to_string())
        .await
        .expect("connect_remote");
    let control = ClusterControl::Attach(remote);
    let (controller, controller_handle) = attach_tui_controller(&control, &security.endpoint);

    controller
        .apply(crate::tui::ControlAction::Stop)
        .expect("queue Stop");
    drop(controller);

    tokio::time::timeout(Duration::from_secs(2), controller_handle)
        .await
        .expect("controller handle must finish within timeout")
        .expect("controller task join");
    assert_eq!(stop_calls.load(Ordering::SeqCst), 1);

    drop(control);
    held_senders.lock().unwrap().clear();
    let _ = shutdown_tx.send(true);
    tokio::time::timeout(Duration::from_secs(2), server_handle)
        .await
        .expect("server shutdown timeout")
        .expect("server task panicked");
}

#[cfg(feature = "tui")]
#[tokio::test]
async fn attach_tui_controller_reports_rpc_failure_to_drain_outcomes() {
    let svc = mock_mtls::MockCluster {
        pause_error: Some("no active run to pause".to_string()),
        ..Default::default()
    };
    let held_senders = Arc::clone(&svc.held_senders);
    let (security, shutdown_tx, server_handle) = mock_mtls::spawn_mock_mtls_server(svc).await;

    let remote = connect_remote(&security, "mock-run".to_string())
        .await
        .expect("connect_remote");
    let control = ClusterControl::Attach(remote);
    let (controller, controller_handle) = attach_tui_controller(&control, &security.endpoint);

    controller
        .apply(crate::tui::ControlAction::Pause)
        .expect("queue Pause");

    let mut drained = Vec::new();
    for _ in 0..40 {
        drained = controller.drain_outcomes();
        if !drained.is_empty() {
            break;
        }
        tokio::time::sleep(Duration::from_millis(25)).await;
    }
    assert_eq!(drained.len(), 1);
    assert_eq!(drained[0].0, crate::tui::ControlAction::Pause);
    let err = drained[0]
        .1
        .as_ref()
        .expect_err("Pause RPC failure must be forwarded");
    assert!(
        err.contains("no active run to pause"),
        "unexpected error: {err}"
    );

    drop(controller);
    let _ = tokio::time::timeout(Duration::from_secs(2), controller_handle).await;
    drop(control);
    held_senders.lock().unwrap().clear();
    let _ = shutdown_tx.send(true);
    tokio::time::timeout(Duration::from_secs(2), server_handle)
        .await
        .expect("server shutdown timeout")
        .expect("server task panicked");
}

#[tokio::test]
async fn remote_cluster_surfaces_observe_disconnect_and_clears_on_fresh_frame() {
    let svc = mock_mtls::MockCluster {
        drop_first_observe: true,
        ..Default::default()
    };
    let held_senders = Arc::clone(&svc.held_senders);
    let (security, shutdown_tx, server_handle) = mock_mtls::spawn_mock_mtls_server(svc).await;

    let remote = connect_remote(&security, "mock-run".to_string())
        .await
        .expect("connect_remote");
    let mut err_rx = remote.observe_error();

    let temp_dir =
        std::env::temp_dir().join(format!("lb_attach_stale_test_{}", uuid::Uuid::new_v4()));
    std::fs::create_dir_all(&temp_dir).unwrap();
    let cfg = crate::ui::config_from_args(&UiArgs {
        runs_dir: Some(temp_dir.clone()),
        ..UiArgs::default()
    })
    .unwrap();
    let dash_state = DashboardState::try_new(cfg).unwrap().with_backend(
        DashboardMode::Attach,
        ControlBackend::Cluster(ClusterControl::Attach(remote.clone())),
    );
    let mut events_rx = dash_state.events_tx.subscribe();
    let (pump_shutdown_tx, pump_shutdown_rx) = watch::channel(false);
    let pump_handle = spawn_dashboard_pump(
        ClusterControl::Attach(remote.clone()),
        dash_state.clone(),
        pump_shutdown_rx,
    );

    let mut saw_disconnected = false;
    let mut saw_recovered = false;
    let deadline = tokio::time::Instant::now() + Duration::from_secs(5);
    while tokio::time::Instant::now() < deadline && (!saw_disconnected || !saw_recovered) {
        if let Ok(Ok(ev)) = tokio::time::timeout(Duration::from_millis(100), events_rx.recv()).await
        {
            if ev.status == "disconnected" && ev.upstream_error.is_some() {
                saw_disconnected = true;
            } else if saw_disconnected
                && ev.status == "running"
                && ev.target_rps == 200
                && ev.upstream_error.is_none()
            {
                saw_recovered = true;
            }
        }
        if !saw_disconnected && err_rx.borrow_and_update().is_some() {
            let snap = dash_state.live_metrics.read().await.clone();
            if snap.status == "disconnected" && snap.upstream_error.is_some() {
                saw_disconnected = true;
            }
        }
        if saw_disconnected && !saw_recovered && err_rx.borrow_and_update().is_none() {
            let snap = dash_state.live_metrics.read().await.clone();
            if snap.status == "running" && snap.target_rps == 200 && snap.upstream_error.is_none() {
                saw_recovered = true;
            }
        }
    }

    assert!(
        saw_disconnected,
        "expected dashboard event with status=disconnected and upstream_error=Some"
    );
    assert!(
        saw_recovered,
        "expected observe_error to clear and status=running target_rps=200 after reconnect"
    );
    assert_eq!(*remote.observe_error().borrow(), None);

    let _ = pump_shutdown_tx.send(true);
    let _ = tokio::time::timeout(Duration::from_secs(2), pump_handle).await;
    drop(events_rx);
    drop(err_rx);
    drop(dash_state);
    drop(remote);
    held_senders.lock().unwrap().clear();
    let _ = shutdown_tx.send(true);
    tokio::time::timeout(Duration::from_secs(2), server_handle)
        .await
        .expect("server shutdown timeout")
        .expect("server task panicked");
    let _ = std::fs::remove_dir_all(&temp_dir);
}

#[tokio::test]
async fn dropping_remote_cluster_terminates_observe_cluster_stream() {
    let svc = mock_mtls::MockCluster::default();
    let held_senders = Arc::clone(&svc.held_senders);
    let (security, shutdown_tx, server_handle) = mock_mtls::spawn_mock_mtls_server(svc).await;

    let remote = connect_remote(&security, "mock-run".to_string())
        .await
        .expect("connect_remote");

    let sender = {
        let guard = held_senders.lock().unwrap();
        assert_eq!(guard.len(), 1, "expected one open ObserveCluster sender");
        guard[0].clone()
    };
    assert!(
        !sender.is_closed(),
        "ObserveCluster stream should remain open while RemoteCluster is alive"
    );

    drop(remote);

    tokio::time::timeout(Duration::from_secs(2), sender.closed())
        .await
        .expect("ObserveCluster stream must close when RemoteCluster is dropped");

    held_senders.lock().unwrap().clear();
    let _ = shutdown_tx.send(true);
    tokio::time::timeout(Duration::from_secs(2), server_handle)
        .await
        .expect("server shutdown timeout")
        .expect("server task panicked");
}

#[cfg(feature = "tui")]
#[tokio::test]
async fn apply_tui_action_force_stop_dispatches_force_stop_rpc() {
    use std::sync::atomic::Ordering;

    let svc = mock_mtls::MockCluster::default();
    let stop_calls = Arc::clone(&svc.stop_calls);
    let force_stop_calls = Arc::clone(&svc.force_stop_calls);
    let held_senders = Arc::clone(&svc.held_senders);
    let (security, shutdown_tx, server_handle) = mock_mtls::spawn_mock_mtls_server(svc).await;

    let remote = connect_remote(&security, "mock-run".to_string())
        .await
        .expect("connect_remote");
    let control = ClusterControl::Attach(remote);

    assert_eq!(
        apply_tui_action(&control, crate::tui::ControlAction::Stop)
            .await
            .unwrap(),
        1
    );
    assert_eq!(stop_calls.load(Ordering::SeqCst), 1);
    assert_eq!(force_stop_calls.load(Ordering::SeqCst), 0);

    assert_eq!(
        apply_tui_action(&control, crate::tui::ControlAction::ForceStop)
            .await
            .unwrap(),
        1
    );
    assert_eq!(stop_calls.load(Ordering::SeqCst), 1);
    assert_eq!(force_stop_calls.load(Ordering::SeqCst), 1);

    assert_eq!(
        apply_tui_action(
            &control,
            crate::tui::ControlAction::Interrupt { hard: true }
        )
        .await
        .unwrap(),
        1
    );
    assert_eq!(stop_calls.load(Ordering::SeqCst), 1);
    assert_eq!(force_stop_calls.load(Ordering::SeqCst), 2);

    drop(control);
    held_senders.lock().unwrap().clear();
    let _ = shutdown_tx.send(true);
    tokio::time::timeout(Duration::from_secs(2), server_handle)
        .await
        .expect("server shutdown timeout")
        .expect("server task panicked");
}

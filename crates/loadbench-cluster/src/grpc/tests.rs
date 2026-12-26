//! Unit tests for cluster gRPC coordinator, worker session, and feature conversions.

use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{Duration, Instant};

use loadbench_core::config::{CompiledFeatures, Spec};
use loadbench_core::thresholds::AbortOnEvaluator;
use tokio::sync::{mpsc, watch};
use tonic::{Request, Response, Status};

use super::coordinator::RegisteredWorker;
use super::worker::{
    clamp_optional_u64, execute_worker_spec_run, join_run_task, start_run_max_in_flight,
    start_run_max_rps,
};
use super::*;
use crate::coordinator::{ClusterWorkload, OnWorkerDrop, WorkerDropAction};
use crate::pb::cluster_service_client::ClusterServiceClient;
use crate::pb::{
    CompiledFeatures as PbCompiledFeatures, ControlAck, ControlCommand, ControlSubscribeRequest,
    HeartbeatRequest, HeartbeatResponse, MetricsAck, MetricsDeltaMsg, PauseRequest,
    RegisterWorkerRequest, RegisterWorkerResponse, ResumeRequest, ScaleRateRequest,
    StartRunCommand, StopRequest,
};
use crate::{ClusterError, WorkerPolicyCeiling};

#[cfg(all(test, not(feature = "llm")))]
mod slim_llm_guard_tests {
    use super::*;
    use loadbench_core::config::{EnvOptions, ProcessEnv, validate_str_with_env};

    #[tokio::test]
    async fn slim_worker_execute_worker_spec_run_rejects_cost_cap_and_operator_llm_flags() {
        let plain_yaml = r#"
version: "1"
kind: "http"
target: "http://127.0.0.1:8080"
phases:
  - name: "p"
    executor: "constant-vus"
    vus: 1
    duration: "1s"
scenarios:
  - name: "s"
    steps:
      - get: "/"
"#;
        let spec = validate_str_with_env(plain_yaml, &ProcessEnv, EnvOptions::default())
            .unwrap()
            .spec
            .unwrap();
        let spec_json = serde_json::to_string(&spec).unwrap();
        let channel = tonic::transport::Endpoint::from_static("http://127.0.0.1:9").connect_lazy();

        for (label, cap, managed, pricing) in [
            ("cost_cap", Some(1_000), false, Vec::new()),
            ("operator_managed", None, true, Vec::new()),
            (
                "operator_pricing",
                None,
                false,
                vec![crate::pb::LlmModelPricing {
                    model: "test-model".to_string(),
                    input_per_1m: 1_000,
                    output_per_1m: 2_000,
                    cached_per_1m: None,
                    reasoning_per_1m: None,
                }],
            ),
        ] {
            let (_tx, rx) = watch::channel(false);
            let err = execute_worker_spec_run(
                ClusterServiceClient::new(channel.clone()),
                "w-slim".to_string(),
                WorkerPolicyCeiling::default(),
                Arc::new(WorkerRuntimeState::new("w-slim")),
                StartRunCommand {
                    run_id: "r1".to_string(),
                    target_url: spec.target.clone(),
                    rate_per_sec: 1,
                    vus: 1,
                    max_in_flight: 1,
                    max_rps: 1,
                    max_in_flight_limit: Some(1),
                    max_rps_limit: Some(1),
                    duration_ms: 1_000,
                    start_at_unix_ms: 0,
                    global_vu_offset: 0,
                    spec_yaml: spec_json.clone(),
                    proto_bundle: None,
                    connections: None,
                    max_estimated_cost_nano_usd: cap,
                    llm_operator_managed: managed,
                    llm_operator_pricing: pricing,
                    feeder_shards: Vec::new(),
                    feeder_secrets: Vec::new(),
                    phase_allocations: Vec::new(),
                    feeder_bundles: Vec::new(),
                },
                1,
                Some(1),
                Some(1),
                None,
                WorkerSessionOptions::default(),
                rx,
                0,
            )
            .await
            .expect_err("slim worker must reject LLM cost/policy StartRunCommand");
            assert!(
                matches!(
                    err,
                    ClusterError::Config(loadbench_core::config::ConfigError::UnsupportedFeature {
                        feature: "llm",
                        ..
                    })
                ),
                "{label}: expected UnsupportedFeature(llm), got {err:?}"
            );
        }
    }
}

#[cfg(test)]
mod run_task_tests {
    use super::*;

    #[tokio::test]
    async fn join_run_task_aborts_a_slow_stopping_run_so_it_cannot_outlive_the_session() {
        let state = Arc::new(WorkerRuntimeState::new("w-slow"));
        let generation = state.begin_run_generation();
        let task_state = Arc::clone(&state);
        // A run that ignores its graceful stop for far longer than the grace period and
        // would then mark itself complete.
        let handle = tokio::spawn(async move {
            tokio::time::sleep(Duration::from_millis(300)).await;
            task_state.run_completed.store(true, Ordering::SeqCst);
            task_state.complete_run(generation);
        });
        let started = Instant::now();
        join_run_task(handle, Duration::from_millis(50)).await;
        assert!(started.elapsed() < Duration::from_millis(250));
        // The next session starts; the old task is gone and never touches its state.
        state.reset().await;
        let _next = state.begin_run_generation();
        tokio::time::sleep(Duration::from_millis(500)).await;
        assert!(!state.run_completed.load(Ordering::SeqCst));
    }

    #[tokio::test]
    async fn join_run_task_waits_for_a_prompt_run() {
        let done = Arc::new(AtomicBool::new(false));
        let d = Arc::clone(&done);
        let handle = tokio::spawn(async move {
            tokio::time::sleep(Duration::from_millis(20)).await;
            d.store(true, Ordering::SeqCst);
        });
        join_run_task(handle, Duration::from_secs(5)).await;
        assert!(done.load(Ordering::SeqCst));
    }
}

#[cfg(test)]
mod safety_abort_tests {
    use super::*;
    use loadbench_core::config::AbortOnConfig;

    fn state(on_worker_drop: OnWorkerDrop, abort_on: Option<AbortOnEvaluator>) -> CoordinatorState {
        CoordinatorState::with_options(
            "run-safety",
            Duration::from_millis(100),
            None,
            on_worker_drop,
            abort_on,
        )
    }

    #[tokio::test]
    async fn operator_stop_is_not_a_safety_abort() {
        let s = state(OnWorkerDrop::Abort, None);
        assert!(!s.safety_aborted().await);
        let _ = s.broadcast_stop("run-safety", "operator stop").await;
        assert!(s.is_stopped());
        assert!(!s.safety_aborted().await);
    }

    #[tokio::test]
    async fn worker_drop_abort_is_a_safety_abort_but_continue_is_not() {
        let s = state(OnWorkerDrop::Continue, None);
        let _ = s.handle_worker_drop("w-1").await;
        assert!(!s.safety_aborted().await);

        let s = state(OnWorkerDrop::Abort, None);
        let action = s.handle_worker_drop("w-1").await;
        assert!(matches!(action, WorkerDropAction::Abort { .. }));
        assert!(s.safety_aborted().await);
    }

    #[tokio::test]
    async fn llm_cost_cap_is_a_safety_abort() {
        let s = state(OnWorkerDrop::Continue, None);
        assert!(s.record_worker_llm_cost("w-1", 0, true).is_some());
        assert!(s.safety_aborted().await);
    }

    #[tokio::test]
    async fn global_abort_on_trip_is_a_safety_abort() {
        let eval = AbortOnEvaluator::from_config(&AbortOnConfig {
            error_rate: 0.2,
            window: "10s".to_string(),
            min_samples: Some(3),
        })
        .expect("valid abort_on");
        let s = state(OnWorkerDrop::Continue, Some(eval));
        let decision = s
            .planner
            .lock()
            .await
            .evaluate_global_abort_on(Instant::now(), 10, 10)
            .expect("abort_on configured");
        assert!(decision.tripped);
        assert!(s.safety_aborted().await);
    }

    #[tokio::test]
    async fn terminal_abort_emits_aborted_live_event_without_safety_abort() {
        let s = state(OnWorkerDrop::Continue, None);
        {
            let mut dispatched = s.dispatched_workers.write().await;
            dispatched.insert("w-1".to_string());
            dispatched.insert("w-2".to_string());
            s.run_dispatched.store(true, Ordering::SeqCst);
        }
        {
            let mut merger = s.merger.lock().await;
            merger
                .merge_delta(&MetricsDeltaMsg {
                    worker_id: "w-1".to_string(),
                    run_id: "run-safety".to_string(),
                    bucket_seq: 1,
                    is_final: true,
                    ..MetricsDeltaMsg::default()
                })
                .expect("merge final delta for w-1");
        }

        assert!(!s.all_workers_finished().await);
        let missing = s.missing_final_frame_count().await;
        assert_eq!(missing, 1);

        let reason =
            format!("completion deadline exceeded: {missing} worker(s) missing final metrics");
        s.mark_terminal_aborted(reason.clone());

        assert!(s.is_stopped());
        assert!(!s.safety_aborted().await);
        assert!(!s.all_workers_finished().await);

        let ev = s.live_event().await;
        assert_eq!(ev.status, "aborted");
        assert_eq!(ev.abort_reason, reason);
    }
}

#[cfg(test)]
mod ceiling_presence_tests {
    use super::*;
    use loadbench_core::config::{EnvOptions, ProcessEnv, validate_str_with_env};

    fn parse_http_spec(extra: &str) -> Spec {
        let yaml = format!(
            "version: \"1\"\nkind: \"http\"\ntarget: \"http://127.0.0.1:8080\"\n{extra}phases:\n  - name: \"p1\"\n    executor: \"constant-vus\"\n    vus: 4\n    duration: \"1s\"\nscenarios:\n  - name: \"s1\"\n    steps:\n      - get: \"/\"\n"
        );
        validate_str_with_env(&yaml, &ProcessEnv, EnvOptions::default())
            .unwrap()
            .spec
            .unwrap()
    }

    #[test]
    fn start_run_ceiling_helpers_distinguish_some_zero_from_absent() {
        let absent = StartRunCommand::default();
        assert_eq!(start_run_max_in_flight(&absent), None);
        assert_eq!(start_run_max_rps(&absent), None);

        let legacy = StartRunCommand {
            max_in_flight: 10,
            max_rps: 20,
            ..StartRunCommand::default()
        };
        assert_eq!(start_run_max_in_flight(&legacy), Some(10));
        assert_eq!(start_run_max_rps(&legacy), Some(20));

        let explicit_zero = StartRunCommand {
            max_in_flight: 0,
            max_rps: 0,
            max_in_flight_limit: Some(0),
            max_rps_limit: Some(0),
            ..StartRunCommand::default()
        };
        assert_eq!(start_run_max_in_flight(&explicit_zero), Some(0));
        assert_eq!(start_run_max_rps(&explicit_zero), Some(0));

        assert_eq!(clamp_optional_u64(None, None), None);
        assert_eq!(clamp_optional_u64(Some(0), None), Some(0));
        assert_eq!(clamp_optional_u64(None, Some(0)), Some(0));
        assert_eq!(clamp_optional_u64(Some(5), Some(2)), Some(2));
        assert_eq!(clamp_optional_u64(Some(0), Some(10)), Some(0));
    }

    #[test]
    fn apply_slice_to_worker_spec_preserves_none_zero_and_positive_ceilings() {
        // 1. None leaves spec and phase ceilings untouched (absent remains absent).
        let mut uncapped = parse_http_spec("");
        apply_slice_to_worker_spec(&mut uncapped, 0, 2, None, None);
        assert_eq!(uncapped.phases[0].max_in_flight, None);
        assert_eq!(uncapped.safety.max_in_flight, None);
        assert_eq!(uncapped.safety.max_rps, None);

        // 2. None does not erase existing spec-level ceilings.
        let mut spec_capped = parse_http_spec("safety:\n  max_in_flight: 8\n  max_rps: 50\n");
        apply_slice_to_worker_spec(&mut spec_capped, 0, 2, None, None);
        assert_eq!(spec_capped.phases[0].max_in_flight, None);
        assert_eq!(spec_capped.safety.max_in_flight, Some(8));
        assert_eq!(spec_capped.safety.max_rps, Some(50));

        // 3. Some(0) enforces zero ceiling on phases and spec safety even when spec has none.
        let mut zero_capped = parse_http_spec("");
        apply_slice_to_worker_spec(&mut zero_capped, 0, 2, Some(0), Some(0));
        assert_eq!(zero_capped.phases[0].max_in_flight, Some(0));
        assert_eq!(zero_capped.safety.max_in_flight, Some(0));
        assert_eq!(zero_capped.safety.max_rps, Some(0));

        // 4. Some(n) clamps against tighter spec limits and sets missing ones.
        let mut positive_capped = parse_http_spec("safety:\n  max_in_flight: 10\n  max_rps: 3\n");
        apply_slice_to_worker_spec(&mut positive_capped, 0, 2, Some(4), Some(12));
        assert_eq!(positive_capped.phases[0].max_in_flight, Some(4));
        assert_eq!(positive_capped.safety.max_in_flight, Some(4));
        assert_eq!(positive_capped.safety.max_rps, Some(3));
    }
}

#[cfg(test)]
mod metrics_ack_and_sharding_tests {
    use super::*;
    use loadbench_core::config::{EnvOptions, ProcessEnv, validate_str_with_env};

    #[derive(Clone, Copy)]
    enum MockStreamMode {
        Unavailable,
        RejectedAck,
        StaleAck,
        HangPastDeadline,
        AcceptValid,
    }

    struct MockMetricsClusterService {
        mode: MockStreamMode,
    }

    #[tonic::async_trait]
    impl crate::pb::cluster_service_server::ClusterService for MockMetricsClusterService {
        type ControlStreamStream =
            tokio_stream::wrappers::ReceiverStream<Result<ControlCommand, Status>>;
        type StreamFeederBundleStream =
            tokio_stream::wrappers::ReceiverStream<Result<crate::pb::FeederBundleChunk, Status>>;
        type StreamProtoBundleStream =
            tokio_stream::wrappers::ReceiverStream<Result<crate::pb::ProtoBundleChunk, Status>>;
        type StreamWasmBundleStream =
            tokio_stream::wrappers::ReceiverStream<Result<crate::pb::WasmBundleChunk, Status>>;
        type ObserveClusterStream =
            tokio_stream::wrappers::ReceiverStream<Result<crate::pb::ClusterLiveEvent, Status>>;

        async fn register_worker(
            &self,
            _request: Request<RegisterWorkerRequest>,
        ) -> Result<Response<RegisterWorkerResponse>, Status> {
            Err(Status::unimplemented("unused"))
        }

        async fn heartbeat(
            &self,
            _request: Request<HeartbeatRequest>,
        ) -> Result<Response<HeartbeatResponse>, Status> {
            Err(Status::unimplemented("unused"))
        }

        async fn control_stream(
            &self,
            _request: Request<ControlSubscribeRequest>,
        ) -> Result<Response<Self::ControlStreamStream>, Status> {
            Err(Status::unimplemented("unused"))
        }

        async fn stream_metrics(
            &self,
            request: Request<tonic::Streaming<MetricsDeltaMsg>>,
        ) -> Result<Response<MetricsAck>, Status> {
            let mut stream = request.into_inner();
            let mut last_seq = 0u64;
            match self.mode {
                MockStreamMode::Unavailable => {
                    return Err(Status::unavailable("coordinator shutting down"));
                }
                MockStreamMode::HangPastDeadline => {
                    while let Ok(Some(_)) = stream.message().await {}
                    tokio::time::sleep(Duration::from_secs(5)).await;
                    return Ok(Response::new(MetricsAck {
                        last_bucket_seq: last_seq,
                        accepted: true,
                    }));
                }
                MockStreamMode::RejectedAck
                | MockStreamMode::StaleAck
                | MockStreamMode::AcceptValid => {
                    while let Some(msg) = stream.message().await? {
                        last_seq = msg.bucket_seq;
                    }
                }
            }
            match self.mode {
                MockStreamMode::RejectedAck => Ok(Response::new(MetricsAck {
                    last_bucket_seq: last_seq,
                    accepted: false,
                })),
                MockStreamMode::StaleAck => Ok(Response::new(MetricsAck {
                    last_bucket_seq: last_seq.saturating_sub(1),
                    accepted: true,
                })),
                MockStreamMode::AcceptValid => Ok(Response::new(MetricsAck {
                    last_bucket_seq: last_seq,
                    accepted: true,
                })),
                MockStreamMode::Unavailable | MockStreamMode::HangPastDeadline => unreachable!(),
            }
        }

        async fn scale_rate(
            &self,
            _request: Request<ScaleRateRequest>,
        ) -> Result<Response<ControlAck>, Status> {
            Err(Status::unimplemented("unused"))
        }

        async fn pause(
            &self,
            _request: Request<PauseRequest>,
        ) -> Result<Response<ControlAck>, Status> {
            Err(Status::unimplemented("unused"))
        }

        async fn resume(
            &self,
            _request: Request<ResumeRequest>,
        ) -> Result<Response<ControlAck>, Status> {
            Err(Status::unimplemented("unused"))
        }

        async fn stop(
            &self,
            _request: Request<StopRequest>,
        ) -> Result<Response<ControlAck>, Status> {
            Err(Status::unimplemented("unused"))
        }

        async fn force_stop(
            &self,
            _request: Request<StopRequest>,
        ) -> Result<Response<ControlAck>, Status> {
            Err(Status::unimplemented("unused"))
        }

        async fn stream_feeder_bundle(
            &self,
            _request: Request<crate::pb::FeederBundleRequest>,
        ) -> Result<Response<Self::StreamFeederBundleStream>, Status> {
            Err(Status::unimplemented("unused"))
        }

        async fn stream_proto_bundle(
            &self,
            _request: Request<crate::pb::ProtoBundleRequest>,
        ) -> Result<Response<Self::StreamProtoBundleStream>, Status> {
            Err(Status::unimplemented("unused"))
        }

        async fn stream_wasm_bundle(
            &self,
            _request: Request<crate::pb::WasmBundleRequest>,
        ) -> Result<Response<Self::StreamWasmBundleStream>, Status> {
            Err(Status::unimplemented("unused"))
        }

        async fn lease_unique_batch(
            &self,
            _request: Request<crate::pb::LeaseUniqueBatchRequest>,
        ) -> Result<Response<crate::pb::LeaseUniqueBatchResponse>, Status> {
            Err(Status::unimplemented("unused"))
        }

        async fn ack_unique_batch(
            &self,
            _request: Request<crate::pb::AckUniqueBatchRequest>,
        ) -> Result<Response<crate::pb::AckUniqueBatchResponse>, Status> {
            Err(Status::unimplemented("unused"))
        }

        async fn observe_cluster(
            &self,
            _request: Request<crate::pb::ObserveClusterRequest>,
        ) -> Result<Response<Self::ObserveClusterStream>, Status> {
            Err(Status::unimplemented("unused"))
        }
    }

    async fn spawn_mock_cluster(
        mode: MockStreamMode,
    ) -> (
        ClusterServiceClient<tonic::transport::Channel>,
        tokio::task::JoinHandle<()>,
    ) {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let incoming = tokio_stream::wrappers::TcpListenerStream::new(listener);
        let handle = tokio::spawn(async move {
            let _ = tonic::transport::Server::builder()
                .add_service(
                    crate::pb::cluster_service_server::ClusterServiceServer::new(
                        MockMetricsClusterService { mode },
                    ),
                )
                .serve_with_incoming(incoming)
                .await;
        });
        let client = ClusterServiceClient::connect(format!("http://{addr}"))
            .await
            .unwrap();
        (client, handle)
    }

    fn zero_work_spec_json(with_failing_setup: bool) -> (String, String) {
        let setup_yaml = if with_failing_setup {
            "setup:\n  - get: \"http://127.0.0.1:1/fail\"\n"
        } else {
            ""
        };
        let yaml = format!(
            "version: \"1\"\nkind: \"http\"\ntarget: \"http://127.0.0.1:1\"\n{setup_yaml}phases:\n  - name: \"p1\"\n    executor: \"constant-vus\"\n    vus: 1\n    max_in_flight: 0\n    duration: \"10ms\"\nscenarios:\n  - name: \"s1\"\n    steps:\n      - get: \"/\"\n"
        );
        let spec = validate_str_with_env(&yaml, &ProcessEnv, EnvOptions::default())
            .unwrap()
            .spec
            .unwrap();
        let target = spec.target.clone();
        let worker_spec = crate::data_sync::prepare_worker_spec(&spec).unwrap();
        let spec_yaml = serde_json::to_string(&worker_spec).unwrap();
        (target, spec_yaml)
    }

    fn test_start_cmd(target_url: String, spec_yaml: String) -> StartRunCommand {
        StartRunCommand {
            run_id: "r-ack".to_string(),
            target_url,
            rate_per_sec: 0,
            vus: 1,
            max_in_flight: 0,
            max_rps: 0,
            max_in_flight_limit: Some(0),
            max_rps_limit: None,
            duration_ms: 10,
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
        }
    }

    #[tokio::test]
    async fn worker_requires_final_metrics_ack_before_recording_completion() {
        let (target, spec_yaml) = zero_work_spec_json(false);

        for mode in [
            MockStreamMode::Unavailable,
            MockStreamMode::RejectedAck,
            MockStreamMode::StaleAck,
            MockStreamMode::HangPastDeadline,
        ] {
            let (client, srv_handle) = spawn_mock_cluster(mode).await;
            let runtime_state = Arc::new(WorkerRuntimeState::new("w1"));
            let (_tx, rx) = watch::channel(false);
            let opts = WorkerSessionOptions {
                metrics_ack_timeout: Some(Duration::from_millis(120)),
                ..Default::default()
            };
            let err = execute_worker_spec_run(
                client,
                "w1".to_string(),
                WorkerPolicyCeiling::default(),
                Arc::clone(&runtime_state),
                test_start_cmd(target.clone(), spec_yaml.clone()),
                0,
                Some(0),
                None,
                None,
                opts,
                rx,
                0,
            )
            .await
            .expect_err("worker must fail when MetricsAck is missing/rejected/stale/timed out");

            assert!(
                !runtime_state.run_completed.load(Ordering::SeqCst),
                "run_completed must remain false on ack failure"
            );
            assert!(
                crate::worker_reset::is_recoverable_session_error(&err),
                "transient metrics upload/ack failure must be recoverable: {err:?}"
            );
            srv_handle.abort();
        }

        // Valid MetricsAck marks run_completed = true.
        let (client, srv_handle) = spawn_mock_cluster(MockStreamMode::AcceptValid).await;
        let runtime_state = Arc::new(WorkerRuntimeState::new("w1"));
        let (_tx, rx) = watch::channel(false);
        execute_worker_spec_run(
            client,
            "w1".to_string(),
            WorkerPolicyCeiling::default(),
            Arc::clone(&runtime_state),
            test_start_cmd(target, spec_yaml),
            0,
            Some(0),
            None,
            None,
            WorkerSessionOptions::default(),
            rx,
            0,
        )
        .await
        .expect("valid MetricsAck must succeed");
        assert!(runtime_state.run_completed.load(Ordering::SeqCst));
        srv_handle.abort();
    }

    #[tokio::test]
    async fn dual_failure_preserves_cluster_error_runner_and_does_not_complete_run() {
        let yaml = "version: \"1\"\nkind: \"http\"\ntarget: \"http://127.0.0.1:1\"\nphases:\n  - name: \"p1\"\n    executor: \"constant-vus\"\n    vus: 1\n    max_in_flight: 0\n    duration: \"10ms\"\nscenarios:\n  - name: \"s1\"\n    steps:\n      - get: \"/fail\"\n";
        let spec = validate_str_with_env(yaml, &ProcessEnv, EnvOptions::default())
            .unwrap()
            .spec
            .unwrap();
        let target = spec.target.clone();
        let mut worker_spec = crate::data_sync::prepare_worker_spec(&spec).unwrap();
        // Force `runner.run(false)` to fail in `build_phase_schedule` with `RunnerError::Config`.
        worker_spec.phases[0].duration = "invalid-duration".to_string();
        let spec_yaml = serde_json::to_string(&worker_spec).unwrap();

        let (client, srv_handle) = spawn_mock_cluster(MockStreamMode::Unavailable).await;
        let runtime_state = Arc::new(WorkerRuntimeState::new("w1"));
        let (_tx, rx) = watch::channel(false);
        let cmd = test_start_cmd(target, spec_yaml);
        let err = execute_worker_spec_run(
            client,
            "w1".to_string(),
            WorkerPolicyCeiling::default(),
            Arc::clone(&runtime_state),
            cmd,
            0,
            Some(0),
            None,
            None,
            WorkerSessionOptions::default(),
            rx,
            0,
        )
        .await
        .expect_err("dual failure must return Err");

        assert!(
            matches!(err, ClusterError::Runner(_)),
            "dual failure must preserve ClusterError::Runner, got {err:?}"
        );
        assert!(!runtime_state.run_completed.load(Ordering::SeqCst));
        srv_handle.abort();
    }

    #[tokio::test]
    async fn coordinator_feature_parity_rejects_old_worker_on_multiphase_but_allows_single_phase() {
        let single_yaml = "version: \"1\"\nkind: \"http\"\ntarget: \"http://127.0.0.1:8080\"\nphases:\n  - name: \"p1\"\n    executor: \"constant-vus\"\n    vus: 2\n    duration: \"1s\"\nscenarios:\n  - name: \"s1\"\n    steps:\n      - get: \"/\"\n";
        let multi_yaml = "version: \"1\"\nkind: \"http\"\ntarget: \"http://127.0.0.1:8080\"\nphases:\n  - name: \"p1\"\n    executor: \"constant-vus\"\n    vus: 1\n    duration: \"1s\"\n  - name: \"p2\"\n    executor: \"constant-vus\"\n    vus: 2\n    duration: \"1s\"\nscenarios:\n  - name: \"s1\"\n    steps:\n      - get: \"/\"\n";

        let state = Arc::new(CoordinatorState::new(
            "r-parity",
            Duration::from_secs(5),
            None,
        ));
        let (tx, _rx) = mpsc::channel(8);
        {
            let mut workers = state.workers.write().await;
            workers.insert(
                "w-old".to_string(),
                RegisteredWorker {
                    control_tx: Some(tx),
                    last_heartbeat_unix_ms: unix_ms_now(),
                    active_vus: 0,
                    sent_requests: 0,
                    features: CompiledFeatures::current(),
                    feeder_sharding: true,
                    per_phase_sharding: false,
                    strict_feeder_bundles: false,
                },
            );
        }

        let multi_spec = validate_str_with_env(multi_yaml, &ProcessEnv, EnvOptions::default())
            .unwrap()
            .spec
            .unwrap();
        let multi_cmd = StartRunCommand {
            run_id: "r-parity".to_string(),
            target_url: multi_spec.target.clone(),
            vus: 2,
            spec_yaml: serde_json::to_string(&multi_spec).unwrap(),
            ..StartRunCommand::default()
        };
        let err = state
            .prepare_start_run_slices_checked(
                &multi_cmd,
                ClusterWorkload {
                    rate_per_sec: 0,
                    vus: 2,
                    max_in_flight: None,
                    max_rps: None,
                    connections: None,
                },
                unix_ms_now(),
                false,
            )
            .await
            .expect_err("multi-phase spec must reject worker without per_phase_sharding");
        assert!(matches!(
            err,
            ClusterError::FeatureParityMismatch {
                ref worker_id,
                ref feature,
                ..
            } if worker_id == "w-old" && feature == "per-phase-sharding"
        ));

        let single_spec = validate_str_with_env(single_yaml, &ProcessEnv, EnvOptions::default())
            .unwrap()
            .spec
            .unwrap();
        let single_cmd = StartRunCommand {
            run_id: "r-parity".to_string(),
            target_url: single_spec.target.clone(),
            vus: 2,
            spec_yaml: serde_json::to_string(&single_spec).unwrap(),
            ..StartRunCommand::default()
        };
        state
            .prepare_start_run_slices_checked(
                &single_cmd,
                ClusterWorkload {
                    rate_per_sec: 0,
                    vus: 2,
                    max_in_flight: None,
                    max_rps: None,
                    connections: None,
                },
                unix_ms_now(),
                false,
            )
            .await
            .expect("single-phase spec must remain backward-compatible for older workers");
    }

    #[test]
    fn apply_phase_allocations_to_worker_spec_applies_exact_phase_targets_and_clamps_ceilings() {
        let yaml = "version: \"1\"\nkind: \"http\"\ntarget: \"http://127.0.0.1:8080\"\nphases:\n  - name: \"p1\"\n    executor: \"constant-vus\"\n    vus: 1\n    max_in_flight: 10\n    duration: \"1s\"\n  - name: \"p2\"\n    executor: \"ramping-arrival-rate\"\n    start_rate: 2\n    end_rate: 10\n    duration: \"1s\"\nscenarios:\n  - name: \"s1\"\n    steps:\n      - get: \"/\"\n";
        let mut spec = validate_str_with_env(yaml, &ProcessEnv, EnvOptions::default())
            .unwrap()
            .spec
            .unwrap();
        let allocs = vec![
            crate::pb::PhaseAllocation {
                vus: Some(0),
                max_in_flight: Some(4),
                ..Default::default()
            },
            crate::pb::PhaseAllocation {
                start_rate: Some(1),
                end_rate: Some(3),
                max_in_flight: None,
                ..Default::default()
            },
        ];
        apply_phase_allocations_to_worker_spec(&mut spec, &allocs, Some(3), Some(5));
        assert_eq!(spec.phases[0].vus, Some(0));
        assert_eq!(spec.phases[0].max_in_flight, Some(3));
        assert_eq!(spec.phases[1].start_rate, Some(1));
        assert_eq!(spec.phases[1].end_rate, Some(3));
        assert_eq!(spec.phases[1].max_in_flight, Some(3));
        assert_eq!(spec.safety.max_rps, Some(5));
        assert_eq!(spec.safety.max_in_flight, Some(3));
    }

    #[tokio::test]
    async fn coordinator_state_and_service_redact_secrets_in_debug_output() {
        let token = format!("{}_{}", "coord", "synthetic-join-token-777");
        let taint = format!("{}_{}", "taint", "synthetic-env-secret-888");
        let state = Arc::new(CoordinatorState::new(
            "run-dbg-1",
            Duration::from_secs(1),
            Some(token.clone()),
        ));
        state.set_env_taint_secrets(vec![taint.clone()]).await;
        let state_dbg = format!("{state:?}");
        assert!(!state_dbg.contains(&token), "{state_dbg}");
        assert!(!state_dbg.contains(&taint), "{state_dbg}");
        assert!(
            state_dbg.contains("expected_token: Some(\"<redacted>\")"),
            "{state_dbg}"
        );
        assert!(
            state_dbg.contains("base_taint_secrets: \"<redacted>\""),
            "{state_dbg}"
        );

        let svc = CoordinatorService::new(Arc::clone(&state));
        let svc_dbg = format!("{svc:?}");
        assert!(!svc_dbg.contains(&token), "{svc_dbg}");
        assert!(!svc_dbg.contains(&taint), "{svc_dbg}");
    }
}

#[test]
fn compiled_features_from_roundtrip_preserves_all_fields() {
    let all_true = CompiledFeatures {
        protocols: true,
        http3: true,
        telemetry: true,
        scripting: true,
        llm: true,
        m5_spec: true,
        wasm_hooks: true,
        object_store: true,
        ceiling_presence: true,
    };
    let pb_true = PbCompiledFeatures::from(all_true);
    assert!(pb_true.feeder_sharding);
    assert!(pb_true.per_phase_sharding);
    assert!(pb_true.strict_feeder_bundles);
    assert_eq!(CompiledFeatures::from(&pb_true), all_true);

    let alternating = CompiledFeatures {
        protocols: true,
        http3: false,
        telemetry: true,
        scripting: false,
        llm: true,
        m5_spec: false,
        wasm_hooks: true,
        object_store: false,
        ceiling_presence: true,
    };
    let pb_alt = PbCompiledFeatures::from(alternating);
    assert!(pb_alt.feeder_sharding);
    assert!(pb_alt.per_phase_sharding);
    assert!(pb_alt.strict_feeder_bundles);
    assert_eq!(CompiledFeatures::from(&pb_alt), alternating);

    let all_false = CompiledFeatures::default();
    let pb_false = PbCompiledFeatures::from(all_false);
    assert!(pb_false.feeder_sharding);
    assert!(pb_false.per_phase_sharding);
    assert!(pb_false.strict_feeder_bundles);
    assert_eq!(CompiledFeatures::from(&pb_false), all_false);
}

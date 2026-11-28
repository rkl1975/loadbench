//! `tonic` gRPC coordinator server and worker client with mandatory mTLS,
//! CA-pinned join tokens, `3x` heartbeat dead-man lease, and separate control RPCs.

use std::collections::HashMap;
use std::net::SocketAddr;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use hdrhistogram::Histogram;
use loadbench_core::thresholds::AbortOnEvaluator;
use tokio::net::TcpListener;
use tokio::sync::{Mutex, RwLock, mpsc, watch};
use tokio_stream::wrappers::{ReceiverStream, TcpListenerStream};
use tonic::metadata::MetadataValue;
use tonic::transport::{Certificate, ClientTlsConfig, Endpoint, Identity, Server, ServerTlsConfig};
use tonic::{Request, Response, Status, Streaming};

use crate::coordinator::{
    ClusterWorkload, CoordinatorClusterPlanner, OnWorkerDrop, StartSchedule, WorkerDropAction,
    WorkerSlice,
};
use crate::data_sync::{
    FeederBundle, FeederBundleAssembler, SecretSet, UniqueBatchLeaser, WorkerSecretStore,
    assign_global_vu_offsets,
};
use crate::merge::{ClusterMetricsMerger, MergeOutcome};
use crate::pb::cluster_service_client::ClusterServiceClient;
use crate::pb::cluster_service_server::{ClusterService, ClusterServiceServer};
use crate::pb::{
    AckUniqueBatchRequest, AckUniqueBatchResponse, ControlAck, ControlCommand,
    ControlSubscribeRequest, FeederBundleChunk, FeederBundleRequest, HeartbeatPingCommand,
    HeartbeatRequest, HeartbeatResponse, LeaseUniqueBatchRequest, LeaseUniqueBatchResponse,
    MetricsAck, MetricsDeltaMsg, RegisterWorkerRequest, RegisterWorkerResponse, ScaleRateCommand,
    ScaleRateRequest, StartRunCommand, StopCommand, StopRequest, control_command,
};
use crate::{
    ClusterError, DeadManLease, EndpointSecurityConfig, ValidatedTransport, WorkerPolicyCeiling,
    constant_time_eq, validate_endpoint_security,
};

fn unix_ms_now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| u64::try_from(d.as_millis()).unwrap_or(u64::MAX))
        .unwrap_or(0)
}

/// TLS configuration for the coordinator gRPC server.
#[derive(Debug, Clone)]
pub struct CoordinatorTlsConfig {
    pub ca_cert_pem: Vec<u8>,
    pub server_cert_pem: Vec<u8>,
    pub server_key_pem: Vec<u8>,
}

#[derive(Debug, Clone)]
struct RegisteredWorker {
    control_tx: Option<mpsc::Sender<Result<ControlCommand, Status>>>,
    last_heartbeat_unix_ms: u64,
    active_vus: u64,
    sent_requests: u64,
}

/// Shared coordinator state.
#[derive(Debug)]
pub struct CoordinatorState {
    pub run_id: String,
    pub heartbeat_interval: Duration,
    expected_token: Option<String>,
    stopped: AtomicBool,
    abort_reason: std::sync::Mutex<Option<String>>,
    command_seq: AtomicU64,
    workers: RwLock<HashMap<String, RegisteredWorker>>,
    planner: Mutex<CoordinatorClusterPlanner>,
    merger: Mutex<ClusterMetricsMerger>,
    secret_set: RwLock<SecretSet>,
    feeder_bundles: RwLock<HashMap<String, FeederBundle>>,
    unique_leasers: Mutex<HashMap<String, UniqueBatchLeaser>>,
    total_http_reqs: AtomicU64,
    total_http_failed: AtomicU64,
}

impl CoordinatorState {
    /// Create new coordinator state with default `--on-worker-drop abort`.
    #[must_use]
    pub fn new(
        run_id: impl Into<String>,
        heartbeat_interval: Duration,
        expected_token: Option<String>,
    ) -> Self {
        Self::with_options(
            run_id,
            heartbeat_interval,
            expected_token,
            OnWorkerDrop::Abort,
            None,
        )
    }

    /// Create new coordinator state with explicit `--on-worker-drop` and optional global `abort_on`.
    #[must_use]
    pub fn with_options(
        run_id: impl Into<String>,
        heartbeat_interval: Duration,
        expected_token: Option<String>,
        on_worker_drop: OnWorkerDrop,
        global_abort_on: Option<AbortOnEvaluator>,
    ) -> Self {
        let mut planner =
            CoordinatorClusterPlanner::new(ClusterWorkload::default(), on_worker_drop);
        if let Some(eval) = global_abort_on {
            planner.set_abort_on(eval);
        }
        let merger = ClusterMetricsMerger::new().expect("fixed-bound histogram creation");
        Self {
            run_id: run_id.into(),
            heartbeat_interval,
            expected_token,
            stopped: AtomicBool::new(false),
            abort_reason: std::sync::Mutex::new(None),
            command_seq: AtomicU64::new(1),
            workers: RwLock::new(HashMap::new()),
            planner: Mutex::new(planner),
            merger: Mutex::new(merger),
            secret_set: RwLock::new(SecretSet::default()),
            feeder_bundles: RwLock::new(HashMap::new()),
            unique_leasers: Mutex::new(HashMap::new()),
            total_http_reqs: AtomicU64::new(0),
            total_http_failed: AtomicU64::new(0),
        }
    }

    /// Number of currently registered workers.
    pub async fn worker_count(&self) -> usize {
        self.workers.read().await.len()
    }

    /// Number of registered workers with an active `ControlStream` subscription.
    pub async fn connected_control_count(&self) -> usize {
        self.workers
            .read()
            .await
            .values()
            .filter(|w| w.control_tx.is_some())
            .count()
    }

    /// Total deduplicated HTTP requests reported across workers.
    #[must_use]
    pub fn total_http_reqs(&self) -> u64 {
        self.total_http_reqs.load(Ordering::Relaxed)
    }

    /// Total deduplicated failed HTTP requests reported across workers.
    #[must_use]
    pub fn total_http_failed(&self) -> u64 {
        self.total_http_failed.load(Ordering::Relaxed)
    }

    /// Whether the coordinator has stopped/aborted the run.
    #[must_use]
    pub fn is_stopped(&self) -> bool {
        self.stopped.load(Ordering::SeqCst)
    }

    /// Clone of the merged `Histogram<u64>` run-total aggregate.
    pub async fn merged_histogram(&self) -> Histogram<u64> {
        self.merger.lock().await.histogram_clone()
    }

    /// Number of duplicate `(worker_id, bucket_seq)` packets ignored idempotently.
    pub async fn duplicate_bucket_count(&self) -> u64 {
        self.merger.lock().await.duplicate_bucket_count()
    }

    /// Store and broadcast a [`SecretSet`] update to all connected workers.
    pub async fn broadcast_secret_set(&self, secret_set: SecretSet) -> u32 {
        let proto = secret_set.to_proto();
        {
            let mut guard = self.secret_set.write().await;
            *guard = secret_set;
        }
        self.broadcast_control(control_command::Payload::SecretSet(proto))
            .await
    }

    /// Register a chunked [`FeederBundle`] for worker download via `StreamFeederBundle`.
    pub async fn register_feeder_bundle(&self, bundle: FeederBundle) {
        self.feeder_bundles
            .write()
            .await
            .insert(bundle.feeder_name.clone(), bundle);
    }

    /// Register a [`UniqueBatchLeaser`] for dynamic `unique` feeder batch leasing.
    pub async fn register_unique_leaser(&self, leaser: UniqueBatchLeaser, name: impl Into<String>) {
        self.unique_leasers.lock().await.insert(name.into(), leaser);
    }

    /// Expire stale `unique` batch leases across all registered leasers.
    pub async fn expire_stale_unique_leases(&self, now: Instant) {
        let mut leasers = self.unique_leasers.lock().await;
        for leaser in leasers.values_mut() {
            leaser.expire_stale_leases(now);
        }
    }

    /// Record an RTT probe sample for `worker_id` during `READY`.
    pub async fn record_worker_rtt_probe(&self, worker_id: &str, rtt: Duration) {
        self.planner.lock().await.record_rtt_probe(worker_id, rtt);
    }

    /// Send `count` `HeartbeatPingCommand` probes to all connected workers during `READY`.
    pub async fn send_rtt_probes(&self, count: usize) -> u32 {
        let mut delivered = 0u32;
        for seq in 1..=count as u64 {
            delivered = self
                .broadcast_control(control_command::Payload::Ping(HeartbeatPingCommand {
                    seq,
                    server_time_unix_ms: unix_ms_now(),
                }))
                .await;
        }
        delivered
    }

    /// Broadcast a `StartRunCommand` sharded (`N / W` + remainder) across active workers.
    ///
    /// If `cmd.start_at_unix_ms == 0`, starts immediately; otherwise preserves the provided
    /// `start_at_unix_ms`. Use [`Self::broadcast_start_run_scheduled`] to compute
    /// RTT-compensated `T_lead = max(500ms, max_rtt / 2 + 100ms)`.
    pub async fn broadcast_start_run(&self, cmd: StartRunCommand) -> u32 {
        let slices = {
            let mut planner = self.planner.lock().await;
            planner.set_workload(ClusterWorkload {
                rate_per_sec: cmd.rate_per_sec,
                vus: cmd.vus,
                max_in_flight: cmd.max_in_flight,
                max_rps: cmd.max_rps,
            });
            planner.compute_slices()
        };
        self.send_sharded_start(&cmd, &slices, cmd.start_at_unix_ms)
            .await
    }

    /// Shard `rate`, `vus`, `max_in_flight`, and `max_rps` across active workers and
    /// schedule a synchronized RTT-compensated start (`T_lead = max(500ms, max_rtt / 2 + 100ms)`).
    pub async fn broadcast_start_run_scheduled(
        &self,
        cmd: StartRunCommand,
    ) -> (u32, StartSchedule) {
        let now_ms = unix_ms_now();
        let (slices, schedule) = {
            let mut planner = self.planner.lock().await;
            planner.set_workload(ClusterWorkload {
                rate_per_sec: cmd.rate_per_sec,
                vus: cmd.vus,
                max_in_flight: cmd.max_in_flight,
                max_rps: cmd.max_rps,
            });
            let slices = planner.compute_slices();
            let schedule = planner.compute_start_schedule(now_ms);
            (slices, schedule)
        };
        let delivered = self
            .send_sharded_start(&cmd, &slices, schedule.start_at_unix_ms)
            .await;
        (delivered, schedule)
    }

    async fn send_sharded_start(
        &self,
        template: &StartRunCommand,
        slices: &[WorkerSlice],
        start_at_unix_ms: u64,
    ) -> u32 {
        let targets: Vec<(mpsc::Sender<Result<ControlCommand, Status>>, WorkerSlice)> = {
            let guard = self.workers.read().await;
            slices
                .iter()
                .filter_map(|slice| {
                    guard
                        .get(&slice.worker_id)
                        .and_then(|w| w.control_tx.clone())
                        .map(|tx| (tx, slice.clone()))
                })
                .collect()
        };
        let vu_offsets = assign_global_vu_offsets(slices);
        let mut delivered = 0u32;
        for (tx, slice) in targets {
            let seq = self.command_seq.fetch_add(1, Ordering::SeqCst);
            let global_vu_offset = vu_offsets.get(&slice.worker_id).copied().unwrap_or(0);
            let cmd = ControlCommand {
                command_seq: seq,
                payload: Some(control_command::Payload::StartRun(StartRunCommand {
                    run_id: template.run_id.clone(),
                    target_url: template.target_url.clone(),
                    rate_per_sec: slice.rate_per_sec,
                    vus: slice.vus,
                    max_in_flight: slice.max_in_flight,
                    max_rps: slice.max_rps,
                    duration_ms: template.duration_ms,
                    start_at_unix_ms,
                    global_vu_offset,
                })),
            };
            if tx.send(Ok(cmd)).await.is_ok() {
                delivered = delivered.saturating_add(1);
            }
        }
        delivered
    }

    /// Recompute `N / W` + remainder rate slices for `new_rate_per_sec` and push
    /// per-worker `ScaleRateCommand`s over `ControlStream`.
    pub async fn broadcast_scale_rate(&self, run_id: &str, new_rate_per_sec: u64) -> u32 {
        let slices = {
            let mut planner = self.planner.lock().await;
            planner.scale_rate(new_rate_per_sec)
        };
        self.send_sharded_scale_rate(run_id, &slices).await
    }

    async fn send_sharded_scale_rate(&self, run_id: &str, slices: &[WorkerSlice]) -> u32 {
        let targets: Vec<(mpsc::Sender<Result<ControlCommand, Status>>, u64)> = {
            let guard = self.workers.read().await;
            slices
                .iter()
                .filter_map(|slice| {
                    guard
                        .get(&slice.worker_id)
                        .and_then(|w| w.control_tx.clone())
                        .map(|tx| (tx, slice.rate_per_sec))
                })
                .collect()
        };
        let mut delivered = 0u32;
        for (tx, worker_rate) in targets {
            let seq = self.command_seq.fetch_add(1, Ordering::SeqCst);
            let cmd = ControlCommand {
                command_seq: seq,
                payload: Some(control_command::Payload::ScaleRate(ScaleRateCommand {
                    run_id: run_id.to_string(),
                    new_rate_per_sec: worker_rate,
                })),
            };
            if tx.send(Ok(cmd)).await.is_ok() {
                delivered = delivered.saturating_add(1);
            }
        }
        delivered
    }

    /// Handle a dropped worker according to `--on-worker-drop abort|continue|rebalance`.
    pub async fn handle_worker_drop(&self, worker_id: &str) -> WorkerDropAction {
        {
            let mut workers = self.workers.write().await;
            workers.remove(worker_id);
        }
        {
            let mut leasers = self.unique_leasers.lock().await;
            for leaser in leasers.values_mut() {
                leaser.expire_worker_leases(worker_id, "worker dropped");
            }
        }
        let action = {
            let mut planner = self.planner.lock().await;
            planner.handle_worker_drop(worker_id)
        };
        match &action {
            WorkerDropAction::Abort { reason } => {
                let _ = self.broadcast_stop(&self.run_id, reason).await;
            }
            WorkerDropAction::Continue { .. } => {}
            WorkerDropAction::Rebalance { updated_slices } => {
                let _ = self
                    .send_sharded_scale_rate(&self.run_id, updated_slices)
                    .await;
            }
        }
        action
    }

    /// Broadcast a `StopCommand` to all connected workers over `ControlStream`.
    pub async fn broadcast_stop(&self, run_id: &str, reason: &str) -> u32 {
        self.stopped.store(true, Ordering::SeqCst);
        if let Ok(mut guard) = self.abort_reason.lock() {
            *guard = Some(reason.to_string());
        }
        self.broadcast_control(control_command::Payload::Stop(StopCommand {
            run_id: run_id.to_string(),
            reason: reason.to_string(),
        }))
        .await
    }

    async fn broadcast_control(&self, payload: control_command::Payload) -> u32 {
        let seq = self.command_seq.fetch_add(1, Ordering::SeqCst);
        let cmd = ControlCommand {
            command_seq: seq,
            payload: Some(payload),
        };
        let senders: Vec<mpsc::Sender<Result<ControlCommand, Status>>> = {
            let guard = self.workers.read().await;
            guard
                .values()
                .filter_map(|w| w.control_tx.clone())
                .collect()
        };
        let mut delivered = 0u32;
        for tx in senders {
            if tx.send(Ok(cmd.clone())).await.is_ok() {
                delivered = delivered.saturating_add(1);
            }
        }
        delivered
    }

    fn is_token_valid(&self, provided: &str) -> bool {
        let Some(expected) = &self.expected_token else {
            return true;
        };
        constant_time_eq(expected.as_bytes(), provided.as_bytes())
    }
}

/// `tonic` gRPC service implementation for the cluster coordinator.
#[derive(Debug, Clone)]
pub struct CoordinatorService {
    state: Arc<CoordinatorState>,
}

impl CoordinatorService {
    #[must_use]
    pub fn new(state: Arc<CoordinatorState>) -> Self {
        Self { state }
    }

    #[must_use]
    pub fn state(&self) -> &Arc<CoordinatorState> {
        &self.state
    }
}

#[allow(clippy::result_large_err)]
#[tonic::async_trait]
impl ClusterService for CoordinatorService {
    async fn register_worker(
        &self,
        request: Request<RegisterWorkerRequest>,
    ) -> Result<Response<RegisterWorkerResponse>, Status> {
        let req = request.into_inner();
        if req.worker_id.trim().is_empty() {
            return Err(Status::invalid_argument("worker_id must not be empty"));
        }
        if !self.state.is_token_valid(&req.join_token) {
            return Err(Status::unauthenticated("invalid join token"));
        }

        let hb_ms = u64::try_from(self.state.heartbeat_interval.as_millis()).unwrap_or(5_000);
        let lease_ms = hb_ms.saturating_mul(3);

        let mut workers = self.state.workers.write().await;
        workers
            .entry(req.worker_id.clone())
            .and_modify(|w| {
                w.last_heartbeat_unix_ms = unix_ms_now();
            })
            .or_insert(RegisteredWorker {
                control_tx: None,
                last_heartbeat_unix_ms: unix_ms_now(),
                active_vus: 0,
                sent_requests: 0,
            });
        drop(workers);

        self.state
            .planner
            .lock()
            .await
            .register_worker(req.worker_id);

        Ok(Response::new(RegisterWorkerResponse {
            accepted: true,
            reason: "ok".to_string(),
            run_id: self.state.run_id.clone(),
            heartbeat_interval_ms: hb_ms,
            lease_timeout_ms: lease_ms,
            server_time_unix_ms: unix_ms_now(),
        }))
    }

    async fn heartbeat(
        &self,
        request: Request<HeartbeatRequest>,
    ) -> Result<Response<HeartbeatResponse>, Status> {
        let req = request.into_inner();
        let mut workers = self.state.workers.write().await;
        let Some(worker) = workers.get_mut(&req.worker_id) else {
            return Err(Status::not_found(format!(
                "unknown worker '{}'",
                req.worker_id
            )));
        };
        worker.last_heartbeat_unix_ms = unix_ms_now();
        worker.active_vus = req.active_vus;
        worker.sent_requests = req.sent_requests;

        let aborted = self.state.stopped.load(Ordering::SeqCst);
        Ok(Response::new(HeartbeatResponse {
            ok: !aborted,
            server_time_unix_ms: unix_ms_now(),
            lease_extended: !aborted,
            abort: aborted,
            abort_reason: if aborted {
                "run stopped by coordinator".to_string()
            } else {
                String::new()
            },
        }))
    }

    type ControlStreamStream = ReceiverStream<Result<ControlCommand, Status>>;

    async fn control_stream(
        &self,
        request: Request<ControlSubscribeRequest>,
    ) -> Result<Response<Self::ControlStreamStream>, Status> {
        let req = request.into_inner();
        if !self.state.is_token_valid(&req.join_token) {
            return Err(Status::unauthenticated("invalid join token"));
        }

        let (tx, rx) = mpsc::channel(32);
        let mut workers = self.state.workers.write().await;
        let entry = workers
            .entry(req.worker_id)
            .or_insert_with(|| RegisteredWorker {
                control_tx: None,
                last_heartbeat_unix_ms: unix_ms_now(),
                active_vus: 0,
                sent_requests: 0,
            });
        entry.control_tx = Some(tx.clone());
        drop(workers);

        let current_secrets = self.state.secret_set.read().await.clone();
        if current_secrets.version > 0 {
            let seq = self.state.command_seq.fetch_add(1, Ordering::SeqCst);
            let _ = tx
                .send(Ok(ControlCommand {
                    command_seq: seq,
                    payload: Some(control_command::Payload::SecretSet(
                        current_secrets.to_proto(),
                    )),
                }))
                .await;
        }

        Ok(Response::new(ReceiverStream::new(rx)))
    }

    async fn stream_metrics(
        &self,
        request: Request<Streaming<MetricsDeltaMsg>>,
    ) -> Result<Response<MetricsAck>, Status> {
        let mut stream = request.into_inner();
        let mut last_seq = 0u64;

        while let Some(msg) = stream.message().await? {
            last_seq = msg.bucket_seq;
            let outcome = {
                let mut merger = self.state.merger.lock().await;
                merger
                    .merge_delta(&msg)
                    .map_err(|e| Status::invalid_argument(e.to_string()))?
            };
            if outcome == MergeOutcome::Merged {
                self.state
                    .total_http_reqs
                    .fetch_add(msg.http_reqs, Ordering::Relaxed);
                self.state
                    .total_http_failed
                    .fetch_add(msg.http_req_failed, Ordering::Relaxed);

                let maybe_abort_reason = {
                    let mut planner = self.state.planner.lock().await;
                    let decision = planner.evaluate_global_abort_on(
                        Instant::now(),
                        msg.http_reqs,
                        msg.http_req_failed,
                    );
                    decision
                        .filter(|d| d.tripped)
                        .and_then(|_| planner.abort_reason().map(str::to_string))
                };
                if let Some(reason) = maybe_abort_reason {
                    let _ = self.state.broadcast_stop(&self.state.run_id, &reason).await;
                }
            }
        }

        Ok(Response::new(MetricsAck {
            last_bucket_seq: last_seq,
            accepted: true,
        }))
    }

    async fn scale_rate(
        &self,
        request: Request<ScaleRateRequest>,
    ) -> Result<Response<ControlAck>, Status> {
        let req = request.into_inner();
        let run_id = if req.run_id.is_empty() {
            self.state.run_id.as_str()
        } else {
            req.run_id.as_str()
        };
        let delivered = self
            .state
            .broadcast_scale_rate(run_id, req.new_rate_per_sec)
            .await;
        Ok(Response::new(ControlAck {
            ok: true,
            message: format!("scaled rate to {} rps", req.new_rate_per_sec),
            delivered_workers: delivered,
        }))
    }

    async fn stop(&self, request: Request<StopRequest>) -> Result<Response<ControlAck>, Status> {
        let req = request.into_inner();
        let run_id = if req.run_id.is_empty() {
            self.state.run_id.as_str()
        } else {
            req.run_id.as_str()
        };
        let reason = if req.reason.is_empty() {
            "operator stop"
        } else {
            req.reason.as_str()
        };
        let delivered = self.state.broadcast_stop(run_id, reason).await;
        Ok(Response::new(ControlAck {
            ok: true,
            message: format!("stopped: {reason}"),
            delivered_workers: delivered,
        }))
    }

    type StreamFeederBundleStream = ReceiverStream<Result<FeederBundleChunk, Status>>;

    async fn stream_feeder_bundle(
        &self,
        request: Request<FeederBundleRequest>,
    ) -> Result<Response<Self::StreamFeederBundleStream>, Status> {
        let req = request.into_inner();
        let run_id = if req.run_id.is_empty() {
            self.state.run_id.clone()
        } else {
            req.run_id
        };
        let chunks = {
            let bundles = self.state.feeder_bundles.read().await;
            let Some(bundle) = bundles.get(&req.feeder_name) else {
                return Err(Status::not_found(format!(
                    "unknown feeder bundle '{}'",
                    req.feeder_name
                )));
            };
            bundle.to_proto_chunks(&run_id)
        };

        let (tx, rx) = mpsc::channel(16);
        tokio::spawn(async move {
            for chunk in chunks {
                if tx.send(Ok(chunk)).await.is_err() {
                    break;
                }
            }
        });
        Ok(Response::new(ReceiverStream::new(rx)))
    }

    async fn lease_unique_batch(
        &self,
        request: Request<LeaseUniqueBatchRequest>,
    ) -> Result<Response<LeaseUniqueBatchResponse>, Status> {
        let req = request.into_inner();
        let mut leasers = self.state.unique_leasers.lock().await;
        let Some(leaser) = leasers.get_mut(&req.feeder_name) else {
            return Err(Status::not_found(format!(
                "unknown unique feeder '{}'",
                req.feeder_name
            )));
        };
        let now = Instant::now();
        leaser.expire_stale_leases(now);
        let ttl_ms = u64::try_from(leaser.lease_ttl().as_millis()).unwrap_or(15_000);
        let requested = (req.requested_rows > 0).then_some(req.requested_rows);

        match leaser.lease_batch(&req.worker_id, requested, now) {
            Some(lease) => Ok(Response::new(LeaseUniqueBatchResponse {
                granted: true,
                lease_id: lease.lease_id,
                start_row: lease.start_row,
                end_row: lease.end_row,
                lease_ttl_ms: ttl_ms,
                exhausted: false,
            })),
            None => Ok(Response::new(LeaseUniqueBatchResponse {
                granted: false,
                lease_id: 0,
                start_row: 0,
                end_row: 0,
                lease_ttl_ms: ttl_ms,
                exhausted: leaser.is_exhausted(),
            })),
        }
    }

    async fn ack_unique_batch(
        &self,
        request: Request<AckUniqueBatchRequest>,
    ) -> Result<Response<AckUniqueBatchResponse>, Status> {
        let req = request.into_inner();
        let mut leasers = self.state.unique_leasers.lock().await;
        let Some(leaser) = leasers.get_mut(&req.feeder_name) else {
            return Err(Status::not_found(format!(
                "unknown unique feeder '{}'",
                req.feeder_name
            )));
        };
        let ttl_ms = u64::try_from(leaser.lease_ttl().as_millis()).unwrap_or(15_000);
        let ok = leaser.ack_progress(
            req.lease_id,
            req.consumed_rows,
            req.completed,
            Instant::now(),
        );
        Ok(Response::new(AckUniqueBatchResponse {
            ok,
            lease_ttl_ms: ttl_ms,
        }))
    }
}

/// Start the coordinator gRPC server on `listen_addr` (supporting `127.0.0.1:0`).
///
/// Returns the bound `SocketAddr` and a `JoinHandle` for the server task.
pub async fn spawn_coordinator_server(
    listen_addr: SocketAddr,
    state: Arc<CoordinatorState>,
    tls: Option<CoordinatorTlsConfig>,
    mut shutdown: watch::Receiver<bool>,
) -> Result<
    (
        SocketAddr,
        tokio::task::JoinHandle<Result<(), ClusterError>>,
    ),
    ClusterError,
> {
    let listener = TcpListener::bind(listen_addr).await?;
    let local_addr = listener.local_addr()?;
    let incoming = TcpListenerStream::new(listener);

    let mut builder = Server::builder();
    if let Some(tls_cfg) = tls {
        let identity = Identity::from_pem(tls_cfg.server_cert_pem, tls_cfg.server_key_pem);
        let ca = Certificate::from_pem(tls_cfg.ca_cert_pem);
        let server_tls = ServerTlsConfig::new().identity(identity).client_ca_root(ca);
        builder = builder.tls_config(server_tls)?;
    }

    let svc = ClusterServiceServer::new(CoordinatorService::new(state));
    let handle = tokio::spawn(async move {
        builder
            .add_service(svc)
            .serve_with_incoming_shutdown(incoming, async move {
                while !*shutdown.borrow() {
                    if shutdown.changed().await.is_err() {
                        break;
                    }
                }
            })
            .await
            .map_err(ClusterError::Transport)
    });

    Ok((local_addr, handle))
}

/// Live worker runtime state observable by callers and tests.
#[derive(Debug)]
pub struct WorkerRuntimeState {
    pub worker_id: String,
    pub effective_rate_per_sec: AtomicU64,
    pub effective_vus: AtomicU64,
    pub effective_max_in_flight: AtomicU64,
    pub effective_max_rps: AtomicU64,
    pub global_vu_offset: AtomicU64,
    pub scheduled_start_at_unix_ms: AtomicU64,
    pub partitioned: AtomicBool,
    pub local_abort_tripped: AtomicBool,
    pub aborted: AtomicBool,
    pub lease_expired: AtomicBool,
    pub stop_reason: std::sync::Mutex<Option<String>>,
    pub secret_store: WorkerSecretStore,
}

impl WorkerRuntimeState {
    #[must_use]
    pub fn new(worker_id: impl Into<String>) -> Self {
        Self {
            worker_id: worker_id.into(),
            effective_rate_per_sec: AtomicU64::new(0),
            effective_vus: AtomicU64::new(0),
            effective_max_in_flight: AtomicU64::new(0),
            effective_max_rps: AtomicU64::new(0),
            global_vu_offset: AtomicU64::new(0),
            scheduled_start_at_unix_ms: AtomicU64::new(0),
            partitioned: AtomicBool::new(false),
            local_abort_tripped: AtomicBool::new(false),
            aborted: AtomicBool::new(false),
            lease_expired: AtomicBool::new(false),
            stop_reason: std::sync::Mutex::new(None),
            secret_store: WorkerSecretStore::default(),
        }
    }

    pub fn set_stopped(&self, reason: impl Into<String>, expired: bool) {
        self.aborted.store(true, Ordering::SeqCst);
        if expired {
            self.lease_expired.store(true, Ordering::SeqCst);
        }
        if let Ok(mut guard) = self.stop_reason.lock() {
            *guard = Some(reason.into());
        }
    }
}

/// Configuration for bounded coordinator connection retries during cluster startup.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ConnectRetryConfig {
    pub max_attempts: usize,
    pub initial_backoff: Duration,
    pub max_backoff: Duration,
    pub max_elapsed: Duration,
    pub connect_timeout: Duration,
}

impl Default for ConnectRetryConfig {
    fn default() -> Self {
        Self {
            max_attempts: 15,
            initial_backoff: Duration::from_millis(200),
            max_backoff: Duration::from_secs(3),
            max_elapsed: Duration::from_secs(30),
            connect_timeout: Duration::from_secs(5),
        }
    }
}

fn is_transient_io_error_kind(kind: std::io::ErrorKind) -> bool {
    matches!(
        kind,
        std::io::ErrorKind::ConnectionRefused
            | std::io::ErrorKind::ConnectionReset
            | std::io::ErrorKind::ConnectionAborted
            | std::io::ErrorKind::NotConnected
            | std::io::ErrorKind::TimedOut
            | std::io::ErrorKind::AddrNotAvailable
            | std::io::ErrorKind::NetworkUnreachable
            | std::io::ErrorKind::HostUnreachable
            | std::io::ErrorKind::BrokenPipe
            | std::io::ErrorKind::UnexpectedEof
            | std::io::ErrorKind::Interrupted
            | std::io::ErrorKind::WouldBlock
    )
}

fn is_permanent_io_error_kind(kind: std::io::ErrorKind) -> bool {
    matches!(
        kind,
        std::io::ErrorKind::PermissionDenied
            | std::io::ErrorKind::InvalidInput
            | std::io::ErrorKind::InvalidData
            | std::io::ErrorKind::Unsupported
    )
}

/// Returns `true` if `err` represents a transient transport/connect error worth retrying
/// (e.g., `ConnectionRefused` while the coordinator is starting), and `false` for
/// permanent TLS (`rustls::Error`), permission, or invalid-input failures.
#[must_use]
pub fn is_transient_connect_error(err: &tonic::transport::Error) -> bool {
    let mut has_transient_io = false;
    let mut cur: Option<&(dyn std::error::Error + 'static)> = Some(err);
    while let Some(e) = cur {
        if e.is::<rustls::Error>() {
            return false;
        }
        if let Some(io_err) = e.downcast_ref::<std::io::Error>() {
            if let Some(inner) = io_err.get_ref()
                && (inner as &(dyn std::error::Error + 'static)).is::<rustls::Error>()
            {
                return false;
            }
            let kind = io_err.kind();
            if is_permanent_io_error_kind(kind) {
                return false;
            }
            if is_transient_io_error_kind(kind) {
                has_transient_io = true;
            }
        }
        cur = e.source();
    }

    if has_transient_io {
        return true;
    }

    let msg = err.to_string().to_ascii_lowercase();
    !(msg.contains("certificate")
        || msg.contains("rustls")
        || msg.contains("handshake")
        || msg.contains("invalid peer")
        || msg.contains("unknown issuer")
        || msg.contains("permission denied")
        || msg.contains("invalid input"))
}

async fn wait_for_shutdown(rx: &mut watch::Receiver<bool>) {
    while !*rx.borrow() {
        if rx.changed().await.is_err() {
            std::future::pending::<()>().await;
        }
    }
}

async fn connect_coordinator_client_inner(
    security: &EndpointSecurityConfig,
    config: ConnectRetryConfig,
    mut external_shutdown: Option<&mut watch::Receiver<bool>>,
) -> Result<
    Option<(
        ClusterServiceClient<tonic::transport::Channel>,
        Option<String>,
    )>,
    ClusterError,
> {
    let validated = validate_endpoint_security(security)?;
    let (endpoint_str, token_secret, tls_opt) = match validated {
        ValidatedTransport::Mtls {
            endpoint,
            ca_cert_pem,
            client_cert_pem,
            client_key_pem,
            token_secret,
        } => {
            let tls = ClientTlsConfig::new()
                .ca_certificate(Certificate::from_pem(ca_cert_pem))
                .identity(Identity::from_pem(client_cert_pem, client_key_pem));
            (endpoint, token_secret, Some(tls))
        }
        ValidatedTransport::InsecurePlaintext {
            endpoint,
            token_secret,
        } => (endpoint, token_secret, None),
    };

    let mut endpoint = Endpoint::from_shared(endpoint_str)?;
    endpoint = endpoint.connect_timeout(config.connect_timeout);
    if let Some(tls) = tls_opt {
        endpoint = endpoint.tls_config(tls)?;
    }

    let max_attempts = config.max_attempts.max(1);
    let started = Instant::now();
    let mut backoff = config.initial_backoff;

    for attempt in 1..=max_attempts {
        if let Some(rx) = external_shutdown.as_ref()
            && *rx.borrow()
        {
            return Ok(None);
        }

        let connect_res = if let Some(rx) = external_shutdown.as_deref_mut() {
            tokio::select! {
                res = endpoint.connect() => res,
                () = wait_for_shutdown(rx) => return Ok(None),
            }
        } else {
            endpoint.connect().await
        };

        match connect_res {
            Ok(channel) => {
                return Ok(Some((ClusterServiceClient::new(channel), token_secret)));
            }
            Err(err) => {
                if !is_transient_connect_error(&err) || attempt == max_attempts {
                    return Err(ClusterError::Transport(err));
                }
                let elapsed = started.elapsed();
                if elapsed >= config.max_elapsed {
                    return Err(ClusterError::Transport(err));
                }
                let remaining = config.max_elapsed.saturating_sub(elapsed);
                let sleep_dur = backoff.min(config.max_backoff).min(remaining);
                if sleep_dur.is_zero() {
                    return Err(ClusterError::Transport(err));
                }

                if let Some(rx) = external_shutdown.as_deref_mut() {
                    tokio::select! {
                        () = tokio::time::sleep(sleep_dur) => {}
                        () = wait_for_shutdown(rx) => return Ok(None),
                    }
                } else {
                    tokio::time::sleep(sleep_dur).await;
                }

                backoff = backoff.saturating_mul(2).min(config.max_backoff);
            }
        }
    }

    unreachable!("loop always returns on attempt == max_attempts or Ok")
}

/// Connect a `tonic` channel to the coordinator, enforcing mTLS + CA-pinned join-token rules
/// with bounded exponential-backoff retry for transient startup failures.
pub async fn connect_coordinator_client(
    security: &EndpointSecurityConfig,
) -> Result<
    (
        ClusterServiceClient<tonic::transport::Channel>,
        Option<String>,
    ),
    ClusterError,
> {
    connect_coordinator_client_with_retry(security, ConnectRetryConfig::default()).await
}

/// Connect a `tonic` channel to the coordinator with explicit [`ConnectRetryConfig`].
pub async fn connect_coordinator_client_with_retry(
    security: &EndpointSecurityConfig,
    config: ConnectRetryConfig,
) -> Result<
    (
        ClusterServiceClient<tonic::transport::Channel>,
        Option<String>,
    ),
    ClusterError,
> {
    match connect_coordinator_client_inner(security, config, None).await? {
        Some(pair) => Ok(pair),
        None => unreachable!("external_shutdown is None"),
    }
}

/// Run the worker control + heartbeat + `3x` dead-man lease loop until stopped or lease expiry.
pub async fn run_worker_session(
    security: &EndpointSecurityConfig,
    worker_id: String,
    policy_ceiling: WorkerPolicyCeiling,
    runtime_state: Arc<WorkerRuntimeState>,
    external_shutdown: watch::Receiver<bool>,
) -> Result<(), ClusterError> {
    run_worker_session_with_retry(
        security,
        worker_id,
        policy_ceiling,
        runtime_state,
        external_shutdown,
        ConnectRetryConfig::default(),
    )
    .await
}

/// Run the worker control + heartbeat + `3x` dead-man lease loop with explicit [`ConnectRetryConfig`].
pub async fn run_worker_session_with_retry(
    security: &EndpointSecurityConfig,
    worker_id: String,
    policy_ceiling: WorkerPolicyCeiling,
    runtime_state: Arc<WorkerRuntimeState>,
    mut external_shutdown: watch::Receiver<bool>,
    retry_config: ConnectRetryConfig,
) -> Result<(), ClusterError> {
    let Some((mut client, token_secret)) =
        connect_coordinator_client_inner(security, retry_config, Some(&mut external_shutdown))
            .await?
    else {
        runtime_state.set_stopped("shutdown signal", false);
        return Ok(());
    };
    let token = token_secret.unwrap_or_default();

    let mut reg_req = Request::new(RegisterWorkerRequest {
        worker_id: worker_id.clone(),
        join_token: token.clone(),
        max_rps_cap: policy_ceiling.policy.max_rps.unwrap_or(0),
        max_in_flight_cap: policy_ceiling.policy.max_in_flight.unwrap_or(0),
        client_time_unix_ms: unix_ms_now(),
    });
    if !token.is_empty()
        && let Ok(val) = MetadataValue::try_from(token.as_str())
    {
        reg_req.metadata_mut().insert("x-join-token", val);
    }

    let reg_resp = client.register_worker(reg_req).await?.into_inner();
    if !reg_resp.accepted {
        return Err(ClusterError::InvalidToken(reg_resp.reason));
    }

    let hb_interval = Duration::from_millis(reg_resp.heartbeat_interval_ms.max(10));
    let lease = DeadManLease::new(hb_interval);
    let run_id = reg_resp.run_id;

    let mut control_stream = client
        .control_stream(ControlSubscribeRequest {
            worker_id: worker_id.clone(),
            join_token: token,
        })
        .await?
        .into_inner();

    let (abort_tx, mut abort_rx) = watch::channel(false);

    // Heartbeat sender task.
    let mut hb_client = client.clone();
    let hb_lease = lease.clone();
    let hb_worker_id = worker_id.clone();
    let hb_run_id = run_id.clone();
    let hb_abort_tx = abort_tx.clone();
    let mut hb_abort_rx = abort_rx.clone();
    let hb_state = Arc::clone(&runtime_state);
    let hb_task = tokio::spawn(async move {
        let mut seq = 1u64;
        let mut ticker = tokio::time::interval(hb_interval);
        loop {
            tokio::select! {
                _ = ticker.tick() => {
                    let resp = hb_client.heartbeat(HeartbeatRequest {
                        worker_id: hb_worker_id.clone(),
                        run_id: hb_run_id.clone(),
                        seq,
                        active_vus: 0,
                        sent_requests: 0,
                    }).await;
                    seq = seq.saturating_add(1);
                    match resp {
                        Ok(r) => {
                            hb_state.partitioned.store(false, Ordering::SeqCst);
                            let inner = r.into_inner();
                            if inner.abort {
                                hb_state.set_stopped(inner.abort_reason, false);
                                let _ = hb_abort_tx.send(true);
                                break;
                            }
                            if inner.ok && inner.lease_extended {
                                hb_lease.renew();
                            }
                        }
                        Err(_) => {
                            hb_state.partitioned.store(true, Ordering::SeqCst);
                        }
                    }
                }
                _ = hb_abort_rx.changed() => {
                    if *hb_abort_rx.borrow() {
                        break;
                    }
                }
            }
        }
    });

    // Dead-man lease watchdog task: expires at 3x heartbeat_interval without renewal.
    let watchdog_lease = lease.clone();
    let watchdog_abort_tx = abort_tx.clone();
    let mut watchdog_abort_rx = abort_rx.clone();
    let watchdog_state = Arc::clone(&runtime_state);
    let poll_step = (hb_interval / 4).max(Duration::from_millis(5));
    let watchdog_task = tokio::spawn(async move {
        let mut ticker = tokio::time::interval(poll_step);
        loop {
            tokio::select! {
                _ = ticker.tick() => {
                    if watchdog_lease.is_expired() {
                        watchdog_state.set_stopped(
                            format!("dead-man lease expired after {:?}", watchdog_lease.lease_timeout()),
                            true,
                        );
                        let _ = watchdog_abort_tx.send(true);
                        break;
                    }
                }
                _ = watchdog_abort_rx.changed() => {
                    if *watchdog_abort_rx.borrow() {
                        break;
                    }
                }
            }
        }
    });

    let mut result = Ok(());
    loop {
        tokio::select! {
            msg = control_stream.message() => {
                match msg {
                    Ok(Some(cmd)) => {
                        match cmd.payload {
                            Some(control_command::Payload::StartRun(start)) => {
                                if let Err(err) = policy_ceiling.check_target_url(&start.target_url) {
                                    runtime_state.set_stopped(err.to_string(), false);
                                    let _ = abort_tx.send(true);
                                    result = Err(err);
                                    break;
                                }
                                let clamped_rate = policy_ceiling.clamp_rate(start.rate_per_sec);
                                let clamped_in_flight = policy_ceiling.clamp_in_flight(start.max_in_flight);
                                let clamped_max_rps = policy_ceiling.clamp_rate(start.max_rps);
                                runtime_state.effective_rate_per_sec.store(clamped_rate, Ordering::SeqCst);
                                runtime_state.effective_vus.store(start.vus, Ordering::SeqCst);
                                runtime_state.effective_max_in_flight.store(clamped_in_flight, Ordering::SeqCst);
                                runtime_state.effective_max_rps.store(clamped_max_rps, Ordering::SeqCst);
                                runtime_state.global_vu_offset.store(start.global_vu_offset, Ordering::SeqCst);
                                runtime_state.scheduled_start_at_unix_ms.store(start.start_at_unix_ms, Ordering::SeqCst);
                            }
                            Some(control_command::Payload::ScaleRate(scale)) => {
                                let clamped = policy_ceiling.clamp_rate(scale.new_rate_per_sec);
                                runtime_state.effective_rate_per_sec.store(clamped, Ordering::SeqCst);
                            }
                            Some(control_command::Payload::Stop(stop)) => {
                                runtime_state.set_stopped(stop.reason, false);
                                let _ = abort_tx.send(true);
                                break;
                            }
                            Some(control_command::Payload::SecretSet(update)) => {
                                runtime_state
                                    .secret_store
                                    .apply_secret_set(SecretSet::from_proto(&update));
                            }
                            Some(control_command::Payload::Ping(_)) | None => {}
                        }
                    }
                    Ok(None) => {
                        // Stream closed; wait for dead-man lease or external shutdown.
                        tokio::time::sleep(poll_step).await;
                    }
                    Err(_) => {
                        tokio::time::sleep(poll_step).await;
                    }
                }
            }
            _ = abort_rx.changed() => {
                if *abort_rx.borrow() {
                    if runtime_state.lease_expired.load(Ordering::SeqCst) {
                        result = Err(ClusterError::LeaseExpired(lease.lease_timeout()));
                    }
                    break;
                }
            }
            _ = external_shutdown.changed() => {
                if *external_shutdown.borrow() {
                    runtime_state.set_stopped("shutdown signal", false);
                    let _ = abort_tx.send(true);
                    break;
                }
            }
        }
    }

    let _ = abort_tx.send(true);
    let _ = hb_task.await;
    let _ = watchdog_task.await;
    result
}

/// Download and reassemble a `<= 1 MB`-chunked feeder bundle from the coordinator.
pub async fn fetch_feeder_bundle(
    client: &mut ClusterServiceClient<tonic::transport::Channel>,
    worker_id: &str,
    run_id: &str,
    feeder_name: &str,
) -> Result<Vec<u8>, ClusterError> {
    let mut stream = client
        .stream_feeder_bundle(FeederBundleRequest {
            worker_id: worker_id.to_string(),
            run_id: run_id.to_string(),
            feeder_name: feeder_name.to_string(),
        })
        .await?
        .into_inner();

    let mut assembler = FeederBundleAssembler::new();
    while let Some(chunk) = stream.message().await? {
        if let Some(bytes) = assembler.push_chunk(chunk)? {
            return Ok(bytes);
        }
    }

    Err(ClusterError::DataSync(
        crate::data_sync::DataSyncError::InvalidConfig(format!(
            "feeder bundle stream '{feeder_name}' ended before final chunk"
        )),
    ))
}

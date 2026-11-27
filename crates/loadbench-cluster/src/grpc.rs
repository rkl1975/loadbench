//! `tonic` gRPC coordinator server and worker client with mandatory mTLS,
//! CA-pinned join tokens, `3x` heartbeat dead-man lease, and separate control RPCs.

use std::collections::{HashMap, HashSet};
use std::net::SocketAddr;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use tokio::net::TcpListener;
use tokio::sync::{Mutex, RwLock, mpsc, watch};
use tokio_stream::wrappers::{ReceiverStream, TcpListenerStream};
use tonic::metadata::MetadataValue;
use tonic::transport::{Certificate, ClientTlsConfig, Endpoint, Identity, Server, ServerTlsConfig};
use tonic::{Request, Response, Status, Streaming};

use crate::pb::cluster_service_client::ClusterServiceClient;
use crate::pb::cluster_service_server::{ClusterService, ClusterServiceServer};
use crate::pb::{
    ControlAck, ControlCommand, ControlSubscribeRequest, HeartbeatRequest, HeartbeatResponse,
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
    command_seq: AtomicU64,
    workers: RwLock<HashMap<String, RegisteredWorker>>,
    seen_buckets: Mutex<HashSet<(String, u64)>>,
    total_http_reqs: AtomicU64,
    total_http_failed: AtomicU64,
}

impl CoordinatorState {
    /// Create new coordinator state.
    #[must_use]
    pub fn new(
        run_id: impl Into<String>,
        heartbeat_interval: Duration,
        expected_token: Option<String>,
    ) -> Self {
        Self {
            run_id: run_id.into(),
            heartbeat_interval,
            expected_token,
            stopped: AtomicBool::new(false),
            command_seq: AtomicU64::new(1),
            workers: RwLock::new(HashMap::new()),
            seen_buckets: Mutex::new(HashSet::new()),
            total_http_reqs: AtomicU64::new(0),
            total_http_failed: AtomicU64::new(0),
        }
    }

    /// Number of currently registered workers.
    pub async fn worker_count(&self) -> usize {
        self.workers.read().await.len()
    }

    /// Total deduplicated HTTP requests reported across workers.
    #[must_use]
    pub fn total_http_reqs(&self) -> u64 {
        self.total_http_reqs.load(Ordering::Relaxed)
    }

    /// Broadcast a `StartRunCommand` to all connected workers over `ControlStream`.
    pub async fn broadcast_start_run(&self, cmd: StartRunCommand) -> u32 {
        self.broadcast_control(control_command::Payload::StartRun(cmd))
            .await
    }

    /// Broadcast a `ScaleRateCommand` to all connected workers over `ControlStream`.
    pub async fn broadcast_scale_rate(&self, run_id: &str, new_rate_per_sec: u64) -> u32 {
        self.broadcast_control(control_command::Payload::ScaleRate(ScaleRateCommand {
            run_id: run_id.to_string(),
            new_rate_per_sec,
        }))
        .await
    }

    /// Broadcast a `StopCommand` to all connected workers over `ControlStream`.
    pub async fn broadcast_stop(&self, run_id: &str, reason: &str) -> u32 {
        self.stopped.store(true, Ordering::SeqCst);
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
            .entry(req.worker_id)
            .and_modify(|w| {
                w.last_heartbeat_unix_ms = unix_ms_now();
            })
            .or_insert(RegisteredWorker {
                control_tx: None,
                last_heartbeat_unix_ms: unix_ms_now(),
                active_vus: 0,
                sent_requests: 0,
            });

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
        entry.control_tx = Some(tx);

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
            let mut seen = self.state.seen_buckets.lock().await;
            if seen.insert((msg.worker_id, msg.bucket_seq)) {
                self.state
                    .total_http_reqs
                    .fetch_add(msg.http_reqs, Ordering::Relaxed);
                self.state
                    .total_http_failed
                    .fetch_add(msg.http_req_failed, Ordering::Relaxed);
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
    pub effective_max_in_flight: AtomicU64,
    pub aborted: AtomicBool,
    pub lease_expired: AtomicBool,
    pub stop_reason: std::sync::Mutex<Option<String>>,
}

impl WorkerRuntimeState {
    #[must_use]
    pub fn new(worker_id: impl Into<String>) -> Self {
        Self {
            worker_id: worker_id.into(),
            effective_rate_per_sec: AtomicU64::new(0),
            effective_max_in_flight: AtomicU64::new(0),
            aborted: AtomicBool::new(false),
            lease_expired: AtomicBool::new(false),
            stop_reason: std::sync::Mutex::new(None),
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

/// Connect a `tonic` channel to the coordinator, enforcing mTLS + CA-pinned join-token rules.
pub async fn connect_coordinator_client(
    security: &EndpointSecurityConfig,
) -> Result<
    (
        ClusterServiceClient<tonic::transport::Channel>,
        Option<String>,
    ),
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
    if let Some(tls) = tls_opt {
        endpoint = endpoint.tls_config(tls)?;
    }
    let channel = endpoint.connect().await?;
    Ok((ClusterServiceClient::new(channel), token_secret))
}

/// Run the worker control + heartbeat + `3x` dead-man lease loop until stopped or lease expiry.
pub async fn run_worker_session(
    security: &EndpointSecurityConfig,
    worker_id: String,
    policy_ceiling: WorkerPolicyCeiling,
    runtime_state: Arc<WorkerRuntimeState>,
    mut external_shutdown: watch::Receiver<bool>,
) -> Result<(), ClusterError> {
    let (mut client, token_secret) = connect_coordinator_client(security).await?;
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
                    if let Ok(r) = resp {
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
                                runtime_state.effective_rate_per_sec.store(clamped_rate, Ordering::SeqCst);
                                runtime_state.effective_max_in_flight.store(clamped_in_flight, Ordering::SeqCst);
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

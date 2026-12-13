//! Coordinator `tonic` gRPC service implementation and server spawner.

use std::net::SocketAddr;
use std::sync::Arc;
use std::sync::atomic::Ordering;
use std::time::{Duration, Instant};

use loadbench_core::config::CompiledFeatures;
use loadbench_core::safety::Role;
use tokio::net::TcpListener;
use tokio::sync::{mpsc, watch};
use tokio_stream::wrappers::{ReceiverStream, TcpListenerStream};
use tonic::transport::{Certificate, Identity, Server, ServerTlsConfig};
use tonic::{Request, Response, Status, Streaming};

use super::coordinator_state::{CoordinatorState, CoordinatorTlsConfig, RegisteredWorker};
use super::unix_ms_now;
use crate::ClusterError;
use crate::authz::{
    PeerAuth, WorkerCredential, bearer_token_from_metadata, control_role_from_peer,
    mint_session_token, oidc_error_status, peer_auth_from_request, require_operator, require_role,
    require_worker, require_worker_cert, session_token_from_metadata, verify_session_token,
    verify_session_token_for_peer,
};
use crate::merge::MergeOutcome;
use crate::pb::cluster_service_server::{ClusterService, ClusterServiceServer};
use crate::pb::{
    AckUniqueBatchRequest, AckUniqueBatchResponse, ClusterLiveEvent, ControlAck, ControlCommand,
    ControlSubscribeRequest, FeederBundleChunk, FeederBundleRequest, HeartbeatRequest,
    HeartbeatResponse, LeaseUniqueBatchRequest, LeaseUniqueBatchResponse, MetricsAck,
    MetricsDeltaMsg, ObserveClusterRequest, PauseRequest, ProtoBundleChunk, ProtoBundleRequest,
    RegisterWorkerRequest, RegisterWorkerResponse, ResumeRequest, ScaleRateRequest, StopRequest,
    WasmBundleChunk, WasmBundleRequest, control_command,
};

/// `tonic` gRPC service implementation for the cluster coordinator.
#[derive(Debug, Clone)]
pub struct CoordinatorService {
    state: Arc<CoordinatorState>,
    /// `true` when served over mTLS; plaintext (`--allow-insecure-http`) peers are
    /// treated as `PeerAuth::Insecure` (M8 #135).
    mtls_required: bool,
}

#[allow(clippy::result_large_err)]
impl CoordinatorService {
    /// Plaintext-compatible service (`mtls_required = false`).
    #[must_use]
    pub fn new(state: Arc<CoordinatorState>) -> Self {
        Self::with_mtls(state, false)
    }

    /// Service with explicit mTLS enforcement.
    #[must_use]
    pub fn with_mtls(state: Arc<CoordinatorState>, mtls_required: bool) -> Self {
        Self {
            state,
            mtls_required,
        }
    }

    #[must_use]
    pub fn state(&self) -> &Arc<CoordinatorState> {
        &self.state
    }

    fn peer_auth<T>(&self, request: &Request<T>) -> Result<PeerAuth, Status> {
        peer_auth_from_request(request, self.mtls_required)
    }

    /// Control RPC gate (`ObserveCluster` needs `viewer+`; `ScaleRate`, `Pause`, `Resume`,
    /// `Stop` need `operator+`). Returns the caller's role.
    ///
    /// * Without OIDC: unchanged M8 behaviour (operator mTLS or plaintext peers, as `admin`).
    /// * With OIDC: an operator certificate is `admin`; a worker certificate is always denied;
    ///   otherwise an `authorization: Bearer <jwt>` is required (`UNAUTHENTICATED` when
    ///   missing/invalid/expired, `PERMISSION_DENIED` for an insufficient role).
    async fn authorize_control<T>(
        &self,
        request: &Request<T>,
        required: Role,
        rpc: &str,
    ) -> Result<Role, Status> {
        let Some(verifier) = self.state.oidc.as_ref() else {
            require_operator(&self.peer_auth(request)?)?;
            return Ok(Role::Admin);
        };
        let has_cert = request.peer_certs().is_some_and(|c| !c.is_empty());
        if self.mtls_required
            && has_cert
            && let PeerAuth::Mtls(id) = self.peer_auth(request)?
            && let Some(decision) = control_role_from_peer(&id)
        {
            let role = decision?;
            require_role(role, required, rpc)?;
            return Ok(role);
        }
        let Some(token) = bearer_token_from_metadata(request.metadata())? else {
            return Err(Status::unauthenticated(
                "control RPCs require an operator certificate (OU=loadbench-operator) or an OIDC bearer token",
            ));
        };
        let identity = verifier
            .verify(token)
            .await
            .map_err(|e| oidc_error_status(&e))?;
        require_role(identity.role, required, rpc)?;
        Ok(identity.role)
    }

    /// Worker RPC gate. Pool credentials must also present the session token minted at
    /// registration (`registering = true` skips that check; the token is minted afterwards).
    fn authorize_worker_parts(
        &self,
        auth: &PeerAuth,
        token: Option<&str>,
        worker_id: &str,
        registering: bool,
    ) -> Result<WorkerCredential, Status> {
        let cred = require_worker(auth, worker_id)?;
        if cred == WorkerCredential::Pool && !registering {
            let PeerAuth::Mtls(peer) = auth else {
                return Err(Status::permission_denied("pool credential requires mTLS"));
            };
            let binding = self
                .state
                .session_bindings
                .lock()
                .ok()
                .and_then(|g| g.get(worker_id).cloned());
            let (Some(binding), Some(presented)) = (binding, token) else {
                return Err(Status::unauthenticated(
                    "missing or unknown worker session token",
                ));
            };
            if !verify_session_token(&binding, worker_id, peer, presented) {
                return Err(Status::unauthenticated("invalid worker session token"));
            }
        }
        Ok(cred)
    }

    fn authorize_worker<T>(
        &self,
        request: &Request<T>,
        worker_id: &str,
    ) -> Result<WorkerCredential, Status> {
        let auth = self.peer_auth(request)?;
        self.authorize_worker_parts(
            &auth,
            session_token_from_metadata(request.metadata()),
            worker_id,
            false,
        )
    }
}

#[allow(clippy::result_large_err)]
#[tonic::async_trait]
impl ClusterService for CoordinatorService {
    async fn register_worker(
        &self,
        request: Request<RegisterWorkerRequest>,
    ) -> Result<Response<RegisterWorkerResponse>, Status> {
        let auth = self.peer_auth(&request)?;
        let presented_session = session_token_from_metadata(request.metadata()).map(str::to_owned);
        let req = request.into_inner();
        if req.worker_id.trim().is_empty() {
            return Err(Status::invalid_argument("worker_id must not be empty"));
        }
        let credential = self.authorize_worker_parts(&auth, None, &req.worker_id, true)?;
        if !self.state.is_token_valid(&req.join_token) {
            return Err(Status::unauthenticated("invalid join token"));
        }

        let hb_ms = u64::try_from(self.state.heartbeat_interval.as_millis()).unwrap_or(5_000);
        let lease_ms = hb_ms.saturating_mul(3);
        let feeder_sharding = req.features.as_ref().is_some_and(|f| f.feeder_sharding);
        let per_phase_sharding = req.features.as_ref().is_some_and(|f| f.per_phase_sharding);
        let features = req
            .features
            .as_ref()
            .map(CompiledFeatures::from)
            .unwrap_or_default();

        let bound = self.state.bound_spec_features.read().await;
        let mut workers = self.state.workers.write().await;
        // A shared pool certificate must not let one pod hijack another pod's live session:
        // re-registering a worker_id whose binding is still live (heartbeat within the lease)
        // requires that binding's current session token. Per-worker certs (CN == worker_id)
        // are already pinned to their id by `require_worker`.
        if let (WorkerCredential::Pool, PeerAuth::Mtls(peer)) = (credential, &auth) {
            let existing = self
                .state
                .session_bindings
                .lock()
                .ok()
                .and_then(|g| g.get(&req.worker_id).cloned());
            let live = workers.get(&req.worker_id).is_some_and(|w| {
                unix_ms_now().saturating_sub(w.last_heartbeat_unix_ms) <= lease_ms
            });
            if let Some(binding) = existing
                && live
                && !presented_session
                    .as_deref()
                    .is_some_and(|t| verify_session_token(&binding, &req.worker_id, peer, t))
            {
                return Err(Status::already_exists(format!(
                    "worker_id '{}' already has a live session; present its session token or \
                     wait for its lease to expire",
                    req.worker_id
                )));
            }
        }
        if self.state.run_dispatched.load(Ordering::SeqCst) {
            return Ok(Response::new(RegisterWorkerResponse {
                accepted: false,
                reason: "run already started".to_string(),
                run_id: self.state.run_id.clone(),
                heartbeat_interval_ms: hb_ms,
                lease_timeout_ms: lease_ms,
                server_time_unix_ms: unix_ms_now(),
                worker_session_token: String::new(),
            }));
        }
        if let Some(required) = bound.as_ref() {
            for &(feature, capability) in required {
                if !features.supports(feature) {
                    return Ok(Response::new(RegisterWorkerResponse {
                        accepted: false,
                        reason: format!(
                            "worker '{}' is missing required feature '{}' (needed for '{}')",
                            req.worker_id, feature, capability
                        ),
                        run_id: self.state.run_id.clone(),
                        heartbeat_interval_ms: hb_ms,
                        lease_timeout_ms: lease_ms,
                        server_time_unix_ms: unix_ms_now(),
                        worker_session_token: String::new(),
                    }));
                }
            }
        }

        workers
            .entry(req.worker_id.clone())
            .and_modify(|w| {
                if w.control_tx.as_ref().is_some_and(mpsc::Sender::is_closed) {
                    w.control_tx = None;
                }
                w.last_heartbeat_unix_ms = unix_ms_now();
                w.features = features;
                w.feeder_sharding = feeder_sharding;
                w.per_phase_sharding = per_phase_sharding;
            })
            .or_insert(RegisteredWorker {
                control_tx: None,
                last_heartbeat_unix_ms: unix_ms_now(),
                active_vus: 0,
                sent_requests: 0,
                features,
                feeder_sharding,
                per_phase_sharding,
            });
        drop(workers);
        drop(bound);

        let worker_session_token = match (credential, &auth) {
            (WorkerCredential::Pool, PeerAuth::Mtls(peer)) => {
                let (token, binding) = mint_session_token(&req.worker_id, peer)
                    .map_err(|_| Status::internal("failed to mint worker session token"))?;
                if let Ok(mut guard) = self.state.session_bindings.lock() {
                    guard.insert(req.worker_id.clone(), binding);
                }
                token.as_str().to_string()
            }
            _ => String::new(),
        };

        Ok(Response::new(RegisterWorkerResponse {
            accepted: true,
            reason: "ok".to_string(),
            run_id: self.state.run_id.clone(),
            heartbeat_interval_ms: hb_ms,
            lease_timeout_ms: lease_ms,
            server_time_unix_ms: unix_ms_now(),
            worker_session_token,
        }))
    }

    async fn heartbeat(
        &self,
        request: Request<HeartbeatRequest>,
    ) -> Result<Response<HeartbeatResponse>, Status> {
        let auth = self.peer_auth(&request)?;
        let token = session_token_from_metadata(request.metadata()).map(str::to_owned);
        let req = request.into_inner();
        self.authorize_worker_parts(&auth, token.as_deref(), &req.worker_id, false)?;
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
        let auth = self.peer_auth(&request)?;
        let token = session_token_from_metadata(request.metadata()).map(str::to_owned);
        let req = request.into_inner();
        self.authorize_worker_parts(&auth, token.as_deref(), &req.worker_id, false)?;
        if !self.state.is_token_valid(&req.join_token) {
            return Err(Status::unauthenticated("invalid join token"));
        }

        let (tx, rx) = mpsc::channel(32);
        let worker_id = req.worker_id.clone();
        let bound = self.state.bound_spec_features.read().await;
        let mut workers = self.state.workers.write().await;
        let mut planner = self.state.planner.lock().await;
        if self.state.run_dispatched.load(Ordering::SeqCst) {
            return Err(Status::failed_precondition("run already started"));
        }
        let Some(entry) = workers.get_mut(&req.worker_id) else {
            return Err(Status::failed_precondition(format!(
                "worker '{}' must register before opening control stream",
                req.worker_id
            )));
        };
        if let Some(required) = bound.as_ref() {
            for &(feature, capability) in required {
                if !entry.features.supports(feature) {
                    return Err(Status::failed_precondition(format!(
                        "worker '{}' is missing required feature '{}' (needed for '{}')",
                        req.worker_id, feature, capability
                    )));
                }
            }
        }
        entry.control_tx = Some(tx.clone());
        entry.last_heartbeat_unix_ms = unix_ms_now();
        planner.register_worker(worker_id);
        drop(planner);
        drop(workers);
        drop(bound);

        let current_secrets = self.state.secret_set.read().await.clone();
        if current_secrets.version > 0 || !current_secrets.taint_secrets.is_empty() {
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
        let auth = self.peer_auth(&request)?;
        let token = session_token_from_metadata(request.metadata()).map(str::to_owned);
        let cred = require_worker_cert(&auth)?;
        if cred == WorkerCredential::Pool {
            let PeerAuth::Mtls(peer) = &auth else {
                return Err(Status::permission_denied("pool credential requires mTLS"));
            };
            let Some(presented) = token.as_deref() else {
                return Err(Status::unauthenticated(
                    "missing or unknown worker session token",
                ));
            };
            let valid_for_any = self
                .state
                .session_bindings
                .lock()
                .ok()
                .is_some_and(|bindings| {
                    bindings.values().fold(false, |acc, b| {
                        acc | verify_session_token_for_peer(b, peer, presented)
                    })
                });
            if !valid_for_any {
                return Err(Status::unauthenticated(
                    "missing or unknown worker session token",
                ));
            }
        }
        let mut stream = request.into_inner();
        let mut last_seq = 0u64;
        let mut saw_frame = false;
        let mut final_worker_id: Option<String> = None;

        while let Some(msg) = stream.message().await? {
            saw_frame = true;
            self.authorize_worker_parts(&auth, token.as_deref(), &msg.worker_id, false)?;
            last_seq = msg.bucket_seq;
            let outcome = {
                let mut merger = self.state.merger.lock().await;
                merger
                    .merge_delta_with_redactor_opt(&msg, Some(&self.state.redactor), false)
                    .map_err(|e| Status::invalid_argument(e.to_string()))?
            };
            if msg.is_final {
                final_worker_id = Some(msg.worker_id.clone());
            }
            if outcome == MergeOutcome::Merged {
                self.state
                    .total_http_reqs
                    .fetch_add(msg.http_reqs, Ordering::Relaxed);
                self.state
                    .total_http_failed
                    .fetch_add(msg.http_req_failed, Ordering::Relaxed);

                if (msg.llm_cost_nano_usd > 0 || msg.llm_budget_exhausted)
                    && let Some(reason) = self.state.record_worker_llm_cost(
                        &msg.worker_id,
                        msg.llm_cost_nano_usd,
                        msg.llm_budget_exhausted,
                    )
                {
                    let _ = self.state.broadcast_stop(&self.state.run_id, &reason).await;
                }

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

        if !saw_frame {
            return Err(Status::invalid_argument(
                "metrics stream closed without any MetricsDeltaMsg frames",
            ));
        }

        if let Some(worker_id) = final_worker_id {
            self.state
                .merger
                .lock()
                .await
                .mark_worker_finished(worker_id);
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
        self.authorize_control(&request, Role::Operator, "ScaleRate")
            .await?;
        let req = request.into_inner();
        let run_id = if req.run_id.is_empty() {
            self.state.run_id.as_str()
        } else {
            req.run_id.as_str()
        };
        let (applied, clamped) = self.state.clamp_rate(req.new_rate_per_sec);
        let delivered = self.state.broadcast_scale_rate(run_id, applied).await;
        let message = if clamped {
            format!(
                "scaled rate to {applied} rps (requested {} clamped to policy max_rps)",
                req.new_rate_per_sec
            )
        } else {
            format!("scaled rate to {applied} rps")
        };
        Ok(Response::new(ControlAck {
            ok: true,
            message,
            delivered_workers: delivered,
        }))
    }

    async fn stop(&self, request: Request<StopRequest>) -> Result<Response<ControlAck>, Status> {
        self.authorize_control(&request, Role::Operator, "Stop")
            .await?;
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

    async fn force_stop(
        &self,
        request: Request<StopRequest>,
    ) -> Result<Response<ControlAck>, Status> {
        self.authorize_control(&request, Role::Operator, "ForceStop")
            .await?;
        let req = request.into_inner();
        let run_id = if req.run_id.is_empty() {
            self.state.run_id.as_str()
        } else {
            req.run_id.as_str()
        };
        let reason = if req.reason.is_empty() {
            "operator force stop"
        } else {
            req.reason.as_str()
        };
        let delivered = self.state.broadcast_force_stop(run_id, reason).await;
        Ok(Response::new(ControlAck {
            ok: true,
            message: format!("force stopped: {reason}"),
            delivered_workers: delivered,
        }))
    }

    async fn pause(&self, request: Request<PauseRequest>) -> Result<Response<ControlAck>, Status> {
        self.authorize_control(&request, Role::Operator, "Pause")
            .await?;
        let req = request.into_inner();
        let run_id = if req.run_id.is_empty() {
            self.state.run_id.clone()
        } else {
            req.run_id
        };
        if self.state.stopped.load(Ordering::SeqCst) {
            return Err(Status::failed_precondition("run is stopping"));
        }
        if !self.state.run_dispatched.load(Ordering::SeqCst) {
            return Err(Status::failed_precondition("no active run to pause"));
        }
        let delivered = self.state.broadcast_pause(&run_id, &req.reason).await;
        Ok(Response::new(ControlAck {
            ok: true,
            message: "paused".to_string(),
            delivered_workers: delivered,
        }))
    }

    async fn resume(
        &self,
        request: Request<ResumeRequest>,
    ) -> Result<Response<ControlAck>, Status> {
        self.authorize_control(&request, Role::Operator, "Resume")
            .await?;
        let req = request.into_inner();
        let run_id = if req.run_id.is_empty() {
            self.state.run_id.clone()
        } else {
            req.run_id
        };
        if self.state.stopped.load(Ordering::SeqCst) {
            return Err(Status::failed_precondition("run is stopping"));
        }
        if !self.state.run_dispatched.load(Ordering::SeqCst) {
            return Err(Status::failed_precondition("no active run to resume"));
        }
        let delivered = self.state.broadcast_resume(&run_id).await;
        Ok(Response::new(ControlAck {
            ok: true,
            message: "resumed".to_string(),
            delivered_workers: delivered,
        }))
    }

    type ObserveClusterStream = ReceiverStream<Result<ClusterLiveEvent, Status>>;

    async fn observe_cluster(
        &self,
        request: Request<ObserveClusterRequest>,
    ) -> Result<Response<Self::ObserveClusterStream>, Status> {
        self.authorize_control(&request, Role::Viewer, "ObserveCluster")
            .await?;
        let req = request.into_inner();
        if !req.run_id.is_empty() && req.run_id != self.state.run_id {
            return Err(Status::not_found(format!("unknown run '{}'", req.run_id)));
        }
        let interval_ms = match req.interval_ms {
            0 => 500,
            n => n.clamp(100, 5_000),
        };
        let state = Arc::clone(&self.state);
        let (tx, rx) = mpsc::channel(4);
        tokio::spawn(async move {
            let mut ticker = tokio::time::interval(Duration::from_millis(u64::from(interval_ms)));
            ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
            loop {
                ticker.tick().await;
                let event = state.live_event().await;
                if tx.send(Ok(event)).await.is_err() {
                    break;
                }
            }
        });
        Ok(Response::new(ReceiverStream::new(rx)))
    }

    type StreamFeederBundleStream = ReceiverStream<Result<FeederBundleChunk, Status>>;

    async fn stream_feeder_bundle(
        &self,
        request: Request<FeederBundleRequest>,
    ) -> Result<Response<Self::StreamFeederBundleStream>, Status> {
        self.authorize_worker(&request, &request.get_ref().worker_id)?;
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

    type StreamProtoBundleStream = ReceiverStream<Result<ProtoBundleChunk, Status>>;

    async fn stream_proto_bundle(
        &self,
        request: Request<ProtoBundleRequest>,
    ) -> Result<Response<Self::StreamProtoBundleStream>, Status> {
        self.authorize_worker(&request, &request.get_ref().worker_id)?;
        let req = request.into_inner();
        let run_id = if req.run_id.is_empty() {
            self.state.run_id.clone()
        } else {
            req.run_id
        };
        let chunks = {
            let bundles = self.state.proto_bundles.read().await;
            let Some(bundle) = bundles.get(&req.bundle_id) else {
                return Err(Status::not_found(format!(
                    "unknown proto bundle '{}'",
                    req.bundle_id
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

    type StreamWasmBundleStream = ReceiverStream<Result<WasmBundleChunk, Status>>;

    async fn stream_wasm_bundle(
        &self,
        request: Request<WasmBundleRequest>,
    ) -> Result<Response<Self::StreamWasmBundleStream>, Status> {
        // Same worker mTLS (`OU=loadbench-worker`) + session-token authz as the other bundles.
        self.authorize_worker(&request, &request.get_ref().worker_id)?;
        let req = request.into_inner();
        let run_id = if req.run_id.is_empty() {
            self.state.run_id.clone()
        } else {
            req.run_id
        };
        let chunks = self
            .state
            .wasm_bundle
            .read()
            .await
            .to_chunks(&run_id, &req.sha256)
            .ok_or_else(|| Status::not_found("unknown wasm module hash"))?;
        let (tx, rx) = mpsc::channel(8);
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
        self.authorize_worker(&request, &request.get_ref().worker_id)?;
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
        self.authorize_worker(&request, &request.get_ref().worker_id)?;
        let req = request.into_inner();
        let mut leasers = self.state.unique_leasers.lock().await;
        let Some(leaser) = leasers.get_mut(&req.feeder_name) else {
            return Err(Status::not_found(format!(
                "unknown unique feeder '{}'",
                req.feeder_name
            )));
        };
        let ttl_ms = u64::try_from(leaser.lease_ttl().as_millis()).unwrap_or(15_000);
        if let Some(owner) = leaser.lease_owner(req.lease_id)
            && owner != req.worker_id
        {
            return Err(Status::permission_denied(format!(
                "lease {} is not held by worker '{}'",
                req.lease_id, req.worker_id
            )));
        }
        let ok = leaser.ack_progress(
            &req.worker_id,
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

    let mtls_required = tls.is_some();
    // With OIDC, control-plane clients may authenticate by bearer token alone, so the TLS
    // layer makes client certificates optional; worker RPCs still demand a verified
    // `OU=loadbench-worker` certificate in `peer_auth_from_request` (M9 #148).
    let client_cert_optional = state.oidc_verifier().is_some();
    let mut builder = Server::builder();
    if let Some(tls_cfg) = tls {
        // Copies are handed to tonic; `tls_cfg` zeroizes its own buffers on drop.
        let identity = Identity::from_pem(&tls_cfg.server_cert_pem, &tls_cfg.server_key_pem);
        let ca = Certificate::from_pem(&tls_cfg.ca_cert_pem);
        let server_tls = ServerTlsConfig::new()
            .identity(identity)
            .client_ca_root(ca)
            .client_auth_optional(client_cert_optional);
        builder = builder.tls_config(server_tls)?;
    }

    let svc = ClusterServiceServer::new(CoordinatorService::with_mtls(state, mtls_required));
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

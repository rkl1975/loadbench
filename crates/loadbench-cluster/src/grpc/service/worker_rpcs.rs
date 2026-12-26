//! Worker-facing gRPC RPC handlers (`RegisterWorker`, `Heartbeat`, `ControlStream`, `StreamMetrics`).

use std::sync::atomic::Ordering;
use std::time::Instant;

use loadbench_core::config::CompiledFeatures;
use tokio::sync::mpsc;
use tokio_stream::wrappers::ReceiverStream;
use tonic::{Request, Response, Status, Streaming};

use super::server::CoordinatorService;
use crate::authz::{
    PeerAuth, WorkerCredential, mint_session_token, require_worker_cert,
    session_token_from_metadata, verify_session_token, verify_session_token_for_peer,
};
use crate::grpc::coordinator::RegisteredWorker;
use crate::grpc::unix_ms_now;
use crate::merge::MergeOutcome;
use crate::pb::{
    ControlCommand, ControlSubscribeRequest, HeartbeatRequest, HeartbeatResponse, MetricsAck,
    MetricsDeltaMsg, RegisterWorkerRequest, RegisterWorkerResponse, control_command,
};

#[allow(clippy::result_large_err)]
impl CoordinatorService {
    pub(super) async fn handle_register_worker(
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
        let strict_feeder_bundles = req
            .features
            .as_ref()
            .is_some_and(|f| f.strict_feeder_bundles);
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
        if self.state.strict_operator_assets.load(Ordering::SeqCst) && !strict_feeder_bundles {
            return Ok(Response::new(RegisterWorkerResponse {
                accepted: false,
                reason: format!(
                    "worker '{}' does not advertise 'strict_feeder_bundles' required for strict operator asset mode; deploy matched coordinator/worker images",
                    req.worker_id
                ),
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
                w.strict_feeder_bundles = strict_feeder_bundles;
            })
            .or_insert(RegisteredWorker {
                control_tx: None,
                last_heartbeat_unix_ms: unix_ms_now(),
                active_vus: 0,
                sent_requests: 0,
                features,
                feeder_sharding,
                per_phase_sharding,
                strict_feeder_bundles,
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

    pub(super) async fn handle_heartbeat(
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

    pub(super) async fn handle_control_stream(
        &self,
        request: Request<ControlSubscribeRequest>,
    ) -> Result<Response<ReceiverStream<Result<ControlCommand, Status>>>, Status> {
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
        if self.state.strict_operator_assets.load(Ordering::SeqCst) && !entry.strict_feeder_bundles
        {
            return Err(Status::failed_precondition(format!(
                "worker '{}' does not advertise 'strict_feeder_bundles' required for strict operator asset mode",
                req.worker_id
            )));
        }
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

    pub(super) async fn handle_stream_metrics(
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
}

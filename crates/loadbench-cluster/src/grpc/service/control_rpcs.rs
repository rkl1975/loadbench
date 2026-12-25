//! Operator control-plane gRPC RPC handlers (`ScaleRate`, `Stop`, `ForceStop`, `Pause`, `Resume`, `ObserveCluster`).

use std::sync::Arc;
use std::sync::atomic::Ordering;
use std::time::Duration;

use loadbench_core::safety::Role;
use tokio::sync::mpsc;
use tokio_stream::wrappers::ReceiverStream;
use tonic::{Request, Response, Status};

use super::server::CoordinatorService;
use crate::pb::{
    ClusterLiveEvent, ControlAck, ObserveClusterRequest, PauseRequest, ResumeRequest,
    ScaleRateRequest, StopRequest,
};

#[allow(clippy::result_large_err)]
impl CoordinatorService {
    pub(super) async fn handle_scale_rate(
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

    pub(super) async fn handle_stop(
        &self,
        request: Request<StopRequest>,
    ) -> Result<Response<ControlAck>, Status> {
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

    pub(super) async fn handle_force_stop(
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

    pub(super) async fn handle_pause(
        &self,
        request: Request<PauseRequest>,
    ) -> Result<Response<ControlAck>, Status> {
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

    pub(super) async fn handle_resume(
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

    pub(super) async fn handle_observe_cluster(
        &self,
        request: Request<ObserveClusterRequest>,
    ) -> Result<Response<ReceiverStream<Result<ClusterLiveEvent, Status>>>, Status> {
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
}

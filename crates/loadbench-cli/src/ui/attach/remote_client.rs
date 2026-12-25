use std::sync::Arc;
use std::time::Duration;

use loadbench_cluster::EndpointSecurityConfig;
use loadbench_cluster::grpc::{CoordinatorState, connect_coordinator_client};
use loadbench_cluster::observe::observe_cluster;
use loadbench_cluster::pb;
use tokio::sync::{mpsc, oneshot, watch};

use super::super::ControlError;
use super::events::{
    AttachError, LIVE_INTERVAL, ScaleOutcome, cluster_attach_error, parse_applied_rate,
    status_attach_error, status_control_error,
};

/// Live-control target for cluster dashboards and the attach TUI.
#[derive(Clone)]
pub enum ClusterControl {
    /// In-process coordinator (`coordinator --ui-bind`).
    Coordinator(Arc<CoordinatorState>),
    /// Remote coordinator over mTLS (`ui --attach`).
    Attach(RemoteCluster),
}

fn require_active(state: &CoordinatorState, what: &str) -> Result<(), ControlError> {
    if state.is_stopped() {
        return Err(ControlError::NoActiveRun("run is stopping".to_string()));
    }
    if !state.is_run_dispatched() {
        return Err(ControlError::NoActiveRun(format!(
            "no active run to {what}"
        )));
    }
    Ok(())
}

impl ClusterControl {
    /// Operator policy `max_rps` enforced by the coordinator.
    #[must_use]
    pub fn policy_max_rps(&self) -> Option<u64> {
        match self {
            Self::Coordinator(state) => state.operator_policy().max_rps,
            Self::Attach(remote) => remote.latest.borrow().policy_max_rps,
        }
    }

    /// Latest aggregated live event.
    pub async fn live_event(&self) -> pb::ClusterLiveEvent {
        match self {
            Self::Coordinator(state) => state.live_event().await,
            Self::Attach(remote) => remote.latest.borrow().clone(),
        }
    }

    /// Change the aggregate arrival rate (clamped to the operator policy).
    pub async fn scale(&self, requested: u64) -> Result<ScaleOutcome, ControlError> {
        match self {
            Self::Coordinator(state) => {
                require_active(state, "scale")?;
                let (applied, clamped) = state.clamp_rate(requested);
                let delivered_workers = state.broadcast_scale_rate(&state.run_id, applied).await;
                Ok(ScaleOutcome {
                    applied,
                    clamped,
                    delivered_workers,
                })
            }
            Self::Attach(remote) => {
                let ack = remote.call(RemoteOp::Scale(requested)).await?;
                let fallback = match self.policy_max_rps() {
                    Some(cap) => requested.min(cap),
                    None => requested,
                };
                let applied = parse_applied_rate(&ack.message).unwrap_or(fallback);
                Ok(ScaleOutcome {
                    applied,
                    clamped: applied < requested || ack.message.contains("clamped"),
                    delivered_workers: ack.delivered_workers,
                })
            }
        }
    }

    /// Pause dispatch on every worker. Returns the delivered-worker count.
    pub async fn pause(&self, reason: &str) -> Result<u32, ControlError> {
        match self {
            Self::Coordinator(state) => {
                require_active(state, "pause")?;
                Ok(state.broadcast_pause(&state.run_id, reason).await)
            }
            Self::Attach(remote) => remote
                .call(RemoteOp::Pause(reason.to_string()))
                .await
                .map(|a| a.delivered_workers),
        }
    }

    /// Resume dispatch on every worker. Returns the delivered-worker count.
    pub async fn resume(&self) -> Result<u32, ControlError> {
        match self {
            Self::Coordinator(state) => {
                require_active(state, "resume")?;
                Ok(state.broadcast_resume(&state.run_id).await)
            }
            Self::Attach(remote) => remote
                .call(RemoteOp::Resume)
                .await
                .map(|a| a.delivered_workers),
        }
    }

    /// Gracefully stop the run. Returns the delivered-worker count.
    pub async fn stop(&self, reason: &str) -> Result<u32, ControlError> {
        match self {
            Self::Coordinator(state) => Ok(state.broadcast_stop(&state.run_id, reason).await),
            Self::Attach(remote) => remote
                .call(RemoteOp::Stop(reason.to_string()))
                .await
                .map(|a| a.delivered_workers),
        }
    }

    /// Immediately force-stop the run. Returns the delivered-worker count.
    #[cfg(feature = "tui")]
    pub async fn force_stop(&self, reason: &str) -> Result<u32, ControlError> {
        match self {
            Self::Coordinator(state) => Ok(state.broadcast_force_stop(&state.run_id, reason).await),
            Self::Attach(remote) => remote
                .call(RemoteOp::ForceStop(reason.to_string()))
                .await
                .map(|a| a.delivered_workers),
        }
    }
}

enum RemoteOp {
    Scale(u64),
    Pause(String),
    Resume,
    Stop(String),
    #[cfg(feature = "tui")]
    ForceStop(String),
}

struct RemoteRequest {
    op: RemoteOp,
    reply: oneshot::Sender<Result<pb::ControlAck, ControlError>>,
}

/// Handle to the remote `ClusterService` bridge (control actor + `ObserveCluster` feed).
#[derive(Clone)]
pub struct RemoteCluster {
    tx: mpsc::Sender<RemoteRequest>,
    latest: watch::Receiver<pb::ClusterLiveEvent>,
    observe_error: watch::Receiver<Option<String>>,
}

impl RemoteCluster {
    /// Subscribe to the latest `ObserveCluster` frame.
    #[must_use]
    pub fn subscribe(&self) -> watch::Receiver<pb::ClusterLiveEvent> {
        self.latest.clone()
    }

    /// Subscribe to `ObserveCluster` disconnect/reconnect status (`Some(...)` when stale).
    #[must_use]
    pub fn observe_error(&self) -> watch::Receiver<Option<String>> {
        self.observe_error.clone()
    }

    async fn call(&self, op: RemoteOp) -> Result<pb::ControlAck, ControlError> {
        let (reply, rx) = oneshot::channel();
        self.tx
            .send(RemoteRequest { op, reply })
            .await
            .map_err(|_| ControlError::Upstream("attach control channel closed".to_string()))?;
        rx.await
            .map_err(|_| ControlError::Upstream("attach control task ended".to_string()))?
    }
}

/// Connect to the coordinator, verify the operator credentials with a preflight
/// `ObserveCluster` (first frame), then spawn the observe feed and the control actor.
pub async fn connect_remote(
    security: &EndpointSecurityConfig,
    run_id: String,
) -> Result<RemoteCluster, AttachError> {
    let (client, _) = connect_coordinator_client(security)
        .await
        .map_err(cluster_attach_error)?;

    let mut observe_client = client.clone();
    let mut stream = observe_cluster(&mut observe_client, &run_id, LIVE_INTERVAL)
        .await
        .map_err(cluster_attach_error)?;
    let first = match stream.message().await {
        Ok(Some(ev)) => ev,
        Ok(None) => {
            return Err(AttachError::Upstream(
                "ObserveCluster stream closed before the first frame".to_string(),
            ));
        }
        Err(status) => return Err(status_attach_error(status.code() as i32, status.message())),
    };
    let (latest_tx, latest_rx) = watch::channel(first);
    let (observe_err_tx, observe_err_rx) = watch::channel(None::<String>);

    let observe_run_id = run_id.clone();
    tokio::spawn(async move {
        loop {
            let disconnect_reason = loop {
                let next_msg = tokio::select! {
                    biased;
                    _ = latest_tx.closed() => return,
                    msg = stream.message() => msg,
                };
                match next_msg {
                    Ok(Some(ev)) => {
                        let _ = observe_err_tx.send_if_modified(|cur| {
                            if cur.is_some() {
                                *cur = None;
                                true
                            } else {
                                false
                            }
                        });
                        if latest_tx.send(ev).is_err() {
                            return;
                        }
                    }
                    Ok(None) => {
                        break "ObserveCluster stream closed; reconnecting".to_string();
                    }
                    Err(status) => {
                        break format!(
                            "ObserveCluster disconnected (code {}): {}",
                            status.code() as i32,
                            status.message()
                        );
                    }
                }
            };
            if latest_tx.is_closed() {
                return;
            }
            let _ = observe_err_tx.send(Some(disconnect_reason));
            let mut backoff = Duration::from_millis(250);
            loop {
                tokio::select! {
                    biased;
                    _ = latest_tx.closed() => return,
                    _ = tokio::time::sleep(backoff) => {}
                }
                let reconnect_res = tokio::select! {
                    biased;
                    _ = latest_tx.closed() => return,
                    res = observe_cluster(&mut observe_client, &observe_run_id, LIVE_INTERVAL) => res,
                };
                match reconnect_res {
                    Ok(s) => {
                        stream = s;
                        break;
                    }
                    Err(err) => {
                        let _ = observe_err_tx
                            .send(Some(format!("ObserveCluster reconnect failed: {err}")));
                        backoff = (backoff * 2).min(Duration::from_secs(5));
                    }
                }
            }
        }
    });

    let (tx, mut rx) = mpsc::channel::<RemoteRequest>(16);
    tokio::spawn(async move {
        let mut client = client;
        while let Some(req) = rx.recv().await {
            let run_id = run_id.clone();
            let res = match req.op {
                RemoteOp::Scale(rate) => {
                    client
                        .scale_rate(pb::ScaleRateRequest {
                            run_id,
                            new_rate_per_sec: rate,
                        })
                        .await
                }
                RemoteOp::Pause(reason) => client.pause(pb::PauseRequest { run_id, reason }).await,
                RemoteOp::Resume => client.resume(pb::ResumeRequest { run_id }).await,
                RemoteOp::Stop(reason) => client.stop(pb::StopRequest { run_id, reason }).await,
                #[cfg(feature = "tui")]
                RemoteOp::ForceStop(reason) => {
                    client.force_stop(pb::StopRequest { run_id, reason }).await
                }
            };
            let res = res
                .map(|r| r.into_inner())
                .map_err(|s| status_control_error(s.code() as i32, s.message()));
            let _ = req.reply.send(res);
        }
    });

    Ok(RemoteCluster {
        tx,
        latest: latest_rx,
        observe_error: observe_err_rx,
    })
}

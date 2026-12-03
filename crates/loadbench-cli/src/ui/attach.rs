//! Cluster dashboard backends (M8 #136 / #137):
//!
//! - `loadbench coordinator --ui-bind`: dashboard controls act directly on the in-process
//!   [`CoordinatorState`] (rates clamped by `CoordinatorState::clamp_rate` to the
//!   coordinator's `OperatorPolicy`), metrics come from `CoordinatorState::live_event`.
//! - `loadbench ui --attach <endpoint>`: an mTLS bridge using an operator certificate
//!   (`OU=loadbench-operator`). `ObserveCluster` frames feed `/api/events`; dashboard POSTs
//!   become `ScaleRate` / `Pause` / `Resume` / `Stop` RPCs (clamped server-side).

use std::net::SocketAddr;
use std::process::ExitCode;
use std::sync::Arc;
use std::time::Duration;

use loadbench_cluster::grpc::{CoordinatorState, connect_coordinator_client};
use loadbench_cluster::observe::{live_event_to_snapshot, observe_cluster};
use loadbench_cluster::{ClusterError, EndpointSecurityConfig, pb, validate_endpoint_security};
use tokio::sync::{mpsc, oneshot, watch};

use super::{
    ControlBackend, ControlError, DashboardConfig, DashboardMode, DashboardState, LiveMetricsEvent,
    UiArgs, WorkerHealthSnapshot,
};

/// `ObserveCluster` / coordinator polling interval for dashboard frames.
pub const LIVE_INTERVAL: Duration = Duration::from_millis(500);

// gRPC status codes (stable wire values; `tonic::Code` is not nameable from this crate).
const CODE_NOT_FOUND: i32 = 5;
const CODE_PERMISSION_DENIED: i32 = 7;
const CODE_FAILED_PRECONDITION: i32 = 9;
const CODE_UNAUTHENTICATED: i32 = 16;

/// Map an aggregated [`pb::ClusterLiveEvent`] into the dashboard SSE payload.
#[must_use]
pub fn live_event_to_dashboard(ev: &pb::ClusterLiveEvent) -> LiveMetricsEvent {
    let snap = live_event_to_snapshot(ev);
    let workers = ev
        .workers
        .iter()
        .map(|w| WorkerHealthSnapshot {
            worker_id: w.worker_id.clone(),
            state: w.state.clone(),
            rps: w.rate_per_sec as f64,
            last_heartbeat_ms: if w.last_heartbeat_unix_ms == 0 {
                0
            } else {
                ev.timestamp_unix_ms
                    .saturating_sub(w.last_heartbeat_unix_ms)
            },
            active_vus: w.active_vus,
            sent_requests: w.sent_requests,
            finished: w.finished,
        })
        .collect();
    let active_workers = ev
        .workers
        .iter()
        .filter(|w| !w.finished && w.state != "disconnected")
        .count();
    LiveMetricsEvent {
        timestamp_ms: ev.timestamp_unix_ms,
        run_id: (!ev.run_id.is_empty()).then(|| ev.run_id.clone()),
        status: dashboard_status(&ev.status),
        rps: ev.rps,
        target_rps: ev.target_rate_per_sec,
        p50_ms: ev.p50_ms,
        p95_ms: ev.p95_ms,
        p99_ms: ev.p99_ms,
        error_rate: ev.error_rate,
        active_workers,
        workers,
        paused: ev.paused,
        elapsed_ms: ev.elapsed_ms,
        http_reqs_total: ev.http_reqs_total,
        http_req_failed: ev.http_req_failed,
        steps: snap.steps,
        recent_errors: snap.recent_errors,
        breaker_margins: snap.breaker_margins,
        policy_max_rps: ev.policy_max_rps,
    }
}

/// Coordinator `pending` (nothing dispatched yet) is the dashboard's `idle`.
fn dashboard_status(status: &str) -> String {
    match status {
        "" | "pending" => "idle".to_string(),
        other => other.to_string(),
    }
}

/// Outcome of a cluster `SCALE_RATE`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ScaleOutcome {
    pub applied: u64,
    pub clamped: bool,
    pub delivered_workers: u32,
}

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
}

/// Parse the applied rate out of the coordinator's `ScaleRate` ack
/// (`"scaled rate to {applied} rps ..."`).
fn parse_applied_rate(message: &str) -> Option<u64> {
    message
        .strip_prefix("scaled rate to ")?
        .split_whitespace()
        .next()?
        .parse()
        .ok()
}

enum RemoteOp {
    Scale(u64),
    Pause(String),
    Resume,
    Stop(String),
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
}

impl RemoteCluster {
    /// Subscribe to the latest `ObserveCluster` frame.
    #[must_use]
    pub fn subscribe(&self) -> watch::Receiver<pb::ClusterLiveEvent> {
        self.latest.clone()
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

fn status_control_error(code: i32, message: &str) -> ControlError {
    match code {
        CODE_FAILED_PRECONDITION => ControlError::NoActiveRun(message.to_string()),
        _ => ControlError::Upstream(format!("coordinator RPC failed (code {code}): {message}")),
    }
}

/// Why `ui --attach` could not attach.
#[derive(Debug)]
pub enum AttachError {
    /// Credentials rejected (`PermissionDenied` / `Unauthenticated`) or unknown run: exit 3.
    Rejected(String),
    /// Invalid configuration (pin mismatch, bad endpoint, missing credentials): exit 3.
    Config(String),
    /// Transport or unexpected upstream failure: exit 4.
    Upstream(String),
}

impl AttachError {
    pub fn exit_code(&self) -> ExitCode {
        match self {
            Self::Rejected(_) | Self::Config(_) => ExitCode::from(3),
            Self::Upstream(_) => ExitCode::from(4),
        }
    }
}

impl std::fmt::Display for AttachError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Rejected(m) => write!(f, "coordinator rejected the attach request: {m}"),
            Self::Config(m) => f.write_str(m),
            Self::Upstream(m) => write!(f, "coordinator unreachable: {m}"),
        }
    }
}

fn status_attach_error(code: i32, message: &str) -> AttachError {
    match code {
        CODE_PERMISSION_DENIED | CODE_UNAUTHENTICATED | CODE_NOT_FOUND => {
            AttachError::Rejected(message.to_string())
        }
        _ => AttachError::Upstream(format!("ObserveCluster failed (code {code}): {message}")),
    }
}

fn cluster_attach_error(err: ClusterError) -> AttachError {
    match err {
        ClusterError::RpcStatus(status) => {
            status_attach_error(status.code() as i32, status.message())
        }
        ClusterError::Transport(_) | ClusterError::Io(_) => AttachError::Upstream(err.to_string()),
        other => AttachError::Config(other.to_string()),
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

    let observe_run_id = run_id.clone();
    tokio::spawn(async move {
        loop {
            while let Ok(Some(ev)) = stream.message().await {
                if latest_tx.send(ev).is_err() {
                    return;
                }
            }
            let mut backoff = Duration::from_millis(250);
            loop {
                if latest_tx.is_closed() {
                    return;
                }
                tokio::time::sleep(backoff).await;
                match observe_cluster(&mut observe_client, &observe_run_id, LIVE_INTERVAL).await {
                    Ok(s) => {
                        stream = s;
                        break;
                    }
                    Err(_) => backoff = (backoff * 2).min(Duration::from_secs(5)),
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
    })
}

/// Feed dashboard SSE subscribers from `control` until `shutdown` flips.
pub fn spawn_dashboard_pump(
    control: ClusterControl,
    state: DashboardState,
    mut shutdown: watch::Receiver<bool>,
) -> tokio::task::JoinHandle<()> {
    tokio::spawn(async move {
        match control {
            ClusterControl::Coordinator(cs) => {
                let mut ticker = tokio::time::interval(LIVE_INTERVAL);
                ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
                loop {
                    tokio::select! {
                        _ = ticker.tick() => {
                            let ev = cs.live_event().await;
                            state.publish_metrics(live_event_to_dashboard(&ev)).await;
                        }
                        res = shutdown.changed() => {
                            if res.is_err() || *shutdown.borrow() { return; }
                        }
                    }
                }
            }
            ClusterControl::Attach(remote) => {
                let mut rx = remote.subscribe();
                loop {
                    let ev = rx.borrow_and_update().clone();
                    state.publish_metrics(live_event_to_dashboard(&ev)).await;
                    tokio::select! {
                        res = rx.changed() => if res.is_err() { return; },
                        res = shutdown.changed() => {
                            if res.is_err() || *shutdown.borrow() { return; }
                        }
                    }
                }
            }
        }
    })
}

/// Start a cluster-backed dashboard: bind, serve, and pump live frames.
/// Returns the bound address and a handle that completes after shutdown.
pub async fn spawn_cluster_dashboard(
    config: DashboardConfig,
    control: ClusterControl,
    mode: DashboardMode,
    shutdown: watch::Receiver<bool>,
) -> Result<(SocketAddr, tokio::task::JoinHandle<()>), String> {
    let bind = config.bind;
    let runs_dir = config.runs_dir.clone();
    let state = DashboardState::try_new(config)
        .map_err(|e| {
            format!(
                "failed to open run history store in '{}': {e}",
                runs_dir.display()
            )
        })?
        .with_backend(mode, ControlBackend::Cluster(control.clone()));
    state
        .publish_metrics(live_event_to_dashboard(&control.live_event().await))
        .await;
    let (addr, server) = super::spawn_dashboard_server(state.clone(), bind, shutdown.clone())
        .await
        .map_err(|e| format!("failed to bind dashboard {bind}: {e}"))?;
    let pump = spawn_dashboard_pump(control, state, shutdown);
    let handle = tokio::spawn(async move {
        let _ = server.await;
        pump.abort();
    });
    Ok((addr, handle))
}

fn read_pem(flag: &str, path: Option<&std::path::PathBuf>) -> Result<Vec<u8>, String> {
    let path = path.ok_or_else(|| {
        format!("ui --attach requires --ca, --cert, --key, and --ca-pin (mTLS is mandatory; missing {flag})")
    })?;
    std::fs::read(path).map_err(|e| format!("failed to read {flag} '{}': {e}", path.display()))
}

fn build_attach_security(args: &UiArgs, endpoint: &str) -> Result<EndpointSecurityConfig, String> {
    if !endpoint.trim().starts_with("https://") {
        return Err(format!(
            "ui --attach requires an https:// endpoint (mTLS is mandatory), got '{endpoint}'"
        ));
    }
    let ca_cert_pem = read_pem("--ca", args.ca.as_ref())?;
    let client_cert_pem = read_pem("--cert", args.cert.as_ref())?;
    let client_key_pem = read_pem("--key", args.key.as_ref())?;
    let ca_pin = args
        .ca_pin
        .clone()
        .filter(|p| !p.trim().is_empty())
        .ok_or_else(|| {
            "ui --attach requires --ca, --cert, --key, and --ca-pin (mTLS is mandatory; missing --ca-pin)"
                .to_string()
        })?;
    let security = EndpointSecurityConfig {
        endpoint: endpoint.trim().to_string(),
        token: None,
        allow_insecure_http: false,
        ca_cert_pem: Some(ca_cert_pem),
        client_cert_pem: Some(client_cert_pem),
        client_key_pem: Some(client_key_pem),
        ca_pin_sha256: Some(ca_pin),
    };
    validate_endpoint_security(&security).map_err(|e| e.to_string())?;
    Ok(security)
}

/// Execute `loadbench ui --attach <endpoint>`.
pub fn execute_ui_attach(args: &UiArgs, endpoint: &str) -> ExitCode {
    let security = match build_attach_security(args, endpoint) {
        Ok(s) => s,
        Err(msg) => {
            eprintln!("error: {msg}");
            return ExitCode::from(3);
        }
    };
    let config = match super::config_from_args(args) {
        Ok(c) => c,
        Err(msg) => {
            eprintln!("error: {msg}");
            return ExitCode::from(3);
        }
    };
    let rt = match tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()
    {
        Ok(r) => r,
        Err(err) => {
            eprintln!("error: failed to start async runtime: {err}");
            return ExitCode::from(4);
        }
    };
    let run_id = args.run_id.clone().unwrap_or_default();
    let endpoint_label = security.endpoint.clone();
    #[cfg(feature = "tui")]
    let want_tui = args.tui;

    rt.block_on(async move {
        let remote = match connect_remote(&security, run_id).await {
            Ok(r) => r,
            Err(err) => {
                eprintln!("error: {err}");
                return err.exit_code();
            }
        };
        let control = ClusterControl::Attach(remote);
        let (shutdown_tx, shutdown_rx) = watch::channel(false);
        let (addr, handle) = match spawn_cluster_dashboard(
            config,
            control.clone(),
            DashboardMode::Attach,
            shutdown_rx,
        )
        .await
        {
            Ok(v) => v,
            Err(msg) => {
                eprintln!("error: {msg}");
                return ExitCode::from(4);
            }
        };
        eprintln!("loadbench dashboard listening on http://{addr} (attached to {endpoint_label})");

        #[cfg(feature = "tui")]
        let ran_tui = if want_tui && crate::tui::is_interactive_tty() {
            let controller = attach_tui_controller(&control, &endpoint_label);
            let (_finished_tx, finished_rx) = watch::channel(false);
            let _ = crate::tui::run_controlled_tui(controller, finished_rx).await;
            true
        } else {
            if want_tui {
                eprintln!("warning: --tui ignored: stdout/stderr is not an interactive terminal");
            }
            false
        };
        #[cfg(not(feature = "tui"))]
        let ran_tui = false;

        if !ran_tui {
            let _ = tokio::signal::ctrl_c().await;
        }
        let _ = shutdown_tx.send(true);
        let _ = tokio::time::timeout(Duration::from_secs(2), handle).await;
        ExitCode::SUCCESS
    })
}

/// Apply a TUI control action to a cluster target.
#[cfg(feature = "tui")]
pub async fn apply_tui_action(
    control: &ClusterControl,
    action: crate::tui::ControlAction,
) -> Result<u32, ControlError> {
    use crate::tui::ControlAction;
    match action {
        ControlAction::SetRate { rps } => {
            if !rps.is_finite() || rps <= 0.0 {
                return Err(ControlError::InvalidRequest(format!("invalid rate: {rps}")));
            }
            control
                .scale(rps.round().max(1.0) as u64)
                .await
                .map(|o| o.delivered_workers)
        }
        ControlAction::Pause => control.pause("operator pause (tui)").await,
        ControlAction::Resume => control.resume().await,
        // No remote hard-stop RPC exists: ForceStop is a (repeated) graceful Stop.
        ControlAction::Stop => control.stop("operator stop (tui)").await,
        ControlAction::ForceStop => control.stop("operator force stop (tui)").await,
    }
}

/// Build the `ui --tui --attach` controller: snapshots from `ObserveCluster`, actions
/// queued to a task that issues the RPCs.
#[cfg(feature = "tui")]
fn attach_tui_controller(
    control: &ClusterControl,
    endpoint: &str,
) -> Arc<dyn crate::tui::TuiController> {
    let latest = match control {
        ClusterControl::Attach(remote) => remote.subscribe(),
        ClusterControl::Coordinator(_) => watch::channel(pb::ClusterLiveEvent::default()).1,
    };
    let (tx, mut rx) = mpsc::unbounded_channel();
    let exec = control.clone();
    tokio::spawn(async move {
        while let Some(action) = rx.recv().await {
            let _ = apply_tui_action(&exec, action).await;
        }
    });
    Arc::new(crate::tui::ClusterTuiController::new(
        format!("cluster {endpoint}"),
        latest,
        tx,
    ))
}

#[cfg(test)]
mod tests {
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
}

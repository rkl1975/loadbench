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
        upstream_error: None,
    }
}

fn live_dashboard_event(
    ev: &pb::ClusterLiveEvent,
    observe_error: Option<&str>,
) -> LiveMetricsEvent {
    let mut metrics = live_event_to_dashboard(ev);
    if let Some(err) = observe_error {
        metrics.status = "disconnected".to_string();
        metrics.upstream_error = Some(err.to_string());
    }
    metrics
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

    /// Immediately force-stop the run. Returns the delivered-worker count.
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
                let mut err_rx = remote.observe_error();
                loop {
                    let ev = rx.borrow_and_update().clone();
                    let err = err_rx.borrow_and_update().clone();
                    state
                        .publish_metrics(live_dashboard_event(&ev, err.as_deref()))
                        .await;
                    tokio::select! {
                        res = rx.changed() => if res.is_err() { return; },
                        res = err_rx.changed() => if res.is_err() { return; },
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
    let initial_err = match &control {
        ClusterControl::Attach(remote) => remote.observe_error().borrow().clone(),
        ClusterControl::Coordinator(_) => None,
    };
    state
        .publish_metrics(live_dashboard_event(
            &control.live_event().await,
            initial_err.as_deref(),
        ))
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
            let (controller, controller_handle) = attach_tui_controller(&control, &endpoint_label);
            let (_finished_tx, finished_rx) = watch::channel(false);
            let _ = crate::tui::run_controlled_tui(controller, finished_rx).await;
            let _ = tokio::time::timeout(Duration::from_secs(2), controller_handle).await;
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
        // `ui --attach` is a server mode: the Ctrl+C key stops the attached run like `q` and
        // the process still exits 0 (only load-running subcommands report SIGINT as 130).
        ControlAction::Stop | ControlAction::Interrupt { hard: false } => {
            control.stop("operator stop (tui)").await
        }
        ControlAction::ForceStop | ControlAction::Interrupt { hard: true } => {
            control.force_stop("operator force stop (tui)").await
        }
    }
}

/// Build the `ui --tui --attach` controller: snapshots from `ObserveCluster`, actions
/// queued to a task that issues the RPCs.
#[cfg(feature = "tui")]
fn attach_tui_controller(
    control: &ClusterControl,
    endpoint: &str,
) -> (
    Arc<dyn crate::tui::TuiController>,
    tokio::task::JoinHandle<()>,
) {
    let (latest, observe_error) = match control {
        ClusterControl::Attach(remote) => (remote.subscribe(), Some(remote.observe_error())),
        ClusterControl::Coordinator(_) => (watch::channel(pb::ClusterLiveEvent::default()).1, None),
    };
    let (tx, mut rx) = mpsc::unbounded_channel();
    let (outcomes_tx, outcomes_rx) = mpsc::unbounded_channel();
    let exec = control.clone();
    let handle = tokio::spawn(async move {
        while let Some(action) = rx.recv().await {
            if let Err(err) = apply_tui_action(&exec, action).await {
                let _ = outcomes_tx.send((action, Err(err.to_string())));
            }
        }
    });
    let controller = Arc::new(crate::tui::ClusterTuiController::new(
        format!("cluster {endpoint}"),
        latest,
        tx,
        outcomes_rx,
        observe_error,
    ));
    (controller, handle)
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
            if let Ok(Ok(ev)) =
                tokio::time::timeout(Duration::from_millis(100), events_rx.recv()).await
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
                if snap.status == "running"
                    && snap.target_rps == 200
                    && snap.upstream_error.is_none()
                {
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
}

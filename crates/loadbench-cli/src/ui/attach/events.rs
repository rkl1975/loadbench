use std::process::ExitCode;
use std::time::Duration;

use loadbench_cluster::observe::live_event_to_snapshot;
use loadbench_cluster::{ClusterError, pb};

use super::super::{ControlError, LiveMetricsEvent, WorkerHealthSnapshot};

/// `ObserveCluster` / coordinator polling interval for dashboard frames.
pub const LIVE_INTERVAL: Duration = Duration::from_millis(500);

// gRPC status codes (stable wire values; `tonic::Code` is not nameable from this crate).
const CODE_NOT_FOUND: i32 = 5;
pub(super) const CODE_PERMISSION_DENIED: i32 = 7;
pub(super) const CODE_FAILED_PRECONDITION: i32 = 9;
pub(super) const CODE_UNAUTHENTICATED: i32 = 16;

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

pub(super) fn live_dashboard_event(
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

/// Parse the applied rate out of the coordinator's `ScaleRate` ack
/// (`"scaled rate to {applied} rps ..."`).
pub(super) fn parse_applied_rate(message: &str) -> Option<u64> {
    message
        .strip_prefix("scaled rate to ")?
        .split_whitespace()
        .next()?
        .parse()
        .ok()
}

pub(super) fn status_control_error(code: i32, message: &str) -> ControlError {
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

pub(super) fn status_attach_error(code: i32, message: &str) -> AttachError {
    match code {
        CODE_PERMISSION_DENIED | CODE_UNAUTHENTICATED | CODE_NOT_FOUND => {
            AttachError::Rejected(message.to_string())
        }
        _ => AttachError::Upstream(format!("ObserveCluster failed (code {code}): {message}")),
    }
}

pub(super) fn cluster_attach_error(err: ClusterError) -> AttachError {
    match err {
        ClusterError::RpcStatus(status) => {
            status_attach_error(status.code() as i32, status.message())
        }
        ClusterError::Transport(_) | ClusterError::Io(_) => AttachError::Upstream(err.to_string()),
        other => AttachError::Config(other.to_string()),
    }
}

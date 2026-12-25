use axum::Json;
use axum::body::Body;
use axum::extract::State;
use axum::http::{HeaderMap, Response, StatusCode};
use axum::response::IntoResponse;
use serde::{Deserialize, Serialize};

use super::super::auth::{csrf_forbidden_response, is_valid_csrf, json_error_response};
#[cfg(feature = "cluster")]
use super::super::server::ControlBackend;
use super::super::server::{DashboardControlCommand, DashboardState};

#[derive(Deserialize)]
pub(super) struct ScaleRequest {
    #[serde(alias = "rps")]
    rate_per_sec: u64,
}

#[derive(Serialize)]
struct ScaleResponse {
    status: &'static str,
    action: &'static str,
    requested_rps: u64,
    applied_rps: u64,
    clamped: bool,
    policy_max_rps: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    delivered_workers: Option<u32>,
}

/// Failure of a dashboard control action routed to a cluster backend.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ControlError {
    /// No dispatched (or a stopping) run: HTTP 409 `no_active_run`.
    NoActiveRun(String),
    /// Invalid request value: HTTP 400 `invalid_request`.
    InvalidRequest(String),
    /// Remote `ClusterService` RPC or transport failure: HTTP 502 `upstream_error`.
    #[cfg_attr(not(feature = "cluster"), allow(dead_code))]
    Upstream(String),
}

impl std::fmt::Display for ControlError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::NoActiveRun(m) | Self::InvalidRequest(m) | Self::Upstream(m) => f.write_str(m),
        }
    }
}

fn control_error_response(err: &ControlError) -> Response<Body> {
    match err {
        ControlError::NoActiveRun(msg) => {
            json_error_response(StatusCode::CONFLICT, "no_active_run", msg, false)
        }
        ControlError::InvalidRequest(msg) => {
            json_error_response(StatusCode::BAD_REQUEST, "invalid_request", msg, false)
        }
        ControlError::Upstream(msg) => {
            json_error_response(StatusCode::BAD_GATEWAY, "upstream_error", msg, false)
        }
    }
}

/// Optional JSON body of `POST /api/pause` / `POST /api/stop` (`{"reason"?: string}`).
#[derive(Deserialize, Default)]
struct ReasonRequest {
    #[serde(default)]
    reason: Option<String>,
}

fn parse_reason(body: &[u8]) -> Result<Option<String>, ControlError> {
    if body.iter().all(u8::is_ascii_whitespace) {
        return Ok(None);
    }
    serde_json::from_slice::<ReasonRequest>(body)
        .map(|r| {
            r.reason
                .map(|s| s.chars().take(256).collect::<String>())
                .filter(|s| !s.trim().is_empty())
        })
        .map_err(|e| ControlError::InvalidRequest(format!("invalid JSON body: {e}")))
}

#[derive(Serialize)]
struct ControlActionResponse {
    status: &'static str,
    action: &'static str,
    delivered_workers: Option<u32>,
}

/// Local-mode statuses in which there is no run to pause/resume.
fn is_inactive_status(status: &str) -> bool {
    matches!(status, "idle" | "stopped" | "finished" | "aborted")
}

pub(super) async fn post_pause(
    State(state): State<DashboardState>,
    headers: HeaderMap,
    body: axum::body::Bytes,
) -> Response<Body> {
    if !is_valid_csrf(&headers, &state.csrf_token) {
        return csrf_forbidden_response();
    }
    let reason = match parse_reason(&body) {
        Ok(r) => r,
        Err(err) => return control_error_response(&err),
    };
    #[cfg(feature = "cluster")]
    if let ControlBackend::Cluster(ctrl) = &state.backend {
        return match ctrl
            .pause(reason.as_deref().unwrap_or("dashboard pause"))
            .await
        {
            Ok(delivered) => {
                let _ = state.control_tx.send(DashboardControlCommand::Pause);
                Json(ControlActionResponse {
                    status: "ok",
                    action: "PAUSE",
                    delivered_workers: Some(delivered),
                })
                .into_response()
            }
            Err(err) => control_error_response(&err),
        };
    }
    let _ = reason;
    let mut current = state.live_metrics.read().await.clone();
    if is_inactive_status(&current.status) {
        return control_error_response(&ControlError::NoActiveRun(
            "no active run to pause".to_string(),
        ));
    }
    current.status = "paused".to_string();
    current.paused = true;
    state.publish_metrics(current).await;
    let _ = state.control_tx.send(DashboardControlCommand::Pause);
    Json(ControlActionResponse {
        status: "ok",
        action: "PAUSE",
        delivered_workers: None,
    })
    .into_response()
}

pub(super) async fn post_resume(
    State(state): State<DashboardState>,
    headers: HeaderMap,
) -> Response<Body> {
    if !is_valid_csrf(&headers, &state.csrf_token) {
        return csrf_forbidden_response();
    }
    #[cfg(feature = "cluster")]
    if let ControlBackend::Cluster(ctrl) = &state.backend {
        return match ctrl.resume().await {
            Ok(delivered) => {
                let _ = state.control_tx.send(DashboardControlCommand::Resume);
                Json(ControlActionResponse {
                    status: "ok",
                    action: "RESUME",
                    delivered_workers: Some(delivered),
                })
                .into_response()
            }
            Err(err) => control_error_response(&err),
        };
    }
    let mut current = state.live_metrics.read().await.clone();
    if is_inactive_status(&current.status) {
        return control_error_response(&ControlError::NoActiveRun(
            "no active run to resume".to_string(),
        ));
    }
    current.status = "running".to_string();
    current.paused = false;
    state.publish_metrics(current).await;
    let _ = state.control_tx.send(DashboardControlCommand::Resume);
    Json(ControlActionResponse {
        status: "ok",
        action: "RESUME",
        delivered_workers: None,
    })
    .into_response()
}

pub(super) async fn post_scale(
    State(state): State<DashboardState>,
    headers: HeaderMap,
    Json(req): Json<ScaleRequest>,
) -> Response<Body> {
    if !is_valid_csrf(&headers, &state.csrf_token) {
        return csrf_forbidden_response();
    }
    let requested = req.rate_per_sec;
    #[cfg(feature = "cluster")]
    if let ControlBackend::Cluster(ctrl) = &state.backend {
        if requested == 0 {
            return control_error_response(&ControlError::InvalidRequest(
                "rate_per_sec must be greater than 0 (use /api/pause or /api/stop)".to_string(),
            ));
        }
        return match ctrl.scale(requested).await {
            Ok(out) => {
                let _ = state.control_tx.send(DashboardControlCommand::ScaleRate {
                    rate_per_sec: out.applied,
                });
                Json(ScaleResponse {
                    status: "ok",
                    action: "SCALE_RATE",
                    requested_rps: requested,
                    applied_rps: out.applied,
                    clamped: out.clamped,
                    policy_max_rps: ctrl.policy_max_rps(),
                    delivered_workers: Some(out.delivered_workers),
                })
                .into_response()
            }
            Err(err) => control_error_response(&err),
        };
    }
    let applied = match state.config.policy.max_rps {
        Some(max_rps) => requested.min(max_rps),
        None => requested,
    };
    let clamped = applied < requested;

    let mut current = state.live_metrics.read().await.clone();
    current.target_rps = applied;
    if current.status == "idle" {
        current.status = "running".to_string();
    }
    state.publish_metrics(current).await;
    let _ = state.control_tx.send(DashboardControlCommand::ScaleRate {
        rate_per_sec: applied,
    });

    Json(ScaleResponse {
        status: "ok",
        action: "SCALE_RATE",
        requested_rps: requested,
        applied_rps: applied,
        clamped,
        policy_max_rps: state.config.policy.max_rps,
        delivered_workers: None,
    })
    .into_response()
}

#[derive(Serialize)]
struct StopResponse {
    status: &'static str,
    action: &'static str,
    #[serde(skip_serializing_if = "Option::is_none")]
    delivered_workers: Option<u32>,
}

pub(super) async fn post_stop(
    State(state): State<DashboardState>,
    headers: HeaderMap,
    body: axum::body::Bytes,
) -> Response<Body> {
    if !is_valid_csrf(&headers, &state.csrf_token) {
        return csrf_forbidden_response();
    }
    let reason = match parse_reason(&body) {
        Ok(r) => r,
        Err(err) => return control_error_response(&err),
    };
    #[cfg(feature = "cluster")]
    if let ControlBackend::Cluster(ctrl) = &state.backend {
        return match ctrl
            .stop(reason.as_deref().unwrap_or("dashboard stop"))
            .await
        {
            Ok(delivered) => {
                let _ = state.control_tx.send(DashboardControlCommand::Stop);
                Json(StopResponse {
                    status: "ok",
                    action: "STOP",
                    delivered_workers: Some(delivered),
                })
                .into_response()
            }
            Err(err) => control_error_response(&err),
        };
    }
    let _ = reason;

    let mut current = state.live_metrics.read().await.clone();
    current.status = "stopped".to_string();
    current.target_rps = 0;
    state.publish_metrics(current).await;
    let _ = state.control_tx.send(DashboardControlCommand::Stop);

    Json(StopResponse {
        status: "ok",
        action: "STOP",
        delivered_workers: None,
    })
    .into_response()
}

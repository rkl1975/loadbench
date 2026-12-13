//! Axum router, embedded asset serving, SSE stream, and API/control handlers for `loadbench ui`.

use std::convert::Infallible;
use std::path::Path;
use std::sync::Arc;

use axum::Json;
use axum::Router;
use axum::body::Body;
use axum::extract::{Path as AxumPath, Query, State};
use axum::http::{HeaderMap, HeaderValue, Response, StatusCode, header};
use axum::response::IntoResponse;
use axum::response::sse::{Event, KeepAlive, Sse};
use axum::routing::{get, post};
use loadbench_core::safety::{Redactor, Role};
use loadbench_report::{ReportError, RunHistoryStore, TrendPoint, TrendQuery};
use rust_embed::RustEmbed;
use serde::{Deserialize, Serialize};
use tokio_stream::StreamExt;
use tokio_stream::wrappers::BroadcastStream;

use super::auth::{
    DashboardAuthLayer, SecurityConfig, SessionExpiry, csrf_forbidden_response, is_valid_csrf,
    json_error_response, sse_cookie_header, unix_now,
};
use super::oidc::AuthenticatedRole;
#[cfg(feature = "cluster")]
use super::server::ControlBackend;
use super::server::{DashboardControlCommand, DashboardState, RunSummaryEntry};

#[derive(RustEmbed)]
#[folder = "src/ui/assets/"]
pub(super) struct UiAssets;

/// Build the `axum::Router` for the embedded web dashboard.
pub fn build_router(state: DashboardState) -> Router {
    let security = Arc::new(SecurityConfig {
        bearer_token: state.config.bearer_token.clone(),
        allowed_hosts: state.config.allowed_hosts.clone(),
        allowed_origins: state.config.allowed_origins.clone(),
        sse_ticket: (*state.sse_ticket).clone(),
        sse_sessions: Arc::clone(&state.sse_sessions),
        oidc: state.config.oidc.clone(),
    });

    Router::new()
        .route("/", get(serve_index))
        .route("/assets/{*path}", get(serve_asset))
        .route("/api/session", get(get_session))
        .route("/api/events", get(sse_events))
        .route("/api/runs", get(get_runs))
        .route("/api/runs/{id}/tag", post(post_tag_run))
        .route("/api/runs/{id}/pin-baseline", post(post_pin_baseline))
        .route("/api/history", get(get_history))
        .route("/api/trends", get(get_trends))
        .route("/api/scale", post(post_scale))
        .route("/api/pause", post(post_pause))
        .route("/api/resume", post(post_resume))
        .route("/api/stop", post(post_stop))
        .layer(DashboardAuthLayer { security })
        .with_state(state)
}

async fn serve_index() -> impl IntoResponse {
    serve_embedded_path("index.html")
}

async fn serve_asset(AxumPath(path): AxumPath<String>) -> impl IntoResponse {
    serve_embedded_path(path.trim_start_matches('/'))
}

fn serve_embedded_path(path: &str) -> Response<Body> {
    match UiAssets::get(path) {
        Some(file) => {
            let mime = match Path::new(path)
                .extension()
                .and_then(|e| e.to_str())
                .unwrap_or("")
            {
                "html" => "text/html; charset=utf-8",
                "css" => "text/css; charset=utf-8",
                "js" => "application/javascript; charset=utf-8",
                "svg" => "image/svg+xml",
                "json" => "application/json",
                _ => "application/octet-stream",
            };
            Response::builder()
                .status(StatusCode::OK)
                .header(header::CONTENT_TYPE, mime)
                .body(Body::from(file.data.into_owned()))
                .unwrap_or_else(|_| Response::new(Body::empty()))
        }
        None => json_error_response(StatusCode::NOT_FOUND, "not_found", "asset not found", false),
    }
}

#[derive(Serialize)]
struct SessionControls {
    scale: bool,
    pause: bool,
    stop: bool,
}

#[derive(Serialize)]
struct SessionResponse {
    /// Caller's resolved role (`viewer` | `operator` | `admin`).
    role: &'static str,
    csrf_token: String,
    policy_max_rps: Option<u64>,
    policy_max_in_flight: Option<u64>,
    mode: &'static str,
    run_id: Option<String>,
    controls: SessionControls,
}

async fn get_session(
    State(state): State<DashboardState>,
    role: Option<axum::Extension<AuthenticatedRole>>,
    expiry: Option<axum::Extension<SessionExpiry>>,
) -> Response<Body> {
    let role = role.map_or(Role::Admin, |axum::Extension(AuthenticatedRole(r))| r);
    let can_control = role >= Role::Operator;
    let policy_max_rps = state.policy_max_rps().await;
    let run_id = state.live_metrics.read().await.run_id.clone();
    let mut res = Json(SessionResponse {
        role: role.as_str(),
        csrf_token: (*state.csrf_token).clone(),
        policy_max_rps,
        policy_max_in_flight: state.config.policy.max_in_flight,
        mode: state.mode.as_str(),
        run_id,
        controls: SessionControls {
            scale: can_control,
            pause: can_control,
            stop: can_control,
        },
    })
    .into_response();
    // Reaching this handler means Host/Origin (and bearer, when configured) passed.
    // OIDC sessions get a per-session ticket bound to the token's `exp` (never the static
    // ticket, which does not expire); static-bearer / no-auth sessions keep the static one.
    let secure = state.config.tls.is_some();
    let cookie = match expiry {
        Some(axum::Extension(SessionExpiry(exp))) => {
            let now = unix_now();
            let remaining = exp.saturating_sub(now);
            (remaining > 0).then(|| {
                let ticket = state.sse_sessions.mint(exp, now);
                sse_cookie_header(&ticket, secure, Some(remaining))
            })
        }
        None => Some(sse_cookie_header(&state.sse_ticket, secure, None)),
    };
    if let Some(value) = cookie.and_then(|c| HeaderValue::from_str(&c).ok()) {
        res.headers_mut().insert(header::SET_COOKIE, value);
    }
    res.headers_mut()
        .insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
    res
}

async fn sse_events(
    State(state): State<DashboardState>,
) -> Sse<impl tokio_stream::Stream<Item = Result<Event, Infallible>>> {
    let initial = state.live_metrics.read().await.clone();
    let rx = state.events_tx.subscribe();

    let initial_stream = tokio_stream::once(Ok(Event::default()
        .event("metrics")
        .data(serde_json::to_string(&initial).unwrap_or_else(|_| "{}".to_string()))));

    let live_stream = BroadcastStream::new(rx).filter_map(|res| match res {
        Ok(ev) => Some(Ok(Event::default()
            .event("metrics")
            .data(serde_json::to_string(&ev).unwrap_or_else(|_| "{}".to_string())))),
        Err(_) => None,
    });

    Sse::new(initial_stream.chain(live_stream)).keep_alive(KeepAlive::default())
}

#[derive(Serialize)]
struct RunsResponse {
    runs: Vec<RunSummaryEntry>,
    pinned_baseline: Option<String>,
}

#[derive(Serialize)]
struct HistoryResponse {
    runs: Vec<RunSummaryEntry>,
    trends: Vec<TrendPoint>,
    pinned_baseline: Option<String>,
}

#[derive(Deserialize)]
struct TrendQueryParams {
    target: Option<String>,
    tag: Option<String>,
}

#[derive(Serialize)]
struct TrendsResponse {
    trends: Vec<TrendPoint>,
    pinned_baseline: Option<String>,
    targets: Vec<String>,
    tags: Vec<String>,
}

async fn get_runs(State(state): State<DashboardState>) -> Json<RunsResponse> {
    let mut store = state.store.write().await;
    let _ = store.sync_dir(&state.redactor);
    let runs = build_run_summary_entries(&store, &state.redactor);
    let pinned_baseline = store.pinned_baseline_id().map(str::to_string);
    Json(RunsResponse {
        runs,
        pinned_baseline,
    })
}

async fn get_history(State(state): State<DashboardState>) -> Json<HistoryResponse> {
    let mut store = state.store.write().await;
    let _ = store.sync_dir(&state.redactor);
    let runs = build_run_summary_entries(&store, &state.redactor);
    let trends = store.query_trends(&TrendQuery::default());
    let pinned_baseline = store.pinned_baseline_id().map(str::to_string);
    Json(HistoryResponse {
        runs,
        trends,
        pinned_baseline,
    })
}

async fn get_trends(
    State(state): State<DashboardState>,
    Query(params): Query<TrendQueryParams>,
) -> Json<TrendsResponse> {
    let mut store = state.store.write().await;
    let _ = store.sync_dir(&state.redactor);
    let trends = store.query_trends(&TrendQuery {
        target: params.target,
        tag: params.tag,
    });
    let pinned_baseline = store.pinned_baseline_id().map(str::to_string);
    let targets = store.distinct_targets();
    let tags = store.distinct_tags();
    Json(TrendsResponse {
        trends,
        pinned_baseline,
        targets,
        tags,
    })
}

#[derive(Deserialize)]
struct TagRunRequest {
    tags: Vec<String>,
}

#[derive(Serialize)]
struct TagRunResponse {
    status: &'static str,
    run_id: String,
    tags: Vec<String>,
}

async fn post_tag_run(
    State(state): State<DashboardState>,
    AxumPath(id): AxumPath<String>,
    headers: HeaderMap,
    Json(req): Json<TagRunRequest>,
) -> Response<Body> {
    if !is_valid_csrf(&headers, &state.csrf_token) {
        return csrf_forbidden_response();
    }
    let mut store = state.store.write().await;
    let _ = store.sync_dir(&state.redactor);
    match store.tag_run(&id, req.tags) {
        Ok(entry) => Json(TagRunResponse {
            status: "ok",
            run_id: entry.run_id,
            tags: entry.tags,
        })
        .into_response(),
        Err(ReportError::RunNotFound(msg)) => {
            json_error_response(StatusCode::NOT_FOUND, "not_found", &msg, false)
        }
        Err(err) => json_error_response(
            StatusCode::INTERNAL_SERVER_ERROR,
            "store_error",
            &err.to_string(),
            false,
        ),
    }
}

#[derive(Serialize)]
struct PinBaselineResponse {
    status: &'static str,
    pinned_baseline: String,
}

async fn post_pin_baseline(
    State(state): State<DashboardState>,
    AxumPath(id): AxumPath<String>,
    headers: HeaderMap,
) -> Response<Body> {
    if !is_valid_csrf(&headers, &state.csrf_token) {
        return csrf_forbidden_response();
    }
    let mut store = state.store.write().await;
    let _ = store.sync_dir(&state.redactor);
    match store.pin_baseline(&id) {
        Ok(entry) => Json(PinBaselineResponse {
            status: "ok",
            pinned_baseline: entry.run_id,
        })
        .into_response(),
        Err(ReportError::RunNotFound(msg)) => {
            json_error_response(StatusCode::NOT_FOUND, "not_found", &msg, false)
        }
        Err(err) => json_error_response(
            StatusCode::INTERNAL_SERVER_ERROR,
            "store_error",
            &err.to_string(),
            false,
        ),
    }
}

fn build_run_summary_entries(store: &RunHistoryStore, redactor: &Redactor) -> Vec<RunSummaryEntry> {
    let pinned_id = store.pinned_baseline_id();
    let mut runs = Vec::new();
    for entry in store.list_runs() {
        let Ok(report) = store.load_report(&entry.run_id, redactor) else {
            continue;
        };
        runs.push(RunSummaryEntry {
            file: entry.file.clone(),
            run_id: entry.run_id.clone(),
            timestamp: entry.timestamp.clone(),
            target: entry.target.clone(),
            duration_secs: entry.duration_secs,
            total_requests: entry.total_requests,
            failed_requests: entry.failed_requests,
            error_rate: entry.error_rate,
            rps: entry.rps,
            p50_ms: entry.p50_ms,
            p95_ms: entry.p95_ms,
            p99_ms: entry.p99_ms,
            thresholds_passed: entry.thresholds_passed,
            tags: entry.tags.clone(),
            is_baseline: pinned_id == Some(entry.run_id.as_str()),
            report,
        });
    }
    runs
}

#[derive(Deserialize)]
struct ScaleRequest {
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

async fn post_pause(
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

async fn post_resume(State(state): State<DashboardState>, headers: HeaderMap) -> Response<Body> {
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

async fn post_scale(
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

async fn post_stop(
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

//! Embedded `axum` + `rust-embed` Web Dashboard (`loadbench ui`) with SSE live
//! metrics streaming, historical `RunReport` trends, `Host`/`Origin`/Bearer auth,
//! and ephemeral CSRF token protection on mutating endpoints.

use std::convert::Infallible;
use std::future::Future;
use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::pin::Pin;
use std::process::ExitCode;
use std::sync::Arc;
use std::task::{Context, Poll};

use axum::Json;
use axum::Router;
use axum::body::Body;
use axum::extract::{Path as AxumPath, Query, State};
use axum::http::{HeaderMap, HeaderValue, Request, Response, StatusCode, header};
use axum::response::IntoResponse;
use axum::response::sse::{Event, KeepAlive, Sse};
use axum::routing::{get, post};
use loadbench_core::safety::{OperatorCliOverrides, OperatorPolicy, Redactor};
use loadbench_report::{ReportError, RunHistoryStore, RunReport, TrendPoint, TrendQuery};
use rust_embed::RustEmbed;
use serde::{Deserialize, Serialize};
use subtle::ConstantTimeEq;
use tokio::sync::{RwLock, broadcast};
use tokio_stream::StreamExt;
use tokio_stream::wrappers::BroadcastStream;
use tower::{Layer, Service};

#[derive(RustEmbed)]
#[folder = "src/ui/assets/"]
struct UiAssets;

/// CLI arguments for `loadbench ui`.
#[derive(Debug, Clone, clap::Args)]
pub struct UiArgs {
    /// Socket address to bind the dashboard HTTP server to.
    #[arg(long, default_value = "127.0.0.1:9090", value_name = "ADDR")]
    pub bind: SocketAddr,
    /// Directory containing persisted RunReport JSON files (default: ~/.loadbench/runs).
    #[arg(long, value_name = "PATH")]
    pub runs_dir: Option<PathBuf>,
    /// Bearer token required for requests (mandatory when binding non-loopback;
    /// also reads LOADBENCH_UI_TOKEN).
    #[arg(long, value_name = "TOKEN")]
    pub bearer_token: Option<String>,
    /// Additional allowed Host header values (comma-separated).
    #[arg(long, value_delimiter = ',', value_name = "HOST")]
    pub allow_hosts: Vec<String>,
    /// Additional allowed Origin header values (comma-separated).
    #[arg(long, value_delimiter = ',', value_name = "ORIGIN")]
    pub allow_origins: Vec<String>,
    /// Optional read-only operator safety policy YAML path.
    #[arg(long, value_name = "PATH")]
    pub policy: Option<PathBuf>,
    /// Operator max_rps ceiling override.
    #[arg(long, value_name = "RPS")]
    pub max_rps: Option<u64>,
    /// Operator max_in_flight ceiling override.
    #[arg(long, value_name = "N")]
    pub max_in_flight: Option<u64>,
}

/// Snapshot of a worker's health for the SSE live dashboard stream.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct WorkerHealthSnapshot {
    pub worker_id: String,
    pub state: String,
    pub rps: f64,
    pub last_heartbeat_ms: u64,
}

/// Live run metrics event emitted over `GET /api/events` (SSE).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct LiveMetricsEvent {
    pub timestamp_ms: u64,
    pub run_id: Option<String>,
    pub status: String,
    pub rps: f64,
    pub target_rps: u64,
    pub p50_ms: f64,
    pub p95_ms: f64,
    pub p99_ms: f64,
    pub error_rate: f64,
    pub active_workers: usize,
    pub workers: Vec<WorkerHealthSnapshot>,
}

impl Default for LiveMetricsEvent {
    fn default() -> Self {
        Self {
            timestamp_ms: 0,
            run_id: None,
            status: "idle".to_string(),
            rps: 0.0,
            target_rps: 0,
            p50_ms: 0.0,
            p95_ms: 0.0,
            p99_ms: 0.0,
            error_rate: 0.0,
            active_workers: 0,
            workers: Vec::new(),
        }
    }
}

/// Control commands emitted by dashboard mutating endpoints (`SCALE_RATE` / `STOP`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "action", rename_all = "SCREAMING_SNAKE_CASE")]
pub enum DashboardControlCommand {
    ScaleRate {
        rate_per_sec: u64,
    },
    Stop,
    /// M8 #136: `POST /api/pause`.
    #[allow(dead_code)] // M8 stub: emitted by B11's /api/pause handler.
    Pause,
    /// M8 #136: `POST /api/resume`.
    #[allow(dead_code)] // M8 stub: emitted by B11's /api/resume handler.
    Resume,
}

/// Persisted run summary entry returned by `/api/runs` and `/api/history`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RunSummaryEntry {
    pub file: String,
    pub run_id: String,
    pub timestamp: String,
    pub target: String,
    pub duration_secs: f64,
    pub total_requests: u64,
    pub failed_requests: u64,
    pub error_rate: f64,
    pub rps: f64,
    pub p50_ms: f64,
    pub p95_ms: f64,
    pub p99_ms: f64,
    pub thresholds_passed: bool,
    #[serde(default)]
    pub tags: Vec<String>,
    #[serde(default)]
    pub is_baseline: bool,
    pub report: RunReport,
}

/// Security and runtime configuration for the dashboard HTTP server.
#[derive(Clone, Debug)]
pub struct DashboardConfig {
    pub bind: SocketAddr,
    pub runs_dir: PathBuf,
    pub bearer_token: Option<String>,
    pub allowed_hosts: Vec<String>,
    pub allowed_origins: Vec<String>,
    pub policy: OperatorPolicy,
}

impl DashboardConfig {
    /// Construct a default `Host` allowlist for the given socket address.
    pub fn default_hosts(addr: SocketAddr) -> Vec<String> {
        let port = addr.port();
        let mut hosts = vec![
            "127.0.0.1".to_string(),
            format!("127.0.0.1:{port}"),
            "localhost".to_string(),
            format!("localhost:{port}"),
            "[::1]".to_string(),
            format!("[::1]:{port}"),
        ];
        let ip = addr.ip();
        if !ip.is_loopback() && !ip.is_unspecified() {
            let ip_str = match ip {
                std::net::IpAddr::V4(v4) => v4.to_string(),
                std::net::IpAddr::V6(v6) => format!("[{v6}]"),
            };
            hosts.push(ip_str.clone());
            hosts.push(format!("{ip_str}:{port}"));
        }
        hosts
    }

    /// Construct a default same-origin `Origin` allowlist for the given socket address.
    pub fn default_origins(addr: SocketAddr) -> Vec<String> {
        let port = addr.port();
        let mut origins = vec![
            format!("http://127.0.0.1:{port}"),
            format!("http://localhost:{port}"),
            format!("http://[::1]:{port}"),
        ];
        let ip = addr.ip();
        if !ip.is_loopback() && !ip.is_unspecified() {
            let ip_str = match ip {
                std::net::IpAddr::V4(v4) => v4.to_string(),
                std::net::IpAddr::V6(v6) => format!("[{v6}]"),
            };
            origins.push(format!("http://{ip_str}:{port}"));
        }
        origins
    }

    /// Validate that non-loopback bindings have a non-empty bearer token configured.
    pub fn validate_bind_and_auth(&self) -> Result<(), String> {
        if !self.bind.ip().is_loopback() {
            let has_token = self
                .bearer_token
                .as_deref()
                .is_some_and(|t| !t.trim().is_empty());
            if !has_token {
                return Err(format!(
                    "refusing to bind non-loopback address {} without bearer authentication (--bearer-token or LOADBENCH_UI_TOKEN)",
                    self.bind
                ));
            }
        }
        Ok(())
    }
}

/// Shared state for the dashboard router.
#[derive(Clone)]
pub struct DashboardState {
    pub config: Arc<DashboardConfig>,
    pub csrf_token: Arc<String>,
    pub live_metrics: Arc<RwLock<LiveMetricsEvent>>,
    pub events_tx: broadcast::Sender<LiveMetricsEvent>,
    pub control_tx: broadcast::Sender<DashboardControlCommand>,
    pub redactor: Arc<Redactor>,
    pub store: Arc<RwLock<RunHistoryStore>>,
}

impl DashboardState {
    /// Create a new [`DashboardState`] with a fresh ephemeral CSRF token, propagating
    /// any [`RunHistoryStore::open`] failure without falling back to a temporary directory.
    pub fn try_new(config: DashboardConfig) -> Result<Self, ReportError> {
        let (events_tx, _) = broadcast::channel(256);
        let (control_tx, _) = broadcast::channel(64);
        let csrf_token = uuid::Uuid::new_v4().to_string();
        let redactor = Arc::new(Redactor::new());
        let store = RunHistoryStore::open(&config.runs_dir, &redactor)?;
        Ok(Self {
            config: Arc::new(config),
            csrf_token: Arc::new(csrf_token),
            live_metrics: Arc::new(RwLock::new(LiveMetricsEvent::default())),
            events_tx,
            control_tx,
            redactor,
            store: Arc::new(RwLock::new(store)),
        })
    }

    /// Update the live metrics snapshot and broadcast it to connected SSE subscribers.
    pub async fn publish_metrics(&self, event: LiveMetricsEvent) {
        *self.live_metrics.write().await = event.clone();
        let _ = self.events_tx.send(event);
    }
}

#[derive(Clone)]
struct SecurityConfig {
    bearer_token: Option<String>,
    allowed_hosts: Vec<String>,
    allowed_origins: Vec<String>,
}

impl SecurityConfig {
    fn host_allowed(&self, host: &str) -> bool {
        let host = host.trim();
        self.allowed_hosts
            .iter()
            .any(|allowed| allowed.eq_ignore_ascii_case(host))
    }

    fn origin_allowed(&self, origin: &str) -> bool {
        let origin = origin.trim();
        self.allowed_origins
            .iter()
            .any(|allowed| allowed.eq_ignore_ascii_case(origin))
    }

    fn bearer_matches(&self, auth_header: &str) -> bool {
        let Some(expected) = self.bearer_token.as_deref() else {
            return false;
        };
        let Some(provided) = auth_header.strip_prefix("Bearer ") else {
            return false;
        };
        constant_time_eq(expected, provided)
    }
}

fn constant_time_eq(a: &str, b: &str) -> bool {
    let ab = a.as_bytes();
    let bb = b.as_bytes();
    ab.len() == bb.len() && bool::from(ab.ct_eq(bb))
}

#[derive(Clone)]
struct DashboardAuthLayer {
    security: Arc<SecurityConfig>,
}

impl<S> Layer<S> for DashboardAuthLayer {
    type Service = DashboardAuthService<S>;

    fn layer(&self, inner: S) -> Self::Service {
        DashboardAuthService {
            inner,
            security: Arc::clone(&self.security),
        }
    }
}

#[derive(Clone)]
struct DashboardAuthService<S> {
    inner: S,
    security: Arc<SecurityConfig>,
}

impl<S> Service<Request<Body>> for DashboardAuthService<S>
where
    S: Service<Request<Body>, Response = Response<Body>, Error = Infallible>
        + Clone
        + Send
        + 'static,
    S::Future: Send + 'static,
{
    type Response = Response<Body>;
    type Error = Infallible;
    type Future = Pin<Box<dyn Future<Output = Result<Self::Response, Self::Error>> + Send>>;

    fn poll_ready(&mut self, cx: &mut Context<'_>) -> Poll<Result<(), Self::Error>> {
        self.inner.poll_ready(cx)
    }

    fn call(&mut self, req: Request<Body>) -> Self::Future {
        let security = Arc::clone(&self.security);
        let mut inner = self.inner.clone();

        Box::pin(async move {
            let host_ok = req
                .headers()
                .get(header::HOST)
                .and_then(|v| v.to_str().ok())
                .is_some_and(|h| security.host_allowed(h));
            if !host_ok {
                return Ok(json_error_response(
                    StatusCode::FORBIDDEN,
                    "forbidden",
                    "missing or disallowed Host header",
                    false,
                ));
            }

            if let Some(origin_val) = req.headers().get(header::ORIGIN) {
                let origin_ok = origin_val
                    .to_str()
                    .ok()
                    .is_some_and(|o| security.origin_allowed(o));
                if !origin_ok {
                    return Ok(json_error_response(
                        StatusCode::FORBIDDEN,
                        "forbidden",
                        "disallowed Origin header",
                        false,
                    ));
                }
            }

            let has_bearer = security
                .bearer_token
                .as_deref()
                .is_some_and(|t| !t.trim().is_empty());
            if has_bearer {
                let auth_ok = req
                    .headers()
                    .get(header::AUTHORIZATION)
                    .and_then(|v| v.to_str().ok())
                    .is_some_and(|a| security.bearer_matches(a));
                if !auth_ok {
                    return Ok(json_error_response(
                        StatusCode::UNAUTHORIZED,
                        "unauthorized",
                        "missing or invalid bearer token",
                        true,
                    ));
                }
            }

            inner.call(req).await
        })
    }
}

fn json_error_response(
    status: StatusCode,
    code: &str,
    message: &str,
    www_authenticate_bearer: bool,
) -> Response<Body> {
    let body = serde_json::json!({
        "error": code,
        "message": message,
    })
    .to_string();
    let mut builder = Response::builder()
        .status(status)
        .header(header::CONTENT_TYPE, "application/json");
    if www_authenticate_bearer {
        builder = builder.header(header::WWW_AUTHENTICATE, HeaderValue::from_static("Bearer"));
    }
    builder
        .body(Body::from(body))
        .unwrap_or_else(|_| Response::new(Body::empty()))
}

/// Build the `axum::Router` for the embedded web dashboard.
pub fn build_router(state: DashboardState) -> Router {
    let security = Arc::new(SecurityConfig {
        bearer_token: state.config.bearer_token.clone(),
        allowed_hosts: state.config.allowed_hosts.clone(),
        allowed_origins: state.config.allowed_origins.clone(),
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
struct SessionResponse {
    csrf_token: String,
    policy_max_rps: Option<u64>,
    policy_max_in_flight: Option<u64>,
}

async fn get_session(State(state): State<DashboardState>) -> Json<SessionResponse> {
    Json(SessionResponse {
        csrf_token: (*state.csrf_token).clone(),
        policy_max_rps: state.config.policy.max_rps,
        policy_max_in_flight: state.config.policy.max_in_flight,
    })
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

fn is_valid_csrf(headers: &HeaderMap, expected: &str) -> bool {
    let provided = headers
        .get("x-csrf-token")
        .and_then(|v| v.to_str().ok())
        .unwrap_or("");
    !provided.is_empty() && constant_time_eq(provided, expected)
}

fn csrf_forbidden_response() -> Response<Body> {
    json_error_response(
        StatusCode::FORBIDDEN,
        "forbidden",
        "missing or invalid CSRF token",
        false,
    )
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
    })
    .into_response()
}

#[derive(Serialize)]
struct StopResponse {
    status: &'static str,
    action: &'static str,
}

async fn post_stop(State(state): State<DashboardState>, headers: HeaderMap) -> Response<Body> {
    if !is_valid_csrf(&headers, &state.csrf_token) {
        return csrf_forbidden_response();
    }

    let mut current = state.live_metrics.read().await.clone();
    current.status = "stopped".to_string();
    current.target_rps = 0;
    state.publish_metrics(current).await;
    let _ = state.control_tx.send(DashboardControlCommand::Stop);

    Json(StopResponse {
        status: "ok",
        action: "STOP",
    })
    .into_response()
}

fn default_runs_dir() -> PathBuf {
    if let Ok(home) = std::env::var("HOME")
        && !home.trim().is_empty()
    {
        return PathBuf::from(home).join(".loadbench").join("runs");
    }
    PathBuf::from(".loadbench").join("runs")
}

/// Build [`DashboardConfig`] from CLI [`UiArgs`].
pub fn config_from_args(args: &UiArgs) -> Result<DashboardConfig, String> {
    let base_policy = if let Some(policy_path) = &args.policy {
        OperatorPolicy::from_file(policy_path).map_err(|e| e.to_string())?
    } else {
        OperatorPolicy::default()
    };

    let cli_overrides = OperatorCliOverrides {
        allow_hosts: None,
        max_rps: args.max_rps,
        max_in_flight: args.max_in_flight,
        allow_loopback: None,
        allow_loopback_ports: None,
        allow_private_cidrs: None,
        allow_metadata: None,
        allow_proxy_env: None,
        max_duration: None,
        max_estimated_cost_usd: None,
    };

    let policy = if args.policy.is_some() {
        base_policy.intersect_cli(&cli_overrides)
    } else {
        OperatorPolicy::from_cli(&cli_overrides)
    };

    let bearer_token = args
        .bearer_token
        .clone()
        .or_else(|| std::env::var("LOADBENCH_UI_TOKEN").ok())
        .filter(|t| !t.trim().is_empty());

    let mut allowed_hosts = DashboardConfig::default_hosts(args.bind);
    for h in &args.allow_hosts {
        let trimmed = h.trim();
        if !trimmed.is_empty()
            && !allowed_hosts
                .iter()
                .any(|x| x.eq_ignore_ascii_case(trimmed))
        {
            allowed_hosts.push(trimmed.to_string());
        }
    }

    let mut allowed_origins = DashboardConfig::default_origins(args.bind);
    for o in &args.allow_origins {
        let trimmed = o.trim();
        if !trimmed.is_empty()
            && !allowed_origins
                .iter()
                .any(|x| x.eq_ignore_ascii_case(trimmed))
        {
            allowed_origins.push(trimmed.to_string());
        }
    }

    let runs_dir = args.runs_dir.clone().unwrap_or_else(default_runs_dir);

    let cfg = DashboardConfig {
        bind: args.bind,
        runs_dir,
        bearer_token,
        allowed_hosts,
        allowed_origins,
        policy,
    };
    cfg.validate_bind_and_auth()?;
    Ok(cfg)
}

/// Execute `loadbench ui`.
pub fn execute_ui(args: &UiArgs) -> ExitCode {
    let config = match config_from_args(args) {
        Ok(cfg) => cfg,
        Err(err) => {
            eprintln!("error: {err}");
            return ExitCode::from(3);
        }
    };

    let bind_addr = config.bind;
    let runs_dir = config.runs_dir.clone();
    let state = match DashboardState::try_new(config) {
        Ok(s) => s,
        Err(err) => {
            eprintln!(
                "error: failed to open run history store in '{}': {err}",
                runs_dir.display()
            );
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

    let app = build_router(state);

    rt.block_on(async move {
        let listener = match tokio::net::TcpListener::bind(bind_addr).await {
            Ok(l) => l,
            Err(err) => {
                eprintln!("error: failed to bind {bind_addr}: {err}");
                return ExitCode::from(4);
            }
        };
        let actual_addr = listener.local_addr().unwrap_or(bind_addr);
        eprintln!("loadbench dashboard listening on http://{actual_addr}");

        if let Err(err) = axum::serve(listener, app)
            .with_graceful_shutdown(async {
                let _ = tokio::signal::ctrl_c().await;
            })
            .await
        {
            eprintln!("error: dashboard server exited with error: {err}");
            return ExitCode::from(4);
        }
        ExitCode::SUCCESS
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use axum::body::to_bytes;
    use loadbench_report::{
        EnvironmentFingerprint, GeneratorHealth, LatencyStats, RunSummary, SCHEMA_VERSION,
    };
    use std::collections::BTreeMap;
    use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
    use tower::ServiceExt;

    fn sample_report(run_id: &str, ts: &str, rps: f64, p95: f64) -> RunReport {
        RunReport {
            schema_version: SCHEMA_VERSION.to_string(),
            run_id: run_id.to_string(),
            timestamp: ts.to_string(),
            target: "https://api.example.com".to_string(),
            duration_secs: 10.0,
            environment: EnvironmentFingerprint::default(),
            generator_health: GeneratorHealth::default(),
            summary: RunSummary {
                http_reqs_total: 1000,
                http_req_failed: 5,
                error_rate: 0.005,
                rps,
                iterations_total: 1000,
                retries_total: 0,
                http_req_duration_ms: LatencyStats {
                    samples: 1000,
                    min: 2.0,
                    mean: 18.0,
                    p50: 12.0,
                    p90: 40.0,
                    p95,
                    p99: p95 * 1.5,
                    max: 120.0,
                },
                metrics: BTreeMap::new(),
                ..Default::default()
            },
            thresholds: Vec::new(),
            errors: Vec::new(),
            series: Vec::new(),
            repeat_runs: Vec::new(),
            capacity: None,
        }
    }

    fn loopback_state(runs_dir: PathBuf, max_rps: Option<u64>) -> DashboardState {
        let bind: SocketAddr = "127.0.0.1:9090".parse().unwrap();
        let cfg = DashboardConfig {
            bind,
            runs_dir,
            bearer_token: None,
            allowed_hosts: DashboardConfig::default_hosts(bind),
            allowed_origins: DashboardConfig::default_origins(bind),
            policy: OperatorPolicy {
                max_rps,
                ..OperatorPolicy::default()
            },
        };
        DashboardState::try_new(cfg).expect("loopback DashboardState::try_new")
    }

    #[test]
    fn non_loopback_without_bearer_auth_exits_3() {
        let args = UiArgs {
            bind: "0.0.0.0:9090".parse().unwrap(),
            runs_dir: None,
            bearer_token: None,
            allow_hosts: Vec::new(),
            allow_origins: Vec::new(),
            policy: None,
            max_rps: None,
            max_in_flight: None,
        };
        assert_eq!(execute_ui(&args), ExitCode::from(3));
    }

    #[test]
    fn non_loopback_with_bearer_auth_passes_config_validation() {
        let args = UiArgs {
            bind: "0.0.0.0:9090".parse().unwrap(),
            runs_dir: Some(PathBuf::from("/tmp/runs")),
            bearer_token: Some("super-secret-token".to_string()),
            allow_hosts: Vec::new(),
            allow_origins: Vec::new(),
            policy: None,
            max_rps: None,
            max_in_flight: None,
        };
        assert!(config_from_args(&args).is_ok());
    }

    #[tokio::test]
    async fn embedded_assets_and_persisted_runs_and_history() {
        let temp_dir = std::env::temp_dir().join(format!("lb_ui_test_{}", uuid::Uuid::new_v4()));
        std::fs::create_dir_all(&temp_dir).unwrap();

        let r1 = sample_report("run-1", "2026-11-27T10:00:00Z", 250.0, 35.0);
        let r2 = sample_report("run-2", "2026-11-27T11:00:00Z", 420.0, 28.0);
        let redactor = Redactor::new();
        std::fs::write(
            temp_dir.join("run1.json"),
            r1.to_json_string(&redactor).unwrap(),
        )
        .unwrap();
        std::fs::write(
            temp_dir.join("run2.json"),
            r2.to_json_string(&redactor).unwrap(),
        )
        .unwrap();

        let app = build_router(loopback_state(temp_dir.clone(), None));

        let res = app
            .clone()
            .oneshot(
                Request::builder()
                    .uri("/")
                    .header(header::HOST, "127.0.0.1:9090")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(res.status(), StatusCode::OK);
        let html = String::from_utf8(
            to_bytes(res.into_body(), 1024 * 1024)
                .await
                .unwrap()
                .to_vec(),
        )
        .unwrap();
        assert!(html.contains("loadbench"));
        assert!(!html.contains("https://cdn"));
        assert!(!html.contains("http://cdn"));

        let runs_res = app
            .clone()
            .oneshot(
                Request::builder()
                    .uri("/api/runs")
                    .header(header::HOST, "127.0.0.1:9090")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(runs_res.status(), StatusCode::OK);
        let runs_json: serde_json::Value =
            serde_json::from_slice(&to_bytes(runs_res.into_body(), 1024 * 1024).await.unwrap())
                .unwrap();
        assert_eq!(runs_json["runs"].as_array().unwrap().len(), 2);
        assert_eq!(runs_json["runs"][0]["run_id"], "run-1");
        assert_eq!(runs_json["runs"][1]["run_id"], "run-2");

        let hist_res = app
            .oneshot(
                Request::builder()
                    .uri("/api/history")
                    .header(header::HOST, "127.0.0.1:9090")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(hist_res.status(), StatusCode::OK);
        let hist_json: serde_json::Value =
            serde_json::from_slice(&to_bytes(hist_res.into_body(), 1024 * 1024).await.unwrap())
                .unwrap();
        assert_eq!(hist_json["trends"].as_array().unwrap().len(), 2);

        let _ = std::fs::remove_dir_all(&temp_dir);
    }

    #[tokio::test]
    async fn host_origin_bearer_csrf_and_policy_clamping() {
        let state = loopback_state(PathBuf::from("/tmp/nonexistent-runs-dir"), Some(500));
        let csrf = (*state.csrf_token).clone();
        let app = build_router(state);

        // 1. Disallowed Host -> 403
        let bad_host = app
            .clone()
            .oneshot(
                Request::builder()
                    .uri("/api/session")
                    .header(header::HOST, "evil.example:9090")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(bad_host.status(), StatusCode::FORBIDDEN);

        // 2. Disallowed Origin -> 403
        let bad_origin = app
            .clone()
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/api/scale")
                    .header(header::HOST, "127.0.0.1:9090")
                    .header(header::ORIGIN, "https://attacker.example")
                    .header("x-csrf-token", &csrf)
                    .header(header::CONTENT_TYPE, "application/json")
                    .body(Body::from(r#"{"rate_per_sec":100}"#))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(bad_origin.status(), StatusCode::FORBIDDEN);

        // 3. Missing CSRF token on SCALE_RATE -> 403
        let no_csrf_scale = app
            .clone()
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/api/scale")
                    .header(header::HOST, "127.0.0.1:9090")
                    .header(header::ORIGIN, "http://127.0.0.1:9090")
                    .header(header::CONTENT_TYPE, "application/json")
                    .body(Body::from(r#"{"rate_per_sec":100}"#))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(no_csrf_scale.status(), StatusCode::FORBIDDEN);

        // 4. Missing CSRF token on STOP -> 403
        let no_csrf_stop = app
            .clone()
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/api/stop")
                    .header(header::HOST, "127.0.0.1:9090")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(no_csrf_stop.status(), StatusCode::FORBIDDEN);

        // 5. Authorized SCALE_RATE above policy ceiling -> clamped to 500
        let scale_ok = app
            .clone()
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/api/scale")
                    .header(header::HOST, "127.0.0.1:9090")
                    .header(header::ORIGIN, "http://127.0.0.1:9090")
                    .header("x-csrf-token", &csrf)
                    .header(header::CONTENT_TYPE, "application/json")
                    .body(Body::from(r#"{"rate_per_sec":2500}"#))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(scale_ok.status(), StatusCode::OK);
        let scale_json: serde_json::Value =
            serde_json::from_slice(&to_bytes(scale_ok.into_body(), 64 * 1024).await.unwrap())
                .unwrap();
        assert_eq!(scale_json["applied_rps"], 500);
        assert_eq!(scale_json["clamped"], true);

        // 6. Authorized STOP -> 200
        let stop_ok = app
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/api/stop")
                    .header(header::HOST, "127.0.0.1:9090")
                    .header("x-csrf-token", &csrf)
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(stop_ok.status(), StatusCode::OK);
    }

    #[tokio::test]
    async fn bearer_auth_enforced_when_configured() {
        let bind: SocketAddr = "0.0.0.0:9090".parse().unwrap();
        let cfg = DashboardConfig {
            bind,
            runs_dir: PathBuf::from("/tmp/nonexistent-runs-dir"),
            bearer_token: Some("tok_secret".to_string()),
            allowed_hosts: DashboardConfig::default_hosts(bind),
            allowed_origins: DashboardConfig::default_origins(bind),
            policy: OperatorPolicy::default(),
        };
        let app = build_router(DashboardState::try_new(cfg).expect("bearer auth DashboardState"));

        let unauth = app
            .clone()
            .oneshot(
                Request::builder()
                    .uri("/api/runs")
                    .header(header::HOST, "127.0.0.1:9090")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(unauth.status(), StatusCode::UNAUTHORIZED);

        let auth_ok = app
            .oneshot(
                Request::builder()
                    .uri("/api/runs")
                    .header(header::HOST, "127.0.0.1:9090")
                    .header(header::AUTHORIZATION, "Bearer tok_secret")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(auth_ok.status(), StatusCode::OK);
    }

    #[tokio::test]
    async fn sse_live_metrics_stream_delivers_initial_and_updated_events() {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let cfg = DashboardConfig {
            bind: addr,
            runs_dir: PathBuf::from("/tmp/nonexistent-runs-dir"),
            bearer_token: None,
            allowed_hosts: DashboardConfig::default_hosts(addr),
            allowed_origins: DashboardConfig::default_origins(addr),
            policy: OperatorPolicy::default(),
        };
        let state = DashboardState::try_new(cfg).expect("sse DashboardState");
        let state_for_pub = state.clone();
        let app = build_router(state);

        let server = tokio::spawn(async move {
            let _ = axum::serve(listener, app).await;
        });

        let mut stream = tokio::net::TcpStream::connect(addr).await.unwrap();
        let req = format!(
            "GET /api/events HTTP/1.1\r\nHost: 127.0.0.1:{}\r\nAccept: text/event-stream\r\n\r\n",
            addr.port()
        );
        stream.write_all(req.as_bytes()).await.unwrap();

        let mut reader = BufReader::new(stream);
        let mut saw_content_type = false;
        let mut line = String::new();
        loop {
            line.clear();
            let n = reader.read_line(&mut line).await.unwrap();
            assert!(n > 0);
            if line
                .to_ascii_lowercase()
                .starts_with("content-type: text/event-stream")
            {
                saw_content_type = true;
            }
            if line == "\r\n" {
                break;
            }
        }
        assert!(saw_content_type);

        // Read initial SSE event
        let mut got_initial = false;
        for _ in 0..10 {
            line.clear();
            reader.read_line(&mut line).await.unwrap();
            if line.starts_with("data:") && line.contains("\"status\":\"idle\"") {
                got_initial = true;
                break;
            }
        }
        assert!(got_initial);

        // Publish a live metrics update and verify SSE stream receives it
        state_for_pub
            .publish_metrics(LiveMetricsEvent {
                timestamp_ms: 12345,
                run_id: Some("live-run-1".to_string()),
                status: "running".to_string(),
                rps: 333.5,
                target_rps: 400,
                p50_ms: 10.0,
                p95_ms: 25.0,
                p99_ms: 50.0,
                error_rate: 0.0,
                active_workers: 2,
                workers: vec![WorkerHealthSnapshot {
                    worker_id: "w-1".to_string(),
                    state: "active".to_string(),
                    rps: 166.7,
                    last_heartbeat_ms: 12,
                }],
            })
            .await;

        let mut got_update = false;
        for _ in 0..10 {
            line.clear();
            reader.read_line(&mut line).await.unwrap();
            if line.starts_with("data:") && line.contains("\"live-run-1\"") {
                got_update = true;
                break;
            }
        }
        assert!(got_update);

        server.abort();
    }

    #[tokio::test]
    async fn trends_tagging_pin_baseline_and_csrf_protection() {
        let temp_dir =
            std::env::temp_dir().join(format!("lb_ui_store_test_{}", uuid::Uuid::new_v4()));
        std::fs::create_dir_all(&temp_dir).unwrap();

        let mut r1 = sample_report("run-1", "2026-11-27T10:00:00Z", 250.0, 35.0);
        r1.target = "https://svc-a.example.com".to_string();
        let mut r2 = sample_report("run-2", "2026-11-27T11:00:00Z", 420.0, 28.0);
        r2.target = "https://svc-b.example.com".to_string();

        let redactor = Redactor::new();
        {
            let mut store = RunHistoryStore::open(&temp_dir, &redactor).unwrap();
            store.upsert_run(&r1, &redactor).unwrap();
            store.upsert_run(&r2, &redactor).unwrap();
        }

        let state = loopback_state(temp_dir.clone(), None);
        let csrf = (*state.csrf_token).clone();
        let app = build_router(state);

        // 1. Missing CSRF on tag and pin-baseline -> 403
        let no_csrf_tag = app
            .clone()
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/api/runs/run-1/tag")
                    .header(header::HOST, "127.0.0.1:9090")
                    .header(header::ORIGIN, "http://127.0.0.1:9090")
                    .header(header::CONTENT_TYPE, "application/json")
                    .body(Body::from(r#"{"tags":["smoke"]}"#))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(no_csrf_tag.status(), StatusCode::FORBIDDEN);

        let no_csrf_pin = app
            .clone()
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/api/runs/run-1/pin-baseline")
                    .header(header::HOST, "127.0.0.1:9090")
                    .header(header::ORIGIN, "http://127.0.0.1:9090")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(no_csrf_pin.status(), StatusCode::FORBIDDEN);

        // 2. Disallowed Origin on tag -> 403
        let bad_origin_tag = app
            .clone()
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/api/runs/run-1/tag")
                    .header(header::HOST, "127.0.0.1:9090")
                    .header(header::ORIGIN, "https://attacker.example")
                    .header("x-csrf-token", &csrf)
                    .header(header::CONTENT_TYPE, "application/json")
                    .body(Body::from(r#"{"tags":["smoke"]}"#))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(bad_origin_tag.status(), StatusCode::FORBIDDEN);

        // 3. Valid CSRF tag -> 200
        let tag_ok = app
            .clone()
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/api/runs/run-1/tag")
                    .header(header::HOST, "127.0.0.1:9090")
                    .header(header::ORIGIN, "http://127.0.0.1:9090")
                    .header("x-csrf-token", &csrf)
                    .header(header::CONTENT_TYPE, "application/json")
                    .body(Body::from(r#"{"tags":["smoke","v1"]}"#))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(tag_ok.status(), StatusCode::OK);

        // 4. Valid CSRF pin-baseline -> 200
        let pin_ok = app
            .clone()
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/api/runs/run-2/pin-baseline")
                    .header(header::HOST, "127.0.0.1:9090")
                    .header(header::ORIGIN, "http://127.0.0.1:9090")
                    .header("x-csrf-token", &csrf)
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(pin_ok.status(), StatusCode::OK);

        // 5. Missing run -> 404
        let missing_pin = app
            .clone()
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/api/runs/does-not-exist/pin-baseline")
                    .header(header::HOST, "127.0.0.1:9090")
                    .header("x-csrf-token", &csrf)
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(missing_pin.status(), StatusCode::NOT_FOUND);

        // 6. Query /api/trends filtered by tag and target
        let trends_tag = app
            .clone()
            .oneshot(
                Request::builder()
                    .uri("/api/trends?tag=smoke")
                    .header(header::HOST, "127.0.0.1:9090")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(trends_tag.status(), StatusCode::OK);
        let trends_tag_json: serde_json::Value =
            serde_json::from_slice(&to_bytes(trends_tag.into_body(), 1024 * 1024).await.unwrap())
                .unwrap();
        assert_eq!(trends_tag_json["trends"].as_array().unwrap().len(), 1);
        assert_eq!(trends_tag_json["trends"][0]["run_id"], "run-1");
        assert_eq!(trends_tag_json["pinned_baseline"], "run-2");

        let trends_target = app
            .oneshot(
                Request::builder()
                    .uri("/api/trends?target=https%3A%2F%2Fsvc-b.example.com")
                    .header(header::HOST, "127.0.0.1:9090")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(trends_target.status(), StatusCode::OK);
        let trends_target_json: serde_json::Value = serde_json::from_slice(
            &to_bytes(trends_target.into_body(), 1024 * 1024)
                .await
                .unwrap(),
        )
        .unwrap();
        assert_eq!(trends_target_json["trends"].as_array().unwrap().len(), 1);
        assert_eq!(trends_target_json["trends"][0]["run_id"], "run-2");
        assert_eq!(trends_target_json["trends"][0]["is_baseline"], true);

        // 7. Reload fresh router/store from disk and verify persistence
        let reloaded_app = build_router(loopback_state(temp_dir.clone(), None));
        let runs_res = reloaded_app
            .oneshot(
                Request::builder()
                    .uri("/api/runs")
                    .header(header::HOST, "127.0.0.1:9090")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(runs_res.status(), StatusCode::OK);
        let runs_json: serde_json::Value =
            serde_json::from_slice(&to_bytes(runs_res.into_body(), 1024 * 1024).await.unwrap())
                .unwrap();
        assert_eq!(runs_json["pinned_baseline"], "run-2");
        assert_eq!(
            runs_json["runs"][0]["tags"],
            serde_json::json!(["smoke", "v1"])
        );
        assert_eq!(runs_json["runs"][1]["is_baseline"], true);

        let _ = std::fs::remove_dir_all(&temp_dir);
    }

    #[test]
    fn try_new_and_execute_ui_fail_loudly_on_invalid_runs_dir_or_corrupt_index() {
        let base = std::env::temp_dir().join(format!("lb_ui_fail_test_{}", uuid::Uuid::new_v4()));
        std::fs::create_dir_all(&base).unwrap();

        let make_args = |runs_dir: PathBuf| UiArgs {
            bind: "127.0.0.1:0".parse().unwrap(),
            runs_dir: Some(runs_dir),
            bearer_token: None,
            allow_hosts: Vec::new(),
            allow_origins: Vec::new(),
            policy: None,
            max_rps: None,
            max_in_flight: None,
        };

        // 1. Corrupt history-index.json
        let corrupt_dir = base.join("corrupt");
        std::fs::create_dir_all(&corrupt_dir).unwrap();
        std::fs::write(corrupt_dir.join("history-index.json"), "{not json").unwrap();
        let cfg = config_from_args(&make_args(corrupt_dir.clone())).unwrap();
        assert!(matches!(
            DashboardState::try_new(cfg),
            Err(ReportError::Json(_))
        ));
        assert_eq!(execute_ui(&make_args(corrupt_dir)), ExitCode::from(3));

        // 2. Unsupported schema_version
        let bad_schema_dir = base.join("bad_schema");
        std::fs::create_dir_all(&bad_schema_dir).unwrap();
        std::fs::write(
            bad_schema_dir.join("history-index.json"),
            r#"{"schema_version":"99.0","runs":[]}"#,
        )
        .unwrap();
        let cfg = config_from_args(&make_args(bad_schema_dir.clone())).unwrap();
        assert!(matches!(
            DashboardState::try_new(cfg),
            Err(ReportError::UnsupportedSchemaVersion(ref v)) if v == "99.0"
        ));
        assert_eq!(execute_ui(&make_args(bad_schema_dir)), ExitCode::from(3));

        // 3. Regular file passed as --runs-dir
        let file_runs_dir = base.join("not-a-directory");
        std::fs::write(&file_runs_dir, "plain file").unwrap();
        let cfg = config_from_args(&make_args(file_runs_dir.clone())).unwrap();
        assert!(matches!(
            DashboardState::try_new(cfg),
            Err(ReportError::Io(_))
        ));
        assert_eq!(execute_ui(&make_args(file_runs_dir)), ExitCode::from(3));

        let _ = std::fs::remove_dir_all(&base);
    }

    #[test]
    fn embedded_index_html_avoids_unsafe_innerhtml_and_includes_escape_helper() {
        let asset = UiAssets::get("index.html").expect("index.html embedded");
        let html = std::str::from_utf8(asset.data.as_ref()).expect("valid UTF-8 index.html");
        assert!(html.contains("function escapeHtml("));
        assert!(html.contains("document.createElement("));
        assert!(html.contains(".textContent"));
        assert!(!html.contains("innerHTML"));
        assert!(!html.contains("${w."));
        assert!(!html.contains("${r."));
        assert!(!html.contains("${t}"));
    }
}

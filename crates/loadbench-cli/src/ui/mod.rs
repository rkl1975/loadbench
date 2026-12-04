//! Embedded `axum` + `rust-embed` Web Dashboard (`loadbench ui`) with SSE live
//! metrics streaming, historical `RunReport` trends, `Host`/`Origin`/Bearer auth,
//! and ephemeral CSRF token protection on mutating endpoints.
//!
//! M9 #148: optional HTTPS (`--tls-cert`/`--tls-key`), OIDC/JWKS bearer verification
//! (`--oidc-issuer`, `--jwks-url`, `--oidc-audience`, `--oidc-role-claim`), and
//! `viewer`/`operator`/`admin` RBAC. A request carrying more than one `Host` or `Origin`
//! header is rejected with `400 Bad Request` (`duplicate_header`) before any other check.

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
use loadbench_core::engine::{BreakerMargin, ErrorTailEntry, StepLatencySnapshot};
use loadbench_core::safety::{
    DEFAULT_ROLE_CLAIM, OidcConfig, OperatorCliOverrides, OperatorPolicy, Redactor, Role,
    canonicalize_ip,
};
use loadbench_report::{ReportError, RunHistoryStore, RunReport, TrendPoint, TrendQuery};
use rust_embed::RustEmbed;
use serde::{Deserialize, Serialize};
use subtle::ConstantTimeEq;
use tokio::sync::{RwLock, broadcast};
use tokio_stream::StreamExt;
use tokio_stream::wrappers::BroadcastStream;
use tower::{Layer, Service};

#[cfg(feature = "cluster")]
pub mod attach;
pub mod oidc;

pub use oidc::{AuthenticatedRole, UiOidcVerifier, UiTlsConfig};

#[derive(RustEmbed)]
#[folder = "src/ui/assets/"]
struct UiAssets;

/// HttpOnly session cookie that authenticates `GET /api/events` for browsers
/// (`EventSource` cannot send an `Authorization` header). Issued by `GET /api/session`
/// only after the bearer check passed; never accepted on any other route.
pub const SSE_COOKIE_NAME: &str = "loadbench_sse";

/// Upper bound on concurrently valid per-OIDC-session SSE tickets.
const MAX_SSE_SESSION_TICKETS: usize = 4096;

/// Seconds since the Unix epoch (saturating; `0` if the clock is before 1970).
fn unix_now() -> i64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| i64::try_from(d.as_secs()).unwrap_or(i64::MAX))
}

/// Per-OIDC-session SSE tickets, each valid only until the `exp` of the bearer token that
/// minted it (the static `sse_ticket` is reserved for static-bearer / no-auth sessions).
#[derive(Default)]
pub struct SseTicketStore {
    tickets: std::sync::Mutex<Vec<(String, i64)>>,
}

impl SseTicketStore {
    /// Mint a fresh random ticket expiring at `exp` (Unix seconds). Expired tickets are
    /// pruned; when the store is full the soonest-expiring ticket is evicted.
    fn mint(&self, exp: i64, now: i64) -> String {
        let ticket = format!(
            "{}{}",
            uuid::Uuid::new_v4().simple(),
            uuid::Uuid::new_v4().simple()
        );
        let mut tickets = self
            .tickets
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        tickets.retain(|(_, e)| *e > now);
        if tickets.len() >= MAX_SSE_SESSION_TICKETS
            && let Some(idx) = tickets
                .iter()
                .enumerate()
                .min_by_key(|(_, (_, e))| *e)
                .map(|(i, _)| i)
        {
            tickets.swap_remove(idx);
        }
        tickets.push((ticket.clone(), exp));
        ticket
    }

    /// `true` when `value` is a minted ticket whose token has not expired at `now`.
    fn is_valid(&self, value: &str, now: i64) -> bool {
        let tickets = self
            .tickets
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        // Constant-time compare against every live ticket (no early exit on a match).
        tickets.iter().fold(false, |found, (ticket, exp)| {
            found | (constant_time_eq(value, ticket) & (*exp > now))
        })
    }
}

/// `Set-Cookie` value for the SSE ticket: `Secure` when served over TLS, and `Max-Age`
/// when the ticket is bound to an expiring (OIDC) session.
fn sse_cookie_header(ticket: &str, secure: bool, max_age: Option<i64>) -> String {
    let mut cookie =
        format!("{SSE_COOKIE_NAME}={ticket}; Path=/api/events; HttpOnly; SameSite=Strict");
    if secure {
        cookie.push_str("; Secure");
    }
    if let Some(age) = max_age {
        cookie.push_str(&format!("; Max-Age={}", age.max(0)));
    }
    cookie
}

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
    /// Attach to a running cluster coordinator over mTLS (e.g. https://127.0.0.1:50051);
    /// requires the `cluster` feature plus --ca, --cert, --key (operator cert), and --ca-pin.
    #[arg(long, value_name = "ENDPOINT")]
    pub attach: Option<String>,
    /// CA certificate PEM path used to verify the coordinator (with --attach).
    #[arg(long, value_name = "PATH", requires = "attach")]
    pub ca: Option<PathBuf>,
    /// Operator client certificate PEM path (`OU=loadbench-operator`, with --attach).
    #[arg(long, value_name = "PATH", requires = "attach")]
    pub cert: Option<PathBuf>,
    /// Operator client private key PEM path (with --attach).
    #[arg(long, value_name = "PATH", requires = "attach")]
    pub key: Option<PathBuf>,
    /// Mandatory SHA-256 pin of the coordinator CA certificate (with --attach).
    #[arg(long, value_name = "SHA256", requires = "attach")]
    pub ca_pin: Option<String>,
    /// Run identifier to observe (defaults to the coordinator's active run).
    #[arg(long, value_name = "ID", requires = "attach")]
    pub run_id: Option<String>,
    /// Interactive terminal console for the attached cluster (requires the `tui`
    /// feature and --attach).
    #[arg(long)]
    pub tui: bool,
    /// PEM certificate chain for serving the dashboard over HTTPS (with --tls-key).
    #[arg(long, value_name = "PATH")]
    pub tls_cert: Option<PathBuf>,
    /// PEM private key for --tls-cert.
    #[arg(long, value_name = "PATH")]
    pub tls_key: Option<PathBuf>,
    /// Explicitly allow plain HTTP when OIDC is enabled or the bind is non-loopback (unsafe).
    #[arg(long)]
    pub allow_insecure_http: bool,
    /// OIDC issuer (`iss`) accepted for dashboard bearer tokens (requires --jwks-url and
    /// --oidc-audience; TLS required).
    #[arg(long, value_name = "URL")]
    pub oidc_issuer: Option<String>,
    /// JWKS URL used to verify OIDC tokens (mandatory with OIDC; no discovery).
    #[arg(long, value_name = "URL")]
    pub jwks_url: Option<String>,
    /// Required OIDC audience (`aud`).
    #[arg(long, value_name = "AUD")]
    pub oidc_audience: Option<String>,
    /// Dotted claim path holding the viewer/operator/admin role(s).
    #[arg(long, value_name = "PATH", default_value = DEFAULT_ROLE_CLAIM)]
    pub oidc_role_claim: String,
}

impl Default for UiArgs {
    fn default() -> Self {
        Self {
            bind: SocketAddr::from(([127, 0, 0, 1], 9090)),
            runs_dir: None,
            bearer_token: None,
            allow_hosts: Vec::new(),
            allow_origins: Vec::new(),
            policy: None,
            max_rps: None,
            max_in_flight: None,
            attach: None,
            ca: None,
            cert: None,
            key: None,
            ca_pin: None,
            run_id: None,
            tui: false,
            tls_cert: None,
            tls_key: None,
            allow_insecure_http: false,
            oidc_issuer: None,
            jwks_url: None,
            oidc_audience: None,
            oidc_role_claim: DEFAULT_ROLE_CLAIM.to_string(),
        }
    }
}

/// Snapshot of a worker's health for the SSE live dashboard stream.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct WorkerHealthSnapshot {
    pub worker_id: String,
    pub state: String,
    pub rps: f64,
    pub last_heartbeat_ms: u64,
    #[serde(default)]
    pub active_vus: u64,
    #[serde(default)]
    pub sent_requests: u64,
    #[serde(default)]
    pub finished: bool,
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
    #[serde(default)]
    pub paused: bool,
    #[serde(default)]
    pub elapsed_ms: u64,
    #[serde(default)]
    pub http_reqs_total: u64,
    #[serde(default)]
    pub http_req_failed: u64,
    #[serde(default)]
    pub steps: Vec<StepLatencySnapshot>,
    #[serde(default)]
    pub recent_errors: Vec<ErrorTailEntry>,
    #[serde(default)]
    pub breaker_margins: Vec<BreakerMargin>,
    #[serde(default)]
    pub policy_max_rps: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub upstream_error: Option<String>,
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
            paused: false,
            elapsed_ms: 0,
            http_reqs_total: 0,
            http_req_failed: 0,
            steps: Vec::new(),
            recent_errors: Vec::new(),
            breaker_margins: Vec::new(),
            policy_max_rps: None,
            upstream_error: None,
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
    Pause,
    /// M8 #136: `POST /api/resume`.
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
    /// HTTPS listener (`--tls-cert`/`--tls-key`); `None` serves plain HTTP.
    pub tls: Option<UiTlsConfig>,
    /// Explicit opt-in to plain HTTP for OIDC or non-loopback binds (`--allow-insecure-http`).
    pub allow_insecure_http: bool,
    /// OIDC bearer verifier (`--oidc-issuer`/`--jwks-url`/`--oidc-audience`).
    pub oidc: Option<Arc<UiOidcVerifier>>,
}

/// TLS / OIDC options for [`build_dashboard_config`].
#[derive(Debug, Clone, Default)]
pub struct DashboardSecurityOptions {
    /// HTTPS listener configuration.
    pub tls: Option<UiTlsConfig>,
    /// Explicit opt-in to plain HTTP for OIDC or non-loopback binds.
    pub allow_insecure_http: bool,
    /// OIDC relying-party configuration (JWKS fetched under the dashboard policy's
    /// `ssrf_policy_for_idp`).
    pub oidc: Option<OidcConfig>,
}

impl DashboardConfig {
    /// `https` when TLS is configured, else `http`.
    #[must_use]
    pub fn scheme(&self) -> &'static str {
        if self.tls.is_some() { "https" } else { "http" }
    }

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
    ///
    /// With `tls` only `https://` origins are emitted (never `http://`), so a plain-HTTP page
    /// cannot drive an HTTPS dashboard.
    pub fn default_origins(addr: SocketAddr, tls: bool) -> Vec<String> {
        let scheme = if tls { "https" } else { "http" };
        let port = addr.port();
        let mut origins = vec![
            format!("{scheme}://127.0.0.1:{port}"),
            format!("{scheme}://localhost:{port}"),
            format!("{scheme}://[::1]:{port}"),
        ];
        let ip = addr.ip();
        if !ip.is_loopback() && !ip.is_unspecified() {
            let ip_str = match ip {
                std::net::IpAddr::V4(v4) => v4.to_string(),
                std::net::IpAddr::V6(v6) => format!("[{v6}]"),
            };
            origins.push(format!("{scheme}://{ip_str}:{port}"));
        }
        origins
    }

    /// Validate bind / authentication / transport safety:
    ///
    /// * non-loopback binds need authentication (a non-empty bearer token or OIDC);
    /// * OIDC or a non-loopback bind needs TLS (`--tls-cert`/`--tls-key`) unless
    ///   `--allow-insecure-http` is given explicitly;
    /// * plain loopback HTTP without OIDC is unchanged.
    ///
    /// The bind IP is canonicalized first so an IPv4-mapped IPv6 address
    /// (`::ffff:10.0.0.1`) cannot bypass the check; `::ffff:127.0.0.1` stays loopback.
    pub fn validate_bind_and_auth(&self) -> Result<(), String> {
        let non_loopback = !canonicalize_ip(self.bind.ip()).is_loopback();
        if non_loopback {
            let has_token = self
                .bearer_token
                .as_deref()
                .is_some_and(|t| !t.trim().is_empty());
            if !has_token && self.oidc.is_none() {
                return Err(format!(
                    "refusing to bind non-loopback address {} without bearer authentication (--bearer-token, LOADBENCH_UI_TOKEN, or OIDC)",
                    self.bind
                ));
            }
        }
        if (non_loopback || self.oidc.is_some()) && self.tls.is_none() && !self.allow_insecure_http
        {
            let why = if self.oidc.is_some() {
                "OIDC bearer authentication".to_string()
            } else {
                format!("non-loopback address {}", self.bind)
            };
            return Err(format!(
                "refusing to serve the dashboard over plain HTTP with {why}: configure --tls-cert and --tls-key (or pass --allow-insecure-http explicitly)"
            ));
        }
        Ok(())
    }
}

/// Which process hosts the dashboard (reported as `mode` by `GET /api/session`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
#[cfg_attr(not(feature = "cluster"), allow(dead_code))] // cluster modes need `cluster`
pub enum DashboardMode {
    /// Standalone `loadbench ui`.
    #[default]
    Local,
    /// Embedded in `loadbench coordinator --ui-bind`.
    Coordinator,
    /// `loadbench ui --attach` bridging a remote coordinator over mTLS.
    Attach,
}

impl DashboardMode {
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Local => "local",
            Self::Coordinator => "coordinator",
            Self::Attach => "attach",
        }
    }
}

/// Where dashboard control POSTs (`/api/scale|pause|resume|stop`) are routed.
#[derive(Clone, Default)]
pub enum ControlBackend {
    /// Standalone `loadbench ui`: commands are only broadcast on `control_tx`.
    #[default]
    Local,
    /// Coordinator state (`--ui-bind`) or remote `ClusterService` RPCs (`--attach`).
    #[cfg(feature = "cluster")]
    Cluster(attach::ClusterControl),
}

/// Shared state for the dashboard router.
#[derive(Clone)]
pub struct DashboardState {
    pub config: Arc<DashboardConfig>,
    pub csrf_token: Arc<String>,
    /// Random value of the HttpOnly [`SSE_COOKIE_NAME`] cookie accepted on `/api/events`.
    pub sse_ticket: Arc<String>,
    /// Per-session SSE tickets minted for OIDC callers (expire with the token).
    pub sse_sessions: Arc<SseTicketStore>,
    pub live_metrics: Arc<RwLock<LiveMetricsEvent>>,
    pub events_tx: broadcast::Sender<LiveMetricsEvent>,
    pub control_tx: broadcast::Sender<DashboardControlCommand>,
    pub redactor: Arc<Redactor>,
    pub store: Arc<RwLock<RunHistoryStore>>,
    pub mode: DashboardMode,
    #[cfg_attr(not(feature = "cluster"), allow(dead_code))]
    pub backend: ControlBackend,
}

impl DashboardState {
    /// Create a new [`DashboardState`] with a fresh ephemeral CSRF token, propagating
    /// any [`RunHistoryStore::open`] failure without falling back to a temporary directory.
    pub fn try_new(config: DashboardConfig) -> Result<Self, ReportError> {
        let (events_tx, _) = broadcast::channel(256);
        let (control_tx, _) = broadcast::channel(64);
        let csrf_token = uuid::Uuid::new_v4().to_string();
        let sse_ticket = format!(
            "{}{}",
            uuid::Uuid::new_v4().simple(),
            uuid::Uuid::new_v4().simple()
        );
        let redactor = Arc::new(Redactor::new());
        let store = RunHistoryStore::open(&config.runs_dir, &redactor)?;
        Ok(Self {
            config: Arc::new(config),
            csrf_token: Arc::new(csrf_token),
            sse_ticket: Arc::new(sse_ticket),
            sse_sessions: Arc::default(),
            live_metrics: Arc::new(RwLock::new(LiveMetricsEvent::default())),
            events_tx,
            control_tx,
            redactor,
            store: Arc::new(RwLock::new(store)),
            mode: DashboardMode::Local,
            backend: ControlBackend::Local,
        })
    }

    /// Route control POSTs to `backend` and report `mode` from `/api/session`.
    #[must_use]
    #[cfg_attr(not(feature = "cluster"), allow(dead_code))]
    pub fn with_backend(mut self, mode: DashboardMode, backend: ControlBackend) -> Self {
        self.mode = mode;
        self.backend = backend;
        self
    }

    /// Effective `max_rps` ceiling: the cluster's operator policy when attached to one,
    /// else the dashboard's own `--policy` / `--max-rps`.
    async fn policy_max_rps(&self) -> Option<u64> {
        #[cfg(feature = "cluster")]
        if let ControlBackend::Cluster(ctrl) = &self.backend {
            return ctrl.policy_max_rps();
        }
        self.live_metrics
            .read()
            .await
            .policy_max_rps
            .or(self.config.policy.max_rps)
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
    sse_ticket: String,
    sse_sessions: Arc<SseTicketStore>,
    oidc: Option<Arc<UiOidcVerifier>>,
}

/// `exp` (Unix seconds) of the OIDC bearer token that authenticated the request, if any.
#[derive(Clone, Copy, Debug)]
struct SessionExpiry(i64);

/// Why a request failed authentication / authorization.
enum AuthFailure {
    /// HTTP 401 (`message` is token-free).
    Unauthorized(String),
    /// HTTP 403 (`message` is token-free).
    Forbidden(String),
}

impl SecurityConfig {
    fn static_bearer(&self) -> Option<&str> {
        self.bearer_token
            .as_deref()
            .filter(|t| !t.trim().is_empty())
    }

    /// Any credential is required on non-public routes.
    fn auth_required(&self) -> bool {
        self.static_bearer().is_some() || self.oidc.is_some()
    }

    /// Resolve the caller's role: static `--bearer-token` (constant-time, `admin`) first,
    /// then OIDC verification; the SSE cookie authorizes `GET /api/events` only (`viewer`).
    /// The second value is the OIDC token's `exp`, when the caller authenticated via OIDC.
    async fn resolve_role(
        &self,
        headers: &HeaderMap,
        sse_route: bool,
    ) -> Result<(Role, Option<i64>), AuthFailure> {
        let mut values = headers.get_all(header::AUTHORIZATION).iter();
        let first = values.next();
        if values.next().is_some() {
            return Err(AuthFailure::Unauthorized(
                "multiple Authorization headers".to_string(),
            ));
        }
        let token = first
            .and_then(|v| v.to_str().ok())
            .and_then(|v| v.split_once(' '))
            .filter(|(scheme, _)| scheme.eq_ignore_ascii_case("bearer"))
            .map(|(_, t)| t.trim())
            .filter(|t| !t.is_empty());
        if let Some(token) = token {
            if let Some(expected) = self.static_bearer()
                && constant_time_eq(expected, token)
            {
                return Ok((Role::Admin, None));
            }
            if let Some(oidc) = &self.oidc {
                return match oidc.verify_with_expiry(token).await {
                    // An OIDC session without a usable `exp` gets an already-expired bound.
                    Ok((identity, exp)) => Ok((identity.role, Some(exp.unwrap_or(i64::MIN)))),
                    Err(err) if err.http_status() == 403 => Err(AuthFailure::Forbidden(
                        "token carries no recognized role (viewer|operator|admin)".to_string(),
                    )),
                    Err(_) => Err(AuthFailure::Unauthorized(
                        "invalid or expired bearer token".to_string(),
                    )),
                };
            }
            return Err(AuthFailure::Unauthorized(
                "missing or invalid bearer token".to_string(),
            ));
        }
        // EventSource cannot send headers: the SSE stream alone also accepts the
        // HttpOnly SameSite=Strict cookie minted by an authenticated /api/session.
        if first.is_none() && sse_route && self.sse_cookie_matches(headers) {
            return Ok((Role::Viewer, None));
        }
        Err(AuthFailure::Unauthorized(
            "missing or invalid bearer token".to_string(),
        ))
    }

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

    /// `true` when a `Cookie` header carries the static [`SSE_COOKIE_NAME`] ticket or a
    /// per-session ticket whose OIDC token has not yet expired.
    fn sse_cookie_matches(&self, headers: &HeaderMap) -> bool {
        let now = unix_now();
        headers
            .get_all(header::COOKIE)
            .iter()
            .filter_map(|v| v.to_str().ok())
            .flat_map(|v| v.split(';'))
            .filter_map(|pair| {
                pair.trim()
                    .strip_prefix(SSE_COOKIE_NAME)
                    .and_then(|rest| rest.strip_prefix('='))
            })
            .any(|value| {
                let value = value.trim();
                (!self.sse_ticket.is_empty() && constant_time_eq(value, &self.sse_ticket))
                    || self.sse_sessions.is_valid(value, now)
            })
    }
}

/// Static, secret-free UI shell (`GET /`, `GET /assets/*`). Served without the bearer
/// token because a browser navigation cannot attach an `Authorization` header (the token
/// is handed to the page via the URL fragment, which never reaches the server).
fn is_public_asset_request(method: &axum::http::Method, path: &str) -> bool {
    method == axum::http::Method::GET && (path == "/" || path.starts_with("/assets/"))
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

    fn call(&mut self, mut req: Request<Body>) -> Self::Future {
        let security = Arc::clone(&self.security);
        let mut inner = self.inner.clone();

        Box::pin(async move {
            // Exactly one Host header, and at most one Origin header (400 otherwise), so a
            // proxy and the dashboard can never disagree about which value was checked.
            let (host, host_dup) = single_header(req.headers(), &header::HOST);
            let (origin, origin_dup) = single_header(req.headers(), &header::ORIGIN);
            if host_dup || origin_dup {
                let which = if host_dup { "Host" } else { "Origin" };
                return Ok(json_error_response(
                    StatusCode::BAD_REQUEST,
                    "duplicate_header",
                    &format!("multiple {which} headers"),
                    false,
                ));
            }
            let host_ok = host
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

            if let Some(origin_val) = origin {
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

            let role = if security.auth_required()
                && !is_public_asset_request(req.method(), req.uri().path())
            {
                let sse_route =
                    req.method() == axum::http::Method::GET && req.uri().path() == "/api/events";
                let role = match security.resolve_role(req.headers(), sse_route).await {
                    Ok((role, exp)) => {
                        if let Some(exp) = exp {
                            req.extensions_mut().insert(SessionExpiry(exp));
                        }
                        role
                    }
                    Err(AuthFailure::Unauthorized(msg)) => {
                        return Ok(json_error_response(
                            StatusCode::UNAUTHORIZED,
                            "unauthorized",
                            &msg,
                            true,
                        ));
                    }
                    Err(AuthFailure::Forbidden(msg)) => {
                        return Ok(json_error_response(
                            StatusCode::FORBIDDEN,
                            "forbidden",
                            &msg,
                            false,
                        ));
                    }
                };
                let required = oidc::required_role(req.method());
                if role < required {
                    return Ok(json_error_response(
                        StatusCode::FORBIDDEN,
                        "forbidden",
                        &format!(
                            "role '{role}' may not {} {} (requires '{required}' or higher)",
                            req.method(),
                            req.uri().path()
                        ),
                        false,
                    ));
                }
                role
            } else {
                // No credential configured (loopback-only dashboard): full local control.
                Role::Admin
            };
            req.extensions_mut().insert(AuthenticatedRole(role));

            inner.call(req).await
        })
    }
}

/// First value of `name` and whether it occurs more than once.
fn single_header<'a>(
    headers: &'a HeaderMap,
    name: &header::HeaderName,
) -> (Option<&'a HeaderValue>, bool) {
    let mut values = headers.get_all(name).iter();
    let first = values.next();
    (first, values.next().is_some())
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

    let security = DashboardSecurityOptions {
        tls: UiTlsConfig::from_flags(args.tls_cert.as_deref(), args.tls_key.as_deref())?,
        allow_insecure_http: args.allow_insecure_http,
        oidc: oidc::oidc_config_from_flags(
            args.oidc_issuer.as_deref(),
            args.jwks_url.as_deref(),
            args.oidc_audience.as_deref(),
            &args.oidc_role_claim,
        )?,
    };

    build_dashboard_config(
        args.bind,
        args.runs_dir.clone(),
        args.bearer_token.clone(),
        &args.allow_hosts,
        &args.allow_origins,
        policy,
        security,
    )
}

/// Build and validate a [`DashboardConfig`] (shared by `loadbench ui` and
/// `loadbench coordinator --ui-bind`). `bearer_token` falls back to `LOADBENCH_UI_TOKEN`.
///
/// OIDC JWKS fetches are pinned by `ssrf_policy_for_idp(&policy, [issuer, jwks hosts])`.
pub fn build_dashboard_config(
    bind: SocketAddr,
    runs_dir: Option<PathBuf>,
    bearer_token: Option<String>,
    extra_hosts: &[String],
    extra_origins: &[String],
    policy: OperatorPolicy,
    security: DashboardSecurityOptions,
) -> Result<DashboardConfig, String> {
    let DashboardSecurityOptions {
        tls,
        allow_insecure_http,
        oidc,
    } = security;
    let oidc = match oidc {
        Some(cfg) => Some(Arc::new(UiOidcVerifier::for_idp(cfg, &policy)?)),
        None => None,
    };
    let bearer_token = bearer_token
        .or_else(|| std::env::var("LOADBENCH_UI_TOKEN").ok())
        .filter(|t| !t.trim().is_empty());

    let mut allowed_hosts = DashboardConfig::default_hosts(bind);
    for h in extra_hosts {
        let trimmed = h.trim();
        if !trimmed.is_empty()
            && !allowed_hosts
                .iter()
                .any(|x| x.eq_ignore_ascii_case(trimmed))
        {
            allowed_hosts.push(trimmed.to_string());
        }
    }

    let mut allowed_origins = DashboardConfig::default_origins(bind, tls.is_some());
    for o in extra_origins {
        let trimmed = o.trim();
        if !trimmed.is_empty()
            && !allowed_origins
                .iter()
                .any(|x| x.eq_ignore_ascii_case(trimmed))
        {
            allowed_origins.push(trimmed.to_string());
        }
    }

    let runs_dir = runs_dir.unwrap_or_else(default_runs_dir);

    let cfg = DashboardConfig {
        bind,
        runs_dir,
        bearer_token,
        allowed_hosts,
        allowed_origins,
        policy,
        tls,
        allow_insecure_http,
        oidc,
    };
    cfg.validate_bind_and_auth()?;
    Ok(cfg)
}

/// Bind `bind` and serve the dashboard for `state` until `shutdown` flips to `true`
/// (or its sender is dropped). Returns the actual bound address.
pub async fn spawn_dashboard_server(
    state: DashboardState,
    bind: SocketAddr,
    mut shutdown: tokio::sync::watch::Receiver<bool>,
) -> std::io::Result<(SocketAddr, tokio::task::JoinHandle<std::io::Result<()>>)> {
    let listener = tokio::net::TcpListener::bind(bind).await?;
    let addr = listener.local_addr().unwrap_or(bind);
    let mut state = state;
    if bind.port() == 0 && addr.port() != 0 {
        // Ephemeral port: the default Host/Origin allowlists were built for port 0.
        let actual = SocketAddr::new(bind.ip(), addr.port());
        let mut cfg = (*state.config).clone();
        for h in DashboardConfig::default_hosts(actual) {
            if !cfg.allowed_hosts.iter().any(|x| x.eq_ignore_ascii_case(&h)) {
                cfg.allowed_hosts.push(h);
            }
        }
        for o in DashboardConfig::default_origins(actual, cfg.tls.is_some()) {
            if !cfg
                .allowed_origins
                .iter()
                .any(|x| x.eq_ignore_ascii_case(&o))
            {
                cfg.allowed_origins.push(o);
            }
        }
        state.config = Arc::new(cfg);
    }
    let tls = state.config.tls.clone();
    let app = build_router(state);
    if let Some(tls) = tls {
        let handle =
            tokio::spawn(async move { oidc::serve_tls(listener, app, &tls, shutdown).await });
        return Ok((addr, handle));
    }
    let handle = tokio::spawn(async move {
        axum::serve(listener, app)
            .with_graceful_shutdown(async move {
                while !*shutdown.borrow_and_update() {
                    if shutdown.changed().await.is_err() {
                        break;
                    }
                }
            })
            .await
    });
    Ok((addr, handle))
}

/// Exit-3 feature gate checks for `ui --attach` / `ui --tui`.
fn check_ui_mode_flags(args: &UiArgs) -> Result<(), String> {
    if args.tui && args.attach.is_none() {
        return Err(
            "--tui requires --attach <endpoint> (use `loadbench run --tui` for a local run)"
                .to_string(),
        );
    }
    if args.tui && !cfg!(feature = "tui") {
        return Err(
            "--tui requires a loadbench build with the 'tui' feature (rebuild with --features tui)"
                .to_string(),
        );
    }
    if args.attach.is_some() && !cfg!(feature = "cluster") {
        return Err("--attach requires a loadbench build with the 'cluster' feature (rebuild with --features cluster,dashboard)".to_string());
    }
    Ok(())
}

/// Execute `loadbench ui`.
pub fn execute_ui(args: &UiArgs) -> ExitCode {
    if let Err(msg) = check_ui_mode_flags(args) {
        eprintln!("error: {msg}");
        return ExitCode::from(3);
    }
    #[cfg(feature = "cluster")]
    if let Some(endpoint) = &args.attach {
        return attach::execute_ui_attach(args, endpoint);
    }

    let config = match config_from_args(args) {
        Ok(cfg) => cfg,
        Err(err) => {
            eprintln!("error: {err}");
            return ExitCode::from(3);
        }
    };

    let bind_addr = config.bind;
    let scheme = config.scheme();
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

    rt.block_on(async move {
        let (shutdown_tx, shutdown_rx) = tokio::sync::watch::channel(false);
        let (actual_addr, handle) =
            match spawn_dashboard_server(state, bind_addr, shutdown_rx).await {
                Ok(v) => v,
                Err(err) => {
                    eprintln!("error: failed to bind {bind_addr}: {err}");
                    return ExitCode::from(4);
                }
            };
        eprintln!("loadbench dashboard listening on {scheme}://{actual_addr}");

        let _ = tokio::signal::ctrl_c().await;
        let _ = shutdown_tx.send(true);
        match handle.await {
            Ok(Ok(())) => ExitCode::SUCCESS,
            Ok(Err(err)) => {
                eprintln!("error: dashboard server exited with error: {err}");
                ExitCode::from(4)
            }
            Err(err) => {
                eprintln!("error: dashboard server task failed: {err}");
                ExitCode::from(4)
            }
        }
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

    #[test]
    fn sse_cookie_is_secure_under_tls_and_carries_max_age_for_sessions() {
        let plain = sse_cookie_header("t1", false, None);
        assert_eq!(
            plain,
            "loadbench_sse=t1; Path=/api/events; HttpOnly; SameSite=Strict"
        );
        let tls = sse_cookie_header("t1", true, None);
        assert!(tls.ends_with("; Secure"), "{tls}");
        let bound = sse_cookie_header("t2", true, Some(42));
        assert!(bound.contains("; Secure"), "{bound}");
        assert!(bound.ends_with("; Max-Age=42"), "{bound}");
    }

    #[test]
    fn sse_session_tickets_expire_with_the_token() {
        let store = SseTicketStore::default();
        let ticket = store.mint(1_000, 900);
        assert!(store.is_valid(&ticket, 999));
        assert!(!store.is_valid(&ticket, 1_000), "expired at exp");
        assert!(!store.is_valid("forged", 999));
        // Minting prunes expired tickets.
        let _ = store.mint(5_000, 2_000);
        assert_eq!(store.tickets.lock().unwrap().len(), 1);
    }

    #[test]
    fn sse_session_store_is_bounded() {
        let store = SseTicketStore::default();
        let first = store.mint(10, 0);
        for i in 0..MAX_SSE_SESSION_TICKETS {
            let _ = store.mint(100 + i64::try_from(i).unwrap(), 0);
        }
        assert_eq!(store.tickets.lock().unwrap().len(), MAX_SSE_SESSION_TICKETS);
        assert!(!store.is_valid(&first, 1), "soonest-expiring evicted");
    }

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
            allowed_origins: DashboardConfig::default_origins(bind, false),
            policy: OperatorPolicy {
                max_rps,
                ..OperatorPolicy::default()
            },
            tls: None,
            allow_insecure_http: false,
            oidc: None,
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
            ..UiArgs::default()
        };
        assert_eq!(execute_ui(&args), ExitCode::from(3));
    }

    #[test]
    fn ipv4_mapped_ipv6_binds_are_canonicalized_before_loopback_check() {
        let cfg_for = |bind: &str, token: Option<&str>| DashboardConfig {
            bind: bind.parse().unwrap(),
            runs_dir: PathBuf::from("/tmp/nonexistent-runs-dir"),
            bearer_token: token.map(str::to_string),
            allowed_hosts: Vec::new(),
            allowed_origins: Vec::new(),
            policy: OperatorPolicy::default(),
            tls: None,
            // M9 #148: non-loopback also needs TLS; opt out so this test isolates the
            // loopback canonicalization + bearer requirement.
            allow_insecure_http: true,
            oidc: None,
        };
        assert!(
            cfg_for("[::ffff:127.0.0.1]:9090", None)
                .validate_bind_and_auth()
                .is_ok()
        );
        assert!(cfg_for("[::1]:9090", None).validate_bind_and_auth().is_ok());
        assert!(
            cfg_for("127.0.0.1:9090", None)
                .validate_bind_and_auth()
                .is_ok()
        );
        assert!(
            cfg_for("[::ffff:10.0.0.1]:9090", None)
                .validate_bind_and_auth()
                .is_err()
        );
        assert!(
            cfg_for("[::ffff:10.0.0.1]:9090", Some("  "))
                .validate_bind_and_auth()
                .is_err()
        );
        assert!(
            cfg_for("[::ffff:10.0.0.1]:9090", Some("tok-dummy"))
                .validate_bind_and_auth()
                .is_ok()
        );
        assert!(cfg_for("[::]:9090", None).validate_bind_and_auth().is_err());
        assert!(
            cfg_for("0.0.0.0:9090", None)
                .validate_bind_and_auth()
                .is_err()
        );
    }

    #[test]
    fn ui_mode_flags_are_gated() {
        let tui_only = UiArgs {
            tui: true,
            ..UiArgs::default()
        };
        assert_eq!(execute_ui(&tui_only), ExitCode::from(3));
        let attach_plain = UiArgs {
            attach: Some("http://127.0.0.1:1".to_string()),
            ..UiArgs::default()
        };
        // Without `cluster` the flag is unsupported; with it, plaintext is refused. Both exit 3.
        assert_eq!(execute_ui(&attach_plain), ExitCode::from(3));
        let attach_no_creds = UiArgs {
            attach: Some("https://127.0.0.1:1".to_string()),
            ..UiArgs::default()
        };
        assert_eq!(execute_ui(&attach_no_creds), ExitCode::from(3));
    }

    #[tokio::test]
    async fn sse_cookie_from_session_authenticates_only_the_event_stream() {
        let bind: SocketAddr = "0.0.0.0:9090".parse().unwrap();
        let cfg = DashboardConfig {
            bind,
            runs_dir: PathBuf::from("/tmp/nonexistent-runs-dir"),
            bearer_token: Some("tok-dummy-ui".to_string()),
            allowed_hosts: DashboardConfig::default_hosts(bind),
            allowed_origins: DashboardConfig::default_origins(bind, false),
            policy: OperatorPolicy::default(),
            tls: None,
            allow_insecure_http: false,
            oidc: None,
        };
        let app = build_router(DashboardState::try_new(cfg).unwrap());
        let get = |uri: &str, auth: Option<&str>, cookie: Option<&str>| {
            let mut b = Request::builder()
                .uri(uri)
                .header(header::HOST, "127.0.0.1:9090");
            if let Some(a) = auth {
                b = b.header(header::AUTHORIZATION, a);
            }
            if let Some(c) = cookie {
                b = b.header(header::COOKIE, c);
            }
            b.body(Body::empty()).unwrap()
        };

        // Static shell is public (token travels in the URL fragment); APIs are not.
        let index = app.clone().oneshot(get("/", None, None)).await.unwrap();
        assert_eq!(index.status(), StatusCode::OK);
        let events = app
            .clone()
            .oneshot(get("/api/events", None, None))
            .await
            .unwrap();
        assert_eq!(events.status(), StatusCode::UNAUTHORIZED);
        let bad_cookie = app
            .clone()
            .oneshot(get("/api/events", None, Some("loadbench_sse=forged")))
            .await
            .unwrap();
        assert_eq!(bad_cookie.status(), StatusCode::UNAUTHORIZED);

        let session = app
            .clone()
            .oneshot(get("/api/session", Some("Bearer tok-dummy-ui"), None))
            .await
            .unwrap();
        assert_eq!(session.status(), StatusCode::OK);
        let set_cookie = session
            .headers()
            .get(header::SET_COOKIE)
            .unwrap()
            .to_str()
            .unwrap()
            .to_string();
        assert!(set_cookie.contains("HttpOnly"));
        assert!(set_cookie.contains("SameSite=Strict"));
        assert!(set_cookie.contains("Path=/api/events"));
        let body: serde_json::Value =
            serde_json::from_slice(&to_bytes(session.into_body(), 64 * 1024).await.unwrap())
                .unwrap();
        assert_eq!(body["mode"], "local");
        assert_eq!(body["controls"]["pause"], true);
        let cookie_pair = set_cookie.split(';').next().unwrap().to_string();

        let sse_ok = app
            .clone()
            .oneshot(get(
                "/api/events",
                None,
                Some(&format!("a=b; {cookie_pair}")),
            ))
            .await
            .unwrap();
        assert_eq!(sse_ok.status(), StatusCode::OK);
        // The cookie never substitutes for the bearer token on other routes.
        let runs_cookie = app
            .oneshot(get("/api/runs", None, Some(&cookie_pair)))
            .await
            .unwrap();
        assert_eq!(runs_cookie.status(), StatusCode::UNAUTHORIZED);
    }

    #[tokio::test]
    async fn local_pause_resume_require_csrf_and_an_active_run() {
        let state = loopback_state(PathBuf::from("/tmp/nonexistent-runs-dir"), None);
        let csrf = (*state.csrf_token).clone();
        let live = state.clone();
        let app = build_router(state);
        let post = |uri: &str, csrf: Option<&str>| {
            let mut b = Request::builder()
                .method("POST")
                .uri(uri)
                .header(header::HOST, "127.0.0.1:9090")
                .header(header::CONTENT_TYPE, "application/json");
            if let Some(c) = csrf {
                b = b.header("x-csrf-token", c);
            }
            b.body(Body::from("{}")).unwrap()
        };
        let no_csrf = app.clone().oneshot(post("/api/pause", None)).await.unwrap();
        assert_eq!(no_csrf.status(), StatusCode::FORBIDDEN);
        let idle = app
            .clone()
            .oneshot(post("/api/pause", Some(&csrf)))
            .await
            .unwrap();
        assert_eq!(idle.status(), StatusCode::CONFLICT);
        let body: serde_json::Value =
            serde_json::from_slice(&to_bytes(idle.into_body(), 64 * 1024).await.unwrap()).unwrap();
        assert_eq!(body["error"], "no_active_run");

        live.publish_metrics(LiveMetricsEvent {
            status: "running".to_string(),
            ..LiveMetricsEvent::default()
        })
        .await;
        let paused = app
            .clone()
            .oneshot(post("/api/pause", Some(&csrf)))
            .await
            .unwrap();
        assert_eq!(paused.status(), StatusCode::OK);
        let body: serde_json::Value =
            serde_json::from_slice(&to_bytes(paused.into_body(), 64 * 1024).await.unwrap())
                .unwrap();
        assert_eq!(body["action"], "PAUSE");
        assert!(body["delivered_workers"].is_null());
        assert_eq!(live.live_metrics.read().await.status, "paused");
        assert!(live.live_metrics.read().await.paused);

        let resumed = app.oneshot(post("/api/resume", Some(&csrf))).await.unwrap();
        assert_eq!(resumed.status(), StatusCode::OK);
        assert_eq!(live.live_metrics.read().await.status, "running");
        assert!(!live.live_metrics.read().await.paused);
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
            ..UiArgs::default()
        };
        // M9 #148: a non-loopback bind also needs TLS or an explicit plain-HTTP opt-in.
        let err = config_from_args(&args).unwrap_err();
        assert!(err.contains("--tls-cert"), "{err}");
        let args = UiArgs {
            allow_insecure_http: true,
            ..args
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
            allowed_origins: DashboardConfig::default_origins(bind, false),
            policy: OperatorPolicy::default(),
            tls: None,
            allow_insecure_http: false,
            oidc: None,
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
            allowed_origins: DashboardConfig::default_origins(addr, false),
            policy: OperatorPolicy::default(),
            tls: None,
            allow_insecure_http: false,
            oidc: None,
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
                    active_vus: 3,
                    sent_requests: 9,
                    finished: false,
                }],
                ..LiveMetricsEvent::default()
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
            ..UiArgs::default()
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

    #[test]
    fn embedded_index_html_meets_a11y_and_session_gating_requirements() {
        let asset = UiAssets::get("index.html").expect("index.html embedded");
        let html = std::str::from_utf8(asset.data.as_ref()).expect("valid UTF-8 index.html");

        // Low-6: <main> landmark placed between </header> and <footer>
        let header_end = html.find("</header>").expect("</header>");
        let main_start = html.find("<main>").expect("<main>");
        let main_end = html.find("</main>").expect("</main>");
        let footer_start = html.find("<footer>").expect("<footer>");
        assert!(header_end < main_start && main_start < main_end && main_end < footer_start);

        // Low-6: #btn-refresh-history has type="button"
        let btn_idx = html
            .find("id=\"btn-refresh-history\"")
            .expect("#btn-refresh-history");
        let btn_open = html[..btn_idx].rfind("<button").expect("<button");
        let btn_close = btn_idx + html[btn_idx..].find('>').expect(">");
        assert!(
            html[btn_open..btn_close].contains("type=\"button\""),
            "#btn-refresh-history must declare type=\"button\""
        );

        // Low-6: #history-feedback is a polite status live region
        let hist_fb_idx = html
            .find("id=\"history-feedback\"")
            .expect("#history-feedback");
        let hist_fb_close = hist_fb_idx + html[hist_fb_idx..].find('>').expect(">");
        let hist_fb_tag = &html[hist_fb_idx..hist_fb_close];
        assert!(hist_fb_tag.contains("role=\"status\""));
        assert!(hist_fb_tag.contains("aria-live=\"polite\""));

        // Low-6: Historical Runs table uses aria-label, table-wrap, and scope="col" on all 10 <th>
        assert!(html.contains("<table aria-label=\"Historical runs\">"));
        let hist_body_idx = html.find("id=\"history-body\"").expect("#history-body");
        let hist_thead_start = html[..hist_body_idx].rfind("<thead>").expect("<thead>");
        let hist_thead_end = html[..hist_body_idx].rfind("</thead>").expect("</thead>");
        let hist_thead = &html[hist_thead_start..hist_thead_end];
        assert!(!hist_thead.contains("<th>"), "bare <th> without scope=col");
        assert_eq!(hist_thead.matches("<th scope=\"col\">").count(), 10);

        // Low-6: invalid RPS click handler surfaces error in #control-feedback
        let scale_start = html
            .find("getElementById('btn-scale')")
            .expect("btn-scale listener");
        let scale_end = scale_start
            + html[scale_start..]
                .find("getElementById('btn-pause')")
                .expect("btn-pause listener");
        let scale_block = &html[scale_start..scale_end];
        assert!(scale_block.contains("control-feedback"));
        assert!(scale_block.contains("Number.isInteger"));

        // Medium-7: initSession returns boolean, surfaces errors, and gates connectSse()
        let init_start = html
            .find("async function initSession()")
            .expect("initSession");
        let init_end = init_start
            + html[init_start..]
                .find("function renderPolyline(")
                .expect("renderPolyline");
        let init_block = &html[init_start..init_end];
        assert!(init_block.contains("return false;"));
        assert!(init_block.contains("return true;"));
        assert!(init_block.contains("control-feedback"));

        let startup_idx = html
            .find("initSession().then((ok)")
            .expect("gated startup initSession().then((ok)");
        let startup_tail = &html[startup_idx..];
        let if_ok = startup_tail.find("if (ok)").expect("if (ok)");
        let sse_call = startup_tail.find("connectSse()").expect("connectSse()");
        assert!(if_ok < sse_call);
    }
}

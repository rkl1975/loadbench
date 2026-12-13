//! Dashboard CLI arguments, configuration/state types, TCP/TLS listener, and `loadbench ui` entrypoint.

use std::net::SocketAddr;
use std::path::PathBuf;
use std::process::ExitCode;
use std::sync::Arc;

use loadbench_core::engine::{BreakerMargin, ErrorTailEntry, StepLatencySnapshot};
use loadbench_core::safety::{
    DEFAULT_ROLE_CLAIM, OidcConfig, OperatorCliOverrides, OperatorPolicy, Redactor, canonicalize_ip,
};
use loadbench_report::{ReportError, RunHistoryStore, RunReport};
use serde::{Deserialize, Serialize};
use tokio::sync::{RwLock, broadcast};

#[cfg(feature = "cluster")]
use super::attach;
use super::auth::SseTicketStore;
use super::oidc::{self, UiOidcVerifier, UiTlsConfig};
use super::routes::build_router;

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
    /// Random value of the HttpOnly [`super::SSE_COOKIE_NAME`] cookie accepted on `/api/events`.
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
    pub(super) async fn policy_max_rps(&self) -> Option<u64> {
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
pub(super) fn check_ui_mode_flags(args: &UiArgs) -> Result<(), String> {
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

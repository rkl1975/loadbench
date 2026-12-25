use std::net::SocketAddr;
use std::path::PathBuf;
use std::sync::Arc;

use loadbench_core::safety::{OperatorCliOverrides, OperatorPolicy, Redactor};
use loadbench_report::{ReportError, RunHistoryStore};
use tokio::sync::{RwLock, broadcast};

#[cfg(feature = "cluster")]
use super::super::attach;
use super::super::auth::SseTicketStore;
use super::super::oidc::{self, UiOidcVerifier, UiTlsConfig};
use super::types::{
    DashboardConfig, DashboardControlCommand, DashboardMode, DashboardSecurityOptions,
    LiveMetricsEvent, UiArgs,
};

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
    /// Random value of the HttpOnly `SSE_COOKIE_NAME` cookie accepted on `/api/events`.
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
    pub(in crate::ui) async fn policy_max_rps(&self) -> Option<u64> {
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

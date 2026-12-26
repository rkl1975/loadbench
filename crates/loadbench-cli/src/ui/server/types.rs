use std::net::SocketAddr;
use std::path::PathBuf;
use std::sync::Arc;

use loadbench_core::engine::{BreakerMargin, ErrorTailEntry, StepLatencySnapshot};
use loadbench_core::safety::{DEFAULT_ROLE_CLAIM, OidcConfig, OperatorPolicy, canonicalize_ip};
use loadbench_report::RunReport;
use serde::{Deserialize, Serialize};

use super::super::oidc::{UiOidcVerifier, UiTlsConfig};

/// CLI arguments for `loadbench ui`.
#[derive(Clone, clap::Args)]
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

impl std::fmt::Debug for UiArgs {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("UiArgs")
            .field("bind", &self.bind)
            .field("runs_dir", &self.runs_dir)
            .field(
                "bearer_token",
                &self.bearer_token.as_ref().map(|_| "<redacted>"),
            )
            .field("allow_hosts", &self.allow_hosts)
            .field("allow_origins", &self.allow_origins)
            .field("policy", &self.policy)
            .field("max_rps", &self.max_rps)
            .field("max_in_flight", &self.max_in_flight)
            .field("attach", &self.attach)
            .field("ca", &self.ca)
            .field("cert", &self.cert)
            .field("key", &self.key)
            .field("ca_pin", &self.ca_pin)
            .field("run_id", &self.run_id)
            .field("tui", &self.tui)
            .field("tls_cert", &self.tls_cert)
            .field("tls_key", &self.tls_key)
            .field("allow_insecure_http", &self.allow_insecure_http)
            .field("oidc_issuer", &self.oidc_issuer)
            .field("jwks_url", &self.jwks_url)
            .field("oidc_audience", &self.oidc_audience)
            .field("oidc_role_claim", &self.oidc_role_claim)
            .finish()
    }
}

/// Security and runtime configuration for the dashboard HTTP server.
#[derive(Clone)]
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

impl std::fmt::Debug for DashboardConfig {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("DashboardConfig")
            .field("bind", &self.bind)
            .field("runs_dir", &self.runs_dir)
            .field(
                "bearer_token",
                &self.bearer_token.as_ref().map(|_| "<redacted>"),
            )
            .field("allowed_hosts", &self.allowed_hosts)
            .field("allowed_origins", &self.allowed_origins)
            .field("policy", &self.policy)
            .field("tls", &self.tls)
            .field("allow_insecure_http", &self.allow_insecure_http)
            .field("oidc", &self.oidc)
            .finish()
    }
}

/// TLS / OIDC options for [`super::build_dashboard_config`].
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

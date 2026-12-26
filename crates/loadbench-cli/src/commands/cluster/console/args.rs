//! CLI arguments for coordinator live consoles (`--ui-*`, `--oidc-*`, `--tui`).

use std::net::SocketAddr;
use std::path::PathBuf;

use clap::Args;

/// Coordinator live-console flags. `--ui-*` HTTP flags are distinct from the SSRF
/// `--allow-hosts` target allowlist.
#[derive(Clone, Default, Args)]
pub struct CoordinatorUiArgs {
    /// Serve the embedded web dashboard on this address with live cluster control
    /// (requires the `dashboard` feature; non-loopback binds require a bearer token)
    #[arg(long, value_name = "ADDR")]
    pub ui_bind: Option<SocketAddr>,
    /// Dashboard bearer token (also reads LOADBENCH_UI_TOKEN)
    #[arg(long, value_name = "TOKEN", requires = "ui_bind")]
    pub ui_bearer_token: Option<String>,
    /// Additional allowed dashboard `Host` header values (comma-separated)
    #[arg(long, value_delimiter = ',', value_name = "HOST", requires = "ui_bind")]
    pub ui_allow_hosts: Vec<String>,
    /// Additional allowed dashboard `Origin` header values (comma-separated)
    #[arg(
        long,
        value_delimiter = ',',
        value_name = "ORIGIN",
        requires = "ui_bind"
    )]
    pub ui_allow_origins: Vec<String>,
    /// Run history directory shown by the dashboard (default: ~/.loadbench/runs)
    #[arg(long, value_name = "PATH", requires = "ui_bind")]
    pub ui_runs_dir: Option<PathBuf>,
    /// PEM certificate chain to serve the dashboard over HTTPS (with --ui-tls-key)
    #[arg(long, value_name = "PATH", requires = "ui_bind")]
    pub ui_tls_cert: Option<PathBuf>,
    /// PEM private key for --ui-tls-cert
    #[arg(long, value_name = "PATH", requires = "ui_bind")]
    pub ui_tls_key: Option<PathBuf>,
    /// Explicitly allow a plain-HTTP dashboard on a non-loopback --ui-bind (unsafe)
    #[arg(long, requires = "ui_bind")]
    pub ui_allow_insecure_http: bool,
    /// OIDC issuer (`iss`) accepted for control-RPC and dashboard bearer tokens (requires
    /// --jwks-url and --oidc-audience; the dashboard then requires TLS unless loopback)
    #[arg(long, value_name = "URL")]
    pub oidc_issuer: Option<String>,
    /// JWKS URL used to verify OIDC tokens (mandatory with OIDC; no discovery)
    #[arg(long, value_name = "URL")]
    pub jwks_url: Option<String>,
    /// Required OIDC audience (`aud`)
    #[arg(long, value_name = "AUD")]
    pub oidc_audience: Option<String>,
    /// Dotted claim path holding the viewer/operator/admin role(s)
    #[arg(long, value_name = "PATH", default_value = loadbench_core::safety::DEFAULT_ROLE_CLAIM)]
    pub oidc_role_claim: String,
    /// Interactive terminal console with live cluster controls (requires the `tui` feature)
    #[arg(long)]
    pub tui: bool,
}

impl std::fmt::Debug for CoordinatorUiArgs {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("CoordinatorUiArgs")
            .field("ui_bind", &self.ui_bind)
            .field(
                "ui_bearer_token",
                &self.ui_bearer_token.as_ref().map(|_| "<redacted>"),
            )
            .field("ui_allow_hosts", &self.ui_allow_hosts)
            .field("ui_allow_origins", &self.ui_allow_origins)
            .field("ui_runs_dir", &self.ui_runs_dir)
            .field("ui_tls_cert", &self.ui_tls_cert)
            .field("ui_tls_key", &self.ui_tls_key)
            .field("ui_allow_insecure_http", &self.ui_allow_insecure_http)
            .field("oidc_issuer", &self.oidc_issuer)
            .field("jwks_url", &self.jwks_url)
            .field("oidc_audience", &self.oidc_audience)
            .field("oidc_role_claim", &self.oidc_role_claim)
            .field("tui", &self.tui)
            .finish()
    }
}

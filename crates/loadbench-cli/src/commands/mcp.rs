use std::collections::BTreeSet;
use std::net::SocketAddr;
use std::path::PathBuf;
use std::process::ExitCode;

use clap::Args;
use loadbench_core::safety::{OperatorCliOverrides, OperatorPolicy};
use loadbench_mcp::{
    HttpAuthConfig, HttpServerConfig, LoadbenchMcpServer, McpSandbox, McpSandboxConfig, MtlsConfig,
    serve_http, serve_stdio,
};

/// Arguments for `loadbench mcp`.
#[derive(Debug, Clone, Args)]
pub struct McpArgs {
    /// Run Streamable HTTP transport on the given socket address (e.g. 127.0.0.1:8080)
    /// instead of stdio.
    #[arg(long, value_name = "ADDR")]
    pub http: Option<SocketAddr>,
    /// Bearer token required for Streamable HTTP requests (or set LOADBENCH_MCP_TOKEN).
    #[arg(long, value_name = "TOKEN")]
    pub bearer_token: Option<String>,
    /// Additional allowed Host header values for Streamable HTTP (comma-separated).
    #[arg(long, value_delimiter = ',', value_name = "HOST")]
    pub allow_hosts: Vec<String>,
    /// Allowed Origin header values for Streamable HTTP (comma-separated).
    #[arg(long, value_delimiter = ',', value_name = "ORIGIN")]
    pub allow_origins: Vec<String>,
    /// TLS server certificate PEM path (enables HTTPS on --http).
    #[arg(long, value_name = "PATH")]
    pub tls_cert: Option<PathBuf>,
    /// TLS server private key PEM path (enables HTTPS on --http).
    #[arg(long, value_name = "PATH")]
    pub tls_key: Option<PathBuf>,
    /// Client CA certificate PEM path (enables mTLS authentication on --http).
    #[arg(long, value_name = "PATH")]
    pub tls_client_ca: Option<PathBuf>,
    /// Workspace root directory for cap-std file jailing (default: current directory).
    #[arg(long, default_value = ".", value_name = "PATH")]
    pub workspace_root: PathBuf,
    /// Optional read-only operator safety policy YAML path.
    #[arg(long, value_name = "PATH")]
    pub policy: Option<PathBuf>,
    /// Explicit environment variable allowlist (comma-separated, default empty).
    #[arg(long, value_delimiter = ',', value_name = "VAR")]
    pub env_allow: Vec<String>,
    /// Allow loopback targets (127.0.0.0/8, ::1).
    #[arg(long)]
    pub allow_loopback: bool,
    /// Allow private RFC1918 / ULA / CGNAT CIDRs.
    #[arg(long)]
    pub allow_private_cidrs: bool,
    /// Operator max_rps ceiling override.
    #[arg(long, value_name = "RPS")]
    pub max_rps: Option<u64>,
    /// Operator max_in_flight ceiling override.
    #[arg(long, value_name = "N")]
    pub max_in_flight: Option<u64>,
    /// Allow setup and teardown blocks in MCP specs (disabled by default).
    #[arg(long)]
    pub allow_setup_teardown: bool,
    /// Allow rhai scripting hooks in MCP specs (disabled by default).
    #[arg(long)]
    pub allow_rhai: bool,
    /// Allow remote object_store URIs in MCP specs (disabled by default).
    #[arg(long)]
    pub allow_object_store: bool,
}

/// Execute `loadbench mcp`.
pub fn execute_mcp(args: &McpArgs) -> ExitCode {
    let base_policy = if let Some(policy_path) = &args.policy {
        match OperatorPolicy::from_file(policy_path) {
            Ok(p) => p,
            Err(err) => {
                eprintln!("error: {err}");
                return ExitCode::from(3);
            }
        }
    } else {
        OperatorPolicy::default()
    };

    let cli_overrides = OperatorCliOverrides {
        allow_hosts: if args.allow_hosts.is_empty() {
            None
        } else {
            Some(args.allow_hosts.clone())
        },
        max_rps: args.max_rps,
        max_in_flight: args.max_in_flight,
        allow_loopback: if args.allow_loopback {
            Some(true)
        } else {
            None
        },
        allow_loopback_ports: None,
        allow_private_cidrs: if args.allow_private_cidrs {
            Some(true)
        } else {
            None
        },
        allow_metadata: None,
        allow_proxy_env: None,
    };

    let operator_policy = if args.policy.is_some() {
        base_policy.intersect_cli(&cli_overrides)
    } else {
        OperatorPolicy::from_cli(&cli_overrides)
    };

    let env_allow: BTreeSet<String> = args
        .env_allow
        .iter()
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
        .collect();

    let sandbox = match McpSandbox::new(McpSandboxConfig {
        workspace_root: args.workspace_root.clone(),
        operator_policy,
        env_allow,
        allow_setup_teardown: args.allow_setup_teardown,
        allow_rhai: args.allow_rhai,
        allow_object_store: args.allow_object_store,
    }) {
        Ok(sb) => sb,
        Err(err) => {
            eprintln!("error: {err}");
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

    let server = LoadbenchMcpServer::with_sandbox(sandbox);

    if let Some(bind_addr) = args.http {
        let mtls = match (&args.tls_cert, &args.tls_key, &args.tls_client_ca) {
            (Some(cert), Some(key), Some(ca)) => match MtlsConfig::from_files(cert, key, ca) {
                Ok(cfg) => Some(cfg),
                Err(err) => {
                    eprintln!("error: {err}");
                    return ExitCode::from(3);
                }
            },
            (None, None, None) => None,
            _ => {
                eprintln!(
                    "error: mTLS requires all three of --tls-cert, --tls-key, and --tls-client-ca"
                );
                return ExitCode::from(3);
            }
        };

        let mut allowed_hosts = HttpAuthConfig::default_loopback_hosts(bind_addr);
        for host in &args.allow_hosts {
            if !allowed_hosts.iter().any(|h| h.eq_ignore_ascii_case(host)) {
                allowed_hosts.push(host.clone());
            }
        }

        let bearer_token = args
            .bearer_token
            .clone()
            .or_else(|| std::env::var("LOADBENCH_MCP_TOKEN").ok());

        let auth = HttpAuthConfig {
            bearer_token,
            require_mtls: mtls.is_some(),
            allowed_hosts,
            allowed_origins: args.allow_origins.clone(),
        };

        let config = HttpServerConfig {
            bind_addr,
            auth,
            mtls,
        };

        if let Err(err) = rt.block_on(serve_http(server, config)) {
            eprintln!("error: {err}");
            return ExitCode::from(4);
        }
    } else if let Err(err) = rt.block_on(serve_stdio(server)) {
        eprintln!("error: {err}");
        return ExitCode::from(4);
    }

    ExitCode::SUCCESS
}

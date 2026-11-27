use std::net::SocketAddr;
use std::path::PathBuf;
use std::process::ExitCode;

use clap::Args;
use loadbench_mcp::{
    HttpAuthConfig, HttpServerConfig, LoadbenchMcpServer, MtlsConfig, serve_http, serve_stdio,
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
}

/// Execute `loadbench mcp`.
pub fn execute_mcp(args: &McpArgs) -> ExitCode {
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

    let server = LoadbenchMcpServer::new();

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

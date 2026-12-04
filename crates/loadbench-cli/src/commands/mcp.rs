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
    /// Operator max_duration ceiling in whole seconds for multi-run tools
    /// (`find_limit` probe sequences, repeat runs). Must be greater than 0.
    #[arg(long, value_name = "SECS", value_parser = clap::value_parser!(u64).range(1..))]
    pub max_duration: Option<u64>,
    /// Allow setup and teardown blocks in MCP specs (disabled by default).
    #[arg(long)]
    pub allow_setup_teardown: bool,
    /// Allow rhai scripting hooks in MCP specs (disabled by default).
    #[arg(long)]
    pub allow_rhai: bool,
    /// Allow remote object_store URIs in MCP specs (disabled by default).
    #[arg(long)]
    pub allow_object_store: bool,
    /// Allow WASM hook modules (`wasm_path` / `wasm_inline`) in MCP specs (disabled by default).
    /// Modules are structurally inspected before any run.
    #[arg(long)]
    pub allow_wasm: bool,
    /// Session-wide LLM spend cap in USD (e.g. `5` or `0.25`), enforced as exact nano-USD across
    /// every `run_test` / `find_limit` invocation of this server. Rejects NaN, Inf and values
    /// `<= 0`; can only lower a `--policy` `max_estimated_cost_usd` cap.
    #[arg(long = "max-cost-usd", value_name = "USD", value_parser = loadbench_core::safety::parse_max_cost_usd)]
    pub max_cost_nano_usd: Option<u64>,
    /// Allow LLM specs (`kind: llm`, `sse.profile`, `sse.llm`, `sse.agentic_loop`) to target
    /// non-loopback hosts (disabled by default). Requires an operator cost cap (`--max-cost-usd`
    /// or a `--policy` `max_estimated_cost_usd`); every external LLM request must also set a
    /// literal `max_tokens`, and its model needs an operator price (`--policy` `pricing` entry
    /// for the model, or `"*"`): the MCP caller's spec `pricing` alone is not trusted.
    #[arg(long)]
    pub allow_external_llm: bool,
}

/// Build the operator SSRF/safety policy from [`McpArgs`].
pub(crate) fn build_operator_policy(args: &McpArgs) -> Result<OperatorPolicy, String> {
    let base_policy = if let Some(policy_path) = &args.policy {
        OperatorPolicy::from_file(policy_path).map_err(|e| e.to_string())?
    } else {
        OperatorPolicy::default()
    };

    // `--allow-hosts` on `loadbench mcp` configures allowed HTTP `Host` header values
    // for Streamable HTTP, NOT workload target SSRF `allow_hosts`.
    let cli_overrides = OperatorCliOverrides {
        max_rps: args.max_rps,
        max_in_flight: args.max_in_flight,
        allow_loopback: args.allow_loopback.then_some(true),
        allow_private_cidrs: args.allow_private_cidrs.then_some(true),
        max_duration: args.max_duration,
        // #181: exact nano-USD (validated by `parse_max_cost_usd`), min-intersected with
        // `--policy` and enforced cumulatively across MCP tool invocations by `McpSandbox`.
        max_estimated_cost_usd: args.max_cost_nano_usd,
        ..Default::default()
    };

    Ok(if args.policy.is_some() {
        base_policy.intersect_cli(&cli_overrides)
    } else {
        OperatorPolicy::from_cli(&cli_overrides)
    })
}

/// Build the [`McpSandboxConfig`] for `loadbench mcp` (unlisted capabilities keep their
/// secure defaults, e.g. `allow_metrics_server: false`).
pub(crate) fn build_sandbox_config(
    args: &McpArgs,
    operator_policy: OperatorPolicy,
    env_allow: BTreeSet<String>,
) -> McpSandboxConfig {
    McpSandboxConfig {
        workspace_root: args.workspace_root.clone(),
        operator_policy,
        env_allow,
        allow_setup_teardown: args.allow_setup_teardown,
        allow_rhai: args.allow_rhai,
        allow_object_store: args.allow_object_store,
        allow_wasm: args.allow_wasm,
        allow_external_llm: args.allow_external_llm,
        ..Default::default()
    }
}

/// `--allow-external-llm` is only meaningful with an operator cost cap: refuse to start
/// (exit `3`) instead of serving a sandbox that would reject every external LLM spec.
pub(crate) fn check_external_llm_args(
    args: &McpArgs,
    operator_policy: &OperatorPolicy,
) -> Result<(), String> {
    if args.allow_external_llm && operator_policy.max_estimated_cost_usd.is_none() {
        return Err(
            "--allow-external-llm requires an LLM cost cap: pass --max-cost-usd <USD> or a \
             --policy file with max_estimated_cost_usd"
                .to_string(),
        );
    }
    Ok(())
}

/// Build [`HttpAuthConfig`] for `loadbench mcp --http`, trimming and filtering empty entries.
pub(crate) fn build_http_auth_config(
    args: &McpArgs,
    bind_addr: SocketAddr,
    require_mtls: bool,
    bearer_token: Option<String>,
) -> HttpAuthConfig {
    let mut allowed_hosts = HttpAuthConfig::default_loopback_hosts(bind_addr);
    for host in &args.allow_hosts {
        let trimmed = host.trim();
        if !trimmed.is_empty()
            && !allowed_hosts
                .iter()
                .any(|h| h.eq_ignore_ascii_case(trimmed))
        {
            allowed_hosts.push(trimmed.to_string());
        }
    }

    let mut allowed_origins = Vec::new();
    for origin in &args.allow_origins {
        let trimmed = origin.trim();
        if !trimmed.is_empty()
            && !allowed_origins
                .iter()
                .any(|o: &String| o.eq_ignore_ascii_case(trimmed))
        {
            allowed_origins.push(trimmed.to_string());
        }
    }

    HttpAuthConfig {
        bearer_token,
        require_mtls,
        allowed_hosts,
        allowed_origins,
    }
}

/// Execute `loadbench mcp`.
pub fn execute_mcp(args: &McpArgs) -> ExitCode {
    let operator_policy = match build_operator_policy(args) {
        Ok(p) => p,
        Err(err) => {
            eprintln!("error: {err}");
            return ExitCode::from(3);
        }
    };
    if let Err(err) = check_external_llm_args(args, &operator_policy) {
        eprintln!("error: {err}");
        return ExitCode::from(3);
    }

    let env_allow: BTreeSet<String> = args
        .env_allow
        .iter()
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
        .collect();

    let sandbox = match McpSandbox::new(build_sandbox_config(args, operator_policy, env_allow)) {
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

        let bearer_token = args
            .bearer_token
            .clone()
            .or_else(|| std::env::var("LOADBENCH_MCP_TOKEN").ok())
            .filter(|t| !t.trim().is_empty());

        let auth = build_http_auth_config(args, bind_addr, mtls.is_some(), bearer_token);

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

#[cfg(test)]
mod tests {
    use super::*;

    fn base_args() -> McpArgs {
        McpArgs {
            http: Some("127.0.0.1:8080".parse().unwrap()),
            bearer_token: Some("tok".to_string()),
            allow_hosts: vec![
                " mcp.internal:8080 ".to_string(),
                "   ".to_string(),
                "MCP.INTERNAL:8080".to_string(),
            ],
            allow_origins: vec![
                " https://console.example.com ".to_string(),
                "".to_string(),
                "https://CONSOLE.example.com".to_string(),
            ],
            tls_cert: None,
            tls_key: None,
            tls_client_ca: None,
            workspace_root: PathBuf::from("."),
            policy: None,
            env_allow: Vec::new(),
            allow_loopback: false,
            allow_private_cidrs: false,
            max_rps: None,
            max_in_flight: None,
            max_duration: None,
            allow_setup_teardown: false,
            allow_rhai: false,
            allow_object_store: false,
            allow_wasm: false,
            max_cost_nano_usd: None,
            allow_external_llm: false,
        }
    }

    #[test]
    fn allow_external_llm_flag_is_plumbed_and_requires_a_cost_cap() {
        use clap::Parser;

        #[derive(Parser)]
        struct Cli {
            #[command(flatten)]
            args: McpArgs,
        }

        let cli = Cli::try_parse_from(["mcp"]).unwrap();
        assert!(!cli.args.allow_external_llm);
        let policy = build_operator_policy(&cli.args).unwrap();
        assert!(check_external_llm_args(&cli.args, &policy).is_ok());
        let cfg = build_sandbox_config(&cli.args, policy, BTreeSet::new());
        assert!(!cfg.allow_external_llm);

        let cli = Cli::try_parse_from(["mcp", "--allow-external-llm"]).unwrap();
        assert!(cli.args.allow_external_llm);
        let policy = build_operator_policy(&cli.args).unwrap();
        let err = check_external_llm_args(&cli.args, &policy).unwrap_err();
        assert!(err.contains("--max-cost-usd"), "{err}");

        let cli =
            Cli::try_parse_from(["mcp", "--allow-external-llm", "--max-cost-usd", "2"]).unwrap();
        let policy = build_operator_policy(&cli.args).unwrap();
        assert!(check_external_llm_args(&cli.args, &policy).is_ok());
        assert_eq!(policy.max_estimated_cost_usd, Some(2_000_000_000));
        let cfg = build_sandbox_config(&cli.args, policy, BTreeSet::new());
        assert!(cfg.allow_external_llm);
        assert_eq!(
            cfg.operator_policy.max_estimated_cost_usd,
            Some(2_000_000_000)
        );
    }

    #[test]
    fn max_cost_usd_parses_to_exact_nano_usd_and_rejects_invalid_values() {
        use clap::Parser;

        #[derive(Parser)]
        struct Cli {
            #[command(flatten)]
            args: McpArgs,
        }

        let cli = Cli::try_parse_from(["mcp", "--max-cost-usd", "1.25"]).unwrap();
        assert_eq!(cli.args.max_cost_nano_usd, Some(1_250_000_000));
        let cli = Cli::try_parse_from(["mcp", "--max-cost-usd", "$0.000000001"]).unwrap();
        assert_eq!(cli.args.max_cost_nano_usd, Some(1));
        let cli = Cli::try_parse_from(["mcp"]).unwrap();
        assert_eq!(cli.args.max_cost_nano_usd, None);
        for bad in ["0", "-0.5", "NaN", "inf", "-inf", "abc", "1e-12"] {
            assert!(
                Cli::try_parse_from(["mcp", "--max-cost-usd", bad]).is_err(),
                "--max-cost-usd {bad} must be rejected"
            );
        }
    }

    #[test]
    fn max_cost_usd_feeds_operator_policy_and_sandbox_session_budget() {
        let mut args = base_args();
        args.max_cost_nano_usd = Some(2_000_000_000);
        let op_policy = build_operator_policy(&args).expect("operator policy");
        assert_eq!(op_policy.max_estimated_cost_usd, Some(2_000_000_000));

        // A `--policy` cap is min-intersected: the CLI can only lower it.
        let policy_path = std::env::temp_dir().join(format!(
            "loadbench_mcp_cost_policy_test_{}.yaml",
            std::process::id()
        ));
        std::fs::write(&policy_path, "max_estimated_cost_usd: 1.5\n").unwrap();
        let mut with_policy = base_args();
        with_policy.policy = Some(policy_path.clone());
        with_policy.max_cost_nano_usd = Some(3_000_000_000);
        assert_eq!(
            build_operator_policy(&with_policy)
                .unwrap()
                .max_estimated_cost_usd,
            Some(1_500_000_000)
        );
        with_policy.max_cost_nano_usd = Some(500_000_000);
        assert_eq!(
            build_operator_policy(&with_policy)
                .unwrap()
                .max_estimated_cost_usd,
            Some(500_000_000)
        );
        let _ = std::fs::remove_file(&policy_path);

        let cfg = build_sandbox_config(&args, op_policy, BTreeSet::new());
        assert!(!cfg.allow_metrics_server);
        assert_eq!(
            cfg.operator_policy.max_estimated_cost_usd,
            Some(2_000_000_000)
        );
        let sandbox = McpSandbox::new(cfg).expect("sandbox");
        let ledger = sandbox
            .session_cost_ledger()
            .expect("session-wide cost ledger");
        assert_eq!(ledger.cap(), Some(2_000_000_000));

        let no_cap = McpSandbox::new(build_sandbox_config(
            &base_args(),
            build_operator_policy(&base_args()).unwrap(),
            BTreeSet::new(),
        ))
        .unwrap();
        assert!(no_cap.session_cost_ledger().is_none());
    }

    #[test]
    fn http_allow_hosts_does_not_constrain_or_erase_operator_policy_allow_hosts() {
        // Without --policy, --allow-hosts must only configure HttpAuthConfig.allowed_hosts
        // and leave OperatorPolicy.allow_hosts as None.
        let args = base_args();
        let op_policy = build_operator_policy(&args).expect("operator policy without file");
        assert_eq!(op_policy.allow_hosts, None);

        let auth =
            build_http_auth_config(&args, args.http.unwrap(), false, args.bearer_token.clone());
        assert!(auth.allowed_hosts.iter().any(|h| h == "mcp.internal:8080"));
        assert!(!auth.allowed_hosts.iter().any(|h| h.trim().is_empty()));
        assert_eq!(
            auth.allowed_hosts
                .iter()
                .filter(|h| h.eq_ignore_ascii_case("mcp.internal:8080"))
                .count(),
            1
        );
        assert_eq!(
            auth.allowed_origins,
            vec!["https://console.example.com".to_string()]
        );

        // With --policy specifying allow_hosts, --allow-hosts must NOT intersect/erase it to Some([]).
        let policy_path = std::env::temp_dir().join(format!(
            "loadbench_mcp_policy_test_{}.yaml",
            std::process::id()
        ));
        std::fs::write(
            &policy_path,
            "allow_hosts:\n  - \"staging.example.com\"\nmax_rps: 100\n",
        )
        .unwrap();

        let mut args_with_policy = base_args();
        args_with_policy.policy = Some(policy_path.clone());
        let op_policy_with_file =
            build_operator_policy(&args_with_policy).expect("operator policy with file");
        assert_eq!(
            op_policy_with_file.allow_hosts,
            Some(vec!["staging.example.com".to_string()])
        );

        let _ = std::fs::remove_file(&policy_path);
    }
}

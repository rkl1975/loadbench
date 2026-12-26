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
        allow_insecure_http: false,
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

    let cli = Cli::try_parse_from(["mcp", "--allow-external-llm", "--max-cost-usd", "2"]).unwrap();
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

    let auth = build_http_auth_config(&args, args.http.unwrap(), false, args.bearer_token.clone());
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

#[test]
fn non_loopback_http_bind_requires_mtls_or_allow_insecure_http() {
    let make_cfg = |addr: &str, allow_insecure_http: bool| HttpServerConfig {
        bind_addr: addr.parse().unwrap(),
        auth: HttpAuthConfig {
            bearer_token: Some("synthetic-mcp-tok".to_string()),
            require_mtls: false,
            allowed_hosts: vec!["127.0.0.1".to_string()],
            allowed_origins: vec![],
        },
        mtls: None,
        allow_insecure_http,
    };
    for addr in ["0.0.0.0:8080", "[::]:8080", "[::ffff:10.0.0.1]:8080"] {
        assert!(
            make_cfg(addr, false).validate_transport().is_err(),
            "{addr} must be rejected without TLS or --allow-insecure-http"
        );
        assert!(
            make_cfg(addr, true).validate_transport().is_ok(),
            "{addr} allowed with explicit --allow-insecure-http"
        );
    }
    for addr in ["127.0.0.1:0", "[::1]:0", "[::ffff:127.0.0.1]:0"] {
        assert!(
            make_cfg(addr, false).validate_transport().is_ok(),
            "{addr} loopback plain HTTP allowed"
        );
    }
}

#[test]
fn mcp_args_redacts_bearer_token_in_debug() {
    let secret = "synthetic-mcp-debug-tok";
    let mut args = base_args();
    args.bearer_token = Some(secret.to_string());
    for out in [format!("{args:?}"), format!("{args:#?}")] {
        assert!(!out.contains(secret), "{out}");
        assert!(out.contains("<redacted>"), "{out}");
        assert!(out.contains("127.0.0.1:8080"), "{out}");
    }
}

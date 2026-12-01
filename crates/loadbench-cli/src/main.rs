mod commands;
#[cfg(feature = "tui")]
mod tui;
#[cfg(feature = "dashboard")]
mod ui;

use std::path::PathBuf;
use std::process::ExitCode;

use clap::{Parser, Subcommand};
#[cfg(feature = "cluster")]
use commands::certs::{CertsArgs, execute_certs};
#[cfg(feature = "cluster")]
use commands::cluster::{CoordinatorArgs, WorkerArgs, execute_coordinator, execute_worker};
#[cfg(feature = "object-store")]
use commands::index::{IndexArgs, execute_index};
use commands::init_graphql::InitNetworkArgs;
use commands::run::{RunArgs, execute_run, print_config_error};
use commands::schedule::{ScheduleArgs, execute_schedule};
use loadbench_core::config::{self, EnvOptions, ProcessEnv};
use loadbench_core::importers::curl;

#[derive(Parser)]
#[command(
    name = "loadbench",
    version,
    about = "Zero-compile Rust load testing engine (https://loadbench.dev)"
)]
struct Cli {
    #[command(subcommand)]
    command: Commands,
}

#[derive(Subcommand)]
enum Commands {
    /// Execute a loadbench.yaml scenario
    Run(RunArgs),
    /// Run a loadbench.yaml scenario on a cron schedule with SLO regression alerts
    Schedule(ScheduleArgs),
    /// Validate a loadbench.yaml scenario against the embedded v1 JSON Schema
    Validate {
        /// Path to loadbench.yaml
        #[arg(default_value = "loadbench.yaml")]
        spec: PathBuf,
        /// Allow unresolved ${ENV_VAR} placeholders without failing validation
        #[arg(long)]
        allow_unresolved_env: bool,
    },
    /// Compare a run JSON report against a baseline
    Diff {
        /// Baseline run JSON path
        #[arg(long, value_name = "PATH")]
        baseline: PathBuf,
        /// Current run JSON path
        current: PathBuf,
        /// Regression threshold expression (e.g. "baseline_diff{metric:http_req_duration,quantile:p95} < +15%")
        #[arg(short = 't', long = "threshold")]
        thresholds: Vec<String>,
        /// Minimum sample count required before evaluating regression thresholds
        #[arg(long, default_value_t = 100)]
        min_samples: u64,
        /// Output format (markdown, json, junit)
        #[arg(long, default_value = "markdown")]
        format: String,
    },
    /// Scaffold a loadbench.yaml from cURL, HAR, OpenAPI 3.x, Postman v2.1, GraphQL, .proto, Insomnia v4, or Bruno
    Init {
        /// Generate starter config from a cURL command
        #[arg(long, group = "init_source")]
        from_curl: Option<String>,
        /// Generate starter config from a HAR 1.2 archive file
        #[arg(long, value_name = "PATH", group = "init_source")]
        from_har: Option<PathBuf>,
        /// Generate starter config from an OpenAPI 3.0/3.1 YAML or JSON specification
        #[arg(long, value_name = "PATH", group = "init_source")]
        from_openapi: Option<PathBuf>,
        /// Generate starter config from a Postman v2.1 collection JSON file
        #[arg(long, value_name = "PATH", group = "init_source")]
        from_postman: Option<PathBuf>,
        /// Generate starter config from a GraphQL SDL file, introspection JSON, or endpoint URL
        #[arg(long, value_name = "PATH_OR_URL", group = "init_source")]
        from_graphql: Option<String>,
        /// Generate starter config from a .proto file or a directory of .proto files
        #[arg(long, value_name = "PATH", group = "init_source")]
        from_proto: Option<PathBuf>,
        /// Extra import root for --from-proto (repeatable), e.g. a buf module root
        #[arg(long = "proto-include", value_name = "DIR", requires = "from_proto")]
        proto_include: Vec<PathBuf>,
        /// Generate starter config from an Insomnia v4 export (JSON or YAML)
        #[arg(long, value_name = "PATH", group = "init_source")]
        from_insomnia: Option<PathBuf>,
        /// Generate starter config from a Bruno collection directory
        #[arg(long, value_name = "DIR", group = "init_source")]
        from_bruno: Option<PathBuf>,
        #[command(flatten)]
        network: Box<InitNetworkArgs>,
        /// Output file path (prints to stdout when omitted)
        #[arg(short, long)]
        output: Option<PathBuf>,
    },
    /// Render an offline single-file HTML report from a saved run JSON file
    Report {
        /// Run JSON path (e.g. results.json)
        input: PathBuf,
        /// Output HTML file path (prints to stdout when omitted)
        #[arg(short, long, value_name = "PATH")]
        output: Option<PathBuf>,
        /// Optional baseline run JSON path for diff overlays
        #[arg(long, value_name = "PATH")]
        baseline: Option<PathBuf>,
    },
    /// Generate a .idx sidecar index for a local or remote feeder dataset
    #[cfg(feature = "object-store")]
    Index(IndexArgs),
    /// Run the sandboxed MCP server (stdio or Streamable HTTP)
    #[cfg(feature = "mcp")]
    Mcp(commands::mcp::McpArgs),
    /// Generate CA, coordinator, and worker mTLS certificates
    #[cfg(feature = "cluster")]
    Certs(CertsArgs),
    /// Run a distributed cluster coordinator
    #[cfg(feature = "cluster")]
    Coordinator(CoordinatorArgs),
    /// Run a distributed cluster worker
    #[cfg(feature = "cluster")]
    Worker(WorkerArgs),
    /// Run the embedded web dashboard (SSE live view & historical trends)
    #[cfg(feature = "dashboard")]
    Ui(ui::UiArgs),
}

fn run_validate(path: &std::path::Path, allow_unresolved_env: bool) -> ExitCode {
    match config::validate_file_with_env(
        path,
        &ProcessEnv,
        EnvOptions {
            allow_unresolved_env,
        },
    ) {
        Ok(validated) => {
            #[cfg(feature = "scripting")]
            if let Some(spec) = &validated.spec {
                let redactor = loadbench_core::safety::Redactor::new();
                redactor.add_env_secrets(std::env::vars());
                if let Err(err) = loadbench_core::engine::validate_spec_rhai_hooks(spec, &redactor)
                {
                    match err {
                        loadbench_core::engine::RunnerError::Config(cfg_err) => {
                            print_config_error(path, &cfg_err);
                        }
                        other => {
                            eprintln!("error: {}", redactor.scrub_str(&other.to_string()));
                        }
                    }
                    return ExitCode::from(3);
                }
            }
            #[cfg(not(feature = "scripting"))]
            let _ = &validated;
            println!("valid: {}", path.display());
            ExitCode::SUCCESS
        }
        Err(err) => {
            print_config_error(path, &err);
            ExitCode::from(3)
        }
    }
}

fn run_init_from_curl(from_curl: Option<&str>, output: Option<&std::path::Path>) -> ExitCode {
    let Some(cmd) = from_curl else {
        eprintln!(
            "error: specify --from-curl <COMMAND> or --from-har <PATH> (e.g. loadbench init --from-curl 'curl https://example.com')"
        );
        return ExitCode::from(3);
    };

    let result = match curl::import_curl(cmd) {
        Ok(res) => res,
        Err(err) => {
            eprintln!("error: {err}");
            return ExitCode::from(3);
        }
    };

    commands::init_har::finalize_imported_yaml(&result.yaml, &result.required_env_vars, output)
}

fn main() -> ExitCode {
    loadbench_core::transport::install_rustls_ring_provider();
    let _ = (loadbench_core::CRATE_NAME, loadbench_report::CRATE_NAME);
    let cli = Cli::parse();
    match cli.command {
        Commands::Run(args) => execute_run(&args),
        Commands::Schedule(args) => execute_schedule(&args),
        Commands::Validate {
            spec,
            allow_unresolved_env,
        } => run_validate(&spec, allow_unresolved_env),
        Commands::Diff {
            baseline,
            current,
            thresholds,
            min_samples,
            format,
        } => commands::diff::run_diff(&baseline, &current, thresholds, min_samples, &format),
        Commands::Init {
            from_curl,
            from_har,
            from_openapi,
            from_postman,
            from_graphql,
            from_proto,
            proto_include,
            from_insomnia,
            from_bruno,
            network,
            output,
        } => match (from_har, from_openapi, from_postman) {
            _ if from_graphql.is_some() => commands::init_graphql::run_init_from_graphql(
                from_graphql.as_deref().unwrap_or_default(),
                &network,
                output.as_deref(),
            ),
            _ if from_proto.is_some() && !network.has_policy_flags() => {
                commands::init_proto::run_init_from_proto(
                    &from_proto.unwrap_or_default(),
                    &proto_include,
                    &network,
                    output.as_deref(),
                )
            }
            _ if network.is_set() => {
                eprintln!(
                    "error: network flags are only valid with --from-graphql (--header also with --from-proto)"
                );
                ExitCode::from(3)
            }
            _ if from_insomnia.is_some() => commands::init_collection::run_init_from_insomnia(
                &from_insomnia.unwrap_or_default(),
                output.as_deref(),
            ),
            _ if from_bruno.is_some() => commands::init_collection::run_init_from_bruno(
                &from_bruno.unwrap_or_default(),
                output.as_deref(),
            ),
            (Some(har_path), _, _) => {
                commands::init_har::run_init_from_har(&har_path, output.as_deref())
            }
            (_, Some(openapi_path), _) => {
                commands::init_openapi::run_init_from_openapi(&openapi_path, output.as_deref())
            }
            (_, _, Some(postman_path)) => {
                commands::init_postman::run_init_from_postman(&postman_path, output.as_deref())
            }
            (None, None, None) => run_init_from_curl(from_curl.as_deref(), output.as_deref()),
        },
        Commands::Report {
            input,
            output,
            baseline,
        } => commands::report::run_report(&input, output.as_deref(), baseline.as_deref()),
        #[cfg(feature = "object-store")]
        Commands::Index(args) => execute_index(&args),
        #[cfg(feature = "mcp")]
        Commands::Mcp(args) => commands::mcp::execute_mcp(&args),
        #[cfg(feature = "cluster")]
        Commands::Certs(args) => execute_certs(&args),
        #[cfg(feature = "cluster")]
        Commands::Coordinator(args) => execute_coordinator(&args),
        #[cfg(feature = "cluster")]
        Commands::Worker(args) => execute_worker(&args),
        #[cfg(feature = "dashboard")]
        Commands::Ui(args) => ui::execute_ui(&args),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Write;

    #[test]
    fn cli_validate_returns_0_for_valid_and_3_for_invalid() {
        let dir = std::env::temp_dir();
        let valid_path = dir.join("loadbench_test_valid.yaml");
        let invalid_path = dir.join("loadbench_test_invalid.yaml");

        let mut f1 = std::fs::File::create(&valid_path).unwrap();
        writeln!(
            f1,
            "version: \"1\"\nkind: \"http\"\ntarget: \"https://staging.example.com\"\nphases:\n  - name: \"p1\"\n    executor: \"constant-arrival-rate\"\n    rate: 10\n    duration: \"10s\"\nscenarios:\n  - name: \"s1\"\n    steps:\n      - get: \"/\""
        )
        .unwrap();

        let mut f2 = std::fs::File::create(&invalid_path).unwrap();
        writeln!(f2, "version: \"1\"\nkind: \"http\"").unwrap();

        assert_eq!(run_validate(&valid_path, false), ExitCode::SUCCESS);
        assert_eq!(run_validate(&invalid_path, false), ExitCode::from(3));

        let env_path = dir.join("loadbench_test_env.yaml");
        let mut f3 = std::fs::File::create(&env_path).unwrap();
        writeln!(
            f3,
            "version: \"1\"\nkind: \"http\"\ntarget: \"https://staging.example.com\"\nphases:\n  - name: \"p1\"\n    executor: \"constant-arrival-rate\"\n    rate: \"${{UNSET_TEST_RPS_9999}}\"\n    duration: \"10s\"\nscenarios:\n  - name: \"s1\"\n    steps:\n      - get: \"/\""
        )
        .unwrap();

        assert_eq!(run_validate(&env_path, false), ExitCode::from(3));
        assert_eq!(run_validate(&env_path, true), ExitCode::SUCCESS);

        let _ = std::fs::remove_file(valid_path);
        let _ = std::fs::remove_file(invalid_path);
        let _ = std::fs::remove_file(env_path);
    }

    #[test]
    fn cli_init_from_curl_writes_valid_schema_file() {
        let dir = std::env::temp_dir();
        let out_path = dir.join("loadbench_test_from_curl.yaml");
        let cmd = r#"curl -H "Authorization: Bearer tok_123" -H "Cookie: sid=abc" "https://api.example.com/v1/items?api_key=xyz""#;

        assert_eq!(
            run_init_from_curl(Some(cmd), Some(&out_path)),
            ExitCode::SUCCESS
        );
        let content = std::fs::read_to_string(&out_path).unwrap();
        assert!(content.contains("${AUTH_TOKEN}"));
        assert!(content.contains("${COOKIE}"));
        assert!(content.contains("${API_KEY}"));
        assert!(!content.contains("tok_123"));
        assert!(!content.contains("sid=abc"));
        assert!(!content.contains("xyz"));
        assert_eq!(run_validate(&out_path, true), ExitCode::SUCCESS);

        assert_eq!(run_init_from_curl(None, None), ExitCode::from(3));
        assert_eq!(run_init_from_curl(Some("curl"), None), ExitCode::from(3));

        let _ = std::fs::remove_file(out_path);
    }

    #[cfg(feature = "cluster")]
    #[test]
    fn cli_worker_plaintext_token_exits_3() {
        let args = WorkerArgs {
            connect: "http://127.0.0.1:50051".to_string(),
            ca: None,
            cert: None,
            key: None,
            token: Some("secret".to_string()),
            ca_pin: None,
            worker_id: Some("w1".to_string()),
            allow_insecure_http: false,
            policy: None,
            max_rps: None,
            max_in_flight: None,
            allow_hosts: None,
            allow_loopback: false,
            allow_private_cidrs: false,
            tls_ca: None,
        };
        assert_eq!(execute_worker(&args), ExitCode::from(3));
    }

    #[test]
    fn cli_validate_gates_optional_features_and_validates_semantics() {
        let dir = std::env::temp_dir();
        let pid = std::process::id();

        let grpc_path = dir.join(format!("loadbench_val_grpc_{pid}.yaml"));
        std::fs::write(
            &grpc_path,
            "version: \"1\"\nkind: \"grpc\"\ntarget: \"https://grpc.example.com:443\"\ngrpc:\n  reflection: true\nphases:\n  - name: \"p\"\n    executor: \"constant-vus\"\n    vus: 1\n    duration: \"5s\"\nscenarios:\n  - name: \"s\"\n    steps:\n      - grpc:\n          method: \"orders.v1.OrderService/Create\"\n        checks:\n          - grpc_status: 0\n",
        )
        .unwrap();

        let ws_path = dir.join(format!("loadbench_val_ws_{pid}.yaml"));
        std::fs::write(
            &ws_path,
            "version: \"1\"\nkind: \"ws\"\ntarget: \"wss://ws.example.com\"\nphases:\n  - name: \"p\"\n    executor: \"constant-vus\"\n    vus: 1\n    duration: \"5s\"\nscenarios:\n  - name: \"s\"\n    steps:\n      - ws:\n          send_text: \"hello\"\n          ping_interval: \"10s\"\n",
        )
        .unwrap();

        let sse_path = dir.join(format!("loadbench_val_sse_{pid}.yaml"));
        std::fs::write(
            &sse_path,
            "version: \"1\"\nkind: \"sse\"\ntarget: \"https://sse.example.com\"\nphases:\n  - name: \"p\"\n    executor: \"constant-vus\"\n    vus: 1\n    duration: \"5s\"\nscenarios:\n  - name: \"s\"\n    steps:\n      - sse:\n          path: \"/events\"\n        checks:\n          - status: 200\n          - min_events: 1\n",
        )
        .unwrap();

        let h3_path = dir.join(format!("loadbench_val_h3_{pid}.yaml"));
        std::fs::write(
            &h3_path,
            "version: \"1\"\nkind: \"http3\"\ntarget: \"https://quic.example.com\"\nphases:\n  - name: \"p\"\n    executor: \"constant-vus\"\n    vus: 1\n    duration: \"5s\"\nscenarios:\n  - name: \"s\"\n    steps:\n      - get: \"/healthz\"\n",
        )
        .unwrap();

        let tel_path = dir.join(format!("loadbench_val_tel_{pid}.yaml"));
        std::fs::write(
            &tel_path,
            "version: \"1\"\nkind: \"http\"\ntarget: \"https://api.example.com\"\ntelemetry:\n  metrics_server:\n    bind: \"127.0.0.1:9090\"\nphases:\n  - name: \"p\"\n    executor: \"constant-vus\"\n    vus: 1\n    duration: \"5s\"\nscenarios:\n  - name: \"s\"\n    steps:\n      - get: \"/healthz\"\n",
        )
        .unwrap();

        let hooks_path = dir.join(format!("loadbench_val_hooks_{pid}.yaml"));
        std::fs::write(
            &hooks_path,
            "version: \"1\"\nkind: \"http\"\ntarget: \"https://api.example.com\"\nhooks:\n  before_request: \"fn before_request(req) {}\"\nphases:\n  - name: \"p\"\n    executor: \"constant-vus\"\n    vus: 1\n    duration: \"5s\"\nscenarios:\n  - name: \"s\"\n    steps:\n      - get: \"/healthz\"\n",
        )
        .unwrap();

        let expected_protocols = if cfg!(feature = "protocols") {
            ExitCode::SUCCESS
        } else {
            ExitCode::from(3)
        };
        assert_eq!(run_validate(&grpc_path, false), expected_protocols);
        assert_eq!(run_validate(&ws_path, false), expected_protocols);
        assert_eq!(run_validate(&sse_path, false), expected_protocols);

        let expected_h3 = if cfg!(feature = "http3") {
            ExitCode::SUCCESS
        } else {
            ExitCode::from(3)
        };
        assert_eq!(run_validate(&h3_path, false), expected_h3);

        let expected_tel = if cfg!(feature = "telemetry") {
            ExitCode::SUCCESS
        } else {
            ExitCode::from(3)
        };
        assert_eq!(run_validate(&tel_path, false), expected_tel);

        let expected_hooks = if cfg!(feature = "scripting") {
            ExitCode::SUCCESS
        } else {
            ExitCode::from(3)
        };
        assert_eq!(run_validate(&hooks_path, false), expected_hooks);

        // Semantically invalid ws spec (wrong target scheme) always exits 3 regardless of feature flags.
        let bad_ws_path = dir.join(format!("loadbench_val_bad_ws_{pid}.yaml"));
        std::fs::write(
            &bad_ws_path,
            "version: \"1\"\nkind: \"ws\"\ntarget: \"https://not-ws.example.com\"\nphases:\n  - name: \"p\"\n    executor: \"constant-vus\"\n    vus: 1\n    duration: \"5s\"\nscenarios:\n  - name: \"s\"\n    steps:\n      - ws:\n          send_text: \"hello\"\n",
        )
        .unwrap();
        assert_eq!(run_validate(&bad_ws_path, false), ExitCode::from(3));

        for p in [
            grpc_path,
            ws_path,
            sse_path,
            h3_path,
            tel_path,
            hooks_path,
            bad_ws_path,
        ] {
            let _ = std::fs::remove_file(p);
        }
    }

    #[test]
    fn cli_validate_allow_unresolved_env_enforces_feature_gates_and_duration_placeholders() {
        let dir = std::env::temp_dir();
        let pid = std::process::id();

        let grpc_env_path = dir.join(format!("loadbench_val_env_grpc_{pid}.yaml"));
        std::fs::write(
            &grpc_env_path,
            "version: \"1\"\nkind: \"grpc\"\ntarget: \"https://grpc.example.com:443\"\ngrpc:\n  reflection: true\nphases:\n  - name: \"p\"\n    executor: \"constant-arrival-rate\"\n    rate: \"${UNSET_RATE}\"\n    duration: \"5s\"\nscenarios:\n  - name: \"s\"\n    steps:\n      - grpc:\n          method: \"orders.v1.OrderService/Create\"\n",
        )
        .unwrap();

        let h3_env_path = dir.join(format!("loadbench_val_env_h3_{pid}.yaml"));
        std::fs::write(
            &h3_env_path,
            "version: \"1\"\nkind: \"http3\"\ntarget: \"https://quic.example.com\"\nphases:\n  - name: \"p\"\n    executor: \"constant-vus\"\n    vus: \"${UNSET_VUS}\"\n    duration: \"5s\"\nscenarios:\n  - name: \"s\"\n    steps:\n      - get: \"/healthz\"\n",
        )
        .unwrap();

        let tel_env_path = dir.join(format!("loadbench_val_env_tel_{pid}.yaml"));
        std::fs::write(
            &tel_env_path,
            "version: \"1\"\nkind: \"http\"\ntarget: \"https://api.example.com\"\ntelemetry:\n  otlp:\n    endpoint: \"https://otel.example.com/v1/metrics\"\nphases:\n  - name: \"p\"\n    executor: \"constant-arrival-rate\"\n    rate: \"${UNSET_RATE}\"\n    duration: \"5s\"\nscenarios:\n  - name: \"s\"\n    steps:\n      - get: \"/healthz\"\n",
        )
        .unwrap();

        let hooks_env_path = dir.join(format!("loadbench_val_env_hooks_{pid}.yaml"));
        std::fs::write(
            &hooks_env_path,
            "version: \"1\"\nkind: \"http\"\ntarget: \"https://api.example.com\"\nhooks:\n  max_operations: \"${UNSET_MAX_OPS}\"\nphases:\n  - name: \"p\"\n    executor: \"constant-arrival-rate\"\n    rate: \"${UNSET_RATE}\"\n    duration: \"5s\"\nscenarios:\n  - name: \"s\"\n    steps:\n      - get: \"/healthz\"\n",
        )
        .unwrap();

        let duration_env_path = dir.join(format!("loadbench_val_env_dur_{pid}.yaml"));
        std::fs::write(
            &duration_env_path,
            "version: \"1\"\nkind: \"http\"\ntarget: \"https://api.example.com\"\ntimeouts:\n  connect: \"${CONNECT_TIMEOUT}\"\nsafety:\n  abort_on:\n    error_rate: 0.1\n    window: \"${ABORT_WIN}\"\nauth:\n  refresh_interval: \"${REFRESH}\"\n  step:\n    post: \"/auth\"\nphases:\n  - name: \"p\"\n    executor: \"constant-vus\"\n    vus: 1\n    duration: \"${PHASE_DUR}\"\nscenarios:\n  - name: \"s\"\n    steps:\n      - get: \"/healthz\"\n",
        )
        .unwrap();

        let bad_sem_env_path = dir.join(format!("loadbench_val_env_bad_sem_{pid}.yaml"));
        std::fs::write(
            &bad_sem_env_path,
            "version: \"1\"\nkind: \"http\"\ntarget: \"https://api.example.com\"\nphases:\n  - name: \"p\"\n    executor: \"constant-arrival-rate\"\n    rate: \"${UNSET_RATE}\"\n    duration: \"0s\"\nscenarios:\n  - name: \"s\"\n    steps:\n      - get: \"/healthz\"\n",
        )
        .unwrap();

        let expected_protocols = if cfg!(feature = "protocols") {
            ExitCode::SUCCESS
        } else {
            ExitCode::from(3)
        };
        assert_eq!(run_validate(&grpc_env_path, true), expected_protocols);

        let expected_h3 = if cfg!(feature = "http3") {
            ExitCode::SUCCESS
        } else {
            ExitCode::from(3)
        };
        assert_eq!(run_validate(&h3_env_path, true), expected_h3);

        let expected_tel = if cfg!(feature = "telemetry") {
            ExitCode::SUCCESS
        } else {
            ExitCode::from(3)
        };
        assert_eq!(run_validate(&tel_env_path, true), expected_tel);

        let expected_hooks = if cfg!(feature = "scripting") {
            ExitCode::SUCCESS
        } else {
            ExitCode::from(3)
        };
        assert_eq!(run_validate(&hooks_env_path, true), expected_hooks);

        assert_eq!(run_validate(&duration_env_path, true), ExitCode::SUCCESS);
        assert_eq!(run_validate(&bad_sem_env_path, true), ExitCode::from(3));

        for p in [
            grpc_env_path,
            h3_env_path,
            tel_env_path,
            hooks_env_path,
            duration_env_path,
            bad_sem_env_path,
        ] {
            let _ = std::fs::remove_file(p);
        }
    }
}

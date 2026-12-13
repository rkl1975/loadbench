mod commands;
mod exit_codes;
#[cfg(test)]
pub(crate) mod test_support;
#[cfg(test)]
pub(crate) use test_support::TestTempDir;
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
use commands::init::{InitArgs, execute_init};
use commands::run::{RunArgs, execute_run};
use commands::schedule::{ScheduleArgs, execute_schedule};
use commands::validate::{ValidateArgs, execute_validate};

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
    Validate(ValidateArgs),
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
    /// Statistically compare repeat runs against a baseline window (exit 1 on significant regression)
    Compare(commands::compare::CompareArgs),
    /// Discover maximum sustainable RPS and the latency knee with adaptive probes
    FindLimit(commands::find_limit::FindLimitArgs),
    /// Replay recorded HAR / NDJSON / OTLP traffic with original inter-arrival timing
    Replay(commands::replay::ReplayArgs),
    /// Scaffold a loadbench.yaml from cURL, HAR, OpenAPI 3.x, Postman v2.1, GraphQL, .proto, Insomnia v4, or Bruno
    Init(Box<InitArgs>),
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
    Coordinator(Box<CoordinatorArgs>),
    /// Run a distributed cluster worker
    #[cfg(feature = "cluster")]
    Worker(WorkerArgs),
    /// Run the embedded web dashboard (SSE live view & historical trends)
    #[cfg(feature = "dashboard")]
    Ui(ui::UiArgs),
}

/// Print a clap parse result and map it to loadbench's exit-code contract: `--help` /
/// `--version` exit `0`; every invalid CLI argument (unknown flag, bad `--max-cost-usd` value,
/// missing subcommand, ...) exits `3` ("configuration / input error"), never clap's default `2`,
/// which the frozen v1 contract reserves for a circuit-breaker (`abort_on`) abort, the
/// `--max-cost-usd` cost cap, or cluster `--on-worker-drop abort` (see `exit_codes`).
fn clap_error_exit(err: &clap::Error) -> ExitCode {
    let _ = err.print();
    if err.use_stderr() {
        ExitCode::from(3)
    } else {
        ExitCode::SUCCESS
    }
}

fn main() -> ExitCode {
    loadbench_core::transport::install_rustls_ring_provider();
    let _ = (loadbench_core::CRATE_NAME, loadbench_report::CRATE_NAME);
    let cli = match Cli::try_parse() {
        Ok(cli) => cli,
        Err(err) => return clap_error_exit(&err),
    };
    match cli.command {
        Commands::Run(args) => execute_run(&args),
        Commands::Schedule(args) => execute_schedule(&args),
        Commands::Validate(args) => execute_validate(&args),
        Commands::Diff {
            baseline,
            current,
            thresholds,
            min_samples,
            format,
        } => commands::diff::run_diff(&baseline, &current, thresholds, min_samples, &format),
        Commands::Compare(args) => commands::compare::execute_compare(&args),
        Commands::FindLimit(args) => commands::find_limit::execute_find_limit(&args),
        Commands::Replay(args) => commands::replay::execute_replay(&args),
        Commands::Init(args) => execute_init(&args),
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
    #[cfg(feature = "cluster")]
    use super::*;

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
            max_runs: None,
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
}

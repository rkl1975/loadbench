//! CLI arguments and bind validation for `loadbench run`.

use std::path::PathBuf;

use clap::Args;
use loadbench_core::config::Spec;
use loadbench_core::safety::canonicalize_ip;

/// Arguments for `loadbench run`.
#[derive(Debug, Clone, Args)]
pub struct RunArgs {
    /// Path to loadbench.yaml
    #[arg(default_value = "loadbench.yaml")]
    pub spec: PathBuf,
    /// Validate spec, feeders, and templates without sending any traffic to the target
    #[arg(long)]
    pub dry_run: bool,
    /// Run 1 VU for 1 iteration and print the redacted request/response trace
    #[arg(long)]
    pub smoke: bool,
    /// Optional read-only operator safety policy YAML path
    #[arg(long)]
    pub policy: Option<PathBuf>,
    /// Allow loopback targets (127.0.0.0/8, ::1)
    #[arg(long)]
    pub allow_loopback: bool,
    /// Allow private RFC1918 / ULA / CGNAT CIDRs
    #[arg(long)]
    pub allow_private_cidrs: bool,
    /// Override allowed target hosts (comma-separated)
    #[arg(long, value_delimiter = ',')]
    pub allow_hosts: Option<Vec<String>>,
    /// Operator max_rps ceiling override
    #[arg(long)]
    pub max_rps: Option<u64>,
    /// Operator max_in_flight ceiling override
    #[arg(long)]
    pub max_in_flight: Option<u64>,
    /// LLM spend cap in USD (e.g. `5` or `0.25`), enforced as exact nano-USD; the run stops
    /// gracefully with exit 2 when reached. Can only lower `--policy` / spec caps
    #[arg(long = "max-cost-usd", value_name = "USD", value_parser = loadbench_core::safety::parse_max_cost_usd)]
    pub max_cost_nano_usd: Option<u64>,
    /// Optional path to write the JSON run summary
    #[arg(long, visible_alias = "output")]
    pub output_json: Option<PathBuf>,
    /// Optional baseline run JSON path for inline regression diffing
    #[arg(long, value_name = "PATH")]
    pub baseline: Option<PathBuf>,
    /// Minimum sample count required before evaluating baseline regression thresholds
    #[arg(long, default_value_t = 100)]
    pub min_samples: u64,
    /// Output format for --baseline diff (markdown, json, junit)
    #[arg(long, default_value = "markdown")]
    pub diff_format: String,
    /// Enable live TUI (automatically disabled when stdout/stderr is non-TTY)
    #[arg(long)]
    pub tui: bool,
    /// Disable live TUI even when attached to a TTY
    #[arg(long, conflicts_with = "tui")]
    pub no_tui: bool,
    /// Optional PEM-encoded CA certificate bundle to trust for HTTPS/gRPC/WS/SSE/HTTP3 targets
    #[arg(long, value_name = "PATH")]
    pub tls_ca: Option<PathBuf>,
    /// Allow telemetry.metrics_server.bind on non-loopback addresses
    #[arg(long)]
    pub allow_non_loopback_metrics: bool,
    /// Run the scenario N times back to back and record every run in `repeat_runs`
    #[arg(long, default_value_t = 1, value_parser = clap::value_parser!(u32).range(1..=1000))]
    pub repeat: u32,
    /// Pause between repeats (e.g. "5s", "500ms")
    #[arg(long, value_name = "DURATION", default_value = "0s")]
    pub cooldown: String,
    /// Persist the run report into this run-history directory
    #[arg(long, value_name = "DIR")]
    pub runs_dir: Option<PathBuf>,
    /// Tag the persisted run (repeatable or comma-separated; requires --runs-dir)
    #[arg(
        long = "tag",
        value_delimiter = ',',
        value_name = "TAG",
        requires = "runs_dir"
    )]
    pub tags: Vec<String>,
}

pub(crate) fn validate_metrics_server_bind(
    spec: &Spec,
    allow_non_loopback: bool,
) -> Result<(), String> {
    let Some(tel) = &spec.telemetry else {
        return Ok(());
    };
    let Some(ms) = &tel.metrics_server else {
        return Ok(());
    };
    let addr: std::net::SocketAddr = ms.bind.parse().map_err(|err| {
        format!(
            "invalid SocketAddr '{}' for telemetry.metrics_server.bind: {err}",
            ms.bind
        )
    })?;
    if !allow_non_loopback && !canonicalize_ip(addr.ip()).is_loopback() {
        return Err(format!(
            "telemetry.metrics_server.bind '{}' is non-loopback; pass --allow-non-loopback-metrics to permit non-loopback binding",
            ms.bind
        ));
    }
    Ok(())
}

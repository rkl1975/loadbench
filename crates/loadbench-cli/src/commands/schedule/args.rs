//! CLI argument definition for `loadbench schedule`.

use std::path::PathBuf;

use clap::Args;

/// Arguments for `loadbench schedule`.
#[derive(Debug, Clone, Args)]
pub struct ScheduleArgs {
    /// Path to loadbench.yaml
    #[arg(default_value = "loadbench.yaml")]
    pub spec: PathBuf,
    /// 5-field UTC cron expression ("minute hour dom month dow")
    #[arg(long)]
    pub cron: Option<String>,
    /// Webhook URL for SLO regression alerts (SSRF-pinned)
    #[arg(long)]
    pub webhook: Option<String>,
    /// Alert payload format (generic, slack, pagerduty)
    #[arg(long, default_value = "generic")]
    pub alert_format: String,
    /// Optional baseline run JSON path for inline regression diffing
    #[arg(long, value_name = "PATH")]
    pub baseline: Option<PathBuf>,
    /// Run a single scheduled iteration immediately and exit
    #[arg(long)]
    pub once: bool,
    /// Optional read-only operator safety policy YAML path
    #[arg(long)]
    pub policy: Option<PathBuf>,
    /// Allow loopback targets and webhooks (127.0.0.0/8, ::1)
    #[arg(long)]
    pub allow_loopback: bool,
    /// Allow private RFC1918 / ULA / CGNAT CIDRs
    #[arg(long)]
    pub allow_private_cidrs: bool,
    /// Override allowed target hosts (comma-separated)
    #[arg(long, value_delimiter = ',')]
    pub allow_hosts: Option<Vec<String>>,
    /// LLM spend cap in USD per scheduled run (e.g. `5` or `0.25`), enforced as exact nano-USD;
    /// a run stops gracefully (exit 2) when reached. Can only lower `--policy` / spec caps
    #[arg(long = "max-cost-usd", value_name = "USD", value_parser = loadbench_core::safety::parse_max_cost_usd)]
    pub max_cost_nano_usd: Option<u64>,
    /// Minimum sample count required before evaluating baseline regression thresholds
    #[arg(long, default_value_t = 100)]
    pub min_samples: u64,
    /// Optional PEM-encoded CA certificate bundle to trust for HTTPS/gRPC/WS/SSE/HTTP3 targets
    #[arg(long, value_name = "PATH")]
    pub tls_ca: Option<PathBuf>,
    /// Allow telemetry.metrics_server.bind on non-loopback addresses
    #[arg(long)]
    pub allow_non_loopback_metrics: bool,
}

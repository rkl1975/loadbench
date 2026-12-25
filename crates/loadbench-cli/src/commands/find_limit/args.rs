//! CLI argument definitions and search configuration parsing for `loadbench find-limit`.

use std::path::PathBuf;
use std::time::Duration;

use clap::Args;
use loadbench_core::config::parse_duration;
use loadbench_core::engine::find_limit::{FindLimitConfig, GeneratorHealthGate};

/// Arguments for `loadbench find-limit`.
#[derive(Debug, Clone, Args)]
pub struct FindLimitArgs {
    /// Path to loadbench.yaml (its phases are replaced by fixed-rate probes)
    #[arg(default_value = "loadbench.yaml")]
    pub spec: PathBuf,
    /// First probe arrival rate (iterations/s)
    #[arg(long, default_value_t = 10)]
    pub start_rate: u64,
    /// Search ceiling (iterations/s); also clamped to the operator max_rps
    #[arg(long, default_value_t = 1_000)]
    pub max_rate: u64,
    /// Measured duration of each probe (e.g. 10s, 500ms)
    #[arg(long, default_value = "10s")]
    pub step_duration: String,
    /// Unmeasured warm-up at the probe rate before each measured step
    #[arg(long, default_value = "2s")]
    pub warmup: String,
    /// Pause between consecutive probes
    #[arg(long, default_value = "2s")]
    pub cooldown: String,
    /// Relative convergence width: stop bisecting when hi - lo <= precision x lo
    #[arg(long, default_value_t = 0.05)]
    pub precision: f64,
    /// Maximum number of probes
    #[arg(long, default_value_t = 20)]
    pub max_probes: usize,
    /// Wall-clock budget for the whole search (also capped by the operator max_duration)
    #[arg(long, default_value = "10m")]
    pub max_total_duration: String,
    /// Generator-health gate: maximum dropped-iteration percentage per probe (ADR default 1%)
    #[arg(long, default_value_t = 1.0)]
    pub max_dropped_pct: f64,
    /// Generator-health gate: maximum p99 dispatch lag in ms per probe (ADR default 50 ms)
    #[arg(long, default_value_t = 50.0)]
    pub max_dispatch_lag_ms: f64,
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
    /// Operator max_rps ceiling override (every probe is clamped to it)
    #[arg(long)]
    pub max_rps: Option<u64>,
    /// Operator max_in_flight ceiling override
    #[arg(long)]
    pub max_in_flight: Option<u64>,
    /// LLM spend cap in USD (e.g. `5` or `0.25`), enforced as exact nano-USD across all probes; the search stops
    /// gracefully with exit 2 when reached. Can only lower `--policy` / spec caps
    #[arg(long = "max-cost-usd", value_name = "USD", value_parser = loadbench_core::safety::parse_max_cost_usd)]
    pub max_cost_nano_usd: Option<u64>,
    /// Optional PEM-encoded CA certificate bundle to trust for TLS targets
    #[arg(long, value_name = "PATH")]
    pub tls_ca: Option<PathBuf>,
    /// Allow telemetry.metrics_server.bind on non-loopback addresses
    #[arg(long)]
    pub allow_non_loopback_metrics: bool,
    /// Write the JSON RunReport (with `capacity`) to this path
    #[arg(long, visible_alias = "output-json", value_name = "PATH")]
    pub output: Option<PathBuf>,
    /// Persist the report into this run-history directory
    #[arg(long, value_name = "DIR")]
    pub runs_dir: Option<PathBuf>,
    /// Tag(s) for the persisted run (requires --runs-dir; repeatable or comma-separated)
    #[arg(long, value_delimiter = ',', requires = "runs_dir")]
    pub tag: Vec<String>,
}

fn parse_flag_duration(raw: &str, flag: &str) -> Result<Duration, String> {
    parse_duration(raw.trim(), flag).map_err(|e| format!("invalid {flag} '{raw}': {e}"))
}

/// Build the search configuration from CLI flags (policy ceilings are applied later).
pub(super) fn search_config(args: &FindLimitArgs) -> Result<FindLimitConfig, String> {
    if !(args.max_dropped_pct.is_finite() && (0.0..=100.0).contains(&args.max_dropped_pct)) {
        return Err("--max-dropped-pct must be within 0..=100".into());
    }
    Ok(FindLimitConfig {
        start_rate: args.start_rate,
        max_rate: args.max_rate,
        policy_max_rps: None,
        step_duration: parse_flag_duration(&args.step_duration, "--step-duration")?,
        warmup: parse_flag_duration(&args.warmup, "--warmup")?,
        cooldown: parse_flag_duration(&args.cooldown, "--cooldown")?,
        precision: args.precision,
        max_probes: args.max_probes,
        max_total_duration: parse_flag_duration(&args.max_total_duration, "--max-total-duration")?,
        policy_max_duration: None,
        health: GeneratorHealthGate {
            max_dropped_ratio: args.max_dropped_pct / 100.0,
            max_dispatch_lag_p99_ms: args.max_dispatch_lag_ms,
        },
        ..FindLimitConfig::default()
    })
}

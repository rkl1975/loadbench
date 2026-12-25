//! CLI arguments and spec/flag resolution for `loadbench replay`.

use std::path::PathBuf;

use clap::Args;
use loadbench_core::config::{
    self, EnvOptions, ProcessEnv, ReplayConfig, ReplayFormat, SafetyConfig, SpecKind, Timeouts,
};

use crate::commands::common::print_config_error;

/// Arguments for `loadbench replay`.
#[derive(Debug, Clone, Args)]
pub struct ReplayArgs {
    /// Recorded trace to replay (HAR 1.2, NDJSON access log, or OTLP JSON); omit with --spec
    #[arg(value_name = "LOG", conflicts_with = "spec")]
    pub log: Option<PathBuf>,
    /// Spec file with `kind: replay` and a `replay:` block (alternative to `<LOG>` + flags)
    #[arg(long, value_name = "PATH")]
    pub spec: Option<PathBuf>,
    /// Trace format: auto (default), har, ndjson, otlp
    #[arg(long, value_name = "FORMAT")]
    pub format: Option<String>,
    /// Base URL every recorded URL is rebased onto (path and query are kept)
    #[arg(long, value_name = "BASE_URL")]
    pub target: Option<String>,
    /// Time-scale factor for recorded inter-arrival gaps (default 1.0; 2.0 replays twice as fast)
    #[arg(long, value_name = "FACTOR")]
    pub speed: Option<f64>,
    /// Also send POST/PUT/PATCH/DELETE (and any non-GET/HEAD/OPTIONS) entries; skipped by default
    #[arg(long)]
    pub allow_mutations: bool,
    /// Keep recorded credentials (sensitive headers and query params); stripped by default
    #[arg(long)]
    pub preserve_auth: bool,
    /// Replay against the recorded hosts instead of rebasing onto --target (requires allow-hosts)
    #[arg(long)]
    pub replay_recorded_hosts: bool,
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
    /// Operator max_rps ceiling; over-ceiling events are shed and counted
    #[arg(long)]
    pub max_rps: Option<u64>,
    /// Operator max_in_flight ceiling
    #[arg(long)]
    pub max_in_flight: Option<u64>,
    /// Optional PEM-encoded CA certificate bundle to trust for HTTPS targets
    #[arg(long, value_name = "PATH")]
    pub tls_ca: Option<PathBuf>,
    /// Write the JSON run report to this path
    #[arg(long, visible_alias = "output-json", value_name = "PATH")]
    pub output: Option<PathBuf>,
    /// Persist the run report into this run-history directory
    #[arg(long, value_name = "DIR")]
    pub runs_dir: Option<PathBuf>,
    /// Tag for the persisted run (repeatable or comma-separated; requires --runs-dir)
    #[arg(long, value_delimiter = ',', value_name = "TAG", requires = "runs_dir")]
    pub tag: Vec<String>,
}

/// Fully resolved replay settings (spec file and flags merged).
pub(super) struct Resolved {
    pub(super) source: PathBuf,
    pub(super) format: ReplayFormat,
    pub(super) target: Option<String>,
    pub(super) speed: f64,
    pub(super) allow_mutations: bool,
    pub(super) preserve_auth: bool,
    pub(super) replay_recorded_hosts: bool,
    pub(super) safety: SafetyConfig,
    pub(super) timeouts: Timeouts,
}

fn parse_format(raw: &str) -> Result<ReplayFormat, String> {
    match raw.trim().to_ascii_lowercase().as_str() {
        "auto" => Ok(ReplayFormat::Auto),
        "har" => Ok(ReplayFormat::Har),
        "ndjson" | "jsonl" => Ok(ReplayFormat::Ndjson),
        "otlp" => Ok(ReplayFormat::Otlp),
        other => Err(format!(
            "unknown --format '{other}' (expected auto, har, ndjson, or otlp)"
        )),
    }
}

pub(super) fn format_name(format: ReplayFormat) -> &'static str {
    match format {
        ReplayFormat::Auto => "auto",
        ReplayFormat::Har => "har",
        ReplayFormat::Ndjson => "ndjson",
        ReplayFormat::Otlp => "otlp",
    }
}

pub(super) fn resolve(args: &ReplayArgs) -> Result<Resolved, String> {
    let cli_format = args.format.as_deref().map(parse_format).transpose()?;

    if let Some(spec_path) = &args.spec {
        let validated = config::validate_file_with_env(
            spec_path,
            &ProcessEnv,
            EnvOptions {
                allow_unresolved_env: false,
            },
        )
        .map_err(|err| {
            print_config_error(spec_path, &err);
            String::new()
        })?;
        let spec = validated
            .spec
            .ok_or_else(|| "failed to materialize typed spec".to_string())?;
        if spec.kind != SpecKind::Replay {
            return Err(format!(
                "spec '{}' has kind '{}'; `loadbench replay --spec` requires `kind: replay` (use `loadbench run` for other kinds)",
                spec_path.display(),
                serde_json::to_value(spec.kind)
                    .ok()
                    .and_then(|v| v.as_str().map(str::to_string))
                    .unwrap_or_default()
            ));
        }
        let cfg: ReplayConfig = config::replay_config_from_value(&validated.document.value)
            .map_err(|e| format!("{e}"))?
            .ok_or_else(|| "kind 'replay' requires a 'replay' block".to_string())?;
        return Ok(Resolved {
            source: PathBuf::from(&cfg.source),
            format: cli_format.unwrap_or(cfg.format),
            target: Some(args.target.clone().unwrap_or(spec.target)),
            speed: args.speed.unwrap_or(cfg.speed),
            allow_mutations: cfg.allow_mutations || args.allow_mutations,
            preserve_auth: cfg.preserve_auth || args.preserve_auth,
            replay_recorded_hosts: cfg.replay_recorded_hosts || args.replay_recorded_hosts,
            safety: spec.safety,
            timeouts: spec.timeouts,
        });
    }

    let Some(log) = args.log.clone() else {
        return Err("provide a recorded trace <LOG> or --spec <PATH>".to_string());
    };
    if args.target.is_none() && !args.replay_recorded_hosts {
        return Err(
            "--target <BASE_URL> is required (or --replay-recorded-hosts with an allow-hosts list)"
                .to_string(),
        );
    }
    Ok(Resolved {
        source: log,
        format: cli_format.unwrap_or_default(),
        target: args.target.clone(),
        speed: args.speed.unwrap_or(1.0),
        allow_mutations: args.allow_mutations,
        preserve_auth: args.preserve_auth,
        replay_recorded_hosts: args.replay_recorded_hosts,
        safety: SafetyConfig::default(),
        timeouts: Timeouts::default(),
    })
}

//! `loadbench replay` subcommand handler (ADR-0013, #131/#132/#133).
//!
//! Replays a recorded HAR 1.2 / NDJSON access-log / OTLP JSON trace with its original
//! inter-arrival timing (scaled by `--speed`). Safe by default: mutating methods are skipped,
//! credentials are stripped, URLs are rebased onto `--target`, and every request passes the SSRF
//! policy. The run is described by either direct flags (`<LOG>` + `--target`) or a spec file with
//! `kind: replay` and a `replay:` block (`--spec`).

use std::collections::BTreeMap;
use std::path::PathBuf;
use std::process::ExitCode;
use std::sync::Arc;

use clap::Args;
use loadbench_core::config::{
    self, EnvOptions, ProcessEnv, ReplayConfig, ReplayFormat, SafetyConfig, SpecKind, Timeouts,
};
use loadbench_core::safety::{
    EffectivePolicy, OperatorCliOverrides, OperatorPolicy, Redactor, ssrf_policy_from_effective,
};
use loadbench_core::transport::{
    DnsMode, DnsResolver, PoolMode, ShutdownController, TransportConfig, TransportPool,
    TransportTimeouts,
};
use loadbench_importers::replay_runner::{
    DEFAULT_MAX_IN_FLIGHT, ReplayError, ReplayOptions, ReplaySummary, run_replay,
};
use loadbench_report::{
    ErrorSample, GeneratorHealth, LatencyStats, MetricSummary, RunHistoryStore, RunReport,
};

use super::common::{load_tls_ca_pem, print_config_error};
use super::run::post_run_error_exit_code;
use crate::exit_codes::{self, SigintLatch};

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
struct Resolved {
    source: PathBuf,
    format: ReplayFormat,
    target: Option<String>,
    speed: f64,
    allow_mutations: bool,
    preserve_auth: bool,
    replay_recorded_hosts: bool,
    safety: SafetyConfig,
    timeouts: Timeouts,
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

fn format_name(format: ReplayFormat) -> &'static str {
    match format {
        ReplayFormat::Auto => "auto",
        ReplayFormat::Har => "har",
        ReplayFormat::Ndjson => "ndjson",
        ReplayFormat::Otlp => "otlp",
    }
}

fn resolve(args: &ReplayArgs) -> Result<Resolved, String> {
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

/// Execute `loadbench replay`.
pub fn execute_replay(args: &ReplayArgs) -> ExitCode {
    let resolved = match resolve(args) {
        Ok(r) => r,
        Err(msg) => {
            if !msg.is_empty() {
                eprintln!("error: {msg}");
            }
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
    rt.block_on(replay_async(args, resolved))
}

async fn replay_async(args: &ReplayArgs, resolved: Resolved) -> ExitCode {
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
        allow_hosts: args.allow_hosts.clone(),
        max_rps: args.max_rps,
        max_in_flight: args.max_in_flight,
        allow_loopback: args.allow_loopback.then_some(true),
        allow_loopback_ports: None,
        allow_private_cidrs: args.allow_private_cidrs.then_some(true),
        allow_metadata: None,
        allow_proxy_env: None,
        max_duration: None,
        // `kind: replay` replays recorded HTTP traffic and never issues LLM requests.
        max_estimated_cost_usd: None,
    };
    let op_policy = if args.policy.is_some() {
        base_policy.intersect_cli(&cli_overrides)
    } else {
        OperatorPolicy::from_cli(&cli_overrides)
    };
    let effective = op_policy.intersect(&resolved.safety);

    if let Err(msg) = check_replay_recorded_hosts_policy(resolved.replay_recorded_hosts, &effective)
    {
        eprintln!("error: {msg}");
        return ExitCode::from(3);
    }

    let ssrf_policy = ssrf_policy_from_effective(&effective);

    let timeouts = match TransportTimeouts::try_from(&resolved.timeouts) {
        Ok(t) => t,
        Err(e) => {
            eprintln!("error: {e}");
            return ExitCode::from(3);
        }
    };

    let mut options = match ReplayOptions::new(resolved.target.as_deref()) {
        Ok(o) => o,
        Err(err) => {
            eprintln!("error: {err}");
            return ExitCode::from(3);
        }
    };
    options.speed = resolved.speed;
    options.allow_mutations = resolved.allow_mutations;
    options.preserve_auth = resolved.preserve_auth;
    options.replay_recorded_hosts = resolved.replay_recorded_hosts;
    options.max_in_flight = effective.max_in_flight.map_or(DEFAULT_MAX_IN_FLIGHT, |n| {
        usize::try_from(n).unwrap_or(usize::MAX).min(4096)
    });
    if let Err(err) = options.validate() {
        eprintln!("error: {err}");
        return ExitCode::from(3);
    }

    let custom_ca_pem = match &args.tls_ca {
        Some(ca_path) => match load_tls_ca_pem(ca_path) {
            Ok(pem) => Some(pem),
            Err(msg) => {
                eprintln!("error: {msg}");
                return ExitCode::from(3);
            }
        },
        None => None,
    };
    let mut transport_config = TransportConfig {
        pool_mode: PoolMode::Pooled {
            h2_connections_per_host: options.max_in_flight,
        },
        timeouts,
        ..TransportConfig::default()
    };
    transport_config.tls.custom_ca_pem = custom_ca_pem;

    let dns = match DnsResolver::new(DnsMode::Cache) {
        Ok(d) => Arc::new(d),
        Err(err) => {
            eprintln!("error: failed to initialize DNS resolver: {err}");
            return ExitCode::from(4);
        }
    };
    let shutdown = ShutdownController::new();
    let pool = match TransportPool::new(transport_config, dns, Arc::clone(&shutdown)) {
        Ok(p) => Arc::new(p.with_ssrf_policy(ssrf_policy.clone())),
        Err(err) => {
            eprintln!("error: failed to initialize transport: {err}");
            return ExitCode::from(4);
        }
    };
    let limiter = effective.limiter();

    // SIGINT stops the replay gracefully (shared shutdown controller) and exits 130; the latch
    // is a `ShutdownSignal`, so detection goes through `sigint_triggered()`.
    let sigint_latch = SigintLatch::spawn_with_shutdown(Arc::clone(&shutdown));

    // Operator wall-clock cap (`max_duration` from --policy): stop the replay when it elapses.
    let deadline_hit = Arc::new(std::sync::atomic::AtomicBool::new(false));
    let deadline_task = effective.max_duration.map(|secs| {
        let shutdown = Arc::clone(&shutdown);
        let hit = Arc::clone(&deadline_hit);
        tokio::spawn(async move {
            tokio::time::sleep(std::time::Duration::from_secs(secs)).await;
            hit.store(true, std::sync::atomic::Ordering::SeqCst);
            shutdown.trigger_shutdown();
        })
    });

    let redactor = Redactor::new();
    redactor.add_env_secrets(std::env::vars());

    let result = run_replay(
        &resolved.source,
        resolved.format,
        &options,
        pool,
        &ssrf_policy,
        &limiter,
        &redactor,
    )
    .await;
    let sigint = sigint_latch.triggered();
    drop(sigint_latch);
    if let Some(task) = deadline_task {
        task.abort();
    }
    let stopped_by_deadline = deadline_hit.load(std::sync::atomic::Ordering::SeqCst);
    if stopped_by_deadline {
        eprintln!(
            "replay: stopped at the operator max_duration of {}s",
            effective.max_duration.unwrap_or_default()
        );
    }

    let summary = match result {
        Ok(s) => s,
        Err(err @ (ReplayError::InvalidOptions(_) | ReplayError::Source { .. })) => {
            eprintln!("error: {}", redactor.scrub_str(&err.to_string()));
            return exit_codes::exit(post_run_error_exit_code(sigint, exit_codes::CONFIG));
        }
        Err(err @ ReplayError::Internal(_)) => {
            eprintln!("error: {}", redactor.scrub_str(&err.to_string()));
            return exit_codes::exit(post_run_error_exit_code(sigint, exit_codes::INTERNAL));
        }
    };

    let report = build_replay_report(&resolved, &options, &summary);
    print_summaries(&resolved, &summary, &redactor);

    if let Some(out_path) = &args.output {
        let json = match report.to_json_string(&redactor) {
            Ok(j) => j,
            Err(err) => {
                eprintln!("error: failed to serialize run report: {err}");
                return exit_codes::exit(post_run_error_exit_code(sigint, exit_codes::INTERNAL));
            }
        };
        if let Err(err) = std::fs::write(out_path, json) {
            eprintln!("error: failed to write '{}': {err}", out_path.display());
            return exit_codes::exit(post_run_error_exit_code(sigint, exit_codes::INTERNAL));
        }
    }

    if let Some(runs_dir) = &args.runs_dir {
        let persisted = RunHistoryStore::open(runs_dir, &redactor).and_then(|mut store| {
            store.upsert_run(&report, &redactor)?;
            if !args.tag.is_empty() {
                store.tag_run(&report.run_id, args.tag.clone())?;
            }
            Ok(())
        });
        if let Err(err) = persisted {
            eprintln!(
                "error: failed to persist run into '{}': {err}",
                runs_dir.display()
            );
            return exit_codes::exit(post_run_error_exit_code(sigint, exit_codes::INTERNAL));
        }
    }

    exit_codes::exit(replay_exit_code(
        sigint,
        summary.read_error.is_some(),
        summary.shutdown,
        stopped_by_deadline,
    ))
}

/// Exit code of a finished replay: `130` on `SIGINT` (wins over everything), `4` on a trace
/// read error, `0` when it completed or was stopped by the operator `max_duration`. A shutdown
/// with neither cause (defensive; no other trigger exists today) keeps the historical `2`.
fn replay_exit_code(
    sigint: bool,
    read_error: bool,
    shutdown: bool,
    stopped_by_deadline: bool,
) -> u8 {
    if sigint {
        exit_codes::SIGINT
    } else if read_error {
        exit_codes::INTERNAL
    } else if shutdown && !stopped_by_deadline {
        exit_codes::ABORTED
    } else {
        exit_codes::SUCCESS
    }
}

fn count_metric(value: u64) -> MetricSummary {
    MetricSummary {
        unit: "count".to_string(),
        stats: LatencyStats {
            samples: value,
            ..LatencyStats::default()
        },
    }
}

/// Assemble the persisted [`RunReport`]. Replay counters are published as `unit: "count"` entries
/// in `summary.metrics` (the value is `samples`), and failure causes as `errors`.
fn build_replay_report(
    resolved: &Resolved,
    options: &ReplayOptions,
    summary: &ReplaySummary,
) -> RunReport {
    let elapsed_secs = summary.elapsed.as_secs_f64().max(0.001);
    let lat = &summary.latency;
    let stats = if lat.samples == 0 {
        LatencyStats::default()
    } else {
        LatencyStats {
            samples: lat.samples,
            min: lat.min_ms,
            mean: lat.mean_ms,
            p50: lat.p50_ms,
            p90: lat.p90_ms,
            p95: lat.p95_ms,
            p99: lat.p99_ms,
            max: lat.max_ms,
        }
    };

    let mut metrics: BTreeMap<String, MetricSummary> = BTreeMap::new();
    for (name, value) in [
        ("replay_events_read", summary.events_read),
        ("replay_requests_sent", summary.requests_sent),
        ("replay_skipped_mutations", summary.skipped_mutations),
        ("replay_skipped_invalid", summary.skipped_invalid),
        ("replay_ssrf_blocked", summary.ssrf_blocked),
        ("replay_policy_throttled", summary.policy_throttled),
        ("replay_stripped_headers", summary.stripped_headers),
        (
            "replay_stripped_query_params",
            summary.stripped_query_params,
        ),
        ("replay_reader_out_of_order", summary.reader.out_of_order),
        (
            "replay_reader_invalid_records",
            summary.reader.skipped_invalid,
        ),
        ("replay_reader_filtered_records", summary.reader.filtered),
    ] {
        metrics.insert(name.to_string(), count_metric(value));
    }
    let trace_secs = summary.trace_duration.as_secs_f64();
    metrics.insert(
        "replay_trace_duration".to_string(),
        MetricSummary {
            unit: "s".to_string(),
            stats: LatencyStats {
                samples: 1,
                min: trace_secs,
                mean: trace_secs,
                p50: trace_secs,
                p90: trace_secs,
                p95: trace_secs,
                p99: trace_secs,
                max: trace_secs,
            },
        },
    );

    let mut errors: Vec<ErrorSample> = Vec::new();
    for (message, count) in &summary.error_counts {
        errors.push(ErrorSample {
            scenario: "replay".to_string(),
            step: "transport".to_string(),
            status: None,
            count: *count,
            message: message.clone(),
        });
    }
    for (status, count) in summary.status_counts.iter().filter(|(s, _)| **s >= 400) {
        errors.push(ErrorSample {
            scenario: "replay".to_string(),
            step: "http".to_string(),
            status: Some(*status),
            count: *count,
            message: format!("HTTP {status}"),
        });
    }
    if summary.ssrf_blocked > 0 {
        let hosts: Vec<&str> = summary
            .ssrf_blocked_hosts
            .iter()
            .map(String::as_str)
            .collect();
        errors.push(ErrorSample {
            scenario: "replay".to_string(),
            step: "ssrf_blocked".to_string(),
            status: None,
            count: summary.ssrf_blocked,
            message: format!("blocked by SSRF policy (not sent): {}", hosts.join(", ")),
        });
    }
    if let Some(err) = &summary.read_error {
        errors.push(ErrorSample {
            scenario: "replay".to_string(),
            step: "reader".to_string(),
            status: None,
            count: 1,
            message: err.clone(),
        });
    }

    let target = resolved
        .target
        .clone()
        .filter(|_| !resolved.replay_recorded_hosts)
        .unwrap_or_else(|| "recorded-hosts".to_string());
    let mut env = loadbench_report::EnvironmentFingerprint::capture();
    env.target_host = Some(target.clone());
    env.extra.insert(
        "replay_format".to_string(),
        format_name(resolved.format).to_string(),
    );
    env.extra
        .insert("replay_speed".to_string(), format!("{}", options.speed));
    env.extra.insert(
        "replay_allow_mutations".to_string(),
        options.allow_mutations.to_string(),
    );
    env.extra.insert(
        "replay_preserve_auth".to_string(),
        options.preserve_auth.to_string(),
    );
    env.extra.insert(
        "replay_recorded_hosts".to_string(),
        options.replay_recorded_hosts.to_string(),
    );

    let failed = summary.failed;
    let total = summary.requests_sent;
    RunReport {
        schema_version: loadbench_report::SCHEMA_VERSION.to_string(),
        run_id: loadbench_report::generate_run_id(),
        timestamp: loadbench_report::current_utc_timestamp(),
        target,
        duration_secs: elapsed_secs,
        environment: env,
        generator_health: GeneratorHealth {
            worker_cpu_pct: 0.0,
            dropped_iterations: 0,
            policy_throttled_total: summary.policy_throttled,
            histogram_overflow_count: 0,
            dispatch_lag_p99_ms: summary.dispatch_lag_p99_ms,
        },
        summary: loadbench_report::RunSummary {
            llm_cost: None,
            http_reqs_total: total,
            http_req_failed: failed,
            error_rate: if total == 0 {
                0.0
            } else {
                failed as f64 / total as f64
            },
            rps: total as f64 / elapsed_secs,
            iterations_total: summary.events_read,
            retries_total: 0,
            http_req_duration_ms: stats,
            metrics,
        },
        thresholds: Vec::new(),
        errors,
        series: Vec::new(),
        repeat_runs: Vec::new(),
        capacity: None,
    }
}

fn format_read_error(err: &str, redactor: &Redactor) -> String {
    format!(
        "error: replay input failed mid-stream: {}",
        redactor.scrub_str(err)
    )
}

fn print_summaries(resolved: &Resolved, summary: &ReplaySummary, redactor: &Redactor) {
    let total = summary.requests_sent;
    println!(
        "reqs={} failed={} err_rate={:.2}% p50={:.2}ms p95={:.2}ms p99={:.2}ms",
        total,
        summary.failed,
        if total == 0 {
            0.0
        } else {
            summary.failed as f64 / total as f64 * 100.0
        },
        summary.latency.p50_ms,
        summary.latency.p95_ms,
        summary.latency.p99_ms,
    );
    eprintln!(
        "replay: events={} sent={} skipped_mutations={} skipped_invalid={} ssrf_blocked={} policy_throttled={} stripped_headers={} stripped_query_params={} trace={:.2}s speed={} elapsed={:.2}s dispatch_lag_p99={:.1}ms",
        summary.events_read,
        summary.requests_sent,
        summary.skipped_mutations,
        summary.skipped_invalid,
        summary.ssrf_blocked,
        summary.policy_throttled,
        summary.stripped_headers,
        summary.stripped_query_params,
        summary.trace_duration.as_secs_f64(),
        resolved.speed,
        summary.elapsed.as_secs_f64(),
        summary.dispatch_lag_p99_ms,
    );
    if summary.skipped_mutations > 0 {
        eprintln!(
            "note: skipped {} mutating request(s); pass --allow-mutations to send them",
            summary.skipped_mutations
        );
    }
    if summary.reader.truncated {
        eprintln!("warning: trace truncated at the record limit");
    }
    if summary.reader.out_of_order > 0 {
        eprintln!(
            "warning: {} out-of-order timestamp(s) were clamped to preserve file order",
            summary.reader.out_of_order
        );
    }
    if let Some(err) = &summary.read_error {
        eprintln!("{}", format_read_error(err, redactor));
    }
}

fn check_replay_recorded_hosts_policy(
    replay_recorded_hosts: bool,
    effective: &EffectivePolicy,
) -> Result<(), &'static str> {
    if !replay_recorded_hosts {
        return Ok(());
    }
    if effective.deny_all_hosts {
        return Err(
            "--replay-recorded-hosts cannot run under a deny-all allow_hosts policy (the intersected allow_hosts lists are empty or disjoint)",
        );
    }
    if effective.allow_hosts.is_empty() {
        return Err(
            "--replay-recorded-hosts requires an allow_hosts list (spec `safety.allow_hosts`, --allow-hosts, or the operator policy)",
        );
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use clap::Parser;

    #[derive(Parser)]
    struct Cli {
        #[command(flatten)]
        args: ReplayArgs,
    }

    #[test]
    fn read_error_stderr_and_report_scrub_registered_secrets() {
        let secret = "super-secret-replay-token-9988";
        let redactor = Redactor::new();
        redactor.add_global_secret(secret);

        let raw_err = format!("failed reading trace near Authorization: Bearer {secret}");
        let formatted = format_read_error(&raw_err, &redactor);
        assert!(
            !formatted.contains(secret),
            "secret leaked in formatted read_error: {formatted}"
        );
        assert!(
            formatted.contains("[REDACTED]"),
            "expected [REDACTED] in: {formatted}"
        );

        let resolved = Resolved {
            source: PathBuf::from("trace.har"),
            format: ReplayFormat::Har,
            target: Some("https://staging.example.com".to_string()),
            speed: 1.0,
            allow_mutations: false,
            preserve_auth: false,
            replay_recorded_hosts: false,
            safety: SafetyConfig::default(),
            timeouts: Timeouts::default(),
        };
        let options = ReplayOptions::new(resolved.target.as_deref()).unwrap();
        let summary = ReplaySummary {
            events_read: 1,
            elapsed: std::time::Duration::from_millis(10),
            read_error: Some(raw_err),
            ..ReplaySummary::default()
        };
        let report = build_replay_report(&resolved, &options, &summary);
        let json = report.to_json_string(&redactor).unwrap();
        assert!(!json.contains(secret), "secret leaked in report JSON");
        assert!(json.contains("[REDACTED]"));
    }

    #[test]
    fn replay_exit_code_maps_sigint_130_read_error_4_and_deadline_0() {
        // (sigint, read_error, shutdown, stopped_by_deadline) -> code
        assert_eq!(replay_exit_code(false, false, false, false), 0);
        assert_eq!(replay_exit_code(false, false, true, true), 0);
        assert_eq!(replay_exit_code(false, true, false, false), 4);
        assert_eq!(replay_exit_code(true, false, true, false), 130);
        assert_eq!(replay_exit_code(true, true, true, true), 130);
        assert_eq!(replay_exit_code(false, false, true, false), 2);
    }

    #[test]
    fn replay_tag_parses_comma_delimited_values() {
        let cli = Cli::try_parse_from([
            "replay",
            "trace.har",
            "--target",
            "https://staging.example.com",
            "--runs-dir",
            "runs",
            "--tag",
            "a,b",
        ])
        .unwrap();
        assert_eq!(cli.args.tag, vec!["a", "b"]);
    }

    #[test]
    fn replay_max_in_flight_zero_exits_3() {
        let cli = Cli::try_parse_from([
            "replay",
            "trace.har",
            "--target",
            "https://staging.example.com",
            "--max-in-flight",
            "0",
        ])
        .unwrap();
        assert_eq!(execute_replay(&cli.args), ExitCode::from(3));
    }

    #[test]
    fn post_interrupt_report_or_history_error_keeps_sigint_130() {
        assert_eq!(
            post_run_error_exit_code(true, exit_codes::INTERNAL),
            exit_codes::SIGINT
        );
        assert_eq!(
            post_run_error_exit_code(true, exit_codes::CONFIG),
            exit_codes::SIGINT
        );
        assert_eq!(
            post_run_error_exit_code(false, exit_codes::INTERNAL),
            exit_codes::INTERNAL
        );
        assert_eq!(
            post_run_error_exit_code(false, exit_codes::CONFIG),
            exit_codes::CONFIG
        );
    }

    #[test]
    fn replay_recorded_hosts_fails_closed_on_deny_all_and_unrestricted_policies() {
        let unrestricted = EffectivePolicy::default();
        assert!(check_replay_recorded_hosts_policy(true, &unrestricted).is_err());
        assert!(check_replay_recorded_hosts_policy(false, &unrestricted).is_ok());

        let op = OperatorPolicy::from_yaml_str("allow_hosts: [\"a.example.com\"]\n").unwrap();
        let disjoint = op.intersect(&SafetyConfig {
            allow_hosts: vec!["b.example.com".to_string()],
            ..Default::default()
        });
        assert!(disjoint.deny_all_hosts);
        let msg = check_replay_recorded_hosts_policy(true, &disjoint).unwrap_err();
        assert!(msg.contains("deny-all"), "unexpected message: {msg}");

        let allowed = op.intersect(&SafetyConfig::default());
        assert!(check_replay_recorded_hosts_policy(true, &allowed).is_ok());

        // End-to-end CLI invocation with disjoint --policy + --allow-hosts fails with exit 3.
        let dir = std::env::temp_dir().join(format!(
            "loadbench_replay_disjoint_{}_{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        std::fs::create_dir_all(&dir).unwrap();
        let policy_path = dir.join("policy.yaml");
        let trace_path = dir.join("trace.ndjson");
        std::fs::write(&policy_path, "allow_hosts:\n  - \"a.example.com\"\n").unwrap();
        std::fs::write(&trace_path, "").unwrap();
        let cli = Cli::try_parse_from([
            "replay",
            trace_path.to_str().unwrap(),
            "--replay-recorded-hosts",
            "--policy",
            policy_path.to_str().unwrap(),
            "--allow-hosts",
            "b.example.com",
        ])
        .unwrap();
        assert_eq!(execute_replay(&cli.args), ExitCode::from(3));
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn build_replay_report_preserves_streaming_latency_percentiles() {
        let resolved = Resolved {
            source: PathBuf::from("trace.har"),
            format: ReplayFormat::Auto,
            target: Some("https://staging.example.com".to_string()),
            speed: 1.0,
            allow_mutations: false,
            preserve_auth: false,
            replay_recorded_hosts: false,
            safety: SafetyConfig::default(),
            timeouts: Timeouts::default(),
        };
        let options = ReplayOptions::new(resolved.target.as_deref()).unwrap();
        let summary = ReplaySummary {
            events_read: 5,
            requests_sent: 5,
            succeeded: 5,
            elapsed: std::time::Duration::from_secs(1),
            latency: loadbench_core::engine::LatencyStatsMs {
                samples: 5,
                min_ms: 1.0,
                mean_ms: 5.5,
                p50_ms: 5.0,
                p90_ms: 9.0,
                p95_ms: 9.5,
                p99_ms: 10.0,
                p999_ms: 10.0,
                max_ms: 10.0,
            },
            ..ReplaySummary::default()
        };
        let report = build_replay_report(&resolved, &options, &summary);
        let lat = &report.summary.http_req_duration_ms;
        assert_eq!(lat.samples, 5);
        assert_eq!(lat.min, 1.0);
        assert_eq!(lat.mean, 5.5);
        assert_eq!(lat.p50, 5.0);
        assert_eq!(lat.p90, 9.0);
        assert_eq!(lat.p95, 9.5);
        assert_eq!(lat.p99, 10.0);
        assert_eq!(lat.max, 10.0);
    }
}

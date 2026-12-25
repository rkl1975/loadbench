//! Execution driver, policy checks, and exit-code mapping for `loadbench replay`.

use std::process::ExitCode;
use std::sync::Arc;

use loadbench_core::safety::{
    EffectivePolicy, OperatorCliOverrides, OperatorPolicy, Redactor, ssrf_policy_from_effective,
};
use loadbench_core::transport::{
    DnsMode, DnsResolver, PoolMode, ShutdownController, TransportConfig, TransportPool,
    TransportTimeouts,
};
use loadbench_importers::replay_runner::{
    DEFAULT_MAX_IN_FLIGHT, ReplayError, ReplayOptions, run_replay,
};
use loadbench_report::RunHistoryStore;

use super::args::{ReplayArgs, Resolved, resolve};
use super::report::{build_replay_report, print_summaries};
use crate::commands::common::load_tls_ca_pem;
use crate::commands::run::post_run_error_exit_code;
use crate::exit_codes::{self, SigintLatch};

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
pub(super) fn replay_exit_code(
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

pub(super) fn check_replay_recorded_hosts_policy(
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

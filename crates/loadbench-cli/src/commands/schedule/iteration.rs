//! Single scheduled iteration execution, outcome reporting, and alert dispatch.

use std::process::ExitCode;
use std::sync::Arc;
use std::time::Instant;

use loadbench_core::config::{ConfigError, Spec};
use loadbench_core::engine::{DetailedRunSummary, RunnerError, RunnerOptions, ScenarioRunner};
use loadbench_core::metrics::DEFAULT_ERROR_RING_CAPACITY;
use loadbench_core::safety::{Redactor, SsrfPolicy};
use loadbench_core::schedule::{AlertDispatcher, AlertEvent, AlertFormat};
use loadbench_core::transport::TransportConfig;

use super::args::ScheduleArgs;
use crate::commands::common::{exit_code_for_runner_error, print_unsupported_feature_error};
use crate::commands::diff::DiffFormat;
use crate::commands::run::{build_run_report_with_details, evaluate_baseline_diff};
use crate::exit_codes::{self, SigintLatch};

/// `true` for a genuine operator `SIGINT` that was not accompanied by a circuit-breaker trip or
/// feeder exhaustion: such an iteration skips alert dispatch.
pub(super) fn sigint_skips_alerts(
    sigint: bool,
    summary: &loadbench_core::engine::RunSummary,
) -> bool {
    sigint && !summary.aborted_by_circuit_breaker && !summary.feeder_exhausted_error
}

#[allow(clippy::too_many_arguments)]
pub(super) async fn run_single_iteration(
    args: &ScheduleArgs,
    spec: &Spec,
    effective: &loadbench_core::safety::EffectivePolicy,
    ssrf_policy: &SsrfPolicy,
    telemetry_ssrf_policy: &SsrfPolicy,
    transport_config: &TransportConfig,
    dns: &loadbench_core::transport::SharedDnsResolver,
    redactor: &Redactor,
    dispatcher: &AlertDispatcher,
    alert_format: AlertFormat,
    sigint_latch: Option<&SigintLatch>,
) -> ExitCode {
    let runner_options = RunnerOptions::default()
        .with_telemetry_ssrf_policy(telemetry_ssrf_policy.clone())
        .with_allow_metrics_server(true);
    let runner = match ScenarioRunner::new_with_options(
        spec.clone(),
        effective.clone(),
        Some(ssrf_policy.clone()),
        redactor.clone(),
        transport_config.clone(),
        Arc::clone(dns),
        DEFAULT_ERROR_RING_CAPACITY,
        runner_options,
    )
    .await
    {
        Ok(r) => r,
        Err(RunnerError::Config(ConfigError::UnsupportedFeature {
            feature,
            capability,
            path,
        })) => {
            print_unsupported_feature_error(feature, capability, &path);
            return ExitCode::from(3);
        }
        Err(err) => {
            eprintln!("error: {}", redactor.scrub_str(&err.to_string()));
            return ExitCode::from(3);
        }
    };

    // A SIGINT received before this iteration starts (during a previous iteration's
    // teardown, while building this runner, ...) stops here without running it.
    if sigint_latch.is_some_and(SigintLatch::triggered) {
        eprintln!("schedule: received SIGINT; stopping");
        return exit_codes::exit(exit_codes::SIGINT);
    }
    // Forward the latch's SIGINTs to `runner.shutdown_signal()` during the active run (graceful
    // stop, then hard stop on a second SIGINT); the runner installs no listener of its own, so
    // nothing is counted twice. The guard stops forwarding on return so tasks never leak across
    // cron iterations. `--once` forwards too, so Ctrl-C exits 130 after teardown.
    let forwarder =
        sigint_latch.map(|latch| latch.forward_to(Arc::clone(runner.shutdown_signal())));

    let started_at = Instant::now();
    let run_result = runner.run_with_details(false).await;
    drop(forwarder);
    // The latch also covers a SIGINT that landed after the run returned but before the
    // forwarder was dropped (it would not have reached the runner any more).
    let sigint = runner.shutdown_signal().sigint_triggered()
        || sigint_latch.is_some_and(SigintLatch::triggered);

    let detailed = match run_result {
        Ok(d) => d,
        Err(err) => {
            let code = exit_code_for_runner_error(&err);
            eprintln!("error: {}", redactor.scrub_str(&err.to_string()));
            return if sigint {
                exit_codes::exit(exit_codes::SIGINT)
            } else {
                code
            };
        }
    };
    let elapsed_secs = started_at.elapsed().as_secs_f64().max(0.001);

    evaluate_iteration_outcome(
        args,
        spec,
        &detailed,
        sigint,
        elapsed_secs,
        redactor,
        dispatcher,
        alert_format,
    )
    .await
}

/// Report, alert on and map one iteration's outcome to an exit code. `sigint` must come from
/// the runner's `ShutdownSignal::sigint_triggered()` (never `summary.aborted_by_sigint`).
#[allow(clippy::too_many_arguments)]
pub(super) async fn evaluate_iteration_outcome(
    args: &ScheduleArgs,
    spec: &Spec,
    detailed: &DetailedRunSummary,
    sigint: bool,
    elapsed_secs: f64,
    redactor: &Redactor,
    dispatcher: &AlertDispatcher,
    alert_format: AlertFormat,
) -> ExitCode {
    let summary = &detailed.summary;
    let report = build_run_report_with_details(spec, detailed, elapsed_secs);

    let line = format!(
        "reqs={} failed={} err_rate={:.2}% p50={:.2}ms p95={:.2}ms p99={:.2}ms",
        summary.http_reqs_total,
        summary.http_req_failed,
        summary.error_rate * 100.0,
        summary.p50_service_ms,
        summary.p95_service_ms,
        summary.p99_service_ms,
    );
    println!("{line}");

    let mut regression_reasons = Vec::new();
    if summary.aborted_by_circuit_breaker {
        regression_reasons.push("circuit breaker tripped (abort_on)".to_string());
    }
    if summary.feeder_exhausted_error {
        regression_reasons.push("feeder exhausted".to_string());
    }
    if !detailed.thresholds_passed {
        regression_reasons.push("threshold check failed".to_string());
    }

    let mut diff_summary: Option<String> = None;
    if let Some(baseline_path) = &args.baseline {
        match evaluate_baseline_diff(
            baseline_path,
            &report,
            &spec.thresholds,
            args.min_samples,
            DiffFormat::Markdown,
            redactor,
        ) {
            Ok((rendered, regressed)) => {
                println!("{rendered}");
                diff_summary = Some(rendered);
                if regressed {
                    regression_reasons.push("baseline diff regression detected".to_string());
                }
            }
            Err(msg) => {
                eprintln!("error: {msg}");
                return ExitCode::from(3);
            }
        }
    }

    // A genuine operator SIGINT skips alert dispatch and exits 130. A SIGINT that coincides with
    // a circuit-breaker trip or feeder exhaustion still alerts, then exits 130 (SIGINT wins).
    if sigint_skips_alerts(sigint, summary) {
        return exit_codes::exit(exit_codes::SIGINT);
    }

    if !regression_reasons.is_empty() {
        let reason = regression_reasons.join("; ");
        if let Some(webhook_url) = &args.webhook {
            let alert = AlertEvent {
                run_id: report.run_id.clone(),
                target: redactor.scrub_url(&spec.target),
                timestamp: report.timestamp.clone(),
                severity: "critical".to_string(),
                reason: reason.clone(),
                summary: line,
                details: serde_json::json!({
                    "http_reqs_total": summary.http_reqs_total,
                    "http_req_failed": summary.http_req_failed,
                    "error_rate": summary.error_rate,
                    "p50_ms": summary.p50_service_ms,
                    "p95_ms": summary.p95_service_ms,
                    "p99_ms": summary.p99_service_ms,
                    "diff_summary": diff_summary,
                }),
            };
            if let Err(err) = dispatcher
                .send_alert(webhook_url, alert_format, &alert)
                .await
            {
                eprintln!("error: failed to dispatch webhook alert: {err}");
                if sigint {
                    // D2: the 130 below also supersedes a breaker trip's 2.
                    exit_codes::print_sigint_supersedes_abort_note(
                        sigint,
                        summary.aborted_by_circuit_breaker,
                    );
                    return exit_codes::exit(exit_codes::SIGINT);
                }
                return exit_codes::exit(exit_codes::INTERNAL);
            }
        }
    }

    exit_codes::print_sigint_supersedes_abort_note(sigint, summary.aborted_by_circuit_breaker);
    exit_codes::exit(exit_codes::load_run_exit_code(
        sigint,
        summary.aborted_by_circuit_breaker,
        None,
        !regression_reasons.is_empty(),
    ))
}

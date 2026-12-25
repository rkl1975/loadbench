//! Post-run reporting, exit-code selection, and single-iteration execution for `loadbench run`.

use std::io::IsTerminal;
use std::process::ExitCode;
use std::sync::Arc;

use loadbench_core::config::Spec;
use loadbench_core::engine::{DetailedRunSummary, ScenarioRunner};
use loadbench_core::safety::Redactor;

use super::args::RunArgs;
use super::repeat::{build_repeat_run_samples, representative_run_index};
use super::report::{
    build_run_report_with_details, evaluate_baseline_diff, format_llm_summary_line,
    persist_to_history,
};
use crate::commands::common::RunOutcomeError;
use crate::commands::diff::DiffFormat;
use crate::exit_codes::{self, SigintLatch};

pub(super) fn finalize_load_run(
    args: &RunArgs,
    spec: &Spec,
    redactor: &Redactor,
    diff_format: DiffFormat,
    runs: Vec<(DetailedRunSummary, f64)>,
    sigint_seen: bool,
    late_error_code: Option<u8>,
) -> ExitCode {
    let repeat = args.repeat.max(1) as usize;
    // The representative run (median p95) supplies the report summary.
    let rep_idx = representative_run_index(&runs);
    let (detailed, elapsed_secs) = {
        let (d, e) = &runs[rep_idx];
        (d.clone(), *e)
    };
    let summary = &detailed.summary;
    let mut report = build_run_report_with_details(spec, &detailed, elapsed_secs);
    if repeat > 1 {
        report.repeat_runs = build_repeat_run_samples(spec, &runs);
        // `CostLedger` is shared cumulatively across `--repeat` iterations, so surface the
        // final iteration's snapshot (total settled spend and `budget_exhausted` state).
        if let Some(final_cost) = runs.last().and_then(|(d, _)| d.summary.llm_cost.clone()) {
            report.summary.llm_cost = Some(final_cost);
        }
    }
    let any_aborted = runs
        .iter()
        .any(|(d, _)| d.summary.aborted_by_circuit_breaker);
    let any_failed = runs
        .iter()
        .any(|(d, _)| d.summary.feeder_exhausted_error || !d.thresholds_passed);

    if let Some(out_path) = &args.output_json {
        let json = match report.to_json_string(redactor) {
            Ok(j) => j,
            Err(err) => {
                eprintln!("error: failed to serialize run report: {err}");
                exit_codes::print_sigint_supersedes_abort_note(sigint_seen, any_aborted);
                return exit_codes::exit(post_run_error_exit_code(
                    sigint_seen,
                    exit_codes::INTERNAL,
                ));
            }
        };
        if let Err(err) = std::fs::write(out_path, json) {
            eprintln!("error: failed to write '{}': {err}", out_path.display());
            exit_codes::print_sigint_supersedes_abort_note(sigint_seen, any_aborted);
            return exit_codes::exit(post_run_error_exit_code(sigint_seen, exit_codes::INTERNAL));
        }
    }

    if let Some(dir) = &args.runs_dir
        && let Err(msg) = persist_to_history(dir, &report, &args.tags, redactor)
    {
        eprintln!("error: {msg}");
        exit_codes::print_sigint_supersedes_abort_note(sigint_seen, any_aborted);
        return exit_codes::exit(post_run_error_exit_code(sigint_seen, exit_codes::INTERNAL));
    }

    if repeat > 1 {
        for (i, (d, _)) in runs.iter().enumerate() {
            println!(
                "repeat {}/{}: reqs={} failed={} p95={:.2}ms",
                i + 1,
                repeat,
                d.summary.http_reqs_total,
                d.summary.http_req_failed,
                d.summary.p95_service_ms,
            );
        }
    }
    println!(
        "reqs={} failed={} err_rate={:.2}% p50={:.2}ms p95={:.2}ms p99={:.2}ms",
        summary.http_reqs_total,
        summary.http_req_failed,
        summary.error_rate * 100.0,
        summary.p50_service_ms,
        summary.p95_service_ms,
        summary.p99_service_ms,
    );
    if let Some(llm) = &summary.llm {
        println!("{}", format_llm_summary_line(llm));
    }

    let baseline_failed = if let Some(baseline_path) = &args.baseline {
        match evaluate_baseline_diff(
            baseline_path,
            &report,
            &spec.thresholds,
            args.min_samples,
            diff_format,
            redactor,
        ) {
            Ok((rendered, regressed)) => {
                println!("{rendered}");
                regressed
            }
            Err(msg) => {
                eprintln!("error: {msg}");
                exit_codes::print_sigint_supersedes_abort_note(sigint_seen, any_aborted);
                return exit_codes::exit(post_run_error_exit_code(sigint_seen, exit_codes::CONFIG));
            }
        }
    } else {
        false
    };

    exit_codes::print_sigint_supersedes_abort_note(sigint_seen, any_aborted);
    exit_codes::exit(exit_codes::load_run_exit_code(
        sigint_seen,
        any_aborted,
        late_error_code,
        any_failed || baseline_failed,
    ))
}

/// Exit code when a post-run step (report serialization/write, history persistence, or
/// `--baseline` evaluation) fails: `SIGINT` (`130`) wins when Ctrl-C was already observed,
/// otherwise the underlying `error_code` (`3` or `4`) is preserved.
pub(crate) fn post_run_error_exit_code(sigint_seen: bool, error_code: u8) -> u8 {
    if sigint_seen {
        exit_codes::SIGINT
    } else {
        error_code
    }
}

/// Execute one scenario run (TUI when requested and available). Without the TUI the runner
/// installs its own `SIGINT` listener; under the TUI `sigint` forwards to it instead.
pub(super) async fn run_once(
    runner: Arc<ScenarioRunner>,
    spec: &Spec,
    redactor: &Redactor,
    use_tui: bool,
    tui_requested: bool,
    sigint: &SigintLatch,
) -> Result<DetailedRunSummary, RunOutcomeError> {
    #[cfg(not(feature = "tui"))]
    let _ = (spec, redactor);
    if use_tui {
        #[cfg(feature = "tui")]
        {
            return crate::tui::run_with_tui(
                Arc::clone(&runner),
                redactor.scrub_url(&spec.target),
                sigint,
            )
            .await
            .map(|summary| {
                let service_latency = runner.service_latency_stats();
                let co_latency = runner.co_latency_stats();
                let scenario_stats = runner.scenario_stats();
                let (thresholds_passed, threshold_outcomes) = runner.evaluate_thresholds(&summary);
                DetailedRunSummary {
                    summary,
                    service_latency,
                    co_latency,
                    scenario_stats,
                    thresholds_passed,
                    threshold_outcomes,
                }
            });
        }
    } else if tui_requested && !cfg!(feature = "tui") {
        eprintln!(
            "warning: --tui requested but binary was built without the 'tui' feature; falling back to summary output"
        );
    }
    // Same as the TUI path: the runner installs no listener of its own and the process-wide
    // latch forwards every SIGINT (1st = graceful stop, 2nd = hard stop) to it. A per-run
    // listener would miss a SIGINT that arrives before the run registers it; the latch's
    // forwarder replays an already-received SIGINT synchronously before the run starts.
    let _forwarder = sigint.forward_to(Arc::clone(runner.shutdown_signal()));
    runner
        .run_with_details(false)
        .await
        .map_err(RunOutcomeError::Runner)
}

pub(super) fn should_use_tui(tui_flag: bool, no_tui_flag: bool) -> bool {
    #[cfg(feature = "tui")]
    {
        crate::tui::should_enable_tui(
            tui_flag,
            no_tui_flag,
            std::io::stdout().is_terminal(),
            std::io::stderr().is_terminal(),
        )
    }
    #[cfg(not(feature = "tui"))]
    {
        let _ = (tui_flag, no_tui_flag, std::io::stdout().is_terminal());
        false
    }
}

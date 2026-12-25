use std::path::PathBuf;
use std::process::ExitCode;
use std::sync::Arc;
use std::time::Duration;

use clap::Parser;
use loadbench_core::engine::find_limit::{
    FindLimitOutcome, FindLimitStopReason, GeneratorHealthGate, ProbeExecutor, ProbeObservation,
    ProbeRequest,
};

use super::args::search_config;
use super::executor::{LatchedProbeError, LatchedProbeExecutor, exit_code_for_outcome};
use super::{FindLimitArgs, execute_find_limit};
use crate::commands::run::post_run_error_exit_code;
use crate::exit_codes::{self, SigintLatch};

#[derive(Debug, Parser)]
struct Cli {
    #[command(flatten)]
    args: FindLimitArgs,
}

/// Inner executor that counts probes and sleeps through cooldowns.
struct CountingExecutor {
    probes: usize,
}

impl ProbeExecutor for CountingExecutor {
    type Error = std::convert::Infallible;

    async fn run_probe(
        &mut self,
        _request: &ProbeRequest,
    ) -> Result<ProbeObservation, Self::Error> {
        self.probes += 1;
        Ok(ProbeObservation::default())
    }

    async fn cooldown(&mut self, pause: Duration) -> bool {
        tokio::time::sleep(pause).await;
        true
    }

    fn elapsed(&self) -> Duration {
        Duration::ZERO
    }
}

fn probe_request() -> ProbeRequest {
    ProbeRequest {
        index: 0,
        target_rps: 5,
        warmup: Duration::ZERO,
        step_duration: Duration::from_secs(1),
        deadline: Duration::from_secs(10),
    }
}

#[tokio::test]
async fn latched_executor_skips_probe_after_sigint_between_probes() {
    let latch = SigintLatch::spawn();
    let mut exec = LatchedProbeExecutor {
        inner: CountingExecutor { probes: 0 },
        latch: &latch,
    };
    assert!(exec.run_probe(&probe_request()).await.is_ok());
    assert_eq!(exec.inner.probes, 1);
    // SIGINT lands between probes (no probe running, no cooldown in progress).
    latch.signal().handle_sigint();
    assert!(matches!(
        exec.run_probe(&probe_request()).await,
        Err(LatchedProbeError::Interrupted)
    ));
    assert_eq!(exec.inner.probes, 1, "the next probe must not start");
    // A cooldown after the SIGINT ends at once and reports the interrupt.
    let ended = tokio::time::timeout(
        Duration::from_secs(5),
        exec.cooldown(Duration::from_secs(3600)),
    )
    .await
    .expect("cooldown ends promptly after SIGINT");
    assert!(!ended);
}

#[tokio::test]
async fn latched_executor_cooldown_wakes_on_sigint_during_the_pause() {
    let latch = SigintLatch::spawn();
    let signal = Arc::clone(latch.signal());
    let mut exec = LatchedProbeExecutor {
        inner: CountingExecutor { probes: 0 },
        latch: &latch,
    };
    let trigger = tokio::spawn(async move {
        tokio::time::sleep(Duration::from_millis(20)).await;
        signal.handle_sigint();
    });
    let ended = tokio::time::timeout(
        Duration::from_secs(5),
        exec.cooldown(Duration::from_secs(3600)),
    )
    .await
    .expect("cooldown ends promptly after SIGINT");
    assert!(!ended);
    // Without a SIGINT a short cooldown completes normally.
    let latch = SigintLatch::spawn();
    let mut exec = LatchedProbeExecutor {
        inner: CountingExecutor { probes: 0 },
        latch: &latch,
    };
    assert!(exec.cooldown(Duration::from_millis(1)).await);
    trigger.await.expect("trigger task");
}

fn parse(extra: &[&str]) -> FindLimitArgs {
    let mut argv = vec!["find-limit", "spec.yaml"];
    argv.extend_from_slice(extra);
    Cli::try_parse_from(argv).expect("parse").args
}

#[test]
fn flags_parse_into_search_config_with_adr_defaults() {
    let args = parse(&[]);
    let cfg = search_config(&args).unwrap();
    assert_eq!(cfg.start_rate, 10);
    assert_eq!(cfg.max_rate, 1_000);
    assert_eq!(cfg.step_duration, Duration::from_secs(10));
    assert_eq!(cfg.warmup, Duration::from_secs(2));
    assert_eq!(cfg.cooldown, Duration::from_secs(2));
    assert_eq!(cfg.max_total_duration, Duration::from_secs(600));
    assert_eq!(cfg.health, GeneratorHealthGate::default());
    assert!(cfg.validate().is_ok());

    let args = parse(&[
        "--start-rate",
        "50",
        "--max-rate",
        "400",
        "--step-duration",
        "1500ms",
        "--warmup",
        "0s",
        "--cooldown",
        "250ms",
        "--precision",
        "0.1",
        "--max-probes",
        "7",
        "--max-total-duration",
        "2m",
        "--max-dispatch-lag-ms",
        "250",
        "--max-dropped-pct",
        "5",
        "--runs-dir",
        "runs",
        "--tag",
        "a,b",
    ]);
    let cfg = search_config(&args).unwrap();
    assert_eq!(cfg.start_rate, 50);
    assert_eq!(cfg.max_rate, 400);
    assert_eq!(cfg.step_duration, Duration::from_millis(1_500));
    assert_eq!(cfg.warmup, Duration::ZERO);
    assert_eq!(cfg.cooldown, Duration::from_millis(250));
    assert_eq!(cfg.precision, 0.1);
    assert_eq!(cfg.max_probes, 7);
    assert_eq!(cfg.max_total_duration, Duration::from_secs(120));
    assert_eq!(cfg.health.max_dispatch_lag_p99_ms, 250.0);
    assert_eq!(cfg.health.max_dropped_ratio, 0.05);
    assert_eq!(args.tag, vec!["a", "b"]);

    let alias_args = parse(&["--output-json", "cap.json"]);
    assert_eq!(alias_args.output, Some(PathBuf::from("cap.json")));
}

#[test]
fn bad_flags_are_usage_errors() {
    assert!(search_config(&parse(&["--step-duration", "ten"])).is_err());
    assert!(search_config(&parse(&["--max-dropped-pct", "150"])).is_err());
    // --tag without --runs-dir is rejected by clap.
    let mut argv = vec!["find-limit", "spec.yaml", "--tag", "x"];
    assert!(Cli::try_parse_from(argv.drain(..)).is_err());
    assert_eq!(
        execute_find_limit(&parse(&["--precision", "2"])),
        ExitCode::from(3)
    );
}

#[test]
fn exit_codes_follow_stop_reason() {
    let outcome = |reason, max| FindLimitOutcome {
        probes: Vec::new(),
        max_sustainable_rps: max,
        best_probe: None,
        first_failing_rps: None,
        stop_reason: reason,
        bottleneck: None,
        policy_max_rps: None,
        rate_ceiling: 1,
        elapsed: Duration::ZERO,
    };
    use FindLimitStopReason as S;
    for reason in [
        S::Converged,
        S::MaxProbes,
        S::MaxDuration,
        S::PolicyCeiling,
        S::SearchCeiling,
    ] {
        assert_eq!(
            exit_code_for_outcome(&outcome(reason, Some(5)), false),
            ExitCode::SUCCESS
        );
        // SIGINT always wins.
        assert_eq!(
            exit_code_for_outcome(&outcome(reason, Some(5)), true),
            ExitCode::from(130)
        );
    }
    assert_eq!(
        exit_code_for_outcome(&outcome(S::FailedAtStart, None), false),
        ExitCode::from(1)
    );
    assert_eq!(
        exit_code_for_outcome(&outcome(S::MaxProbes, None), false),
        ExitCode::from(1)
    );
    // Aborted without SIGINT = circuit breaker / cost cap -> 2; with SIGINT -> 130.
    assert_eq!(
        exit_code_for_outcome(&outcome(S::Aborted, Some(5)), false),
        ExitCode::from(2)
    );
    assert_eq!(
        exit_code_for_outcome(&outcome(S::Aborted, Some(5)), true),
        ExitCode::from(130)
    );
    assert_eq!(
        exit_code_for_outcome(&outcome(S::FailedAtStart, None), true),
        ExitCode::from(130)
    );
}

#[test]
fn post_interrupt_report_or_history_error_keeps_sigint_130() {
    assert_eq!(
        post_run_error_exit_code(true, exit_codes::INTERNAL),
        exit_codes::SIGINT
    );
    assert_eq!(
        post_run_error_exit_code(false, exit_codes::INTERNAL),
        exit_codes::INTERNAL
    );
}

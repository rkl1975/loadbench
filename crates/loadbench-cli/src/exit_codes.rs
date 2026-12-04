//! Frozen v1 CLI exit-code contract (`docs/compatibility-v1.md`, ADR-0016, issue #158).
//!
//! | Code | Meaning |
//! |------|---------|
//! | `0`   | Pass (also `compare` inconclusive) |
//! | `1`   | Threshold / check / feeder-exhausted / diff / compare regression |
//! | `2`   | Circuit-breaker (`abort_on`) abort, `--max-cost-usd` cost cap, cluster `--on-worker-drop abort` |
//! | `3`   | Config / schema / policy / SSRF / preflight / unsupported feature / invalid CLI args / `validate --strict` warnings |
//! | `4`   | Internal / I/O / cluster error |
//! | `130` | `SIGINT` (Ctrl-C) on every subcommand |
//!
//! SIGINT is detected only through [`ShutdownSignal::sigint_triggered`]: a run's own signal or a
//! [`SigintLatch`]. Never infer it from summary flags.

use std::process::ExitCode;
use std::sync::Arc;

use loadbench_core::engine::ShutdownSignal;
use loadbench_core::transport::ShutdownController;

/// Run passed (and `compare` was inconclusive).
pub(crate) const SUCCESS: u8 = 0;
/// Threshold / check / feeder exhausted / baseline diff / compare regression.
pub(crate) const FAILED: u8 = 1;
/// Circuit-breaker (`abort_on`) abort, LLM cost cap, cluster `--on-worker-drop abort`.
pub(crate) const ABORTED: u8 = 2;
/// Configuration, schema, policy, SSRF, preflight, unsupported feature, invalid CLI arguments,
/// or `validate --strict` warnings.
pub(crate) const CONFIG: u8 = 3;
/// Internal, I/O or cluster error.
pub(crate) const INTERNAL: u8 = 4;
/// Interrupted by `SIGINT` / Ctrl-C (`128 + 2`).
pub(crate) const SIGINT: u8 = 130;

/// Every frozen v1 exit code, in ascending order.
#[cfg(test)]
pub(crate) const ALL: [u8; 6] = [SUCCESS, FAILED, ABORTED, CONFIG, INTERNAL, SIGINT];

/// Convert a contract code into a process [`ExitCode`].
pub(crate) fn exit(code: u8) -> ExitCode {
    ExitCode::from(code)
}

/// Final exit code of a load run (`run`, one `schedule` iteration).
///
/// Precedence: `SIGINT` (`130`) wins over a circuit-breaker / cost-cap abort (`2`), which wins
/// over an error surfaced after some runs completed (`late_error`, `3`/`4`), which wins over a
/// threshold / feeder-exhausted / baseline failure (`1`). Otherwise `0`.
///
/// SIGINT wins because the operator explicitly interrupted the process: shells and CI runners
/// treat `130` as "cancelled", and any concurrent breaker trip is still visible in the report.
#[must_use]
pub(crate) fn load_run_exit_code(
    sigint: bool,
    aborted: bool,
    late_error: Option<u8>,
    failed: bool,
) -> u8 {
    if sigint {
        SIGINT
    } else if aborted {
        ABORTED
    } else if let Some(code) = late_error {
        code
    } else if failed {
        FAILED
    } else {
        SUCCESS
    }
}

/// Process-wide `SIGINT` latch for commands whose runners are owned by `loadbench-core`
/// (`find-limit` probes and cooldowns, `replay`, `run --repeat` cooldowns, `schedule` cron waits).
///
/// It is a [`ShutdownSignal`] fed by an OS `SIGINT` listener, so detection still goes through
/// [`ShutdownSignal::sigint_triggered`]. Tokio delivers every `SIGINT` to all registered
/// listeners, so the latch observes it alongside any listener a runner installs. The listener
/// is registered synchronously in [`SigintLatch::spawn`] (no window where a `SIGINT` is missed)
/// and aborted on drop.
pub(crate) struct SigintLatch {
    signal: Arc<ShutdownSignal>,
    task: tokio::task::JoinHandle<()>,
}

impl SigintLatch {
    /// Install the latch. Must be called from within a Tokio runtime.
    pub(crate) fn spawn() -> Self {
        Self::spawn_with_shutdown(ShutdownController::new())
    }

    /// Install the latch; the first `SIGINT` also triggers `workload` (graceful stop), the
    /// second triggers a hard stop.
    pub(crate) fn spawn_with_shutdown(workload: Arc<ShutdownController>) -> Self {
        let signal = ShutdownSignal::new(workload, ShutdownController::new());
        let listener_signal = Arc::clone(&signal);
        #[cfg(unix)]
        let task = {
            let stream =
                tokio::signal::unix::signal(tokio::signal::unix::SignalKind::interrupt()).ok();
            tokio::spawn(async move {
                let Some(mut stream) = stream else {
                    return;
                };
                while stream.recv().await.is_some() {
                    listener_signal.handle_sigint();
                }
            })
        };
        #[cfg(not(unix))]
        let task = tokio::spawn(async move {
            while tokio::signal::ctrl_c().await.is_ok() {
                listener_signal.handle_sigint();
            }
        });
        Self { signal, task }
    }

    /// Whether a `SIGINT` has been received since the latch was installed.
    #[must_use]
    pub(crate) fn triggered(&self) -> bool {
        self.signal.sigint_triggered()
    }

    /// The underlying [`ShutdownSignal`] (tests simulate `SIGINT` through it).
    #[cfg(test)]
    #[must_use]
    pub(crate) fn signal(&self) -> &Arc<ShutdownSignal> {
        &self.signal
    }

    /// Resolve once a `SIGINT` has been received (immediately if one already was).
    pub(crate) async fn wait(&self) {
        let mut rx = self.signal.subscribe();
        while !self.signal.sigint_triggered() {
            if rx.changed().await.is_err() {
                // Sender lives in `self.signal`; unreachable while `self` is borrowed.
                std::future::pending::<()>().await;
            }
        }
    }
}

impl Drop for SigintLatch {
    fn drop(&mut self) {
        self.task.abort();
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn frozen_v1_exit_codes_are_0_1_2_3_4_130() {
        assert_eq!(ALL, [0, 1, 2, 3, 4, 130]);
        assert_eq!(
            (SUCCESS, FAILED, ABORTED, CONFIG, INTERNAL, SIGINT),
            (0, 1, 2, 3, 4, 130)
        );
        assert_eq!(exit(SIGINT), ExitCode::from(130));
        assert_eq!(exit(SUCCESS), ExitCode::SUCCESS);
    }

    #[test]
    fn load_run_exit_code_precedence() {
        // pass
        assert_eq!(load_run_exit_code(false, false, None, false), 0);
        // thresholds / feeder exhausted / baseline regression
        assert_eq!(load_run_exit_code(false, false, None, true), 1);
        // circuit breaker / cost cap
        assert_eq!(load_run_exit_code(false, true, None, false), 2);
        assert_eq!(load_run_exit_code(false, true, None, true), 2);
        assert_eq!(load_run_exit_code(false, true, Some(4), true), 2);
        // late errors after completed runs
        assert_eq!(load_run_exit_code(false, false, Some(3), true), 3);
        assert_eq!(load_run_exit_code(false, false, Some(4), false), 4);
        // SIGINT
        assert_eq!(load_run_exit_code(true, false, None, false), 130);
        assert_eq!(load_run_exit_code(true, false, None, true), 130);
        assert_eq!(load_run_exit_code(true, false, Some(4), true), 130);
        // SIGINT + breaker: SIGINT wins.
        assert_eq!(load_run_exit_code(true, true, None, true), 130);
    }

    #[tokio::test]
    async fn sigint_latch_reports_only_genuine_sigint() {
        let latch = SigintLatch::spawn();
        assert!(!latch.triggered());
        // Internal graceful / hard stops are not SIGINT.
        latch.signal().trigger_graceful_stop();
        latch.signal().trigger_hard_stop();
        assert!(!latch.triggered());
        latch.signal().handle_sigint();
        assert!(latch.triggered());
        tokio::time::timeout(std::time::Duration::from_secs(5), latch.wait())
            .await
            .expect("wait resolves immediately after SIGINT");
    }

    #[tokio::test]
    async fn sigint_latch_wait_wakes_on_later_sigint() {
        let latch = Arc::new(SigintLatch::spawn());
        let signal = Arc::clone(latch.signal());
        let trigger = tokio::spawn(async move {
            tokio::time::sleep(std::time::Duration::from_millis(20)).await;
            signal.handle_sigint();
        });
        tokio::time::timeout(std::time::Duration::from_secs(5), latch.wait())
            .await
            .expect("wait resolves after a later SIGINT");
        assert!(latch.triggered());
        trigger.await.expect("trigger task");
    }
}

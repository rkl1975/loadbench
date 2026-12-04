//! Frozen v1 CLI exit-code contract (`docs/compatibility-v1.md`, ADR-0016, issue #158).
//!
//! | Code | Meaning |
//! |------|---------|
//! | `0`   | Pass (also `compare` inconclusive) |
//! | `1`   | Threshold / check / feeder-exhausted / diff / compare regression |
//! | `2`   | Circuit-breaker (`abort_on`) abort, `--max-cost-usd` cost cap, cluster `--on-worker-drop abort` |
//! | `3`   | Config / schema / policy / SSRF / preflight / unsupported feature / invalid CLI args / `validate --strict` warnings |
//! | `4`   | Internal / I/O / cluster error |
//! | `130` | `SIGINT` (Ctrl-C) on the load-running subcommands: `run`, `schedule`, `find-limit`, `replay`, `coordinator --spec` |
//!
//! `130` covers the subcommands that run load (incl. the Ctrl+C key in the interactive TUI). The
//! server modes are outside it (D4): `ui`, `worker`, and `coordinator` without `--spec` treat
//! Ctrl-C as a graceful shutdown and exit `0`; `mcp` installs no `SIGINT` handler, so the default
//! signal action kills it (shells report `130`).
//!
//! On `run`, `schedule`, and `find-limit` the first `SIGINT` starts a graceful stop (teardown
//! runs); a second `SIGINT` — or a `SIGINT` that arrives after the run is already stopping
//! (circuit breaker / cost cap / feeder exhaustion / operator `q`/`x` / `find-limit` deadline) —
//! forces a hard stop that skips the remaining teardown (D11). The exit code is `130` either way.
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

/// Stderr note printed when a `SIGINT` (`130`) supersedes a circuit-breaker / cost-cap abort
/// (`2`) in the same run: the exit code alone would hide that the breaker also tripped.
pub(crate) const SIGINT_SUPERSEDES_ABORT_NOTE: &str =
    "note: circuit breaker also tripped; exit 2 superseded by SIGINT (130)";

/// The [`SIGINT_SUPERSEDES_ABORT_NOTE`] when both a `SIGINT` and an abort happened, else `None`.
#[must_use]
pub(crate) fn sigint_supersedes_abort_note(sigint: bool, aborted: bool) -> Option<&'static str> {
    (sigint && aborted).then_some(SIGINT_SUPERSEDES_ABORT_NOTE)
}

/// Print [`SIGINT_SUPERSEDES_ABORT_NOTE`] to stderr when both a `SIGINT` and an abort happened.
pub(crate) fn print_sigint_supersedes_abort_note(sigint: bool, aborted: bool) {
    if let Some(note) = sigint_supersedes_abort_note(sigint, aborted) {
        eprintln!("{note}");
    }
}

/// Process-wide `SIGINT` latch for commands whose runners are owned by `loadbench-core`
/// (`find-limit` probes and cooldowns, `replay`, `run --repeat` cooldowns, `schedule` cron waits).
///
/// It is a [`ShutdownSignal`] fed by an OS `SIGINT` listener, so detection still goes through
/// [`ShutdownSignal::sigint_triggered`]. Tokio delivers every `SIGINT` to all registered
/// listeners, so the latch observes it alongside any listener a runner installs. The listener
/// is aborted on drop.
///
/// On Unix the listener is registered synchronously in [`SigintLatch::spawn`], so there is no
/// window in which a `SIGINT` is missed once `spawn` returns. If that registration fails, the
/// error is reported on stderr and the latch never triggers (the process keeps the default
/// `SIGINT` action). On other platforms the `ctrl_c()` listener is registered when the spawned
/// task first runs, and re-registered after each Ctrl-C: a Ctrl-C delivered before the task has
/// been polled, or between two deliveries, can be missed.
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
        let task = spawn_sigint_listener(
            tokio::signal::unix::signal(tokio::signal::unix::SignalKind::interrupt()),
            listener_signal,
        );
        #[cfg(not(unix))]
        let task = tokio::spawn(ctrl_c_loop(listener_signal));
        Self { signal, task }
    }

    /// Forward every `SIGINT` this latch has seen or will see (1st = graceful stop, 2nd = hard
    /// stop) to `target`, e.g. a runner whose own listener is not installed (`run` with or without
    /// the TUI, `schedule` iterations, `find-limit` probes). Use it only where `target` has no
    /// listener of its own, or every `SIGINT` is counted twice. Stops when the guard is dropped.
    pub(crate) fn forward_to(&self, target: Arc<ShutdownSignal>) -> SigintForwarder {
        forward_sigints(Arc::clone(&self.signal), target)
    }

    /// A cloneable handle for forwarding from `'static` contexts (e.g. a runner factory).
    #[must_use]
    pub(crate) fn source(&self) -> Arc<ShutdownSignal> {
        Arc::clone(&self.signal)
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

/// Stderr warning when the `SIGINT` handler cannot be registered.
fn sigint_registration_warning(err: &std::io::Error) -> String {
    format!(
        "warning: failed to register a SIGINT handler ({err}); Ctrl-C keeps the default signal \
         action (the process is killed; shells report 130)"
    )
}

/// Listen on a registered `SIGINT` stream. If registration failed, report the error on stderr
/// and return an already-finished task: falling back to [`tokio::signal::ctrl_c`] would fail the
/// same way on Unix (it registers the same handler), so it could only hide the error.
#[cfg(unix)]
fn spawn_sigint_listener(
    registration: std::io::Result<tokio::signal::unix::Signal>,
    signal: Arc<ShutdownSignal>,
) -> tokio::task::JoinHandle<()> {
    match registration {
        Ok(mut stream) => tokio::spawn(async move {
            while stream.recv().await.is_some() {
                signal.handle_sigint();
            }
        }),
        Err(err) => {
            eprintln!("{}", sigint_registration_warning(&err));
            tokio::spawn(async {})
        }
    }
}

#[cfg(not(unix))]
async fn ctrl_c_loop(signal: Arc<ShutdownSignal>) {
    loop {
        match tokio::signal::ctrl_c().await {
            Ok(()) => signal.handle_sigint(),
            Err(err) => {
                eprintln!("{}", sigint_registration_warning(&err));
                return;
            }
        }
    }
}

/// Guard of a [`SigintLatch::forward_to`] task; aborts forwarding on drop.
pub(crate) struct SigintForwarder(tokio::task::JoinHandle<()>);

impl Drop for SigintForwarder {
    fn drop(&mut self) {
        self.0.abort();
    }
}

/// Forward `source`'s `SIGINT`s (one `handle_sigint` per stage it reached through a genuine
/// `SIGINT`) to `target`. `SIGINT`s already received are forwarded synchronously, before this
/// returns, so a caller that forwards and then starts a run never misses one.
///
/// Precondition: `source`'s stage is advanced **only** by [`ShutdownSignal::handle_sigint`]
/// (as for a [`SigintLatch`]). The number of `SIGINT`s is derived from the stage once
/// `sigint_triggered()` is set, so an internal graceful / hard stop on `source` would be
/// miscounted as a `SIGINT` if one followed it.
pub(crate) fn forward_sigints(
    source: Arc<ShutdownSignal>,
    target: Arc<ShutdownSignal>,
) -> SigintForwarder {
    let mut rx = source.subscribe();
    let mut forwarded = 0u8;
    let mut catch_up = move |rx: &mut tokio::sync::watch::Receiver<u8>| {
        let stage = *rx.borrow_and_update();
        let reached = if source.sigint_triggered() { stage } else { 0 };
        while forwarded < reached {
            target.handle_sigint();
            forwarded += 1;
        }
        forwarded >= 2
    };
    let done = catch_up(&mut rx);
    SigintForwarder(tokio::spawn(async move {
        if done {
            return;
        }
        while rx.changed().await.is_ok() {
            if catch_up(&mut rx) {
                break;
            }
        }
    }))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::Duration;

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

    #[test]
    fn sigint_supersedes_abort_note_only_when_both_happened() {
        assert_eq!(
            sigint_supersedes_abort_note(true, true),
            Some("note: circuit breaker also tripped; exit 2 superseded by SIGINT (130)")
        );
        assert_eq!(sigint_supersedes_abort_note(true, false), None);
        assert_eq!(sigint_supersedes_abort_note(false, true), None);
        assert_eq!(sigint_supersedes_abort_note(false, false), None);
    }

    fn fresh_signal() -> Arc<ShutdownSignal> {
        ShutdownSignal::new(ShutdownController::new(), ShutdownController::new())
    }

    #[tokio::test]
    async fn forwarder_relays_first_and_second_sigint_but_not_internal_stops() {
        let latch = SigintLatch::spawn();
        let target = fresh_signal();
        let _fwd = latch.forward_to(Arc::clone(&target));
        // An internal (non-SIGINT) stop of the latch is never forwarded.
        latch.signal().trigger_graceful_stop();
        tokio::task::yield_now().await;
        assert_eq!(target.stage(), 0);
        assert!(!target.sigint_triggered());

        let latch = SigintLatch::spawn();
        let mut rx = target.subscribe();
        let _fwd = latch.forward_to(Arc::clone(&target));
        latch.signal().handle_sigint();
        tokio::time::timeout(Duration::from_secs(5), rx.wait_for(|s| *s == 1))
            .await
            .expect("first SIGINT forwarded")
            .expect("watch open");
        assert!(target.sigint_triggered());
        latch.signal().handle_sigint();
        tokio::time::timeout(Duration::from_secs(5), rx.wait_for(|s| *s == 2))
            .await
            .expect("second SIGINT forwarded as a hard stop")
            .expect("watch open");
    }

    #[tokio::test]
    async fn forwarder_replays_an_already_received_sigint_synchronously() {
        let latch = SigintLatch::spawn();
        latch.signal().handle_sigint();
        let target = fresh_signal();
        let _fwd = latch.forward_to(Arc::clone(&target));
        // No await needed: the pending SIGINT reached the target before forward_to returned.
        assert!(target.sigint_triggered());
        assert_eq!(target.stage(), 1);
    }

    #[tokio::test]
    async fn dropping_the_forwarder_stops_forwarding() {
        let latch = SigintLatch::spawn();
        let target = fresh_signal();
        drop(latch.forward_to(Arc::clone(&target)));
        latch.signal().handle_sigint();
        tokio::time::sleep(Duration::from_millis(50)).await;
        assert!(!target.sigint_triggered());
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn failed_sigint_registration_is_reported_and_does_not_fake_a_listener() {
        let signal = fresh_signal();
        let task =
            spawn_sigint_listener(Err(std::io::Error::other("injected")), Arc::clone(&signal));
        tokio::time::timeout(Duration::from_secs(5), task)
            .await
            .expect("no listener task keeps running after a failed registration")
            .expect("task completes");
        assert!(!signal.sigint_triggered());
        let warning = sigint_registration_warning(&std::io::Error::other("injected"));
        assert!(warning.starts_with("warning: failed to register a SIGINT handler (injected)"));
        assert!(warning.contains("default signal action"), "{warning}");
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

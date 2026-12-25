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
//! SIGINT is detected only through [`loadbench_core::engine::ShutdownSignal::sigint_triggered`]:
//! a run's own signal or a [`SigintLatch`]. Never infer it from summary flags.

mod sigint;

use std::process::ExitCode;

pub(crate) use sigint::{SigintForwarder, SigintLatch, forward_sigints};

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

#[cfg(test)]
#[path = "exit_codes_tests.rs"]
mod tests;

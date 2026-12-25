//! SIGINT-latched probe executor wrapper and outcome exit-code mapping for `find-limit`.

use std::process::ExitCode;
use std::time::Duration;

use loadbench_core::engine::find_limit::{
    FindLimitOutcome, FindLimitStopReason, ProbeExecutor, ProbeObservation, ProbeRequest,
};

use crate::exit_codes::{self, SigintLatch};

/// Map a finished search to an exit code. `sigint` (from a [`SigintLatch`]) wins: core reports
/// both `SIGINT` and circuit-breaker trips as [`FindLimitStopReason::Aborted`].
pub(super) fn exit_code_for_outcome(outcome: &FindLimitOutcome, sigint: bool) -> ExitCode {
    exit_codes::exit(if sigint {
        exit_codes::SIGINT
    } else {
        match outcome.stop_reason {
            FindLimitStopReason::FailedAtStart => exit_codes::FAILED,
            FindLimitStopReason::Aborted => exit_codes::ABORTED,
            _ if outcome.max_sustainable_rps.is_none() => exit_codes::FAILED,
            _ => exit_codes::SUCCESS,
        }
    })
}

/// Why a probe of a [`LatchedProbeExecutor`] did not run to an observation.
#[derive(Debug)]
pub(super) enum LatchedProbeError<E> {
    /// A `SIGINT` was received before the probe started; it never ran.
    Interrupted,
    /// The wrapped executor failed.
    Probe(E),
}

/// [`ProbeExecutor`] wrapper that makes the process-wide [`SigintLatch`] authoritative for the
/// whole search, with no window where a `SIGINT` is missed: one received before a probe starts
/// skips it, one during a cooldown ends the cooldown (search stops as `aborted`), and one
/// during a probe reaches that probe's runner through the forwarder installed by the runner
/// factory (the probes run without listeners of their own, so nothing is counted twice).
pub(super) struct LatchedProbeExecutor<'a, X> {
    pub(super) inner: X,
    pub(super) latch: &'a SigintLatch,
}

impl<X> ProbeExecutor for LatchedProbeExecutor<'_, X>
where
    X: ProbeExecutor + Send,
    X::Error: Send,
{
    type Error = LatchedProbeError<X::Error>;

    async fn run_probe(&mut self, request: &ProbeRequest) -> Result<ProbeObservation, Self::Error> {
        if self.latch.triggered() {
            return Err(LatchedProbeError::Interrupted);
        }
        self.inner
            .run_probe(request)
            .await
            .map_err(LatchedProbeError::Probe)
    }

    async fn cooldown(&mut self, pause: Duration) -> bool {
        tokio::select! {
            completed = self.inner.cooldown(pause) => completed && !self.latch.triggered(),
            () = self.latch.wait() => false,
        }
    }

    fn elapsed(&self) -> Duration {
        self.inner.elapsed()
    }
}

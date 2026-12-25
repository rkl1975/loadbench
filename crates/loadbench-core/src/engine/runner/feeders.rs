//! Feeder row binding and sensitive-column tainting for `--smoke` and load iterations.

use std::sync::atomic::Ordering;

use crate::feeders::FeederOutcome;
use crate::metrics::error_ring::RawErrorSample;
use crate::safety::EphemeralTaintGuard;

use super::runtime::RunnerRuntime;
use super::types::{CompiledScenario, RunnerError};

pub(super) async fn bind_smoke_feeders(
    rt: &RunnerRuntime,
    ctx: &mut crate::feeders::template::TemplateContext,
    taint_guard: &mut EphemeralTaintGuard<'_>,
) -> Result<(), RunnerError> {
    for (name, feeder) in &rt.feeders {
        if let FeederOutcome::Row(row) = feeder.peek_row(0).await? {
            for val in row.sensitive_values() {
                taint_guard.add_ephemeral_secret(val);
            }
            ctx.insert_feeder_row(name, &row.values);
        }
    }
    Ok(())
}

/// Feeder binding outcome for one load iteration.
pub(super) enum FeederBindOutcome {
    Ready,
    StopIteration,
}

/// Phase 1 of [`execute_iteration`](super::iteration::execute_iteration): pull one row from each
/// configured feeder and bind it into the iteration's template context while tainting sensitive
/// columns.
pub(super) async fn bind_iteration_feeders(
    rt: &RunnerRuntime,
    scenario: &CompiledScenario,
    vu_id: usize,
    ctx: &mut crate::feeders::template::TemplateContext,
    taint_guard: &mut EphemeralTaintGuard<'_>,
) -> FeederBindOutcome {
    for (feeder_name, feeder) in &rt.feeders {
        match feeder.next_row(vu_id).await {
            Ok(FeederOutcome::Row(row)) => {
                for val in row.sensitive_values() {
                    taint_guard.add_ephemeral_secret(val);
                }
                ctx.insert_feeder_row(feeder_name, &row.values);
            }
            Ok(FeederOutcome::ExhaustedStop) => {
                rt.shutdown_signal.trigger_graceful_stop();
                return FeederBindOutcome::StopIteration;
            }
            Ok(FeederOutcome::ExhaustedError) => {
                rt.feeder_exhausted_error.store(true, Ordering::SeqCst);
                rt.shutdown_signal.trigger_graceful_stop();
                return FeederBindOutcome::StopIteration;
            }
            Err(err) => {
                rt.error_ring.record_with_guard(
                    RawErrorSample {
                        scenario: &scenario.name,
                        step: "feeder",
                        method: "FEEDER",
                        url: feeder_name,
                        status: None,
                        error: &err.to_string(),
                        request_headers: &[],
                        request_body: None,
                        response_headers: &[],
                        response_body: None,
                        response_body_truncated: false,
                    },
                    taint_guard,
                );
                rt.feeder_exhausted_error.store(true, Ordering::SeqCst);
                rt.shutdown_signal.trigger_graceful_stop();
                return FeederBindOutcome::StopIteration;
            }
        }
    }
    FeederBindOutcome::Ready
}

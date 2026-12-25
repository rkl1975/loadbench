//! LLM execution sink, per-step LLM telemetry series, and LLM-aware stop handling.

use std::time::Duration;

use tokio::sync::watch;

use crate::engine::lifecycle::CompiledStep;
use crate::metrics::PhaseStamp;
#[cfg(feature = "llm")]
use crate::metrics::{MetricKey, StatusClass};
use crate::protocols::{SseConfig, SseStreamSummary, run_sse_stream};

#[cfg(feature = "llm")]
use crate::engine::runner::metrics_rec::{record_agg_sample, record_agg_samples};
use crate::engine::runner::runtime::RunnerRuntime;
#[cfg(feature = "llm")]
use crate::engine::runner::schedule_util::wait_for_hard_stop;
use crate::engine::runner::schedule_util::wait_for_stop;

use super::dispatch::SseAttemptError;

/// Run one SSE step. Steps carrying an LLM profile go through the single LLM choke point
/// ([`crate::engine::llm_exec::run_llm_call`]) and have their outcome folded into the run totals.
///
/// `stamp` is the dispatch-time phase stamp (`None` for smoke runs). LLM latency distributions
/// are only recorded when the phase records metrics; with a stamp, the per-step
/// `<step>:llm_ttft`, `<step>:llm_itl` and `<step>:llm_tpot` series are also recorded into the
/// run's [`crate::metrics::HistogramAggregator`].
///
/// Steps with `sse.agentic_loop` run a whole agent task ([`crate::engine::agentic`]); each of
/// its turns goes through the same choke point and the step result covers the whole task.
pub(super) async fn run_sse_or_llm(
    rt: &RunnerRuntime,
    step: &CompiledStep,
    cfg: &SseConfig,
    vu_id: u64,
    stamp: Option<PhaseStamp>,
) -> Result<SseStreamSummary, SseAttemptError> {
    #[cfg(feature = "llm")]
    if let Some(spec) = step.llm_spec() {
        // One sink for every LLM request of this step (single call or every agentic turn):
        // run telemetry (#113, phase-gated distributions + per-step series), the 3-phase cost
        // ledger (#120) and the graceful stop when the ledger trips.
        let on_exhausted = || rt.shutdown_signal.trigger_graceful_stop();
        let sink = RunnerLlmSink {
            rt,
            cfg,
            stamp,
            on_exhausted: &on_exhausted,
        };
        if let Some(limits) = step.agentic_limits() {
            // Multi-turn agent task: every turn still goes through `run_llm_call` with `sink`.
            // Tool calls go to the step's `tool_handlers` over the run's SSRF-pinned connector
            // (or placeholders).
            let dispatcher =
                step.tool_handlers()
                    .map(|handlers| crate::engine::tool_dispatch::ToolDispatcher {
                        handlers,
                        connector: &rt.protocol_connector,
                        vu_id,
                        redactor: Some(&rt.redactor),
                    });
            let tools: &dyn crate::engine::agentic::ToolExecutor = match &dispatcher {
                Some(d) => d,
                None => &crate::engine::agentic::PlaceholderToolExecutor,
            };
            let run = crate::engine::agentic::run_agentic_loop(
                rt.connector_for(step),
                cfg,
                vu_id,
                spec,
                limits,
                tools,
                &sink,
                &rt.agentic_stats,
            )
            .await;
            // A turn refused by the cost ledger or stopped by graceful stop sent nothing: treat it like a stop.
            if matches!(
                run.termination,
                crate::engine::agentic::AgenticTermination::BudgetRefused
                    | crate::engine::agentic::AgenticTermination::Cancelled
            ) {
                return Err(SseAttemptError::Interrupted);
            }
            return run.stream.map_err(SseAttemptError::Protocol);
        }
        let call =
            crate::engine::llm_exec::run_llm_call(rt.connector_for(step), cfg, vu_id, spec, &sink)
                .await;
        // A call refused by the cost ledger or skipped due to graceful stop sent nothing: treat it like a stop, not a failure.
        if call.outcome.budget_refused
            || (call.outcome.cancelled && rt.shutdown_signal.stage() >= 1)
        {
            return Err(SseAttemptError::Interrupted);
        }
        return call.stream.map_err(SseAttemptError::Protocol);
    }
    #[cfg(not(feature = "llm"))]
    let _ = stamp;
    run_sse_stream(rt.connector_for(step), cfg, vu_id)
        .await
        .map_err(SseAttemptError::Protocol)
}

/// The runner's [`LlmOutcomeSink`](crate::engine::llm_exec::LlmOutcomeSink) for one LLM step
/// execution: folds every outcome into the run telemetry (distributions only in phases that
/// record metrics, plus the per-step `<step>:llm_*` aggregator series), exposes the run's cost
/// ledger to the choke point and triggers the graceful stop when the ledger trips.
#[cfg(feature = "llm")]
struct RunnerLlmSink<'a> {
    rt: &'a RunnerRuntime,
    cfg: &'a SseConfig,
    /// Dispatch-time phase stamp (`None` for smoke runs: run-level telemetry only).
    stamp: Option<PhaseStamp>,
    on_exhausted: &'a (dyn Fn() + Send + Sync),
}

#[cfg(feature = "llm")]
impl crate::engine::llm_exec::LlmOutcomeSink for RunnerLlmSink<'_> {
    fn record(&self, outcome: &crate::protocols::llm::LlmCallOutcome) {
        let record_distributions = self.stamp.is_none_or(|s| s.record_metrics);
        self.rt
            .llm_stats
            .record_phased(outcome, record_distributions);
        if let Some(stamp) = self.stamp.filter(|s| s.record_metrics) {
            record_llm_step_series(self.rt, stamp, self.cfg, outcome);
        }
    }

    fn cost_ledger(&self) -> Option<&crate::safety::CostLedger> {
        Some(&self.rt.cost_ledger)
    }

    fn budget_exhausted(&self) {
        (self.on_exhausted)();
    }

    fn stop_requested(&self) -> bool {
        self.rt.shutdown_signal.stage() >= 1
    }

    fn stop_watch(&self) -> Option<watch::Receiver<u8>> {
        Some(self.rt.shutdown_signal.subscribe())
    }

    fn redactor(&self) -> Option<&crate::safety::Redactor> {
        Some(&self.rt.redactor)
    }
}

/// Record one LLM call's TTFT/ITL/TPOT into the per-step aggregator series (2xx only).
#[cfg(feature = "llm")]
fn record_llm_step_series(
    rt: &RunnerRuntime,
    stamp: PhaseStamp,
    cfg: &SseConfig,
    outcome: &crate::protocols::llm::LlmCallOutcome,
) {
    let Some(status) = outcome.status.filter(|s| (200..300).contains(s)) else {
        return;
    };
    let timings = outcome.timings();
    let key = |suffix: &str| MetricKey {
        scenario: cfg.scenario.clone(),
        step: format!("{}:{suffix}", cfg.step),
        status_class: StatusClass::from_status(Some(status)),
        phase_id: None,
    };
    let [ttft_s, itl_s, tpot_s] = crate::metrics::LLM_STEP_SERIES;
    if let Some(ttft) = timings.ttft {
        record_agg_sample(&rt.histogram_aggregator, stamp, key(ttft_s), ttft);
    }
    record_agg_samples(&rt.histogram_aggregator, stamp, &key(itl_s), &timings.itl);
    if let Some(tpot) = timings.tpot {
        record_agg_sample(&rt.histogram_aggregator, stamp, key(tpot_s), tpot);
    }
}

#[cfg(feature = "llm")]
async fn wait_for_llm_stop(rx: &mut watch::Receiver<u8>, graceful_stop: Duration) {
    wait_for_stop(rx).await;
    if *rx.borrow() >= 2 {
        return;
    }
    tokio::select! {
        biased;
        _ = wait_for_hard_stop(rx) => {}
        _ = tokio::time::sleep(graceful_stop) => {}
    }
}

pub(super) fn step_is_llm(step: &CompiledStep) -> bool {
    #[cfg(feature = "llm")]
    {
        step.llm_spec().is_some()
    }
    #[cfg(not(feature = "llm"))]
    {
        let _ = step;
        false
    }
}

pub(super) async fn wait_for_step_stop(
    rx: &mut watch::Receiver<u8>,
    is_llm: bool,
    graceful_stop: Duration,
) {
    #[cfg(feature = "llm")]
    if is_llm {
        wait_for_llm_stop(rx, graceful_stop).await;
        return;
    }
    #[cfg(not(feature = "llm"))]
    let _ = (is_llm, graceful_stop);
    wait_for_stop(rx).await;
}

//! Per-iteration execution loop, `max_rps` rate-limit gating, `abort_on`
//! evaluation, and interruptible `think_time` waits.

use std::sync::Arc;
use std::sync::atomic::Ordering;

use crate::metrics::{CounterDelta, PhaseStamp};

use super::dispatch::{
    LoadStepMode, StepDispatchFlow, StepExecCtx, StepExecutionMode, execute_step,
};
use super::feeders::{FeederBindOutcome, bind_iteration_feeders};
use super::metrics_rec::{AtomicCounterGuard, record_agg_counters, record_dispatch_lag};
use super::runtime::RunnerRuntime;
use super::schedule_util::wait_for_stop;
use super::types::CompiledScenarioStep;

/// Phase 2 of [`execute_iteration`]: enforce `max_rps` policy rate limit before dispatching a step.
/// Returns `true` when the step was throttled and should be skipped.
fn check_step_rate_limit(rt: &RunnerRuntime, stamp: PhaseStamp) -> bool {
    if rt.limiter.load().check().is_ok() {
        return false;
    }
    rt.policy_throttled_total.fetch_add(1, Ordering::Relaxed);
    record_agg_counters(
        &rt.histogram_aggregator,
        stamp,
        CounterDelta {
            policy_throttled_total: 1,
            ..Default::default()
        },
    );
    true
}

/// Phase 4 of [`execute_iteration`]: evaluate `abort_on` circuit breaker and execute `think_time`
/// with graceful-stop interruption. Returns `true` when the scenario loop should break.
async fn apply_post_step_controls(
    rt: &RunnerRuntime,
    step: &CompiledScenarioStep,
    step_failed: bool,
    aborted_by_extract: bool,
) -> bool {
    if aborted_by_extract {
        if let Some(tracker) = &rt.abort_on
            && tracker.record(true)
        {
            rt.shutdown_signal.trigger_graceful_stop();
        }
        return true;
    }

    if let Some(tracker) = &rt.abort_on
        && tracker.record(step_failed)
    {
        rt.shutdown_signal.trigger_graceful_stop();
        return true;
    }

    if let Some(think) = step.think_time {
        let dur = {
            let mut rng = rand::rng();
            think.sample(&mut rng)
        };
        if !dur.is_zero() {
            let mut sig_rx = rt.shutdown_signal.subscribe();
            tokio::select! {
                biased;
                _ = wait_for_stop(&mut sig_rx) => return true,
                _ = tokio::time::sleep(dur) => {}
            }
        }
    }
    false
}

pub(super) async fn execute_iteration(
    rt: Arc<RunnerRuntime>,
    mut iter_ctx: crate::engine::pacer::IterationContext,
    phase_id: u32,
    record_metrics: bool,
) {
    if rt.shutdown_signal.stage() >= 1 {
        tokio::task::yield_now().await;
        return;
    }
    record_dispatch_lag(&rt.dispatch_lag_hist, &iter_ctx, record_metrics);
    let _active_vu_guard = AtomicCounterGuard::enter(&rt.active_vus);
    let stamp = PhaseStamp {
        phase_id,
        record_metrics,
    };
    let scenario_idx = {
        let mut rng = rand::rng();
        rt.selector.select(&mut rng)
    };
    let scenario = &rt.scenarios[scenario_idx];
    let sc_metrics = &rt.scenario_metrics[scenario_idx];
    let vu_id = iter_ctx.vu_id;
    let cookies = rt.cookies.get_or_create(vu_id);

    let mut taint_guard = rt.redactor.ephemeral_guard();
    let mut ctx = (**rt.shared_vars.load()).clone();

    if matches!(
        bind_iteration_feeders(&rt, scenario, vu_id, &mut ctx, &mut taint_guard).await,
        FeederBindOutcome::StopIteration
    ) {
        return;
    }

    let mut step_idx = 0usize;
    let mut jump_count = 0usize;
    while step_idx < scenario.steps.len() {
        let step = &scenario.steps[step_idx];
        if rt.shutdown_signal.stage() >= 1 {
            break;
        }
        if check_step_rate_limit(&rt, stamp) {
            step_idx += 1;
            continue;
        }

        let mut step_failed = false;
        let mut aborted_by_extract = false;
        let mut exec_ctx = StepExecCtx {
            scenario,
            cookies: &cookies,
            ctx: &mut ctx,
            taint_guard: &mut taint_guard,
            step_idx: &mut step_idx,
            jump_count: &mut jump_count,
        };
        match execute_step(
            &rt,
            step,
            &mut exec_ctx,
            StepExecutionMode::Load(LoadStepMode {
                scenario_idx,
                sc_metrics,
                stamp,
                record_metrics,
                vu_id,
                iter_ctx: &mut iter_ctx,
                step_failed: &mut step_failed,
                aborted_by_extract: &mut aborted_by_extract,
            }),
        )
        .await
        {
            StepDispatchFlow::Continue => {}
            StepDispatchFlow::NextStep => continue,
            StepDispatchFlow::BreakLoop => break,
            #[cfg(feature = "protocols")]
            StepDispatchFlow::ReturnIteration => return,
        }

        if apply_post_step_controls(&rt, step, step_failed, aborted_by_extract).await {
            break;
        }
        step_idx += 1;
    }

    if rt.shutdown_signal.stage() >= 1 {
        tokio::task::yield_now().await;
        return;
    }

    rt.completed_iterations.fetch_add(1, Ordering::Relaxed);
}

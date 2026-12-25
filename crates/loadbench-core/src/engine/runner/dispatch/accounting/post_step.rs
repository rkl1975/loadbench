//! Shared `after_response` hook invocation, secret-tainting extraction, and check evaluation.

use std::sync::atomic::Ordering;

use serde_json::Value;

use crate::config::ExtractFailurePolicy;
use crate::metrics::CounterDelta;
use crate::safety::EphemeralTaintGuard;

use crate::engine::runner::error_rec::{record_step_error, record_step_error_with_count};
use crate::engine::runner::hooks::{
    HookResponse, HookStepControl, invoke_after_response, pairs_to_btree, template_ctx_to_btree,
};
use crate::engine::runner::metrics_rec::record_agg_counters;
use crate::engine::runner::runtime::RunnerRuntime;
use crate::engine::runner::taint_rec::{taint_and_apply_extracts, taint_secret_extracts};
use crate::engine::runner::types::{CompiledScenario, CompiledScenarioStep};

use super::types::{StepAccountingCtx, StepAccountingState, StepCheckResult, StepPostOutcome};

/// Shared `after_response` hook invocation used by both Load and Smoke modes.
#[allow(clippy::too_many_arguments)]
pub(super) fn invoke_step_after_response_hook(
    rt: &RunnerRuntime,
    scenario: &CompiledScenario,
    step: &CompiledScenarioStep,
    ctx: &mut crate::feeders::template::TemplateContext,
    taint_guard: &mut EphemeralTaintGuard<'_>,
    jump_count: &mut usize,
    hook_status: u16,
    resp_hdrs: &[(String, String)],
    resp_body_bytes: Option<&[u8]>,
    json_body: Option<&Value>,
    hook_taint_json_override: Option<&Value>,
    hook_body_override: Option<String>,
) -> Result<HookStepControl, String> {
    // Hooks can abort before extraction runs; taint secret extracts first.
    let taint_json = hook_taint_json_override.or(json_body);
    taint_secret_extracts(taint_guard, &step.compiled.extracts, resp_hdrs, taint_json);
    let body_str = hook_body_override.unwrap_or_else(|| {
        resp_body_bytes
            .map(|b| String::from_utf8_lossy(b).into_owned())
            .unwrap_or_default()
    });
    let hook_resp = HookResponse {
        status: hook_status,
        headers: pairs_to_btree(resp_hdrs),
        body: body_str,
        vars: template_ctx_to_btree(ctx),
    };
    invoke_after_response(
        rt,
        scenario,
        &step.hooks,
        hook_resp,
        ctx,
        taint_guard,
        jump_count,
    )
}

/// Shared secret-tainting extraction and check evaluation used by both Load and Smoke modes.
pub(super) fn evaluate_step_extracts_and_checks<F>(
    step: &CompiledScenarioStep,
    ctx: &mut crate::feeders::template::TemplateContext,
    taint_guard: &mut EphemeralTaintGuard<'_>,
    resp_hdrs: &[(String, String)],
    json_body: Option<&Value>,
    check_fn: F,
) -> (
    Option<crate::engine::lifecycle::LifecycleError>,
    StepCheckResult,
)
where
    F: FnOnce(Option<&Value>) -> StepCheckResult,
{
    // Extract and taint `secret: true` fields before recording any step errors
    // so check failures on the same step scrub raw secrets.
    let extract_err = taint_and_apply_extracts(
        taint_guard,
        ctx,
        &step.compiled.label,
        &step.compiled.extracts,
        json_body,
        resp_hdrs,
    );
    let check_res = check_fn(json_body);
    (extract_err, check_res)
}

#[allow(clippy::too_many_arguments)]
pub(super) fn run_after_response_hook(
    ac: &StepAccountingCtx<'_>,
    state: &mut StepAccountingState<'_, '_>,
    status_for_error: Option<u16>,
    hook_status: u16,
    resp_hdrs: &[(String, String)],
    resp_body_bytes: Option<&[u8]>,
    resp_body_truncated: bool,
    json_body: Option<&Value>,
    hook_taint_json_override: Option<&Value>,
    hook_body_override: Option<String>,
) -> Option<StepPostOutcome> {
    match invoke_step_after_response_hook(
        ac.rt,
        ac.scenario,
        ac.step,
        state.ctx,
        state.taint_guard,
        state.jump_count,
        hook_status,
        resp_hdrs,
        resp_body_bytes,
        json_body,
        hook_taint_json_override,
        hook_body_override,
    ) {
        Ok(HookStepControl::Proceed) => None,
        Ok(ctrl @ (HookStepControl::SkipStep | HookStepControl::JumpTo(_))) => {
            record_agg_counters(
                &ac.rt.histogram_aggregator,
                ac.stamp,
                CounterDelta {
                    http_reqs_total: ac.http_reqs_total,
                    retries_total: ac.retries_total,
                    http_req_failed: 0,
                    policy_throttled_total: 0,
                },
            );
            if let Some(tracker) = &ac.rt.abort_on
                && tracker.record(false)
            {
                ac.rt.shutdown_signal.trigger_graceful_stop();
                return Some(StepPostOutcome::BreakLoop);
            }
            match ctrl {
                HookStepControl::SkipStep => *state.step_idx += 1,
                HookStepControl::JumpTo(next_idx) => *state.step_idx = next_idx,
                HookStepControl::Proceed | HookStepControl::AbortIteration(_) => unreachable!(),
            }
            Some(StepPostOutcome::NextStep)
        }
        Ok(HookStepControl::AbortIteration(reason)) | Err(reason) => {
            record_step_error(
                ac.rt,
                ac.scenario_idx,
                state.taint_guard,
                &ac.scenario.name,
                &ac.step.compiled.label,
                ac.req_method,
                ac.url,
                status_for_error,
                &reason,
                ac.req_hdrs,
                ac.req_body_bytes,
                resp_hdrs,
                resp_body_bytes,
                resp_body_truncated,
            );
            record_agg_counters(
                &ac.rt.histogram_aggregator,
                ac.stamp,
                CounterDelta {
                    http_reqs_total: ac.http_reqs_total,
                    retries_total: ac.retries_total,
                    http_req_failed: 1,
                    policy_throttled_total: 0,
                },
            );
            if let Some(tracker) = &ac.rt.abort_on
                && tracker.record(true)
            {
                ac.rt.shutdown_signal.trigger_graceful_stop();
            }
            Some(StepPostOutcome::BreakLoop)
        }
    }
}

#[allow(clippy::too_many_arguments)]
pub(super) fn evaluate_checks_and_extracts<F>(
    ac: &StepAccountingCtx<'_>,
    state: &mut StepAccountingState<'_, '_>,
    status_for_error: Option<u16>,
    resp_hdrs: &[(String, String)],
    resp_body_bytes: Option<&[u8]>,
    err_resp_body: Option<&[u8]>,
    resp_body_truncated: bool,
    json_body: Option<&Value>,
    check_fn: F,
) -> StepPostOutcome
where
    F: FnOnce(Option<&Value>) -> StepCheckResult,
{
    let (extract_err, check_res) = evaluate_step_extracts_and_checks(
        ac.step,
        state.ctx,
        state.taint_guard,
        resp_hdrs,
        json_body,
        check_fn,
    );

    match check_res {
        StepCheckResult::Passed => {}
        StepCheckResult::CheckFailed(msg) => {
            *state.step_failed = true;
            ac.rt.check_failures_total.fetch_add(1, Ordering::Relaxed);
            record_step_error(
                ac.rt,
                ac.scenario_idx,
                state.taint_guard,
                &ac.scenario.name,
                &ac.step.compiled.label,
                ac.req_method,
                ac.url,
                status_for_error,
                &msg,
                ac.req_hdrs,
                ac.req_body_bytes,
                resp_hdrs,
                err_resp_body,
                resp_body_truncated,
            );
        }
        StepCheckResult::ProtocolStatusFailed(msg) => {
            *state.step_failed = true;
            record_step_error(
                ac.rt,
                ac.scenario_idx,
                state.taint_guard,
                &ac.scenario.name,
                &ac.step.compiled.label,
                ac.req_method,
                ac.url,
                status_for_error,
                &msg,
                ac.req_hdrs,
                ac.req_body_bytes,
                resp_hdrs,
                err_resp_body,
                resp_body_truncated,
            );
        }
    }

    if let Some(ext_err) = extract_err {
        let count_failure = !*state.step_failed;
        *state.step_failed = true;
        ac.rt.extract_failures_total.fetch_add(1, Ordering::Relaxed);
        record_step_error_with_count(
            ac.rt,
            ac.scenario_idx,
            count_failure,
            state.taint_guard,
            &ac.scenario.name,
            &ac.step.compiled.label,
            ac.req_method,
            ac.url,
            status_for_error,
            &ext_err.to_string(),
            ac.req_hdrs,
            ac.req_body_bytes,
            resp_hdrs,
            resp_body_bytes,
            resp_body_truncated,
        );
        if ac.scenario.on_extract_failure == ExtractFailurePolicy::AbortIteration {
            *state.aborted_by_extract = true;
        }
    }

    record_agg_counters(
        &ac.rt.histogram_aggregator,
        ac.stamp,
        CounterDelta {
            http_reqs_total: ac.http_reqs_total,
            retries_total: ac.retries_total,
            http_req_failed: u64::from(*state.step_failed),
            policy_throttled_total: 0,
        },
    );
    StepPostOutcome::Continue
}

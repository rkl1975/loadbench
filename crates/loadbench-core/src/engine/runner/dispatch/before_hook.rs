//! Unified `before_request` hook pipeline shared by smoke and load step executors.

use std::time::Instant;

use crate::engine::lifecycle::LifecycleError;
use crate::metrics::PhaseStamp;
use crate::safety::EphemeralTaintGuard;

use super::super::error_rec::record_pre_dispatch_hook_error;
use super::super::hooks::{
    HookRequest, HookStepControl, invoke_before_request, pairs_to_btree, template_ctx_to_btree,
};
use super::super::runtime::RunnerRuntime;
use super::super::types::{CompiledScenario, CompiledScenarioStep, SmokeStepTrace};
use super::types::StepDispatchFlow;

/// Inputs for the unified `before_request` hook pipeline.
pub(super) struct BeforeHookInput<'a> {
    pub(super) method: String,
    pub(super) url: String,
    pub(super) orig_path: String,
    pub(super) req_hdrs: &'a [(String, String)],
    pub(super) orig_body: String,
    pub(super) req_body_for_error: Option<&'a [u8]>,
}

pub(super) enum BeforeHookMode<'a> {
    Smoke {
        step_start: Instant,
        trace_steps: &'a mut Vec<SmokeStepTrace>,
        all_ok: &'a mut bool,
    },
    Load {
        scenario_idx: usize,
        stamp: PhaseStamp,
    },
}

#[allow(clippy::too_many_arguments)]
pub(super) fn run_before_request_hook<F>(
    rt: &RunnerRuntime,
    scenario: &CompiledScenario,
    step: &CompiledScenarioStep,
    ctx: &mut crate::feeders::template::TemplateContext,
    taint_guard: &mut EphemeralTaintGuard<'_>,
    step_idx: &mut usize,
    jump_count: &mut usize,
    mode: BeforeHookMode<'_>,
    input: BeforeHookInput<'_>,
    apply_mutation: F,
) -> Option<StepDispatchFlow>
where
    F: FnOnce(HookRequest) -> Result<(), LifecycleError>,
{
    let hook_req = HookRequest {
        method: input.method.clone(),
        path: input.orig_path,
        headers: pairs_to_btree(input.req_hdrs),
        body: input.orig_body,
        vars: template_ctx_to_btree(ctx),
    };
    let err_reason = match invoke_before_request(
        rt,
        scenario,
        &step.hooks,
        hook_req,
        ctx,
        taint_guard,
        jump_count,
    ) {
        Ok((mutated, HookStepControl::Proceed)) => match apply_mutation(mutated) {
            Ok(()) => return None,
            Err(err) => err.to_string(),
        },
        Ok((_, HookStepControl::SkipStep)) => {
            *step_idx += 1;
            return Some(StepDispatchFlow::NextStep);
        }
        Ok((_, HookStepControl::JumpTo(next_idx))) => {
            *step_idx = next_idx;
            return Some(StepDispatchFlow::NextStep);
        }
        Ok((_, HookStepControl::AbortIteration(reason))) | Err(reason) => reason,
    };

    match mode {
        BeforeHookMode::Smoke {
            step_start,
            trace_steps,
            all_ok,
        } => {
            *all_ok = false;
            trace_steps.push(SmokeStepTrace {
                scenario: scenario.name.clone(),
                step: taint_guard.scrub_url(&step.compiled.label),
                method: input.method,
                url: taint_guard.scrub_url(&input.url),
                status: None,
                duration_ms: step_start.elapsed().as_secs_f64() * 1000.0,
                request_headers: taint_guard.scrub_headers(input.req_hdrs),
                response_headers: Vec::new(),
                response_body_snippet: None,
                error: Some(taint_guard.scrub_str(&err_reason)),
            });
        }
        BeforeHookMode::Load {
            scenario_idx,
            stamp,
        } => {
            record_pre_dispatch_hook_error(
                rt,
                scenario_idx,
                stamp,
                taint_guard,
                scenario,
                step,
                &input.method,
                &input.url,
                &err_reason,
                input.req_hdrs,
                input.req_body_for_error,
            );
        }
    }
    Some(StepDispatchFlow::BreakLoop)
}

//! Smoke-mode post-response hook, extraction, check, and trace recording.

use serde_json::Value;

use crate::engine::runner::dispatch::{SmokeStepCtx, StepDispatchFlow};
use crate::engine::runner::hooks::HookStepControl;
use crate::engine::runner::types::SmokeStepTrace;
use crate::safety::EphemeralTaintGuard;

use super::post_step::{evaluate_step_extracts_and_checks, invoke_step_after_response_hook};
use super::types::{SmokeResponseOutcome, StepCheckResult};

/// Unified post-response hook, extraction, check, and trace recording for `--smoke` steps.
pub(in crate::engine::runner::dispatch) fn finish_smoke_response<F, S>(
    exec: &mut SmokeStepCtx<'_, '_>,
    outcome: SmokeResponseOutcome<'_, F, S>,
) -> StepDispatchFlow
where
    F: FnOnce(Option<&Value>) -> StepCheckResult,
    S: Fn(&EphemeralTaintGuard<'_>) -> Option<String>,
{
    let SmokeResponseOutcome {
        method,
        url,
        status,
        hook_status,
        duration_ms,
        req_hdrs,
        resp_hdrs,
        resp_body_bytes,
        json_body,
        hook_taint_json_override,
        hook_body_override,
        include_snippet_on_hook_abort,
        make_body_snip,
        check_fn,
    } = outcome;

    let mut after_jump: Option<usize> = None;
    let mut after_skip = false;
    if exec.st.hooks.has_after_response() {
        match invoke_step_after_response_hook(
            exec.rt,
            exec.sc,
            exec.st,
            exec.ctx,
            exec.taint_guard,
            exec.jump_count,
            hook_status,
            &resp_hdrs,
            resp_body_bytes,
            json_body.as_ref(),
            hook_taint_json_override.as_ref(),
            hook_body_override,
        ) {
            Ok(HookStepControl::Proceed) => {}
            Ok(HookStepControl::SkipStep) => {
                after_skip = true;
            }
            Ok(HookStepControl::JumpTo(next_idx)) => {
                after_jump = Some(next_idx);
            }
            Ok(HookStepControl::AbortIteration(reason)) | Err(reason) => {
                let snip = if include_snippet_on_hook_abort {
                    make_body_snip(exec.taint_guard)
                } else {
                    None
                };
                exec.push_response_error_trace(
                    method,
                    url,
                    status,
                    duration_ms,
                    req_hdrs,
                    &resp_hdrs,
                    snip,
                    &reason,
                );
                return StepDispatchFlow::BreakLoop;
            }
        }
    }

    let skip_eval = after_skip || after_jump.is_some();
    let mut step_err = None;
    if !skip_eval {
        let (extract_err, check_res) = evaluate_step_extracts_and_checks(
            exec.st,
            exec.ctx,
            exec.taint_guard,
            &resp_hdrs,
            json_body.as_ref(),
            check_fn,
        );
        match check_res {
            StepCheckResult::Passed => {}
            StepCheckResult::CheckFailed(msg) | StepCheckResult::ProtocolStatusFailed(msg) => {
                *exec.all_ok = false;
                step_err = Some(exec.taint_guard.scrub_str(&msg));
            }
        }
        if let Some(ext_err) = extract_err {
            *exec.all_ok = false;
            step_err = Some(exec.taint_guard.scrub_str(&ext_err.to_string()));
        }
    }

    exec.trace_steps.push(SmokeStepTrace {
        scenario: exec.sc.name.clone(),
        step: exec.taint_guard.scrub_url(&exec.st.compiled.label),
        method,
        url: exec.taint_guard.scrub_url(url),
        status,
        duration_ms,
        request_headers: exec.taint_guard.scrub_headers(req_hdrs),
        response_headers: exec.taint_guard.scrub_headers(&resp_hdrs),
        response_body_snippet: make_body_snip(exec.taint_guard),
        error: step_err,
    });
    if let Some(next_idx) = after_jump {
        *exec.step_idx = next_idx;
        return StepDispatchFlow::NextStep;
    }
    StepDispatchFlow::Continue
}

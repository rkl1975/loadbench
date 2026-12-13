//! HTTP/1.1 & HTTP/2 step executor (and HTTP/3 delegation) for `--smoke` and load iterations.

use std::sync::Arc;
use std::time::Instant;

use bytes::Bytes;
use http::{Method, Uri};
use serde_json::Value;

#[cfg(feature = "http3")]
use crate::config::SpecKind;
use crate::engine::lifecycle::{
    LifecycleError, evaluate_compiled_checks, execute_compiled_step, header_map_to_pairs,
    join_target_and_path,
};
use crate::engine::retry::{AttemptOutcome, execute_with_retry};
use crate::metrics::StatusClass;
use crate::transport::{RequestBody, TransportError};

use super::super::hooks::{
    HookRequest, HookResponse, HookStepControl, btree_to_header_map, invoke_after_response,
    invoke_before_request, pairs_to_btree, record_pre_dispatch_hook_error, template_ctx_to_btree,
};
use super::super::types::SmokeStepTrace;
use super::super::{
    parse_retry_after, taint_and_apply_extracts, taint_secret_extracts, taint_step_request_headers,
};
#[cfg(feature = "http3")]
use super::h3;
use super::{
    ExtraSeries, IterStepCtx, PrimaryLatencies, SmokeStepCtx, StepCheckResult, StepDispatchFlow,
    StepOutcome, StepSuccessOutcome,
};

pub(super) async fn execute_http_step_smoke(exec: &mut SmokeStepCtx<'_, '_>) -> StepDispatchFlow {
    let (mut req, mut url) = match exec
        .st
        .compiled
        .render_request(exec.st.compiled.target_base(&exec.rt.target_base), exec.ctx)
    {
        Ok(r) => r,
        Err(err) => {
            exec.push_error_trace(
                exec.st.compiled.method_str(),
                exec.st.compiled.target_base(&exec.rt.target_base),
                &[],
                &err.to_string(),
            );
            return StepDispatchFlow::BreakLoop;
        }
    };
    let mut req_hdrs = header_map_to_pairs(&req.headers);
    taint_step_request_headers(exec.rt, &req_hdrs, exec.taint_guard);

    if exec.st.hooks.has_before_request() {
        let orig_path = req
            .uri
            .path_and_query()
            .map_or_else(|| "/".to_string(), |pq| pq.as_str().to_string());
        let orig_body = match &req.body {
            RequestBody::Bytes(b) => String::from_utf8_lossy(b).into_owned(),
            _ => String::new(),
        };
        let hook_req = HookRequest {
            method: req.method.as_str().to_string(),
            path: orig_path.clone(),
            headers: pairs_to_btree(&req_hdrs),
            body: orig_body.clone(),
            vars: template_ctx_to_btree(exec.ctx),
        };
        match invoke_before_request(
            exec.rt,
            exec.sc,
            &exec.st.hooks,
            hook_req,
            exec.ctx,
            exec.taint_guard,
            exec.jump_count,
        ) {
            Ok((mutated, HookStepControl::Proceed)) => {
                let apply_res: Result<(), LifecycleError> = (|| {
                    req.method = Method::from_bytes(mutated.method.as_bytes()).map_err(|e| {
                        LifecycleError::InvalidMethod {
                            method: mutated.method.clone(),
                            detail: e.to_string(),
                        }
                    })?;
                    if mutated.path != orig_path {
                        url = join_target_and_path(
                            exec.st.compiled.target_base(&exec.rt.target_base),
                            &mutated.path,
                        );
                        req.uri = url.parse::<Uri>().map_err(|e| LifecycleError::InvalidUri {
                            uri: url.clone(),
                            detail: e.to_string(),
                        })?;
                    }
                    req.headers = btree_to_header_map(&mutated.headers)?;
                    if mutated.body != orig_body {
                        req.body = if mutated.body.is_empty() {
                            RequestBody::Empty
                        } else {
                            RequestBody::Bytes(Bytes::from(mutated.body))
                        };
                    }
                    Ok(())
                })();
                if let Err(err) = apply_res {
                    exec.push_error_trace(req.method.as_str(), &url, &req_hdrs, &err.to_string());
                    return StepDispatchFlow::BreakLoop;
                }
                req_hdrs = header_map_to_pairs(&req.headers);
            }
            Ok((_, HookStepControl::SkipStep)) => {
                *exec.step_idx += 1;
                return StepDispatchFlow::NextStep;
            }
            Ok((_, HookStepControl::JumpTo(next_idx))) => {
                *exec.step_idx = next_idx;
                return StepDispatchFlow::NextStep;
            }
            Ok((_, HookStepControl::AbortIteration(reason))) | Err(reason) => {
                exec.push_error_trace(req.method.as_str(), &url, &req_hdrs, &reason);
                return StepDispatchFlow::BreakLoop;
            }
        }
    }

    #[cfg(feature = "http3")]
    if exec.st.compiled.protocol == SpecKind::Http3
        && let Some(h3_client) = exec.rt.h3_client_for(&exec.st.compiled)
    {
        return h3::execute_h3_step_smoke(exec, h3_client, req, &url, &req_hdrs).await;
    }

    let req_method_str = req.method.as_str().to_string();
    match execute_compiled_step(
        &exec.rt.pool,
        0,
        0,
        req,
        Some(exec.cookies),
        exec.rt.ssrf_policy.as_ref(),
    )
    .await
    {
        Ok(resp) => {
            let status = resp.status.as_u16();
            let resp_hdrs = header_map_to_pairs(&resp.headers);
            let mut after_jump: Option<usize> = None;
            let mut after_skip = false;
            if exec.st.hooks.has_after_response() {
                // Hooks can abort before extraction runs; taint secret extracts first.
                taint_secret_extracts(
                    exec.taint_guard,
                    &exec.st.compiled.extracts,
                    &resp_hdrs,
                    serde_json::from_slice::<Value>(&resp.body).ok().as_ref(),
                );
                let hook_resp = HookResponse {
                    status,
                    headers: pairs_to_btree(&resp_hdrs),
                    body: String::from_utf8_lossy(&resp.body).into_owned(),
                    vars: template_ctx_to_btree(exec.ctx),
                };
                match invoke_after_response(
                    exec.rt,
                    exec.sc,
                    &exec.st.hooks,
                    hook_resp,
                    exec.ctx,
                    exec.taint_guard,
                    exec.jump_count,
                ) {
                    Ok(HookStepControl::Proceed) => {}
                    Ok(HookStepControl::SkipStep) => {
                        after_skip = true;
                    }
                    Ok(HookStepControl::JumpTo(next_idx)) => {
                        after_jump = Some(next_idx);
                    }
                    Ok(HookStepControl::AbortIteration(reason)) | Err(reason) => {
                        exec.push_response_error_trace(
                            req_method_str,
                            &url,
                            Some(status),
                            resp.duration.as_secs_f64() * 1000.0,
                            &req_hdrs,
                            &resp_hdrs,
                            None,
                            &reason,
                        );
                        return StepDispatchFlow::BreakLoop;
                    }
                }
            }

            let skip_eval = after_skip || after_jump.is_some();

            let mut step_err = None;
            if !skip_eval {
                let json_body: Option<Value> = serde_json::from_slice(&resp.body).ok();
                let extract_err = taint_and_apply_extracts(
                    exec.taint_guard,
                    exec.ctx,
                    &exec.st.compiled.label,
                    &exec.st.compiled.extracts,
                    json_body.as_ref(),
                    &resp_hdrs,
                );
                if let Err(chk_err) =
                    evaluate_compiled_checks(&exec.st.compiled.checks, status, json_body.as_ref())
                {
                    *exec.all_ok = false;
                    step_err = Some(exec.taint_guard.scrub_str(&chk_err.to_string()));
                } else if exec.st.compiled.checks.is_empty() && status >= 400 {
                    *exec.all_ok = false;
                    step_err = Some(format!("HTTP {status}"));
                }

                if let Some(ext_err) = extract_err {
                    *exec.all_ok = false;
                    step_err = Some(exec.taint_guard.scrub_str(&ext_err.to_string()));
                }
            }

            let body_snip = if resp.body.is_empty() {
                None
            } else {
                let s = String::from_utf8_lossy(&resp.body[..resp.body.len().min(1024)]);
                Some(exec.taint_guard.scrub_str(&s))
            };

            exec.trace_steps.push(SmokeStepTrace {
                scenario: exec.sc.name.clone(),
                step: exec.taint_guard.scrub_url(&exec.st.compiled.label),
                method: req_method_str,
                url: exec.taint_guard.scrub_url(&url),
                status: Some(status),
                duration_ms: resp.duration.as_secs_f64() * 1000.0,
                request_headers: exec.taint_guard.scrub_headers(&req_hdrs),
                response_headers: exec.taint_guard.scrub_headers(&resp_hdrs),
                response_body_snippet: body_snip,
                error: step_err,
            });
            if let Some(next_idx) = after_jump {
                *exec.step_idx = next_idx;
                return StepDispatchFlow::NextStep;
            }
            StepDispatchFlow::Continue
        }
        Err(err) => {
            exec.push_error_trace(req_method_str, &url, &req_hdrs, &err.to_string());
            StepDispatchFlow::BreakLoop
        }
    }
}

pub(super) async fn execute_http_step_iteration(
    exec: &mut IterStepCtx<'_, '_>,
) -> StepDispatchFlow {
    #[allow(unused_mut)]
    let (mut req, mut url) = match exec.step.compiled.render_request(
        exec.step.compiled.target_base(&exec.rt.target_base),
        exec.ctx,
    ) {
        Ok(r) => r,
        Err(err) => {
            exec.record_render_error(
                exec.step.compiled.method_str(),
                exec.step.compiled.target_base(&exec.rt.target_base),
                &err.to_string(),
            );
            return StepDispatchFlow::BreakLoop;
        }
    };

    let mut req_hdrs = header_map_to_pairs(&req.headers);
    taint_step_request_headers(exec.rt, &req_hdrs, exec.taint_guard);

    if exec.step.hooks.has_before_request() {
        let orig_path = req
            .uri
            .path_and_query()
            .map_or_else(|| "/".to_string(), |pq| pq.as_str().to_string());
        let orig_body = match &req.body {
            RequestBody::Bytes(b) => String::from_utf8_lossy(b).into_owned(),
            _ => String::new(),
        };
        let hook_req = HookRequest {
            method: req.method.as_str().to_string(),
            path: orig_path.clone(),
            headers: pairs_to_btree(&req_hdrs),
            body: orig_body.clone(),
            vars: template_ctx_to_btree(exec.ctx),
        };
        match invoke_before_request(
            exec.rt,
            exec.scenario,
            &exec.step.hooks,
            hook_req,
            exec.ctx,
            exec.taint_guard,
            exec.jump_count,
        ) {
            Ok((mutated, HookStepControl::Proceed)) => {
                let apply_res: Result<(), LifecycleError> = (|| {
                    req.method = Method::from_bytes(mutated.method.as_bytes()).map_err(|e| {
                        LifecycleError::InvalidMethod {
                            method: mutated.method.clone(),
                            detail: e.to_string(),
                        }
                    })?;
                    if mutated.path != orig_path {
                        url = join_target_and_path(
                            exec.step.compiled.target_base(&exec.rt.target_base),
                            &mutated.path,
                        );
                        req.uri = url.parse::<Uri>().map_err(|e| LifecycleError::InvalidUri {
                            uri: url.clone(),
                            detail: e.to_string(),
                        })?;
                    }
                    req.headers = btree_to_header_map(&mutated.headers)?;
                    if mutated.body != orig_body {
                        req.body = if mutated.body.is_empty() {
                            RequestBody::Empty
                        } else {
                            RequestBody::Bytes(Bytes::from(mutated.body))
                        };
                    }
                    Ok(())
                })();
                if let Err(err) = apply_res {
                    record_pre_dispatch_hook_error(
                        exec.rt,
                        exec.scenario_idx,
                        exec.stamp,
                        exec.taint_guard,
                        exec.scenario,
                        exec.step,
                        req.method.as_str(),
                        &url,
                        &err.to_string(),
                        &req_hdrs,
                        (!orig_body.is_empty()).then_some(orig_body.as_bytes()),
                    );
                    return StepDispatchFlow::BreakLoop;
                }
                req_hdrs = header_map_to_pairs(&req.headers);
            }
            Ok((_, HookStepControl::SkipStep)) => {
                *exec.step_idx += 1;
                return StepDispatchFlow::NextStep;
            }
            Ok((_, HookStepControl::JumpTo(next_idx))) => {
                *exec.step_idx = next_idx;
                return StepDispatchFlow::NextStep;
            }
            Ok((_, HookStepControl::AbortIteration(reason))) | Err(reason) => {
                record_pre_dispatch_hook_error(
                    exec.rt,
                    exec.scenario_idx,
                    exec.stamp,
                    exec.taint_guard,
                    exec.scenario,
                    exec.step,
                    req.method.as_str(),
                    &url,
                    &reason,
                    &req_hdrs,
                    (!orig_body.is_empty()).then_some(orig_body.as_bytes()),
                );
                return StepDispatchFlow::BreakLoop;
            }
        }
    }

    #[cfg(feature = "http3")]
    if exec.step.compiled.protocol == SpecKind::Http3
        && let Some(h3_client) = exec.rt.h3_client_for(&exec.step.compiled)
    {
        return h3::execute_h3_step_iteration(exec, h3_client, req, &url, &req_hdrs).await;
    }

    let req_method_str = req.method.as_str().to_string();
    let req_body_bytes = match &req.body {
        RequestBody::Bytes(b) => Some(b.as_ref()),
        _ => None,
    };

    let pool = Arc::clone(&exec.rt.pool);
    let ssrf = exec.rt.ssrf_policy.as_ref();
    let cookies_ref = Some(exec.cookies.as_ref());
    let vu_id = exec.vu_id;
    let attempt_start = Instant::now();
    let retry_res = execute_with_retry(exec.scenario.retry_policy.as_ref(), |_attempt| {
        let req = req.clone();
        let pool = Arc::clone(&pool);
        async move {
            let r = execute_compiled_step(&pool, vu_id as u64, vu_id, req, cookies_ref, ssrf).await;
            let outcome = match &r {
                Ok(resp) => AttemptOutcome {
                    status: Some(resp.status.as_u16()),
                    retry_after: parse_retry_after(&resp.headers),
                    transport_error: false,
                },
                Err(_) => AttemptOutcome {
                    status: None,
                    retry_after: None,
                    transport_error: true,
                },
            };
            (r, outcome)
        }
    })
    .await;

    let checks = &exec.step.compiled.checks;
    let outcome = match retry_res.final_output {
        Ok(ref resp) => {
            let status = resp.status.as_u16();
            let resp_hdrs = header_map_to_pairs(&resp.headers);
            let json_body: Option<Value> = serde_json::from_slice(&resp.body).ok();
            StepOutcome::Success(StepSuccessOutcome {
                latencies: PrimaryLatencies::Single(resp.duration),
                status_class: StatusClass::from_status(Some(status)),
                status_for_error: Some(status),
                hook_status: status,
                extra_series: ExtraSeries::None,
                resp_hdrs,
                resp_body_bytes: Some(&resp.body),
                err_resp_body: Some(&resp.body),
                json_body,
                hook_taint_json_override: None,
                hook_body_override: None,
                check_fn: move |jb: Option<&Value>| {
                    if let Err(chk_err) = evaluate_compiled_checks(checks, status, jb) {
                        StepCheckResult::CheckFailed(chk_err.to_string())
                    } else if checks.is_empty() && status >= 400 {
                        StepCheckResult::ProtocolStatusFailed(format!("HTTP status {status}"))
                    } else {
                        StepCheckResult::Passed
                    }
                },
            })
        }
        Err(TransportError::Interrupted) => StepOutcome::Interrupted,
        Err(ref err) => StepOutcome::ProtocolError {
            status: None,
            status_class: StatusClass::TransportError,
            message: err.to_string(),
            resp_hdrs: Vec::new(),
            resp_body: None,
        },
    };
    exec.finish_outcome(
        &url,
        &req_method_str,
        &req_hdrs,
        req_body_bytes,
        attempt_start,
        retry_res.http_reqs_total,
        retry_res.retries_total,
        outcome,
    )
}

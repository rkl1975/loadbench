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

use super::super::helpers::{parse_retry_after, taint_step_request_headers};
use super::super::hooks::{HookRequest, btree_to_header_map};
#[cfg(feature = "http3")]
use super::h3;
use super::{
    BeforeHookInput, ExtraSeries, IterStepCtx, PrimaryLatencies, SmokeResponseOutcome,
    SmokeStepCtx, StepCheckResult, StepDispatchFlow, StepOutcome, StepSuccessOutcome,
};

fn apply_http_before_hook(
    req: &mut crate::transport::TransportRequest,
    url: &mut String,
    target_base: &str,
    orig_path: &str,
    orig_body: &str,
    mutated: HookRequest,
) -> Result<(), LifecycleError> {
    req.method = Method::from_bytes(mutated.method.as_bytes()).map_err(|e| {
        LifecycleError::InvalidMethod {
            method: mutated.method.clone(),
            detail: e.to_string(),
        }
    })?;
    if mutated.path != orig_path {
        *url = join_target_and_path(target_base, &mutated.path);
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
}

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
        let target_base = exec
            .st
            .compiled
            .target_base(&exec.rt.target_base)
            .to_string();
        let input = BeforeHookInput {
            method: req.method.as_str().to_string(),
            url: url.clone(),
            orig_path: orig_path.clone(),
            req_hdrs: &req_hdrs,
            orig_body: orig_body.clone(),
            req_body_for_error: None,
        };
        if let Some(flow) = exec.run_before_request_hook(input, |mutated| {
            apply_http_before_hook(
                &mut req,
                &mut url,
                &target_base,
                &orig_path,
                &orig_body,
                mutated,
            )
        }) {
            return flow;
        }
        req_hdrs = header_map_to_pairs(&req.headers);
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
            let json_body: Option<Value> = serde_json::from_slice(&resp.body).ok();
            let checks = &exec.st.compiled.checks;
            let body = &resp.body;
            exec.finish_response(SmokeResponseOutcome {
                method: req_method_str,
                url: &url,
                status: Some(status),
                hook_status: status,
                duration_ms: resp.duration.as_secs_f64() * 1000.0,
                req_hdrs: &req_hdrs,
                resp_hdrs,
                resp_body_bytes: Some(body),
                json_body,
                hook_taint_json_override: None,
                hook_body_override: None,
                include_snippet_on_hook_abort: false,
                make_body_snip: |guard| {
                    if body.is_empty() {
                        None
                    } else {
                        let s = String::from_utf8_lossy(&body[..body.len().min(1024)]);
                        Some(guard.scrub_str(&s))
                    }
                },
                check_fn: move |jb| {
                    if let Err(chk_err) = evaluate_compiled_checks(checks, status, jb) {
                        StepCheckResult::CheckFailed(chk_err.to_string())
                    } else if checks.is_empty() && status >= 400 {
                        StepCheckResult::ProtocolStatusFailed(format!("HTTP {status}"))
                    } else {
                        StepCheckResult::Passed
                    }
                },
            })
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
        let target_base = exec
            .step
            .compiled
            .target_base(&exec.rt.target_base)
            .to_string();
        let input = BeforeHookInput {
            method: req.method.as_str().to_string(),
            url: url.clone(),
            orig_path: orig_path.clone(),
            req_hdrs: &req_hdrs,
            orig_body: orig_body.clone(),
            req_body_for_error: (!orig_body.is_empty()).then_some(orig_body.as_bytes()),
        };
        if let Some(flow) = exec.run_before_request_hook(input, |mutated| {
            apply_http_before_hook(
                &mut req,
                &mut url,
                &target_base,
                &orig_path,
                &orig_body,
                mutated,
            )
        }) {
            return flow;
        }
        req_hdrs = header_map_to_pairs(&req.headers);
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

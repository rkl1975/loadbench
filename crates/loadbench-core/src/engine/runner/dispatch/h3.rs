//! HTTP/3 (QUIC) step executor for `--smoke` and load iterations.

use std::sync::Arc;
use std::time::Instant;

use serde_json::Value;

use crate::engine::lifecycle::{evaluate_compiled_checks, header_map_to_pairs};
use crate::engine::retry::{AttemptOutcome, execute_with_retry};
use crate::metrics::StatusClass;
use crate::protocols::{H3Client, H3Config, ProtocolError};
use crate::transport::{RequestBody, TransportRequest};

use super::super::hooks::{
    HookResponse, HookStepControl, invoke_after_response, pairs_to_btree, template_ctx_to_btree,
};
use super::super::types::SmokeStepTrace;
use super::super::{
    AtomicCounterGuard, parse_retry_after, taint_and_apply_extracts, taint_secret_extracts,
    truncate_utf8, wait_for_stop,
};
use super::{
    ExtraSeries, IterStepCtx, PrimaryLatencies, SmokeStepCtx, StepCheckResult, StepDispatchFlow,
    StepOutcome, StepSuccessOutcome,
};

enum H3AttemptError {
    Interrupted,
    Protocol(ProtocolError),
}

pub(super) async fn execute_h3_step_smoke(
    exec: &mut SmokeStepCtx<'_, '_>,
    h3_client: &Arc<H3Client>,
    req: TransportRequest,
    url: &str,
    req_hdrs: &[(String, String)],
) -> StepDispatchFlow {
    let h3_cfg = H3Config {
        uri: req.uri,
        method: req.method,
        headers: req.headers,
        body: match req.body {
            RequestBody::Bytes(b) => Some(b),
            _ => None,
        },
        scenario: exec.sc.name.clone(),
        step: exec.st.compiled.label.clone(),
    };
    let mut sig_rx = exec.rt.shutdown_signal.subscribe();
    let h3_res = tokio::select! {
        biased;
        _ = wait_for_stop(&mut sig_rx) => Err(H3AttemptError::Interrupted),
        res = h3_client.send_request(&h3_cfg, 0) => {
            res.map_err(H3AttemptError::Protocol)
        }
    };
    match h3_res {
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
                            h3_cfg.method.as_str(),
                            url,
                            Some(status),
                            resp.request_duration.as_secs_f64() * 1000.0,
                            req_hdrs,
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

            let body_text = if resp.body.is_empty() {
                None
            } else {
                let raw = String::from_utf8_lossy(&resp.body[..resp.body.len().min(512)]);
                let scrubbed = exec.taint_guard.scrub_str(&raw);
                Some(truncate_utf8(&scrubbed, 512).to_owned())
            };
            let alt_svc_strs: Vec<String> = resp
                .headers
                .get_all(http::header::ALT_SVC)
                .iter()
                .filter_map(|v| v.to_str().ok())
                .map(|s| exec.taint_guard.scrub_str(s))
                .collect();
            let summary_json = serde_json::json!({
                "negotiated_alpn": resp.negotiated_alpn,
                "quic_handshake_ms": resp.quic_handshake_duration.as_secs_f64() * 1000.0,
                "alt_svc": alt_svc_strs,
                "body": body_text,
            });
            let body_snip = serde_json::to_string(&summary_json)
                .ok()
                .map(|s| exec.taint_guard.scrub_str(truncate_utf8(&s, 1024)));

            exec.trace_steps.push(SmokeStepTrace {
                scenario: exec.sc.name.clone(),
                step: exec.taint_guard.scrub_url(&exec.st.compiled.label),
                method: h3_cfg.method.as_str().to_string(),
                url: exec.taint_guard.scrub_url(url),
                status: Some(status),
                duration_ms: resp.request_duration.as_secs_f64() * 1000.0,
                request_headers: exec.taint_guard.scrub_headers(req_hdrs),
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
            let err_msg = match err {
                H3AttemptError::Interrupted => "interrupted".to_string(),
                H3AttemptError::Protocol(e) => e.to_string(),
            };
            exec.push_error_trace(h3_cfg.method.as_str(), url, req_hdrs, &err_msg);
            StepDispatchFlow::BreakLoop
        }
    }
}

pub(super) async fn execute_h3_step_iteration(
    exec: &mut IterStepCtx<'_, '_>,
    h3_client: &Arc<H3Client>,
    req: TransportRequest,
    url: &str,
    req_hdrs: &[(String, String)],
) -> StepDispatchFlow {
    let req_body_owned = match &req.body {
        RequestBody::Bytes(b) => Some(b.clone()),
        _ => None,
    };
    let req_body_bytes = req_body_owned.as_deref();
    let req_method_str = req.method.as_str().to_string();
    let attempt_start = Instant::now();
    let vu_id = exec.vu_id;
    let scenario_name = exec.scenario.name.clone();
    let step_label = exec.step.compiled.label.clone();
    let retry_res = execute_with_retry(exec.scenario.retry_policy.as_ref(), |_attempt| {
        let rt = Arc::clone(exec.rt);
        let h3_client = Arc::clone(h3_client);
        let h3_cfg = H3Config {
            uri: req.uri.clone(),
            method: req.method.clone(),
            headers: req.headers.clone(),
            body: req_body_owned.clone(),
            scenario: scenario_name.clone(),
            step: step_label.clone(),
        };
        async move {
            let _in_flight_guard = AtomicCounterGuard::enter(&rt.protocol_in_flight);
            let mut sig_rx = rt.shutdown_signal.subscribe();
            let r = tokio::select! {
                biased;
                _ = wait_for_stop(&mut sig_rx) => Err(H3AttemptError::Interrupted),
                res = h3_client.send_request(&h3_cfg, vu_id as u64) => {
                    res.map_err(H3AttemptError::Protocol)
                }
            };
            let outcome = match &r {
                Ok(resp) => AttemptOutcome {
                    status: Some(resp.status.as_u16()),
                    retry_after: parse_retry_after(&resp.headers),
                    transport_error: false,
                },
                Err(H3AttemptError::Protocol(_)) => AttemptOutcome {
                    status: None,
                    retry_after: None,
                    transport_error: true,
                },
                Err(H3AttemptError::Interrupted) => AttemptOutcome {
                    status: None,
                    retry_after: None,
                    transport_error: false,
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
                latencies: PrimaryLatencies::Single(resp.request_duration),
                status_class: StatusClass::from_status(Some(status)),
                status_for_error: Some(status),
                hook_status: status,
                extra_series: ExtraSeries::QuicHandshake(resp.quic_handshake_duration),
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
        Err(H3AttemptError::Interrupted) => StepOutcome::Interrupted,
        Err(H3AttemptError::Protocol(ref err)) => StepOutcome::ProtocolError {
            status: None,
            status_class: StatusClass::TransportError,
            message: err.to_string(),
            resp_hdrs: Vec::new(),
            resp_body: None,
        },
    };
    exec.finish_outcome(
        url,
        &req_method_str,
        req_hdrs,
        req_body_bytes,
        attempt_start,
        retry_res.http_reqs_total,
        retry_res.retries_total,
        outcome,
    )
}

//! SSE step execution for `--smoke` and load iterations.

use std::sync::Arc;
use std::time::Instant;

use bytes::Bytes;
use http::{Method, Uri};
use serde_json::Value;

use crate::engine::lifecycle::{
    LifecycleError, evaluate_compiled_sse_checks, header_map_to_pairs, join_target_and_path,
};
use crate::engine::retry::{AttemptOutcome, execute_with_retry};
use crate::metrics::StatusClass;
use crate::protocols::{ProtocolError, SseConfig, SseStreamSummary};
use crate::safety::EphemeralTaintGuard;
use crate::util::text::truncate_utf8;

use crate::engine::runner::hooks::{HookRequest, btree_to_header_map};
use crate::engine::runner::metrics_rec::AtomicCounterGuard;
use crate::engine::runner::schedule_util::parse_retry_after;
use crate::engine::runner::taint_rec::taint_step_request_headers;

use super::super::{
    BeforeHookInput, ExtraSeries, IterStepCtx, PrimaryLatencies, SmokeResponseOutcome,
    SmokeStepCtx, StepCheckResult, StepDispatchFlow, StepOutcome, StepSuccessOutcome,
};
use super::llm_sink::{run_sse_or_llm, step_is_llm, wait_for_step_stop};

#[allow(clippy::too_many_arguments)]
fn apply_sse_before_hook(
    method: &mut Method,
    uri: &mut Uri,
    url: &mut String,
    req_headers: &mut http::HeaderMap,
    req_body: &mut Option<Bytes>,
    target_base: &str,
    orig_path: &str,
    orig_body: &str,
    mutated: HookRequest,
) -> Result<(), LifecycleError> {
    *method = Method::from_bytes(mutated.method.as_bytes()).map_err(|e| {
        LifecycleError::InvalidMethod {
            method: mutated.method.clone(),
            detail: e.to_string(),
        }
    })?;
    if mutated.path != orig_path {
        *url = join_target_and_path(target_base, &mutated.path);
        *uri = url.parse::<Uri>().map_err(|e| LifecycleError::InvalidUri {
            uri: url.clone(),
            detail: e.to_string(),
        })?;
    }
    *req_headers = btree_to_header_map(&mutated.headers)?;
    if mutated.body != orig_body {
        *req_body = if mutated.body.is_empty() {
            None
        } else {
            Some(Bytes::from(mutated.body))
        };
    }
    Ok(())
}

pub(super) enum SseAttemptError {
    Interrupted,
    Protocol(ProtocolError),
}

pub(in crate::engine::runner::dispatch) async fn execute_sse_step_smoke(
    exec: &mut SmokeStepCtx<'_, '_>,
    max_events: Option<usize>,
    collect_events: bool,
    graphql: bool,
) -> StepDispatchFlow {
    let (mut method, mut uri, mut req_headers, mut req_body, mut url) = match exec
        .st
        .compiled
        .render_sse_request(exec.st.compiled.target_base(&exec.rt.target_base), exec.ctx)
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
    let mut req_hdrs = header_map_to_pairs(&req_headers);
    taint_step_request_headers(exec.rt, &req_hdrs, exec.taint_guard);

    if exec.st.hooks.has_before_request() {
        let orig_path = uri
            .path_and_query()
            .map_or_else(|| "/".to_string(), |pq| pq.as_str().to_string());
        let orig_body = req_body
            .as_deref()
            .map(|b| String::from_utf8_lossy(b).into_owned())
            .unwrap_or_default();
        let target_base = exec
            .st
            .compiled
            .target_base(&exec.rt.target_base)
            .to_string();
        let input = BeforeHookInput {
            method: method.as_str().to_string(),
            url: url.clone(),
            orig_path: orig_path.clone(),
            req_hdrs: &req_hdrs,
            orig_body: orig_body.clone(),
            req_body_for_error: None,
        };
        if let Some(flow) = exec.run_before_request_hook(input, |mutated| {
            apply_sse_before_hook(
                &mut method,
                &mut uri,
                &mut url,
                &mut req_headers,
                &mut req_body,
                &target_base,
                &orig_path,
                &orig_body,
                mutated,
            )
        }) {
            return flow;
        }
        req_hdrs = header_map_to_pairs(&req_headers);
    }

    let req_method_str = method.as_str().to_string();
    let sse_cfg = SseConfig {
        uri,
        method,
        headers: req_headers,
        body: req_body,
        max_events,
        collect_events,
        graphql,
        scenario: exec.sc.name.clone(),
        step: exec.st.compiled.label.clone(),
    };
    let mut sig_rx = exec.rt.shutdown_signal.subscribe();
    let is_llm_step = step_is_llm(&exec.st.compiled);
    let sse_res = tokio::select! {
        biased;
        _ = wait_for_step_stop(&mut sig_rx, is_llm_step, exec.rt.graceful_stop) => Err(SseAttemptError::Interrupted),
        res = run_sse_or_llm(exec.rt, &exec.st.compiled, &sse_cfg, 0, None) => res,
    };

    match sse_res {
        Ok(summary) => {
            let status = summary.status.as_u16();
            let resp_hdrs = header_map_to_pairs(&summary.response_headers);
            let json_body = sse_summary_to_json(&summary);
            let resp_body_str = json_body
                .as_ref()
                .and_then(|v| serde_json::to_string(v).ok())
                .or_else(|| {
                    summary
                        .raw_error_body
                        .as_deref()
                        .map(|b| String::from_utf8_lossy(b).into_owned())
                })
                .unwrap_or_default();
            let checks = &exec.st.compiled.checks;
            let summary_ref = &summary;
            exec.finish_response(SmokeResponseOutcome {
                method: req_method_str,
                url: &url,
                status: Some(status),
                hook_status: status,
                duration_ms: summary.stream_duration.as_secs_f64() * 1000.0,
                req_hdrs: &req_hdrs,
                resp_hdrs,
                resp_body_bytes: None,
                json_body,
                hook_taint_json_override: None,
                hook_body_override: Some(resp_body_str),
                include_snippet_on_hook_abort: true,
                make_body_snip: |guard: &EphemeralTaintGuard<'_>| {
                    let last_event_data = summary_ref
                        .events
                        .last()
                        .and_then(|ev| std::str::from_utf8(&ev.data).ok())
                        .map(|s| {
                            let scrubbed = guard.scrub_str(s);
                            truncate_utf8(&scrubbed, 512).to_owned()
                        })
                        .or_else(|| {
                            summary_ref.raw_error_body.as_deref().map(|b| {
                                let raw = String::from_utf8_lossy(b);
                                // `protocols/sse.rs` caps `raw_error_body` at 4096 bytes.
                                let scrubbed = if b.len() >= 4096 {
                                    guard.scrub_truncated_str(&raw)
                                } else {
                                    guard.scrub_str(&raw)
                                };
                                truncate_utf8(&scrubbed, 512).to_owned()
                            })
                        });
                    let summary_json = serde_json::json!({
                        "events_total": summary_ref.events_total,
                        "ttfe_ms": summary_ref.ttfe.map(|d| d.as_secs_f64() * 1000.0),
                        "completed_cleanly": summary_ref.completed_cleanly,
                        "bytes_received": summary_ref.bytes_received,
                        "last_event_data": last_event_data,
                    });
                    serde_json::to_string(&summary_json)
                        .ok()
                        .map(|s| truncate_utf8(&guard.scrub_str(&s), 1024).to_owned())
                },
                check_fn: move |jb| {
                    if let Err(chk_err) = evaluate_compiled_sse_checks(
                        checks,
                        status,
                        summary_ref.events_total as usize,
                        jb,
                    ) {
                        StepCheckResult::CheckFailed(chk_err.to_string())
                    } else if !summary_ref.completed_cleanly {
                        StepCheckResult::ProtocolStatusFailed(
                            "SSE stream terminated prematurely".to_string(),
                        )
                    } else if checks.is_empty() && status >= 400 {
                        StepCheckResult::ProtocolStatusFailed(format!("HTTP {status}"))
                    } else {
                        StepCheckResult::Passed
                    }
                },
            })
        }
        Err(err) => {
            let err_msg = match err {
                SseAttemptError::Interrupted => "interrupted".to_string(),
                SseAttemptError::Protocol(e) => e.to_string(),
            };
            exec.push_error_trace(req_method_str, &url, &req_hdrs, &err_msg);
            StepDispatchFlow::BreakLoop
        }
    }
}

pub(in crate::engine::runner::dispatch) async fn execute_sse_step_iteration(
    exec: &mut IterStepCtx<'_, '_>,
    max_events: Option<usize>,
    collect_events: bool,
    graphql: bool,
) -> StepDispatchFlow {
    let (mut method, mut uri, mut req_headers, mut req_body, mut url) =
        match exec.step.compiled.render_sse_request(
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
    let mut req_hdrs = header_map_to_pairs(&req_headers);
    taint_step_request_headers(exec.rt, &req_hdrs, exec.taint_guard);

    if exec.step.hooks.has_before_request() {
        let orig_path = uri
            .path_and_query()
            .map_or_else(|| "/".to_string(), |pq| pq.as_str().to_string());
        let orig_body = req_body
            .as_deref()
            .map(|b| String::from_utf8_lossy(b).into_owned())
            .unwrap_or_default();
        let target_base = exec
            .step
            .compiled
            .target_base(&exec.rt.target_base)
            .to_string();
        let input = BeforeHookInput {
            method: method.as_str().to_string(),
            url: url.clone(),
            orig_path: orig_path.clone(),
            req_hdrs: &req_hdrs,
            orig_body: orig_body.clone(),
            req_body_for_error: (!orig_body.is_empty()).then_some(orig_body.as_bytes()),
        };
        if let Some(flow) = exec.run_before_request_hook(input, |mutated| {
            apply_sse_before_hook(
                &mut method,
                &mut uri,
                &mut url,
                &mut req_headers,
                &mut req_body,
                &target_base,
                &orig_path,
                &orig_body,
                mutated,
            )
        }) {
            return flow;
        }
        req_hdrs = header_map_to_pairs(&req_headers);
    }

    let req_method_str = method.as_str().to_string();
    let req_body_bytes = req_body.as_deref();

    let attempt_start = Instant::now();
    let is_llm_step = step_is_llm(&exec.step.compiled);
    let vu_id = exec.vu_id;
    let stamp = exec.stamp;
    let compiled = &exec.step.compiled;
    let scenario_name = exec.scenario.name.clone();
    let step_label = exec.step.compiled.label.clone();
    let retry_res = execute_with_retry(exec.scenario.retry_policy.as_ref(), |_attempt| {
        let rt = Arc::clone(exec.rt);
        let sse_cfg = SseConfig {
            uri: uri.clone(),
            method: method.clone(),
            headers: req_headers.clone(),
            body: req_body.clone(),
            max_events,
            collect_events,
            graphql,
            scenario: scenario_name.clone(),
            step: step_label.clone(),
        };
        async move {
            if rt.shutdown_signal.stage() >= 1 {
                return (
                    Err(SseAttemptError::Interrupted),
                    AttemptOutcome {
                        status: None,
                        retry_after: None,
                        transport_error: false,
                    },
                );
            }
            let _in_flight_guard = AtomicCounterGuard::enter(&rt.protocol_in_flight);
            let mut sig_rx = rt.shutdown_signal.subscribe();
            let r = tokio::select! {
                biased;
                _ = wait_for_step_stop(&mut sig_rx, is_llm_step, rt.graceful_stop) => Err(SseAttemptError::Interrupted),
                res = run_sse_or_llm(&rt, compiled, &sse_cfg, vu_id as u64, Some(stamp)) => res,
            };
            let stop_requested = rt.shutdown_signal.stage() >= 1;
            let outcome = match &r {
                Ok(summary) => AttemptOutcome {
                    status: Some(summary.status.as_u16()),
                    retry_after: parse_retry_after(&summary.response_headers),
                    transport_error: stop_requested && !summary.status.is_success(),
                },
                Err(SseAttemptError::Protocol(_)) => AttemptOutcome {
                    status: None,
                    retry_after: None,
                    transport_error: true,
                },
                Err(SseAttemptError::Interrupted) => AttemptOutcome {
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
    let sse_resp_body_vec: Option<Vec<u8>>;
    let outcome = match retry_res.final_output {
        Ok(ref summary) => {
            let status = summary.status.as_u16();
            let resp_hdrs = header_map_to_pairs(&summary.response_headers);
            let json_body = sse_summary_to_json(summary);
            sse_resp_body_vec = summary
                .raw_error_body
                .as_ref()
                .map(|b| b.to_vec())
                .or_else(|| json_body.as_ref().and_then(|v| serde_json::to_vec(v).ok()))
                .or_else(|| summary.events.last().map(|ev| ev.data.to_vec()));
            let resp_body_bytes = sse_resp_body_vec.as_deref();
            // `protocols/sse.rs` caps `raw_error_body` at 4096 bytes.
            let resp_body_truncated = summary
                .raw_error_body
                .as_ref()
                .is_some_and(|b| b.len() >= 4096);
            StepOutcome::Success(StepSuccessOutcome {
                latencies: PrimaryLatencies::Single(summary.stream_duration),
                status_class: StatusClass::from_status(Some(status)),
                status_for_error: Some(status),
                hook_status: status,
                extra_series: ExtraSeries::Sse {
                    ttfe: summary.ttfe,
                    inter_event_shard: &summary.inter_event_shard,
                },
                resp_hdrs,
                resp_body_bytes,
                err_resp_body: resp_body_bytes,
                resp_body_truncated,
                json_body,
                hook_taint_json_override: None,
                hook_body_override: None,
                check_fn: move |jb: Option<&Value>| {
                    if let Err(chk_err) = evaluate_compiled_sse_checks(
                        checks,
                        status,
                        summary.events_total as usize,
                        jb,
                    ) {
                        StepCheckResult::CheckFailed(chk_err.to_string())
                    } else if !summary.completed_cleanly {
                        StepCheckResult::ProtocolStatusFailed(
                            "SSE stream terminated prematurely".to_string(),
                        )
                    } else if checks.is_empty() && status >= 400 {
                        StepCheckResult::ProtocolStatusFailed(format!("HTTP status {status}"))
                    } else {
                        StepCheckResult::Passed
                    }
                },
            })
        }
        Err(SseAttemptError::Interrupted) => StepOutcome::Interrupted,
        Err(SseAttemptError::Protocol(ref err)) => StepOutcome::ProtocolError {
            status: None,
            status_class: StatusClass::TransportError,
            message: err.to_string(),
            resp_hdrs: Vec::new(),
            resp_body: None,
            resp_body_truncated: false,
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

fn sse_summary_to_json(summary: &SseStreamSummary) -> Option<Value> {
    let mut parsed_events = Vec::new();
    for ev in &summary.events {
        if let Ok(val) = serde_json::from_slice::<Value>(&ev.data) {
            parsed_events.push(val);
        }
    }
    match parsed_events.len() {
        0 => {
            if !summary.status.is_success() {
                summary
                    .raw_error_body
                    .as_deref()
                    .and_then(|b| serde_json::from_slice::<Value>(b).ok())
            } else {
                None
            }
        }
        1 => parsed_events.into_iter().next(),
        _ => Some(Value::Array(parsed_events)),
    }
}

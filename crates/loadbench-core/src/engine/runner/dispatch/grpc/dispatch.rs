//! gRPC step execution (unary and streaming) for `--smoke` and load iterations.

use std::sync::Arc;
use std::sync::atomic::Ordering;
use std::time::Instant;

use http::HeaderMap;
use serde_json::Value;

use crate::engine::lifecycle::{
    CompiledStep, CompiledStepKind, LifecycleError, evaluate_compiled_grpc_checks,
    evaluate_compiled_grpc_stream_checks, header_map_to_pairs, join_target_and_path,
};
use crate::engine::retry::{AttemptOutcome, execute_with_retry};
use crate::metrics::StatusClass;
use crate::protocols::{
    DynamicGrpcClient, GrpcJsonCallOutcome, GrpcStreamOptions, GrpcStreamOutcome, ProtocolError,
    grpc_code_to_status_class,
};
use crate::safety::EphemeralTaintGuard;
use crate::util::text::truncate_utf8;

use crate::engine::runner::error_rec::record_step_error;
use crate::engine::runner::hooks::{HookRequest, btree_to_header_map};
use crate::engine::runner::metrics_rec::AtomicCounterGuard;
use crate::engine::runner::schedule_util::wait_for_stop;
use crate::engine::runner::taint_rec::taint_step_request_headers;

use super::super::{
    BeforeHookInput, ExtraSeries, IterStepCtx, PrimaryLatencies, SmokeResponseOutcome,
    SmokeStepCtx, StepCheckResult, StepDispatchFlow, StepOutcome, StepSuccessOutcome,
};
use super::pool::{
    StreamRows, get_or_connect_grpc_client, invalidate_grpc_client, next_stream_rows,
};

#[allow(clippy::too_many_arguments)]
fn apply_grpc_before_hook(
    rpc_method: &mut String,
    url: &mut String,
    req_headers: &mut HeaderMap,
    req_json: &mut Value,
    target_base: &str,
    step_label: &str,
    orig_path: &str,
    orig_body: &str,
    mutated: HookRequest,
) -> Result<(), LifecycleError> {
    if mutated.path != orig_path {
        *rpc_method = mutated.path;
        *url = join_target_and_path(target_base, rpc_method);
    }
    *req_headers = btree_to_header_map(&mutated.headers)?;
    if mutated.body != orig_body {
        *req_json = if mutated.body.trim().is_empty() {
            serde_json::json!({})
        } else {
            serde_json::from_str(&mutated.body).map_err(|e| LifecycleError::InvalidJsonPayload {
                field: format!("{step_label}/grpc/json"),
                detail: e.to_string(),
            })?
        };
    }
    Ok(())
}

enum GrpcAttemptError {
    Interrupted,
    Protocol(ProtocolError),
}

/// Result of one gRPC step attempt; `stream` is set for streaming modes.
struct GrpcCallResult {
    call: GrpcJsonCallOutcome,
    stream: Option<GrpcStreamOutcome>,
}

pub(in crate::engine::runner::dispatch) async fn execute_grpc_step_smoke(
    exec: &mut SmokeStepCtx<'_, '_>,
    method: &str,
    calls_per_connection: Option<usize>,
) -> StepDispatchFlow {
    let mut rpc_method = method.to_string();
    let mut url = join_target_and_path(
        exec.st.compiled.target_base(&exec.rt.target_base),
        &rpc_method,
    );
    let rows = match next_stream_rows(exec.rt, &exec.st.compiled, 0, exec.taint_guard).await {
        StreamRows::Rows(rows) => rows,
        stop_or_error => {
            // Smoke must not report success for a step it never ran.
            let message = match stop_or_error {
                StreamRows::Error(message) => message,
                _ => "stream_feeder is exhausted (on_exhausted: stop)".to_string(),
            };
            exec.push_error_trace("GRPC", &url, &[], &message);
            return StepDispatchFlow::BreakLoop;
        }
    };
    let (mut req_headers, mut req_json) =
        match exec.st.compiled.render_grpc_request(exec.ctx, &rows) {
            Ok(r) => r,
            Err(err) => {
                exec.push_error_trace("GRPC", &url, &[], &err.to_string());
                return StepDispatchFlow::BreakLoop;
            }
        };
    let mut req_hdrs = header_map_to_pairs(&req_headers);
    taint_step_request_headers(exec.rt, &req_hdrs, exec.taint_guard);

    if exec.st.hooks.has_before_request() {
        let orig_path = rpc_method.clone();
        let orig_body = serde_json::to_string(&req_json).unwrap_or_else(|_| "{}".to_string());
        let target_base = exec
            .st
            .compiled
            .target_base(&exec.rt.target_base)
            .to_string();
        let step_label = exec.st.compiled.label.clone();
        let input = BeforeHookInput {
            method: "GRPC".to_string(),
            url: url.clone(),
            orig_path: orig_path.clone(),
            req_hdrs: &req_hdrs,
            orig_body: orig_body.clone(),
            req_body_for_error: None,
        };
        if let Some(flow) = exec.run_before_request_hook(input, |mutated| {
            apply_grpc_before_hook(
                &mut rpc_method,
                &mut url,
                &mut req_headers,
                &mut req_json,
                &target_base,
                &step_label,
                &orig_path,
                &orig_body,
                mutated,
            )
        }) {
            return flow;
        }
        req_hdrs = header_map_to_pairs(&req_headers);
    }

    let client =
        match get_or_connect_grpc_client(exec.rt, &exec.st.compiled, 0, calls_per_connection).await
        {
            Ok(c) => c,
            Err(err) => {
                exec.push_error_trace("GRPC", &url, &req_hdrs, &err.to_string());
                return StepDispatchFlow::BreakLoop;
            }
        };

    match execute_grpc_call(
        &client,
        &exec.st.compiled,
        &rpc_method,
        &req_json,
        &req_headers,
        true,
    )
    .await
    {
        Ok(GrpcCallResult {
            call: outcome,
            stream,
        }) => {
            let status_u16 = u16::try_from(outcome.status_code).ok();
            let resp_hdrs = header_map_to_pairs(&outcome.metadata);
            let resp_body_str = outcome
                .response_json
                .as_ref()
                .and_then(|v| serde_json::to_string(v).ok())
                .unwrap_or_else(|| outcome.status_message.clone());
            let json_body = outcome.response_json.clone();
            let checks = &exec.st.compiled.checks;
            let outcome_ref = &outcome;
            let stream_ref = stream.as_ref();
            exec.finish_response(SmokeResponseOutcome {
                method: "GRPC".to_string(),
                url: &url,
                status: status_u16,
                hook_status: status_u16.unwrap_or(u16::MAX),
                duration_ms: outcome.latency.as_secs_f64() * 1000.0,
                req_hdrs: &req_hdrs,
                resp_hdrs,
                resp_body_bytes: None,
                json_body,
                hook_taint_json_override: None,
                hook_body_override: Some(resp_body_str),
                include_snippet_on_hook_abort: true,
                make_body_snip: |guard: &EphemeralTaintGuard<'_>| {
                    if let Some(json) = &outcome_ref.response_json {
                        serde_json::to_string(json).ok().map(|s| {
                            let scrubbed = guard.scrub_str(&s);
                            truncate_utf8(&scrubbed, 1024).to_owned()
                        })
                    } else if !outcome_ref.status_message.is_empty() {
                        Some(
                            truncate_utf8(&guard.scrub_str(&outcome_ref.status_message), 1024)
                                .to_owned(),
                        )
                    } else {
                        None
                    }
                },
                check_fn: move |_| {
                    if let Err(chk_err) =
                        evaluate_grpc_result_checks(checks, outcome_ref, stream_ref)
                    {
                        StepCheckResult::CheckFailed(chk_err.to_string())
                    } else if checks.is_empty() && outcome_ref.status_code != 0 {
                        let msg = if outcome_ref.status_message.is_empty() {
                            format!("gRPC status {}", outcome_ref.status_code)
                        } else {
                            format!(
                                "gRPC status {}: {}",
                                outcome_ref.status_code, outcome_ref.status_message
                            )
                        };
                        StepCheckResult::ProtocolStatusFailed(msg)
                    } else {
                        StepCheckResult::Passed
                    }
                },
            })
        }
        Err(err) => {
            invalidate_grpc_client(exec.rt, &exec.st.compiled, 0).await;
            exec.push_error_trace("GRPC", &url, &req_hdrs, &err.to_string());
            StepDispatchFlow::BreakLoop
        }
    }
}

pub(in crate::engine::runner::dispatch) async fn execute_grpc_step_iteration(
    exec: &mut IterStepCtx<'_, '_>,
    method: &str,
    calls_per_connection: Option<usize>,
) -> StepDispatchFlow {
    let mut rpc_method = method.to_string();
    let mut url = join_target_and_path(
        exec.step.compiled.target_base(&exec.rt.target_base),
        &rpc_method,
    );
    let stream_rows =
        match next_stream_rows(exec.rt, &exec.step.compiled, exec.vu_id, exec.taint_guard).await {
            StreamRows::Rows(rows) => rows,
            StreamRows::Stop => {
                exec.rt.shutdown_signal.trigger_graceful_stop();
                return StepDispatchFlow::ReturnIteration;
            }
            StreamRows::Error(message) => {
                record_step_error(
                    exec.rt,
                    exec.scenario_idx,
                    exec.taint_guard,
                    &exec.scenario.name,
                    &exec.step.compiled.label,
                    "FEEDER",
                    &url,
                    None,
                    &message,
                    &[],
                    None,
                    &[],
                    None,
                    false,
                );
                exec.rt.feeder_exhausted_error.store(true, Ordering::SeqCst);
                exec.rt.shutdown_signal.trigger_graceful_stop();
                return StepDispatchFlow::ReturnIteration;
            }
        };
    let has_after_hook = exec.step.hooks.has_after_response();
    let collect_messages = has_after_hook
        || !exec.step.compiled.extracts.is_empty()
        || exec
            .step
            .compiled
            .checks
            .iter()
            .any(|c| c.jsonpath.is_some());
    let (mut req_headers, mut req_json) = match exec
        .step
        .compiled
        .render_grpc_request(exec.ctx, &stream_rows)
    {
        Ok(r) => r,
        Err(err) => {
            exec.record_render_error("GRPC", &url, &err.to_string());
            return StepDispatchFlow::BreakLoop;
        }
    };
    let mut req_hdrs = header_map_to_pairs(&req_headers);
    taint_step_request_headers(exec.rt, &req_hdrs, exec.taint_guard);
    let mut req_body_vec = serde_json::to_vec(&req_json).ok();

    if exec.step.hooks.has_before_request() {
        let orig_path = rpc_method.clone();
        let orig_body = req_body_vec
            .as_deref()
            .map(|b| String::from_utf8_lossy(b).into_owned())
            .unwrap_or_else(|| "{}".to_string());
        let target_base = exec
            .step
            .compiled
            .target_base(&exec.rt.target_base)
            .to_string();
        let step_label = exec.step.compiled.label.clone();
        let input = BeforeHookInput {
            method: "GRPC".to_string(),
            url: url.clone(),
            orig_path: orig_path.clone(),
            req_hdrs: &req_hdrs,
            orig_body: orig_body.clone(),
            req_body_for_error: req_body_vec.as_deref(),
        };
        if let Some(flow) = exec.run_before_request_hook(input, |mutated| {
            apply_grpc_before_hook(
                &mut rpc_method,
                &mut url,
                &mut req_headers,
                &mut req_json,
                &target_base,
                &step_label,
                &orig_path,
                &orig_body,
                mutated,
            )
        }) {
            return flow;
        }
        req_hdrs = header_map_to_pairs(&req_headers);
        req_body_vec = serde_json::to_vec(&req_json).ok();
    }

    let req_body_bytes = req_body_vec.as_deref();
    let attempt_start = Instant::now();
    let vu_id = exec.vu_id;
    let compiled = &exec.step.compiled;
    let retry_res = execute_with_retry(exec.scenario.retry_policy.as_ref(), |_attempt| {
        let rt = Arc::clone(exec.rt);
        let rpc_method = rpc_method.clone();
        let req_headers = req_headers.clone();
        let req_json = req_json.clone();
        async move {
            let _in_flight_guard = AtomicCounterGuard::enter(&rt.protocol_in_flight);
            let mut sig_rx = rt.shutdown_signal.subscribe();
            let call_fut = async {
                let client =
                    get_or_connect_grpc_client(&rt, compiled, vu_id, calls_per_connection).await?;
                match execute_grpc_call(
                    &client,
                    compiled,
                    &rpc_method,
                    &req_json,
                    &req_headers,
                    collect_messages,
                )
                .await
                {
                    Ok(outcome) => Ok(outcome),
                    Err(err) => {
                        invalidate_grpc_client(&rt, compiled, vu_id).await;
                        Err(err)
                    }
                }
            };

            let r = tokio::select! {
                biased;
                _ = wait_for_stop(&mut sig_rx) => Err(GrpcAttemptError::Interrupted),
                res = call_fut => res.map_err(GrpcAttemptError::Protocol),
            };

            let outcome = match &r {
                Ok(result) => AttemptOutcome {
                    status: u16::try_from(result.call.status_code).ok(),
                    retry_after: None,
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
    let grpc_resp_body_vec: Option<Vec<u8>>;
    let outcome = match retry_res.final_output {
        Ok(GrpcCallResult {
            ref call,
            ref stream,
        }) => {
            let status_class = grpc_code_to_status_class(call.status_code);
            let status_u16 = u16::try_from(call.status_code).ok();
            let resp_hdrs = header_map_to_pairs(&call.metadata);
            grpc_resp_body_vec = call
                .response_json
                .as_ref()
                .and_then(|v| serde_json::to_vec(v).ok())
                .or_else(|| {
                    (!call.status_message.is_empty())
                        .then(|| call.status_message.as_bytes().to_vec())
                });
            let resp_body_bytes = grpc_resp_body_vec.as_deref();
            StepOutcome::Success(StepSuccessOutcome {
                latencies: PrimaryLatencies::Single(call.latency),
                status_class,
                status_for_error: status_u16,
                hook_status: status_u16.unwrap_or(u16::MAX),
                extra_series: match stream {
                    Some(s) => ExtraSeries::GrpcStream(s),
                    None => ExtraSeries::None,
                },
                resp_hdrs,
                resp_body_bytes,
                err_resp_body: resp_body_bytes,
                resp_body_truncated: false,
                json_body: call.response_json.clone(),
                hook_taint_json_override: None,
                hook_body_override: None,
                check_fn: move |_jb: Option<&Value>| {
                    if let Err(chk_err) = evaluate_grpc_result_checks(checks, call, stream.as_ref())
                    {
                        StepCheckResult::CheckFailed(chk_err.to_string())
                    } else if checks.is_empty() && call.status_code != 0 {
                        let msg = if call.status_message.is_empty() {
                            format!("gRPC status {}", call.status_code)
                        } else {
                            format!("gRPC status {}: {}", call.status_code, call.status_message)
                        };
                        StepCheckResult::ProtocolStatusFailed(msg)
                    } else {
                        StepCheckResult::Passed
                    }
                },
            })
        }
        Err(GrpcAttemptError::Interrupted) => StepOutcome::Interrupted,
        Err(GrpcAttemptError::Protocol(ref err)) => StepOutcome::ProtocolError {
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
        "GRPC",
        &req_hdrs,
        req_body_bytes,
        attempt_start,
        retry_res.http_reqs_total,
        retry_res.retries_total,
        outcome,
    )
}

/// Dispatch a gRPC step by its configured mode.
///
/// Streaming responses are exposed to checks and extraction as a JSON array of messages, except
/// client streaming, whose single reply is exposed as-is.
async fn execute_grpc_call(
    client: &DynamicGrpcClient,
    step: &CompiledStep,
    method: &str,
    payload: &Value,
    headers: &HeaderMap,
    collect_messages: bool,
) -> Result<GrpcCallResult, ProtocolError> {
    use crate::config::GrpcMode;

    let CompiledStepKind::Grpc {
        mode,
        send_interval,
        max_messages,
        ..
    } = &step.kind
    else {
        return Err(ProtocolError::Grpc("step is not a gRPC step".to_string()));
    };
    let options = GrpcStreamOptions {
        max_messages: *max_messages,
        collect_messages,
        send_interval: *send_interval,
    };
    // A hook may replace the message array with a single object.
    let requests = match payload {
        Value::Array(items) => items.as_slice(),
        single => std::slice::from_ref(single),
    };
    let mut outcome = match mode {
        GrpcMode::Unary => {
            let call = client
                .unary_json_outcome(method, payload, Some(headers))
                .await?;
            return Ok(GrpcCallResult { call, stream: None });
        }
        GrpcMode::ServerStreaming => {
            client
                .server_streaming_json_outcome(method, payload, Some(headers), options)
                .await?
        }
        GrpcMode::ClientStreaming => {
            client
                .client_streaming_json_outcome(method, requests, Some(headers), options)
                .await?
        }
        GrpcMode::BidiStreaming => {
            client
                .bidi_streaming_json_outcome(method, requests, Some(headers), options)
                .await?
        }
    };
    let messages = std::mem::take(&mut outcome.messages);
    let response_json = match mode {
        GrpcMode::ClientStreaming => messages.into_iter().next(),
        _ => collect_messages.then_some(Value::Array(messages)),
    };
    Ok(GrpcCallResult {
        call: GrpcJsonCallOutcome {
            status_code: outcome.status_code,
            status_message: outcome.status_message.clone(),
            response_json,
            metadata: outcome.metadata.clone(),
            latency: outcome.latency,
        },
        stream: Some(outcome),
    })
}

fn evaluate_grpc_result_checks(
    checks: &[crate::engine::lifecycle::CompiledCheck],
    call: &GrpcJsonCallOutcome,
    stream: Option<&GrpcStreamOutcome>,
) -> Result<(), crate::config::CheckFailure> {
    match stream {
        Some(stream) => evaluate_compiled_grpc_stream_checks(
            checks,
            call.status_code,
            usize::try_from(stream.message_count).unwrap_or(usize::MAX),
            call.response_json.as_ref(),
        ),
        None => {
            evaluate_compiled_grpc_checks(checks, call.status_code, call.response_json.as_ref())
        }
    }
}

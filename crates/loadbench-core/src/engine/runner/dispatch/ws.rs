//! WebSocket (and GraphQL-over-WS subscription) step executor for `--smoke` and load iterations.

use std::sync::Arc;
use std::time::{Duration, Instant};

use bytes::Bytes;
use http::{HeaderMap, Uri};
use serde_json::Value;
use tokio::sync::watch;
use tokio_tungstenite::tungstenite::Message;

use crate::engine::lifecycle::{
    LifecycleError, WsFramePayload, evaluate_compiled_ws_checks,
    evaluate_compiled_ws_subscription_checks, header_map_to_pairs, join_target_and_path,
};
use crate::engine::retry::{AttemptOutcome, execute_with_retry};
use crate::metrics::StatusClass;
use crate::protocols::{
    GraphQlWsOutcome, GraphQlWsRequest, ProtocolConnector, ProtocolError, WsConnection,
    run_graphql_subscription,
};
use crate::safety::EphemeralTaintGuard;
use crate::transport::TimeoutPhase;

use super::super::hooks::{
    HookRequest, HookResponse, HookStepControl, btree_to_header_map, invoke_after_response,
    invoke_before_request, pairs_to_btree, record_pre_dispatch_hook_error, template_ctx_to_btree,
};
use super::super::runtime::{CachedWsConnection, WsRuntimeState};
use super::super::types::SmokeStepTrace;
use super::super::{
    AtomicCounterGuard, parse_retry_after, taint_and_apply_extracts, taint_secret_extracts,
    taint_step_request_headers, truncate_utf8, wait_for_stop,
};
use super::{
    ExtraSeries, IterStepCtx, PrimaryLatencies, SmokeStepCtx, StepCheckResult, StepDispatchFlow,
    StepOutcome, StepSuccessOutcome,
};

enum WsAttemptError {
    Interrupted,
    Protocol(ProtocolError),
}

struct WsStepOutcome {
    upgrade_headers: HeaderMap,
    frame_rtts: Vec<Duration>,
    ping_rtts: Vec<Duration>,
    frames_sent: u64,
    frames_received: u64,
    pings_sent: u64,
    pongs_received: u64,
    last_frame_payload: Option<Bytes>,
    last_frame_text: Option<String>,
    graphql: Option<GraphQlWsOutcome>,
    total_duration: Duration,
}

pub(super) async fn execute_ws_step_smoke(
    exec: &mut SmokeStepCtx<'_, '_>,
    frames: usize,
    ping_interval: Option<Duration>,
    send_interval: Option<Duration>,
) -> StepDispatchFlow {
    #[allow(unused_mut)]
    let (mut uri, mut req_headers, mut payload, mut url) = match exec
        .st
        .compiled
        .render_ws_request(exec.st.compiled.target_base(&exec.rt.target_base), exec.ctx)
    {
        Ok(r) => r,
        Err(err) => {
            exec.push_error_trace(
                "WS",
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
        let orig_body = ws_payload_text(&payload);
        let hook_req = HookRequest {
            method: "WS".to_string(),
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
                    if mutated.path != orig_path {
                        url = join_target_and_path(
                            exec.st.compiled.target_base(&exec.rt.target_base),
                            &mutated.path,
                        );
                        uri = url.parse::<Uri>().map_err(|e| LifecycleError::InvalidUri {
                            uri: url.clone(),
                            detail: e.to_string(),
                        })?;
                    }
                    req_headers = btree_to_header_map(&mutated.headers)?;
                    if mutated.body != orig_body {
                        payload = replace_ws_payload(&payload, mutated.body)?;
                    }
                    Ok(())
                })();
                if let Err(err) = apply_res {
                    exec.push_error_trace("WS", &url, &req_hdrs, &err.to_string());
                    return StepDispatchFlow::BreakLoop;
                }
                req_hdrs = header_map_to_pairs(&req_headers);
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
                exec.push_error_trace("WS", &url, &req_hdrs, &reason);
                return StepDispatchFlow::BreakLoop;
            }
        }
    }

    let sig_rx = exec.rt.shutdown_signal.subscribe();

    if let WsFramePayload::GraphQl(sub) = &payload
        && let Some(init) = &sub.init
    {
        exec.taint_guard.taint_and_scrub_auth_json(init);
    }
    match execute_ws_step(
        exec.rt.connector_for(&exec.st.compiled),
        None,
        exec.st.compiled.target_base(&exec.rt.target_base),
        &uri,
        &req_headers,
        &payload,
        frames,
        ping_interval,
        send_interval,
        0,
        sig_rx,
    )
    .await
    {
        Ok(ws_out) => {
            let resp_hdrs = header_map_to_pairs(&ws_out.upgrade_headers);
            let make_body_snip = |guard: &EphemeralTaintGuard<'_>| {
                let last_frame = ws_out.last_frame_text.as_deref().map(|s| {
                    let scrubbed = guard.scrub_str(s);
                    truncate_utf8(&scrubbed, 512).to_owned()
                });
                let summary_json = serde_json::json!({
                    "frames_sent": ws_out.frames_sent,
                    "frames_received": ws_out.frames_received,
                    "pings_sent": ws_out.pings_sent,
                    "pongs_received": ws_out.pongs_received,
                    "last_frame": last_frame,
                });
                serde_json::to_string(&summary_json)
                    .ok()
                    .map(|s| guard.scrub_str(truncate_utf8(&s, 1024)))
            };

            let mut after_jump: Option<usize> = None;
            let mut after_skip = false;
            if exec.st.hooks.has_after_response() {
                // Hooks can abort before extraction runs; taint secret extracts first.
                taint_secret_extracts(
                    exec.taint_guard,
                    &exec.st.compiled.extracts,
                    &resp_hdrs,
                    ws_out
                        .last_frame_text
                        .as_deref()
                        .and_then(|t| serde_json::from_str::<Value>(t).ok())
                        .as_ref(),
                );
                let resp_body = ws_out
                    .last_frame_text
                    .clone()
                    .or_else(|| {
                        ws_out
                            .last_frame_payload
                            .as_deref()
                            .map(|b| String::from_utf8_lossy(b).into_owned())
                    })
                    .unwrap_or_default();
                let hook_resp = HookResponse {
                    status: 101,
                    headers: pairs_to_btree(&resp_hdrs),
                    body: resp_body,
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
                        let snip = make_body_snip(exec.taint_guard);
                        exec.push_response_error_trace(
                            "WS",
                            &url,
                            Some(101),
                            ws_out.total_duration.as_secs_f64() * 1000.0,
                            &req_hdrs,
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
                let json_body: Option<Value> = ws_out
                    .last_frame_payload
                    .as_deref()
                    .and_then(|b| serde_json::from_slice(b).ok());
                let extract_err = taint_and_apply_extracts(
                    exec.taint_guard,
                    exec.ctx,
                    &exec.st.compiled.label,
                    &exec.st.compiled.extracts,
                    json_body.as_ref(),
                    &resp_hdrs,
                );
                let gql_check_res = if let Some(gql) = ws_out.graphql.as_ref() {
                    evaluate_compiled_ws_subscription_checks(
                        &exec.st.compiled.checks,
                        gql.events_total,
                        gql.errored,
                        gql.error_payload.as_ref(),
                        json_body.as_ref(),
                    )
                } else {
                    evaluate_compiled_ws_checks(&exec.st.compiled.checks, None, json_body.as_ref())
                };
                if let Err(chk_err) = gql_check_res {
                    *exec.all_ok = false;
                    step_err = Some(exec.taint_guard.scrub_str(&chk_err.to_string()));
                } else if let Some(msg) = subscription_error(&ws_out) {
                    *exec.all_ok = false;
                    step_err = Some(exec.taint_guard.scrub_str(&msg));
                }
                if let Some(ext_err) = extract_err {
                    *exec.all_ok = false;
                    step_err = Some(exec.taint_guard.scrub_str(&ext_err.to_string()));
                }
            }

            exec.trace_steps.push(SmokeStepTrace {
                scenario: exec.sc.name.clone(),
                step: exec.taint_guard.scrub_url(&exec.st.compiled.label),
                method: "WS".to_string(),
                url: exec.taint_guard.scrub_url(&url),
                status: Some(101),
                duration_ms: ws_out.total_duration.as_secs_f64() * 1000.0,
                request_headers: exec.taint_guard.scrub_headers(&req_hdrs),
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
        Err(WsAttemptError::Protocol(ProtocolError::WsUpgradeHttp {
            status,
            headers,
            body_snippet,
            message,
        })) => {
            let resp_hdrs = header_map_to_pairs(&headers);
            let body_snip = body_snippet
                .as_deref()
                .map(|s| exec.taint_guard.scrub_str(truncate_utf8(s, 1024)));
            exec.push_response_error_trace(
                "WS",
                &url,
                Some(status),
                exec.step_start.elapsed().as_secs_f64() * 1000.0,
                &req_hdrs,
                &resp_hdrs,
                body_snip,
                &message,
            );
            StepDispatchFlow::BreakLoop
        }
        Err(err) => {
            let err_msg = match err {
                WsAttemptError::Interrupted => "interrupted".to_string(),
                WsAttemptError::Protocol(e) => e.to_string(),
            };
            exec.push_error_trace("WS", &url, &req_hdrs, &err_msg);
            StepDispatchFlow::BreakLoop
        }
    }
}

pub(super) async fn execute_ws_step_iteration(
    exec: &mut IterStepCtx<'_, '_>,
    frames: usize,
    ping_interval: Option<Duration>,
    send_interval: Option<Duration>,
) -> StepDispatchFlow {
    #[allow(unused_mut)]
    let (mut uri, mut req_headers, mut payload, mut url) =
        match exec.step.compiled.render_ws_request(
            exec.step.compiled.target_base(&exec.rt.target_base),
            exec.ctx,
        ) {
            Ok(r) => r,
            Err(err) => {
                exec.record_render_error(
                    "WS",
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
        let orig_body = ws_payload_text(&payload);
        let hook_req = HookRequest {
            method: "WS".to_string(),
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
                    if mutated.path != orig_path {
                        url = join_target_and_path(
                            exec.step.compiled.target_base(&exec.rt.target_base),
                            &mutated.path,
                        );
                        uri = url.parse::<Uri>().map_err(|e| LifecycleError::InvalidUri {
                            uri: url.clone(),
                            detail: e.to_string(),
                        })?;
                    }
                    req_headers = btree_to_header_map(&mutated.headers)?;
                    if mutated.body != orig_body {
                        payload = replace_ws_payload(&payload, mutated.body)?;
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
                        "WS",
                        &url,
                        &err.to_string(),
                        &req_hdrs,
                        (!orig_body.is_empty()).then_some(orig_body.as_bytes()),
                    );
                    return StepDispatchFlow::BreakLoop;
                }
                req_hdrs = header_map_to_pairs(&req_headers);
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
                    "WS",
                    &url,
                    &reason,
                    &req_hdrs,
                    (!orig_body.is_empty()).then_some(orig_body.as_bytes()),
                );
                return StepDispatchFlow::BreakLoop;
            }
        }
    }

    if let WsFramePayload::GraphQl(sub) = &payload
        && let Some(init) = &sub.init
    {
        exec.taint_guard.taint_and_scrub_auth_json(init);
    }
    let graphql_body = match &payload {
        WsFramePayload::GraphQl(_) => Some(ws_payload_text(&payload)),
        _ => None,
    };
    let req_body_bytes = match &payload {
        WsFramePayload::Text(t) => Some(t.as_bytes()),
        WsFramePayload::Binary(b) => Some(b.as_ref()),
        WsFramePayload::GraphQl(_) => graphql_body.as_deref().map(str::as_bytes),
    };

    let attempt_start = Instant::now();
    let vu_id = exec.vu_id;
    let compiled = &exec.step.compiled;
    let retry_res = execute_with_retry(exec.scenario.retry_policy.as_ref(), |_attempt| {
        let rt = Arc::clone(exec.rt);
        let uri = uri.clone();
        let req_headers = req_headers.clone();
        let payload = payload.clone();
        async move {
            let _in_flight_guard = AtomicCounterGuard::enter(&rt.protocol_in_flight);
            let sig_rx = rt.shutdown_signal.subscribe();
            let r = execute_ws_step(
                rt.connector_for(compiled),
                rt.ws.as_ref(),
                compiled.target_base(&rt.target_base),
                &uri,
                &req_headers,
                &payload,
                frames,
                ping_interval,
                send_interval,
                vu_id as u64,
                sig_rx,
            )
            .await;
            let outcome = match &r {
                Ok(_) => AttemptOutcome {
                    status: Some(101),
                    retry_after: None,
                    transport_error: false,
                },
                Err(WsAttemptError::Protocol(ProtocolError::WsUpgradeHttp {
                    status,
                    headers,
                    ..
                })) => AttemptOutcome {
                    status: Some(*status),
                    retry_after: parse_retry_after(headers),
                    transport_error: false,
                },
                Err(WsAttemptError::Protocol(_)) => AttemptOutcome {
                    status: None,
                    retry_after: None,
                    transport_error: true,
                },
                Err(WsAttemptError::Interrupted) => AttemptOutcome {
                    status: None,
                    retry_after: None,
                    transport_error: false,
                },
            };
            (r, outcome)
        }
    })
    .await;

    let has_after_response = exec.step.hooks.has_after_response();
    let checks = &exec.step.compiled.checks;
    let gql_err_body_buf: Option<String>;
    let outcome = match retry_res.final_output {
        Ok(ref ws_out) => {
            let status_class = if ws_out.graphql.as_ref().is_some_and(|g| g.errored) {
                StatusClass::ServerError5xx
            } else {
                StatusClass::Success2xx
            };
            let resp_hdrs = header_map_to_pairs(&ws_out.upgrade_headers);
            let resp_body_bytes = ws_out.last_frame_payload.as_deref();
            let json_body: Option<Value> =
                resp_body_bytes.and_then(|b| serde_json::from_slice(b).ok());
            gql_err_body_buf = ws_out
                .graphql
                .as_ref()
                .filter(|g| g.errored)
                .and_then(|g| g.error_payload.as_ref())
                .map(ToString::to_string);
            let err_resp_body = gql_err_body_buf
                .as_deref()
                .map(str::as_bytes)
                .or(resp_body_bytes);
            let hook_taint_json_override = if has_after_response {
                ws_out
                    .last_frame_text
                    .as_deref()
                    .and_then(|t| serde_json::from_str::<Value>(t).ok())
            } else {
                None
            };
            let hook_body_override = if has_after_response {
                Some(
                    ws_out
                        .last_frame_text
                        .clone()
                        .or_else(|| {
                            resp_body_bytes.map(|b| String::from_utf8_lossy(b).into_owned())
                        })
                        .unwrap_or_default(),
                )
            } else {
                None
            };
            StepOutcome::Success(StepSuccessOutcome {
                latencies: PrimaryLatencies::Slice(&ws_out.frame_rtts),
                status_class,
                status_for_error: Some(101),
                hook_status: 101,
                extra_series: ExtraSeries::Ws {
                    graphql: ws_out.graphql.as_ref(),
                    ping_rtts: &ws_out.ping_rtts,
                },
                resp_hdrs,
                resp_body_bytes,
                err_resp_body,
                json_body,
                hook_taint_json_override,
                hook_body_override,
                check_fn: move |jb: Option<&Value>| {
                    let gql_check_res = if let Some(gql) = ws_out.graphql.as_ref() {
                        evaluate_compiled_ws_subscription_checks(
                            checks,
                            gql.events_total,
                            gql.errored,
                            gql.error_payload.as_ref(),
                            jb,
                        )
                    } else {
                        evaluate_compiled_ws_checks(checks, None, jb)
                    };
                    if let Err(chk_err) = gql_check_res {
                        StepCheckResult::CheckFailed(chk_err.to_string())
                    } else if let Some(msg) = subscription_error(ws_out) {
                        StepCheckResult::ProtocolStatusFailed(msg)
                    } else {
                        StepCheckResult::Passed
                    }
                },
            })
        }
        Err(WsAttemptError::Interrupted) => StepOutcome::Interrupted,
        Err(WsAttemptError::Protocol(ProtocolError::WsUpgradeHttp {
            status,
            ref headers,
            ref body_snippet,
            ref message,
        })) => StepOutcome::ProtocolError {
            status: Some(status),
            status_class: StatusClass::from_status(Some(status)),
            message: message.clone(),
            resp_hdrs: header_map_to_pairs(headers),
            resp_body: body_snippet.as_deref().map(str::as_bytes),
        },
        Err(WsAttemptError::Protocol(ref err)) => StepOutcome::ProtocolError {
            status: None,
            status_class: StatusClass::TransportError,
            message: err.to_string(),
            resp_hdrs: Vec::new(),
            resp_body: None,
        },
    };
    exec.finish_outcome(
        &url,
        "WS",
        &req_hdrs,
        req_body_bytes,
        attempt_start,
        retry_res.http_reqs_total,
        retry_res.retries_total,
        outcome,
    )
}

/// Failure message for a subscription the server ended with an `error` message.
fn subscription_error(ws_out: &WsStepOutcome) -> Option<String> {
    let graphql = ws_out.graphql.as_ref().filter(|g| g.errored)?;
    let detail = graphql
        .error_payload
        .as_ref()
        .map(ToString::to_string)
        .unwrap_or_default();
    Some(format!("GraphQL subscription error: {detail}"))
}

/// Text form of a WebSocket payload for hooks and error records. `connection_init` is omitted.
fn ws_payload_text(payload: &WsFramePayload) -> String {
    match payload {
        WsFramePayload::Text(t) => t.clone(),
        WsFramePayload::Binary(b) => String::from_utf8_lossy(b).into_owned(),
        WsFramePayload::GraphQl(sub) => sub.subscribe.to_string(),
    }
}

/// Apply a hook-mutated body to a WebSocket payload.
fn replace_ws_payload(
    payload: &WsFramePayload,
    body: String,
) -> Result<WsFramePayload, LifecycleError> {
    Ok(match payload {
        WsFramePayload::Text(_) => WsFramePayload::Text(body),
        WsFramePayload::Binary(_) => WsFramePayload::Binary(Bytes::from(body)),
        WsFramePayload::GraphQl(sub) => {
            let mut sub = sub.clone();
            sub.subscribe =
                serde_json::from_str(&body).map_err(|e| LifecycleError::InvalidJsonPayload {
                    field: "ws/graphql".to_string(),
                    detail: e.to_string(),
                })?;
            WsFramePayload::GraphQl(sub)
        }
    })
}

async fn tick_opt(ticker: &mut Option<tokio::time::Interval>) {
    match ticker {
        Some(t) => {
            t.tick().await;
        }
        None => std::future::pending::<()>().await,
    }
}

#[allow(clippy::too_many_arguments)]
async fn execute_ws_frames(
    conn: &mut WsConnection,
    payload: &WsFramePayload,
    frames: usize,
    ping_interval: Option<Duration>,
    send_interval: Option<Duration>,
    request_timeout: Duration,
    sig_rx: &mut watch::Receiver<u8>,
) -> Result<(Vec<Duration>, Option<Bytes>, Option<String>), WsAttemptError> {
    let mut ping_ticker = ping_interval
        .filter(|d| !d.is_zero())
        .map(tokio::time::interval);
    if let Some(ticker) = &mut ping_ticker {
        ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
        ticker.tick().await;
    }

    let mut frame_rtts = Vec::with_capacity(frames);
    let mut last_frame_payload: Option<Bytes> = None;
    let mut last_frame_text: Option<String> = None;

    for _ in 0..frames {
        if let Some(interval) = send_interval {
            let send_deadline = tokio::time::Instant::now() + interval;
            let sleep = tokio::time::sleep_until(send_deadline);
            tokio::pin!(sleep);
            loop {
                tokio::select! {
                    biased;
                    _ = wait_for_stop(sig_rx) => {
                        return Err(WsAttemptError::Interrupted);
                    }
                    _ = &mut sleep => break,
                    _ = tick_opt(&mut ping_ticker) => {
                        conn.send_ping(Bytes::from_static(b"keepalive"))
                            .await
                            .map_err(WsAttemptError::Protocol)?;
                    }
                    recv = conn.recv_frame() => {
                        match recv.map_err(WsAttemptError::Protocol)? {
                            Some(Message::Close(_)) | None => {
                                return Err(WsAttemptError::Protocol(ProtocolError::WebSocket(
                                    "WebSocket closed during send_interval".to_string(),
                                )));
                            }
                            Some(
                                Message::Pong(_)
                                | Message::Ping(_)
                                | Message::Text(_)
                                | Message::Binary(_)
                                | Message::Frame(_),
                            ) => continue,
                        }
                    }
                }
            }
        }

        let frame_start = Instant::now();
        match payload {
            WsFramePayload::Text(t) => {
                conn.send_text(t.clone())
                    .await
                    .map_err(WsAttemptError::Protocol)?;
            }
            WsFramePayload::Binary(b) => {
                conn.send_binary(b.clone())
                    .await
                    .map_err(WsAttemptError::Protocol)?;
            }
            WsFramePayload::GraphQl(_) => {
                return Err(WsAttemptError::Protocol(ProtocolError::WebSocket(
                    "subscriptions are not sent as raw frames".to_string(),
                )));
            }
        }

        let deadline = tokio::time::Instant::from_std(frame_start + request_timeout);
        loop {
            tokio::select! {
                biased;
                _ = wait_for_stop(sig_rx) => {
                    return Err(WsAttemptError::Interrupted);
                }
                _ = tokio::time::sleep_until(deadline) => {
                    return Err(WsAttemptError::Protocol(ProtocolError::Timeout {
                        phase: TimeoutPhase::Request,
                        elapsed: frame_start.elapsed().min(request_timeout),
                    }));
                }
                _ = tick_opt(&mut ping_ticker) => {
                    conn.send_ping(Bytes::from_static(b"keepalive"))
                        .await
                        .map_err(WsAttemptError::Protocol)?;
                }
                recv = conn.recv_frame() => {
                    match recv.map_err(WsAttemptError::Protocol)? {
                        Some(Message::Text(txt)) => {
                            frame_rtts.push(frame_start.elapsed());
                            let raw = txt.as_bytes().to_vec();
                            last_frame_payload = Some(Bytes::from(raw));
                            last_frame_text = Some(txt.to_string());
                            break;
                        }
                        Some(Message::Binary(bin)) => {
                            frame_rtts.push(frame_start.elapsed());
                            last_frame_text = std::str::from_utf8(&bin).ok().map(ToOwned::to_owned);
                            last_frame_payload = Some(bin);
                            break;
                        }
                        Some(Message::Pong(_) | Message::Ping(_) | Message::Frame(_)) => continue,
                        Some(Message::Close(_)) | None => {
                            return Err(WsAttemptError::Protocol(ProtocolError::WebSocket(
                                "WebSocket closed before expected frame response".to_string(),
                            )));
                        }
                    }
                }
            }
        }
    }

    Ok((frame_rtts, last_frame_payload, last_frame_text))
}

#[allow(clippy::too_many_arguments)]
async fn execute_ws_step(
    connector: &ProtocolConnector,
    ws_pool: Option<&WsRuntimeState>,
    target: &str,
    uri: &http::Uri,
    headers: &HeaderMap,
    payload: &WsFramePayload,
    frames: usize,
    ping_interval: Option<Duration>,
    send_interval: Option<Duration>,
    vu_id: u64,
    mut sig_rx: watch::Receiver<u8>,
) -> Result<WsStepOutcome, WsAttemptError> {
    if *sig_rx.borrow() >= 1 {
        return Err(WsAttemptError::Interrupted);
    }

    let step_start = Instant::now();
    let mut slot_guard = if let Some(ws_state) = ws_pool {
        if ws_state.max_connections == Some(0) {
            return Err(WsAttemptError::Protocol(
                ProtocolError::MaxInFlightExceeded { max: 0 },
            ));
        }
        let slot = ws_state
            .clients
            .slot(ws_state.slot_id(vu_id as usize), target);
        let guard = tokio::select! {
            biased;
            _ = wait_for_stop(&mut sig_rx) => return Err(WsAttemptError::Interrupted),
            g = slot.lock_owned() => g,
        };
        if *sig_rx.borrow() >= 1 {
            return Err(WsAttemptError::Interrupted);
        }
        Some(guard)
    } else {
        None
    };

    let subscription = match payload {
        WsFramePayload::GraphQl(sub) => Some(sub),
        _ => None,
    };
    let mut conn = if let Some(cached) = slot_guard.as_mut().and_then(|g| g.take()) {
        // `connection_init` is allowed once per socket, so subscriptions never reuse one.
        if subscription.is_none() && cached.uri == *uri && cached.headers == *headers {
            cached.conn
        } else {
            let mut old_conn = cached.conn;
            let _ = tokio::time::timeout(Duration::from_millis(200), old_conn.close()).await;
            let (new_conn, _handshake) = tokio::select! {
                biased;
                _ = wait_for_stop(&mut sig_rx) => return Err(WsAttemptError::Interrupted),
                res = WsConnection::connect(connector, uri, headers, vu_id) => {
                    res.map_err(WsAttemptError::Protocol)?
                }
            };
            new_conn
        }
    } else {
        let (new_conn, _handshake) = tokio::select! {
            biased;
            _ = wait_for_stop(&mut sig_rx) => return Err(WsAttemptError::Interrupted),
            res = WsConnection::connect(connector, uri, headers, vu_id) => {
                res.map_err(WsAttemptError::Protocol)?
            }
        };
        new_conn
    };
    let upgrade_headers = conn.upgrade_headers().clone();
    let start_frames_sent = conn.frames_sent();
    let start_frames_received = conn.frames_received();
    let start_pings_sent = conn.pings_sent();
    let start_pongs_received = conn.pongs_received();

    let request_timeout = connector.timeouts().request;
    if let Some(sub) = subscription {
        let request = GraphQlWsRequest {
            init: sub.init.clone(),
            subscribe: sub.subscribe.clone(),
            max_events: sub.max_events,
        };
        let result = tokio::select! {
            biased;
            _ = wait_for_stop(&mut sig_rx) => Err(WsAttemptError::Interrupted),
            res = run_graphql_subscription(&mut conn, &request, request_timeout) => {
                res.map_err(WsAttemptError::Protocol)
            }
        };
        let _ = tokio::time::timeout(Duration::from_millis(200), conn.close()).await;
        let mut outcome = result?;
        let events = Value::Array(std::mem::take(&mut outcome.events)).to_string();
        return Ok(WsStepOutcome {
            upgrade_headers,
            frame_rtts: vec![outcome.duration],
            ping_rtts: Vec::new(),
            frames_sent: conn.frames_sent(),
            frames_received: conn.frames_received(),
            pings_sent: 0,
            pongs_received: 0,
            last_frame_payload: Some(Bytes::from(events.clone())),
            last_frame_text: Some(events),
            graphql: Some(outcome),
            total_duration: step_start.elapsed(),
        });
    }
    let (frame_rtts, last_frame_payload, last_frame_text) = match execute_ws_frames(
        &mut conn,
        payload,
        frames,
        ping_interval,
        send_interval,
        request_timeout,
        &mut sig_rx,
    )
    .await
    {
        Ok(res) => res,
        Err(err) => {
            let _ = tokio::time::timeout(Duration::from_millis(200), conn.close()).await;
            return Err(err);
        }
    };

    if conn.pings_sent() > conn.pongs_received() {
        let drain_deadline =
            tokio::time::Instant::now() + request_timeout.min(Duration::from_millis(100));
        while conn.pings_sent() > conn.pongs_received() {
            tokio::select! {
                biased;
                _ = wait_for_stop(&mut sig_rx) => break,
                _ = tokio::time::sleep_until(drain_deadline) => break,
                recv = conn.recv_frame() => {
                    match recv {
                        Ok(Some(_)) => continue,
                        Ok(None) | Err(_) => break,
                    }
                }
            }
        }
    }

    let ping_rtts = conn.drain_step_ping_rtts();
    let frames_sent = conn.frames_sent().saturating_sub(start_frames_sent);
    let frames_received = conn.frames_received().saturating_sub(start_frames_received);
    let pings_sent = conn.pings_sent().saturating_sub(start_pings_sent);
    let pongs_received = conn.pongs_received().saturating_sub(start_pongs_received);

    if let Some(mut guard) = slot_guard {
        if conn.is_clean_for_reuse() && *sig_rx.borrow() == 0 {
            *guard = Some(CachedWsConnection {
                uri: uri.clone(),
                headers: headers.clone(),
                conn,
            });
        } else {
            let _ = tokio::time::timeout(Duration::from_millis(200), conn.close()).await;
        }
    } else {
        let _ = conn.close().await;
    }

    Ok(WsStepOutcome {
        upgrade_headers,
        frame_rtts,
        ping_rtts,
        frames_sent,
        frames_received,
        pings_sent,
        pongs_received,
        last_frame_payload,
        last_frame_text,
        graphql: None,
        total_duration: step_start.elapsed(),
    })
}

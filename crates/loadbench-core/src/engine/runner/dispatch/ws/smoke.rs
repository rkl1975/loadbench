//! WebSocket `--smoke` step execution.

use std::time::Duration;

use serde_json::Value;

use crate::engine::lifecycle::{
    WsFramePayload, evaluate_compiled_ws_checks, evaluate_compiled_ws_subscription_checks,
    header_map_to_pairs,
};
use crate::protocols::ProtocolError;
use crate::safety::EphemeralTaintGuard;
use crate::util::text::truncate_utf8;

use crate::engine::runner::taint_rec::taint_step_request_headers;

use super::super::{
    BeforeHookInput, SmokeResponseOutcome, SmokeStepCtx, StepCheckResult, StepDispatchFlow,
};
use super::dispatch::{WsAttemptError, apply_ws_before_hook, execute_ws_step, subscription_error};
use super::frames::ws_payload_text;

pub(in crate::engine::runner::dispatch) async fn execute_ws_step_smoke(
    exec: &mut SmokeStepCtx<'_, '_>,
    frames: usize,
    ping_interval: Option<Duration>,
    send_interval: Option<Duration>,
) -> StepDispatchFlow {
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
        let target_base = exec
            .st
            .compiled
            .target_base(&exec.rt.target_base)
            .to_string();
        let input = BeforeHookInput {
            method: "WS".to_string(),
            url: url.clone(),
            orig_path: orig_path.clone(),
            req_hdrs: &req_hdrs,
            orig_body: orig_body.clone(),
            req_body_for_error: None,
        };
        if let Some(flow) = exec.run_before_request_hook(input, |mutated| {
            apply_ws_before_hook(
                &mut uri,
                &mut url,
                &mut req_headers,
                &mut payload,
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
            let json_body: Option<Value> = ws_out
                .last_frame_payload
                .as_deref()
                .and_then(|b| serde_json::from_slice(b).ok());
            let hook_taint_json_override = ws_out
                .last_frame_text
                .as_deref()
                .and_then(|t| serde_json::from_str::<Value>(t).ok());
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
            let checks = &exec.st.compiled.checks;
            let ws_ref = &ws_out;
            exec.finish_response(SmokeResponseOutcome {
                method: "WS".to_string(),
                url: &url,
                status: Some(101),
                hook_status: 101,
                duration_ms: ws_out.total_duration.as_secs_f64() * 1000.0,
                req_hdrs: &req_hdrs,
                resp_hdrs,
                resp_body_bytes: None,
                json_body,
                hook_taint_json_override,
                hook_body_override: Some(resp_body),
                include_snippet_on_hook_abort: true,
                make_body_snip: |guard: &EphemeralTaintGuard<'_>| {
                    let last_frame = ws_ref.last_frame_text.as_deref().map(|s| {
                        let scrubbed = guard.scrub_str(s);
                        truncate_utf8(&scrubbed, 512).to_owned()
                    });
                    let summary_json = serde_json::json!({
                        "frames_sent": ws_ref.frames_sent,
                        "frames_received": ws_ref.frames_received,
                        "pings_sent": ws_ref.pings_sent,
                        "pongs_received": ws_ref.pongs_received,
                        "last_frame": last_frame,
                    });
                    serde_json::to_string(&summary_json)
                        .ok()
                        .map(|s| truncate_utf8(&guard.scrub_str(&s), 1024).to_owned())
                },
                check_fn: move |jb| {
                    let gql_check_res = if let Some(gql) = ws_ref.graphql.as_ref() {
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
                    } else if let Some(msg) = subscription_error(ws_ref) {
                        StepCheckResult::ProtocolStatusFailed(msg)
                    } else {
                        StepCheckResult::Passed
                    }
                },
            })
        }
        Err(WsAttemptError::Protocol(ProtocolError::WsUpgradeHttp {
            status,
            headers,
            body_snippet,
            message,
        })) => {
            let resp_hdrs = header_map_to_pairs(&headers);
            let body_snip = body_snippet.as_deref().map(|s| {
                // `protocols/ws.rs` slices upgrade error bodies at 4096 bytes and
                // `String::from_utf8_lossy` never shrinks length.
                let scrubbed = if s.len() >= 4096 {
                    exec.taint_guard.scrub_truncated_str(s)
                } else {
                    exec.taint_guard.scrub_str(s)
                };
                truncate_utf8(&scrubbed, 1024).to_owned()
            });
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

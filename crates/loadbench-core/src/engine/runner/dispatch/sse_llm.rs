//! SSE and LLM (including agentic loop) step executor for `--smoke` and load iterations.

use std::sync::Arc;
use std::time::{Duration, Instant};

use bytes::Bytes;
use http::{Method, Uri};
use serde_json::Value;
use tokio::sync::watch;

use crate::engine::lifecycle::{
    CompiledStep, LifecycleError, evaluate_compiled_sse_checks, header_map_to_pairs,
    join_target_and_path,
};
use crate::engine::retry::{AttemptOutcome, execute_with_retry};
#[cfg(feature = "llm")]
use crate::metrics::MetricKey;
use crate::metrics::{PhaseStamp, StatusClass};
use crate::protocols::{ProtocolError, SseConfig, SseStreamSummary, run_sse_stream};
use crate::safety::EphemeralTaintGuard;

use super::super::hooks::{
    HookRequest, HookResponse, HookStepControl, btree_to_header_map, invoke_after_response,
    invoke_before_request, pairs_to_btree, record_pre_dispatch_hook_error, template_ctx_to_btree,
};
use super::super::runtime::RunnerRuntime;
use super::super::types::SmokeStepTrace;
use super::super::{
    AtomicCounterGuard, parse_retry_after, taint_and_apply_extracts, taint_secret_extracts,
    taint_step_request_headers, truncate_utf8, wait_for_stop,
};
#[cfg(feature = "llm")]
use super::super::{record_agg_sample, record_agg_samples, wait_for_hard_stop};
use super::{
    ExtraSeries, IterStepCtx, PrimaryLatencies, SmokeStepCtx, StepCheckResult, StepDispatchFlow,
    StepOutcome, StepSuccessOutcome,
};

enum SseAttemptError {
    Interrupted,
    Protocol(ProtocolError),
}

pub(super) async fn execute_sse_step_smoke(
    exec: &mut SmokeStepCtx<'_, '_>,
    max_events: Option<usize>,
    collect_events: bool,
    graphql: bool,
) -> StepDispatchFlow {
    #[allow(unused_mut)]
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
        let hook_req = HookRequest {
            method: method.as_str().to_string(),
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
                    method = Method::from_bytes(mutated.method.as_bytes()).map_err(|e| {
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
                        uri = url.parse::<Uri>().map_err(|e| LifecycleError::InvalidUri {
                            uri: url.clone(),
                            detail: e.to_string(),
                        })?;
                    }
                    req_headers = btree_to_header_map(&mutated.headers)?;
                    if mutated.body != orig_body {
                        req_body = if mutated.body.is_empty() {
                            None
                        } else {
                            Some(Bytes::from(mutated.body))
                        };
                    }
                    Ok(())
                })();
                if let Err(err) = apply_res {
                    exec.push_error_trace(method.as_str(), &url, &req_hdrs, &err.to_string());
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
                exec.push_error_trace(method.as_str(), &url, &req_hdrs, &reason);
                return StepDispatchFlow::BreakLoop;
            }
        }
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
            let make_body_snip = |guard: &EphemeralTaintGuard<'_>| {
                let last_event_data = summary
                    .events
                    .last()
                    .and_then(|ev| std::str::from_utf8(&ev.data).ok())
                    .map(|s| {
                        let scrubbed = guard.scrub_str(s);
                        truncate_utf8(&scrubbed, 512).to_owned()
                    })
                    .or_else(|| {
                        summary.raw_error_body.as_deref().map(|b| {
                            let raw = String::from_utf8_lossy(b);
                            let scrubbed = guard.scrub_str(&raw);
                            truncate_utf8(&scrubbed, 512).to_owned()
                        })
                    });
                let summary_json = serde_json::json!({
                    "events_total": summary.events_total,
                    "ttfe_ms": summary.ttfe.map(|d| d.as_secs_f64() * 1000.0),
                    "completed_cleanly": summary.completed_cleanly,
                    "bytes_received": summary.bytes_received,
                    "last_event_data": last_event_data,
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
                    json_body.as_ref(),
                );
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
                let hook_resp = HookResponse {
                    status,
                    headers: pairs_to_btree(&resp_hdrs),
                    body: resp_body_str,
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
                            req_method_str,
                            &url,
                            Some(status),
                            summary.stream_duration.as_secs_f64() * 1000.0,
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
                let extract_err = taint_and_apply_extracts(
                    exec.taint_guard,
                    exec.ctx,
                    &exec.st.compiled.label,
                    &exec.st.compiled.extracts,
                    json_body.as_ref(),
                    &resp_hdrs,
                );
                if let Err(chk_err) = evaluate_compiled_sse_checks(
                    &exec.st.compiled.checks,
                    status,
                    summary.events_total as usize,
                    json_body.as_ref(),
                ) {
                    *exec.all_ok = false;
                    step_err = Some(exec.taint_guard.scrub_str(&chk_err.to_string()));
                } else if !summary.completed_cleanly {
                    *exec.all_ok = false;
                    step_err = Some("SSE stream terminated prematurely".to_string());
                } else if exec.st.compiled.checks.is_empty() && status >= 400 {
                    *exec.all_ok = false;
                    step_err = Some(format!("HTTP {status}"));
                }
                if let Some(ext_err) = extract_err {
                    *exec.all_ok = false;
                    step_err = Some(exec.taint_guard.scrub_str(&ext_err.to_string()));
                }
            }

            exec.trace_steps.push(SmokeStepTrace {
                scenario: exec.sc.name.clone(),
                step: exec.taint_guard.scrub_url(&exec.st.compiled.label),
                method: req_method_str,
                url: exec.taint_guard.scrub_url(&url),
                status: Some(status),
                duration_ms: summary.stream_duration.as_secs_f64() * 1000.0,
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

pub(super) async fn execute_sse_step_iteration(
    exec: &mut IterStepCtx<'_, '_>,
    max_events: Option<usize>,
    collect_events: bool,
    graphql: bool,
) -> StepDispatchFlow {
    #[allow(unused_mut)]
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
        let hook_req = HookRequest {
            method: method.as_str().to_string(),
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
                    method = Method::from_bytes(mutated.method.as_bytes()).map_err(|e| {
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
                        uri = url.parse::<Uri>().map_err(|e| LifecycleError::InvalidUri {
                            uri: url.clone(),
                            detail: e.to_string(),
                        })?;
                    }
                    req_headers = btree_to_header_map(&mutated.headers)?;
                    if mutated.body != orig_body {
                        req_body = if mutated.body.is_empty() {
                            None
                        } else {
                            Some(Bytes::from(mutated.body))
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
                        method.as_str(),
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
                    method.as_str(),
                    &url,
                    &reason,
                    &req_hdrs,
                    (!orig_body.is_empty()).then_some(orig_body.as_bytes()),
                );
                return StepDispatchFlow::BreakLoop;
            }
        }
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

/// Run one SSE step. Steps carrying an LLM profile go through the single LLM choke point
/// ([`crate::engine::llm_exec::run_llm_call`]) and have their outcome folded into the run totals.
///
/// `stamp` is the dispatch-time phase stamp (`None` for smoke runs). LLM latency distributions
/// are only recorded when the phase records metrics; with a stamp, the per-step
/// `<step>:llm_ttft`, `<step>:llm_itl` and `<step>:llm_tpot` series are also recorded into the
/// run's [`HistogramAggregator`].
///
/// Steps with `sse.agentic_loop` run a whole agent task ([`crate::engine::agentic`]); each of
/// its turns goes through the same choke point and the step result covers the whole task.
async fn run_sse_or_llm(
    rt: &RunnerRuntime,
    step: &CompiledStep,
    cfg: &SseConfig,
    vu_id: u64,
    stamp: Option<PhaseStamp>,
) -> Result<SseStreamSummary, SseAttemptError> {
    #[cfg(feature = "llm")]
    if let Some(spec) = step.llm_spec() {
        // One sink for every LLM request of this step (single call or every agentic turn):
        // run telemetry (#113, phase-gated distributions + per-step series), the 3-phase cost
        // ledger (#120) and the graceful stop when the ledger trips.
        let on_exhausted = || rt.shutdown_signal.trigger_graceful_stop();
        let sink = RunnerLlmSink {
            rt,
            cfg,
            stamp,
            on_exhausted: &on_exhausted,
        };
        if let Some(limits) = step.agentic_limits() {
            // Multi-turn agent task: every turn still goes through `run_llm_call` with `sink`.
            // Tool calls go to the step's `tool_handlers` over the run's SSRF-pinned connector
            // (or placeholders).
            let dispatcher =
                step.tool_handlers()
                    .map(|handlers| crate::engine::tool_dispatch::ToolDispatcher {
                        handlers,
                        connector: &rt.protocol_connector,
                        vu_id,
                        redactor: Some(&rt.redactor),
                    });
            let tools: &dyn crate::engine::agentic::ToolExecutor = match &dispatcher {
                Some(d) => d,
                None => &crate::engine::agentic::PlaceholderToolExecutor,
            };
            let run = crate::engine::agentic::run_agentic_loop(
                rt.connector_for(step),
                cfg,
                vu_id,
                spec,
                limits,
                tools,
                &sink,
                &rt.agentic_stats,
            )
            .await;
            // A turn refused by the cost ledger or stopped by graceful stop sent nothing: treat it like a stop.
            if matches!(
                run.termination,
                crate::engine::agentic::AgenticTermination::BudgetRefused
                    | crate::engine::agentic::AgenticTermination::Cancelled
            ) {
                return Err(SseAttemptError::Interrupted);
            }
            return run.stream.map_err(SseAttemptError::Protocol);
        }
        let call =
            crate::engine::llm_exec::run_llm_call(rt.connector_for(step), cfg, vu_id, spec, &sink)
                .await;
        // A call refused by the cost ledger or skipped due to graceful stop sent nothing: treat it like a stop, not a failure.
        if call.outcome.budget_refused
            || (call.outcome.cancelled && rt.shutdown_signal.stage() >= 1)
        {
            return Err(SseAttemptError::Interrupted);
        }
        return call.stream.map_err(SseAttemptError::Protocol);
    }
    #[cfg(not(feature = "llm"))]
    let _ = stamp;
    run_sse_stream(rt.connector_for(step), cfg, vu_id)
        .await
        .map_err(SseAttemptError::Protocol)
}

/// The runner's [`LlmOutcomeSink`](crate::engine::llm_exec::LlmOutcomeSink) for one LLM step
/// execution: folds every outcome into the run telemetry (distributions only in phases that
/// record metrics, plus the per-step `<step>:llm_*` aggregator series), exposes the run's cost
/// ledger to the choke point and triggers the graceful stop when the ledger trips.
#[cfg(feature = "llm")]
struct RunnerLlmSink<'a> {
    rt: &'a RunnerRuntime,
    cfg: &'a SseConfig,
    /// Dispatch-time phase stamp (`None` for smoke runs: run-level telemetry only).
    stamp: Option<PhaseStamp>,
    on_exhausted: &'a (dyn Fn() + Send + Sync),
}

#[cfg(feature = "llm")]
impl crate::engine::llm_exec::LlmOutcomeSink for RunnerLlmSink<'_> {
    fn record(&self, outcome: &crate::protocols::llm::LlmCallOutcome) {
        let record_distributions = self.stamp.is_none_or(|s| s.record_metrics);
        self.rt
            .llm_stats
            .record_phased(outcome, record_distributions);
        if let Some(stamp) = self.stamp.filter(|s| s.record_metrics) {
            record_llm_step_series(self.rt, stamp, self.cfg, outcome);
        }
    }

    fn cost_ledger(&self) -> Option<&crate::safety::CostLedger> {
        Some(&self.rt.cost_ledger)
    }

    fn budget_exhausted(&self) {
        (self.on_exhausted)();
    }

    fn stop_requested(&self) -> bool {
        self.rt.shutdown_signal.stage() >= 1
    }

    fn stop_watch(&self) -> Option<watch::Receiver<u8>> {
        Some(self.rt.shutdown_signal.subscribe())
    }

    fn redactor(&self) -> Option<&crate::safety::Redactor> {
        Some(&self.rt.redactor)
    }
}

/// Record one LLM call's TTFT/ITL/TPOT into the per-step aggregator series (2xx only).
#[cfg(feature = "llm")]
fn record_llm_step_series(
    rt: &RunnerRuntime,
    stamp: PhaseStamp,
    cfg: &SseConfig,
    outcome: &crate::protocols::llm::LlmCallOutcome,
) {
    let Some(status) = outcome.status.filter(|s| (200..300).contains(s)) else {
        return;
    };
    let timings = outcome.timings();
    let key = |suffix: &str| MetricKey {
        scenario: cfg.scenario.clone(),
        step: format!("{}:{suffix}", cfg.step),
        status_class: StatusClass::from_status(Some(status)),
        phase_id: None,
    };
    let [ttft_s, itl_s, tpot_s] = crate::metrics::LLM_STEP_SERIES;
    if let Some(ttft) = timings.ttft {
        record_agg_sample(&rt.histogram_aggregator, stamp, key(ttft_s), ttft);
    }
    record_agg_samples(&rt.histogram_aggregator, stamp, &key(itl_s), &timings.itl);
    if let Some(tpot) = timings.tpot {
        record_agg_sample(&rt.histogram_aggregator, stamp, key(tpot_s), tpot);
    }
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

#[cfg(feature = "llm")]
async fn wait_for_llm_stop(rx: &mut watch::Receiver<u8>, graceful_stop: Duration) {
    wait_for_stop(rx).await;
    if *rx.borrow() >= 2 {
        return;
    }
    tokio::select! {
        biased;
        _ = wait_for_hard_stop(rx) => {}
        _ = tokio::time::sleep(graceful_stop) => {}
    }
}

fn step_is_llm(step: &CompiledStep) -> bool {
    #[cfg(feature = "llm")]
    {
        step.llm_spec().is_some()
    }
    #[cfg(not(feature = "llm"))]
    {
        let _ = step;
        false
    }
}

async fn wait_for_step_stop(rx: &mut watch::Receiver<u8>, is_llm: bool, graceful_stop: Duration) {
    #[cfg(feature = "llm")]
    if is_llm {
        wait_for_llm_stop(rx, graceful_stop).await;
        return;
    }
    #[cfg(not(feature = "llm"))]
    let _ = (is_llm, graceful_stop);
    wait_for_stop(rx).await;
}

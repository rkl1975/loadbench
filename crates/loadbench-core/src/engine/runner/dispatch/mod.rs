//! Per-protocol step executors and shared step outcome accounting for
//! [`ScenarioRunner`](super::ScenarioRunner).

#[cfg(feature = "protocols")]
mod grpc;
#[cfg(feature = "http3")]
mod h3;
mod http;
#[cfg(feature = "protocols")]
mod sse_llm;
#[cfg(feature = "protocols")]
mod ws;

use std::sync::Arc;
use std::sync::atomic::Ordering;
use std::time::{Duration, Instant};

use serde_json::Value;

use crate::config::ExtractFailurePolicy;
use crate::engine::lifecycle::CompiledStepKind;
#[cfg(not(feature = "protocols"))]
use crate::engine::lifecycle::join_target_and_path;
use crate::metrics::{CounterDelta, MetricKey, PhaseStamp, StatusClass};
#[cfg(feature = "protocols")]
use crate::protocols::{GraphQlWsOutcome, GrpcStreamOutcome};
use crate::safety::EphemeralTaintGuard;
use crate::transport::VuCookieJar;

use super::hooks::{
    HookResponse, HookStepControl, invoke_after_response, pairs_to_btree, template_ctx_to_btree,
};
#[cfg(feature = "protocols")]
use super::record_agg_samples;
use super::runtime::{RunnerRuntime, ScenarioMetricsRuntime};
use super::types::{CompiledScenario, CompiledScenarioStep, SmokeStepTrace};
use super::{
    record_agg_counters, record_agg_sample, record_latency, record_step_error,
    record_step_error_with_count, taint_and_apply_extracts, taint_secret_extracts,
};

/// Loop control returned by per-protocol step executors to `run_smoke` and `execute_iteration`.
pub(super) enum StepDispatchFlow {
    /// Step completed normally; proceed to post-step logic (`abort_on`, think time, `step_idx += 1`).
    Continue,
    /// Step was skipped or jumped to a new `step_idx`; immediately `continue` the step loop.
    NextStep,
    /// Abort the scenario step loop (`break`).
    BreakLoop,
    /// Exit `execute_iteration` immediately (`return`, used on feeder exhaustion in gRPC streams).
    #[cfg(feature = "protocols")]
    ReturnIteration,
}

/// Shared mutable context for executing one step during `--smoke`.
pub(super) struct SmokeStepCtx<'a, 't> {
    pub(super) rt: &'a RunnerRuntime,
    pub(super) sc: &'a CompiledScenario,
    pub(super) st: &'a CompiledScenarioStep,
    pub(super) step_start: Instant,
    pub(super) cookies: &'a VuCookieJar,
    pub(super) ctx: &'a mut crate::feeders::template::TemplateContext,
    pub(super) taint_guard: &'a mut EphemeralTaintGuard<'t>,
    pub(super) step_idx: &'a mut usize,
    pub(super) jump_count: &'a mut usize,
    pub(super) trace_steps: &'a mut Vec<SmokeStepTrace>,
    pub(super) all_ok: &'a mut bool,
}

impl SmokeStepCtx<'_, '_> {
    pub(super) fn push_error_trace(
        &mut self,
        method: impl Into<String>,
        url: &str,
        req_hdrs: &[(String, String)],
        error: &str,
    ) {
        *self.all_ok = false;
        self.trace_steps.push(SmokeStepTrace {
            scenario: self.sc.name.clone(),
            step: self.taint_guard.scrub_url(&self.st.compiled.label),
            method: method.into(),
            url: self.taint_guard.scrub_url(url),
            status: None,
            duration_ms: self.step_start.elapsed().as_secs_f64() * 1000.0,
            request_headers: self.taint_guard.scrub_headers(req_hdrs),
            response_headers: Vec::new(),
            response_body_snippet: None,
            error: Some(self.taint_guard.scrub_str(error)),
        });
    }

    #[allow(clippy::too_many_arguments)]
    pub(super) fn push_response_error_trace(
        &mut self,
        method: impl Into<String>,
        url: &str,
        status: Option<u16>,
        duration_ms: f64,
        req_hdrs: &[(String, String)],
        resp_hdrs: &[(String, String)],
        response_body_snippet: Option<String>,
        error: &str,
    ) {
        *self.all_ok = false;
        self.trace_steps.push(SmokeStepTrace {
            scenario: self.sc.name.clone(),
            step: self.taint_guard.scrub_url(&self.st.compiled.label),
            method: method.into(),
            url: self.taint_guard.scrub_url(url),
            status,
            duration_ms,
            request_headers: self.taint_guard.scrub_headers(req_hdrs),
            response_headers: self.taint_guard.scrub_headers(resp_hdrs),
            response_body_snippet,
            error: Some(self.taint_guard.scrub_str(error)),
        });
    }
}

/// Shared mutable context for executing one step during a load iteration.
pub(super) struct IterStepCtx<'a, 't> {
    pub(super) rt: &'a Arc<RunnerRuntime>,
    pub(super) scenario_idx: usize,
    pub(super) scenario: &'a CompiledScenario,
    pub(super) sc_metrics: &'a ScenarioMetricsRuntime,
    pub(super) step: &'a CompiledScenarioStep,
    pub(super) stamp: PhaseStamp,
    pub(super) record_metrics: bool,
    pub(super) vu_id: usize,
    pub(super) cookies: &'a Arc<VuCookieJar>,
    pub(super) iter_ctx: &'a mut crate::engine::pacer::IterationContext,
    pub(super) ctx: &'a mut crate::feeders::template::TemplateContext,
    pub(super) taint_guard: &'a mut EphemeralTaintGuard<'t>,
    pub(super) step_idx: &'a mut usize,
    pub(super) jump_count: &'a mut usize,
    pub(super) step_failed: &'a mut bool,
    pub(super) aborted_by_extract: &'a mut bool,
}

impl IterStepCtx<'_, '_> {
    pub(super) fn record_render_error(&self, method: &str, url: &str, err_msg: &str) {
        self.rt.http_reqs_total.fetch_add(1, Ordering::Relaxed);
        self.sc_metrics
            .http_reqs_total
            .fetch_add(1, Ordering::Relaxed);
        self.rt
            .status_transport_error
            .fetch_add(1, Ordering::Relaxed);
        record_step_error(
            self.rt,
            self.scenario_idx,
            self.taint_guard,
            &self.scenario.name,
            &self.step.compiled.label,
            method,
            url,
            None,
            err_msg,
            &[],
            None,
            &[],
            None,
        );
        record_agg_counters(
            &self.rt.histogram_aggregator,
            self.stamp,
            CounterDelta {
                http_reqs_total: 1,
                http_req_failed: 1,
                ..Default::default()
            },
        );
    }

    #[allow(clippy::too_many_arguments)]
    pub(super) fn finish_outcome<'o, F>(
        &mut self,
        url: &'o str,
        req_method: &'o str,
        req_hdrs: &'o [(String, String)],
        req_body_bytes: Option<&'o [u8]>,
        attempt_start: Instant,
        http_reqs_total: u64,
        retries_total: u64,
        outcome: StepOutcome<'o, F>,
    ) -> StepDispatchFlow
    where
        F: FnOnce(Option<&Value>) -> StepCheckResult,
    {
        match account_step_outcome(
            StepAccountingCtx {
                rt: self.rt,
                scenario_idx: self.scenario_idx,
                scenario: self.scenario,
                sc_metrics: self.sc_metrics,
                step: self.step,
                stamp: self.stamp,
                record_metrics: self.record_metrics,
                url,
                req_method,
                req_hdrs,
                req_body_bytes,
                attempt_start,
                http_reqs_total,
                retries_total,
            },
            StepAccountingState {
                iter_ctx: self.iter_ctx,
                ctx: self.ctx,
                taint_guard: self.taint_guard,
                jump_count: self.jump_count,
                step_idx: self.step_idx,
                step_failed: self.step_failed,
                aborted_by_extract: self.aborted_by_extract,
            },
            outcome,
        ) {
            StepPostOutcome::Continue => StepDispatchFlow::Continue,
            StepPostOutcome::NextStep => StepDispatchFlow::NextStep,
            StepPostOutcome::BreakLoop => StepDispatchFlow::BreakLoop,
        }
    }
}

/// Dispatch one scenario step during `--smoke` to its protocol executor.
pub(super) async fn dispatch_step_smoke(exec: &mut SmokeStepCtx<'_, '_>) -> StepDispatchFlow {
    match &exec.st.compiled.kind {
        CompiledStepKind::Http { .. } => http::execute_http_step_smoke(exec).await,
        #[cfg(feature = "protocols")]
        CompiledStepKind::Grpc {
            method,
            calls_per_connection,
            ..
        } => {
            let method = method.clone();
            let calls_per_connection = *calls_per_connection;
            grpc::execute_grpc_step_smoke(exec, &method, calls_per_connection).await
        }
        #[cfg(feature = "protocols")]
        CompiledStepKind::Ws {
            frames,
            ping_interval,
            send_interval,
            ..
        } => {
            let frames = *frames;
            let ping_interval = *ping_interval;
            let send_interval = *send_interval;
            ws::execute_ws_step_smoke(exec, frames, ping_interval, send_interval).await
        }
        #[cfg(feature = "protocols")]
        CompiledStepKind::Sse {
            max_events,
            collect_events,
            graphql,
            ..
        } => {
            let max_events = *max_events;
            let collect_events = *collect_events;
            let graphql = *graphql;
            sse_llm::execute_sse_step_smoke(exec, max_events, collect_events, graphql).await
        }
        #[cfg(not(feature = "protocols"))]
        _ => {
            let url = join_target_and_path(
                exec.st.compiled.target_base(&exec.rt.target_base),
                exec.st.compiled.raw_target_path(),
            );
            let method = exec.st.compiled.method_str().to_string();
            exec.push_error_trace(
                method,
                &url,
                &[],
                "protocol execution is not enabled in this build",
            );
            StepDispatchFlow::BreakLoop
        }
    }
}

/// Dispatch one scenario step during a load iteration to its protocol executor.
pub(super) async fn dispatch_step_iteration(exec: &mut IterStepCtx<'_, '_>) -> StepDispatchFlow {
    match &exec.step.compiled.kind {
        CompiledStepKind::Http { .. } => http::execute_http_step_iteration(exec).await,
        #[cfg(feature = "protocols")]
        CompiledStepKind::Grpc {
            method,
            calls_per_connection,
            ..
        } => {
            let method = method.clone();
            let calls_per_connection = *calls_per_connection;
            grpc::execute_grpc_step_iteration(exec, &method, calls_per_connection).await
        }
        #[cfg(feature = "protocols")]
        CompiledStepKind::Ws {
            frames,
            ping_interval,
            send_interval,
            ..
        } => {
            let frames = *frames;
            let ping_interval = *ping_interval;
            let send_interval = *send_interval;
            ws::execute_ws_step_iteration(exec, frames, ping_interval, send_interval).await
        }
        #[cfg(feature = "protocols")]
        CompiledStepKind::Sse {
            max_events,
            collect_events,
            graphql,
            ..
        } => {
            let max_events = *max_events;
            let collect_events = *collect_events;
            let graphql = *graphql;
            sse_llm::execute_sse_step_iteration(exec, max_events, collect_events, graphql).await
        }
        #[cfg(not(feature = "protocols"))]
        _ => StepDispatchFlow::BreakLoop,
    }
}

pub(super) enum StepPostOutcome {
    Continue,
    #[cfg_attr(
        not(any(feature = "scripting", feature = "wasm-hooks")),
        allow(dead_code)
    )]
    NextStep,
    BreakLoop,
}

pub(super) enum PrimaryLatencies<'a> {
    Single(Duration),
    #[cfg(feature = "protocols")]
    Slice(&'a [Duration]),
    #[cfg(not(feature = "protocols"))]
    _Phantom(std::marker::PhantomData<&'a ()>),
}

pub(super) enum ExtraSeries<'a> {
    None,
    #[cfg(feature = "http3")]
    QuicHandshake(Duration),
    #[cfg(feature = "protocols")]
    GrpcStream(&'a GrpcStreamOutcome),
    #[cfg(feature = "protocols")]
    Ws {
        graphql: Option<&'a GraphQlWsOutcome>,
        ping_rtts: &'a [Duration],
    },
    #[cfg(feature = "protocols")]
    Sse {
        ttfe: Option<Duration>,
        inter_event_shard: &'a crate::metrics::histogram::LatencyShard,
    },
    #[cfg(not(feature = "protocols"))]
    _Phantom(std::marker::PhantomData<&'a ()>),
}

pub(super) enum StepCheckResult {
    Passed,
    CheckFailed(String),
    ProtocolStatusFailed(String),
}

pub(super) struct StepSuccessOutcome<'a, F>
where
    F: FnOnce(Option<&Value>) -> StepCheckResult,
{
    pub(super) latencies: PrimaryLatencies<'a>,
    pub(super) status_class: StatusClass,
    pub(super) status_for_error: Option<u16>,
    #[cfg_attr(
        not(any(feature = "scripting", feature = "wasm-hooks")),
        allow(dead_code)
    )]
    pub(super) hook_status: u16,
    pub(super) extra_series: ExtraSeries<'a>,
    pub(super) resp_hdrs: Vec<(String, String)>,
    pub(super) resp_body_bytes: Option<&'a [u8]>,
    pub(super) err_resp_body: Option<&'a [u8]>,
    pub(super) json_body: Option<Value>,
    #[cfg_attr(
        not(any(feature = "scripting", feature = "wasm-hooks")),
        allow(dead_code)
    )]
    pub(super) hook_taint_json_override: Option<Value>,
    #[cfg_attr(
        not(any(feature = "scripting", feature = "wasm-hooks")),
        allow(dead_code)
    )]
    pub(super) hook_body_override: Option<String>,
    pub(super) check_fn: F,
}

pub(super) enum StepOutcome<'a, F>
where
    F: FnOnce(Option<&Value>) -> StepCheckResult,
{
    Success(StepSuccessOutcome<'a, F>),
    Interrupted,
    ProtocolError {
        status: Option<u16>,
        status_class: StatusClass,
        message: String,
        resp_hdrs: Vec<(String, String)>,
        resp_body: Option<&'a [u8]>,
    },
}

pub(super) struct StepAccountingCtx<'a> {
    pub(super) rt: &'a RunnerRuntime,
    pub(super) scenario_idx: usize,
    pub(super) scenario: &'a CompiledScenario,
    pub(super) sc_metrics: &'a ScenarioMetricsRuntime,
    pub(super) step: &'a CompiledScenarioStep,
    pub(super) stamp: PhaseStamp,
    pub(super) record_metrics: bool,
    pub(super) url: &'a str,
    pub(super) req_method: &'a str,
    pub(super) req_hdrs: &'a [(String, String)],
    pub(super) req_body_bytes: Option<&'a [u8]>,
    pub(super) attempt_start: Instant,
    pub(super) http_reqs_total: u64,
    pub(super) retries_total: u64,
}

pub(super) struct StepAccountingState<'a, 't> {
    pub(super) iter_ctx: &'a mut crate::engine::pacer::IterationContext,
    pub(super) ctx: &'a mut crate::feeders::template::TemplateContext,
    pub(super) taint_guard: &'a mut EphemeralTaintGuard<'t>,
    pub(super) jump_count: &'a mut usize,
    pub(super) step_idx: &'a mut usize,
    pub(super) step_failed: &'a mut bool,
    pub(super) aborted_by_extract: &'a mut bool,
}

pub(super) fn account_step_outcome<'a, F>(
    ac: StepAccountingCtx<'a>,
    state: StepAccountingState<'a, '_>,
    outcome: StepOutcome<'a, F>,
) -> StepPostOutcome
where
    F: FnOnce(Option<&Value>) -> StepCheckResult,
{
    if matches!(outcome, StepOutcome::Interrupted) {
        return StepPostOutcome::BreakLoop;
    }

    if ac.retries_total > 0 {
        ac.rt
            .retries_total
            .fetch_add(ac.retries_total, Ordering::Relaxed);
    }
    ac.rt
        .http_reqs_total
        .fetch_add(ac.http_reqs_total, Ordering::Relaxed);
    ac.sc_metrics
        .http_reqs_total
        .fetch_add(ac.http_reqs_total, Ordering::Relaxed);

    let ok = match outcome {
        StepOutcome::Interrupted => unreachable!("handled above"),
        StepOutcome::ProtocolError {
            status,
            status_class,
            message,
            resp_hdrs,
            resp_body,
        } => {
            increment_status_class_counter(ac.rt, status_class);
            *state.step_failed = true;
            record_agg_sample(
                &ac.rt.histogram_aggregator,
                ac.stamp,
                MetricKey {
                    scenario: ac.scenario.name.clone(),
                    step: ac.step.compiled.label.clone(),
                    status_class,
                    phase_id: None,
                },
                ac.attempt_start.elapsed(),
            );
            record_agg_counters(
                &ac.rt.histogram_aggregator,
                ac.stamp,
                CounterDelta {
                    http_reqs_total: ac.http_reqs_total,
                    retries_total: ac.retries_total,
                    http_req_failed: 1,
                    policy_throttled_total: 0,
                },
            );
            record_step_error(
                ac.rt,
                ac.scenario_idx,
                state.taint_guard,
                &ac.scenario.name,
                &ac.step.compiled.label,
                ac.req_method,
                ac.url,
                status,
                &message,
                ac.req_hdrs,
                ac.req_body_bytes,
                &resp_hdrs,
                resp_body,
            );
            return StepPostOutcome::Continue;
        }
        StepOutcome::Success(ok) => ok,
    };

    let record_one = |dur: Duration, iter_ctx: &mut crate::engine::pacer::IterationContext| {
        let sample = iter_ctx.clock.record_step(*state.step_idx, dur);
        if ac.record_metrics {
            record_latency(&ac.rt.service_hist, sample.service_latency);
            record_latency(&ac.rt.co_hist, sample.co_corrected_latency);
            record_latency(&ac.sc_metrics.service_hist, sample.service_latency);
            record_latency(&ac.sc_metrics.co_hist, sample.co_corrected_latency);
        }
        record_agg_sample(
            &ac.rt.histogram_aggregator,
            ac.stamp,
            MetricKey {
                scenario: ac.scenario.name.clone(),
                step: ac.step.compiled.label.clone(),
                status_class: ok.status_class,
                phase_id: None,
            },
            sample.service_latency,
        );
    };
    match ok.latencies {
        PrimaryLatencies::Single(dur) => record_one(dur, state.iter_ctx),
        #[cfg(feature = "protocols")]
        PrimaryLatencies::Slice(durs) => {
            for dur in durs {
                record_one(*dur, state.iter_ctx);
            }
        }
        #[cfg(not(feature = "protocols"))]
        PrimaryLatencies::_Phantom(_) => {}
    }

    increment_status_class_counter(ac.rt, ok.status_class);

    match ok.extra_series {
        ExtraSeries::None => {}
        #[cfg(feature = "http3")]
        ExtraSeries::QuicHandshake(dur) => {
            record_agg_sample(
                &ac.rt.histogram_aggregator,
                ac.stamp,
                MetricKey {
                    scenario: ac.scenario.name.clone(),
                    step: format!("{}:quic_handshake", ac.step.compiled.label),
                    status_class: ok.status_class,
                    phase_id: None,
                },
                dur,
            );
        }
        #[cfg(feature = "protocols")]
        ExtraSeries::GrpcStream(stream) => {
            record_grpc_stream_series(
                ac.rt,
                ac.stamp,
                &ac.scenario.name,
                &ac.step.compiled.label,
                ok.status_class,
                stream,
            );
        }
        #[cfg(feature = "protocols")]
        ExtraSeries::Ws { graphql, ping_rtts } => {
            if let Some(graphql) = graphql {
                record_subscription_series(
                    ac.rt,
                    ac.stamp,
                    &ac.scenario.name,
                    &ac.step.compiled.label,
                    ok.status_class,
                    graphql,
                );
            }
            for ping_rtt in ping_rtts {
                record_agg_sample(
                    &ac.rt.histogram_aggregator,
                    ac.stamp,
                    MetricKey {
                        scenario: ac.scenario.name.clone(),
                        step: format!("{}:ping", ac.step.compiled.label),
                        status_class: ok.status_class,
                        phase_id: None,
                    },
                    *ping_rtt,
                );
            }
        }
        #[cfg(feature = "protocols")]
        ExtraSeries::Sse {
            ttfe,
            inter_event_shard,
        } => {
            if let Some(ttfe) = ttfe {
                record_agg_sample(
                    &ac.rt.histogram_aggregator,
                    ac.stamp,
                    MetricKey {
                        scenario: ac.scenario.name.clone(),
                        step: format!("{}:ttfe", ac.step.compiled.label),
                        status_class: ok.status_class,
                        phase_id: None,
                    },
                    ttfe,
                );
            }
            for iv in inter_event_shard.histogram().iter_recorded() {
                let count = iv.count_at_value();
                let us = iv.value_iterated_to();
                for _ in 0..count {
                    record_agg_sample(
                        &ac.rt.histogram_aggregator,
                        ac.stamp,
                        MetricKey {
                            scenario: ac.scenario.name.clone(),
                            step: format!("{}:inter_event", ac.step.compiled.label),
                            status_class: ok.status_class,
                            phase_id: None,
                        },
                        Duration::from_micros(us),
                    );
                }
            }
        }
        #[cfg(not(feature = "protocols"))]
        ExtraSeries::_Phantom(_) => {}
    }

    if ac.step.hooks.has_after_response() {
        // Hooks can abort before extraction runs; taint secret extracts first.
        let taint_json = ok
            .hook_taint_json_override
            .as_ref()
            .or(ok.json_body.as_ref());
        taint_secret_extracts(
            state.taint_guard,
            &ac.step.compiled.extracts,
            &ok.resp_hdrs,
            taint_json,
        );
        let body_str = ok.hook_body_override.unwrap_or_else(|| {
            ok.resp_body_bytes
                .map(|b| String::from_utf8_lossy(b).into_owned())
                .unwrap_or_default()
        });
        let hook_resp = HookResponse {
            status: ok.hook_status,
            headers: pairs_to_btree(&ok.resp_hdrs),
            body: body_str,
            vars: template_ctx_to_btree(state.ctx),
        };
        match invoke_after_response(
            ac.rt,
            ac.scenario,
            &ac.step.hooks,
            hook_resp,
            state.ctx,
            state.taint_guard,
            state.jump_count,
        ) {
            Ok(HookStepControl::Proceed) => {}
            Ok(HookStepControl::SkipStep) => {
                record_agg_counters(
                    &ac.rt.histogram_aggregator,
                    ac.stamp,
                    CounterDelta {
                        http_reqs_total: ac.http_reqs_total,
                        retries_total: ac.retries_total,
                        http_req_failed: 0,
                        policy_throttled_total: 0,
                    },
                );
                if let Some(tracker) = &ac.rt.abort_on
                    && tracker.record(false)
                {
                    ac.rt.shutdown_signal.trigger_graceful_stop();
                    return StepPostOutcome::BreakLoop;
                }
                *state.step_idx += 1;
                return StepPostOutcome::NextStep;
            }
            Ok(HookStepControl::JumpTo(next_idx)) => {
                record_agg_counters(
                    &ac.rt.histogram_aggregator,
                    ac.stamp,
                    CounterDelta {
                        http_reqs_total: ac.http_reqs_total,
                        retries_total: ac.retries_total,
                        http_req_failed: 0,
                        policy_throttled_total: 0,
                    },
                );
                if let Some(tracker) = &ac.rt.abort_on
                    && tracker.record(false)
                {
                    ac.rt.shutdown_signal.trigger_graceful_stop();
                    return StepPostOutcome::BreakLoop;
                }
                *state.step_idx = next_idx;
                return StepPostOutcome::NextStep;
            }
            Ok(HookStepControl::AbortIteration(reason)) | Err(reason) => {
                record_step_error(
                    ac.rt,
                    ac.scenario_idx,
                    state.taint_guard,
                    &ac.scenario.name,
                    &ac.step.compiled.label,
                    ac.req_method,
                    ac.url,
                    ok.status_for_error,
                    &reason,
                    ac.req_hdrs,
                    ac.req_body_bytes,
                    &ok.resp_hdrs,
                    ok.resp_body_bytes,
                );
                record_agg_counters(
                    &ac.rt.histogram_aggregator,
                    ac.stamp,
                    CounterDelta {
                        http_reqs_total: ac.http_reqs_total,
                        retries_total: ac.retries_total,
                        http_req_failed: 1,
                        policy_throttled_total: 0,
                    },
                );
                if let Some(tracker) = &ac.rt.abort_on
                    && tracker.record(true)
                {
                    ac.rt.shutdown_signal.trigger_graceful_stop();
                }
                return StepPostOutcome::BreakLoop;
            }
        }
    }

    // Extract and taint `secret: true` fields before recording any step errors
    // so check failures on the same step scrub raw secrets in ErrorRingBuffer.
    let extract_err = taint_and_apply_extracts(
        state.taint_guard,
        state.ctx,
        &ac.step.compiled.label,
        &ac.step.compiled.extracts,
        ok.json_body.as_ref(),
        &ok.resp_hdrs,
    );

    match (ok.check_fn)(ok.json_body.as_ref()) {
        StepCheckResult::Passed => {}
        StepCheckResult::CheckFailed(msg) => {
            *state.step_failed = true;
            ac.rt.check_failures_total.fetch_add(1, Ordering::Relaxed);
            record_step_error(
                ac.rt,
                ac.scenario_idx,
                state.taint_guard,
                &ac.scenario.name,
                &ac.step.compiled.label,
                ac.req_method,
                ac.url,
                ok.status_for_error,
                &msg,
                ac.req_hdrs,
                ac.req_body_bytes,
                &ok.resp_hdrs,
                ok.err_resp_body,
            );
        }
        StepCheckResult::ProtocolStatusFailed(msg) => {
            *state.step_failed = true;
            record_step_error(
                ac.rt,
                ac.scenario_idx,
                state.taint_guard,
                &ac.scenario.name,
                &ac.step.compiled.label,
                ac.req_method,
                ac.url,
                ok.status_for_error,
                &msg,
                ac.req_hdrs,
                ac.req_body_bytes,
                &ok.resp_hdrs,
                ok.err_resp_body,
            );
        }
    }

    if let Some(ext_err) = extract_err {
        let count_failure = !*state.step_failed;
        *state.step_failed = true;
        ac.rt.extract_failures_total.fetch_add(1, Ordering::Relaxed);
        record_step_error_with_count(
            ac.rt,
            ac.scenario_idx,
            count_failure,
            state.taint_guard,
            &ac.scenario.name,
            &ac.step.compiled.label,
            ac.req_method,
            ac.url,
            ok.status_for_error,
            &ext_err.to_string(),
            ac.req_hdrs,
            ac.req_body_bytes,
            &ok.resp_hdrs,
            ok.resp_body_bytes,
        );
        if ac.scenario.on_extract_failure == ExtractFailurePolicy::AbortIteration {
            *state.aborted_by_extract = true;
        }
    }

    record_agg_counters(
        &ac.rt.histogram_aggregator,
        ac.stamp,
        CounterDelta {
            http_reqs_total: ac.http_reqs_total,
            retries_total: ac.retries_total,
            http_req_failed: u64::from(*state.step_failed),
            policy_throttled_total: 0,
        },
    );
    StepPostOutcome::Continue
}

fn increment_status_class_counter(rt: &RunnerRuntime, status_class: StatusClass) {
    match status_class {
        StatusClass::Info1xx => {
            rt.status_1xx.fetch_add(1, Ordering::Relaxed);
        }
        StatusClass::Success2xx => {
            rt.status_2xx.fetch_add(1, Ordering::Relaxed);
        }
        StatusClass::Redirect3xx => {
            rt.status_3xx.fetch_add(1, Ordering::Relaxed);
        }
        StatusClass::ClientError4xx => {
            rt.status_4xx.fetch_add(1, Ordering::Relaxed);
        }
        StatusClass::ServerError5xx => {
            rt.status_5xx.fetch_add(1, Ordering::Relaxed);
        }
        StatusClass::TransportError => {
            rt.status_transport_error.fetch_add(1, Ordering::Relaxed);
        }
    }
}

/// Record `<step>:ttfm` and `<step>:inter_msg` for one streaming gRPC call.
#[cfg(feature = "protocols")]
fn record_grpc_stream_series(
    rt: &RunnerRuntime,
    stamp: PhaseStamp,
    scenario: &str,
    label: &str,
    status_class: StatusClass,
    stream: &GrpcStreamOutcome,
) {
    let key = |suffix: &str| MetricKey {
        scenario: scenario.to_string(),
        step: format!("{label}:{suffix}"),
        status_class,
        phase_id: None,
    };
    if let Some(ttfm) = stream.ttfm {
        record_agg_sample(&rt.histogram_aggregator, stamp, key("ttfm"), ttfm);
    }
    record_agg_samples(
        &rt.histogram_aggregator,
        stamp,
        &key("inter_msg"),
        &stream.inter_msg,
    );
}

/// Record `<step>:ttfe` and `<step>:inter_event` for one GraphQL subscription.
#[cfg(feature = "protocols")]
fn record_subscription_series(
    rt: &RunnerRuntime,
    stamp: PhaseStamp,
    scenario: &str,
    label: &str,
    status_class: StatusClass,
    outcome: &GraphQlWsOutcome,
) {
    let key = |suffix: &str| MetricKey {
        scenario: scenario.to_string(),
        step: format!("{label}:{suffix}"),
        status_class,
        phase_id: None,
    };
    if let Some(ttfe) = outcome.ttfe {
        record_agg_sample(&rt.histogram_aggregator, stamp, key("ttfe"), ttfe);
    }
    record_agg_samples(
        &rt.histogram_aggregator,
        stamp,
        &key("inter_event"),
        &outcome.inter_event,
    );
}

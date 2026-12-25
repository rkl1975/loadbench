//! Per-protocol step executors and shared step outcome accounting for
//! [`ScenarioRunner`](super::ScenarioRunner).

mod accounting;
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
use std::time::Instant;

use serde_json::Value;

#[cfg(not(feature = "protocols"))]
use crate::engine::lifecycle::join_target_and_path;
use crate::engine::lifecycle::{CompiledStepKind, LifecycleError};
use crate::metrics::{CounterDelta, PhaseStamp};
use crate::safety::EphemeralTaintGuard;
use crate::transport::VuCookieJar;

use super::error_rec::{record_pre_dispatch_hook_error, record_step_error};
use super::hooks::{
    HookRequest, HookStepControl, invoke_before_request, pairs_to_btree, template_ctx_to_btree,
};
use super::metrics_rec::record_agg_counters;
use super::runtime::{RunnerRuntime, ScenarioMetricsRuntime};
use super::types::{CompiledScenario, CompiledScenarioStep, SmokeStepTrace};

pub(super) use accounting::{
    ExtraSeries, PrimaryLatencies, StepAccountingCtx, StepAccountingState, StepCheckResult,
    StepOutcome, StepPostOutcome, StepSuccessOutcome, account_step_outcome,
};
use accounting::{SmokeResponseOutcome, finish_smoke_response};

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

/// Execution mode for [`execute_step`]: full load iteration or single-VU `--smoke` trace.
pub(super) enum StepExecutionMode<'a> {
    Load(LoadStepMode<'a>),
    Smoke(SmokeStepMode<'a>),
}

/// Mode-specific state for [`StepExecutionMode::Load`].
pub(super) struct LoadStepMode<'a> {
    pub(super) scenario_idx: usize,
    pub(super) sc_metrics: &'a ScenarioMetricsRuntime,
    pub(super) stamp: PhaseStamp,
    pub(super) record_metrics: bool,
    pub(super) vu_id: usize,
    pub(super) iter_ctx: &'a mut crate::engine::pacer::IterationContext,
    pub(super) step_failed: &'a mut bool,
    pub(super) aborted_by_extract: &'a mut bool,
}

/// Mode-specific state for [`StepExecutionMode::Smoke`].
pub(super) struct SmokeStepMode<'a> {
    pub(super) step_start: Instant,
    pub(super) trace_steps: &'a mut Vec<SmokeStepTrace>,
    pub(super) all_ok: &'a mut bool,
}

/// Shared step execution context common to both [`StepExecutionMode::Load`] and
/// [`StepExecutionMode::Smoke`].
pub(super) struct StepExecCtx<'a, 't> {
    pub(super) scenario: &'a CompiledScenario,
    pub(super) cookies: &'a Arc<VuCookieJar>,
    pub(super) ctx: &'a mut crate::feeders::template::TemplateContext,
    pub(super) taint_guard: &'a mut EphemeralTaintGuard<'t>,
    pub(super) step_idx: &'a mut usize,
    pub(super) jump_count: &'a mut usize,
}

impl<'a, 't> StepExecCtx<'a, 't> {
    fn as_iter_ctx<'b>(
        &'b mut self,
        rt: &'b Arc<RunnerRuntime>,
        step: &'b CompiledScenarioStep,
        load: LoadStepMode<'b>,
    ) -> IterStepCtx<'b, 't> {
        IterStepCtx {
            rt,
            scenario_idx: load.scenario_idx,
            scenario: self.scenario,
            sc_metrics: load.sc_metrics,
            step,
            stamp: load.stamp,
            record_metrics: load.record_metrics,
            vu_id: load.vu_id,
            cookies: self.cookies,
            iter_ctx: load.iter_ctx,
            ctx: self.ctx,
            taint_guard: self.taint_guard,
            step_idx: self.step_idx,
            jump_count: self.jump_count,
            step_failed: load.step_failed,
            aborted_by_extract: load.aborted_by_extract,
        }
    }

    fn as_smoke_ctx<'b>(
        &'b mut self,
        rt: &'b RunnerRuntime,
        st: &'b CompiledScenarioStep,
        smoke: SmokeStepMode<'b>,
    ) -> SmokeStepCtx<'b, 't> {
        SmokeStepCtx {
            rt,
            sc: self.scenario,
            st,
            step_start: smoke.step_start,
            cookies: self.cookies,
            ctx: self.ctx,
            taint_guard: self.taint_guard,
            step_idx: self.step_idx,
            jump_count: self.jump_count,
            trace_steps: smoke.trace_steps,
            all_ok: smoke.all_ok,
        }
    }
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

    fn run_before_request_hook<F>(
        &mut self,
        input: BeforeHookInput<'_>,
        apply_mutation: F,
    ) -> Option<StepDispatchFlow>
    where
        F: FnOnce(HookRequest) -> Result<(), LifecycleError>,
    {
        run_before_request_hook(
            self.rt,
            self.sc,
            self.st,
            self.ctx,
            self.taint_guard,
            self.step_idx,
            self.jump_count,
            BeforeHookMode::Smoke {
                step_start: self.step_start,
                trace_steps: self.trace_steps,
                all_ok: self.all_ok,
            },
            input,
            apply_mutation,
        )
    }

    fn finish_response<F, S>(&mut self, outcome: SmokeResponseOutcome<'_, F, S>) -> StepDispatchFlow
    where
        F: FnOnce(Option<&Value>) -> StepCheckResult,
        S: Fn(&EphemeralTaintGuard<'_>) -> Option<String>,
    {
        finish_smoke_response(self, outcome)
    }
}

/// Inputs for the unified `before_request` hook pipeline.
struct BeforeHookInput<'a> {
    method: String,
    url: String,
    orig_path: String,
    req_hdrs: &'a [(String, String)],
    orig_body: String,
    req_body_for_error: Option<&'a [u8]>,
}

enum BeforeHookMode<'a> {
    Smoke {
        step_start: Instant,
        trace_steps: &'a mut Vec<SmokeStepTrace>,
        all_ok: &'a mut bool,
    },
    Load {
        scenario_idx: usize,
        stamp: PhaseStamp,
    },
}

#[allow(clippy::too_many_arguments)]
fn run_before_request_hook<F>(
    rt: &RunnerRuntime,
    scenario: &CompiledScenario,
    step: &CompiledScenarioStep,
    ctx: &mut crate::feeders::template::TemplateContext,
    taint_guard: &mut EphemeralTaintGuard<'_>,
    step_idx: &mut usize,
    jump_count: &mut usize,
    mode: BeforeHookMode<'_>,
    input: BeforeHookInput<'_>,
    apply_mutation: F,
) -> Option<StepDispatchFlow>
where
    F: FnOnce(HookRequest) -> Result<(), LifecycleError>,
{
    let hook_req = HookRequest {
        method: input.method.clone(),
        path: input.orig_path,
        headers: pairs_to_btree(input.req_hdrs),
        body: input.orig_body,
        vars: template_ctx_to_btree(ctx),
    };
    let err_reason = match invoke_before_request(
        rt,
        scenario,
        &step.hooks,
        hook_req,
        ctx,
        taint_guard,
        jump_count,
    ) {
        Ok((mutated, HookStepControl::Proceed)) => match apply_mutation(mutated) {
            Ok(()) => return None,
            Err(err) => err.to_string(),
        },
        Ok((_, HookStepControl::SkipStep)) => {
            *step_idx += 1;
            return Some(StepDispatchFlow::NextStep);
        }
        Ok((_, HookStepControl::JumpTo(next_idx))) => {
            *step_idx = next_idx;
            return Some(StepDispatchFlow::NextStep);
        }
        Ok((_, HookStepControl::AbortIteration(reason))) | Err(reason) => reason,
    };

    match mode {
        BeforeHookMode::Smoke {
            step_start,
            trace_steps,
            all_ok,
        } => {
            *all_ok = false;
            trace_steps.push(SmokeStepTrace {
                scenario: scenario.name.clone(),
                step: taint_guard.scrub_url(&step.compiled.label),
                method: input.method,
                url: taint_guard.scrub_url(&input.url),
                status: None,
                duration_ms: step_start.elapsed().as_secs_f64() * 1000.0,
                request_headers: taint_guard.scrub_headers(input.req_hdrs),
                response_headers: Vec::new(),
                response_body_snippet: None,
                error: Some(taint_guard.scrub_str(&err_reason)),
            });
        }
        BeforeHookMode::Load {
            scenario_idx,
            stamp,
        } => {
            record_pre_dispatch_hook_error(
                rt,
                scenario_idx,
                stamp,
                taint_guard,
                scenario,
                step,
                &input.method,
                &input.url,
                &err_reason,
                input.req_hdrs,
                input.req_body_for_error,
            );
        }
    }
    Some(StepDispatchFlow::BreakLoop)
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
            false,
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

    fn run_before_request_hook<F>(
        &mut self,
        input: BeforeHookInput<'_>,
        apply_mutation: F,
    ) -> Option<StepDispatchFlow>
    where
        F: FnOnce(HookRequest) -> Result<(), LifecycleError>,
    {
        run_before_request_hook(
            self.rt,
            self.scenario,
            self.step,
            self.ctx,
            self.taint_guard,
            self.step_idx,
            self.jump_count,
            BeforeHookMode::Load {
                scenario_idx: self.scenario_idx,
                stamp: self.stamp,
            },
            input,
            apply_mutation,
        )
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

/// Dispatch one scenario step to its protocol executor under the given [`StepExecutionMode`].
///
/// Unifies the 4-protocol (`Http`, `Grpc`, `Ws`, `Sse`) dispatch tree shared by
/// `execute_iteration` (`StepExecutionMode::Load`) and `ScenarioRunner::run_smoke`
/// (`StepExecutionMode::Smoke`).
pub(super) async fn execute_step(
    rt: &Arc<RunnerRuntime>,
    step: &CompiledScenarioStep,
    exec_ctx: &mut StepExecCtx<'_, '_>,
    mode: StepExecutionMode<'_>,
) -> StepDispatchFlow {
    match &step.compiled.kind {
        CompiledStepKind::Http { .. } => match mode {
            StepExecutionMode::Load(load) => {
                let mut iter_exec = exec_ctx.as_iter_ctx(rt, step, load);
                http::execute_http_step_iteration(&mut iter_exec).await
            }
            StepExecutionMode::Smoke(smoke) => {
                let mut smoke_exec = exec_ctx.as_smoke_ctx(rt, step, smoke);
                http::execute_http_step_smoke(&mut smoke_exec).await
            }
        },
        #[cfg(feature = "protocols")]
        CompiledStepKind::Grpc {
            method,
            calls_per_connection,
            ..
        } => {
            let method = method.clone();
            let calls_per_connection = *calls_per_connection;
            match mode {
                StepExecutionMode::Load(load) => {
                    let mut iter_exec = exec_ctx.as_iter_ctx(rt, step, load);
                    grpc::execute_grpc_step_iteration(&mut iter_exec, &method, calls_per_connection)
                        .await
                }
                StepExecutionMode::Smoke(smoke) => {
                    let mut smoke_exec = exec_ctx.as_smoke_ctx(rt, step, smoke);
                    grpc::execute_grpc_step_smoke(&mut smoke_exec, &method, calls_per_connection)
                        .await
                }
            }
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
            match mode {
                StepExecutionMode::Load(load) => {
                    let mut iter_exec = exec_ctx.as_iter_ctx(rt, step, load);
                    ws::execute_ws_step_iteration(
                        &mut iter_exec,
                        frames,
                        ping_interval,
                        send_interval,
                    )
                    .await
                }
                StepExecutionMode::Smoke(smoke) => {
                    let mut smoke_exec = exec_ctx.as_smoke_ctx(rt, step, smoke);
                    ws::execute_ws_step_smoke(&mut smoke_exec, frames, ping_interval, send_interval)
                        .await
                }
            }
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
            match mode {
                StepExecutionMode::Load(load) => {
                    let mut iter_exec = exec_ctx.as_iter_ctx(rt, step, load);
                    sse_llm::execute_sse_step_iteration(
                        &mut iter_exec,
                        max_events,
                        collect_events,
                        graphql,
                    )
                    .await
                }
                StepExecutionMode::Smoke(smoke) => {
                    let mut smoke_exec = exec_ctx.as_smoke_ctx(rt, step, smoke);
                    sse_llm::execute_sse_step_smoke(
                        &mut smoke_exec,
                        max_events,
                        collect_events,
                        graphql,
                    )
                    .await
                }
            }
        }
        #[cfg(not(feature = "protocols"))]
        _ => match mode {
            StepExecutionMode::Load(_) => StepDispatchFlow::BreakLoop,
            StepExecutionMode::Smoke(smoke) => {
                let mut smoke_exec = exec_ctx.as_smoke_ctx(rt, step, smoke);
                let url = join_target_and_path(
                    step.compiled.target_base(&rt.target_base),
                    step.compiled.raw_target_path(),
                );
                let method = step.compiled.method_str().to_string();
                smoke_exec.push_error_trace(
                    method,
                    &url,
                    &[],
                    "protocol execution is not enabled in this build",
                );
                StepDispatchFlow::BreakLoop
            }
        },
    }
}

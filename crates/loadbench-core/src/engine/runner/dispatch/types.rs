//! Shared step execution context types and mode adapters for protocol dispatch.

use std::sync::Arc;
use std::sync::atomic::Ordering;
use std::time::Instant;

use serde_json::Value;

use crate::engine::lifecycle::LifecycleError;
use crate::metrics::{CounterDelta, PhaseStamp};
use crate::safety::EphemeralTaintGuard;
use crate::transport::VuCookieJar;

use super::super::error_rec::record_step_error;
use super::super::hooks::HookRequest;
use super::super::metrics_rec::record_agg_counters;
use super::super::runtime::{RunnerRuntime, ScenarioMetricsRuntime};
use super::super::types::{CompiledScenario, CompiledScenarioStep, SmokeStepTrace};
use super::accounting::{
    SmokeResponseOutcome, StepAccountingCtx, StepAccountingState, StepCheckResult, StepOutcome,
    StepPostOutcome, account_step_outcome, finish_smoke_response,
};
use super::before_hook::{BeforeHookInput, BeforeHookMode, run_before_request_hook};

/// Loop control returned by per-protocol step executors to `run_smoke` and `execute_iteration`.
pub(in crate::engine::runner) enum StepDispatchFlow {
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

/// Execution mode for [`execute_step`](super::execute_step): full load iteration or single-VU `--smoke` trace.
pub(in crate::engine::runner) enum StepExecutionMode<'a> {
    Load(LoadStepMode<'a>),
    Smoke(SmokeStepMode<'a>),
}

/// Mode-specific state for [`StepExecutionMode::Load`].
pub(in crate::engine::runner) struct LoadStepMode<'a> {
    pub(in crate::engine::runner) scenario_idx: usize,
    pub(in crate::engine::runner) sc_metrics: &'a ScenarioMetricsRuntime,
    pub(in crate::engine::runner) stamp: PhaseStamp,
    pub(in crate::engine::runner) record_metrics: bool,
    pub(in crate::engine::runner) vu_id: usize,
    pub(in crate::engine::runner) iter_ctx: &'a mut crate::engine::pacer::IterationContext,
    pub(in crate::engine::runner) step_failed: &'a mut bool,
    pub(in crate::engine::runner) aborted_by_extract: &'a mut bool,
}

/// Mode-specific state for [`StepExecutionMode::Smoke`].
pub(in crate::engine::runner) struct SmokeStepMode<'a> {
    pub(in crate::engine::runner) step_start: Instant,
    pub(in crate::engine::runner) trace_steps: &'a mut Vec<SmokeStepTrace>,
    pub(in crate::engine::runner) all_ok: &'a mut bool,
}

/// Shared step execution context common to both [`StepExecutionMode::Load`] and
/// [`StepExecutionMode::Smoke`].
pub(in crate::engine::runner) struct StepExecCtx<'a, 't> {
    pub(in crate::engine::runner) scenario: &'a CompiledScenario,
    pub(in crate::engine::runner) cookies: &'a Arc<VuCookieJar>,
    pub(in crate::engine::runner) ctx: &'a mut crate::feeders::template::TemplateContext,
    pub(in crate::engine::runner) taint_guard: &'a mut EphemeralTaintGuard<'t>,
    pub(in crate::engine::runner) step_idx: &'a mut usize,
    pub(in crate::engine::runner) jump_count: &'a mut usize,
}

impl<'a, 't> StepExecCtx<'a, 't> {
    pub(super) fn as_iter_ctx<'b>(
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

    pub(super) fn as_smoke_ctx<'b>(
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

    pub(super) fn run_before_request_hook<F>(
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

    pub(super) fn finish_response<F, S>(
        &mut self,
        outcome: SmokeResponseOutcome<'_, F, S>,
    ) -> StepDispatchFlow
    where
        F: FnOnce(Option<&Value>) -> StepCheckResult,
        S: Fn(&EphemeralTaintGuard<'_>) -> Option<String>,
    {
        finish_smoke_response(self, outcome)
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

    pub(super) fn run_before_request_hook<F>(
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

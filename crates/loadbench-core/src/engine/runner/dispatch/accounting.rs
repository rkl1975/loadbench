//! Shared step outcome accounting (metrics, latency histograms, after-response hooks,
//! checks, and extractions) for load iterations.

use std::sync::atomic::Ordering;
use std::time::{Duration, Instant};

use serde_json::Value;

use crate::config::ExtractFailurePolicy;
use crate::metrics::{CounterDelta, MetricKey, PhaseStamp, StatusClass};
#[cfg(feature = "protocols")]
use crate::protocols::{GraphQlWsOutcome, GrpcStreamOutcome};
use crate::safety::EphemeralTaintGuard;

use super::super::hooks::{
    HookResponse, HookStepControl, invoke_after_response, pairs_to_btree, template_ctx_to_btree,
};
#[cfg(feature = "protocols")]
use super::super::record_agg_samples;
use super::super::runtime::{RunnerRuntime, ScenarioMetricsRuntime};
use super::super::types::{CompiledScenario, CompiledScenarioStep};
use super::super::{
    record_agg_counters, record_agg_sample, record_latency, record_step_error,
    record_step_error_with_count, taint_and_apply_extracts, taint_secret_extracts,
};

pub(in super::super) enum StepPostOutcome {
    Continue,
    #[cfg_attr(
        not(any(feature = "scripting", feature = "wasm-hooks")),
        allow(dead_code)
    )]
    NextStep,
    BreakLoop,
}

pub(in super::super) enum PrimaryLatencies<'a> {
    Single(Duration),
    #[cfg(feature = "protocols")]
    Slice(&'a [Duration]),
    #[cfg(not(feature = "protocols"))]
    _Phantom(std::marker::PhantomData<&'a ()>),
}

pub(in super::super) enum ExtraSeries<'a> {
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

pub(in super::super) enum StepCheckResult {
    Passed,
    CheckFailed(String),
    ProtocolStatusFailed(String),
}

pub(in super::super) struct StepSuccessOutcome<'a, F>
where
    F: FnOnce(Option<&Value>) -> StepCheckResult,
{
    pub(in super::super) latencies: PrimaryLatencies<'a>,
    pub(in super::super) status_class: StatusClass,
    pub(in super::super) status_for_error: Option<u16>,
    #[cfg_attr(
        not(any(feature = "scripting", feature = "wasm-hooks")),
        allow(dead_code)
    )]
    pub(in super::super) hook_status: u16,
    pub(in super::super) extra_series: ExtraSeries<'a>,
    pub(in super::super) resp_hdrs: Vec<(String, String)>,
    pub(in super::super) resp_body_bytes: Option<&'a [u8]>,
    pub(in super::super) err_resp_body: Option<&'a [u8]>,
    pub(in super::super) json_body: Option<Value>,
    #[cfg_attr(
        not(any(feature = "scripting", feature = "wasm-hooks")),
        allow(dead_code)
    )]
    pub(in super::super) hook_taint_json_override: Option<Value>,
    #[cfg_attr(
        not(any(feature = "scripting", feature = "wasm-hooks")),
        allow(dead_code)
    )]
    pub(in super::super) hook_body_override: Option<String>,
    pub(in super::super) check_fn: F,
}

pub(in super::super) enum StepOutcome<'a, F>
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

pub(in super::super) struct StepAccountingCtx<'a> {
    pub(in super::super) rt: &'a RunnerRuntime,
    pub(in super::super) scenario_idx: usize,
    pub(in super::super) scenario: &'a CompiledScenario,
    pub(in super::super) sc_metrics: &'a ScenarioMetricsRuntime,
    pub(in super::super) step: &'a CompiledScenarioStep,
    pub(in super::super) stamp: PhaseStamp,
    pub(in super::super) record_metrics: bool,
    pub(in super::super) url: &'a str,
    pub(in super::super) req_method: &'a str,
    pub(in super::super) req_hdrs: &'a [(String, String)],
    pub(in super::super) req_body_bytes: Option<&'a [u8]>,
    pub(in super::super) attempt_start: Instant,
    pub(in super::super) http_reqs_total: u64,
    pub(in super::super) retries_total: u64,
}

pub(in super::super) struct StepAccountingState<'a, 't> {
    pub(in super::super) iter_ctx: &'a mut crate::engine::pacer::IterationContext,
    pub(in super::super) ctx: &'a mut crate::feeders::template::TemplateContext,
    pub(in super::super) taint_guard: &'a mut EphemeralTaintGuard<'t>,
    pub(in super::super) jump_count: &'a mut usize,
    pub(in super::super) step_idx: &'a mut usize,
    pub(in super::super) step_failed: &'a mut bool,
    pub(in super::super) aborted_by_extract: &'a mut bool,
}

pub(in super::super) fn account_step_outcome<'a, F>(
    ac: StepAccountingCtx<'a>,
    mut state: StepAccountingState<'a, '_>,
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
            record_protocol_error(
                &ac,
                &mut state,
                status,
                status_class,
                &message,
                &resp_hdrs,
                resp_body,
            );
            return StepPostOutcome::Continue;
        }
        StepOutcome::Success(ok) => ok,
    };

    record_step_latencies(
        &ac,
        &mut state,
        ok.latencies,
        ok.status_class,
        ok.extra_series,
    );

    if ac.step.hooks.has_after_response()
        && let Some(post) = run_after_response_hook(
            &ac,
            &mut state,
            ok.status_for_error,
            ok.hook_status,
            &ok.resp_hdrs,
            ok.resp_body_bytes,
            ok.json_body.as_ref(),
            ok.hook_taint_json_override.as_ref(),
            ok.hook_body_override,
        )
    {
        return post;
    }

    evaluate_checks_and_extracts(
        &ac,
        &mut state,
        ok.status_for_error,
        &ok.resp_hdrs,
        ok.resp_body_bytes,
        ok.err_resp_body,
        ok.json_body.as_ref(),
        ok.check_fn,
    )
}

fn record_protocol_error(
    ac: &StepAccountingCtx<'_>,
    state: &mut StepAccountingState<'_, '_>,
    status: Option<u16>,
    status_class: StatusClass,
    message: &str,
    resp_hdrs: &[(String, String)],
    resp_body: Option<&[u8]>,
) {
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
        message,
        ac.req_hdrs,
        ac.req_body_bytes,
        resp_hdrs,
        resp_body,
    );
}

fn record_step_latencies(
    ac: &StepAccountingCtx<'_>,
    state: &mut StepAccountingState<'_, '_>,
    latencies: PrimaryLatencies<'_>,
    status_class: StatusClass,
    extra_series: ExtraSeries<'_>,
) {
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
                status_class,
                phase_id: None,
            },
            sample.service_latency,
        );
    };
    match latencies {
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

    increment_status_class_counter(ac.rt, status_class);
    record_extra_series(ac, status_class, extra_series);
}

#[cfg_attr(
    not(any(feature = "protocols", feature = "http3")),
    allow(unused_variables)
)]
fn record_extra_series(
    ac: &StepAccountingCtx<'_>,
    status_class: StatusClass,
    extra_series: ExtraSeries<'_>,
) {
    match extra_series {
        ExtraSeries::None => {}
        #[cfg(feature = "http3")]
        ExtraSeries::QuicHandshake(dur) => {
            record_agg_sample(
                &ac.rt.histogram_aggregator,
                ac.stamp,
                MetricKey {
                    scenario: ac.scenario.name.clone(),
                    step: format!("{}:quic_handshake", ac.step.compiled.label),
                    status_class,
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
                status_class,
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
                    status_class,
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
                        status_class,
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
                        status_class,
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
                            status_class,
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
}

#[allow(clippy::too_many_arguments)]
fn run_after_response_hook(
    ac: &StepAccountingCtx<'_>,
    state: &mut StepAccountingState<'_, '_>,
    status_for_error: Option<u16>,
    hook_status: u16,
    resp_hdrs: &[(String, String)],
    resp_body_bytes: Option<&[u8]>,
    json_body: Option<&Value>,
    hook_taint_json_override: Option<&Value>,
    hook_body_override: Option<String>,
) -> Option<StepPostOutcome> {
    // Hooks can abort before extraction runs; taint secret extracts first.
    let taint_json = hook_taint_json_override.or(json_body);
    taint_secret_extracts(
        state.taint_guard,
        &ac.step.compiled.extracts,
        resp_hdrs,
        taint_json,
    );
    let body_str = hook_body_override.unwrap_or_else(|| {
        resp_body_bytes
            .map(|b| String::from_utf8_lossy(b).into_owned())
            .unwrap_or_default()
    });
    let hook_resp = HookResponse {
        status: hook_status,
        headers: pairs_to_btree(resp_hdrs),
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
        Ok(HookStepControl::Proceed) => None,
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
                return Some(StepPostOutcome::BreakLoop);
            }
            *state.step_idx += 1;
            Some(StepPostOutcome::NextStep)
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
                return Some(StepPostOutcome::BreakLoop);
            }
            *state.step_idx = next_idx;
            Some(StepPostOutcome::NextStep)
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
                status_for_error,
                &reason,
                ac.req_hdrs,
                ac.req_body_bytes,
                resp_hdrs,
                resp_body_bytes,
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
            Some(StepPostOutcome::BreakLoop)
        }
    }
}

#[allow(clippy::too_many_arguments)]
fn evaluate_checks_and_extracts<F>(
    ac: &StepAccountingCtx<'_>,
    state: &mut StepAccountingState<'_, '_>,
    status_for_error: Option<u16>,
    resp_hdrs: &[(String, String)],
    resp_body_bytes: Option<&[u8]>,
    err_resp_body: Option<&[u8]>,
    json_body: Option<&Value>,
    check_fn: F,
) -> StepPostOutcome
where
    F: FnOnce(Option<&Value>) -> StepCheckResult,
{
    // Extract and taint `secret: true` fields before recording any step errors
    // so check failures on the same step scrub raw secrets in ErrorRingBuffer.
    let extract_err = taint_and_apply_extracts(
        state.taint_guard,
        state.ctx,
        &ac.step.compiled.label,
        &ac.step.compiled.extracts,
        json_body,
        resp_hdrs,
    );

    match check_fn(json_body) {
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
                status_for_error,
                &msg,
                ac.req_hdrs,
                ac.req_body_bytes,
                resp_hdrs,
                err_resp_body,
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
                status_for_error,
                &msg,
                ac.req_hdrs,
                ac.req_body_bytes,
                resp_hdrs,
                err_resp_body,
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
            status_for_error,
            &ext_err.to_string(),
            ac.req_hdrs,
            ac.req_body_bytes,
            resp_hdrs,
            resp_body_bytes,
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

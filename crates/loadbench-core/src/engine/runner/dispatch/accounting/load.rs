//! Load-mode step outcome accounting, status counters, and latency histogram recording.

use std::sync::atomic::Ordering;
use std::time::Duration;

use serde_json::Value;

#[cfg(feature = "protocols")]
use crate::metrics::PhaseStamp;
use crate::metrics::{CounterDelta, MetricKey, StatusClass};
#[cfg(feature = "protocols")]
use crate::protocols::{GraphQlWsOutcome, GrpcStreamOutcome};

use crate::engine::runner::error_rec::record_step_error;
#[cfg(feature = "protocols")]
use crate::engine::runner::metrics_rec::record_agg_samples;
use crate::engine::runner::metrics_rec::{record_agg_counters, record_agg_sample, record_latency};
use crate::engine::runner::runtime::RunnerRuntime;

use super::post_step::{evaluate_checks_and_extracts, run_after_response_hook};
use super::types::{
    ExtraSeries, PrimaryLatencies, StepAccountingCtx, StepAccountingState, StepCheckResult,
    StepOutcome, StepPostOutcome,
};

pub(in crate::engine::runner) fn account_step_outcome<'a, F>(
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
            resp_body_truncated,
        } => {
            record_protocol_error(
                &ac,
                &mut state,
                status,
                status_class,
                &message,
                &resp_hdrs,
                resp_body,
                resp_body_truncated,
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
            ok.resp_body_truncated,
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
        ok.resp_body_truncated,
        ok.json_body.as_ref(),
        ok.check_fn,
    )
}

#[allow(clippy::too_many_arguments)]
fn record_protocol_error(
    ac: &StepAccountingCtx<'_>,
    state: &mut StepAccountingState<'_, '_>,
    status: Option<u16>,
    status_class: StatusClass,
    message: &str,
    resp_hdrs: &[(String, String)],
    resp_body: Option<&[u8]>,
    resp_body_truncated: bool,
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
        resp_body_truncated,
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

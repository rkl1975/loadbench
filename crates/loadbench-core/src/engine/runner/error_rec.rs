//! Step error recording and pre-dispatch hook failure accounting.

use std::sync::atomic::Ordering;

use crate::metrics::error_ring::RawErrorSample;
use crate::metrics::{CounterDelta, PhaseStamp};
use crate::safety::EphemeralTaintGuard;

use super::metrics_rec::record_agg_counters;
use super::runtime::RunnerRuntime;
use super::types::{CompiledScenario, CompiledScenarioStep};

#[allow(clippy::too_many_arguments)]
pub(super) fn record_step_error(
    rt: &RunnerRuntime,
    scenario_idx: usize,
    taint_guard: &EphemeralTaintGuard<'_>,
    scenario: &str,
    step: &str,
    method: &str,
    url: &str,
    status: Option<u16>,
    error: &str,
    req_hdrs: &[(String, String)],
    req_body: Option<&[u8]>,
    resp_hdrs: &[(String, String)],
    resp_body: Option<&[u8]>,
    resp_body_truncated: bool,
) {
    record_step_error_with_count(
        rt,
        scenario_idx,
        true,
        taint_guard,
        scenario,
        step,
        method,
        url,
        status,
        error,
        req_hdrs,
        req_body,
        resp_hdrs,
        resp_body,
        resp_body_truncated,
    );
}

#[allow(clippy::too_many_arguments)]
pub(super) fn record_step_error_with_count(
    rt: &RunnerRuntime,
    scenario_idx: usize,
    increment_failed: bool,
    taint_guard: &EphemeralTaintGuard<'_>,
    scenario: &str,
    step: &str,
    method: &str,
    url: &str,
    status: Option<u16>,
    error: &str,
    req_hdrs: &[(String, String)],
    req_body: Option<&[u8]>,
    resp_hdrs: &[(String, String)],
    resp_body: Option<&[u8]>,
    resp_body_truncated: bool,
) {
    if increment_failed {
        rt.http_req_failed.fetch_add(1, Ordering::Relaxed);
        if let Some(sc_metrics) = rt.scenario_metrics.get(scenario_idx) {
            sc_metrics.http_req_failed.fetch_add(1, Ordering::Relaxed);
        }
    }
    rt.error_ring.record_with_guard(
        RawErrorSample {
            scenario,
            step,
            method,
            url,
            status,
            error,
            request_headers: req_hdrs,
            request_body: req_body,
            response_headers: resp_hdrs,
            response_body: resp_body,
            response_body_truncated: resp_body_truncated,
        },
        taint_guard,
    );
}

#[allow(clippy::too_many_arguments)]
pub(super) fn record_pre_dispatch_hook_error(
    rt: &RunnerRuntime,
    scenario_idx: usize,
    stamp: PhaseStamp,
    taint_guard: &EphemeralTaintGuard<'_>,
    scenario: &CompiledScenario,
    step: &CompiledScenarioStep,
    method: &str,
    url: &str,
    error: &str,
    req_hdrs: &[(String, String)],
    req_body: Option<&[u8]>,
) {
    rt.http_reqs_total.fetch_add(1, Ordering::Relaxed);
    rt.scenario_metrics[scenario_idx]
        .http_reqs_total
        .fetch_add(1, Ordering::Relaxed);
    rt.status_transport_error.fetch_add(1, Ordering::Relaxed);
    record_step_error(
        rt,
        scenario_idx,
        taint_guard,
        &scenario.name,
        &step.compiled.label,
        method,
        url,
        None,
        error,
        req_hdrs,
        req_body,
        &[],
        None,
        false,
    );
    record_agg_counters(
        &rt.histogram_aggregator,
        stamp,
        CounterDelta {
            http_reqs_total: 1,
            http_req_failed: 1,
            ..Default::default()
        },
    );
    if let Some(tracker) = &rt.abort_on
        && tracker.record(true)
    {
        rt.shutdown_signal.trigger_graceful_stop();
    }
}

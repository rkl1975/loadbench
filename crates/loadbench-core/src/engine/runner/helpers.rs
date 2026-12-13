//! Shared runtime helpers for metrics recording, secret tainting, shutdown signals,
//! gRPC reflection pool initialization, and phase schedule building.

#[cfg(feature = "protocols")]
use std::sync::Arc;
use std::sync::Mutex;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Duration;

use hdrhistogram::Histogram;
use http::HeaderMap;
use serde_json::Value;
use tokio::sync::watch;

#[cfg(feature = "protocols")]
use crate::config::SpecKind;
use crate::config::{ConfigError, ExecutorKind, PhaseConfig, parse_duration};
use crate::engine::lifecycle::{CompiledExtractor, LifecycleError, extract_from_response_partial};
#[cfg(feature = "protocols")]
use crate::engine::lifecycle::{CompiledStep, CompiledStepKind};
use crate::engine::pacer::PhaseSchedule;
use crate::metrics::error_ring::RawErrorSample;
use crate::metrics::histogram::{HISTOGRAM_MAX_US, HISTOGRAM_MIN_US, HistogramAggregator};
use crate::metrics::{CounterDelta, MetricKey, PhaseStamp};
#[cfg(feature = "protocols")]
use crate::protocols::{DynamicGrpcClient, ProtocolError, resolve_method_in_pool};
use crate::safety::{EphemeralTaintGuard, is_sensitive_field_name, is_sensitive_header_name};

#[cfg(feature = "protocols")]
use super::runtime::CachedGrpcClient;
use super::runtime::RunnerRuntime;
#[cfg(feature = "protocols")]
use super::types::RunnerError;

#[cfg(feature = "protocols")]
pub(super) async fn ensure_grpc_pool(rt: &RunnerRuntime) -> Result<(), RunnerError> {
    let Some(grpc_state) = rt.grpc.as_ref() else {
        return Ok(());
    };
    for (base, target) in &grpc_state.targets {
        if target.descriptor_pool.get().is_some() {
            continue;
        }
        if !grpc_state.reflection_enabled {
            return Err(RunnerError::Protocol(ProtocolError::Proto(
                "gRPC descriptors unavailable and reflection is disabled".to_string(),
            )));
        }
        let steps: Vec<&CompiledStep> = rt
            .scenarios
            .iter()
            .flat_map(|sc| &sc.steps)
            .map(|st| &st.compiled)
            .filter(|st| {
                st.protocol == SpecKind::Grpc && st.target_base(&rt.target_base) == base.as_str()
            })
            .collect();
        let connector = rt
            .target_connectors
            .get(base)
            .unwrap_or(&rt.protocol_connector);
        target
            .descriptor_pool
            .get_or_try_init(|| async {
                let client = DynamicGrpcClient::connect_with_reflection(
                    Arc::clone(connector),
                    &target.uri,
                    &[],
                    0,
                )
                .await?;
                let pool = client.descriptor_pool().clone();
                let mut first_calls_per_conn = None;
                for step in &steps {
                    if let CompiledStepKind::Grpc {
                        method,
                        calls_per_connection,
                        ..
                    } = &step.kind
                    {
                        resolve_method_in_pool(&pool, method)?;
                        first_calls_per_conn = first_calls_per_conn.or(*calls_per_connection);
                    }
                }
                if first_calls_per_conn != Some(1) {
                    let slot = grpc_state.clients.slot(0, &target.uri);
                    let mut guard = slot.lock().await;
                    if guard.is_none() {
                        *guard = Some(CachedGrpcClient {
                            client,
                            calls_used: 0,
                        });
                    }
                }
                Ok::<prost_reflect::DescriptorPool, ProtocolError>(pool)
            })
            .await?;
    }
    Ok(())
}

pub(super) fn record_agg_sample(
    agg: &Mutex<HistogramAggregator>,
    stamp: PhaseStamp,
    key: MetricKey,
    latency: Duration,
) {
    let us = (latency.as_micros() as u64).clamp(HISTOGRAM_MIN_US, HISTOGRAM_MAX_US);
    let mut guard = agg.lock().unwrap_or_else(|p| p.into_inner());
    let _ = guard.record_sample(stamp, key, us);
}

/// Record many samples for one series under a single lock.
#[cfg(feature = "protocols")]
pub(super) fn record_agg_samples(
    agg: &Mutex<HistogramAggregator>,
    stamp: PhaseStamp,
    key: &MetricKey,
    latencies: &[Duration],
) {
    if latencies.is_empty() {
        return;
    }
    let mut guard = agg.lock().unwrap_or_else(|p| p.into_inner());
    for latency in latencies {
        let us = (latency.as_micros() as u64).clamp(HISTOGRAM_MIN_US, HISTOGRAM_MAX_US);
        let _ = guard.record_sample(stamp, key.clone(), us);
    }
}

pub(super) fn record_agg_counters(
    agg: &Mutex<HistogramAggregator>,
    stamp: PhaseStamp,
    delta: CounterDelta,
) {
    let mut guard = agg.lock().unwrap_or_else(|p| p.into_inner());
    guard.record_counters(stamp, delta);
}

pub(super) fn truncate_utf8(s: &str, max_bytes: usize) -> &str {
    if s.len() <= max_bytes {
        return s;
    }
    let mut end = max_bytes;
    while end > 0 && !s.is_char_boundary(end) {
        end -= 1;
    }
    &s[..end]
}

pub(super) fn taint_step_request_headers(
    rt: &RunnerRuntime,
    headers: &[(String, String)],
    taint_guard: &mut EphemeralTaintGuard<'_>,
) {
    for (k, v) in headers {
        if (is_sensitive_header_name(k) || is_sensitive_field_name(k))
            && !rt.redactor.is_globally_tainted(v.trim())
        {
            taint_guard.taint_header_secret(k, v);
        }
    }
}

pub(super) fn taint_and_apply_extracts(
    taint_guard: &mut EphemeralTaintGuard<'_>,
    ctx: &mut crate::feeders::template::TemplateContext,
    step_label: &str,
    extracts: &[CompiledExtractor],
    json_body: Option<&Value>,
    headers: &[(String, String)],
) -> Option<LifecycleError> {
    let (extracted, extract_err) =
        extract_from_response_partial(step_label, extracts, json_body, headers);
    for (name, val, is_secret) in &extracted {
        taint_guard.taint_extract(name, val, *is_secret);
        if *is_secret || is_sensitive_field_name(name) {
            taint_guard.add_ephemeral_header_secret(val);
        }
    }
    if extract_err.is_none() {
        for (name, val, _) in extracted {
            ctx.insert(name, val);
        }
    }
    extract_err
}

/// Taint secret extract values without binding them, for paths that may record an error before
/// extraction runs.
pub(super) fn taint_secret_extracts(
    taint_guard: &mut EphemeralTaintGuard<'_>,
    extracts: &[CompiledExtractor],
    headers: &[(String, String)],
    json_body: Option<&Value>,
) {
    if !extracts.iter().any(|e| e.secret) {
        return;
    }
    let (extracted, _) = extract_from_response_partial("", extracts, json_body, headers);
    for (_, value, is_secret) in &extracted {
        if *is_secret {
            taint_guard.add_ephemeral_header_secret(value);
        }
    }
}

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
        },
        taint_guard,
    );
}

pub(super) async fn wait_for_stop(rx: &mut watch::Receiver<u8>) {
    while *rx.borrow() == 0 {
        if rx.changed().await.is_err() {
            std::future::pending::<()>().await;
        }
    }
}

pub(super) async fn wait_for_hard_stop(rx: &mut watch::Receiver<u8>) {
    while *rx.borrow() < 2 {
        if rx.changed().await.is_err() {
            std::future::pending::<()>().await;
        }
    }
}

pub(super) struct AtomicCounterGuard<'a>(&'a AtomicU64);

impl<'a> AtomicCounterGuard<'a> {
    pub(super) fn enter(counter: &'a AtomicU64) -> Self {
        counter.fetch_add(1, Ordering::Relaxed);
        Self(counter)
    }
}

impl Drop for AtomicCounterGuard<'_> {
    fn drop(&mut self) {
        self.0.fetch_sub(1, Ordering::Relaxed);
    }
}

/// Record an open-loop iteration's `IterationClock::dispatch_lag()`. Closed-loop iterations
/// (`scheduled_at == None`) and non-recording (warmup) phases are skipped, so the p99 stays
/// `0.0` for closed-loop executors.
pub(super) fn record_dispatch_lag(
    hist: &Mutex<Histogram<u64>>,
    iter_ctx: &crate::engine::pacer::IterationContext,
    record_metrics: bool,
) {
    if record_metrics && iter_ctx.scheduled_at.is_some() {
        record_latency(hist, iter_ctx.clock.dispatch_lag());
    }
}

/// p99 of the dispatch-lag histogram in milliseconds (`0.0` when nothing was recorded).
pub(super) fn dispatch_lag_p99_ms(hist: &Mutex<Histogram<u64>>) -> f64 {
    let h = hist.lock().unwrap_or_else(|p| p.into_inner());
    if h.is_empty() {
        0.0
    } else {
        h.value_at_quantile(0.99) as f64 / 1000.0
    }
}

pub(super) fn record_latency(hist: &Mutex<Histogram<u64>>, d: Duration) {
    let us = (d.as_micros() as u64).clamp(HISTOGRAM_MIN_US, HISTOGRAM_MAX_US);
    let mut guard = hist.lock().unwrap_or_else(|p| p.into_inner());
    let _ = guard.record(us);
}

pub(super) fn parse_retry_after(headers: &HeaderMap) -> Option<Duration> {
    headers
        .get(http::header::RETRY_AFTER)
        .and_then(|v| v.to_str().ok())
        .and_then(crate::engine::retry::parse_retry_after_seconds)
}

pub(super) fn phase_has_zero_workload(phase: &PhaseConfig) -> bool {
    match phase.executor {
        ExecutorKind::ConstantVus => phase.vus == Some(0),
        ExecutorKind::RampingVus => phase.start_vus == Some(0) && phase.end_vus == Some(0),
        ExecutorKind::ConstantArrivalRate => phase.rate == Some(0),
        ExecutorKind::RampingArrivalRate => {
            phase.start_rate == Some(0) && phase.end_rate == Some(0)
        }
    }
}

pub(super) fn build_phase_schedule(
    phase: &PhaseConfig,
    phase_idx: usize,
    policy_max_in_flight: Option<u64>,
) -> Result<PhaseSchedule, ConfigError> {
    let dur = parse_duration(&phase.duration, &format!("/phases/{phase_idx}/duration"))?;
    let cap_in_flight = |configured: Option<u64>, default_val: usize| -> usize {
        let base = configured.map_or(default_val, |v| v as usize).max(1);
        match policy_max_in_flight {
            Some(cap) => base.min((cap as usize).max(1)),
            None => base,
        }
    };
    let cap_ramping_vus = |configured: Option<u64>, default_val: usize| -> usize {
        let base = configured.map_or(default_val, |v| v as usize);
        match policy_max_in_flight {
            Some(cap) => base.min(cap as usize),
            None => base,
        }
    };

    match phase.executor {
        ExecutorKind::ConstantArrivalRate => {
            let rate = phase.rate.unwrap_or(1) as f64;
            let max_in_flight = cap_in_flight(phase.max_in_flight, (rate as usize).max(64));
            Ok(PhaseSchedule::ConstantArrivalRate {
                rate,
                duration: dur,
                max_in_flight,
            })
        }
        ExecutorKind::RampingArrivalRate => {
            let start_rate = phase.start_rate.unwrap_or(0) as f64;
            let end_rate = phase.end_rate.unwrap_or(1) as f64;
            let peak = start_rate.max(end_rate) as usize;
            let max_in_flight = cap_in_flight(phase.max_in_flight, peak.max(64));
            Ok(PhaseSchedule::RampingArrivalRate {
                start_rate,
                end_rate,
                duration: dur,
                max_in_flight,
            })
        }
        ExecutorKind::ConstantVus => {
            let vus = cap_in_flight(phase.vus, 1);
            Ok(PhaseSchedule::ConstantVus { vus, duration: dur })
        }
        ExecutorKind::RampingVus => {
            let start_vus = cap_ramping_vus(phase.start_vus, 0);
            let end_vus = cap_ramping_vus(phase.end_vus, 1);
            Ok(PhaseSchedule::RampingVus {
                start_vus,
                end_vus,
                duration: dur,
            })
        }
    }
}

/// Scrubs the full smoke snippet before truncating so secrets spanning the
/// display cap cannot leak an unredacted prefix.
pub(super) fn scrub_and_truncate_smoke_str(
    guard: &EphemeralTaintGuard,
    input: &str,
    max_bytes: usize,
) -> String {
    let scrubbed = guard.scrub_str(input);
    truncate_utf8(&scrubbed, max_bytes).to_owned()
}

/// Converts raw smoke response bytes to UTF-8, scrubs secrets before
/// truncating, and returns `None` for empty bodies.
pub(super) fn scrub_and_truncate_smoke_bytes(
    guard: &EphemeralTaintGuard,
    bytes: &[u8],
    max_bytes: usize,
) -> Option<String> {
    if bytes.is_empty() {
        return None;
    }
    let raw = String::from_utf8_lossy(bytes);
    Some(scrub_and_truncate_smoke_str(guard, &raw, max_bytes))
}

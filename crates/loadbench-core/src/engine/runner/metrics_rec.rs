//! Metrics aggregation, histogram latency recording, dispatch lag tracking,
//! and active-VU atomic counter guards.

use std::sync::Mutex;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Duration;

use hdrhistogram::Histogram;

use crate::metrics::histogram::{HISTOGRAM_MAX_US, HISTOGRAM_MIN_US, HistogramAggregator};
use crate::metrics::{CounterDelta, MetricKey, PhaseStamp};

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

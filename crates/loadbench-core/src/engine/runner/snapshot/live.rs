//! Live metrics snapshots, error tail, breaker margins, runner accessors, and runtime pacer controls.

use std::collections::BTreeMap;
use std::sync::atomic::Ordering;
use std::sync::{Arc, Mutex};
use std::time::Instant;

use hdrhistogram::Histogram;
use tokio::sync::watch;

use crate::engine::lifecycle::ShutdownSignal;
use crate::engine::pacer::PacerControl;
use crate::metrics::StatusClass;
use crate::metrics::histogram::HistogramAggregator;
use crate::safety::{MaxRpsLimiter, Redactor};
use crate::thresholds::{ThresholdExpr, ThresholdMetric, ThresholdValue};

use super::super::ScenarioRunner;
use super::super::runtime::duration_ms_u64;
use super::super::types::{
    AbortOnTracker, BreakerMargin, ErrorTailEntry, LIVE_ERROR_MESSAGE_MAX_CHARS,
    LIVE_ERROR_TAIL_CAP, LiveMetricsSnapshot, RateOverrideOutcome, StepLatencySnapshot,
};

/// Per-step live latency accumulator: merged histogram and error-class sample count.
type StepAccumulator = (Option<Histogram<u64>>, u64);

impl ScenarioRunner {
    /// Access the run-level [`HistogramAggregator`] (e.g. for telemetry snapshots and testing).
    #[must_use]
    pub fn histogram_aggregator(&self) -> &Mutex<HistogramAggregator> {
        &self.runtime.histogram_aggregator
    }

    /// Total number of non-fatal telemetry export or flush errors encountered.
    #[must_use]
    pub fn telemetry_export_errors_total(&self) -> u64 {
        self.runtime
            .telemetry_export_errors_total
            .load(Ordering::Relaxed)
    }

    /// Current number of active virtual users executing scenario iterations.
    #[must_use]
    pub fn active_vus(&self) -> u64 {
        self.runtime.active_vus.load(Ordering::Relaxed)
    }

    /// Total number of iterations interrupted by graceful/hard shutdown.
    #[must_use]
    pub fn interrupted_iterations_total(&self) -> u64 {
        self.runtime.pool.shutdown().interrupted_iterations()
    }

    /// Local socket address of the bound `/metrics` server while [`Self::run`] is active.
    #[cfg(feature = "telemetry")]
    #[must_use]
    pub fn metrics_server_addr(&self) -> Option<std::net::SocketAddr> {
        self.runtime.telemetry.active_metrics_server_addr()
    }

    /// Access the two-stage [`ShutdownSignal`] (e.g. to simulate `SIGINT` in tests).
    #[must_use]
    pub fn shutdown_signal(&self) -> &Arc<ShutdownSignal> {
        &self.runtime.shutdown_signal
    }

    /// Access the runner's [`Redactor`] for defense-in-depth scrubbing of exported telemetry.
    #[must_use]
    pub fn redactor(&self) -> &Redactor {
        &self.runtime.redactor
    }

    /// Atomically read up to [`LIVE_ERROR_TAIL_CAP`] newest redacted error-tail entries added
    /// since `prev_total`, returning `(total_recorded, entries)` (oldest first).
    #[must_use]
    pub fn error_tail_since(&self, prev_total: u64) -> (u64, Vec<ErrorTailEntry>) {
        let (total, records) = self
            .runtime
            .error_ring
            .snapshot_since(prev_total, LIVE_ERROR_TAIL_CAP);
        let entries = records
            .into_iter()
            .map(|r| ErrorTailEntry {
                timestamp_ms: r.timestamp_ms,
                scenario: r.scenario,
                step: r.step,
                status: r.status,
                error: r.error.chars().take(LIVE_ERROR_MESSAGE_MAX_CHARS).collect(),
            })
            .collect();
        (total, entries)
    }

    /// Access the rotating mTLS client certificate resolver (`auth.mtls_client_rotation`),
    /// if configured (e.g. for cluster worker `SecretSetUpdate` live reloads).
    #[must_use]
    pub fn client_cert_reloader(&self) -> Option<Arc<crate::transport::RotatingClientCert>> {
        self.runtime.transport_auth.client_cert.clone()
    }

    /// Dynamically update the `max_rps` rate ceiling at runtime (e.g. via MCP `scale_load`).
    pub fn set_max_rps(&self, max_rps: Option<u64>) {
        self.runtime
            .limiter
            .store(Arc::new(MaxRpsLimiter::new(max_rps)));
    }

    /// Read a live snapshot of counters and service latency percentiles.
    #[must_use]
    pub fn live_metrics(&self) -> LiveMetricsSnapshot {
        let total_reqs = self.runtime.http_reqs_total.load(Ordering::Relaxed);
        let failed_reqs = self.runtime.http_req_failed.load(Ordering::Relaxed);
        let error_rate = if total_reqs > 0 {
            failed_reqs as f64 / total_reqs as f64
        } else {
            0.0
        };
        let (p50, p95, p99, max_ms) = {
            let h = self
                .runtime
                .service_hist
                .lock()
                .unwrap_or_else(|p| p.into_inner());
            let max_ms = if h.is_empty() {
                0.0
            } else {
                h.max() as f64 / 1000.0
            };
            (
                h.value_at_quantile(0.50) as f64 / 1000.0,
                h.value_at_quantile(0.95) as f64 / 1000.0,
                h.value_at_quantile(0.99) as f64 / 1000.0,
                max_ms,
            )
        };
        let control = self.pacer_control();
        let now = Instant::now();
        let (elapsed, paused_total, scheduled_rps) = {
            let clock = self.runtime.live_clock_mut();
            (
                clock.elapsed_at(now),
                clock.paused_total_at(now),
                clock.scheduled_rps_at(now),
            )
        };
        let target_rps = match scheduled_rps {
            Some(_) if control.rate_override.is_some() => control.rate_override,
            other => other,
        };
        LiveMetricsSnapshot {
            http_reqs_total: total_reqs,
            http_req_failed: failed_reqs,
            error_rate,
            retries_total: self.runtime.retries_total.load(Ordering::Relaxed),
            check_failures_total: self.runtime.check_failures_total.load(Ordering::Relaxed),
            extract_failures_total: self.runtime.extract_failures_total.load(Ordering::Relaxed),
            policy_throttled_total: self.runtime.policy_throttled_total.load(Ordering::Relaxed),
            completed_iterations: self.runtime.completed_iterations.load(Ordering::Relaxed),
            p50_service_ms: p50,
            p95_service_ms: p95,
            p99_service_ms: p99,
            max_service_ms: max_ms,
            status_1xx: self.runtime.status_1xx.load(Ordering::Relaxed),
            status_2xx: self.runtime.status_2xx.load(Ordering::Relaxed),
            status_3xx: self.runtime.status_3xx.load(Ordering::Relaxed),
            status_4xx: self.runtime.status_4xx.load(Ordering::Relaxed),
            status_5xx: self.runtime.status_5xx.load(Ordering::Relaxed),
            status_transport_error: self.runtime.status_transport_error.load(Ordering::Relaxed),
            in_flight_requests: (self.runtime.pool.shutdown().in_flight() as u64)
                .saturating_add(self.runtime.protocol_in_flight.load(Ordering::Relaxed)),
            open_pool_connections: self.runtime.pool.open_connections() as u64,
            max_rps: self.runtime.limiter.load().max_rps(),
            aborted_by_circuit_breaker: self.circuit_breaker_tripped(),
            aborted_by_sigint: self.runtime.shutdown_signal.sigint_triggered(),
            elapsed_ms: duration_ms_u64(elapsed),
            paused: control.paused,
            paused_total_ms: duration_ms_u64(paused_total),
            rate_override_rps: control.rate_override,
            target_rps,
            steps: self.live_step_latencies(),
            recent_errors: self.live_error_tail(),
            breaker_margins: self.live_breaker_margins(error_rate, p50, p95, p99),
        }
    }

    /// Per-`(scenario, step)` service latency quantiles merged across status classes.
    fn live_step_latencies(&self) -> Vec<StepLatencySnapshot> {
        let agg = self
            .runtime
            .histogram_aggregator
            .lock()
            .unwrap_or_else(|p| p.into_inner());
        let mut merged: BTreeMap<(String, String), StepAccumulator> = BTreeMap::new();
        for (key, hist) in agg.iter_by_key() {
            let entry = merged
                .entry((key.scenario.clone(), key.step.clone()))
                .or_insert((None, 0));
            if matches!(
                key.status_class,
                StatusClass::ClientError4xx
                    | StatusClass::ServerError5xx
                    | StatusClass::TransportError
            ) {
                entry.1 = entry.1.saturating_add(hist.len());
            }
            match &mut entry.0 {
                Some(acc) => {
                    let _ = acc.add(hist);
                }
                None => entry.0 = Some(hist.clone()),
            }
        }
        merged
            .into_iter()
            .filter_map(|((scenario, step), (hist, errors))| {
                let h = hist?;
                let to_ms = |q: f64| h.value_at_quantile(q) as f64 / 1000.0;
                Some(StepLatencySnapshot {
                    scenario,
                    step,
                    count: h.len(),
                    errors,
                    p50_ms: to_ms(0.50),
                    p95_ms: to_ms(0.95),
                    p99_ms: to_ms(0.99),
                    max_ms: if h.is_empty() {
                        0.0
                    } else {
                        h.max() as f64 / 1000.0
                    },
                })
            })
            .collect()
    }

    /// Newest error-ring entries (oldest first, capped), stripped of headers and bodies.
    fn live_error_tail(&self) -> Vec<ErrorTailEntry> {
        let records = self.runtime.error_ring.snapshot();
        let skip = records.len().saturating_sub(LIVE_ERROR_TAIL_CAP);
        records
            .into_iter()
            .skip(skip)
            .map(|r| ErrorTailEntry {
                timestamp_ms: r.timestamp_ms,
                scenario: r.scenario,
                step: r.step,
                status: r.status,
                error: r.error.chars().take(LIVE_ERROR_MESSAGE_MAX_CHARS).collect(),
            })
            .collect()
    }

    /// Distance of each circuit breaker / live-evaluable threshold from tripping.
    ///
    /// `margin = limit - current` (negative once a `<`/`<=` limit is breached). Covers
    /// `safety.abort_on.error_rate`, the LLM cost cap, and `thresholds` entries on
    /// `http_req_failed` / `http_req_duration` / `http_req_service_duration` without scenario
    /// tags (other thresholds need end-of-run data and are skipped).
    fn live_breaker_margins(
        &self,
        error_rate: f64,
        p50: f64,
        p95: f64,
        p99: f64,
    ) -> Vec<BreakerMargin> {
        let mut out = Vec::new();
        if let Some(tracker) = &self.runtime.abort_on {
            let current = tracker.current_rate();
            out.push(BreakerMargin {
                name: "abort_on.error_rate".to_string(),
                current,
                limit: tracker.error_rate,
                margin: tracker.error_rate - current,
                tripped: tracker.is_tripped(),
            });
        }
        #[cfg(feature = "llm")]
        {
            let ledger = &self.runtime.cost_ledger;
            if let Some(cap) = ledger.cap() {
                let snap = ledger.snapshot();
                let current = snap.estimated_cost_usd;
                let limit = crate::safety::nano_to_usd(cap);
                out.push(BreakerMargin {
                    name: "llm.max_estimated_cost_usd".to_string(),
                    current,
                    limit,
                    margin: limit - current,
                    tripped: snap.budget_exhausted,
                });
            }
        }
        for raw in &self.spec.thresholds {
            let Ok(expr) = ThresholdExpr::parse(raw) else {
                continue;
            };
            if !expr.tags.keys().all(|k| k == "quantile") {
                continue;
            }
            let (current, limit) = match (expr.metric, expr.value) {
                (ThresholdMetric::HttpReqFailed, ThresholdValue::Number(n))
                    if expr.tags.is_empty() =>
                {
                    (error_rate, n)
                }
                (ThresholdMetric::HttpReqFailed, ThresholdValue::Percent(pct))
                    if expr.tags.is_empty() =>
                {
                    (error_rate * 100.0, pct)
                }
                (
                    ThresholdMetric::HttpReqDuration | ThresholdMetric::HttpReqServiceDuration,
                    ThresholdValue::DurationMicros(_) | ThresholdValue::Number(_),
                ) => {
                    let limit_ms = match expr.value {
                        ThresholdValue::DurationMicros(us) => us / 1000.0,
                        ThresholdValue::Number(ms) => ms,
                        ThresholdValue::Percent(_) => continue,
                    };
                    let current = match expr.tags.get("quantile").map_or("p95", String::as_str) {
                        "p50" => p50,
                        "p95" => p95,
                        "p99" => p99,
                        _ => continue,
                    };
                    (current, limit_ms)
                }
                _ => continue,
            };
            out.push(BreakerMargin {
                name: expr.raw.clone(),
                current,
                limit,
                margin: limit - current,
                tripped: !expr.op.evaluate(current, limit),
            });
        }
        out
    }

    /// Pause dispatch of new iterations. Returns `true` if the state changed (M8 #173).
    pub fn pause(&self) -> bool {
        let mut clock = self.runtime.live_clock_mut();
        let changed = self.runtime.pacer_control.send_if_modified(|c| {
            let changed = !c.paused;
            c.paused = true;
            changed
        });
        clock.set_paused(true, Instant::now());
        changed
    }

    /// Resume dispatch after [`Self::pause`]. Returns `true` if the state changed.
    pub fn resume(&self) -> bool {
        let mut clock = self.runtime.live_clock_mut();
        let changed = self.runtime.pacer_control.send_if_modified(|c| {
            let changed = c.paused;
            c.paused = false;
            changed
        });
        clock.set_paused(false, Instant::now());
        changed
    }

    /// `true` while dispatch is paused.
    #[must_use]
    pub fn is_paused(&self) -> bool {
        self.runtime.pacer_control.borrow().paused
    }

    /// Current pacer control value.
    #[must_use]
    pub fn pacer_control(&self) -> PacerControl {
        *self.runtime.pacer_control.borrow()
    }

    /// Subscribe to pacer control changes.
    #[must_use]
    // allow-public-api: used by pacer_control integration test
    pub fn subscribe_pacer_control(&self) -> watch::Receiver<PacerControl> {
        self.runtime.pacer_control.subscribe()
    }

    /// Override the arrival rate. Clamped to `EffectivePolicy.max_rps`.
    /// NaN / infinite / below [`MIN_RATE_OVERRIDE_RPS`](crate::engine::pacer::MIN_RATE_OVERRIDE_RPS)
    /// values are rejected (`rejected = true`, no change). `None` clears the override.
    pub fn set_rate_override(&self, rps: Option<f64>) -> RateOverrideOutcome {
        let Some(requested) = rps else {
            self.runtime
                .pacer_control
                .send_modify(|c| c.rate_override = None);
            return RateOverrideOutcome::default();
        };
        if !requested.is_finite() || requested < crate::engine::pacer::MIN_RATE_OVERRIDE_RPS {
            return RateOverrideOutcome {
                requested_rps: Some(requested),
                applied_rps: None,
                clamped: false,
                rejected: true,
            };
        }
        let (applied, clamped) = match self.effective_policy.max_rps {
            Some(cap) if requested > cap as f64 => (cap as f64, true),
            _ => (requested, false),
        };
        self.runtime
            .pacer_control
            .send_modify(|c| c.rate_override = Some(applied));
        RateOverrideOutcome {
            requested_rps: Some(requested),
            applied_rps: Some(applied),
            clamped,
            rejected: false,
        }
    }

    /// `true` when `safety.abort_on` or the LLM cost circuit breaker stopped the run (exit `2`).
    pub(in crate::engine::runner) fn circuit_breaker_tripped(&self) -> bool {
        let abort_on = self
            .runtime
            .abort_on
            .as_ref()
            .is_some_and(AbortOnTracker::is_tripped);
        #[cfg(feature = "llm")]
        let cost = self.runtime.cost_ledger.is_tripped();
        #[cfg(not(feature = "llm"))]
        let cost = false;
        abort_on || cost
    }
}

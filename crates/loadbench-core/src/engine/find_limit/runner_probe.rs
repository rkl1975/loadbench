//! [`ScenarioRunner`]-backed [`ProbeExecutor`] and per-probe spec/observation helpers.

use std::future::Future;
use std::pin::Pin;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{Duration, Instant};

use crate::config::{ExecutorKind, PhaseConfig, Spec};
use crate::engine::runner::{DetailedRunSummary, RunnerError, ScenarioRunner};

use super::types::{ProbeExecutor, ProbeObservation, ProbeRequest};

/// Build the per-probe spec: the base spec's scenarios, thresholds, and lifecycle with its
/// phases replaced by an optional unmeasured warm-up (`record_metrics: false`) and a measured
/// `constant-arrival-rate` step at `rate`.
#[must_use]
pub fn probe_spec(base: &Spec, rate: u64, warmup: Duration, step: Duration) -> Spec {
    let phase = |name: &str, duration: Duration, record_metrics: bool| PhaseConfig {
        name: name.to_string(),
        executor: ExecutorKind::ConstantArrivalRate,
        rate: Some(rate),
        start_rate: None,
        end_rate: None,
        vus: None,
        start_vus: None,
        end_vus: None,
        duration: format!("{}ms", duration.as_millis().max(1)),
        max_in_flight: None,
        record_metrics,
    };
    let mut spec = base.clone();
    spec.phases = Vec::with_capacity(2);
    if !warmup.is_zero() {
        spec.phases.push(phase("find-limit-warmup", warmup, false));
    }
    spec.phases.push(phase("find-limit-probe", step, true));
    spec
}

/// Boxed future returned by a [`RunnerProbeExecutor`] runner factory.
pub type RunnerFuture = Pin<Box<dyn Future<Output = Result<ScenarioRunner, RunnerError>> + Send>>;

/// [`ProbeExecutor`] that builds a fresh [`ScenarioRunner`] per probe (via a caller-supplied
/// factory, so CLI and MCP can apply their own policy/SSRF/feeder wiring) from
/// [`probe_spec`]. Keeps each probe's [`DetailedRunSummary`] for report building.
pub struct RunnerProbeExecutor<F> {
    base_spec: Spec,
    build_runner: F,
    started: Instant,
    install_ctrl_c: bool,
    graceful_stop: Duration,
    details: Vec<DetailedRunSummary>,
}

impl<F> RunnerProbeExecutor<F>
where
    F: FnMut(Spec) -> RunnerFuture + Send,
{
    /// Create an executor. The wall clock starts now. With `install_ctrl_c`, `SIGINT` during a
    /// probe or a cooldown aborts the search.
    pub fn new(base_spec: Spec, build_runner: F, install_ctrl_c: bool) -> Self {
        let graceful_stop = base_spec
            .timeouts
            .graceful_stop_duration()
            .unwrap_or(Duration::from_secs(10));
        Self {
            base_spec,
            build_runner,
            started: Instant::now(),
            install_ctrl_c,
            graceful_stop,
            details: Vec::new(),
        }
    }

    /// Detailed summaries of every completed probe, in probe order.
    #[must_use]
    pub fn details(&self) -> &[DetailedRunSummary] {
        &self.details
    }

    /// Take ownership of the per-probe detailed summaries.
    pub fn into_details(self) -> Vec<DetailedRunSummary> {
        self.details
    }
}

/// Convert a [`DetailedRunSummary`] from a probe into a [`ProbeObservation`]. `achieved_rps`
/// is completed iterations over `load_window`.
#[must_use]
pub fn observation_from_details(
    detailed: &DetailedRunSummary,
    load_window: Duration,
    elapsed: Duration,
) -> ProbeObservation {
    let s = &detailed.summary;
    let window = load_window.as_secs_f64().max(0.001);
    let threshold_failures: Vec<String> = detailed
        .threshold_outcomes
        .iter()
        .filter(|o| !o.passed)
        .map(|o| match &o.actual {
            Some(actual) => format!("{} (actual {actual})", o.expression),
            None => o.expression.clone(),
        })
        .collect();
    let mut thresholds_passed = detailed.thresholds_passed;
    let mut failures = threshold_failures;
    if s.feeder_exhausted_error {
        thresholds_passed = false;
        failures.push("feeder exhausted".to_string());
    }
    let measured_requests = s.http_reqs_total;
    let effective_iterations = s
        .completed_iterations
        .saturating_sub(s.policy_throttled_total);
    let achieved_rps = if measured_requests == 0 {
        0.0
    } else {
        effective_iterations as f64 / window
    };
    ProbeObservation {
        achieved_rps,
        p99_ms: detailed.service_latency.p99_ms,
        error_rate: s.error_rate,
        scheduled_iterations: s
            .completed_iterations
            .saturating_add(s.interrupted_iterations)
            .saturating_add(s.dropped_iterations),
        dropped_iterations: s.dropped_iterations,
        dispatch_lag_p99_ms: s.dispatch_lag_p99_ms,
        elapsed,
        measured_requests,
        thresholds_passed,
        threshold_failures: failures,
        aborted: s.aborted_by_circuit_breaker || s.aborted_by_sigint,
    }
}

impl<F> ProbeExecutor for RunnerProbeExecutor<F>
where
    F: FnMut(Spec) -> RunnerFuture + Send,
{
    type Error = RunnerError;

    async fn run_probe(&mut self, request: &ProbeRequest) -> Result<ProbeObservation, RunnerError> {
        let started = Instant::now();
        let spec = probe_spec(
            &self.base_spec,
            request.target_rps,
            request.warmup,
            request.step_duration,
        );
        let runner = Arc::new((self.build_runner)(spec).await?);
        // Enforce the per-probe deadline without ever running past it: the hard stop fires
        // exactly at the deadline, and the graceful stop fires one graceful_stop window earlier
        // (but never before the planned load window ends, so a probe that fits is not cut).
        let signal = Arc::clone(runner.shutdown_signal());
        let deadline = request.deadline.saturating_sub(started.elapsed());
        let planned_end = (request.warmup + request.step_duration).min(deadline);
        let graceful_at = deadline.saturating_sub(self.graceful_stop).max(planned_end);
        let fired = Arc::new(AtomicBool::new(false));
        let fired_flag = Arc::clone(&fired);
        let watchdog = tokio::spawn(async move {
            tokio::time::sleep(graceful_at).await;
            fired_flag.store(true, Ordering::SeqCst);
            signal.trigger_graceful_stop();
            tokio::time::sleep(deadline.saturating_sub(graceful_at)).await;
            signal.trigger_hard_stop();
        });
        let result = runner.run_with_details(self.install_ctrl_c).await;
        watchdog.abort();
        let detailed = result?;
        let elapsed = started.elapsed();
        let planned = request.warmup + request.step_duration;
        // The pacer ends a phase after its last scheduled dispatch, so the planned window is the
        // right denominator unless the deadline watchdog cut the probe short.
        let load_window = if fired.load(Ordering::SeqCst) {
            planned.min(elapsed)
        } else {
            planned
        };
        let obs = observation_from_details(&detailed, load_window, elapsed);
        self.details.push(detailed);
        Ok(obs)
    }

    async fn cooldown(&mut self, pause: Duration) -> bool {
        if self.install_ctrl_c {
            tokio::select! {
                () = tokio::time::sleep(pause) => true,
                _ = tokio::signal::ctrl_c() => false,
            }
        } else {
            tokio::time::sleep(pause).await;
            true
        }
    }

    fn elapsed(&self) -> Duration {
        self.started.elapsed()
    }
}

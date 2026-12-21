//! Adaptive AIMD + binary-search capacity probe controller for `loadbench find-limit`
//! (ADR-0013, #123/#125). Local [`ScenarioRunner`] only in M7.
//!
//! # Search algorithm
//!
//! Every probe runs the spec's scenarios at a fixed open-loop arrival rate (iterations/s) for
//! `warmup + step_duration` and is judged by [`evaluate_probe`]:
//! a probe **fails** if any spec threshold fails, or `dropped / scheduled > 1%`, or
//! `dispatch_lag_p99_ms > 50 ms` (ADR-0013 generator-health gate; `worker_cpu_pct` is not
//! populated and is ignored).
//!
//! 1. **Ramp (AIMD increase).** Starting at `start_rate`, the rate grows *multiplicatively*
//!    (×[`FindLimitConfig::growth_factor`], default 2) while p99 stays within
//!    [`LATENCY_INFLATION_RATIO`] (1.5×) of the first passing probe's p99 (and within
//!    [`LATENCY_INFLATION_MIN_DELTA_MS`] absolute). Once latency inflates past that the knee is near, so the ramp switches to *additive* increase with a
//!    fixed step of [`ADDITIVE_STEP_FRACTION`] (25%) of the rate at the switch. The ramp ends at
//!    the first failing probe (the AIMD "decrease": the search falls back to the last passing
//!    rate) or when the rate ceiling passes.
//! 2. **Bisection.** Probes `floor((lo + hi) / 2)` of `[last_passing, first_failing]`, with a
//!    cooldown pause before every probe, until `hi - lo <= max(1, precision × lo)`.
//!
//! # Cost caps (#125)
//!
//! * Every probe rate is clamped to `min(max_rate, policy_max_rps)` before it starts.
//! * At most `max_probes` probes run.
//! * Total wall time is bounded by `min(max_total_duration, policy_max_duration)`: a probe (and
//!   its preceding cooldown) is never started unless `elapsed + cooldown + warmup + step +
//!   overhead` fits in the remaining budget, where `overhead` is the largest overrun observed so
//!   far (initially [`FindLimitConfig::probe_overhead`]). Each probe also receives a hard
//!   `deadline` so a stalled probe is stopped by the executor.

use std::future::Future;
use std::pin::Pin;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{Duration, Instant};

use crate::config::{ExecutorKind, PhaseConfig, Spec};
use crate::engine::runner::{DetailedRunSummary, RunnerError, ScenarioRunner};

/// ADR-0013 generator-health gate: maximum `dropped_iterations / scheduled` ratio (1%).
pub const DEFAULT_MAX_DROPPED_RATIO: f64 = 0.01;
/// ADR-0013 generator-health gate: maximum p99 open-loop dispatch lag in milliseconds.
pub const DEFAULT_MAX_DISPATCH_LAG_P99_MS: f64 = 50.0;
/// Default multiplicative ramp growth factor.
pub const DEFAULT_GROWTH_FACTOR: f64 = 2.0;
/// p99 inflation (relative to the first passing probe) that switches the ramp to additive.
pub const LATENCY_INFLATION_RATIO: f64 = 1.5;
/// Minimum absolute p99 rise (ms) for latency inflation to count; sub-millisecond targets
/// otherwise flip to additive on scheduler noise.
pub const LATENCY_INFLATION_MIN_DELTA_MS: f64 = 5.0;
/// Additive ramp step as a fraction of the rate at which the ramp switched to additive.
pub const ADDITIVE_STEP_FRACTION: f64 = 0.25;
/// Default allowance for per-probe overhead (runner setup, drain, teardown) in the time budget.
pub const DEFAULT_PROBE_OVERHEAD: Duration = Duration::from_secs(1);
/// Minimum ratio of `achieved_rps / target_rps` required for a probe to certify capacity.
pub const MIN_ACHIEVED_RATE_RATIO: f64 = 0.5;

/// Generator-health thresholds that fail a probe independently of spec thresholds.
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct GeneratorHealthGate {
    /// Maximum tolerated `dropped_iterations / scheduled_iterations` (`0.01` = 1%).
    pub max_dropped_ratio: f64,
    /// Maximum tolerated p99 dispatch lag in milliseconds.
    pub max_dispatch_lag_p99_ms: f64,
}

impl Default for GeneratorHealthGate {
    fn default() -> Self {
        Self {
            max_dropped_ratio: DEFAULT_MAX_DROPPED_RATIO,
            max_dispatch_lag_p99_ms: DEFAULT_MAX_DISPATCH_LAG_P99_MS,
        }
    }
}

/// Configuration for one capacity search.
#[derive(Debug, Clone, PartialEq)]
pub struct FindLimitConfig {
    /// First probe rate (iterations/s); clamped to the rate ceiling.
    pub start_rate: u64,
    /// User search ceiling (`--max-rate`).
    pub max_rate: u64,
    /// Operator ceiling (`EffectivePolicy.max_rps`), applied to every probe.
    pub policy_max_rps: Option<u64>,
    /// Measured duration of each probe.
    pub step_duration: Duration,
    /// Unmeasured warm-up at the probe rate before each measured step.
    pub warmup: Duration,
    /// Pause between consecutive probes.
    pub cooldown: Duration,
    /// Relative convergence width: stop when `hi - lo <= precision × lo`.
    pub precision: f64,
    /// Maximum number of probes (`--max-probes`).
    pub max_probes: usize,
    /// Wall-clock budget for the whole search (`--max-total-duration`).
    pub max_total_duration: Duration,
    /// Operator wall-clock ceiling (`EffectivePolicy.max_duration`).
    pub policy_max_duration: Option<Duration>,
    /// Multiplicative ramp growth factor (`> 1`).
    pub growth_factor: f64,
    /// Generator-health gate.
    pub health: GeneratorHealthGate,
    /// Initial per-probe overhead allowance in the time budget.
    pub probe_overhead: Duration,
}

impl Default for FindLimitConfig {
    fn default() -> Self {
        Self {
            start_rate: 10,
            max_rate: 1_000,
            policy_max_rps: None,
            step_duration: Duration::from_secs(10),
            warmup: Duration::from_secs(2),
            cooldown: Duration::from_secs(2),
            precision: 0.05,
            max_probes: 20,
            max_total_duration: Duration::from_secs(600),
            policy_max_duration: None,
            growth_factor: DEFAULT_GROWTH_FACTOR,
            health: GeneratorHealthGate::default(),
            probe_overhead: DEFAULT_PROBE_OVERHEAD,
        }
    }
}

/// Which ceiling bounds the search rate.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CeilingKind {
    /// Operator `max_rps` is the binding ceiling.
    Policy,
    /// User `--max-rate` is the binding ceiling.
    Search,
}

impl FindLimitConfig {
    /// Effective rate ceiling `min(max_rate, policy_max_rps)` and which bound binds.
    /// The operator ceiling wins ties.
    #[must_use]
    pub fn rate_ceiling(&self) -> (u64, CeilingKind) {
        match self.policy_max_rps {
            Some(p) if p <= self.max_rate => (p, CeilingKind::Policy),
            _ => (self.max_rate, CeilingKind::Search),
        }
    }

    /// Total wall-clock budget `min(max_total_duration, policy_max_duration)`.
    #[must_use]
    pub fn time_budget(&self) -> Duration {
        match self.policy_max_duration {
            Some(p) => self.max_total_duration.min(p),
            None => self.max_total_duration,
        }
    }

    /// Clamp a requested probe rate into `[1, rate_ceiling]`.
    #[must_use]
    pub fn clamp_rate(&self, rate: u64) -> u64 {
        rate.clamp(1, self.rate_ceiling().0.max(1))
    }

    /// Validate the configuration, returning a human-readable usage error.
    pub fn validate(&self) -> Result<(), String> {
        if self.start_rate == 0 {
            return Err("--start-rate must be greater than 0".into());
        }
        if self.max_rate == 0 {
            return Err("--max-rate must be greater than 0".into());
        }
        if self.start_rate > self.max_rate {
            return Err(format!(
                "--start-rate ({}) must not exceed --max-rate ({})",
                self.start_rate, self.max_rate
            ));
        }
        if self.policy_max_rps == Some(0) {
            return Err("operator max_rps is 0: no probe may run".into());
        }
        if self.step_duration.is_zero() {
            return Err("--step-duration must be greater than 0".into());
        }
        if !(self.precision.is_finite() && self.precision > 0.0 && self.precision < 1.0) {
            return Err(format!(
                "--precision must be in (0, 1), got {}",
                self.precision
            ));
        }
        if self.max_probes == 0 {
            return Err("--max-probes must be at least 1".into());
        }
        if !(self.growth_factor.is_finite() && self.growth_factor > 1.0) {
            return Err("growth factor must be greater than 1".into());
        }
        if !(self.health.max_dropped_ratio.is_finite() && self.health.max_dropped_ratio >= 0.0) {
            return Err("dropped-iteration ratio limit must be >= 0".into());
        }
        if !(self.health.max_dispatch_lag_p99_ms.is_finite()
            && self.health.max_dispatch_lag_p99_ms >= 0.0)
        {
            return Err("dispatch-lag limit must be >= 0".into());
        }
        let first = self.warmup + self.step_duration + self.probe_overhead;
        let budget = self.time_budget();
        if first > budget {
            return Err(format!(
                "time budget {:.1}s (min of --max-total-duration and operator max_duration) cannot fit one probe ({:.1}s = warmup + step + {:.1}s overhead)",
                budget.as_secs_f64(),
                first.as_secs_f64(),
                self.probe_overhead.as_secs_f64()
            ));
        }
        Ok(())
    }
}

/// One probe the controller asks an executor to run.
#[derive(Debug, Clone, PartialEq)]
pub struct ProbeRequest {
    /// Zero-based probe index.
    pub index: usize,
    /// Arrival rate (iterations/s), already clamped to the rate ceiling.
    pub target_rps: u64,
    /// Unmeasured warm-up at `target_rps`.
    pub warmup: Duration,
    /// Measured step duration.
    pub step_duration: Duration,
    /// Hard wall-clock limit for this probe; executors must stop the probe by then.
    pub deadline: Duration,
}

/// Measurements an executor returns for one probe.
#[derive(Debug, Clone, Default, PartialEq)]
pub struct ProbeObservation {
    /// Achieved iteration rate over the probe's load window.
    pub achieved_rps: f64,
    /// p99 service latency (ms) of the measured step.
    pub p99_ms: f64,
    /// Request error rate (`0.0..=1.0`).
    pub error_rate: f64,
    /// Iterations the pacer scheduled (completed + interrupted + dropped).
    pub scheduled_iterations: u64,
    /// Open-loop iterations dropped for lack of in-flight slots.
    pub dropped_iterations: u64,
    /// p99 open-loop dispatch lag in milliseconds.
    pub dispatch_lag_p99_ms: f64,
    /// Wall-clock time the probe took (including warm-up, drain, and teardown).
    pub elapsed: Duration,
    /// Non-warmup requests actually executed during the probe (`http_reqs_total`).
    pub measured_requests: u64,
    /// Whether every spec threshold passed.
    pub thresholds_passed: bool,
    /// Human-readable descriptions of failing thresholds.
    pub threshold_failures: Vec<String>,
    /// Probe was interrupted by `SIGINT` or an `abort_on` circuit breaker.
    pub aborted: bool,
}

/// Pass/fail judgement for one probe.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ProbeVerdict {
    pub passed: bool,
    /// A spec threshold failed (target SLO).
    pub slo_failed: bool,
    /// The generator-health gate tripped.
    pub generator_failed: bool,
    pub reasons: Vec<String>,
}

/// What failed at the first failing probe.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FailureClass {
    /// A spec threshold failed (possibly alongside generator health).
    TargetSlo,
    /// Only the generator-health gate failed.
    GeneratorSaturation,
}

/// Why the search stopped (mirrors `loadbench_report::CapacityStopReason`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FindLimitStopReason {
    Converged,
    MaxProbes,
    MaxDuration,
    PolicyCeiling,
    SearchCeiling,
    FailedAtStart,
    Aborted,
}

/// A completed probe: request, observation, and verdict.
#[derive(Debug, Clone, PartialEq)]
pub struct ProbeRecord {
    pub index: usize,
    /// Clamped arrival rate that was requested.
    pub target_rps: u64,
    pub observation: ProbeObservation,
    pub verdict: ProbeVerdict,
    /// Probe overran the time budget and was excluded from the search bounds.
    pub truncated: bool,
}

/// Final result of a capacity search.
#[derive(Debug, Clone, PartialEq)]
pub struct FindLimitOutcome {
    pub probes: Vec<ProbeRecord>,
    /// Highest passing rate, if any probe passed.
    pub max_sustainable_rps: Option<u64>,
    /// Index (into `probes`) of the latest passing probe at `max_sustainable_rps`.
    pub best_probe: Option<usize>,
    /// Lowest failing rate, if any probe failed.
    pub first_failing_rps: Option<u64>,
    pub stop_reason: FindLimitStopReason,
    /// Classification of the first failing probe (`None` if nothing failed).
    pub bottleneck: Option<FailureClass>,
    pub policy_max_rps: Option<u64>,
    /// Effective rate ceiling `min(max_rate, policy_max_rps)`.
    pub rate_ceiling: u64,
    /// Wall-clock time the search took (as reported by the executor clock).
    pub elapsed: Duration,
}

/// Errors from [`run_find_limit`].
#[derive(Debug)]
pub enum FindLimitError<E> {
    /// Invalid configuration (usage error).
    Config(String),
    /// The executor failed to run a probe.
    Probe { error: E, probes: Vec<ProbeRecord> },
}

impl<E: std::fmt::Display> std::fmt::Display for FindLimitError<E> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Config(msg) => write!(f, "invalid find-limit configuration: {msg}"),
            Self::Probe { error, probes } => {
                write!(f, "probe {} failed: {error}", probes.len())
            }
        }
    }
}

impl<E: std::fmt::Debug + std::fmt::Display> std::error::Error for FindLimitError<E> {}

/// Runs individual probes for the controller. Implemented by [`RunnerProbeExecutor`] for real
/// targets and by synthetic latency models in tests.
pub trait ProbeExecutor {
    /// Error type for a failed probe execution (not a failed SLO).
    type Error;

    /// Run one fixed-rate probe. Implementations must stop by `request.deadline`.
    fn run_probe(
        &mut self,
        request: &ProbeRequest,
    ) -> impl Future<Output = Result<ProbeObservation, Self::Error>> + Send;

    /// Pause for `pause` between probes. Returns `false` if the search was interrupted.
    fn cooldown(&mut self, pause: Duration) -> impl Future<Output = bool> + Send;

    /// Wall-clock time elapsed since the search started.
    fn elapsed(&self) -> Duration;
}

/// Judge a probe against spec thresholds and the generator-health gate.
#[must_use]
pub fn evaluate_probe(obs: &ProbeObservation, gate: &GeneratorHealthGate) -> ProbeVerdict {
    let mut reasons = Vec::new();
    let slo_failed = !obs.thresholds_passed;
    if slo_failed {
        if obs.threshold_failures.is_empty() {
            reasons.push("threshold failed".to_string());
        } else {
            reasons.extend(
                obs.threshold_failures
                    .iter()
                    .map(|t| format!("threshold failed: {t}")),
            );
        }
    }
    let mut generator_failed = false;
    if obs.scheduled_iterations > 0 {
        let ratio = obs.dropped_iterations as f64 / obs.scheduled_iterations as f64;
        if ratio > gate.max_dropped_ratio {
            generator_failed = true;
            reasons.push(format!(
                "generator saturation: dropped_iterations {}/{} ({:.2}%) > {:.2}%",
                obs.dropped_iterations,
                obs.scheduled_iterations,
                ratio * 100.0,
                gate.max_dropped_ratio * 100.0
            ));
        }
    } else if obs.dropped_iterations > 0 {
        generator_failed = true;
        reasons.push(format!(
            "generator saturation: dropped_iterations {} with no scheduled iterations",
            obs.dropped_iterations
        ));
    }
    if obs.dispatch_lag_p99_ms > gate.max_dispatch_lag_p99_ms {
        generator_failed = true;
        reasons.push(format!(
            "generator saturation: dispatch_lag_p99_ms {:.1} > {:.1}",
            obs.dispatch_lag_p99_ms, gate.max_dispatch_lag_p99_ms
        ));
    }
    if obs.aborted {
        reasons.push("probe aborted (SIGINT or abort_on)".to_string());
    }
    ProbeVerdict {
        passed: !slo_failed && !generator_failed && !obs.aborted,
        slo_failed,
        generator_failed,
        reasons,
    }
}

/// Whether the bisection bracket `[lo, hi]` is within `precision` of `lo`.
#[must_use]
pub fn is_converged(lo: u64, hi: u64, precision: f64) -> bool {
    let width = hi.saturating_sub(lo);
    let tol = ((precision * lo as f64).floor() as u64).max(1);
    width <= tol
}

/// Next ramp rate (before ceiling clamping) under the AIMD increase rule.
#[must_use]
pub fn ramp_next_rate(rate: u64, growth_factor: f64, additive_step: Option<u64>) -> u64 {
    let next = match additive_step {
        Some(step) => rate.saturating_add(step.max(1)),
        None => (rate as f64 * growth_factor).ceil() as u64,
    };
    next.max(rate.saturating_add(1))
}

/// Run the capacity search with `executor`.
pub async fn run_find_limit<X: ProbeExecutor>(
    config: &FindLimitConfig,
    executor: &mut X,
) -> Result<FindLimitOutcome, FindLimitError<X::Error>> {
    config.validate().map_err(FindLimitError::Config)?;
    let (ceiling, ceiling_kind) = config.rate_ceiling();
    let budget = config.time_budget();
    let nominal = config.warmup + config.step_duration;

    let mut probes: Vec<ProbeRecord> = Vec::new();
    let mut lo: Option<u64> = None;
    let mut hi: Option<u64> = None;
    let mut best_probe: Option<usize> = None;
    let mut bottleneck: Option<FailureClass> = None;
    let mut baseline_p99: Option<f64> = None;
    let mut additive_step: Option<u64> = None;
    let mut overhead = config.probe_overhead;
    let mut next_rate = config.clamp_rate(config.start_rate);

    let stop_reason = loop {
        if probes.len() >= config.max_probes {
            break FindLimitStopReason::MaxProbes;
        }
        let pause = if probes.is_empty() {
            Duration::ZERO
        } else {
            config.cooldown
        };
        let estimate = nominal + overhead;
        if executor.elapsed() + pause + estimate > budget {
            break FindLimitStopReason::MaxDuration;
        }
        if !pause.is_zero() && !executor.cooldown(pause).await {
            break FindLimitStopReason::Aborted;
        }
        let started_at = executor.elapsed();
        if started_at + estimate > budget {
            break FindLimitStopReason::MaxDuration;
        }

        // Airtight clamp: no probe may exceed min(--max-rate, policy max_rps).
        let rate = config.clamp_rate(next_rate);
        let request = ProbeRequest {
            index: probes.len(),
            target_rps: rate,
            warmup: config.warmup,
            step_duration: config.step_duration,
            deadline: budget.saturating_sub(started_at),
        };
        let observation = match executor.run_probe(&request).await {
            Ok(obs) => obs,
            Err(error) => return Err(FindLimitError::Probe { error, probes }),
        };
        let finished_at = executor.elapsed();
        let took = finished_at
            .saturating_sub(started_at)
            .max(observation.elapsed);
        overhead = overhead.max(took.saturating_sub(nominal));

        let mut verdict = evaluate_probe(&observation, &config.health);
        let truncated = finished_at > budget;
        if truncated {
            verdict.passed = false;
            verdict
                .reasons
                .push("probe overran the time budget; excluded from the search".to_string());
        } else if !observation.aborted {
            if observation.measured_requests == 0 {
                verdict.passed = false;
                verdict.generator_failed = true;
                verdict
                    .reasons
                    .push("insufficient measured load: 0 non-warmup requests executed".to_string());
            } else if rate > 0 {
                let min_rps = rate as f64 * MIN_ACHIEVED_RATE_RATIO;
                if observation.achieved_rps < min_rps {
                    verdict.passed = false;
                    verdict.generator_failed = true;
                    verdict.reasons.push(format!(
                        "insufficient achieved rate: {:.1} rps < {:.1} rps ({:.0}% of target {} rps)",
                        observation.achieved_rps,
                        min_rps,
                        MIN_ACHIEVED_RATE_RATIO * 100.0,
                        rate
                    ));
                }
            }
        }
        let aborted = observation.aborted;
        let p99 = observation.p99_ms;
        let index = probes.len();
        probes.push(ProbeRecord {
            index,
            target_rps: rate,
            observation,
            verdict: verdict.clone(),
            truncated,
        });

        if aborted {
            break FindLimitStopReason::Aborted;
        }
        if truncated {
            break FindLimitStopReason::MaxDuration;
        }
        if verdict.passed {
            if lo.is_none_or(|l| rate >= l) {
                lo = Some(rate);
                best_probe = Some(index);
            }
            if baseline_p99.is_none() {
                baseline_p99 = Some(p99);
            }
        } else {
            if hi.is_none_or(|h| rate < h) {
                hi = Some(rate);
            }
            if bottleneck.is_none() {
                bottleneck = Some(if verdict.slo_failed {
                    FailureClass::TargetSlo
                } else {
                    FailureClass::GeneratorSaturation
                });
            }
        }

        let Some(l) = lo else {
            // The very first probe failed.
            break FindLimitStopReason::FailedAtStart;
        };
        match hi {
            None => {
                if rate >= ceiling {
                    break match ceiling_kind {
                        CeilingKind::Policy => FindLimitStopReason::PolicyCeiling,
                        CeilingKind::Search => FindLimitStopReason::SearchCeiling,
                    };
                }
                if additive_step.is_none()
                    && let Some(base) = baseline_p99
                    && base > 0.0
                    && p99 > base * LATENCY_INFLATION_RATIO
                    && p99 - base > LATENCY_INFLATION_MIN_DELTA_MS
                {
                    additive_step =
                        Some(((rate as f64 * ADDITIVE_STEP_FRACTION).ceil() as u64).max(1));
                }
                next_rate = ramp_next_rate(rate, config.growth_factor, additive_step);
            }
            Some(h) => {
                if is_converged(l, h, config.precision) {
                    break FindLimitStopReason::Converged;
                }
                next_rate = l + (h - l) / 2;
            }
        }
    };

    Ok(FindLimitOutcome {
        max_sustainable_rps: lo,
        best_probe,
        first_failing_rps: hi,
        stop_reason,
        bottleneck,
        policy_max_rps: config.policy_max_rps,
        rate_ceiling: ceiling,
        elapsed: executor.elapsed(),
        probes,
    })
}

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

#[cfg(test)]
#[path = "find_limit_tests.rs"]
mod tests;

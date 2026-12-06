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
mod tests {
    use super::*;

    /// Synthetic target: M/D/c-like hockey stick with capacity `capacity` rps. Below capacity p99
    /// is `base_ms`; above it p99 grows linearly with the overload. A virtual clock advances by
    /// the nominal probe time plus `overhead` per probe and by each cooldown.
    struct Synthetic {
        capacity: f64,
        base_ms: f64,
        slo_ms: f64,
        /// Rate above which the generator saturates (dispatch lag 200 ms).
        generator_limit: f64,
        overhead: Duration,
        now: Duration,
        requests: Vec<ProbeRequest>,
        cooldowns: Vec<Duration>,
        fail_at_call: Option<usize>,
        abort_at_call: Option<usize>,
        interrupt_cooldown: bool,
        p99_fn: Option<fn(f64) -> f64>,
    }

    impl Synthetic {
        fn new(capacity: f64) -> Self {
            Self {
                capacity,
                base_ms: 20.0,
                slo_ms: 100.0,
                generator_limit: f64::INFINITY,
                overhead: Duration::from_millis(200),
                now: Duration::ZERO,
                requests: Vec::new(),
                cooldowns: Vec::new(),
                fail_at_call: None,
                abort_at_call: None,
                interrupt_cooldown: false,
                p99_fn: None,
            }
        }

        fn p99(&self, rate: f64) -> f64 {
            if let Some(f) = self.p99_fn {
                f(rate)
            } else if rate <= self.capacity {
                self.base_ms * (1.0 + 0.2 * rate / self.capacity)
            } else {
                self.base_ms * 1.2 + (rate - self.capacity) * 20.0
            }
        }
    }

    impl ProbeExecutor for Synthetic {
        type Error = String;

        async fn run_probe(&mut self, request: &ProbeRequest) -> Result<ProbeObservation, String> {
            let call = self.requests.len();
            self.requests.push(request.clone());
            if self.fail_at_call == Some(call) {
                return Err("synthetic runner failure".into());
            }
            let rate = request.target_rps as f64;
            let p99 = self.p99(rate);
            let took = request.warmup + request.step_duration + self.overhead;
            self.now += took;
            let lag = if rate > self.generator_limit {
                200.0
            } else {
                1.0
            };
            let slo_ok = p99 < self.slo_ms;
            let achieved_rps = rate.min(self.capacity);
            let measured_requests = (achieved_rps * request.step_duration.as_secs_f64()) as u64;
            Ok(ProbeObservation {
                achieved_rps,
                p99_ms: p99,
                error_rate: 0.0,
                scheduled_iterations: (rate * request.step_duration.as_secs_f64()) as u64,
                dropped_iterations: 0,
                dispatch_lag_p99_ms: lag,
                elapsed: took,
                measured_requests: measured_requests.max(u64::from(achieved_rps > 0.0)),
                thresholds_passed: slo_ok,
                threshold_failures: if slo_ok {
                    Vec::new()
                } else {
                    vec!["http_req_duration{quantile:p99} < 100ms".into()]
                },
                aborted: self.abort_at_call == Some(call),
            })
        }

        async fn cooldown(&mut self, pause: Duration) -> bool {
            self.cooldowns.push(pause);
            self.now += pause;
            !self.interrupt_cooldown
        }

        fn elapsed(&self) -> Duration {
            self.now
        }
    }

    fn cfg() -> FindLimitConfig {
        FindLimitConfig {
            start_rate: 10,
            max_rate: 10_000,
            step_duration: Duration::from_secs(5),
            warmup: Duration::ZERO,
            cooldown: Duration::from_secs(1),
            precision: 0.05,
            max_probes: 50,
            max_total_duration: Duration::from_secs(3_600),
            probe_overhead: Duration::from_millis(500),
            ..FindLimitConfig::default()
        }
    }

    fn run(config: &FindLimitConfig, exec: &mut Synthetic) -> FindLimitOutcome {
        tokio::runtime::Builder::new_current_thread()
            .build()
            .unwrap()
            .block_on(run_find_limit(config, exec))
            .unwrap()
    }

    #[test]
    fn ramp_doubles_then_goes_additive_once_latency_inflates() {
        assert_eq!(ramp_next_rate(10, 2.0, None), 20);
        assert_eq!(ramp_next_rate(1, 1.1, None), 2);
        assert_eq!(ramp_next_rate(200, 2.0, Some(50)), 250);

        // Knee-free synthetic: p99 rises sharply above 300 rps, SLO 100 ms fails above ~304.
        let mut exec = Synthetic::new(300.0);
        exec.base_ms = 10.0;
        let out = run(&cfg(), &mut exec);
        let rates: Vec<u64> = out.probes.iter().map(|p| p.target_rps).collect();
        // 10 → 20 → 40 → 80 → 160 → 320 (fails). p99 never inflated 1.5× below capacity.
        assert_eq!(&rates[..6], &[10, 20, 40, 80, 160, 320]);

        // With a lax SLO the ramp passes beyond capacity, where p99 inflates.
        let mut exec = Synthetic::new(300.0);
        exec.base_ms = 10.0;
        exec.slo_ms = 1_000.0; // SLO only fails far beyond capacity
        let out = run(&cfg(), &mut exec);
        // Above capacity p99 inflates past 1.5× baseline at 320 (p99 = 12 + 400): ramp turns
        // additive with step ceil(0.25 × 320) = 80 → 400.
        let rates: Vec<u64> = out.probes.iter().map(|p| p.target_rps).collect();
        assert_eq!(&rates[..7], &[10, 20, 40, 80, 160, 320, 400]);
    }

    #[test]
    fn sub_millisecond_latency_noise_does_not_switch_ramp_to_additive() {
        let mut exec = Synthetic::new(10_000.0);
        // p99 grows 0.3 → 2.0 ms (6.7× the baseline) but by less than the 5 ms floor.
        exec.p99_fn = Some(|rate| 0.3 + rate / 100.0);
        let mut config = cfg();
        config.max_rate = 160;
        let out = run(&config, &mut exec);
        let rates: Vec<u64> = out.probes.iter().map(|p| p.target_rps).collect();
        assert_eq!(rates, vec![10, 20, 40, 80, 160]);
        assert_eq!(out.stop_reason, FindLimitStopReason::SearchCeiling);
    }

    #[test]
    fn bisection_converges_within_precision_of_true_capacity() {
        let mut exec = Synthetic::new(200.0);
        let config = cfg();
        let out = run(&config, &mut exec);
        assert_eq!(out.stop_reason, FindLimitStopReason::Converged);
        let lo = out.max_sustainable_rps.unwrap();
        let hi = out.first_failing_rps.unwrap();
        assert!(is_converged(lo, hi, config.precision), "{lo}..{hi}");
        // SLO of 100 ms is crossed at capacity + (100-24)/20 = 203.8 rps.
        assert!((195..=204).contains(&lo), "lo={lo}");
        assert!(hi > lo);
        assert_eq!(out.bottleneck, Some(FailureClass::TargetSlo));
        let best = &out.probes[out.best_probe.unwrap()];
        assert_eq!(best.target_rps, lo);
        assert!(best.verdict.passed);
        // Cooldown precedes every probe except the first.
        assert_eq!(exec.cooldowns.len(), out.probes.len() - 1);
        assert!(exec.cooldowns.iter().all(|c| *c == config.cooldown));
        // Bisection probes stay strictly inside the bracket.
        for w in out.probes.windows(2) {
            assert_ne!(w[0].target_rps, w[1].target_rps);
        }
    }

    #[test]
    fn convergence_rule_is_relative_with_integer_floor() {
        assert!(is_converged(200, 210, 0.05));
        assert!(!is_converged(200, 211, 0.05));
        assert!(is_converged(5, 6, 0.05));
        assert!(!is_converged(5, 7, 0.05));
    }

    #[test]
    fn failed_at_start_stops_after_one_probe() {
        let mut exec = Synthetic::new(5.0);
        let mut config = cfg();
        config.start_rate = 100;
        let out = run(&config, &mut exec);
        assert_eq!(out.stop_reason, FindLimitStopReason::FailedAtStart);
        assert_eq!(out.probes.len(), 1);
        assert_eq!(out.max_sustainable_rps, None);
        assert_eq!(out.bottleneck, Some(FailureClass::TargetSlo));
    }

    #[test]
    fn generator_only_failure_classifies_as_generator_saturation() {
        let mut exec = Synthetic::new(10_000.0);
        exec.generator_limit = 150.0;
        let out = run(&cfg(), &mut exec);
        assert_eq!(out.bottleneck, Some(FailureClass::GeneratorSaturation));
        assert_eq!(out.stop_reason, FindLimitStopReason::Converged);
        let lo = out.max_sustainable_rps.unwrap();
        assert!((143..=150).contains(&lo), "lo={lo}");
        let failing = out.probes.iter().find(|p| !p.verdict.passed).unwrap();
        assert!(failing.verdict.generator_failed && !failing.verdict.slo_failed);
    }

    #[test]
    fn policy_ceiling_clamps_every_probe_and_stops() {
        let mut exec = Synthetic::new(10_000.0);
        let mut config = cfg();
        config.policy_max_rps = Some(150);
        config.start_rate = 10;
        let out = run(&config, &mut exec);
        assert_eq!(out.stop_reason, FindLimitStopReason::PolicyCeiling);
        assert!(exec.requests.iter().all(|r| r.target_rps <= 150));
        assert_eq!(out.probes.last().unwrap().target_rps, 150);
        assert_eq!(out.max_sustainable_rps, Some(150));
        assert_eq!(out.rate_ceiling, 150);
        assert_eq!(out.bottleneck, None);

        // A start rate above the policy ceiling is clamped too.
        let mut exec = Synthetic::new(10_000.0);
        config.start_rate = 5_000;
        let out = run(&config, &mut exec);
        assert_eq!(exec.requests[0].target_rps, 150);
        assert_eq!(out.stop_reason, FindLimitStopReason::PolicyCeiling);
        assert_eq!(out.probes.len(), 1);
    }

    #[test]
    fn search_ceiling_stops_when_max_rate_passes() {
        let mut exec = Synthetic::new(10_000.0);
        let mut config = cfg();
        config.max_rate = 100;
        config.policy_max_rps = Some(500);
        let out = run(&config, &mut exec);
        assert_eq!(out.stop_reason, FindLimitStopReason::SearchCeiling);
        assert!(exec.requests.iter().all(|r| r.target_rps <= 100));
        assert_eq!(out.max_sustainable_rps, Some(100));
    }

    #[test]
    fn policy_ceiling_clamps_bisection_and_failing_probes() {
        let mut exec = Synthetic::new(100.0);
        let mut config = cfg();
        config.policy_max_rps = Some(130);
        let out = run(&config, &mut exec);
        assert!(exec.requests.iter().all(|r| r.target_rps <= 130));
        assert_eq!(out.stop_reason, FindLimitStopReason::Converged);
    }

    #[test]
    fn max_probes_caps_probe_count() {
        let mut exec = Synthetic::new(200.0);
        let mut config = cfg();
        config.max_probes = 4;
        let out = run(&config, &mut exec);
        assert_eq!(out.stop_reason, FindLimitStopReason::MaxProbes);
        assert_eq!(out.probes.len(), 4);
        assert_eq!(exec.requests.len(), 4);
        assert_eq!(out.max_sustainable_rps, Some(80));
        assert_eq!(out.bottleneck, None);
    }

    #[test]
    fn max_duration_never_starts_a_probe_that_would_overrun() {
        let mut exec = Synthetic::new(200.0);
        let mut config = cfg();
        // Each probe costs 5 s + 0.2 s actual overhead (+1 s cooldown); budget 20 s.
        config.max_total_duration = Duration::from_secs(20);
        let out = run(&config, &mut exec);
        assert_eq!(out.stop_reason, FindLimitStopReason::MaxDuration);
        assert!(exec.now <= Duration::from_secs(20), "now={:?}", exec.now);
        // 5.2 + (1 + 5.2) × 2 = 17.6; a 4th would need 17.6 + 1 + 5.5 > 20.
        // (Estimate uses the 0.5 s configured overhead floor.)
        assert_eq!(out.probes.len(), 3);
        for r in &exec.requests {
            assert!(r.deadline <= Duration::from_secs(20));
        }

        // The operator max_duration narrows a larger --max-total-duration.
        let mut exec = Synthetic::new(200.0);
        config.max_total_duration = Duration::from_secs(3_600);
        config.policy_max_duration = Some(Duration::from_secs(11));
        let out = run(&config, &mut exec);
        assert_eq!(out.stop_reason, FindLimitStopReason::MaxDuration);
        assert!(exec.now <= Duration::from_secs(11));
        assert_eq!(out.probes.len(), 1);
    }

    #[test]
    fn observed_overrun_grows_the_budget_estimate() {
        let mut exec = Synthetic::new(200.0);
        exec.overhead = Duration::from_secs(3);
        let mut config = cfg();
        config.max_total_duration = Duration::from_secs(25);
        let out = run(&config, &mut exec);
        // Probe 1: 8 s. Then estimate = 5 + 3 = 8 (+1 cooldown): 8 + 9 = 17, 17 + 9 = 26 > 25.
        assert_eq!(out.probes.len(), 2);
        assert!(exec.now <= Duration::from_secs(25));
        assert_eq!(out.stop_reason, FindLimitStopReason::MaxDuration);
    }

    #[test]
    fn probe_overrunning_budget_is_truncated_and_excluded() {
        let mut exec = Synthetic::new(200.0);
        exec.overhead = Duration::from_secs(4);
        let mut config = cfg();
        config.max_total_duration = Duration::from_secs(8);
        config.probe_overhead = Duration::from_millis(500);
        let out = run(&config, &mut exec);
        assert_eq!(out.stop_reason, FindLimitStopReason::MaxDuration);
        assert_eq!(out.probes.len(), 1);
        assert!(out.probes[0].truncated);
        assert!(!out.probes[0].verdict.passed);
        assert_eq!(out.max_sustainable_rps, None);
    }

    #[test]
    fn aborted_probe_or_cooldown_stops_with_aborted() {
        let mut exec = Synthetic::new(200.0);
        exec.abort_at_call = Some(2);
        let out = run(&cfg(), &mut exec);
        assert_eq!(out.stop_reason, FindLimitStopReason::Aborted);
        assert_eq!(out.probes.len(), 3);
        assert_eq!(out.max_sustainable_rps, Some(20));

        let mut exec = Synthetic::new(200.0);
        exec.interrupt_cooldown = true;
        let out = run(&cfg(), &mut exec);
        assert_eq!(out.stop_reason, FindLimitStopReason::Aborted);
        assert_eq!(out.probes.len(), 1);
    }

    #[test]
    fn executor_error_is_propagated_with_partial_probes() {
        let mut exec = Synthetic::new(200.0);
        exec.fail_at_call = Some(1);
        let err = tokio::runtime::Builder::new_current_thread()
            .build()
            .unwrap()
            .block_on(run_find_limit(&cfg(), &mut exec))
            .unwrap_err();
        match err {
            FindLimitError::Probe { error, probes } => {
                assert_eq!(error, "synthetic runner failure");
                assert_eq!(probes.len(), 1);
            }
            other => panic!("unexpected {other}"),
        }
    }

    #[test]
    fn invalid_configs_are_rejected_before_any_probe() {
        let bad = [
            FindLimitConfig {
                start_rate: 0,
                ..cfg()
            },
            FindLimitConfig {
                start_rate: 20,
                max_rate: 10,
                ..cfg()
            },
            FindLimitConfig {
                precision: 0.0,
                ..cfg()
            },
            FindLimitConfig {
                precision: 1.5,
                ..cfg()
            },
            FindLimitConfig {
                max_probes: 0,
                ..cfg()
            },
            FindLimitConfig {
                policy_max_rps: Some(0),
                ..cfg()
            },
            FindLimitConfig {
                step_duration: Duration::ZERO,
                ..cfg()
            },
            FindLimitConfig {
                max_total_duration: Duration::from_secs(5),
                ..cfg()
            },
        ];
        for config in bad {
            let mut exec = Synthetic::new(200.0);
            let err = tokio::runtime::Builder::new_current_thread()
                .build()
                .unwrap()
                .block_on(run_find_limit(&config, &mut exec))
                .unwrap_err();
            assert!(matches!(err, FindLimitError::Config(_)), "{config:?}");
            assert!(exec.requests.is_empty());
        }
    }

    #[test]
    fn evaluate_probe_applies_adr_generator_gate() {
        let gate = GeneratorHealthGate::default();
        let ok = ProbeObservation {
            scheduled_iterations: 1_000,
            dropped_iterations: 10,
            dispatch_lag_p99_ms: 50.0,
            thresholds_passed: true,
            ..ProbeObservation::default()
        };
        assert!(
            evaluate_probe(&ok, &gate).passed,
            "exactly 1% / 50 ms passes"
        );

        let dropped = ProbeObservation {
            dropped_iterations: 11,
            ..ok.clone()
        };
        let v = evaluate_probe(&dropped, &gate);
        assert!(!v.passed && v.generator_failed && !v.slo_failed);

        let lag = ProbeObservation {
            dispatch_lag_p99_ms: 50.1,
            ..ok.clone()
        };
        assert!(evaluate_probe(&lag, &gate).generator_failed);

        let slo = ProbeObservation {
            thresholds_passed: false,
            threshold_failures: vec!["error_rate < 1%".into()],
            ..ok.clone()
        };
        let v = evaluate_probe(&slo, &gate);
        assert!(!v.passed && v.slo_failed && !v.generator_failed);
        assert!(v.reasons[0].contains("error_rate < 1%"));
    }

    #[test]
    fn probe_spec_replaces_phases_with_warmup_and_measured_step() {
        let base: Spec = crate::config::validate_str_with_env(
            "version: \"1\"\nkind: \"http\"\ntarget: \"http://127.0.0.1:1\"\nphases:\n  - name: \"p\"\n    executor: \"constant-vus\"\n    vus: 1\n    duration: \"1s\"\nthresholds:\n  - \"error_rate < 1%\"\nscenarios:\n  - name: \"s\"\n    steps:\n      - get: \"/\"\n",
            &crate::config::ProcessEnv,
            crate::config::EnvOptions {
                allow_unresolved_env: false,
            },
        )
        .unwrap()
        .spec
        .unwrap();
        let spec = probe_spec(
            &base,
            123,
            Duration::from_millis(1_500),
            Duration::from_secs(3),
        );
        assert_eq!(spec.phases.len(), 2);
        assert!(!spec.phases[0].record_metrics);
        assert_eq!(spec.phases[0].duration, "1500ms");
        assert!(spec.phases[1].record_metrics);
        assert_eq!(spec.phases[1].duration, "3000ms");
        for p in &spec.phases {
            assert_eq!(p.executor, ExecutorKind::ConstantArrivalRate);
            assert_eq!(p.rate, Some(123));
        }
        assert_eq!(spec.thresholds, base.thresholds);
        let no_warmup = probe_spec(&base, 7, Duration::ZERO, Duration::from_secs(1));
        assert_eq!(no_warmup.phases.len(), 1);
    }

    #[test]
    fn zero_measured_load_and_low_achieved_rate_fail_without_promoting_lo() {
        struct FixedObsExecutor {
            obs: ProbeObservation,
        }
        impl ProbeExecutor for FixedObsExecutor {
            type Error = std::convert::Infallible;
            async fn run_probe(
                &mut self,
                _request: &ProbeRequest,
            ) -> Result<ProbeObservation, Self::Error> {
                Ok(self.obs.clone())
            }
            async fn cooldown(&mut self, _pause: Duration) -> bool {
                true
            }
            fn elapsed(&self) -> Duration {
                Duration::from_secs(1)
            }
        }

        let config = FindLimitConfig {
            start_rate: 100,
            max_rate: 1_000,
            step_duration: Duration::from_secs(2),
            warmup: Duration::ZERO,
            cooldown: Duration::from_secs(1),
            ..cfg()
        };
        let rt = tokio::runtime::Builder::new_current_thread()
            .build()
            .unwrap();

        // Case 1: Zero measured non-warmup requests (e.g. max_in_flight: 0 or 100% shed)
        // must fail even if thresholds_passed == true and completed_iterations > 0.
        let mut zero_exec = FixedObsExecutor {
            obs: ProbeObservation {
                achieved_rps: 0.0,
                measured_requests: 0,
                scheduled_iterations: 200,
                thresholds_passed: true,
                ..ProbeObservation::default()
            },
        };
        let out_zero = rt
            .block_on(run_find_limit(&config, &mut zero_exec))
            .unwrap();
        assert_eq!(out_zero.max_sustainable_rps, None);
        assert_eq!(out_zero.stop_reason, FindLimitStopReason::FailedAtStart);
        assert_eq!(out_zero.bottleneck, Some(FailureClass::GeneratorSaturation));
        assert!(!out_zero.probes[0].verdict.passed);

        // Case 2: Low achieved-to-requested ratio (< MIN_ACHIEVED_RATE_RATIO) fails.
        let mut low_ratio_exec = FixedObsExecutor {
            obs: ProbeObservation {
                achieved_rps: 20.0,
                measured_requests: 40,
                scheduled_iterations: 200,
                thresholds_passed: true,
                ..ProbeObservation::default()
            },
        };
        let out_low = rt
            .block_on(run_find_limit(&config, &mut low_ratio_exec))
            .unwrap();
        assert_eq!(out_low.max_sustainable_rps, None);
        assert_eq!(out_low.stop_reason, FindLimitStopReason::FailedAtStart);
        assert_eq!(out_low.bottleneck, Some(FailureClass::GeneratorSaturation));
        assert!(!out_low.probes[0].verdict.passed);

        // Case 3: Genuine SLO failure with low achieved rate still classifies as TargetSlo.
        let mut slo_exec = FixedObsExecutor {
            obs: ProbeObservation {
                achieved_rps: 20.0,
                measured_requests: 40,
                scheduled_iterations: 200,
                thresholds_passed: false,
                threshold_failures: vec!["p99 < 100ms".into()],
                ..ProbeObservation::default()
            },
        };
        let out_slo = rt.block_on(run_find_limit(&config, &mut slo_exec)).unwrap();
        assert_eq!(out_slo.max_sustainable_rps, None);
        assert_eq!(out_slo.bottleneck, Some(FailureClass::TargetSlo));
    }

    #[test]
    fn observation_from_details_excludes_shed_iterations_from_measured_load() {
        let mut detailed = DetailedRunSummary {
            summary: crate::engine::RunSummary {
                http_reqs_total: 0,
                completed_iterations: 500,
                policy_throttled_total: 500,
                ..Default::default()
            },
            service_latency: crate::engine::LatencyStatsMs::default(),
            co_latency: crate::engine::LatencyStatsMs::default(),
            scenario_stats: std::collections::BTreeMap::new(),
            thresholds_passed: true,
            threshold_outcomes: Vec::new(),
        };
        let obs_zero =
            observation_from_details(&detailed, Duration::from_secs(5), Duration::from_secs(5));
        assert_eq!(obs_zero.measured_requests, 0);
        assert_eq!(obs_zero.achieved_rps, 0.0);

        detailed.summary.http_reqs_total = 100;
        detailed.summary.completed_iterations = 500;
        detailed.summary.policy_throttled_total = 400;
        let obs_partial =
            observation_from_details(&detailed, Duration::from_secs(5), Duration::from_secs(5));
        assert_eq!(obs_partial.measured_requests, 100);
        assert!((obs_partial.achieved_rps - 20.0).abs() < 1e-9);
    }
}

//! Types, constants, configuration, and executor trait for `loadbench find-limit`.

use std::future::Future;
use std::time::Duration;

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

/// Errors from [`super::run_find_limit`].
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

/// Runs individual probes for the controller. Implemented by [`super::RunnerProbeExecutor`] for
/// real targets and by synthetic latency models in tests.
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

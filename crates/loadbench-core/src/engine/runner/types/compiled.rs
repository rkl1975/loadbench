//! Think-time distributions, compiled scenario types, weighted selection, and circuit-breaker tracking.

use std::collections::{HashMap, VecDeque};
use std::f64::consts::PI;
use std::sync::Mutex;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{Duration, Instant};

use rand::{Rng, RngExt};

use crate::config::{AbortOnConfig, ConfigError, ExtractFailurePolicy, parse_duration};
use crate::engine::lifecycle::CompiledStep;
use crate::engine::retry::RetryPolicy;

use super::super::hooks::CompiledStepHooks;
use super::error::{DEFAULT_ABORT_ON_MIN_SAMPLES, RunnerError};

/// Parsed `think_time` distribution supported on scenario steps.
#[derive(Debug, Clone, Copy, PartialEq)]
pub enum ThinkTime {
    Fixed(Duration),
    Uniform { min: Duration, max: Duration },
    Normal { mean: Duration, stddev: Duration },
    Exponential { mean: Duration },
}

impl ThinkTime {
    /// Parse a `think_time` string (`100ms`, `uniform(100ms, 500ms)`, `normal(200ms, 50ms)`,
    /// `exponential(200ms)` / `exp(200ms)`).
    pub fn parse(raw: &str, instance_path: &str) -> Result<Self, ConfigError> {
        let trimmed = raw.trim();
        if let Some(inner) = strip_fn(trimmed, "uniform") {
            let (a, b) = split_two_args(inner, "uniform", instance_path)?;
            let min = parse_duration(a, instance_path)?;
            let max = parse_duration(b, instance_path)?;
            if min > max {
                return Err(ConfigError::SemanticValidation {
                    instance_path: instance_path.to_string(),
                    message: format!("uniform think_time min ({a}) exceeds max ({b})"),
                });
            }
            return Ok(Self::Uniform { min, max });
        }
        if let Some(inner) = strip_fn(trimmed, "normal") {
            let (a, b) = split_two_args(inner, "normal", instance_path)?;
            let mean = parse_duration(a, instance_path)?;
            let stddev = parse_duration(b, instance_path)?;
            return Ok(Self::Normal { mean, stddev });
        }
        if let Some(inner) = strip_fn(trimmed, "exponential").or_else(|| strip_fn(trimmed, "exp")) {
            let mean = parse_duration(inner.trim(), instance_path)?;
            return Ok(Self::Exponential { mean });
        }

        let fixed = parse_duration(trimmed, instance_path)?;
        Ok(Self::Fixed(fixed))
    }

    /// Sample a non-negative sleep [`Duration`] from this distribution.
    #[must_use]
    pub fn sample<R: Rng + ?Sized>(&self, rng: &mut R) -> Duration {
        match *self {
            Self::Fixed(d) => d,
            Self::Uniform { min, max } => {
                if min >= max {
                    return min;
                }
                let lo = min.as_secs_f64();
                let hi = max.as_secs_f64();
                Duration::from_secs_f64(rng.random_range(lo..=hi))
            }
            Self::Normal { mean, stddev } => {
                if stddev.is_zero() {
                    return mean;
                }
                let u1 = rng.random::<f64>().max(f64::MIN_POSITIVE);
                let u2 = rng.random::<f64>();
                let z = (-2.0 * u1.ln()).sqrt() * (2.0 * PI * u2).cos();
                let secs = (mean.as_secs_f64() + stddev.as_secs_f64() * z).max(0.0);
                Duration::from_secs_f64(secs)
            }
            Self::Exponential { mean } => {
                if mean.is_zero() {
                    return Duration::ZERO;
                }
                let u = rng.random::<f64>().max(f64::MIN_POSITIVE);
                let secs = (-mean.as_secs_f64() * u.ln()).max(0.0);
                Duration::from_secs_f64(secs)
            }
        }
    }
}

fn strip_fn<'a>(raw: &'a str, name: &str) -> Option<&'a str> {
    let rest = raw.strip_prefix(name)?;
    let rest = rest.trim_start();
    rest.strip_prefix('(')?.strip_suffix(')')
}

fn split_two_args<'a>(
    inner: &'a str,
    fn_name: &str,
    instance_path: &str,
) -> Result<(&'a str, &'a str), ConfigError> {
    let Some((a, b)) = inner.split_once(',') else {
        return Err(ConfigError::SemanticValidation {
            instance_path: instance_path.to_string(),
            message: format!("{fn_name}(...) requires two comma-separated duration arguments"),
        });
    };
    if b.contains(',') {
        return Err(ConfigError::SemanticValidation {
            instance_path: instance_path.to_string(),
            message: format!("{fn_name}(...) accepts at most two arguments"),
        });
    }
    Ok((a.trim(), b.trim()))
}

#[derive(Debug, Clone)]
pub(in crate::engine::runner) struct CompiledScenarioStep {
    pub(in crate::engine::runner) compiled: CompiledStep,
    pub(in crate::engine::runner) think_time: Option<ThinkTime>,
    pub(in crate::engine::runner) hooks: CompiledStepHooks,
}

#[derive(Debug, Clone)]
pub(in crate::engine::runner) struct CompiledScenario {
    pub(in crate::engine::runner) name: String,
    pub(in crate::engine::runner) weight: u64,
    pub(in crate::engine::runner) on_extract_failure: ExtractFailurePolicy,
    pub(in crate::engine::runner) retry_policy: Option<RetryPolicy>,
    pub(in crate::engine::runner) steps: Vec<CompiledScenarioStep>,
    #[cfg_attr(
        not(any(feature = "scripting", feature = "wasm-hooks")),
        allow(dead_code)
    )]
    pub(in crate::engine::runner) step_index_by_name: HashMap<String, usize>,
}

/// Cumulative-weight selector for `scenarios[].weight`.
#[derive(Debug, Clone)]
pub(in crate::engine::runner) struct WeightedSelector {
    cumulative: Vec<u64>,
    total: u64,
}

impl WeightedSelector {
    pub(in crate::engine::runner) fn from_scenarios(
        scenarios: &[CompiledScenario],
    ) -> Result<Self, RunnerError> {
        if scenarios.is_empty() {
            return Err(RunnerError::EmptyScenarios);
        }
        let mut cumulative = Vec::with_capacity(scenarios.len());
        let mut total = 0u64;
        for sc in scenarios {
            total = total.saturating_add(sc.weight);
            cumulative.push(total);
        }
        if total == 0 {
            // Fallback to equal weights if all explicit weights were 0.
            cumulative.clear();
            for i in 0..scenarios.len() {
                cumulative.push((i as u64) + 1);
            }
            total = scenarios.len() as u64;
        }
        Ok(Self { cumulative, total })
    }

    pub(in crate::engine::runner) fn select<R: Rng + ?Sized>(&self, rng: &mut R) -> usize {
        let r = rng.random_range(0..self.total);
        self.cumulative.partition_point(|&c| c <= r)
    }
}

/// Sliding-window `safety.abort_on` circuit breaker.
#[derive(Debug)]
pub(in crate::engine::runner) struct AbortOnTracker {
    pub(in crate::engine::runner) error_rate: f64,
    window: Duration,
    min_samples: u64,
    samples: Mutex<VecDeque<(Instant, bool)>>,
    tripped: AtomicBool,
}

impl AbortOnTracker {
    pub(in crate::engine::runner) fn new(cfg: &AbortOnConfig) -> Result<Self, ConfigError> {
        let window = parse_duration(&cfg.window, "/safety/abort_on/window")?;
        let min_samples = cfg.min_samples.unwrap_or(DEFAULT_ABORT_ON_MIN_SAMPLES);
        Ok(Self {
            error_rate: cfg.error_rate,
            window,
            min_samples,
            samples: Mutex::new(VecDeque::new()),
            tripped: AtomicBool::new(false),
        })
    }

    /// Record an outcome (`true` = failure) and return `true` if `abort_on` just tripped.
    pub(in crate::engine::runner) fn record(&self, is_failure: bool) -> bool {
        if self.tripped.load(Ordering::Relaxed) {
            return false;
        }
        let now = Instant::now();
        let mut guard = self.samples.lock().unwrap_or_else(|p| p.into_inner());
        guard.push_back((now, is_failure));
        while let Some(&(ts, _)) = guard.front() {
            if now.saturating_duration_since(ts) > self.window {
                guard.pop_front();
            } else {
                break;
            }
        }
        let count = guard.len() as u64;
        if count >= self.min_samples && count > 0 {
            let failures = guard.iter().filter(|&&(_, f)| f).count() as f64;
            let rate = failures / (count as f64);
            if rate > self.error_rate {
                return !self.tripped.swap(true, Ordering::SeqCst);
            }
        }
        false
    }

    pub(in crate::engine::runner) fn is_tripped(&self) -> bool {
        self.tripped.load(Ordering::SeqCst)
    }

    /// Current sliding-window failure rate (`0.0` while below `min_samples`).
    pub(in crate::engine::runner) fn current_rate(&self) -> f64 {
        let now = Instant::now();
        let guard = self.samples.lock().unwrap_or_else(|p| p.into_inner());
        let (count, failures) = guard
            .iter()
            .filter(|(ts, _)| now.saturating_duration_since(*ts) <= self.window)
            .fold((0u64, 0u64), |(n, f), (_, failed)| {
                (n + 1, f + u64::from(*failed))
            });
        if count == 0 || count < self.min_samples {
            0.0
        } else {
            failures as f64 / count as f64
        }
    }
}

//! Sliding-window circuit-breaker evaluator for `safety.abort_on`.

use std::collections::VecDeque;
use std::time::{Duration, Instant};

use crate::config::{AbortOnConfig, parse_duration};

/// Default `min_samples` for `abort_on` when omitted in `loadbench.yaml`.
pub const DEFAULT_ABORT_ON_MIN_SAMPLES: u64 = 20;

/// Decision returned by [`AbortOnEvaluator`].
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct AbortOnDecision {
    pub tripped: bool,
    pub sample_count: u64,
    pub error_count: u64,
    pub error_rate: f64,
}

/// Sliding-window circuit-breaker evaluator for `safety.abort_on`.
///
/// Does not trip when fewer than `min_samples` (default `20`) are present in the
/// active `window`, and trips with exit code `2` once `sample_count >= min_samples`
/// and `error_rate > threshold`.
#[derive(Debug, Clone)]
pub struct AbortOnEvaluator {
    error_rate_threshold: f64,
    window: Duration,
    min_samples: u64,
    samples: VecDeque<(Instant, bool)>,
    error_count: u64,
    tripped: bool,
}

impl AbortOnEvaluator {
    /// Create a new [`AbortOnEvaluator`] with explicit parameters.
    #[must_use]
    pub fn new(error_rate_threshold: f64, window: Duration, min_samples: u64) -> Self {
        Self {
            error_rate_threshold,
            window,
            min_samples,
            samples: VecDeque::new(),
            error_count: 0,
            tripped: false,
        }
    }

    /// Construct from [`AbortOnConfig`], defaulting `min_samples` to `20`.
    pub fn from_config(cfg: &AbortOnConfig) -> Result<Self, crate::config::ConfigError> {
        let window = parse_duration(&cfg.window, "/safety/abort_on/window")?;
        let min_samples = cfg.min_samples.unwrap_or(DEFAULT_ABORT_ON_MIN_SAMPLES);
        Ok(Self::new(cfg.error_rate, window, min_samples))
    }

    /// Record a final request outcome at `now` and evaluate the sliding window.
    pub fn record(&mut self, now: Instant, is_error: bool) -> AbortOnDecision {
        self.samples.push_back((now, is_error));
        if is_error {
            self.error_count = self.error_count.saturating_add(1);
        }
        self.evaluate(now)
    }

    /// Record an unordered batch of final request outcomes at `now` and evaluate once after
    /// the complete batch is present.
    pub fn record_batch(
        &mut self,
        now: Instant,
        error_count: u64,
        success_count: u64,
    ) -> AbortOnDecision {
        for _ in 0..error_count {
            self.samples.push_back((now, true));
        }
        self.error_count = self.error_count.saturating_add(error_count);
        for _ in 0..success_count {
            self.samples.push_back((now, false));
        }
        self.evaluate(now)
    }

    /// Prune expired samples relative to `now` and evaluate whether `abort_on` has tripped.
    pub fn evaluate(&mut self, now: Instant) -> AbortOnDecision {
        while let Some(&(ts, is_err)) = self.samples.front() {
            if now.saturating_duration_since(ts) > self.window {
                self.samples.pop_front();
                if is_err {
                    self.error_count = self.error_count.saturating_sub(1);
                }
            } else {
                break;
            }
        }

        let sample_count = self.samples.len() as u64;
        let error_rate = if sample_count == 0 {
            0.0
        } else {
            (self.error_count as f64) / (sample_count as f64)
        };

        if sample_count >= self.min_samples && error_rate > self.error_rate_threshold {
            self.tripped = true;
        }

        AbortOnDecision {
            tripped: self.tripped,
            sample_count,
            error_count: self.error_count,
            error_rate,
        }
    }

    /// Whether the circuit breaker has tripped.
    #[must_use]
    pub const fn is_tripped(&self) -> bool {
        self.tripped
    }
}

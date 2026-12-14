//! Analytical arrival schedules, workload phase schedules, and pacer runtime configuration.

use std::time::Duration;

/// Arrival rate threshold (iterations/sec) above which the open-loop pacer shards into
/// staggered tasks to avoid Tokio's ~1 ms timer-wheel coalescing.
pub const SHARD_THRESHOLD_RPS: f64 = 5_000.0;

/// Default number of staggered pacer shards used when peak rate >= [`SHARD_THRESHOLD_RPS`].
pub const DEFAULT_SHARD_COUNT: usize = 8;

/// Analytical arrival schedule for open-loop executors.
#[derive(Debug, Clone, Copy, PartialEq)]
pub enum ArrivalSchedule {
    /// Fixed arrival rate (`rate` iterations/sec) over `duration`.
    Constant { rate: f64, duration: Duration },
    /// Linearly interpolated arrival rate from `start_rate` to `end_rate` over `duration`.
    Ramping {
        start_rate: f64,
        end_rate: f64,
        duration: Duration,
    },
}

impl ArrivalSchedule {
    /// Peak arrival rate (iterations/sec) across the schedule.
    #[must_use]
    pub fn peak_rate(&self) -> f64 {
        match *self {
            Self::Constant { rate, .. } => rate.max(0.0),
            Self::Ramping {
                start_rate,
                end_rate,
                ..
            } => start_rate.max(end_rate).max(0.0),
        }
    }

    /// Total configured phase duration.
    #[must_use]
    pub fn duration(&self) -> Duration {
        match *self {
            Self::Constant { duration, .. } | Self::Ramping { duration, .. } => duration,
        }
    }

    /// Recommended shard count for this schedule.
    ///
    /// Uses [`DEFAULT_SHARD_COUNT`] when `peak_rate() >= SHARD_THRESHOLD_RPS`, otherwise `1`.
    #[must_use]
    pub fn recommended_shards(&self) -> usize {
        if self.peak_rate() >= SHARD_THRESHOLD_RPS {
            DEFAULT_SHARD_COUNT
        } else {
            1
        }
    }

    /// Computes the exact analytical arrival offset `t_k` from phase start for iteration `k`
    /// (`0`-indexed), returning `None` once `t_k >= duration` or no further arrivals exist.
    ///
    /// For `Ramping`, integrates `r(t) = r0 + a * t` where `a = (r1 - r0) / T`, solving
    /// `r0 * t + 0.5 * a * t^2 = k` via the cancellation-free quadratic form:
    /// `t_k = (2 * k) / (r0 + sqrt(r0^2 + 2 * a * k))`.
    #[must_use]
    pub fn arrival_offset(&self, k: u64) -> Option<Duration> {
        self.arrival_offset_f(k as f64)
    }

    /// Continuous-index variant of [`Self::arrival_offset`]: schedule offset at which the
    /// cumulative arrival count reaches `kf` (`kf >= 0`).
    pub(super) fn arrival_offset_f(&self, kf: f64) -> Option<Duration> {
        let dur_secs = self.duration().as_secs_f64();
        if dur_secs <= 0.0 || !dur_secs.is_finite() {
            return None;
        }

        let t_secs = match *self {
            Self::Constant { rate, .. } => {
                if rate <= 0.0 || !rate.is_finite() {
                    return None;
                }
                kf / rate
            }
            Self::Ramping {
                start_rate,
                end_rate,
                ..
            } => {
                let r0 = start_rate.max(0.0);
                let r1 = end_rate.max(0.0);
                if !r0.is_finite() || !r1.is_finite() || (r0 == 0.0 && r1 == 0.0) {
                    return None;
                }
                if kf <= 0.0 {
                    return Some(Duration::ZERO);
                }
                let total_arrivals = 0.5 * (r0 + r1) * dur_secs;
                if kf >= total_arrivals {
                    return None;
                }
                let a = (r1 - r0) / dur_secs;
                let disc = r0 * r0 + 2.0 * a * kf;
                if disc < 0.0 {
                    return None;
                }
                let denom = r0 + disc.sqrt();
                if denom <= 0.0 {
                    return None;
                }
                (2.0 * kf) / denom
            }
        };

        if t_secs.is_nan() || t_secs >= dur_secs {
            return None;
        }
        Some(Duration::from_secs_f64(t_secs.max(0.0)))
    }

    /// Cumulative (continuous) number of arrivals the schedule produces by offset `s_secs`.
    pub(super) fn cumulative_arrivals(&self, s_secs: f64) -> f64 {
        let dur_secs = self.duration().as_secs_f64();
        if dur_secs <= 0.0 || !dur_secs.is_finite() || !s_secs.is_finite() {
            return 0.0;
        }
        let s = s_secs.clamp(0.0, dur_secs);
        match *self {
            Self::Constant { rate, .. } => {
                if rate.is_finite() && rate > 0.0 {
                    rate * s
                } else {
                    0.0
                }
            }
            Self::Ramping {
                start_rate,
                end_rate,
                ..
            } => {
                let r0 = start_rate.max(0.0);
                let r1 = end_rate.max(0.0);
                if !r0.is_finite() || !r1.is_finite() {
                    return 0.0;
                }
                let a = (r1 - r0) / dur_secs;
                r0 * s + 0.5 * a * s * s
            }
        }
    }
}

/// Workload phase schedule covering all four v1 executors.
#[derive(Debug, Clone, Copy, PartialEq)]
pub enum PhaseSchedule {
    /// Open-loop constant arrival rate with bounded VU slots.
    ConstantArrivalRate {
        rate: f64,
        duration: Duration,
        max_in_flight: usize,
    },
    /// Open-loop linear ramping arrival rate with bounded VU slots.
    RampingArrivalRate {
        start_rate: f64,
        end_rate: f64,
        duration: Duration,
        max_in_flight: usize,
    },
    /// Closed-loop fixed number of virtual users.
    ConstantVus { vus: usize, duration: Duration },
    /// Closed-loop linear ramping virtual users.
    RampingVus {
        start_vus: usize,
        end_vus: usize,
        duration: Duration,
    },
}

impl PhaseSchedule {
    /// Total phase duration.
    #[must_use]
    pub fn duration(&self) -> Duration {
        match *self {
            Self::ConstantArrivalRate { duration, .. }
            | Self::RampingArrivalRate { duration, .. }
            | Self::ConstantVus { duration, .. }
            | Self::RampingVus { duration, .. } => duration,
        }
    }

    /// Returns `true` for open-loop arrival-rate executors.
    #[must_use]
    pub fn is_open_loop(&self) -> bool {
        matches!(
            self,
            Self::ConstantArrivalRate { .. } | Self::RampingArrivalRate { .. }
        )
    }
}

/// Configuration knobs for the pacer runtime.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PacerConfig {
    /// Optional override for shard count on open-loop phases (`None` uses
    /// [`ArrivalSchedule::recommended_shards`]).
    pub shard_override: Option<usize>,
    /// Yield frequency during tight batch catch-up loops to avoid starving other tasks.
    pub catchup_yield_every: usize,
}

impl Default for PacerConfig {
    fn default() -> Self {
        Self {
            shard_override: None,
            catchup_yield_every: 64,
        }
    }
}

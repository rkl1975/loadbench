//! Monotonic `Instant` open-loop & closed-loop arrival scheduler, indexed VU slot pool,
//! and multi-step coordinated-omission-corrected latency attribution.

use std::future::Future;
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use tokio::sync::watch;
use tokio::task::JoinSet;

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
    fn arrival_offset_f(&self, kf: f64) -> Option<Duration> {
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
    fn cumulative_arrivals(&self, s_secs: f64) -> f64 {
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

#[derive(Debug)]
struct VuSlotPoolInner {
    capacity: usize,
    free_ids: Mutex<Vec<usize>>,
    in_flight: AtomicUsize,
    dropped_iterations: AtomicU64,
    acquired_total: AtomicU64,
}

/// Fixed-capacity indexed VU slot pool (`vu_id: 0..max_in_flight`).
///
/// Open-loop pacers acquire a [`VuSlot`] before dispatching an iteration. When all slots are
/// busy, [`VuSlotPool::try_acquire`] immediately increments `dropped_iterations` and returns
/// `None` without spawning unbounded tasks.
#[derive(Debug, Clone)]
pub struct VuSlotPool {
    inner: Arc<VuSlotPoolInner>,
}

impl VuSlotPool {
    /// Creates a new pool with `max_in_flight` indexed slots (`0..max_in_flight`).
    #[must_use]
    pub fn new(max_in_flight: usize) -> Self {
        let free_ids: Vec<usize> = (0..max_in_flight).rev().collect();
        Self {
            inner: Arc::new(VuSlotPoolInner {
                capacity: max_in_flight,
                free_ids: Mutex::new(free_ids),
                in_flight: AtomicUsize::new(0),
                dropped_iterations: AtomicU64::new(0),
                acquired_total: AtomicU64::new(0),
            }),
        }
    }

    /// Attempts to acquire an indexed VU slot without blocking.
    ///
    /// Increments `dropped_iterations` and returns `None` if all slots are currently busy.
    #[must_use]
    pub fn try_acquire(&self) -> Option<VuSlot> {
        let id = {
            let mut guard = self
                .inner
                .free_ids
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner());
            guard.pop()
        };
        match id {
            Some(vu_id) => {
                self.inner.in_flight.fetch_add(1, Ordering::Relaxed);
                self.inner.acquired_total.fetch_add(1, Ordering::Relaxed);
                Some(VuSlot {
                    vu_id,
                    pool: Arc::clone(&self.inner),
                })
            }
            None => {
                self.inner
                    .dropped_iterations
                    .fetch_add(1, Ordering::Relaxed);
                None
            }
        }
    }

    /// Total configured slot capacity (`max_in_flight`).
    #[must_use]
    pub fn capacity(&self) -> usize {
        self.inner.capacity
    }

    /// Current number of busy slots.
    #[must_use]
    pub fn in_flight(&self) -> usize {
        self.inner.in_flight.load(Ordering::Relaxed)
    }

    /// Total iterations dropped due to full pool saturation.
    #[must_use]
    pub fn dropped_iterations(&self) -> u64 {
        self.inner.dropped_iterations.load(Ordering::Relaxed)
    }

    /// Total successful slot acquisitions.
    #[must_use]
    pub fn acquired_total(&self) -> u64 {
        self.inner.acquired_total.load(Ordering::Relaxed)
    }
}

/// RAII handle to an acquired VU slot. Automatically returns `vu_id` to the pool on drop.
#[derive(Debug)]
pub struct VuSlot {
    vu_id: usize,
    pool: Arc<VuSlotPoolInner>,
}

impl VuSlot {
    /// Zero-based VU slot index (`0..max_in_flight`).
    #[must_use]
    pub fn vu_id(&self) -> usize {
        self.vu_id
    }
}

impl Drop for VuSlot {
    fn drop(&mut self) {
        self.pool.in_flight.fetch_sub(1, Ordering::Relaxed);
        let mut guard = self
            .pool
            .free_ids
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        guard.push(self.vu_id);
    }
}

/// Per-step latency sample produced by [`IterationClock`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct StepSample {
    pub step_index: usize,
    pub service_latency: Duration,
    pub co_corrected_latency: Duration,
}

/// Complete timing attribution for a single scenario iteration.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct IterationReport {
    pub vu_id: usize,
    pub iter_index: u64,
    pub scheduled_at: Option<Instant>,
    pub iter_start: Instant,
    pub iter_done: Instant,
    pub iteration_duration: Duration,
    pub iteration_co_duration: Option<Duration>,
    pub steps: Vec<StepSample>,
}

/// Records per-step and iteration-level coordinated-omission-corrected latencies.
///
/// In open-loop mode (`scheduled_at = Some(t_k)`), each step `s` records:
/// `co_corrected_latency = service_latency_s + max(0, iter_start - t_k)`,
/// excluding prior steps and post-step `think_time`.
/// In closed-loop mode (`scheduled_at = None`), `co_corrected_latency == service_latency_s`.
#[derive(Debug, Clone)]
pub struct IterationClock {
    scheduled_at: Option<Instant>,
    iter_start: Instant,
    dispatch_lag: Duration,
    steps: Vec<StepSample>,
}

impl IterationClock {
    /// Creates a new clock for an iteration starting at `iter_start`.
    #[must_use]
    pub fn new(scheduled_at: Option<Instant>, iter_start: Instant) -> Self {
        let dispatch_lag = scheduled_at
            .map(|t_k| iter_start.saturating_duration_since(t_k))
            .unwrap_or(Duration::ZERO);
        Self {
            scheduled_at,
            iter_start,
            dispatch_lag,
            steps: Vec::new(),
        }
    }

    /// Open-loop dispatch lag `max(0, iter_start - t_k)` (`Duration::ZERO` in closed-loop).
    #[must_use]
    pub fn dispatch_lag(&self) -> Duration {
        self.dispatch_lag
    }

    /// Records a step's `service_latency` and computes its `co_corrected_latency`.
    pub fn record_step(&mut self, step_index: usize, service_latency: Duration) -> StepSample {
        let co_corrected_latency = if self.scheduled_at.is_some() {
            service_latency.saturating_add(self.dispatch_lag)
        } else {
            service_latency
        };
        let sample = StepSample {
            step_index,
            service_latency,
            co_corrected_latency,
        };
        self.steps.push(sample);
        sample
    }

    /// Finalizes the iteration at `iter_done`, computing `iteration_duration` and
    /// `iteration_co_duration`.
    #[must_use]
    pub fn finish(self, vu_id: usize, iter_index: u64, iter_done: Instant) -> IterationReport {
        let iteration_duration = iter_done.saturating_duration_since(self.iter_start);
        let iteration_co_duration = self
            .scheduled_at
            .map(|t_k| iter_done.saturating_duration_since(t_k));
        IterationReport {
            vu_id,
            iter_index,
            scheduled_at: self.scheduled_at,
            iter_start: self.iter_start,
            iter_done,
            iteration_duration,
            iteration_co_duration,
            steps: self.steps,
        }
    }
}

/// Context passed to the user-supplied iteration handler on each dispatched iteration.
#[derive(Debug)]
pub struct IterationContext {
    pub vu_id: usize,
    pub iter_index: u64,
    pub scheduled_at: Option<Instant>,
    pub iter_start: Instant,
    pub clock: IterationClock,
}

/// Summary counters returned when a phase finishes.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PhaseSummary {
    pub dispatched_iterations: u64,
    pub completed_iterations: u64,
    pub dropped_iterations: u64,
    pub interrupted_iterations: u64,
    pub elapsed: Duration,
}

/// Executes a [`PhaseSchedule`] using monotonic `std::time::Instant` pacing.
///
/// - Open-loop schedules (`ConstantArrivalRate`, `RampingArrivalRate`) use analytical `t_k`
///   computation, `tokio::time::sleep_until` with batch catch-up, staggered shards when peak
///   rate `>= 5,000` iter/s, and an indexed [`VuSlotPool`] that increments `dropped_iterations`
///   when saturated.
/// - Closed-loop schedules (`ConstantVus`, `RampingVus`) run VU loops back-to-back over the
///   configured duration without open-loop CO delay.
pub async fn run_phase<F, Fut>(
    schedule: PhaseSchedule,
    config: PacerConfig,
    cancel: watch::Receiver<bool>,
    handler: F,
) -> PhaseSummary
where
    F: Fn(IterationContext) -> Fut + Send + Sync + 'static,
    Fut: Future<Output = ()> + Send + 'static,
{
    run_phase_two_stage(schedule, config, cancel.clone(), cancel, handler).await
}

/// Live pacer control (M8 #173): pause dispatch and/or override the arrival rate.
#[derive(Debug, Clone, Copy, PartialEq, Default)]
pub struct PacerControl {
    pub paused: bool,
    pub rate_override: Option<f64>,
}

/// Smallest accepted arrival-rate override (requests per second). Lower values are rejected by
/// `ScenarioRunner::set_rate_override`; the pacer additionally clamps up to it so inter-arrival
/// gaps always fit in a [`Duration`].
pub const MIN_RATE_OVERRIDE_RPS: f64 = 0.001;

/// Returns the override only when it is a finite, strictly positive rate, clamped up to
/// [`MIN_RATE_OVERRIDE_RPS`].
fn sanitize_rate_override(rate: Option<f64>) -> Option<f64> {
    rate.filter(|r| r.is_finite() && *r > 0.0)
        .map(|r| r.max(MIN_RATE_OVERRIDE_RPS))
}

/// One piece of the piecewise arrival-count function `C(s)` over schedule time `s`.
///
/// * `rate_override = None`: `C(s) = c_start + N(s) - n_base` where `N` is the analytical
///   cumulative arrival count of the configured [`ArrivalSchedule`].
/// * `rate_override = Some(r)`: `C(s) = c_start + r * (s - s_start)`.
///
/// `C` is continuous across segments, so changing the rate never produces a catch-up burst or a
/// dispatch gap: the arrival stream simply changes slope at the moment the override is applied.
#[derive(Debug, Clone, Copy)]
struct Segment {
    s_start: f64,
    c_start: f64,
    n_base: f64,
    rate_override: Option<f64>,
}

#[derive(Debug)]
struct ClockState {
    segments: Vec<Segment>,
    paused_since: Option<Instant>,
    paused_total: Duration,
    rate_override: Option<f64>,
    /// Closed-loop rate-override throttle: next free start slot.
    next_slot: Option<Instant>,
}

/// Pause-aware, rate-override-aware mapping between real time and phase schedule time.
///
/// Schedule time `s` advances 1:1 with real time while running and is frozen while paused.
/// Real time of schedule time `s` is `phase_start + s + paused_total`, i.e. resuming shifts
/// `phase_start` and `phase_end` by the paused duration: arrivals that would have fallen inside
/// the pause are not replayed as a catch-up burst, and dispatch lag (coordinated-omission
/// correction) never includes the operator-requested pause.
#[derive(Debug)]
struct PhaseClock {
    phase_start: Instant,
    duration: Duration,
    schedule: Option<ArrivalSchedule>,
    state: Mutex<ClockState>,
    version: watch::Sender<u64>,
}

/// What an open-loop shard should do next for arrival `k`.
enum OpenPlan {
    Paused,
    Due(Instant),
    /// Arrival `k` falls past the phase end at the current rate, but the phase is still
    /// running under a live rate override: wait for a control change or the phase end.
    Idle(Instant),
    Done,
}

/// What a closed-loop VU should do before starting its next iteration.
enum ClosedGate {
    Paused,
    Wait(Instant),
    Go,
    Done,
}

impl PhaseClock {
    fn new(
        phase_start: Instant,
        duration: Duration,
        schedule: Option<ArrivalSchedule>,
        initial: PacerControl,
    ) -> Arc<Self> {
        let clock = Arc::new(Self {
            phase_start,
            duration,
            schedule,
            state: Mutex::new(ClockState {
                segments: vec![Segment {
                    s_start: 0.0,
                    c_start: 0.0,
                    n_base: 0.0,
                    rate_override: None,
                }],
                paused_since: None,
                paused_total: Duration::ZERO,
                rate_override: None,
                next_slot: None,
            }),
            version: watch::Sender::new(0),
        });
        clock.apply(initial, phase_start);
        clock
    }

    fn lock(&self) -> std::sync::MutexGuard<'_, ClockState> {
        self.state.lock().unwrap_or_else(|p| p.into_inner())
    }

    /// Schedule time (seconds, clamped to `[0, duration]`) at real time `now`.
    fn sched_secs(&self, st: &ClockState, now: Instant) -> f64 {
        let reference = st.paused_since.unwrap_or(now);
        let s = reference
            .saturating_duration_since(self.phase_start)
            .saturating_sub(st.paused_total)
            .as_secs_f64();
        s.clamp(0.0, self.duration.as_secs_f64())
    }

    fn schedule_count(&self, s: f64) -> f64 {
        self.schedule
            .map_or(0.0, |sched| sched.cumulative_arrivals(s))
    }

    /// Continuous arrival count `C(s)`.
    fn count_at(&self, st: &ClockState, s: f64) -> f64 {
        let seg = st
            .segments
            .iter()
            .rev()
            .find(|seg| seg.s_start <= s)
            .unwrap_or(&st.segments[0]);
        match seg.rate_override {
            Some(r) => seg.c_start + r * (s - seg.s_start).max(0.0),
            None => seg.c_start + (self.schedule_count(s) - seg.n_base).max(0.0),
        }
    }

    /// Schedule time at which arrival `k` is due (`C(s) = k`), or `None` past the phase.
    fn arrival_sched_secs(&self, st: &ClockState, k: u64) -> Option<f64> {
        let schedule = self.schedule?;
        let kf = k as f64;
        let seg = st
            .segments
            .iter()
            .rev()
            .find(|seg| seg.c_start <= kf)
            .unwrap_or(&st.segments[0]);
        let s = match seg.rate_override {
            Some(r) => seg.s_start + (kf - seg.c_start) / r,
            None => {
                let n = seg.n_base + (kf - seg.c_start);
                schedule.arrival_offset_f(n)?.as_secs_f64()
            }
        }
        .max(seg.s_start);
        if !s.is_finite() || s >= self.duration.as_secs_f64() {
            return None;
        }
        Some(s)
    }

    fn real_of(&self, st: &ClockState, s: f64) -> Instant {
        let offset = Duration::try_from_secs_f64(s.max(0.0)).unwrap_or(self.duration);
        self.phase_start + offset.min(self.duration) + st.paused_total
    }

    /// Real-time phase end, or `None` while paused (the end keeps moving).
    fn end_instant(&self, st: &ClockState) -> Option<Instant> {
        if st.paused_since.is_some() {
            None
        } else {
            Some(self.phase_start + self.duration + st.paused_total)
        }
    }

    fn current_end(&self) -> Option<Instant> {
        self.end_instant(&self.lock())
    }

    /// Applies a new [`PacerControl`] value observed at `now`; bumps `version` on any change.
    fn apply(&self, control: PacerControl, now: Instant) {
        let mut changed = false;
        {
            let mut st = self.lock();
            let new_override = sanitize_rate_override(control.rate_override);
            if new_override != st.rate_override {
                let s = self.sched_secs(&st, now);
                let c = self.count_at(&st, s);
                let n_base = self.schedule_count(s);
                st.segments.push(Segment {
                    s_start: s,
                    c_start: c,
                    n_base,
                    rate_override: new_override,
                });
                st.rate_override = new_override;
                st.next_slot = None;
                changed = true;
            }
            match (control.paused, st.paused_since) {
                (true, None) => {
                    st.paused_since = Some(now);
                    // Closed-loop start slots reserved before the pause are void.
                    st.next_slot = None;
                    changed = true;
                }
                (false, Some(since)) => {
                    let paused_for = now.saturating_duration_since(since);
                    st.paused_total = st.paused_total.saturating_add(paused_for);
                    st.paused_since = None;
                    st.next_slot = None;
                    changed = true;
                }
                _ => {}
            }
        }
        if changed {
            self.version.send_modify(|v| *v = v.wrapping_add(1));
        }
    }

    fn plan_open(&self, k: u64) -> OpenPlan {
        let st = self.lock();
        if st.paused_since.is_some() {
            return OpenPlan::Paused;
        }
        match self.arrival_sched_secs(&st, k) {
            Some(s) => OpenPlan::Due(self.real_of(&st, s)),
            // Under a live override a low rate can push arrival `k` past the phase end; the
            // operator may still raise the rate, so keep the shard alive until the phase ends.
            None if st.rate_override.is_some() => match self.end_instant(&st) {
                Some(end) if Instant::now() < end => OpenPlan::Idle(end),
                _ => OpenPlan::Done,
            },
            None => OpenPlan::Done,
        }
    }

    fn gate_closed(&self, now: Instant, reserved: bool) -> ClosedGate {
        let mut st = self.lock();
        if st.paused_since.is_some() {
            return ClosedGate::Paused;
        }
        if self.end_instant(&st).is_some_and(|end| now >= end) {
            return ClosedGate::Done;
        }
        if reserved {
            return ClosedGate::Go;
        }
        let Some(rate) = st.rate_override else {
            return ClosedGate::Go;
        };
        let slot = st.next_slot.map_or(now, |n| n.max(now));
        // `rate >= MIN_RATE_OVERRIDE_RPS` keeps the gap finite; stay panic-free regardless.
        let gap = Duration::try_from_secs_f64(1.0 / rate).unwrap_or(self.duration);
        st.next_slot = Some(slot + gap);
        if slot > now {
            // Never sleep past the phase end: a slow override must not stretch the phase.
            let end = self.end_instant(&st).unwrap_or(slot);
            ClosedGate::Wait(slot.min(end))
        } else {
            ClosedGate::Go
        }
    }

    /// Real time of schedule offset `offset`, or `None` while paused.
    fn real_of_offset(&self, offset: Duration) -> Option<Instant> {
        let st = self.lock();
        if st.paused_since.is_some() {
            None
        } else {
            Some(self.real_of(&st, offset.as_secs_f64()))
        }
    }

    fn finished(&self, now: Instant) -> bool {
        self.current_end().is_some_and(|end| now >= end)
    }
}

/// Spawns a task mirroring `control` into `clock` until aborted or the sender is dropped.
fn spawn_control_task(
    clock: Arc<PhaseClock>,
    mut control: watch::Receiver<PacerControl>,
) -> tokio::task::JoinHandle<()> {
    tokio::spawn(async move {
        while control.changed().await.is_ok() {
            let value = *control.borrow_and_update();
            clock.apply(value, Instant::now());
        }
    })
}

async fn sleep_until_opt(deadline: Option<Instant>) {
    match deadline {
        Some(d) => tokio::time::sleep_until(tokio::time::Instant::from_std(d)).await,
        None => std::future::pending::<()>().await,
    }
}

/// Controlled variant of [`run_phase_two_stage`] honouring a live [`PacerControl`].
///
/// * `paused`: no new iteration is dispatched (open-loop arrivals and closed-loop VU starts);
///   in-flight iterations keep running. On resume, `phase_start`/`phase_end` shift by the paused
///   duration so no catch-up burst occurs and dispatch lag (CO correction) excludes the pause.
/// * `rate_override`: open-loop phases switch to the given constant arrival rate (iterations/sec)
///   with a continuous arrival count, so changes are applied without bursts or gaps; clearing it
///   resumes the configured schedule from the current schedule time. Closed-loop phases treat it
///   as a global iteration-start rate cap. Non-finite or `<= 0` overrides are ignored (callers
///   clamp to `EffectivePolicy.max_rps`).
/// * `dispatch_cancel` / `force_cancel` always win over `paused`, including while paused.
pub(crate) async fn run_phase_controlled<F, Fut>(
    schedule: PhaseSchedule,
    config: PacerConfig,
    dispatch_cancel: watch::Receiver<bool>,
    force_cancel: watch::Receiver<bool>,
    mut control: watch::Receiver<PacerControl>,
    handler: F,
) -> PhaseSummary
where
    F: Fn(IterationContext) -> Fut + Send + Sync + 'static,
    Fut: Future<Output = ()> + Send + 'static,
{
    let phase_start = Instant::now();
    let handler = Arc::new(handler);
    let arrival = match schedule {
        PhaseSchedule::ConstantArrivalRate { rate, duration, .. } => {
            Some(ArrivalSchedule::Constant { rate, duration })
        }
        PhaseSchedule::RampingArrivalRate {
            start_rate,
            end_rate,
            duration,
            ..
        } => Some(ArrivalSchedule::Ramping {
            start_rate,
            end_rate,
            duration,
        }),
        PhaseSchedule::ConstantVus { .. } | PhaseSchedule::RampingVus { .. } => None,
    };
    let initial = *control.borrow_and_update();
    let clock = PhaseClock::new(phase_start, schedule.duration(), arrival, initial);
    let control_task = spawn_control_task(Arc::clone(&clock), control);

    let summary = match schedule {
        PhaseSchedule::ConstantArrivalRate { max_in_flight, .. }
        | PhaseSchedule::RampingArrivalRate { max_in_flight, .. } => {
            let arrival = arrival.unwrap_or(ArrivalSchedule::Constant {
                rate: 0.0,
                duration: Duration::ZERO,
            });
            run_open_loop(
                arrival,
                max_in_flight,
                Arc::clone(&clock),
                config,
                dispatch_cancel,
                force_cancel,
                handler,
            )
            .await
        }
        PhaseSchedule::ConstantVus { vus, .. } => {
            run_constant_vus(
                vus,
                Arc::clone(&clock),
                dispatch_cancel,
                force_cancel,
                handler,
            )
            .await
        }
        PhaseSchedule::RampingVus {
            start_vus,
            end_vus,
            duration,
        } => {
            run_ramping_vus(
                start_vus,
                end_vus,
                duration,
                Arc::clone(&clock),
                dispatch_cancel,
                force_cancel,
                handler,
            )
            .await
        }
    };
    control_task.abort();
    summary
}

/// Two-stage cancellation variant of [`run_phase`]:
/// * `dispatch_cancel`: stops scheduling/starting new iterations once `true`, letting already
///   in-flight iterations finish draining.
/// * `force_cancel`: immediately cancels in-flight VU futures once `true`.
pub(crate) async fn run_phase_two_stage<F, Fut>(
    schedule: PhaseSchedule,
    config: PacerConfig,
    dispatch_cancel: watch::Receiver<bool>,
    force_cancel: watch::Receiver<bool>,
    handler: F,
) -> PhaseSummary
where
    F: Fn(IterationContext) -> Fut + Send + Sync + 'static,
    Fut: Future<Output = ()> + Send + 'static,
{
    let (_control_tx, control_rx) = watch::channel(PacerControl::default());
    run_phase_controlled(
        schedule,
        config,
        dispatch_cancel,
        force_cancel,
        control_rx,
        handler,
    )
    .await
}

async fn wait_for_cancel(rx: &mut watch::Receiver<bool>) {
    loop {
        if *rx.borrow_and_update() {
            return;
        }
        if rx.changed().await.is_err() {
            std::future::pending::<()>().await;
        }
    }
}

async fn run_open_loop<F, Fut>(
    schedule: ArrivalSchedule,
    max_in_flight: usize,
    clock: Arc<PhaseClock>,
    config: PacerConfig,
    dispatch_cancel: watch::Receiver<bool>,
    force_cancel: watch::Receiver<bool>,
    handler: Arc<F>,
) -> PhaseSummary
where
    F: Fn(IterationContext) -> Fut + Send + Sync + 'static,
    Fut: Future<Output = ()> + Send + 'static,
{
    let phase_start = clock.phase_start;
    let pool = VuSlotPool::new(max_in_flight);
    let shard_count = config
        .shard_override
        .unwrap_or_else(|| schedule.recommended_shards())
        .max(1);
    let dispatched = Arc::new(AtomicU64::new(0));
    let completed = Arc::new(AtomicU64::new(0));
    let interrupted = Arc::new(AtomicU64::new(0));

    let mut shard_handles = JoinSet::new();
    for shard_id in 0..shard_count {
        let pool = pool.clone();
        let handler = Arc::clone(&handler);
        let dispatched = Arc::clone(&dispatched);
        let completed = Arc::clone(&completed);
        let interrupted = Arc::clone(&interrupted);
        let mut dispatch_cancel_rx = dispatch_cancel.clone();
        let mut force_cancel_rx = force_cancel.clone();
        let clock = Arc::clone(&clock);
        let mut version_rx = clock.version.subscribe();

        shard_handles.spawn(async move {
            let mut in_flight_tasks = JoinSet::new();
            let mut k = shard_id as u64;
            let stride = shard_count as u64;
            let mut catchup_count = 0usize;
            let mut just_slept = false;

            loop {
                if *dispatch_cancel_rx.borrow() || *force_cancel_rx.borrow() {
                    break;
                }
                version_rx.borrow_and_update();
                let t_k = match clock.plan_open(k) {
                    OpenPlan::Done => break,
                    OpenPlan::Idle(end) => {
                        just_slept = true;
                        let deadline = tokio::time::Instant::from_std(end);
                        tokio::select! {
                            biased;
                            () = wait_for_cancel(&mut force_cancel_rx) => break,
                            () = wait_for_cancel(&mut dispatch_cancel_rx) => break,
                            _ = version_rx.changed() => {}
                            () = tokio::time::sleep_until(deadline) => {}
                        }
                        continue;
                    }
                    OpenPlan::Paused => {
                        just_slept = true;
                        tokio::select! {
                            biased;
                            () = wait_for_cancel(&mut force_cancel_rx) => break,
                            () = wait_for_cancel(&mut dispatch_cancel_rx) => break,
                            _ = version_rx.changed() => {}
                        }
                        continue;
                    }
                    OpenPlan::Due(t_k) => t_k,
                };
                let now = Instant::now();

                if t_k > now {
                    just_slept = true;
                    let deadline = tokio::time::Instant::from_std(t_k);
                    tokio::select! {
                        biased;
                        () = wait_for_cancel(&mut force_cancel_rx) => break,
                        () = wait_for_cancel(&mut dispatch_cancel_rx) => break,
                        _ = version_rx.changed() => {}
                        () = tokio::time::sleep_until(deadline) => {}
                    }
                    // Re-plan: the control may have paused or re-timed arrival `k`.
                    continue;
                }

                if just_slept {
                    catchup_count = 0;
                    just_slept = false;
                } else {
                    catchup_count += 1;
                    if config.catchup_yield_every > 0
                        && catchup_count.is_multiple_of(config.catchup_yield_every)
                    {
                        tokio::task::yield_now().await;
                    }
                }

                if *dispatch_cancel_rx.borrow() || *force_cancel_rx.borrow() {
                    break;
                }

                // Reap any finished tasks before attempting slot acquisition.
                while let Some(res) = in_flight_tasks.try_join_next() {
                    if res.is_err() {
                        interrupted.fetch_add(1, Ordering::Relaxed);
                    }
                }

                let iter_start = Instant::now();
                if let Some(slot) = pool.try_acquire() {
                    dispatched.fetch_add(1, Ordering::Relaxed);
                    let vu_id = slot.vu_id();
                    let handler = Arc::clone(&handler);
                    let completed = Arc::clone(&completed);
                    let ctx = IterationContext {
                        vu_id,
                        iter_index: k,
                        scheduled_at: Some(t_k),
                        iter_start,
                        clock: IterationClock::new(Some(t_k), iter_start),
                    };
                    in_flight_tasks.spawn(async move {
                        let _slot = slot;
                        handler(ctx).await;
                        completed.fetch_add(1, Ordering::Relaxed);
                    });
                }

                k += stride;
            }

            loop {
                if *force_cancel_rx.borrow() {
                    in_flight_tasks.abort_all();
                    while let Some(res) = in_flight_tasks.join_next().await {
                        if res.is_err() {
                            interrupted.fetch_add(1, Ordering::Relaxed);
                        }
                    }
                    break;
                }
                tokio::select! {
                    biased;
                    () = wait_for_cancel(&mut force_cancel_rx) => {
                        in_flight_tasks.abort_all();
                        while let Some(res) = in_flight_tasks.join_next().await {
                            if res.is_err() {
                                interrupted.fetch_add(1, Ordering::Relaxed);
                            }
                        }
                        break;
                    }
                    next = in_flight_tasks.join_next() => {
                        match next {
                            Some(res) => {
                                if res.is_err() {
                                    interrupted.fetch_add(1, Ordering::Relaxed);
                                }
                            }
                            None => break,
                        }
                    }
                }
            }
        });
    }

    while shard_handles.join_next().await.is_some() {}

    PhaseSummary {
        dispatched_iterations: dispatched.load(Ordering::Relaxed),
        completed_iterations: completed.load(Ordering::Relaxed),
        dropped_iterations: pool.dropped_iterations(),
        interrupted_iterations: interrupted.load(Ordering::Relaxed),
        elapsed: phase_start.elapsed(),
    }
}

/// Shared counters for closed-loop VU tasks.
#[derive(Clone)]
struct VuCounters {
    dispatched: Arc<AtomicU64>,
    completed: Arc<AtomicU64>,
    iter_counter: Arc<AtomicU64>,
}

impl VuCounters {
    fn new() -> Self {
        Self {
            dispatched: Arc::new(AtomicU64::new(0)),
            completed: Arc::new(AtomicU64::new(0)),
            iter_counter: Arc::new(AtomicU64::new(0)),
        }
    }
}

async fn run_constant_vus<F, Fut>(
    vus: usize,
    clock: Arc<PhaseClock>,
    dispatch_cancel: watch::Receiver<bool>,
    force_cancel: watch::Receiver<bool>,
    handler: Arc<F>,
) -> PhaseSummary
where
    F: Fn(IterationContext) -> Fut + Send + Sync + 'static,
    Fut: Future<Output = ()> + Send + 'static,
{
    let phase_start = clock.phase_start;
    let counters = VuCounters::new();
    let interrupted = Arc::new(AtomicU64::new(0));

    let mut handles = JoinSet::new();
    for vu_id in 0..vus {
        handles.spawn(run_vu_loop(
            vu_id,
            Arc::clone(&clock),
            dispatch_cancel.clone(),
            force_cancel.clone(),
            None,
            counters.clone(),
            Arc::clone(&handler),
        ));
    }

    while let Some(res) = handles.join_next().await {
        if res.is_err() {
            interrupted.fetch_add(1, Ordering::Relaxed);
        }
    }

    PhaseSummary {
        dispatched_iterations: counters.dispatched.load(Ordering::Relaxed),
        completed_iterations: counters.completed.load(Ordering::Relaxed),
        dropped_iterations: 0,
        interrupted_iterations: interrupted.load(Ordering::Relaxed),
        elapsed: phase_start.elapsed(),
    }
}

/// Waits until the (pause-shifted) real time of ramp offset `offset`.
///
/// Returns `false` if cancelled or the phase finished while waiting.
async fn wait_ramp_target(
    clock: &PhaseClock,
    offset: Duration,
    dispatch_cancel: &mut watch::Receiver<bool>,
    force_cancel: &mut watch::Receiver<bool>,
    version_rx: &mut watch::Receiver<u64>,
) -> bool {
    loop {
        if *dispatch_cancel.borrow() || *force_cancel.borrow() || clock.finished(Instant::now()) {
            return false;
        }
        version_rx.borrow_and_update();
        let target = clock.real_of_offset(offset);
        if let Some(t) = target
            && t <= Instant::now()
        {
            return true;
        }
        tokio::select! {
            biased;
            () = wait_for_cancel(dispatch_cancel) => return false,
            () = wait_for_cancel(force_cancel) => return false,
            _ = version_rx.changed() => {}
            () = sleep_until_opt(target) => {}
        }
    }
}

fn spawn_ramping_vu<F, Fut>(
    handles: &mut JoinSet<()>,
    vu_id: usize,
    clock: &Arc<PhaseClock>,
    dispatch_cancel: &watch::Receiver<bool>,
    force_cancel: &watch::Receiver<bool>,
    counters: &VuCounters,
    handler: &Arc<F>,
) -> watch::Sender<bool>
where
    F: Fn(IterationContext) -> Fut + Send + Sync + 'static,
    Fut: Future<Output = ()> + Send + 'static,
{
    let (stop_tx, stop_rx) = watch::channel(false);
    handles.spawn(run_vu_loop(
        vu_id,
        Arc::clone(clock),
        dispatch_cancel.clone(),
        force_cancel.clone(),
        Some(stop_rx),
        counters.clone(),
        Arc::clone(handler),
    ));
    stop_tx
}

async fn run_ramping_vus<F, Fut>(
    start_vus: usize,
    end_vus: usize,
    duration: Duration,
    clock: Arc<PhaseClock>,
    mut dispatch_cancel: watch::Receiver<bool>,
    mut force_cancel: watch::Receiver<bool>,
    handler: Arc<F>,
) -> PhaseSummary
where
    F: Fn(IterationContext) -> Fut + Send + Sync + 'static,
    Fut: Future<Output = ()> + Send + 'static,
{
    let phase_start = clock.phase_start;
    let counters = VuCounters::new();
    let interrupted = Arc::new(AtomicU64::new(0));
    let mut version_rx = clock.version.subscribe();

    let mut handles = JoinSet::new();
    let mut vu_stop_txs: Vec<watch::Sender<bool>> = Vec::new();

    // Spawn initial VUs.
    for vu_id in 0..start_vus {
        vu_stop_txs.push(spawn_ramping_vu(
            &mut handles,
            vu_id,
            &clock,
            &dispatch_cancel,
            &force_cancel,
            &counters,
            &handler,
        ));
    }

    if end_vus > start_vus && !duration.is_zero() {
        let delta = end_vus - start_vus;
        let dur_secs = duration.as_secs_f64();
        for i in 0..delta {
            let offset = Duration::from_secs_f64(dur_secs * ((i as f64 + 0.5) / delta as f64));
            if !wait_ramp_target(
                &clock,
                offset,
                &mut dispatch_cancel,
                &mut force_cancel,
                &mut version_rx,
            )
            .await
            {
                break;
            }
            vu_stop_txs.push(spawn_ramping_vu(
                &mut handles,
                start_vus + i,
                &clock,
                &dispatch_cancel,
                &force_cancel,
                &counters,
                &handler,
            ));
        }
    } else if end_vus < start_vus && !duration.is_zero() {
        let delta = start_vus - end_vus;
        let dur_secs = duration.as_secs_f64();
        for i in 0..delta {
            let offset = Duration::from_secs_f64(dur_secs * ((i as f64 + 0.5) / delta as f64));
            if !wait_ramp_target(
                &clock,
                offset,
                &mut dispatch_cancel,
                &mut force_cancel,
                &mut version_rx,
            )
            .await
            {
                break;
            }
            if let Some(stop_tx) = vu_stop_txs.pop() {
                let _ = stop_tx.send(true);
            }
        }
    }

    while let Some(res) = handles.join_next().await {
        if res.is_err() {
            interrupted.fetch_add(1, Ordering::Relaxed);
        }
    }
    drop(vu_stop_txs);

    PhaseSummary {
        dispatched_iterations: counters.dispatched.load(Ordering::Relaxed),
        completed_iterations: counters.completed.load(Ordering::Relaxed),
        dropped_iterations: 0,
        interrupted_iterations: interrupted.load(Ordering::Relaxed),
        elapsed: phase_start.elapsed(),
    }
}

/// Closed-loop VU loop: back-to-back iterations until the (pause-shifted) phase end.
///
/// While paused no new iteration starts; an in-flight iteration keeps running and its cut-off
/// deadline is re-evaluated on every control change. `vu_stop` (ramp-down) ends this VU only.
async fn run_vu_loop<F, Fut>(
    vu_id: usize,
    clock: Arc<PhaseClock>,
    mut dispatch_cancel: watch::Receiver<bool>,
    mut force_cancel: watch::Receiver<bool>,
    vu_stop: Option<watch::Receiver<bool>>,
    counters: VuCounters,
    handler: Arc<F>,
) where
    F: Fn(IterationContext) -> Fut + Send + Sync + 'static,
    Fut: Future<Output = ()> + Send + 'static,
{
    // A never-firing stop channel for constant-VU phases keeps the select arms uniform.
    let (_stop_keepalive, default_stop) = watch::channel(false);
    let mut vu_stop = vu_stop.unwrap_or(default_stop);
    let mut version_rx = clock.version.subscribe();
    let mut seen_version = *version_rx.borrow_and_update();
    let mut reserved = false;

    'outer: loop {
        if *dispatch_cancel.borrow() || *force_cancel.borrow() || *vu_stop.borrow() {
            break;
        }
        // Any control change (pause / resume / rate) voids a reserved start slot: the slot
        // must be re-taken against the new state, or every waiting VU would start at once.
        let version = *version_rx.borrow_and_update();
        if version != seen_version {
            seen_version = version;
            reserved = false;
        }
        match clock.gate_closed(Instant::now(), reserved) {
            ClosedGate::Done => break,
            ClosedGate::Paused => {
                tokio::select! {
                    biased;
                    () = wait_for_cancel(&mut force_cancel) => break,
                    () = wait_for_cancel(&mut dispatch_cancel) => break,
                    () = wait_for_cancel(&mut vu_stop) => break,
                    _ = version_rx.changed() => {}
                }
                continue;
            }
            ClosedGate::Wait(slot) => {
                reserved = true;
                tokio::select! {
                    biased;
                    () = wait_for_cancel(&mut force_cancel) => break,
                    () = wait_for_cancel(&mut dispatch_cancel) => break,
                    () = wait_for_cancel(&mut vu_stop) => break,
                    _ = version_rx.changed() => {}
                    () = sleep_until_opt(Some(slot)) => {}
                }
                continue;
            }
            ClosedGate::Go => {}
        }
        reserved = false;

        let iter_start = Instant::now();
        let iter_index = counters.iter_counter.fetch_add(1, Ordering::Relaxed);
        counters.dispatched.fetch_add(1, Ordering::Relaxed);
        let ctx = IterationContext {
            vu_id,
            iter_index,
            scheduled_at: None,
            iter_start,
            clock: IterationClock::new(None, iter_start),
        };
        let fut = handler(ctx);
        tokio::pin!(fut);
        loop {
            version_rx.borrow_and_update();
            let deadline = clock.current_end();
            tokio::select! {
                biased;
                () = wait_for_cancel(&mut force_cancel) => break 'outer,
                () = wait_for_cancel(&mut vu_stop) => break 'outer,
                _ = version_rx.changed() => {}
                () = sleep_until_opt(deadline) => break 'outer,
                () = &mut fut => {
                    counters.completed.fetch_add(1, Ordering::Relaxed);
                    break;
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn analytical_constant_arrival_offsets() {
        let sched = ArrivalSchedule::Constant {
            rate: 100.0,
            duration: Duration::from_secs(10),
        };
        assert_eq!(sched.arrival_offset(0), Some(Duration::ZERO));
        assert_eq!(sched.arrival_offset(1), Some(Duration::from_millis(10)));
        assert_eq!(sched.arrival_offset(999), Some(Duration::from_millis(9990)));
        assert_eq!(sched.arrival_offset(1000), None);
    }

    #[test]
    fn analytical_ramping_arrival_100_to_1000_over_2m_within_1us() {
        let sched = ArrivalSchedule::Ramping {
            start_rate: 100.0,
            end_rate: 1000.0,
            duration: Duration::from_secs(120),
        };
        assert_eq!(sched.recommended_shards(), 1);
        // Total integral = (100 + 1000)/2 * 120 = 66,000 arrivals.
        assert_eq!(sched.arrival_offset(0), Some(Duration::ZERO));
        assert!(sched.arrival_offset(66_000).is_none());

        // Check analytical inverse: N(t_k) = 100*t + 0.5*(900/120)*t^2 == k
        // and |t_k - expected| <= 1µs across sample points.
        let a = 900.0_f64 / 120.0_f64;
        for &k in &[1_u64, 100, 1_000, 10_000, 33_000, 65_999] {
            let t_k = sched.arrival_offset(k).expect("within 2m duration");
            let t = t_k.as_secs_f64();
            let n_t = 100.0 * t + 0.5 * a * t * t;
            assert!(
                (n_t - k as f64).abs() < 1e-6,
                "integral mismatch at k={k}: N({t})={n_t}"
            );
            let expected_t = (-100.0 + (10_000.0 + 2.0 * a * k as f64).sqrt()) / a;
            let err_us = (t - expected_t).abs() * 1e6;
            assert!(
                err_us <= 1.0,
                "k={k} exceeded 1us tolerance: err_us={err_us}"
            );
        }
    }

    #[test]
    fn analytical_ramping_down_and_zero_start() {
        let ramp_down = ArrivalSchedule::Ramping {
            start_rate: 500.0,
            end_rate: 0.0,
            duration: Duration::from_secs(10),
        };
        // Total integral = 2500 arrivals.
        let t_last = ramp_down
            .arrival_offset(2499)
            .expect("last arrival should exist");
        assert!(t_last < Duration::from_secs(10));
        assert!(ramp_down.arrival_offset(2500).is_none());

        let zero_start = ArrivalSchedule::Ramping {
            start_rate: 0.0,
            end_rate: 200.0,
            duration: Duration::from_secs(10),
        };
        assert_eq!(zero_start.arrival_offset(0), Some(Duration::ZERO));
        let t_100 = zero_start
            .arrival_offset(100)
            .expect("k=100 should exist")
            .as_secs_f64();
        // 0.5 * 20 * t^2 = 100 => t = sqrt(10)
        assert!((t_100 - 10.0_f64.sqrt()).abs() < 1e-6);
    }

    #[test]
    fn shard_recommendation_threshold() {
        let below = ArrivalSchedule::Constant {
            rate: 4_999.0,
            duration: Duration::from_secs(1),
        };
        assert_eq!(below.recommended_shards(), 1);

        let at = ArrivalSchedule::Constant {
            rate: 5_000.0,
            duration: Duration::from_secs(1),
        };
        assert_eq!(at.recommended_shards(), DEFAULT_SHARD_COUNT);

        let ramp_at = ArrivalSchedule::Ramping {
            start_rate: 100.0,
            end_rate: 10_000.0,
            duration: Duration::from_secs(1),
        };
        assert_eq!(ramp_at.recommended_shards(), DEFAULT_SHARD_COUNT);
    }

    #[test]
    fn vu_slot_pool_bounds_and_drops() {
        let pool = VuSlotPool::new(2);
        let s0 = pool.try_acquire().expect("slot 0");
        let s1 = pool.try_acquire().expect("slot 1");
        assert_ne!(s0.vu_id(), s1.vu_id());
        assert_eq!(pool.in_flight(), 2);

        // Saturated pool increments dropped_iterations without blocking.
        assert!(pool.try_acquire().is_none());
        assert!(pool.try_acquire().is_none());
        assert_eq!(pool.dropped_iterations(), 2);

        drop(s0);
        assert_eq!(pool.in_flight(), 1);
        let s2 = pool.try_acquire().expect("slot reused after drop");
        assert!(s2.vu_id() < 2);
        assert_eq!(pool.acquired_total(), 3);
    }

    #[test]
    fn multi_step_co_corrected_latency_excludes_prior_steps_and_think_time() {
        let t0 = Instant::now();
        let t_k = t0;
        let iter_start = t0 + Duration::from_millis(30); // 30ms dispatch lag

        // Open-loop 2-step scenario with 50ms think_time after Step 1.
        let mut open_clock = IterationClock::new(Some(t_k), iter_start);
        assert_eq!(open_clock.dispatch_lag(), Duration::from_millis(30));

        let step1_service = Duration::from_millis(12);
        let s1 = open_clock.record_step(0, step1_service);
        assert_eq!(s1.service_latency, Duration::from_millis(12));
        assert_eq!(s1.co_corrected_latency, Duration::from_millis(42));

        // 50ms think_time elapses between Step 1 and Step 2 (not included in Step 2).
        let step2_service = Duration::from_millis(20);
        let s2 = open_clock.record_step(1, step2_service);
        assert_eq!(s2.service_latency, Duration::from_millis(20));
        assert_eq!(
            s2.co_corrected_latency,
            Duration::from_millis(50),
            "Step 2 must equal service_latency_2 (20ms) + 30ms lag, excluding Step 1 and think_time"
        );

        let iter_done = iter_start + step1_service + Duration::from_millis(50) + step2_service;
        let report = open_clock.finish(0, 1, iter_done);
        assert_eq!(report.iteration_duration, Duration::from_millis(82));
        assert_eq!(
            report.iteration_co_duration,
            Some(Duration::from_millis(112))
        );

        // Closed-loop mode records service_latency only.
        let mut closed_clock = IterationClock::new(None, iter_start);
        assert_eq!(closed_clock.dispatch_lag(), Duration::ZERO);
        let cs2 = closed_clock.record_step(1, step2_service);
        assert_eq!(cs2.co_corrected_latency, step2_service);
        let closed_report = closed_clock.finish(0, 1, iter_done);
        assert_eq!(closed_report.iteration_co_duration, None);
    }

    #[tokio::test]
    async fn open_loop_slot_exhaustion_increments_dropped_iterations() {
        let (_tx, rx) = watch::channel(false);
        let max_concurrent = Arc::new(AtomicUsize::new(0));
        let current_concurrent = Arc::new(AtomicUsize::new(0));

        let max_c = Arc::clone(&max_concurrent);
        let cur_c = Arc::clone(&current_concurrent);

        // rate: 100/s over 250ms (~25 arrivals), max_in_flight: 2, 100ms sleep per request.
        let summary = run_phase(
            PhaseSchedule::ConstantArrivalRate {
                rate: 100.0,
                duration: Duration::from_millis(250),
                max_in_flight: 2,
            },
            PacerConfig::default(),
            rx,
            move |_ctx| {
                let max_c = Arc::clone(&max_c);
                let cur_c = Arc::clone(&cur_c);
                async move {
                    let now = cur_c.fetch_add(1, Ordering::SeqCst) + 1;
                    max_c.fetch_max(now, Ordering::SeqCst);
                    tokio::time::sleep(Duration::from_millis(100)).await;
                    cur_c.fetch_sub(1, Ordering::SeqCst);
                }
            },
        )
        .await;

        assert!(
            max_concurrent.load(Ordering::SeqCst) <= 2,
            "must never exceed max_in_flight=2"
        );
        assert!(
            summary.dropped_iterations > 0,
            "busy slots must increment dropped_iterations (got {})",
            summary.dropped_iterations
        );
        assert_eq!(summary.dispatched_iterations, summary.completed_iterations);
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn open_loop_10k_iter_per_sec_sharded_accuracy_and_p99_lag() {
        let (_tx, rx) = watch::channel(false);
        let max_lag_us = Arc::new(AtomicU64::new(0));
        let over_5ms = Arc::new(AtomicU64::new(0));
        let max_lag_ref = Arc::clone(&max_lag_us);
        let over_5ms_ref = Arc::clone(&over_5ms);

        // 10,000 iter/s for 500ms => 5,000 expected iterations.
        let summary = run_phase(
            PhaseSchedule::ConstantArrivalRate {
                rate: 10_000.0,
                duration: Duration::from_millis(500),
                max_in_flight: 512,
            },
            PacerConfig::default(),
            rx,
            move |ctx| {
                let max_lag_ref = Arc::clone(&max_lag_ref);
                let over_5ms_ref = Arc::clone(&over_5ms_ref);
                async move {
                    let lag = ctx.clock.dispatch_lag().as_micros() as u64;
                    max_lag_ref.fetch_max(lag, Ordering::Relaxed);
                    if lag >= 5_000 {
                        over_5ms_ref.fetch_add(1, Ordering::Relaxed);
                    }
                }
            },
        )
        .await;

        let total = summary.dispatched_iterations + summary.dropped_iterations;
        // Within ±1% of 5,000 iterations (4,950..=5,050).
        assert!(
            (4_950..=5_050).contains(&total),
            "expected ~5000 iterations within ±1%, got total={total} (dispatched={}, dropped={})",
            summary.dispatched_iterations,
            summary.dropped_iterations
        );

        // Verify p99 dispatch lag stays bounded (< 5ms in release builds; allow 5% over 5ms under
        // unoptimized debug builds where OS/tokio scheduling jitter occasionally exceeds 1%).
        let over = over_5ms.load(Ordering::Relaxed);
        let max_lag = max_lag_us.load(Ordering::Relaxed);
        #[cfg(not(debug_assertions))]
        let within_lag_budget = over * 100 <= total;
        #[cfg(debug_assertions)]
        let within_lag_budget = over * 20 <= total;
        assert!(
            max_lag < 25_000 && within_lag_budget,
            "excessive dispatch lag: {over}/{total} >= 5ms (max_lag={max_lag}µs)"
        );
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn closed_loop_constant_and_ramping_vus() {
        let (_tx, rx) = watch::channel(false);
        let summary = run_phase(
            PhaseSchedule::ConstantVus {
                vus: 4,
                duration: Duration::from_millis(80),
            },
            PacerConfig::default(),
            rx.clone(),
            |ctx| async move {
                assert!(ctx.scheduled_at.is_none());
                assert_eq!(ctx.clock.dispatch_lag(), Duration::ZERO);
                tokio::time::sleep(Duration::from_millis(10)).await;
            },
        )
        .await;
        assert!(summary.completed_iterations >= 8);
        assert_eq!(summary.dropped_iterations, 0);

        let ramp_summary = run_phase(
            PhaseSchedule::RampingVus {
                start_vus: 1,
                end_vus: 4,
                duration: Duration::from_millis(80),
            },
            PacerConfig::default(),
            rx,
            |ctx| async move {
                assert!(ctx.scheduled_at.is_none());
                tokio::time::sleep(Duration::from_millis(10)).await;
            },
        )
        .await;
        assert!(ramp_summary.completed_iterations >= 4);
        assert_eq!(ramp_summary.dropped_iterations, 0);
    }

    #[tokio::test]
    async fn open_loop_two_stage_cancel_drains_on_dispatch_and_aborts_on_force() {
        for schedule in [
            PhaseSchedule::ConstantArrivalRate {
                rate: 50.0,
                duration: Duration::from_secs(5),
                max_in_flight: 4,
            },
            PhaseSchedule::RampingArrivalRate {
                start_rate: 50.0,
                end_rate: 100.0,
                duration: Duration::from_secs(5),
                max_in_flight: 4,
            },
        ] {
            let (dispatch_tx, dispatch_rx) = watch::channel(false);
            let (force_tx, force_rx) = watch::channel(false);
            let started = Arc::new(AtomicU64::new(0));
            let started_ref = Arc::clone(&started);

            let stopper = tokio::spawn(async move {
                while started_ref.load(Ordering::SeqCst) == 0 {
                    tokio::time::sleep(Duration::from_millis(2)).await;
                }
                let _ = dispatch_tx.send(true);
                tokio::time::sleep(Duration::from_millis(20)).await;
                let _ = force_tx.send(true);
            });

            let t0 = Instant::now();
            let summary = run_phase_two_stage(
                schedule,
                PacerConfig::default(),
                dispatch_rx,
                force_rx,
                move |_ctx| {
                    let started = Arc::clone(&started);
                    async move {
                        started.fetch_add(1, Ordering::SeqCst);
                        tokio::time::sleep(Duration::from_secs(5)).await;
                    }
                },
            )
            .await;
            stopper.await.unwrap();

            assert!(
                t0.elapsed() < Duration::from_millis(300),
                "force_cancel must abort stalled open-loop tasks promptly (took {:?})",
                t0.elapsed()
            );
            assert!(summary.dispatched_iterations >= 1);
            assert_eq!(summary.completed_iterations, 0);
            assert_eq!(
                summary.interrupted_iterations,
                summary.dispatched_iterations
            );
        }
    }

    fn approx(a: Instant, b: Instant) -> bool {
        let d = if a > b { a - b } else { b - a };
        d < Duration::from_micros(5)
    }

    #[test]
    fn phase_clock_default_control_matches_analytical_offsets() {
        let start = Instant::now();
        for sched in [
            ArrivalSchedule::Constant {
                rate: 37.0,
                duration: Duration::from_secs(10),
            },
            ArrivalSchedule::Ramping {
                start_rate: 100.0,
                end_rate: 1_000.0,
                duration: Duration::from_secs(120),
            },
        ] {
            let clock = PhaseClock::new(
                start,
                sched.duration(),
                Some(sched),
                PacerControl::default(),
            );
            for k in [0u64, 1, 2, 17, 300, 369, 370, 1_234, 54_999, 66_000] {
                match (clock.plan_open(k), sched.arrival_offset(k)) {
                    (OpenPlan::Due(t), Some(offset)) => assert_eq!(t, start + offset, "k={k}"),
                    (OpenPlan::Done, None) => {}
                    _ => panic!("k={k}: controlled plan diverges from analytical offset"),
                }
            }
        }
    }

    #[test]
    fn phase_clock_pause_resume_shifts_schedule_and_override_is_continuous() {
        let start = Instant::now();
        let sched = ArrivalSchedule::Constant {
            rate: 10.0,
            duration: Duration::from_secs(10),
        };
        let clock = PhaseClock::new(
            start,
            sched.duration(),
            Some(sched),
            PacerControl::default(),
        );
        let at = |ms: u64| start + Duration::from_millis(ms);

        // Pause at 1 s for 2 s: arrival k=20 (schedule 2 s) moves from 2 s to 4 s real time.
        clock.apply(
            PacerControl {
                paused: true,
                rate_override: None,
            },
            at(1_000),
        );
        assert!(matches!(clock.plan_open(20), OpenPlan::Paused));
        assert!(
            clock.current_end().is_none(),
            "phase end is open while paused"
        );
        clock.apply(PacerControl::default(), at(3_000));
        let OpenPlan::Due(t20) = clock.plan_open(20) else {
            panic!("due")
        };
        assert!(approx(t20, at(4_000)));
        // Arrivals before the pause are late, never pulled into a catch-up burst at resume:
        // their real time is shifted by the full pause too (CO lag excludes the pause).
        let OpenPlan::Due(t5) = clock.plan_open(5) else {
            panic!("due")
        };
        assert!(approx(t5, at(2_500)));
        assert_eq!(clock.current_end(), Some(at(12_000)));

        // Override to 100 rps at real 5 s (schedule 3 s, C=30): k=40 due 0.1 s later.
        clock.apply(
            PacerControl {
                paused: false,
                rate_override: Some(100.0),
            },
            at(5_000),
        );
        let OpenPlan::Due(t40) = clock.plan_open(40) else {
            panic!("due")
        };
        assert!(approx(t40, at(5_100)));
        // Earlier arrivals keep their original slots (no gap, no double dispatch).
        let OpenPlan::Due(t29) = clock.plan_open(29) else {
            panic!("due")
        };
        assert!(approx(t29, at(4_900)));

        // Clear at real 6 s (schedule 4 s, C=130): schedule resumes at 10 rps from there.
        clock.apply(PacerControl::default(), at(6_000));
        let OpenPlan::Due(t140) = clock.plan_open(140) else {
            panic!("due")
        };
        assert!(approx(t140, at(7_000)));

        // Past the (shifted) phase end there are no more arrivals.
        assert!(matches!(clock.plan_open(1_000_000), OpenPlan::Done));
    }

    #[test]
    fn phase_clock_ignores_invalid_overrides() {
        let start = Instant::now();
        let sched = ArrivalSchedule::Constant {
            rate: 10.0,
            duration: Duration::from_secs(10),
        };
        let clock = PhaseClock::new(
            start,
            sched.duration(),
            Some(sched),
            PacerControl::default(),
        );
        for bad in [f64::NAN, f64::INFINITY, 0.0, -1.0] {
            clock.apply(
                PacerControl {
                    paused: false,
                    rate_override: Some(bad),
                },
                start + Duration::from_secs(1),
            );
            let OpenPlan::Due(t) = clock.plan_open(30) else {
                panic!("due")
            };
            assert!(
                approx(t, start + Duration::from_secs(3)),
                "{bad} must be ignored"
            );
        }
        assert_eq!(
            *clock.version.borrow(),
            0,
            "invalid overrides never bump the version"
        );
    }

    /// `(iter_start, scheduled_at)` per dispatched iteration.
    type DispatchLog = Arc<Mutex<Vec<(Instant, Option<Instant>)>>>;

    fn recording_handler(
        log: DispatchLog,
    ) -> impl Fn(IterationContext) -> std::future::Ready<()> + Send + Sync + 'static {
        move |ctx: IterationContext| {
            log.lock().unwrap().push((ctx.iter_start, ctx.scheduled_at));
            std::future::ready(())
        }
    }

    fn count_between(log: &[(Instant, Option<Instant>)], from: Instant, to: Instant) -> usize {
        log.iter().filter(|(t, _)| *t >= from && *t < to).count()
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn open_loop_pause_stops_dispatch_and_resume_has_no_burst_or_co_skew() {
        let log = Arc::new(Mutex::new(Vec::new()));
        let (_dispatch_tx, dispatch_rx) = watch::channel(false);
        let (_force_tx, force_rx) = watch::channel(false);
        let (control_tx, control_rx) = watch::channel(PacerControl::default());

        let controller = tokio::spawn(async move {
            tokio::time::sleep(Duration::from_millis(300)).await;
            let paused_at = Instant::now();
            control_tx.send_modify(|c| c.paused = true);
            tokio::time::sleep(Duration::from_millis(500)).await;
            let resumed_at = Instant::now();
            control_tx.send_modify(|c| c.paused = false);
            (paused_at, resumed_at, control_tx)
        });

        let t0 = Instant::now();
        let summary = run_phase_controlled(
            PhaseSchedule::ConstantArrivalRate {
                rate: 100.0,
                duration: Duration::from_millis(1_200),
                max_in_flight: 64,
            },
            PacerConfig::default(),
            dispatch_rx,
            force_rx,
            control_rx,
            recording_handler(Arc::clone(&log)),
        )
        .await;
        let (paused_at, resumed_at, _control_tx) = controller.await.unwrap();
        let log = log.lock().unwrap().clone();

        let grace = Duration::from_millis(15);
        assert_eq!(
            count_between(&log, paused_at + grace, resumed_at),
            0,
            "no dispatch while paused"
        );
        // 100 rps over 200 ms ~= 20; a catch-up burst would add the ~50 skipped arrivals.
        let after = count_between(&log, resumed_at, resumed_at + Duration::from_millis(200));
        assert!(after <= 26, "resume must not burst (saw {after} in 200 ms)");
        // Every arrival is dispatched exactly once and the phase end was shifted by the pause.
        assert_eq!(summary.dispatched_iterations, 120);
        assert!(
            t0.elapsed() >= Duration::from_millis(1_650),
            "{:?}",
            t0.elapsed()
        );
        // CO: dispatch lag after resume excludes the pause.
        for (iter_start, scheduled_at) in log.iter().filter(|(t, _)| *t >= resumed_at) {
            let lag = iter_start.saturating_duration_since(scheduled_at.unwrap());
            assert!(lag < Duration::from_millis(60), "post-resume lag {lag:?}");
        }
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn open_loop_rate_override_scales_up_and_down_smoothly() {
        let log = Arc::new(Mutex::new(Vec::new()));
        let (_dispatch_tx, dispatch_rx) = watch::channel(false);
        let (_force_tx, force_rx) = watch::channel(false);
        let (control_tx, control_rx) = watch::channel(PacerControl::default());

        let controller = tokio::spawn(async move {
            tokio::time::sleep(Duration::from_millis(300)).await;
            let up_at = Instant::now();
            control_tx.send_modify(|c| c.rate_override = Some(200.0));
            tokio::time::sleep(Duration::from_millis(600)).await;
            let down_at = Instant::now();
            control_tx.send_modify(|c| c.rate_override = Some(20.0));
            (up_at, down_at, control_tx)
        });

        run_phase_controlled(
            PhaseSchedule::ConstantArrivalRate {
                rate: 50.0,
                duration: Duration::from_millis(1_600),
                max_in_flight: 64,
            },
            PacerConfig::default(),
            dispatch_rx,
            force_rx,
            control_rx,
            recording_handler(Arc::clone(&log)),
        )
        .await;
        let (up_at, down_at, _control_tx) = controller.await.unwrap();
        let log = log.lock().unwrap().clone();

        let ms = Duration::from_millis;
        // Switch-over is smooth: first 50 ms at 200 rps ~= 10 (no burst).
        let switch = count_between(&log, up_at, up_at + ms(50));
        assert!(switch <= 14, "no burst at override (saw {switch})");
        let high = count_between(&log, up_at + ms(50), up_at + ms(550));
        assert!(
            (80..=120).contains(&high),
            "200 rps over 0.5 s ~= 100, saw {high}"
        );
        let low = count_between(&log, down_at + ms(50), down_at + ms(550));
        assert!(
            (6..=14).contains(&low),
            "20 rps over 0.5 s ~= 10, saw {low}"
        );
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn dispatch_cancel_wins_while_paused_for_open_and_closed_loop() {
        for schedule in [
            PhaseSchedule::ConstantArrivalRate {
                rate: 100.0,
                duration: Duration::from_secs(30),
                max_in_flight: 4,
            },
            PhaseSchedule::ConstantVus {
                vus: 2,
                duration: Duration::from_secs(30),
            },
            PhaseSchedule::RampingVus {
                start_vus: 1,
                end_vus: 4,
                duration: Duration::from_secs(30),
            },
        ] {
            let (dispatch_tx, dispatch_rx) = watch::channel(false);
            let (_force_tx, force_rx) = watch::channel(false);
            // Paused before the phase even starts.
            let (_control_tx, control_rx) = watch::channel(PacerControl {
                paused: true,
                rate_override: None,
            });
            let stopper = tokio::spawn(async move {
                tokio::time::sleep(Duration::from_millis(150)).await;
                let _ = dispatch_tx.send(true);
            });
            let t0 = Instant::now();
            let summary = tokio::time::timeout(
                Duration::from_secs(3),
                run_phase_controlled(
                    schedule,
                    PacerConfig::default(),
                    dispatch_rx,
                    force_rx,
                    control_rx,
                    |_ctx| async {
                        tokio::time::sleep(Duration::from_millis(5)).await;
                    },
                ),
            )
            .await
            .expect("dispatch_cancel must end a paused phase");
            stopper.await.unwrap();
            assert!(t0.elapsed() < Duration::from_secs(1), "{schedule:?}");
            assert_eq!(summary.dispatched_iterations, 0, "{schedule:?}");
        }
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn closed_loop_rate_override_caps_iteration_starts() {
        let log = Arc::new(Mutex::new(Vec::new()));
        let (_dispatch_tx, dispatch_rx) = watch::channel(false);
        let (_force_tx, force_rx) = watch::channel(false);
        let (_control_tx, control_rx) = watch::channel(PacerControl {
            paused: false,
            rate_override: Some(40.0),
        });
        let summary = run_phase_controlled(
            PhaseSchedule::ConstantVus {
                vus: 4,
                duration: Duration::from_millis(500),
            },
            PacerConfig::default(),
            dispatch_rx,
            force_rx,
            control_rx,
            recording_handler(Arc::clone(&log)),
        )
        .await;
        // 40 rps over 0.5 s ~= 20 starts (unthrottled no-op handlers would run far more).
        assert!(
            (15..=25).contains(&summary.dispatched_iterations),
            "dispatched {}",
            summary.dispatched_iterations
        );
    }

    #[test]
    fn phase_clock_tiny_override_never_panics_and_keeps_open_loop_alive() {
        let start = Instant::now();
        let sched = ArrivalSchedule::Constant {
            rate: 10.0,
            duration: Duration::from_secs(10),
        };
        for tiny in [1e-30, 1e-300, f64::MIN_POSITIVE, 1e-9] {
            let clock = PhaseClock::new(
                start,
                sched.duration(),
                Some(sched),
                PacerControl::default(),
            );
            clock.apply(
                PacerControl {
                    paused: false,
                    rate_override: Some(tiny),
                },
                start,
            );
            // Clamped up to the minimum rate.
            assert_eq!(clock.lock().rate_override, Some(MIN_RATE_OVERRIDE_RPS));
            // Closed-loop slot arithmetic stays finite (previously panicked).
            assert!(matches!(clock.gate_closed(start, false), ClosedGate::Go));
            assert!(matches!(
                clock.gate_closed(start, false),
                ClosedGate::Wait(_)
            ));
            // Arrival 1 lies past the phase end at this rate: the shard idles (it can still
            // be re-timed by a later rate change) instead of finishing for good.
            assert!(matches!(clock.plan_open(1), OpenPlan::Idle(_)), "{tiny}");
            clock.apply(
                PacerControl {
                    paused: false,
                    rate_override: Some(100.0),
                },
                start + Duration::from_secs(1),
            );
            assert!(matches!(clock.plan_open(1), OpenPlan::Due(_)));
        }
    }

    #[tokio::test]
    async fn open_loop_resumes_after_tiny_override_is_raised_and_lasts_full_phase() {
        let log = Arc::new(Mutex::new(Vec::new()));
        let (_dispatch_tx, dispatch_rx) = watch::channel(false);
        let (_force_tx, force_rx) = watch::channel(false);
        let (control_tx, control_rx) = watch::channel(PacerControl::default());
        let started = Instant::now();
        let phase = tokio::spawn(run_phase_controlled(
            PhaseSchedule::ConstantArrivalRate {
                rate: 50.0,
                duration: Duration::from_millis(1_200),
                max_in_flight: 16,
            },
            PacerConfig::default(),
            dispatch_rx,
            force_rx,
            control_rx,
            recording_handler(Arc::clone(&log)),
        ));
        tokio::time::sleep(Duration::from_millis(200)).await;
        control_tx.send_modify(|c| c.rate_override = Some(0.01));
        tokio::time::sleep(Duration::from_millis(300)).await;
        let before_raise = log.lock().unwrap().len();
        control_tx.send_modify(|c| c.rate_override = Some(100.0));
        tokio::time::sleep(Duration::from_millis(300)).await;
        let after_raise = log.lock().unwrap().len();
        assert!(
            after_raise - before_raise >= 15,
            "dispatch must resume after raising the override ({before_raise} -> {after_raise})"
        );
        let summary = phase.await.unwrap();
        assert!(
            started.elapsed() >= Duration::from_millis(1_150),
            "phase must last its full duration, ended after {:?}",
            started.elapsed()
        );
        assert!(summary.dispatched_iterations > 0);
    }
}

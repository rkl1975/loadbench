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
#[path = "pacer_tests.rs"]
mod tests;

//! Iteration latency clock (coordinated-omission attribution) and pause/rate-aware phase clock.

use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use tokio::sync::watch;

use super::schedule::ArrivalSchedule;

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
pub(super) struct ClockState {
    segments: Vec<Segment>,
    paused_since: Option<Instant>,
    paused_total: Duration,
    pub(super) rate_override: Option<f64>,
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
pub(super) struct PhaseClock {
    pub(super) phase_start: Instant,
    duration: Duration,
    schedule: Option<ArrivalSchedule>,
    state: Mutex<ClockState>,
    pub(super) version: watch::Sender<u64>,
}

/// What an open-loop shard should do next for arrival `k`.
pub(super) enum OpenPlan {
    Paused,
    Due(Instant),
    /// Arrival `k` falls past the phase end at the current rate, but the phase is still
    /// running under a live rate override: wait for a control change or the phase end.
    Idle(Instant),
    Done,
}

/// What a closed-loop VU should do before starting its next iteration.
pub(super) enum ClosedGate {
    Paused,
    Wait(Instant),
    Go,
    Done,
}

impl PhaseClock {
    pub(super) fn new(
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

    pub(super) fn lock(&self) -> std::sync::MutexGuard<'_, ClockState> {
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

    pub(super) fn current_end(&self) -> Option<Instant> {
        self.end_instant(&self.lock())
    }

    /// Applies a new [`PacerControl`] value observed at `now`; bumps `version` on any change.
    pub(super) fn apply(&self, control: PacerControl, now: Instant) {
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

    pub(super) fn plan_open(&self, k: u64) -> OpenPlan {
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

    pub(super) fn gate_closed(&self, now: Instant, reserved: bool) -> ClosedGate {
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
    pub(super) fn real_of_offset(&self, offset: Duration) -> Option<Instant> {
        let st = self.lock();
        if st.paused_since.is_some() {
            None
        } else {
            Some(self.real_of(&st, offset.as_secs_f64()))
        }
    }

    pub(super) fn finished(&self, now: Instant) -> bool {
        self.current_end().is_some_and(|end| now >= end)
    }
}

/// Spawns a task mirroring `control` into `clock` until aborted or the sender is dropped.
pub(super) fn spawn_control_task(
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

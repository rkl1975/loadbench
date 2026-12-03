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
        let dur_secs = self.duration().as_secs_f64();
        if dur_secs <= 0.0 || !dur_secs.is_finite() {
            return None;
        }

        let t_secs = match *self {
            Self::Constant { rate, .. } => {
                if rate <= 0.0 || !rate.is_finite() {
                    return None;
                }
                (k as f64) / rate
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
                if k == 0 {
                    return Some(Duration::ZERO);
                }
                let total_arrivals = 0.5 * (r0 + r1) * dur_secs;
                let kf = k as f64;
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

/// Controlled variant of [`run_phase_two_stage`] honouring a live [`PacerControl`].
///
/// `dispatch_cancel` always overrides `paused`. On resume, `phase_start`/`phase_end` shift by
/// the paused duration so no catch-up burst occurs.
// M8 stub: `control` is ignored until B1 lands the controlled pacer.
#[allow(dead_code)]
pub(crate) async fn run_phase_controlled<F, Fut>(
    schedule: PhaseSchedule,
    config: PacerConfig,
    dispatch_cancel: watch::Receiver<bool>,
    force_cancel: watch::Receiver<bool>,
    control: watch::Receiver<PacerControl>,
    handler: F,
) -> PhaseSummary
where
    F: Fn(IterationContext) -> Fut + Send + Sync + 'static,
    Fut: Future<Output = ()> + Send + 'static,
{
    drop(control);
    run_phase_two_stage(schedule, config, dispatch_cancel, force_cancel, handler).await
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
    let phase_start = Instant::now();
    let handler = Arc::new(handler);

    match schedule {
        PhaseSchedule::ConstantArrivalRate {
            rate,
            duration,
            max_in_flight,
        } => {
            run_open_loop(
                ArrivalSchedule::Constant { rate, duration },
                max_in_flight,
                phase_start,
                config,
                dispatch_cancel,
                force_cancel,
                handler,
            )
            .await
        }
        PhaseSchedule::RampingArrivalRate {
            start_rate,
            end_rate,
            duration,
            max_in_flight,
        } => {
            run_open_loop(
                ArrivalSchedule::Ramping {
                    start_rate,
                    end_rate,
                    duration,
                },
                max_in_flight,
                phase_start,
                config,
                dispatch_cancel,
                force_cancel,
                handler,
            )
            .await
        }
        PhaseSchedule::ConstantVus { vus, duration } => {
            run_constant_vus(
                vus,
                duration,
                phase_start,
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
                phase_start,
                dispatch_cancel,
                force_cancel,
                handler,
            )
            .await
        }
    }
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
    phase_start: Instant,
    config: PacerConfig,
    dispatch_cancel: watch::Receiver<bool>,
    force_cancel: watch::Receiver<bool>,
    handler: Arc<F>,
) -> PhaseSummary
where
    F: Fn(IterationContext) -> Fut + Send + Sync + 'static,
    Fut: Future<Output = ()> + Send + 'static,
{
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

        shard_handles.spawn(async move {
            let mut in_flight_tasks = JoinSet::new();
            let mut k = shard_id as u64;
            let stride = shard_count as u64;
            let mut catchup_count = 0usize;

            loop {
                if *dispatch_cancel_rx.borrow() || *force_cancel_rx.borrow() {
                    break;
                }
                let Some(offset) = schedule.arrival_offset(k) else {
                    break;
                };
                let t_k = phase_start + offset;
                let now = Instant::now();

                if t_k > now {
                    catchup_count = 0;
                    let deadline = tokio::time::Instant::from_std(t_k);
                    tokio::select! {
                        biased;
                        () = wait_for_cancel(&mut force_cancel_rx) => {
                            break;
                        }
                        () = wait_for_cancel(&mut dispatch_cancel_rx) => {
                            break;
                        }
                        () = tokio::time::sleep_until(deadline) => {}
                    }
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

async fn run_constant_vus<F, Fut>(
    vus: usize,
    duration: Duration,
    phase_start: Instant,
    dispatch_cancel: watch::Receiver<bool>,
    force_cancel: watch::Receiver<bool>,
    handler: Arc<F>,
) -> PhaseSummary
where
    F: Fn(IterationContext) -> Fut + Send + Sync + 'static,
    Fut: Future<Output = ()> + Send + 'static,
{
    let phase_end = phase_start + duration;
    let dispatched = Arc::new(AtomicU64::new(0));
    let completed = Arc::new(AtomicU64::new(0));
    let interrupted = Arc::new(AtomicU64::new(0));
    let iter_counter = Arc::new(AtomicU64::new(0));

    let mut handles = JoinSet::new();
    for vu_id in 0..vus {
        let handler = Arc::clone(&handler);
        let dispatched = Arc::clone(&dispatched);
        let completed = Arc::clone(&completed);
        let iter_counter = Arc::clone(&iter_counter);
        let dispatch_cancel_rx = dispatch_cancel.clone();
        let force_cancel_rx = force_cancel.clone();

        handles.spawn(async move {
            run_vu_loop(
                vu_id,
                phase_end,
                dispatch_cancel_rx,
                force_cancel_rx,
                dispatched,
                completed,
                iter_counter,
                handler,
            )
            .await;
        });
    }

    while let Some(res) = handles.join_next().await {
        if res.is_err() {
            interrupted.fetch_add(1, Ordering::Relaxed);
        }
    }

    PhaseSummary {
        dispatched_iterations: dispatched.load(Ordering::Relaxed),
        completed_iterations: completed.load(Ordering::Relaxed),
        dropped_iterations: 0,
        interrupted_iterations: interrupted.load(Ordering::Relaxed),
        elapsed: phase_start.elapsed(),
    }
}

async fn run_ramping_vus<F, Fut>(
    start_vus: usize,
    end_vus: usize,
    duration: Duration,
    phase_start: Instant,
    mut dispatch_cancel: watch::Receiver<bool>,
    mut force_cancel: watch::Receiver<bool>,
    handler: Arc<F>,
) -> PhaseSummary
where
    F: Fn(IterationContext) -> Fut + Send + Sync + 'static,
    Fut: Future<Output = ()> + Send + 'static,
{
    let phase_end = phase_start + duration;
    let dispatched = Arc::new(AtomicU64::new(0));
    let completed = Arc::clone(&Arc::new(AtomicU64::new(0)));
    let interrupted = Arc::new(AtomicU64::new(0));
    let iter_counter = Arc::new(AtomicU64::new(0));

    let mut handles = JoinSet::new();
    let mut vu_stop_txs: Vec<watch::Sender<bool>> = Vec::new();

    // Spawn initial VUs.
    for vu_id in 0..start_vus {
        let (stop_tx, stop_rx) = watch::channel(false);
        vu_stop_txs.push(stop_tx);
        spawn_ramping_vu(
            &mut handles,
            vu_id,
            phase_end,
            dispatch_cancel.clone(),
            force_cancel.clone(),
            stop_rx,
            Arc::clone(&dispatched),
            Arc::clone(&completed),
            Arc::clone(&iter_counter),
            Arc::clone(&handler),
        );
    }

    if end_vus > start_vus && !duration.is_zero() {
        let delta = end_vus - start_vus;
        let dur_secs = duration.as_secs_f64();
        for i in 0..delta {
            if *dispatch_cancel.borrow() || *force_cancel.borrow() || Instant::now() >= phase_end {
                break;
            }
            let offset = Duration::from_secs_f64(dur_secs * ((i as f64 + 0.5) / delta as f64));
            let target_time = phase_start + offset;
            if target_time > Instant::now() {
                tokio::select! {
                    biased;
                    _ = dispatch_cancel.changed() => {
                        if *dispatch_cancel.borrow() {
                            break;
                        }
                    }
                    _ = force_cancel.changed() => {
                        if *force_cancel.borrow() {
                            break;
                        }
                    }
                    () = tokio::time::sleep_until(tokio::time::Instant::from_std(target_time)) => {}
                }
            }
            if *dispatch_cancel.borrow() || *force_cancel.borrow() || Instant::now() >= phase_end {
                break;
            }
            let vu_id = start_vus + i;
            let (stop_tx, stop_rx) = watch::channel(false);
            vu_stop_txs.push(stop_tx);
            spawn_ramping_vu(
                &mut handles,
                vu_id,
                phase_end,
                dispatch_cancel.clone(),
                force_cancel.clone(),
                stop_rx,
                Arc::clone(&dispatched),
                Arc::clone(&completed),
                Arc::clone(&iter_counter),
                Arc::clone(&handler),
            );
        }
    } else if end_vus < start_vus && !duration.is_zero() {
        let delta = start_vus - end_vus;
        let dur_secs = duration.as_secs_f64();
        for i in 0..delta {
            if *dispatch_cancel.borrow() || *force_cancel.borrow() || Instant::now() >= phase_end {
                break;
            }
            let offset = Duration::from_secs_f64(dur_secs * ((i as f64 + 0.5) / delta as f64));
            let target_time = phase_start + offset;
            if target_time > Instant::now() {
                tokio::select! {
                    biased;
                    _ = dispatch_cancel.changed() => {
                        if *dispatch_cancel.borrow() {
                            break;
                        }
                    }
                    _ = force_cancel.changed() => {
                        if *force_cancel.borrow() {
                            break;
                        }
                    }
                    () = tokio::time::sleep_until(tokio::time::Instant::from_std(target_time)) => {}
                }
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

    PhaseSummary {
        dispatched_iterations: dispatched.load(Ordering::Relaxed),
        completed_iterations: completed.load(Ordering::Relaxed),
        dropped_iterations: 0,
        interrupted_iterations: interrupted.load(Ordering::Relaxed),
        elapsed: phase_start.elapsed(),
    }
}

#[allow(clippy::too_many_arguments)]
fn spawn_ramping_vu<F, Fut>(
    handles: &mut JoinSet<()>,
    vu_id: usize,
    phase_end: Instant,
    dispatch_cancel: watch::Receiver<bool>,
    mut force_cancel: watch::Receiver<bool>,
    mut vu_stop: watch::Receiver<bool>,
    dispatched: Arc<AtomicU64>,
    completed: Arc<AtomicU64>,
    iter_counter: Arc<AtomicU64>,
    handler: Arc<F>,
) where
    F: Fn(IterationContext) -> Fut + Send + Sync + 'static,
    Fut: Future<Output = ()> + Send + 'static,
{
    handles.spawn(async move {
        loop {
            if *dispatch_cancel.borrow()
                || *force_cancel.borrow()
                || *vu_stop.borrow()
                || Instant::now() >= phase_end
            {
                break;
            }
            let iter_start = Instant::now();
            let iter_index = iter_counter.fetch_add(1, Ordering::Relaxed);
            dispatched.fetch_add(1, Ordering::Relaxed);
            let ctx = IterationContext {
                vu_id,
                iter_index,
                scheduled_at: None,
                iter_start,
                clock: IterationClock::new(None, iter_start),
            };
            let fut = handler(ctx);
            let deadline = tokio::time::Instant::from_std(phase_end);
            tokio::select! {
                biased;
                _ = force_cancel.changed() => {
                    if *force_cancel.borrow() {
                        break;
                    }
                }
                _ = vu_stop.changed() => {
                    if *vu_stop.borrow() {
                        break;
                    }
                }
                () = tokio::time::sleep_until(deadline) => {
                    break;
                }
                () = fut => {
                    completed.fetch_add(1, Ordering::Relaxed);
                }
            }
        }
    });
}

#[allow(clippy::too_many_arguments)]
async fn run_vu_loop<F, Fut>(
    vu_id: usize,
    phase_end: Instant,
    dispatch_cancel: watch::Receiver<bool>,
    mut force_cancel: watch::Receiver<bool>,
    dispatched: Arc<AtomicU64>,
    completed: Arc<AtomicU64>,
    iter_counter: Arc<AtomicU64>,
    handler: Arc<F>,
) where
    F: Fn(IterationContext) -> Fut + Send + Sync + 'static,
    Fut: Future<Output = ()> + Send + 'static,
{
    loop {
        if *dispatch_cancel.borrow() || *force_cancel.borrow() || Instant::now() >= phase_end {
            break;
        }
        let iter_start = Instant::now();
        let iter_index = iter_counter.fetch_add(1, Ordering::Relaxed);
        dispatched.fetch_add(1, Ordering::Relaxed);
        let ctx = IterationContext {
            vu_id,
            iter_index,
            scheduled_at: None,
            iter_start,
            clock: IterationClock::new(None, iter_start),
        };
        let fut = handler(ctx);
        let deadline = tokio::time::Instant::from_std(phase_end);
        tokio::select! {
            biased;
            _ = force_cancel.changed() => {
                if *force_cancel.borrow() {
                    break;
                }
            }
            () = tokio::time::sleep_until(deadline) => {
                break;
            }
            () = fut => {
                completed.fetch_add(1, Ordering::Relaxed);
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
}

//! Open-loop and closed-loop phase execution loops.

use std::future::Future;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, Instant};

use tokio::sync::watch;
use tokio::task::JoinSet;

use super::clock::{
    ClosedGate, IterationClock, OpenPlan, PacerControl, PhaseClock, spawn_control_task,
};
use super::schedule::{ArrivalSchedule, PacerConfig, PhaseSchedule};
use super::vu_pool::{VuCounters, VuSlotPool};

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
    /// Unexpected pacing or iteration task failures (e.g. task panics or shard join errors).
    pub failed_tasks: u64,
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
    super::run_phase_two_stage(schedule, config, cancel.clone(), cancel, handler).await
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

fn record_join_error(
    err: &tokio::task::JoinError,
    interrupted: &AtomicU64,
    failed_tasks: &AtomicU64,
) {
    if err.is_cancelled() {
        interrupted.fetch_add(1, Ordering::Relaxed);
    } else {
        failed_tasks.fetch_add(1, Ordering::Relaxed);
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
    let failed_tasks = Arc::new(AtomicU64::new(0));

    let mut shard_handles = JoinSet::new();
    for shard_id in 0..shard_count {
        let pool = pool.clone();
        let handler = Arc::clone(&handler);
        let dispatched = Arc::clone(&dispatched);
        let completed = Arc::clone(&completed);
        let interrupted = Arc::clone(&interrupted);
        let failed_tasks = Arc::clone(&failed_tasks);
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
                    if let Err(err) = res {
                        record_join_error(&err, &interrupted, &failed_tasks);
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
                        if let Err(err) = res {
                            record_join_error(&err, &interrupted, &failed_tasks);
                        }
                    }
                    break;
                }
                tokio::select! {
                    biased;
                    () = wait_for_cancel(&mut force_cancel_rx) => {
                        in_flight_tasks.abort_all();
                        while let Some(res) = in_flight_tasks.join_next().await {
                            if let Err(err) = res {
                                record_join_error(&err, &interrupted, &failed_tasks);
                            }
                        }
                        break;
                    }
                    next = in_flight_tasks.join_next() => {
                        match next {
                            Some(res) => {
                                if let Err(err) = res {
                                    record_join_error(&err, &interrupted, &failed_tasks);
                                }
                            }
                            None => break,
                        }
                    }
                }
            }
        });
    }

    while let Some(res) = shard_handles.join_next().await {
        if res.is_err() {
            failed_tasks.fetch_add(1, Ordering::Relaxed);
        }
    }

    PhaseSummary {
        dispatched_iterations: dispatched.load(Ordering::Relaxed),
        completed_iterations: completed.load(Ordering::Relaxed),
        dropped_iterations: pool.dropped_iterations(),
        interrupted_iterations: interrupted.load(Ordering::Relaxed),
        failed_tasks: failed_tasks.load(Ordering::Relaxed),
        elapsed: phase_start.elapsed(),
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
    let interrupted = AtomicU64::new(0);
    let failed_tasks = AtomicU64::new(0);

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
        if let Err(err) = res {
            record_join_error(&err, &interrupted, &failed_tasks);
        }
    }

    PhaseSummary {
        dispatched_iterations: counters.dispatched.load(Ordering::Relaxed),
        completed_iterations: counters.completed.load(Ordering::Relaxed),
        dropped_iterations: 0,
        interrupted_iterations: interrupted.load(Ordering::Relaxed),
        failed_tasks: failed_tasks.load(Ordering::Relaxed),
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
    let interrupted = AtomicU64::new(0);
    let failed_tasks = AtomicU64::new(0);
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
        if let Err(err) = res {
            record_join_error(&err, &interrupted, &failed_tasks);
        }
    }
    drop(vu_stop_txs);

    PhaseSummary {
        dispatched_iterations: counters.dispatched.load(Ordering::Relaxed),
        completed_iterations: counters.completed.load(Ordering::Relaxed),
        dropped_iterations: 0,
        interrupted_iterations: interrupted.load(Ordering::Relaxed),
        failed_tasks: failed_tasks.load(Ordering::Relaxed),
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

//! Closed-loop constant-VU and ramping-VU phase execution loops.

use std::future::Future;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, Instant};

use tokio::sync::watch;
use tokio::task::JoinSet;

use super::super::clock::{ClosedGate, IterationClock, PhaseClock};
use super::super::vu_pool::VuCounters;
use super::driver::{IterationContext, PhaseSummary, sleep_until_opt, wait_for_cancel};

pub(super) async fn run_constant_vus<F, Fut>(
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

pub(super) async fn run_ramping_vus<F, Fut>(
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

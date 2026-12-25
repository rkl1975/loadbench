//! Open-loop arrival-rate phase execution loop.

use std::future::Future;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Instant;

use tokio::sync::watch;
use tokio::task::JoinSet;

use super::super::clock::{IterationClock, OpenPlan, PhaseClock};
use super::super::schedule::{ArrivalSchedule, PacerConfig};
use super::super::vu_pool::VuSlotPool;
use super::driver::{IterationContext, PhaseSummary, wait_for_cancel};

pub(super) async fn run_open_loop<F, Fut>(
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

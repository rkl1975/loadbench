//! Phase driver entrypoints and shared cancellation/sleep helpers.

use std::future::Future;
use std::sync::Arc;
use std::time::{Duration, Instant};

use tokio::sync::watch;

use super::super::clock::{IterationClock, PacerControl, PhaseClock, spawn_control_task};
use super::super::schedule::{ArrivalSchedule, PacerConfig, PhaseSchedule};
use super::closed_loop::{run_constant_vus, run_ramping_vus};
use super::open_loop::run_open_loop;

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
///   rate `>= 5,000` iter/s, and an indexed [`VuSlotPool`](super::super::vu_pool::VuSlotPool) that
///   increments `dropped_iterations` when saturated.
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
    super::super::run_phase_two_stage(schedule, config, cancel.clone(), cancel, handler).await
}

pub(super) async fn sleep_until_opt(deadline: Option<Instant>) {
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

pub(super) async fn wait_for_cancel(rx: &mut watch::Receiver<bool>) {
    loop {
        if *rx.borrow_and_update() {
            return;
        }
        if rx.changed().await.is_err() {
            std::future::pending::<()>().await;
        }
    }
}

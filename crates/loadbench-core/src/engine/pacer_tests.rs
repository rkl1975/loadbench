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
        assert_eq!(summary.failed_tasks, 0);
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

#[tokio::test]
async fn open_loop_distinguishes_expected_cancellation_from_task_panic() {
    let schedule = PhaseSchedule::ConstantArrivalRate {
        rate: 200.0,
        duration: Duration::from_secs(2),
        max_in_flight: 4,
    };
    let (dispatch_tx, dispatch_rx) = watch::channel(false);
    let (force_tx, force_rx) = watch::channel(false);
    let panicked_once = Arc::new(AtomicU64::new(0));
    let stalled = Arc::new(AtomicU64::new(0));
    let panicked_ref = Arc::clone(&panicked_once);
    let stalled_ref = Arc::clone(&stalled);

    let stopper = tokio::spawn(async move {
        while panicked_ref.load(Ordering::SeqCst) == 0 || stalled_ref.load(Ordering::SeqCst) == 0 {
            tokio::time::sleep(Duration::from_millis(2)).await;
        }
        let _ = dispatch_tx.send(true);
        let _ = force_tx.send(true);
    });

    let summary = run_phase_two_stage(
        schedule,
        PacerConfig {
            shard_override: Some(1),
            ..PacerConfig::default()
        },
        dispatch_rx,
        force_rx,
        move |_ctx| {
            let panicked_once = Arc::clone(&panicked_once);
            let stalled = Arc::clone(&stalled);
            async move {
                if panicked_once.fetch_add(1, Ordering::SeqCst) == 0 {
                    panic!("synthetic open-loop iteration failure");
                }
                stalled.fetch_add(1, Ordering::SeqCst);
                tokio::time::sleep(Duration::from_secs(5)).await;
            }
        },
    )
    .await;
    stopper.await.unwrap();

    assert_eq!(
        summary.failed_tasks, 1,
        "unexpected iteration panic must be counted as failed_tasks, not interrupted"
    );
    assert!(
        summary.interrupted_iterations >= 1,
        "force-cancelled stalled iteration must be counted as interrupted_iterations"
    );
}

#[tokio::test]
async fn closed_loop_records_panicking_vu_task_as_failed() {
    let schedule = PhaseSchedule::ConstantVus {
        vus: 2,
        duration: Duration::from_millis(100),
    };
    let (_cancel_tx, cancel_rx) = watch::channel(false);
    let summary = run_phase(
        schedule,
        PacerConfig::default(),
        cancel_rx,
        |ctx| async move {
            if ctx.vu_id == 0 {
                panic!("synthetic closed-loop VU failure");
            }
            tokio::time::sleep(Duration::from_millis(20)).await;
        },
    )
    .await;

    assert_eq!(
        summary.failed_tasks, 1,
        "unexpected VU panic must be recorded in failed_tasks"
    );
    assert_eq!(
        summary.interrupted_iterations, 0,
        "unexpected VU panic must not be misclassified as cancellation"
    );
}

use super::*;

fn event(policy_max_rps: Option<u64>) -> pb::ClusterLiveEvent {
    pb::ClusterLiveEvent {
        run_id: "r1".to_string(),
        timestamp_unix_ms: 5_000,
        status: "running".to_string(),
        http_reqs_total: 77,
        target_rate_per_sec: 40,
        policy_max_rps,
        paused: true,
        workers: vec![pb::WorkerLiveStatus {
            worker_id: "w1".to_string(),
            state: "paused".to_string(),
            active_vus: 4,
            last_heartbeat_unix_ms: 4_900,
            rate_per_sec: 40,
            ..Default::default()
        }],
        ..Default::default()
    }
}

#[test]
fn cluster_controller_snapshot_workers_and_clamped_apply() {
    let (_latest_tx, latest_rx) = watch::channel(event(Some(50)));
    let (tx, mut rx) = mpsc::unbounded_channel();
    let (_outcomes_tx, outcomes_rx) = mpsc::unbounded_channel();
    let ctl = ClusterTuiController::new("cluster test", latest_rx, tx, outcomes_rx, None);

    let snap = ctl.snapshot();
    assert_eq!(snap.http_reqs_total, 77);
    assert!(snap.paused);
    assert_eq!(snap.max_rps, Some(50));
    assert_eq!(snap.target_rps, Some(40.0));

    let rows = ctl.workers();
    assert_eq!(rows.len(), 1);
    assert_eq!(rows[0].worker_id, "w1");
    assert_eq!(rows[0].active_vus, 4);
    assert_eq!(rows[0].last_heartbeat_ms, 100);

    let out = ctl.apply(ControlAction::SetRate { rps: 120.0 }).unwrap();
    assert_eq!(out.applied_rps, Some(50.0));
    assert!(out.clamped);
    assert_eq!(
        rx.try_recv().unwrap(),
        ControlAction::SetRate { rps: 120.0 }
    );

    let out = ctl.apply(ControlAction::SetRate { rps: 30.0 }).unwrap();
    assert_eq!(out.applied_rps, Some(30.0));
    assert!(!out.clamped);

    assert!(ctl.apply(ControlAction::SetRate { rps: f64::NAN }).is_err());
    assert!(ctl.apply(ControlAction::SetRate { rps: -1.0 }).is_err());

    ctl.apply(ControlAction::Pause).unwrap();
    assert_eq!(rx.try_recv().unwrap(), ControlAction::SetRate { rps: 30.0 });
    assert_eq!(rx.try_recv().unwrap(), ControlAction::Pause);

    drop(rx);
    assert!(ctl.apply(ControlAction::Resume).is_err());
}

#[tokio::test]
async fn coordinator_actions_require_dispatched_run_and_clamp() {
    let state = Arc::new(
        CoordinatorState::new("tui-run", Duration::from_secs(5), None).with_operator_policy(
            loadbench_core::safety::OperatorPolicy {
                max_rps: Some(25),
                ..Default::default()
            },
        ),
    );
    assert!(
        apply_coordinator_action(&state, ControlAction::Pause)
            .await
            .unwrap_err()
            .contains("no active run")
    );
    assert!(
        apply_coordinator_action(&state, ControlAction::SetRate { rps: 10.0 })
            .await
            .is_err()
    );
    assert_eq!(state.clamp_rate(100), (25, true));
    assert_eq!(
        apply_coordinator_action(&state, ControlAction::Stop).await,
        Ok(0)
    );
    assert!(state.is_stopped());
}

#[tokio::test]
async fn spawned_coordinator_controller_publishes_live_events() {
    let state = Arc::new(CoordinatorState::new(
        "tui-live",
        Duration::from_secs(5),
        None,
    ));
    let interrupted = Arc::new(AtomicBool::new(false));
    let (ctl, handle) =
        spawn_coordinator_tui_controller(Arc::clone(&state), "coord", Arc::clone(&interrupted));
    let mut seen = false;
    for _ in 0..40 {
        tokio::time::sleep(Duration::from_millis(25)).await;
        if ctl.latest.borrow().run_id == "tui-live" {
            seen = true;
            break;
        }
    }
    assert!(seen, "controller never received a live event");
    assert_eq!(ctl.label(), "coord");
    ctl.apply(ControlAction::ForceStop).unwrap();
    for _ in 0..40 {
        if state.is_stopped() {
            break;
        }
        tokio::time::sleep(Duration::from_millis(25)).await;
    }
    assert!(state.is_stopped());
    // An operator force stop is not a SIGINT.
    assert!(!interrupted.load(Ordering::SeqCst));
    drop(ctl);
    tokio::time::timeout(Duration::from_secs(2), handle)
        .await
        .expect("controller task ends when the controller is dropped")
        .unwrap();
}

#[tokio::test]
async fn coordinator_ctrl_c_key_marks_sigint_before_stopping() {
    let state = Arc::new(CoordinatorState::new(
        "tui-sigint",
        Duration::from_secs(5),
        None,
    ));
    let interrupted = Arc::new(AtomicBool::new(false));
    let (ctl, handle) =
        spawn_coordinator_tui_controller(Arc::clone(&state), "coord", Arc::clone(&interrupted));
    ctl.apply(ControlAction::Interrupt { hard: false }).unwrap();
    let deadline = tokio::time::Instant::now() + Duration::from_secs(5);
    while !state.is_stopped() && tokio::time::Instant::now() < deadline {
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    assert!(state.is_stopped(), "Ctrl+C key stops the coordinator run");
    // Set before the stop broadcast, so whoever sees the stop also sees the SIGINT.
    assert!(interrupted.load(Ordering::SeqCst));
    drop(ctl);
    tokio::time::timeout(Duration::from_secs(2), handle)
        .await
        .unwrap()
        .unwrap();
}

#[tokio::test]
async fn coordinator_controller_pushes_err_outcome_on_failed_action() {
    let state = Arc::new(CoordinatorState::new(
        "tui-err",
        Duration::from_secs(5),
        None,
    ));
    let (ctl, handle) = spawn_coordinator_tui_controller(
        Arc::clone(&state),
        "coord",
        Arc::new(AtomicBool::new(false)),
    );
    ctl.apply(ControlAction::Pause).unwrap();
    let mut drained = Vec::new();
    for _ in 0..40 {
        drained = ctl.drain_outcomes();
        if !drained.is_empty() {
            break;
        }
        tokio::time::sleep(Duration::from_millis(25)).await;
    }
    assert_eq!(drained.len(), 1);
    assert_eq!(drained[0].0, ControlAction::Pause);
    let err = drained[0]
        .1
        .as_ref()
        .expect_err("pause without active run must surface error");
    assert!(err.contains("no active run"), "unexpected error: {err}");
    drop(ctl);
    tokio::time::timeout(Duration::from_secs(2), handle)
        .await
        .unwrap()
        .unwrap();
}

#[test]
fn cluster_controller_drains_async_error_and_clears_pending_pause_and_rate() {
    let (_latest_tx, latest_rx) = watch::channel(event(Some(100)));
    let (actions_tx, mut actions_rx) = mpsc::unbounded_channel();
    let (outcomes_tx, outcomes_rx) = mpsc::unbounded_channel();
    let (err_tx, err_rx) = watch::channel(None::<String>);
    let ctl =
        ClusterTuiController::new("cluster", latest_rx, actions_tx, outcomes_rx, Some(err_rx));

    let mut state = crate::tui::TuiState::new("cluster");
    state.snapshot = ctl.snapshot();
    assert!(state.is_paused());

    // Simulate 'p' (Resume) and '+' (SetRate) optimistic state changes.
    let p_action = state
        .handle_key(crossterm::event::KeyEvent::new(
            crossterm::event::KeyCode::Char('p'),
            crossterm::event::KeyModifiers::NONE,
        ))
        .unwrap();
    assert_eq!(p_action, ControlAction::Resume);
    let p_res = ctl.apply(p_action);
    state.record_outcome(p_action, p_res);
    assert!(!state.is_paused());

    let r_action = state
        .handle_key(crossterm::event::KeyEvent::new(
            crossterm::event::KeyCode::Char('+'),
            crossterm::event::KeyModifiers::NONE,
        ))
        .unwrap();
    let r_res = ctl.apply(r_action);
    state.record_outcome(r_action, r_res);
    assert!(state.requested_rps.is_some());

    assert_eq!(actions_rx.try_recv().unwrap(), ControlAction::Resume);
    assert_eq!(actions_rx.try_recv().unwrap(), r_action);

    // Async worker reports RPC failures back through outcomes_tx.
    outcomes_tx
        .send((p_action, Err("no active run".to_string())))
        .unwrap();
    outcomes_tx
        .send((r_action, Err("rpc failed".to_string())))
        .unwrap();
    err_tx
        .send(Some("ObserveCluster disconnected".to_string()))
        .unwrap();

    crate::tui::sync_controller_feedback(&mut state, &ctl);
    assert!(
        state.is_paused(),
        "failed Resume should clear pending_paused back to snapshot.paused=true"
    );
    assert!(
        state.requested_rps.is_none(),
        "failed SetRate should clear optimistic requested_rps"
    );
    assert!(
        state.message.contains("control failed: rpc failed"),
        "unexpected message: {}",
        state.message
    );
    assert_eq!(
        state.connection_warning.as_deref(),
        Some("ObserveCluster disconnected")
    );
    assert!(ctl.drain_outcomes().is_empty());

    // Clearing the observe error clears connection_warning on next sync.
    err_tx.send(None).unwrap();
    crate::tui::sync_controller_feedback(&mut state, &ctl);
    assert_eq!(state.connection_warning, None);
}
